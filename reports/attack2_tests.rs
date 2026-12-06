
#[cfg(test)]
mod attack2 {
    use super::*;
    fn stream(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed; (0..n).map(|_| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (x >> 33) as u8 }).collect()
    }

    /// B1: an attacker on ONE road at pad creation shifts B's pad by a chosen D that is zero on the
    /// key ranges. Every tag still verifies (keys agree, tag is over ciphertext), but B decrypts
    /// m XOR D. Contact pad XORed in does not help: XOR is linear.
    #[test]
    fn b1_one_road_delta_flips_authenticated_plaintext() {
        let len = 4096; let messages = 8; let k = messages * KEY; let half = len / 2;
        let contact = stream(100, len);                 // traded in the room, attacker never sees it
        let secret = stream(101, len);                  // A's road pad
        let sh = split(5, &secret, &[stream(102, len)]).unwrap(); // n = 2: road 0 and road 1
        // attacker sits on road 1 only. Wants "PAY 0100 TO BOB" -> "PAY 9100 TO BOB" in the first A->B message
        let mut d = vec![0u8; len];
        d[k + 4] = b'0' ^ b'9';                         // A->B mask byte 4: first message, plaintext byte 4
        let mut fake = sh[1].clone();
        for (b, x) in fake.bytes.iter_mut().zip(&d) { *b ^= x; }
        // B: attacker's share arrives first (a race on one road); the genuine one is then refused
        let mut jb = Joiner::new(5, 2, len).unwrap();
        jb.add(&fake).unwrap();
        jb.add(&sh[0]).unwrap();
        let conflict = jb.add(&sh[1]);
        let road_b = jb.pad().unwrap();
        let joined_a: Vec<u8> = secret.iter().zip(&contact).map(|(x, y)| x ^ y).collect();
        let joined_b: Vec<u8> = road_b.iter().zip(&contact).map(|(x, y)| x ^ y).collect();
        let (mut a_s, _) = pads(5, Role::A, &joined_a, messages).unwrap();
        let (_, mut b_r) = pads(5, Role::B, &joined_b, messages).unwrap();
        let sent = a_s.seal(b"PAY 0100 TO BOB").unwrap();
        let got = b_r.open(&sent);
        println!("B1: genuine share then {:?}; A sealed \"PAY 0100 TO BOB\"; B opened {:?}",
            conflict, got.as_ref().map(|m| String::from_utf8_lossy(m).to_string()));
        assert_eq!(got.unwrap(), b"PAY 9100 TO BOB");
        // and every later message too, with no failure counted
        let s2 = a_s.seal(b"second").unwrap();
        assert_eq!(b_r.open(&s2).unwrap(), b"second");
        assert_eq!(b_r.counters().2, 0);
        let _ = half;
    }

    /// B2: the Joiner is first-writer-wins, so arrival order DOES change the pad when two
    /// different shares for one index arrive. Constraint 2's "any arrival order" is false then.
    #[test]
    fn b2_arrival_order_changes_the_pad_under_conflict() {
        let secret = stream(1, 64);
        let sh = split(9, &secret, &[stream(2, 64)]).unwrap();
        let mut other = sh[1].clone(); other.bytes[0] ^= 0x80;
        let mut j1 = Joiner::new(9, 2, 64).unwrap();
        for s in [&sh[0], &sh[1], &other] { let _ = j1.add(s); }
        let mut j2 = Joiner::new(9, 2, 64).unwrap();
        for s in [&other, &sh[0], &sh[1]] { let _ = j2.add(s); }
        println!("B2: same three shares, two orders, pads equal = {}", j1.pad() == j2.pad());
        assert_ne!(j1.pad(), j2.pad());
    }

    /// B3: split's one check is too narrow. n = 2 with an all-zero random string, and n = 4 with
    /// [a, b, a^b], both hand the secret out as the last share; split accepts both.
    #[test]
    fn b3_split_accepts_degenerate_randomness() {
        let s = b"the secret".to_vec();
        let z = split(1, &s, &[vec![0u8; s.len()]]).unwrap();
        assert_eq!(z[1].bytes, s);
        let a = stream(3, s.len()); let b = stream(4, s.len());
        let ab: Vec<u8> = a.iter().zip(&b).map(|(x, y)| x ^ y).collect();
        let d = split(1, &s, &[a, b, ab]).unwrap();
        assert_eq!(d[3].bytes, s);
        // and with n = 4, r1 == r2 (which IS refused) does NOT make the last share the secret
        let r = stream(5, s.len()); let q = stream(6, s.len());
        let last: Vec<u8> = s.iter().zip(&q).map(|(x, y)| x ^ y).collect(); // s ^ r ^ r ^ q
        assert_ne!(last, s);
        assert_eq!(split(1, &s, &[r.clone(), r, q]), Err(Refusal::Conflict));
        println!("B3: zero string accepted (last share == secret); [a,b,a^b] accepted (last share == secret)");
    }

    /// B4: run the leak detector on the REFERENCE split (redrawing when it refuses), n = 3,
    /// 1-byte secrets. The view of shares 0 and 2 depends on the secret: share 2 is never s.
    #[test]
    fn b4_split_with_its_refusal_leaks_exactly() {
        let mut first: Option<Vec<u32>> = None; let mut differs = false;
        for s in 0..=255u8 {
            let mut c = vec![0u32; 65536];
            for r1 in 0..=255u8 { for r2 in 0..=255u8 {
                if let Ok(sh) = split(1, &[s], &[vec![r1], vec![r2]]) {
                    c[((sh[0].bytes[0] as usize) << 8) | sh[2].bytes[0] as usize] += 1;
                }
            } }
            let never_s = (0..256).all(|x| c[(x << 8) | s as usize] == 0);
            assert!(never_s);
            match &first { None => first = Some(c), Some(c0) => if *c0 != c { differs = true; } }
        }
        println!("B4: view (share0, share2) depends on the secret = {differs}; share2 is never the secret");
        assert!(differs);
    }

    /// B5: the reference has no way to rebuild a RecvPad from saved counters. A restart rebuilds
    /// from the joined pad: every old genuine message opens again, and the failure budget resets.
    #[test]
    fn b5_reader_restart_reopens_old_messages_and_resets_budget() {
        let joined = stream(7, 4096);
        let (mut a_s, _) = pads(3, Role::A, &joined, 8).unwrap();
        let (_, mut b_r) = pads(3, Role::B, &joined, 8).unwrap();
        let m = a_s.seal(b"revoke device 4").unwrap();
        assert_eq!(b_r.open(&m).unwrap(), b"revoke device 4");
        assert_eq!(b_r.open(&m), Err(Refusal::Replayed));
        let mut bad = m.clone(); let n = bad.len(); bad[n - 1] ^= 1;
        for _ in 0..1000 { let _ = b_r.open(&bad); }
        // restart: the only constructor is pads()
        let (_, mut b_r2) = pads(3, Role::B, &joined, 8).unwrap();
        println!("B5: after restart, replay -> {:?}, fails {} -> {}", b_r2.open(&m).map(|_| "opened"), 1000, b_r2.counters().2);
        // (open above already consumed it; check budget reset on a fresh copy)
        let (_, b_r3) = pads(3, Role::B, &joined, 8).unwrap();
        assert_eq!(b_r3.counters().2, 0);
    }

    /// B6: the writer likewise cannot be resumed: pads() always starts at counter 0, so a restart
    /// that follows the only API reuses mask and key. Two tags under one key give r.
    #[test]
    fn b6_writer_restart_reuses_pad_through_the_only_constructor() {
        let joined = stream(8, 4096);
        let (mut w1, _) = pads(3, Role::A, &joined, 8).unwrap();
        let c1 = w1.seal(b"attack at dawn!").unwrap();
        let (mut w2, _) = pads(3, Role::A, &joined, 8).unwrap();
        let c2 = w2.seal(b"retreat at noon").unwrap();
        let x: Vec<u8> = c1[HEAD..HEAD + 15].iter().zip(&c2[HEAD..HEAD + 15]).map(|(a, b)| a ^ b).collect();
        let p: Vec<u8> = b"attack at dawn!".iter().zip(b"retreat at noon").map(|(a, b)| a ^ b).collect();
        assert_eq!(x, p);
        assert_eq!(c1[..HEAD], c2[..HEAD]); // same counter, same offset: same key slot
        println!("B6: restarted writer: c1 ^ c2 == m1 ^ m2, same key slot {:?}", &c1[9..17]);
    }

    /// B7: spent pad is not gone: the Joiner keeps every share for its life (no wipe method,
    /// fields private), and pads() copies out of a slice the caller still holds.
    #[test]
    fn b7_spent_pad_survives_in_joiner_and_joined() {
        let len = 2048; let secret = stream(11, len);
        let sh = split(4, &secret, &[stream(12, len)]).unwrap();
        let mut j = Joiner::new(4, 2, len).unwrap(); for s in &sh { j.add(s).unwrap(); }
        let joined = j.pad().unwrap();
        let (mut a_s, _) = pads(4, Role::A, &joined, 8).unwrap();
        let c = a_s.seal(b"spent and gone?").unwrap();
        drop(joined);
        let again = j.pad().unwrap();             // still all there
        let k = 8 * KEY;
        let m: Vec<u8> = c[HEAD..HEAD + 15].iter().zip(&again[k..]).map(|(x, y)| x ^ y).collect();
        println!("B7: recovered from the Joiner after sealing: {:?}", String::from_utf8_lossy(&m));
        assert_eq!(m, b"spent and gone?");
    }

    /// B8: `messages` is not authenticated or carried. If the two ends disagree on it, a genuine
    /// message passes its tag (slot 0 is at the same place) and opens to WRONG plaintext, silently.
    /// Worse, the reader's key slot 8 is then the writer's mask bytes 0..32: a byte is key at one
    /// end and mask at the other, and version 1's known-plaintext forgery comes back.
    #[test]
    fn b8_mismatched_messages_parameter_opens_wrong_plaintext_and_reopens_v1() {
        let joined = stream(9, 1 << 16);
        let (mut a_s, _) = pads(3, Role::A, &joined, 8).unwrap();
        let (_, mut b_r) = pads(3, Role::B, &joined, 9).unwrap();
        let known = b"a known 32+ byte plaintext, e.g. a fixed preamble".to_vec();
        let c = a_s.seal(&known).unwrap();
        let r = b_r.open(&c).unwrap();
        println!("B8: genuine message, ends disagree on messages (8 vs 9) -> Ok, plaintext correct = {}, fails = {}", r == known, b_r.counters().2);
        assert_ne!(r, known);
        // v1 forgery against the mismatched reader at slot 8: key = writer's mask[0..32], learned from known plaintext
        let mask: Vec<u8> = c[HEAD..HEAD + known.len()].iter().zip(&known).map(|(x, p)| x ^ p).collect();
        let want = b"PAY 9999";
        let mut f = header(3, 0, 8, r.len() as u64, want.len() as u32).to_vec();
        f.extend_from_slice(&[0u8; 8]);              // ciphertext: whatever; the tag is what matters
        let t = tag(&mask[..KEY], &f); f.extend_from_slice(&t);
        let g = b_r.open(&f);
        println!("B8: forged message at slot 8 with key = writer's mask bytes -> {:?}", g.as_ref().map(|_| "ACCEPTED"));
        assert!(g.is_ok());
    }

    /// B9: refusals before the tag are cheap and uncounted; Forged costs a tag over len bytes.
    /// The gap is remotely measurable wherever the node's next action is observable; it tells
    /// PadSpent (i >= slots: the pad's message capacity) apart from Forged.
    #[test]
    fn b9_capacity_is_probeable_without_spending_budget() {
        let (_, mut b_r) = pads(3, Role::B, &stream(10, 4096), 8).unwrap();
        let mut cap = 0u64;
        for i in 0..64u64 {
            let mut f = header(3, 0, i, 0, 0).to_vec(); f.extend_from_slice(&[0u8; TAG]);
            if b_r.open(&f) == Err(Refusal::PadSpent) { cap = i; break; }
        }
        println!("B9: capacity located at i = {cap} by PadSpent (uncounted); in-range probes counted = {}; a top-down binary search needs about log2(capacity) counted probes", b_r.counters().2);
        assert_eq!(cap, 8);
    }
}
