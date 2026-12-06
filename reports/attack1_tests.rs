
#[cfg(test)]
mod attack {
    use super::*;
    fn stream(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed; (0..n).map(|_| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (x >> 33) as u8 }).collect()
    }
    fn mk(at: u64, ct: &[u8], key: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&at.to_le_bytes());
        out.extend_from_slice(&(ct.len() as u32).to_le_bytes());
        out.extend_from_slice(ct);
        let t = tag(key, &out);
        out.extend_from_slice(&t);
        out
    }

    /// A1: attacker holds an in-flight sealed message whose plaintext it knows (>= 64 bytes),
    /// withholds it, and sends its own message at offset at+32. The reader's tag key there is the
    /// writer's MASK, which known plaintext reveals. Chosen plaintext is accepted; genuine is then "Replayed".
    #[test]
    fn a1_known_plaintext_chosen_forgery() {
        let bytes = stream(5, 4096);
        let (mut w, mut r) = (Pad::new(bytes.clone()), Pad::new(bytes));
        let known = b"PAY 10 TO ALICE. this is a routine, fixed-format order, nothing secret here.".to_vec();
        let s = seal(&mut w, &known).unwrap();
        let a = u64::from_le_bytes(s[0..8].try_into().unwrap());
        let ct = &s[12..12 + known.len()];
        let mask: Vec<u8> = ct.iter().zip(&known).map(|(c, m)| c ^ m).collect(); // pad[a+32 ..]
        let key = &mask[0..32];
        let evil = b"PAY 9999 TO MALLORY";
        let evil_ct: Vec<u8> = evil.iter().zip(&mask[32..]).map(|(m, x)| m ^ x).collect();
        let forged = mk(a + 32, &evil_ct, key);
        assert_eq!(open(&mut r, &forged).unwrap(), evil);
        assert_eq!(open(&mut r, &s), Err(Refusal::Replayed));
        println!("A1: forged message accepted: {:?}", String::from_utf8_lossy(evil));
    }

    /// A1b: only 32 known plaintext bytes; forged message flips bits in the genuine plaintext's tail.
    #[test]
    fn a1b_32_known_bytes_then_bitflip_the_rest() {
        let bytes = stream(6, 4096);
        let (mut w, mut r) = (Pad::new(bytes.clone()), Pad::new(bytes));
        let mut secret_tail = b"amount=0000100;to=acct-1234567".to_vec();
        let mut msg = b"HEADER v1 fixed 32 bytes .......".to_vec(); // 32 known bytes
        msg.append(&mut secret_tail);
        let s = seal(&mut w, &msg).unwrap();
        let a = u64::from_le_bytes(s[0..8].try_into().unwrap());
        let ct = &s[12..12 + msg.len()];
        let key: Vec<u8> = ct[..32].iter().zip(&msg[..32]).map(|(c, m)| c ^ m).collect();
        let mut evil_ct = ct[32..].to_vec();
        evil_ct[7] ^= b'0' ^ b'9'; // attacker knows only the format, not the value
        let forged = mk(a + 32, &evil_ct, &key);
        let got = open(&mut r, &forged).unwrap();
        println!("A1b: reader accepts {:?}", String::from_utf8_lossy(&got));
        assert_eq!(&got[..], b"amount=9000100;to=acct-1234567");
    }

    /// A1c: with zero plaintext bytes of the forged body, an empty message suffices to destroy a genuine one.
    #[test]
    fn a1c_empty_forgery_deletes_genuine() {
        let bytes = stream(8, 4096);
        let (mut w, mut r) = (Pad::new(bytes.clone()), Pad::new(bytes));
        let msg = b"0123456789abcdef0123456789abcdef".to_vec();
        let s = seal(&mut w, &msg).unwrap();
        let key: Vec<u8> = s[12..44].iter().zip(&msg).map(|(c, m)| c ^ m).collect();
        assert_eq!(open(&mut r, &mk(32, &[], &key)).unwrap(), b"");
        assert_eq!(open(&mut r, &s), Err(Refusal::Replayed));
    }

    /// A2: one unauthenticated header crashes the reader (release build: wrap, then slice panic).
    #[test]
    fn a2_offset_overflow_panics_before_tag_check() {
        let mut r = Pad::new(stream(9, 4096));
        let mut bad = Vec::new();
        bad.extend_from_slice(&(u64::MAX - 10).to_le_bytes());
        bad.extend_from_slice(&0u32.to_le_bytes());
        bad.extend_from_slice(&[0u8; 16]);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| open(&mut r, &bad)));
        println!("A2: open on at=u64::MAX-10 -> panicked = {}", res.is_err());
        assert!(res.is_err());
    }

    /// A4: refusals never consume the key, so one key position takes unlimited guesses.
    #[test]
    fn a4_unlimited_attempts_on_one_key() {
        let bytes = stream(10, 4096);
        let (mut w, mut r) = (Pad::new(bytes.clone()), Pad::new(bytes));
        for g in 0..100_000u64 {
            let mut bad = Vec::new();
            bad.extend_from_slice(&0u64.to_le_bytes());
            bad.extend_from_slice(&1u32.to_le_bytes());
            bad.push(0x41);
            bad.extend_from_slice(&g.to_le_bytes()); bad.extend_from_slice(&[0u8; 8]);
            assert_eq!(open(&mut r, &bad), Err(Refusal::Forged));
        }
        let s = seal(&mut w, b"still fine").unwrap();
        assert_eq!(open(&mut r, &s).unwrap(), b"still fine");
    }

    /// A4b: MODEL of an early-exit comparison (what slice != compiles to): the oracle reports how many
    /// leading tag bytes matched. Because refusals do not burn the key, the correct tag for a chosen
    /// message is recovered byte by byte.
    #[test]
    fn a4b_prefix_leak_recovers_tag() {
        let pad = stream(12, 4096);
        let oracle = |sealed: &[u8]| -> usize {
            let at = le(&sealed[0..8]) as usize; let len = le(&sealed[8..12]) as usize;
            let t = tag(&pad[at..at + KEY], &sealed[..HEAD + len]);
            t.iter().zip(&sealed[HEAD + len..]).take_while(|(a, b)| a == b).count()
        };
        let mut m = Vec::new();
        m.extend_from_slice(&100u64.to_le_bytes()); m.extend_from_slice(&5u32.to_le_bytes());
        m.extend_from_slice(b"EVIL!");
        let mut guess = [0u8; 16]; let mut queries = 0;
        for i in 0..16 {
            for v in 0..=255u8 {
                guess[i] = v; queries += 1;
                let mut q = m.clone(); q.extend_from_slice(&guess);
                if oracle(&q) > i { break; }
            }
        }
        let mut q = m.clone(); q.extend_from_slice(&guess);
        let mut r = Pad::new(pad.clone());
        println!("A4b: tag recovered in {queries} queries");
        assert_eq!(open(&mut r, &q).unwrap().len(), 5);
    }

    /// A5: join is not monotone over a multiset; a retransmitted share silently changes the pad.
    #[test]
    fn a5_duplicate_share_changes_pad() {
        let sh = split(&stream(1, 16), &[stream(2, 16)]);
        let dup = vec![sh[0].clone(), sh[1].clone(), sh[1].clone()];
        assert_ne!(join(&sh), join(&dup));
        assert_eq!(join(&dup), sh[0]); // the "pad" is now one share, which a road carried in the clear
    }

    /// A6: split accepts repeated random strings; the last share is then the secret itself.
    #[test]
    fn a6_repeated_random_makes_last_share_the_secret() {
        let secret = stream(3, 16); let r = stream(4, 16);
        let sh = split(&secret, &[r.clone(), r]);
        assert_eq!(sh[2], secret);
    }

    /// A7: one Pad type, no direction: the reference opens a node's own sealed message (reflection)
    /// whenever the receive pad is the same bytes as the send pad; nothing in the tag binds direction.
    #[test]
    fn a7_reflection_if_pads_coincide() {
        let bytes = stream(14, 512);
        let (mut send, mut recv) = (Pad::new(bytes.clone()), Pad::new(bytes));
        let s = seal(&mut send, b"from A").unwrap();
        assert_eq!(open(&mut recv, &s).unwrap(), b"from A");
    }

    /// Key reduction bias: count of 64-bit values per residue mod P (computed analytically).
    #[test]
    fn key_bias() {
        let p = P; let total = 1u128 << 64;
        let full = total / p; let rem = total % p;
        println!("residues 0..{} get {} preimages, others {}", rem - 1, full + 1, full);
        assert_eq!(rem, 8);
    }
}
