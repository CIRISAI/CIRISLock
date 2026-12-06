
#[cfg(test)]
mod attack3 {
    use super::*;
    fn stream(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed; (0..n).map(|_| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (x >> 33) as u8 }).collect()
    }
    fn pair(seed: u64, bytes: usize) -> ((SendPad, RecvPad), (SendPad, RecvPad)) {
        let (mut a, mut b) = (pads(77, Role::A, stream(seed, bytes)).unwrap(), pads(77, Role::B, stream(seed, bytes)).unwrap());
        let (ca, cb) = (a.0.confirm().unwrap(), b.0.confirm().unwrap());
        assert_eq!(b.1.open(&ca), Ok(vec![])); assert_eq!(a.1.open(&cb), Ok(vec![]));
        (a, b)
    }

    /// C1: growth over two roads. Each share is stamped under one direction's counter, so the
    /// shares must be checked in counter order. The road-2 share overtaking the road-1 share
    /// (ordinary when one road goes through a server) loses road 1's stamp as Replayed: the round
    /// is void. Constraint 2's "any arrival order" does not hold for stamped growth.
    #[test]
    fn c1_stamped_growth_is_order_dependent() {
        let ((mut a_s, _), (_, mut b_r)) = pair(51, 8192);
        let (x, y) = (stream(1, 600), stream(2, 600));
        let (sx, sy) = (a_s.stamp(&x).unwrap(), a_s.stamp(&y).unwrap());
        let ry = b_r.check(&y, &sy); let rx = b_r.check(&x, &sx);
        println!("C1: road 2 first -> {:?}, then road 1 -> {:?}", ry, rx);
        assert_eq!(ry, Ok(())); assert_eq!(rx, Err(Refusal::Replayed));
    }

    /// C1b: a stamp binds bytes and a counter, not (pad id, index, n). A one-road attacker
    /// relabels the stamped share's index; the stamp still checks.
    #[test]
    fn c1b_stamp_does_not_bind_the_place() {
        let ((mut a_s, _), (_, mut b_r)) = pair(52, 8192);
        let sh = split(500, &stream(3, 64), &[stream(4, 64)]).unwrap();
        let st0 = a_s.stamp(&sh[0].bytes).unwrap();
        let mut relabelled = sh[0].clone(); relabelled.index = 1; relabelled.pad_id = 501;
        assert_eq!(b_r.check(&relabelled.bytes, &st0), Ok(()));
        println!("C1b: share relabelled (pad 500 index 0 -> pad 501 index 1) passes its stamp");
    }

    /// C2: a reader state whose counters went back over bytes the reference already WIPED holds an
    /// all-zero key slot. A zero key tags every message as zero and the wiped mask is zero, so any
    /// chosen plaintext with a zero tag opens, every time, with no guessing.
    #[test]
    fn c2_counter_rollback_over_wiped_bytes_is_a_known_key() {
        let ((mut a_s, _), (_, mut b_r)) = pair(53, 8192);
        for m in [&b"one"[..], b"two", b"three"] { b_r.open(&a_s.seal(m).unwrap()).unwrap(); }
        let mut st = b_r.save();
        st[10..18].copy_from_slice(&1u64.to_le_bytes());   // next_i back to 1 (slots 1..3 are wiped)
        st[18..26].copy_from_slice(&16u64.to_le_bytes());  // next_mask back to 16 (wiped)
        let mut rolled = RecvPad::load(&st).unwrap();
        let want = b"PAY 9999 TO"; // 11 bytes: exactly the wiped mask 16..27 (the offsets were in the clear)
        let mut f = header(77, 0, SEALED, 1, 16, want.len() as u32).to_vec();
        f.extend_from_slice(want); f.extend_from_slice(&[0u8; TAG]);
        let got = rolled.open(&f);
        println!("C2: zero-tag chosen plaintext on a counter-rolled reader -> {:?}", got.as_ref().map(|v| String::from_utf8_lossy(v).to_string()));
        assert_eq!(got.unwrap(), want);
        // the same on the writer side: plaintext leaves in the clear with a zero tag
        let mut ws = a_s.save();
        ws[10..18].copy_from_slice(&1u64.to_le_bytes()); ws[18..26].copy_from_slice(&16u64.to_le_bytes());
        let mut w = SendPad::load(&ws).unwrap();
        let out = w.seal(b"secret").unwrap();
        println!("C2: rolled writer emits body {:?}, tag {:?}", String::from_utf8_lossy(&out[HEAD..HEAD + 6]), &out[HEAD + 6..]);
        assert_eq!(&out[HEAD..HEAD + 6], b"secret");
        assert!(out[HEAD + 6..].iter().all(|b| *b == 0));
    }

    /// C2b: load re-checks no invariant tying the state together: a send pad that says
    /// confirm_sent with next_i = 0, a receive pad confirmed with fails beyond the budget, a
    /// pad with no keys at all.
    #[test]
    fn c2b_load_accepts_inconsistent_states() {
        let ((a_s, _), _) = pair(54, 4096);
        let fresh = pads(77, Role::A, stream(54, 4096)).unwrap().0.save();
        let mut s = fresh.clone(); s[9] = 1; // confirm_sent, next_i = 0
        let mut w = SendPad::load(&s).unwrap();
        let m = w.seal(b"first").unwrap();
        assert_eq!(le(&m[10..18]), 0); // a SEALED message on slot 0, the slot the print is meant for
        let _ = a_s;
        let mut e = Vec::new(); e.extend_from_slice(&77u64.to_le_bytes()); e.push(0); e.push(1);
        e.extend_from_slice(&0u64.to_le_bytes()); e.extend_from_slice(&0u64.to_le_bytes()); e.extend_from_slice(&[0u8; TAG]);
        e.extend_from_slice(&0u64.to_le_bytes()); e.extend_from_slice(&0u64.to_le_bytes());
        assert!(SendPad::load(&e).is_ok());
        println!("C2b: load accepted confirm_sent at next_i 0 and an empty pad");
    }

    /// C3: a sender seals as soon as it has SENT its own print; it never learns whether the
    /// prints matched. After its own receiver is poisoned, the same end keeps sealing.
    #[test]
    fn c3_sealing_before_the_prints_match_and_after_poison() {
        let good = stream(55, 8192);
        let mut bad = good.clone(); bad[KEY + 300] ^= 1; // a tampered road: B's pad differs
        let (mut a, mut b) = (pads(77, Role::A, good).unwrap(), pads(77, Role::B, bad).unwrap());
        let _ca = a.0.confirm().unwrap();
        let sealed_unmatched = a.0.seal(b"secret before any match");
        assert!(sealed_unmatched.is_ok());
        let cb = b.0.confirm().unwrap();
        assert_eq!(a.1.open(&cb), Err(Refusal::Conflict)); // A's receiver is poisoned
        let after = a.0.seal(b"still sealing");
        println!("C3: A seals before match -> ok={}, after its receiver is poisoned -> ok={}", sealed_unmatched.is_ok(), after.is_ok());
        assert!(after.is_ok());
    }

    /// C4: the Joiner is poisoned by one injected share from anyone who can deliver a packet
    /// with the right (pad_id, index, n, len); the round is void; nothing limits repeats.
    #[test]
    fn c4_one_injected_share_voids_every_round() {
        for round in 0..100u64 {
            let sh = split(round, &stream(round, 64), &[stream(round + 1000, 64)]).unwrap();
            let mut j = Joiner::new(round, 2, 64).unwrap();
            let junk = Share { pad_id: round, index: 1, n: 2, bytes: vec![0u8; 64] };
            let _ = j.add(&junk);
            j.add(&sh[0]).unwrap();
            let _ = j.add(&sh[1]);
            assert_eq!(j.take(), Err(Refusal::Conflict));
        }
        println!("C4: 100 rounds, 100 voided by one 64-byte injected share each");
    }

    /// C4b: take() before ready consumes the joiner and wipes the shares already held.
    #[test]
    fn c4b_take_before_ready_destroys_the_shares() {
        let sh = split(7, &stream(7, 64), &[stream(8, 64)]).unwrap();
        let mut j = Joiner::new(7, 2, 64).unwrap();
        j.add(&sh[0]).unwrap();
        assert_eq!(j.take(), Err(Refusal::PadSpent)); // j is gone; share 0 must be fetched again
    }

    /// C5: split still hands out the secret when the caller's random strings repeat
    /// (first report a6, second report b3): accepted, by design, not refused.
    #[test]
    fn c5_repeated_random_still_gives_the_secret() {
        let secret = b"top secret value".to_vec();
        let r = stream(9, secret.len());
        let sh = split(1, &secret, &[r.clone(), r]).unwrap();
        assert_eq!(sh[2].bytes, secret);
        println!("C5: split(s, [r, r]) last share == secret: {}", sh[2].bytes == secret);
    }

    /// C6: the print's top 3 bits per 8 bytes are always zero, so the confirmation's ciphertext
    /// shows 6 mask bits in the clear (those mask bytes are never used again: harmless), and
    /// an outsider reads the kind byte of every message.
    #[test]
    fn c6_confirm_and_kind_in_the_clear() {
        let (mut a, b) = (pads(77, Role::A, stream(56, 4096)).unwrap(), pads(77, Role::B, stream(56, 4096)).unwrap());
        let c = a.0.confirm().unwrap();
        let mask = &b.1.mask; // same bytes as A's A-to-B mask
        assert_eq!(c[HEAD + 7] >> 5, mask[7] >> 5);
        assert_eq!(c[HEAD + 15] >> 5, mask[15] >> 5);
        assert_eq!(c[9], CONFIRM);
    }

    /// C7: pads that differ only in the print key (bytes 0..32, used for nothing else) are
    /// declared different; pads that differ only in the odd last byte are declared the same.
    #[test]
    fn c7_print_covers_too_much_and_too_little() {
        let good = stream(57, 4097);
        let mut k = good.clone(); k[3] ^= 1;
        let mut t = good.clone(); t[4096] ^= 1;
        let a = pads(77, Role::A, good).unwrap();
        let (bk, bt) = (pads(77, Role::B, k).unwrap(), pads(77, Role::B, t).unwrap());
        assert_ne!(a.0.print, bk.0.print);           // same working pad, false conflict
        assert_eq!(a.0.print, bt.0.print);           // different joined bytes, same print (unused byte)
        // a top-3-bit flip in a print-key word changes nothing at all
        let good = stream(58, 4096); let mut z = good.clone(); z[7] ^= 0xe0;
        assert_eq!(pads(77, Role::A, good).unwrap().0.print, pads(77, Role::A, z).unwrap().0.print);
    }

    /// C8: a poisoned or closed receive pad keeps every unspent pad byte in memory and in save().
    #[test]
    fn c8_closed_pad_is_not_wiped() {
        let good = stream(59, 4096); let mut bad = good.clone(); bad[KEY + 300] ^= 1;
        let (mut a, mut b) = (pads(77, Role::A, good).unwrap(), pads(77, Role::B, bad).unwrap());
        assert_eq!(b.1.open(&a.0.confirm().unwrap()), Err(Refusal::Conflict));
        assert!(b.1.keys.iter().any(|x| *x != 0) && b.1.mask.iter().any(|x| *x != 0));
    }
}
