// The fourth review's tests, as written against version 4 (history/cirislock_v4.rs).
// To run them: paste them inside `mod tests` of that file, before its last brace.
// Each asserts that the weakness it shows is PRESENT in version 4.

    #[test]
    fn r4_mask_counter_lag_seals_in_the_clear() {
        let ((mut a_s, _), (_, mut b_r)) = pair(51, 8192);
        let x = a_s.seal(b"first message, 32 bytes long....").unwrap(); b_r.open(&x).unwrap();
        // only the MASK counter lags (torn write / corrupted field); key counter is right
        let mut st = a_s.save(); st[18..26].copy_from_slice(&16u64.to_le_bytes());
        let mut lag = SendPad::load(&st).expect("loads");
        let secret = b"ATTACK AT DAWN";
        let c = lag.seal(secret).unwrap();
        println!("ciphertext body = {:?}", std::str::from_utf8(&c[HEAD..HEAD + secret.len()]));
        assert_eq!(&c[HEAD..HEAD + secret.len()], secret); // plaintext on the wire
        // the honest receiver refuses it (mo < next_mask) but the secret has already left
        assert_eq!(b_r.open(&c), Err(Refusal::Forged));
    }

    #[test]
    fn r4_receiver_at_max_fails_keeps_pad_until_next_message() {
        let ((mut a_s, _), (_, mut b_r)) = pair(25, 4096);
        let genuine = a_s.seal(b"hello").unwrap();
        let n = genuine.len();
        for g in 0..MAX_FAILS {
            let mut f = genuine.clone();
            for (j, x) in (g + 1).to_le_bytes().iter().enumerate() { f[n - TAG + j] ^= x; }
            assert_eq!(b_r.open(&f), Err(Refusal::Forged));
        }
        assert_eq!(b_r.fails(), MAX_FAILS);
        println!("closed receiver keys all zero? {}  mask all zero? {}", all_zero(&b_r.keys), all_zero(&b_r.mask));
        assert!(!all_zero(&b_r.keys) && !all_zero(&b_r.mask));
        let st = b_r.save();
        let reloaded = RecvPad::load(&st).unwrap();
        assert!(!all_zero(&reloaded.mask)); // the stored state of a closed receiver holds the whole pad
    }

    #[test]
    fn r4_different_pads_same_print() {
        let good = stream(41, 8193); // odd: one trailing byte unused
        let mut bad = good.clone();
        bad[7] ^= 0xe0;               // three high bits of the print key's r1, ignored by word61
        bad[8192] ^= 0xff;            // the trailing byte
        assert_ne!(good, bad);
        let (mut a, mut b) = (pads(77, Role::A, good).unwrap(), pads(77, Role::B, bad).unwrap());
        assert_eq!(a.0.print, b.0.print);
        assert_eq!(b.1.open(&a.0.confirm().unwrap()), Ok(vec![]));
        assert_eq!(a.1.open(&b.0.confirm().unwrap()), Ok(vec![]));
    }

    #[test]
    fn r4_conflict_after_take_is_not_a_void() {
        let secret = stream(1, 64);
        let sh = split(9, &secret, &[stream(2, 64)]).unwrap();
        let mut evil = sh[0].clone(); evil.bytes[0] ^= 1;
        // order 1: evil before genuine -> void
        let mut j = Joiner::new(9, 2, 64).unwrap();
        j.add(&evil).unwrap(); let _ = j.add(&sh[0]); let _ = j.add(&sh[1]);
        assert_eq!(j.take(), Err(Refusal::Conflict));
        // order 2: genuine shares, take, then evil -> a pad
        let mut j = Joiner::new(9, 2, 64).unwrap();
        j.add(&sh[0]).unwrap(); j.add(&sh[1]).unwrap();
        assert_eq!(j.take(), Ok(secret.clone()));
        let _ = j.add(&evil);
        // order 3: evil first at a place, genuine arrives after take -> a DIFFERENT pad
        let mut j = Joiner::new(9, 2, 64).unwrap();
        j.add(&evil).unwrap(); j.add(&sh[1]).unwrap();
        let p3 = j.take().unwrap();
        assert_ne!(p3, secret);
    }

    fn xs(seed: &mut u64) -> u64 { *seed ^= *seed << 13; *seed ^= *seed >> 7; *seed ^= *seed << 17; *seed }

    #[test]
    fn r4_fuzz_no_panic() {
        let ((mut a_s, _), (_, b_r0)) = pair(61, 4096);
        let gen = a_s.seal(b"some text here").unwrap();
        let st = b_r0.save(); let sst = a_s.save();
        let mut seed = 0x1234_5678_9abc_def1u64;
        for it in 0..200000 {
            let mut r = RecvPad::load(&st).unwrap();
            let mut m = if it % 2 == 0 { gen.clone() } else { stream(xs(&mut seed), (xs(&mut seed) % 120) as usize) };
            let k = (xs(&mut seed) % 6) as usize;
            for _ in 0..k { if !m.is_empty() { let p = (xs(&mut seed) as usize) % m.len(); m[p] = xs(&mut seed) as u8; } }
            if m.len() >= 10 && it % 3 == 0 { m[8] = 0; m[0..8].copy_from_slice(&77u64.to_le_bytes()); }
            let _ = r.open(&m);
            let _ = r.check(&m[..m.len().min(20)], &m);
            // state fuzz
            let mut s2 = if it % 2 == 0 { st.clone() } else { sst.clone() };
            for _ in 0..k { let p = (xs(&mut seed) as usize) % s2.len(); s2[p] = xs(&mut seed) as u8; }
            if it % 5 == 0 { let l = (xs(&mut seed) as usize) % s2.len(); s2.truncate(l); }
            let _ = RecvPad::load(&s2); let _ = SendPad::load(&s2);
            let mut j = Joiner::new(9, (xs(&mut seed) % 4) as u16 + 2, 8).unwrap();
            let sh = Share { pad_id: 9, index: xs(&mut seed) as u16 % 7, n: xs(&mut seed) as u16 % 7, bytes: stream(it, (xs(&mut seed) % 10) as usize) };
            let _ = j.add(&sh); let _ = j.round_bytes(); let _ = j.take();
        }
    }
