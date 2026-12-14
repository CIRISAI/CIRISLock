
#[cfg(test)]
mod blind3 {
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
    const S_FIXED: usize = 26 + TAG;
    const R_FIXED: usize = 30 + TAG;

    /// B1a: a writer who CANNOT read the stored states overwrites the print field (at a fixed,
    /// public offset) with zeros and the check with zeros. The check is then the tag under
    /// r = 0, s = 0, which is 0 for every body, so both states load. The attacker also zeroes
    /// the next mask range (its place is public: lengths and counters). The end then seals its
    /// next message in the clear, and the FAR end, whose pad is untouched, accepts it.
    #[test]
    fn b1_blind_writer_zero_print_makes_any_state_load() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(91, 8192);
        let m = a_s.seal(&a_r, b"before").unwrap(); assert_eq!(b_r.open(&m).unwrap(), b"before");
        let (mut ss, mut rs) = (a_s.save(), a_r.save());
        // blind edits: positions from the public layout only; no byte of either state is read
        let zero_print_and_check = |st: &mut Vec<u8>, fixed: usize| {
            for b in st[fixed - TAG..fixed].iter_mut() { *b = 0; }
            let n = st.len(); for b in st[n - TAG..].iter_mut() { *b = 0; }
        };
        zero_print_and_check(&mut ss, S_FIXED);
        zero_print_and_check(&mut rs, R_FIXED);
        // next mask range of the writer: S_FIXED + 8 + keys + 8 + next_mask, keys = slots*32,
        // all public (pad length, counter 2 slots used, mask counter 16 + 6 = 22 in headers)
        let slots = ((8192 - KEY) / 2) / SLOT_EVERY;
        let mask_at = S_FIXED + 8 + slots * KEY + 8 + 22;
        for b in ss[mask_at..mask_at + 64].iter_mut() { *b = 0; }
        // and, on the reader, reset the failure count (public offset 26..30) for free guesses
        rs[26..30].copy_from_slice(&0u32.to_le_bytes());
        let s2 = SendPad::load(&ss).expect("blindly altered writer state loads");
        let r2 = RecvPad::load(&rs).expect("blindly altered reader state loads");
        let mut s2 = s2;
        let out = s2.seal(&r2, b"attack at dawn, the secret plan").unwrap();
        assert_eq!(&out[HEAD..HEAD + 31], b"attack at dawn, the secret plan"); // in the clear
        // the far end refuses it (its mask is real), but the plaintext has already left in the clear
        assert_eq!(b_r.open(&out), Err(Refusal::Forged));
    }

    /// B1b: a writer who cannot read the states replaces them wholesale with states of a pad
    /// of its own (made with this file's public API, given the victim's pad id). They load;
    /// the victim seals under the attacker's pad, which the attacker opens.
    #[test]
    fn b1_blind_writer_replaces_whole_state() {
        let ((_victim_s, _victim_r), _) = pair(92, 8192);
        // attacker's own pair, same pad id 77, the victim's role A
        let ((evil_s, evil_r), (_evil_bs, mut evil_br)) = pair(4242, 8192);
        let (ss, rs) = (evil_s.save(), evil_r.save());
        drop((evil_s, evil_r));
        let mut vs = SendPad::load(&ss).unwrap(); let vr = RecvPad::load(&rs).unwrap();
        let out = vs.seal(&vr, b"victim secret").unwrap();
        assert_eq!(evil_br.open(&out).unwrap(), b"victim secret");
    }

    /// B2: an ordinary stamp and a growth round's stamp are the same kind over the same key
    /// slots. If the sender stamps public data whose bytes have the shape of round_bytes for
    /// the round the receiver is running (pad id, n, length, shares), an attacker who supplied
    /// that data and puts its shares on every road makes the receiver take a pad the attacker
    /// knows, through take_stamped, under a stamp that checks.
    #[test]
    fn b2_ordinary_stamp_admits_a_growth_round() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(93, 8192);
        // the attacker writes a "public document" that parses as a round for pad 500, n 2, len 1056
        let (n, len) = (2u16, MIN_PAD);
        let evil_new = stream(1000, len);
        let sh = split(500, &evil_new, &[stream(1001, len)]).unwrap();
        let mut doc = Vec::new();
        doc.extend_from_slice(&500u64.to_le_bytes()); doc.extend_from_slice(&n.to_le_bytes());
        doc.extend_from_slice(&(len as u64).to_le_bytes());
        for s in &sh { doc.extend_from_slice(&s.bytes); }
        // A stamps it as ordinary public data, proving its origin
        let st = a_s.stamp(&a_r, &doc).unwrap();
        // the attacker intercepts the stamp and fills B's round with its own shares
        let mut jb = Joiner::new(500, n, len).unwrap();
        for s in &sh { jb.add(s).unwrap(); }
        let taken = jb.take_stamped(&mut b_r, &st).expect("stamp checks");
        assert_eq!(taken, evil_new); // B's new pad is the attacker's
        // attacker confirms with B's print and B then seals to it
        let mut b_new = pads(500, Role::B, taken).unwrap();
        let mut m = pads(500, Role::A, evil_new.clone()).unwrap();
        assert_eq!(b_new.1.open(&m.0.confirm().unwrap()), Ok(vec![]));
        assert_eq!(m.1.open(&b_new.0.confirm().unwrap()), Ok(vec![]));
        let secret = b_new.0.seal(&b_new.1, b"for A only").unwrap();
        assert_eq!(m.1.open(&secret).unwrap(), b"for A only");
    }

    /// G1: a growth round's stamp is lost if the receiver opens any later message before every
    /// share has arrived: the stamp's counter is then behind and is refused as Replayed.
    #[test]
    fn g1_a_later_message_kills_a_pending_round() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(94, 8192);
        let len = 1100;
        let sh = split(501, &stream(1, len), &[stream(2, len)]).unwrap();
        let mut ja = Joiner::new(501, 2, len).unwrap(); for s in &sh { ja.add(s).unwrap(); }
        let st = a_s.stamp(&a_r, &ja.round_bytes().unwrap()).unwrap();
        let later = a_s.seal(&a_r, b"later").unwrap();
        let mut jb = Joiner::new(501, 2, len).unwrap(); jb.add(&sh[0]).unwrap();
        assert_eq!(b_r.open(&later).unwrap(), b"later"); // arrives while share 1 is still on its road
        jb.add(&sh[1]).unwrap();
        assert_eq!(jb.take_stamped(&mut b_r, &st), Err(Refusal::Replayed));
    }

    /// G2: nothing stops a growth round's joiner being taken with plain `take`, without its stamp.
    #[test]
    fn g2_take_bypasses_the_stamp() {
        let len = 1100;
        let sh = split(502, &stream(5, len), &[stream(6, len)]).unwrap();
        let mut j = Joiner::new(502, 2, len).unwrap(); for s in &sh { j.add(s).unwrap(); }
        assert!(j.take().is_ok());
    }

    /// Two ends that took one role DO use the same pad bytes: both confirm() under A-to-B slot
    /// 0 and mask 0..16 (confirm is not gated). Harmless here only because the bytes encrypted
    /// are equal (same print), so the two ciphertexts are identical.
    #[test]
    fn d_same_role_confirm_reuses_slot() {
        let (mut a, mut b) = (pads(77, Role::A, stream(95, 4096)).unwrap(), pads(77, Role::A, stream(95, 4096)).unwrap());
        let (ca, cb) = (a.0.confirm().unwrap(), b.0.confirm().unwrap());
        assert_eq!(&ca[10..26], &cb[10..26]); // same counter, same mask offset
        assert_eq!(ca, cb);
    }

    /// B1c: the same blind edit resets a reader's failure count (and works with 0xFF, erased
    /// flash, in the print field: word61 of all-ones is 0 too).
    #[test]
    fn b1_blind_writer_resets_failure_count() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(96, 8192);
        let g = a_s.seal(&a_r, b"hello").unwrap(); let n = g.len();
        for k in 1..=5u8 { let mut f = g.clone(); f[n - 1] ^= k; assert_eq!(b_r.open(&f), Err(Refusal::Forged)); }
        assert_eq!(b_r.fails(), 5);
        let mut st = b_r.save();
        for b in st[R_FIXED - TAG..R_FIXED].iter_mut() { *b = 0xff; }
        let l = st.len(); for b in st[l - TAG..].iter_mut() { *b = 0; }
        st[26..30].copy_from_slice(&0u32.to_le_bytes());
        let r = RecvPad::load(&st).expect("loads");
        assert_eq!(r.fails(), 0);
        assert_eq!(state_check(&[0xffu8; 16], b"any body at all"), [0u8; TAG]);
    }

    /// G3: when this end's receiver is poisoned (prints differ), the receiver's half is wiped,
    /// but this end's SENDER keeps its half for good: it can never seal again, yet every save
    /// still writes that pad to storage.
    #[test]
    fn g3_sender_keeps_its_half_after_own_receiver_is_poisoned() {
        let good = stream(97, 4096); let mut bad = good.clone(); bad[3000] ^= 1;
        let (mut a, mut b) = (pads(77, Role::A, good).unwrap(), pads(77, Role::B, bad).unwrap());
        assert_eq!(a.1.open(&b.0.confirm().unwrap()), Err(Refusal::Conflict));
        let _ = a.0.confirm();
        assert_eq!(a.0.seal(&a.1, b"x"), Err(Refusal::Conflict));
        assert!(!all_zero(&a.0.keys[KEY..]) && !all_zero(&a.0.mask[16..]));
        assert!(SendPad::load(&a.0.save()).is_ok());
    }

    /// Numbers.
    #[test]
    fn numbers() {
        let b = (HEAD + MAX_LEN + 6) / 7; assert_eq!(b, 149_801);
        let per = ((b + 3) as f64 / ((1u64 << 61) - 1) as f64).powi(2);
        assert!(per.log2() < -87.0 && (per * MAX_FAILS as f64).log2() < -71.0);
        for n in [1usize << 20, 1 << 30] { let bl = (n - 32 + 15) / 16; let pr = (bl + 7) as f64 / 2f64.powi(128); println!("{n} {}", pr.log2()); }
        assert_eq!(MIN_PAD, 1056);
        assert_eq!((HEAD + TAG) * MAX_FAILS as usize, 3_014_656);
    }
}
