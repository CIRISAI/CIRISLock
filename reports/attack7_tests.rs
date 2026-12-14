
#[cfg(test)]
mod blind4 {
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

    /// O1. A growth round says who the far end is only at the CHECKING end. At the stamping end
    /// `stamp_round` hands over whatever the joiner holds, with no check: if the stamping end did
    /// not split the round itself (B made the shares and sent them to A by roads), an injector who
    /// reads no road and is first on every road to A becomes A's far end on the new pad, exactly
    /// the condition-5 attack the page says a growth round is free of.
    #[test]
    fn o1_growth_round_stamper_takes_the_injectors_pad() {
        let ((mut a_s, a_r), (_b_s, mut b_r)) = pair(201, 8192);
        // B makes the round and sends the shares to A over two roads.
        let truth = stream(202, 2048);
        let true_sh = split(900, &truth, &[stream(203, 2048)]).unwrap();
        // The injector reads no road; it puts shares of its own on both roads to A, first.
        let theirs = stream(204, 2048);
        let inj_sh = split(900, &theirs, &[stream(205, 2048)]).unwrap();
        let mut ja = Joiner::growth(900, 2, 2048).unwrap();
        for s in &inj_sh { ja.add(s).unwrap(); }
        let (st, a_new) = a_s.stamp_round(&a_r, &mut ja).unwrap();
        assert_eq!(a_new, theirs);                     // A now holds the injector's pad
        for s in &true_sh { assert_eq!(ja.add(s), Err(Refusal::Conflict)); } // the true shares come too late
        // B's joiner holds B's own shares: the stamp fails there and is counted as a forgery
        let mut jb = Joiner::growth(900, 2, 2048).unwrap(); for s in &true_sh { jb.add(s).unwrap(); }
        assert_eq!(jb.take_stamped(&mut b_r, &st), Err(Refusal::Forged));
        assert_eq!(b_r.fails(), 1);
        // A goes on with the new pad as role A; the injector plays B with the pad it made.
        let (mut an_s, mut an_r) = pads(900, Role::A, a_new).unwrap();
        let (mut in_s, mut in_r) = pads(900, Role::B, theirs.clone()).unwrap();
        assert_eq!(in_r.open(&an_s.confirm().unwrap()), Ok(vec![]));
        assert_eq!(an_r.open(&in_s.confirm().unwrap()), Ok(vec![]));
        let secret = an_s.seal(&an_r, b"for B only, under the grown pad").unwrap();
        assert_eq!(in_r.open(&secret).unwrap(), b"for B only, under the grown pad");
    }

    /// O1 (second sentence). A round's stamp IS made over bytes of the caller's choosing: the
    /// caller chooses every share byte through `Joiner::add`. Any document of round shape
    /// (8-byte id | 2-byte n | 8-byte len | n*len bytes) gets a ROUND stamp that `take_stamped`
    /// accepts at the far end, whoever wrote it.
    #[test]
    fn o1_a_round_stamp_over_bytes_of_the_callers_choosing() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(211, 8192);
        let doc = b"any text an outsider likes, cut into two equal halves!".to_vec();
        assert_eq!(doc.len() % 2, 0);
        let h = doc.len() / 2;
        let mk = |i: u16, b: &[u8]| Share { pad_id: 42, index: i, n: 2, bytes: b.to_vec() };
        let mut ja = Joiner::growth(42, 2, h).unwrap(); ja.add(&mk(0, &doc[..h])).unwrap(); ja.add(&mk(1, &doc[h..])).unwrap();
        let rb = ja.round_bytes().unwrap();
        assert_eq!(&rb[ROUND_HEAD..], &doc[..]);   // the stamped bytes are the caller's document
        let (st, _) = a_s.stamp_round(&a_r, &mut ja).unwrap();
        assert_eq!(st[9], ROUND);
        let mut jb = Joiner::growth(42, 2, h).unwrap(); jb.add(&mk(0, &doc[..h])).unwrap(); jb.add(&mk(1, &doc[h..])).unwrap();
        assert!(jb.take_stamped(&mut b_r, &st).is_ok());
    }

    /// O2. The print argument at the head of cirislock.rs gives the changer "every byte of the pad
    /// but K and W, and p too" and lets it add ANY c to the sealed print. With the mask bytes it was
    /// given, it reads the FAR end's print out of the far end's own sealed confirmation and names
    /// c = p_far - p. The far end then compares p_far with p + c and confirms with probability 1.
    /// So the argument as written proves nothing; it holds only because the confirmations' masks
    /// are unseen, i.e. it DOES rest on the mask of the message that carries the print.
    #[test]
    fn o2_the_print_argument_as_written_gives_the_changer_the_far_print() {
        let near = stream(221, 4096);
        let mut far = near.clone(); far[3000] ^= 1; // a difference (k, w, E) = (0, 0, E), E != 0
        let (mut n_end, mut f_end) = (pads(77, Role::A, near).unwrap(), pads(77, Role::B, far).unwrap());
        let p_near = n_end.0.print;
        // the far end's confirmation travels B -> A under the B-to-A mask
        let fc = f_end.0.confirm().unwrap();
        // "every byte of the pad but K and W": the changer has the B-to-A mask (A's copy; E is
        // elsewhere, so it is the far end's too)
        let mask = &n_end.1.mask[..TAG];
        let p_far: Vec<u8> = fc[HEAD..HEAD + TAG].iter().zip(mask).map(|(c, m)| c ^ m).collect();
        assert_eq!(&p_far[..], &f_end.1.print[..]);
        let c: Vec<u8> = p_near.iter().zip(&p_far).map(|(x, y)| x ^ y).collect();
        // the far end compares its own print with p + c: equal, every time
        let seen: Vec<u8> = p_near.iter().zip(&c).map(|(x, y)| x ^ y).collect();
        assert_eq!(&seen[..], &f_end.1.print[..]);
        assert_ne!(p_near, f_end.1.print); // and yet the pads differ
        let _ = (&mut n_end, &mut f_end);
    }

    /// G2. `open` returns the same thing for a re-sent confirmation and for an empty sealed
    /// message: the layer above cannot tell what the writer sent.
    #[test]
    fn g2_a_confirmation_and_an_empty_message_open_alike() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(231, 8192);
        let again = a_s.confirm().unwrap();
        let empty = a_s.seal(&a_r, b"").unwrap();
        assert_eq!(b_r.open(&again), Ok(vec![]));
        assert_eq!(b_r.open(&empty), Ok(vec![]));
    }

    /// D1. Refusal::Closed is documented as "too many forged messages were received", but a
    /// sender closed by `close()` returns it with no forgery anywhere; `pads` refuses a joined pad
    /// of a valid length as Malformed when its print would key no check.
    #[test]
    fn d1_closed_without_any_forgery() {
        let ((mut a_s, a_r), _) = pair(241, 8192);
        a_s.close();
        assert_eq!(a_s.seal(&a_r, b"x"), Err(Refusal::Closed));
        assert_eq!(a_r.fails(), 0);
    }

    /// What held: hostile fuzz of take_stamped / check / open with kinds relabelled, and the
    /// failure budget reached through take_stamped alone.
    #[test]
    fn held_kind_relabels_and_round_fuzz() {
        let ((mut a_s, a_r), (_, b_r0)) = pair(251, 16384);
        let sh = split(5, &stream(252, 1056), &[stream(253, 1056)]).unwrap();
        let mut ja = Joiner::growth(5, 2, 1056).unwrap(); for x in &sh { ja.add(x).unwrap(); }
        let (st, _) = a_s.stamp_round(&a_r, &mut ja).unwrap();
        let ord = a_s.stamp(&a_r, b"public").unwrap();
        let sealed = a_s.seal(&a_r, b"sixteen bytes!!!").unwrap();
        let conf = a_s.confirm().unwrap();
        for kind in 0..=255u8 {
            for m in [&st, &ord, &sealed, &conf] {
                let mut r = RecvPad::load(&b_r0.save()).unwrap();
                let mut x = m.clone(); x[9] = kind;
                if x[9] != m[9] {
                    assert!(r.open(&x).is_err());
                    assert!(r.check(b"public", &x).is_err());
                    let mut jb = Joiner::growth(5, 2, 1056).unwrap(); for y in &sh { jb.add(y).unwrap(); }
                    assert!(jb.take_stamped(&mut r, &x).is_err());
                    assert!(jb.ready());
                }
            }
        }
        // random stamps at take_stamped, every byte position of the genuine one flipped
        for bit in 0..(HEAD + TAG) * 8 {
            let mut r = RecvPad::load(&b_r0.save()).unwrap();
            let mut x = st.clone(); x[bit / 8] ^= 1 << (bit % 8);
            let mut jb = Joiner::growth(5, 2, 1056).unwrap(); for y in &sh { jb.add(y).unwrap(); }
            assert!(jb.take_stamped(&mut r, &x).is_err(), "bit {bit}");
            assert_eq!(jb.take_stamped(&mut r, &st).map(|v| v.len()), Ok(1056));
        }
        // the budget through take_stamped alone
        let mut r = RecvPad::load(&b_r0.save()).unwrap();
        let mut jb = Joiner::growth(5, 2, 1056).unwrap(); for y in &sh { jb.add(y).unwrap(); }
        for g in 0..MAX_FAILS { let mut x = st.clone(); for (j, b) in (g + 1).to_le_bytes().iter().enumerate() { x[HEAD + j] ^= b; } assert_eq!(jb.take_stamped(&mut r, &x), Err(Refusal::Forged)); }
        assert_eq!(jb.take_stamped(&mut r, &st), Err(Refusal::Closed));
        assert!(all_zero(&r.keys) && all_zero(&r.mask));
    }

    /// What held: a writer-free torn state never loads across random cut points of two saves of
    /// both halves, and a reader at every lag after a skipped message saves and reloads.
    #[test]
    fn held_torn_states_random_cuts() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(261, 8192);
        let (s1, r1) = (a_s.save(), b_r.save());
        let x = a_s.seal(&a_r, &stream(262, 300)).unwrap(); b_r.open(&x).unwrap();
        let st = a_s.stamp(&a_r, b"p").unwrap(); b_r.check(b"p", &st).unwrap();
        let (s2, r2) = (a_s.save(), b_r.save());
        let mut seed = 7u64;
        for _ in 0..3000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let cut = (seed >> 20) as usize % s1.len();
            for (a, b) in [(&s1, &s2), (&s2, &s1)] {
                let t: Vec<u8> = [&a[..cut], &b[cut..]].concat();
                if t != *a && t != *b { assert!(SendPad::load(&t).is_err(), "s cut {cut}"); }
            }
            let cut = (seed >> 20) as usize % r1.len();
            for (a, b) in [(&r1, &r2), (&r2, &r1)] {
                let t: Vec<u8> = [&a[..cut], &b[cut..]].concat();
                if t != *a && t != *b { assert!(RecvPad::load(&t).is_err(), "r cut {cut}"); }
            }
        }
    }
}
