#[cfg(test)]
mod blind6 {
    use super::*;
    fn stream(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed; (0..n).map(|_| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (x >> 33) as u8 }).collect()
    }
    fn confirmed(id: u64, rx: Role, ry: Role, seed: u64, bytes: usize) -> ((SendPad, RecvPad), (SendPad, RecvPad)) {
        let (mut x, mut y) = (pads(id, rx, stream(seed, bytes)).unwrap(), pads(id, ry, stream(seed, bytes)).unwrap());
        let (cx, cy) = (x.0.confirm().unwrap(), y.0.confirm().unwrap());
        assert_eq!(y.1.open(&cx), Ok(vec![])); assert_eq!(x.1.open(&cy), Ok(vec![]));
        (x, y)
    }
    #[test]
    fn blind6_two_rounds_one_name_when_two_pads_give_the_ends_opposite_roles() {
        let ((_x77s, mut x77r), (mut y77s, y77r)) = confirmed(77, Role::A, Role::B, 200, 8192);
        let ((mut x88s, x88r), (_y88s, mut y88r)) = confirmed(88, Role::B, Role::A, 201, 8192);
        let (py, px) = (stream(202, 1056), stream(203, 1056));
        let (sy, sty) = y77s.split_round(&y77r, 1001, &py, &[stream(204, 1056)]).unwrap();
        let (sx, stx) = x88s.split_round(&x88r, 1001, &px, &[stream(205, 1056)]).unwrap();
        let mut at_x = Joiner::growth(1001, 2, 1056).unwrap(); for s in &sy { at_x.add(s.index, s).unwrap(); }
        let mut at_y = Joiner::growth(1001, 2, 1056).unwrap(); for s in &sx { at_y.add(s.index, s).unwrap(); }
        assert_eq!(at_x.take_stamped(&mut x77r, &sty), Ok(py.clone()));
        assert_eq!(at_y.take_stamped(&mut y88r, &stx), Ok(px.clone()));
        assert_ne!(py, px);
        let x_has = (pads(1001, Role::A, py.clone()).unwrap(), pads(1001, Role::B, px.clone()).unwrap());
        let y_has = (pads(1001, Role::B, py).unwrap(), pads(1001, Role::A, px).unwrap());
        assert_eq!((x_has.0).0.pad_id, (x_has.1).0.pad_id);
        assert_eq!((y_has.0).0.pad_id, (y_has.1).0.pad_id);
    }
    #[test]
    fn blind6_a_round_may_take_the_name_of_a_pad_the_pair_still_holds() {
        let ((mut a_s, mut a_r), (mut b_s, mut b_r)) = confirmed(77, Role::A, Role::B, 210, 8192);
        let p1000 = stream(211, 4096);
        let (sh, st) = a_s.split_round(&a_r, 1000, &p1000, &[stream(212, 4096)]).unwrap();
        let mut jb = Joiner::growth(1000, 2, 4096).unwrap(); for s in &sh { jb.add(s.index, s).unwrap(); }
        let got = jb.take_stamped(&mut b_r, &st).unwrap();
        let (mut a2s, mut a2r) = pads(1000, Role::A, p1000).unwrap();
        let (mut b2s, mut b2r) = pads(1000, Role::B, got).unwrap();
        let (ca, cb) = (a2s.confirm().unwrap(), b2s.confirm().unwrap());
        assert_eq!(b2r.open(&ca), Ok(vec![])); assert_eq!(a2r.open(&cb), Ok(vec![]));
        let p77 = stream(213, 1056);
        let (sh, st) = b2s.split_round(&b2r, 77, &p77, &[stream(214, 1056)]).unwrap();
        let mut ja = Joiner::growth(77, 2, 1056).unwrap(); for s in &sh { ja.add(s.index, s).unwrap(); }
        let got = ja.take_stamped(&mut a2r, &st).unwrap();
        let (mut a3s, mut a3r) = pads(77, Role::A, got).unwrap();
        let (mut b3s, mut b3r) = pads(77, Role::B, p77).unwrap();
        let (ca, cb) = (a3s.confirm().unwrap(), b3s.confirm().unwrap());
        assert_eq!(b3r.open(&ca), Ok(vec![])); assert_eq!(a3r.open(&cb), Ok(vec![]));
        let m_old = b_s.seal(&b_r, b"under the first pad 77..").unwrap();
        let m_new = b3s.seal(&b3r, b"under the round named 77").unwrap();
        assert_eq!(&m_old[..HEAD], &m_new[..HEAD]);
        assert_eq!(a_r.open(&m_new), Err(Refusal::Forged));
        assert_eq!(a3r.open(&m_old), Err(Refusal::Forged));
        assert_eq!((a_r.fails(), a3r.fails()), (1, 1));
        assert_eq!(a_r.open(&m_old).unwrap(), b"under the first pad 77..");
        assert_eq!(a3r.open(&m_new).unwrap(), b"under the round named 77");
    }
    #[test]
    fn blind6_a_watcher_of_every_road_of_a_round_speaks_as_either_end_under_the_grown_pad() {
        let ((mut a_s, a_r), (_b_s, mut b_r)) = confirmed(77, Role::A, Role::B, 220, 8192);
        let fresh = stream(221, 2048);
        let (sh, st) = a_s.split_round(&a_r, 1000, &fresh, &[stream(222, 2048)]).unwrap();
        let mut w = Joiner::new(1000, 2, 2048).unwrap(); for s in &sh { w.add(s.index, s).unwrap(); }
        let watched = w.take().unwrap();
        let mut jb = Joiner::growth(1000, 2, 2048).unwrap(); for s in &sh { jb.add(s.index, s).unwrap(); }
        let got = jb.take_stamped(&mut b_r, &st).unwrap();
        let (mut b2s, mut b2r) = pads(1000, Role::B, got).unwrap();
        let (mut m_s, mut m_r) = pads(1000, Role::A, watched).unwrap();
        assert_eq!(b2r.open(&m_s.confirm().unwrap()), Ok(vec![]));
        assert_eq!(m_r.open(&b2s.confirm().unwrap()), Ok(vec![]));
        let forged = m_s.seal(&m_r, b"from A: pay the watcher").unwrap();
        assert_eq!(b2r.open(&forged).unwrap(), b"from A: pay the watcher");
        let to_a = b2s.seal(&b2r, b"for A only").unwrap();
        assert_eq!(m_r.open(&to_a).unwrap(), b"for A only");
    }
    fn mulp(a: u128, b: u128) -> u128 { red(a * b) }
    fn subp(a: u128, b: u128) -> u128 { red(a + P - b) }
    fn invp(a: u128) -> u128 { let (mut r, mut x, mut e) = (1u128, a, P - 2); while e > 0 { if e & 1 == 1 { r = mulp(r, x); } x = mulp(x, x); e >>= 1; } r }
    #[test]
    fn blind6_a_writer_that_saves_only_before_sealed_messages_gives_away_a_key_slot() {
        let ((mut a_s, a_r), (_, mut b_r)) = confirmed(77, Role::A, Role::B, 230, 8192);
        let stored = a_s.save();
        let d1 = b"public notice, version 1".to_vec();
        let d2 = b"public notice, version 2".to_vec();
        let st1 = a_s.stamp(&a_r, &d1).unwrap();
        let mut restarted = SendPad::load(&stored).unwrap();
        let st2 = restarted.stamp(&a_r, &d2).unwrap();
        assert_eq!(&st1[..HEAD], &st2[..HEAD]);
        let (x1, x2) = ([&st1[..HEAD], &d1[..]].concat(), [&st2[..HEAD], &d2[..]].concat());
        let last = (x1.len() - 1) / 7 * 7;
        let (b1, b2) = (le(&x1[last..]), le(&x2[last..]));
        let mut key = [0u8; KEY];
        for h in 0..2 {
            let t1 = le(&st1[HEAD + 8 * h..HEAD + 8 * h + 8]);
            let t2 = le(&st2[HEAD + 8 * h..HEAD + 8 * h + 8]);
            let r = mulp(subp(t1, t2), invp(subp(b1, b2)));
            let mut k0 = [0u8; KEY]; k0[16 * h..16 * h + 8].copy_from_slice(&(r as u64).to_le_bytes());
            let f = le(&tag(&k0, &x1)[8 * h..8 * h + 8]);
            let s = subp(t1, f);
            key[16 * h..16 * h + 8].copy_from_slice(&(r as u64).to_le_bytes());
            key[16 * h + 8..16 * h + 16].copy_from_slice(&(s as u64).to_le_bytes());
        }
        assert_eq!(&tag(&key, &x1)[..], &st1[HEAD..]);
        let d3 = b"public notice: device 4 is trusted".to_vec();
        let head = header(77, 0, STAMP, le(&st1[10..18]) as u64, le(&st1[18..26]) as u64, d3.len() as u32);
        let forged = [&head[..], &tag(&key, &[&head[..], &d3[..]].concat())[..]].concat();
        assert_eq!(b_r.check(&d3, &forged), Ok(()));
    }
    #[test]
    fn blind6_a_stamp_of_another_kind_is_counted_when_its_counter_is_out_of_range() {
        let ((mut a_s, a_r), (_, mut b_r)) = confirmed(77, Role::A, Role::B, 240, 8192);
        let (sh, st) = a_s.split_round(&a_r, 1000, &stream(241, 1056), &[stream(242, 1056)]).unwrap();
        let mut jb = Joiner::growth(1000, 2, 1056).unwrap(); jb.add(0, &sh[0]).unwrap();
        let mut plain = st.clone(); plain[9] = STAMP; plain[10..18].copy_from_slice(&(1u64 << 40).to_le_bytes());
        assert_eq!(jb.take_stamped(&mut b_r, &plain), Err(Refusal::Forged));
        assert_eq!(b_r.fails(), 1);
        let mut plain = st.clone(); plain[9] = STAMP; plain[18..26].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(jb.take_stamped(&mut b_r, &plain), Err(Refusal::Forged));
        assert_eq!(b_r.fails(), 2);
    }
    #[test]
    fn blind6_a_refused_try_leaves_the_end_open_for_the_next() {
        let good = stream(250, 8192);
        let half = (8192 - KEY) / 2;
        let mut bad = good.clone(); bad[KEY + half + 3] ^= 4;
        let (mut a, mut b) = (pads(77, Role::A, good).unwrap(), pads(77, Role::B, bad).unwrap());
        let cb = b.0.confirm().unwrap();
        for g in 0..5000u32 {
            let mut f = cb.clone(); f[HEAD] ^= (g & 0xff) as u8; f[HEAD + 1] ^= (g >> 8) as u8;
            assert_eq!(a.1.open(&f), Err(Refusal::Forged));
        }
        assert!(!a.1.confirmed() && !a.1.poisoned && a.1.fails() == 5000);
        let cb2 = b.0.confirm().unwrap();
        assert_eq!(a.1.open(&cb2), Err(Refusal::Conflict));
    }
    fn reseal6(st: &mut Vec<u8>, fixed: usize) { let n = st.len() - TAG; let c = state_check(&st[fixed - TAG..fixed].to_vec(), &st[..n]); st[n..].copy_from_slice(&c); }
    #[test]
    fn blind6_a_reader_whose_key_counter_lags_still_opens_what_comes_next() {
        let ((mut a_s, a_r), (_, mut b_r)) = confirmed(77, Role::A, Role::B, 260, 8192);
        for m in [&b"one"[..], b"two", b"three"] { let x = a_s.seal(&a_r, m).unwrap(); b_r.open(&x).unwrap(); }
        let mut st = b_r.save();
        let rec = le(&b_r.keys[2 * KEY - 8..2 * KEY]) as u64;
        st[10..18].copy_from_slice(&2u64.to_le_bytes()); st[18..26].copy_from_slice(&rec.to_le_bytes());
        reseal6(&mut st, 30 + TAG);
        let mut lagging = RecvPad::load(&st).unwrap();
        assert_eq!(lagging.next_i, 2);
        assert!(spent(&lagging.keys[2 * KEY..3 * KEY]) && spent(&lagging.keys[3 * KEY..4 * KEY]));
        assert_eq!(lagging.open(&a_s.seal(&a_r, b"four").unwrap()).unwrap(), b"four");
    }
}
