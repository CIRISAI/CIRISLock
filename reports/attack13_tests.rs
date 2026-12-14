// The thirteenth review's tests, as the reviewer wrote them, appended to cirislock.rs version 13
// (history/cirislock_v13.rs). All four pass there: each shows what it names.

#[cfg(test)]
mod blind10 {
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
    /// A round 1000 made by A under pad 77, every road of it watched by W; A and B cut and
    /// confirm it. Returns A's and B's halves of pad 1000 and W's copy of A's halves.
    fn watched_round(seed: u64) -> ((SendPad, RecvPad), (SendPad, RecvPad), (SendPad, RecvPad)) {
        let ((mut a_s, a_r), (_b_s, mut b_r)) = pair(seed, 8192);
        let p1 = stream(seed + 1, 4096);
        let (sh1, st1) = a_s.split_round(&a_r, 1000, &p1, &[stream(seed + 2, 4096)]).unwrap();
        let mut w = Joiner::new(1000, 2, 4096).unwrap();             // W reads both roads
        for s in &sh1 { w.add(s.index, s).unwrap(); }
        let w_p1 = w.take().unwrap();
        let mut jb = Joiner::growth(1000, 2, 4096).unwrap();
        for s in &sh1 { jb.add(s.index, s).unwrap(); }
        let b_p1 = jb.take_stamped(&mut b_r, &st1).unwrap();
        let (mut a1s, mut a1r) = pads(1000, Role::A, p1).unwrap();
        let (mut b1s, mut b1r) = pads(1000, Role::B, b_p1).unwrap();
        let (ca, cb) = (a1s.confirm().unwrap(), b1s.confirm().unwrap());
        assert_eq!(b1r.open(&ca), Ok(vec![])); assert_eq!(a1r.open(&cb), Ok(vec![]));
        let (mut ws, mut wr) = pads(1000, Role::A, w_p1).unwrap();
        assert_eq!(ws.confirm().unwrap(), ca);                       // the bytes A sent
        assert_eq!(wr.open(&cb), Ok(vec![]));                        // B's print, read on a road
        ((a1s, a1r), (b1s, b1r), (ws, wr))
    }

    #[test]
    fn blind10_a_holder_of_the_stamping_pad_fills_every_road_of_a_later_round() {
        let ((_a1s, _a1r), (mut b1s, mut b1r), (mut ws, wr)) = watched_round(4000);
        let w_pad = stream(4010, 2048);
        let (sh2, st2) = ws.split_round(&wr, 1002, &w_pad, &[stream(4011, 2048)]).unwrap();
        let mut jb2 = Joiner::growth(1002, 2, 2048).unwrap();
        for s in &sh2 { jb2.add(s.index, s).unwrap(); }               // W's shares, first on each road
        let b_p2 = jb2.take_stamped(&mut b1r, &st2).unwrap();         // the stamp checks
        assert_eq!(b_p2, w_pad);                                      // B holds the pad W drew
        let (mut b2s, mut b2r) = pads(1002, Role::B, b_p2).unwrap();
        let (mut m2s, mut m2r) = pads(1002, Role::A, w_pad).unwrap();
        assert_eq!(b2r.open(&m2s.confirm().unwrap()), Ok(vec![]));
        assert_eq!(m2r.open(&b2s.confirm().unwrap()), Ok(vec![]));
        let to_a = b2s.seal(&b2r, b"for A only, under the round of 1002").unwrap();
        assert_eq!(m2r.open(&to_a).unwrap(), b"for A only, under the round of 1002");
        let _ = &mut b1s;
    }

    #[test]
    fn blind10_a_stamp_under_a_held_pad_tells_which_pad_a_round_made() {
        let ((mut a1s, a1r), (_b1s, mut b1r), (ws, _wr)) = watched_round(5000);
        let len = 2048;
        let truth = stream(5010, len);
        let (sh2, st2) = a1s.split_round(&a1r, 1002, &truth, &[stream(5011, len)]).unwrap();
        let seen0 = sh2[0].bytes.clone();
        let i = le(&st2[10..18]) as usize;
        let slot = ws.keys[i * KEY..(i + 1) * KEY].to_vec();
        let fits = |cand: &[u8]| -> bool {
            let other: Vec<u8> = cand.iter().zip(&seen0).map(|(x, y)| x ^ y).collect();
            let rb = round_bytes_of(1002, 2, len, [seen0.as_slice(), other.as_slice()].into_iter());
            tag(&slot, &[&st2[..HEAD], &rb[..]].concat()) == st2[HEAD..]
        };
        let decoy = stream(5012, len);
        assert!(fits(&truth));
        assert!(!fits(&decoy));
        let mut wrong = truth.clone(); wrong[1500] ^= 1;
        assert!(!fits(&wrong));
        let mut jb = Joiner::growth(1002, 2, len).unwrap(); for s in &sh2 { jb.add(s.index, s).unwrap(); }
        assert_eq!(jb.take_stamped(&mut b1r, &st2), Ok(truth));
    }

    #[test]
    fn blind10_an_empty_seal_neither_closes_nor_answers_closed() {
        let good = stream(6000, 4096);
        let mut bad = good.clone(); bad[3000] ^= 1;
        let (mut a, mut b) = (pads(78, Role::A, good).unwrap(), pads(78, Role::B, bad).unwrap());
        let _ = a.0.confirm().unwrap();
        assert_eq!(a.1.open(&b.0.confirm().unwrap()), Err(Refusal::Conflict));
        assert_eq!(a.0.seal(&a.1, b""), Err(Refusal::Malformed));     // the next seal
        assert!(!a.0.closed() && !all_zero(&a.0.keys));               // not closed, not wiped
        assert!(a.0.confirm().is_ok());                               // and it still sends and spends
        assert_eq!(a.0.seal(&a.1, b"x"), Err(Refusal::Conflict));
        assert!(a.0.closed());
        assert_eq!(a.0.seal(&a.1, b""), Err(Refusal::Malformed));     // a later call, not Closed
        let ((mut c_s, mut c_r), (mut d_s, _)) = pair(6001, 4096);
        let g = d_s.confirm().unwrap(); let n = g.len();
        for k in 0..MAX_FAILS { let mut f = g.clone(); for (j, x) in (k + 1).to_le_bytes().iter().enumerate() { f[n - TAG + j] ^= x; } let _ = c_r.open(&f); }
        assert_eq!(c_s.seal(&c_r, b""), Err(Refusal::Malformed));
        assert!(!c_s.closed() && !all_zero(&c_s.keys));
        assert!(c_r.confirmed());                                     // a closed receiver still says confirmed
    }

    #[test]
    fn blind10_a_stored_state_binds_no_peer() {
        let with_p = pads(0, Role::A, stream(7000, 4096)).unwrap();
        let mut p_end = pads(0, Role::B, stream(7000, 4096)).unwrap();
        let (mut d_p_s, mut d_p_r) = with_p;
        let cp = d_p_s.confirm().unwrap(); assert_eq!(p_end.1.open(&cp), Ok(vec![]));
        assert_eq!(d_p_r.open(&p_end.0.confirm().unwrap()), Ok(vec![]));
        let stored_for_p = (d_p_s.save(), d_p_r.save());
        let (mut as_q_s, as_q_r) = (SendPad::load(&stored_for_p.0).unwrap(), RecvPad::load(&stored_for_p.1).unwrap());
        let to_q = as_q_s.seal(&as_q_r, b"for Q: the meeting is at nine").unwrap();
        assert_eq!(p_end.1.open(&to_q).unwrap(), b"for Q: the meeting is at nine");
        let to_p = d_p_s.seal(&d_p_r, b"for P: the invoice is paid ok").unwrap();
        assert_eq!(&to_q[..HEAD], &to_p[..HEAD]);
    }
}
