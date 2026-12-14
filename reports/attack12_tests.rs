// The twelfth review's tests, as the reviewer wrote them, appended to cirislock.rs version 12
// (history/cirislock_v12.rs). All four pass there: each shows what it names.

#[cfg(test)]
mod blind9 {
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
    #[test]
    fn b9_a_poisoned_receiver_does_not_answer_conflict_to_every_later_call() {
        let good = stream(900, 4096);
        let mut bad = good.clone(); bad[3000] ^= 1;
        let (mut a, mut b) = (pads(78, Role::A, good).unwrap(), pads(78, Role::B, bad).unwrap());
        let _ = a.0.confirm().unwrap();
        assert_eq!(a.1.open(&b.0.confirm().unwrap()), Err(Refusal::Conflict));
        assert!(a.1.poisoned);
        let mut st = header(78, 1, STAMP, 5, 0, 3).to_vec(); st.extend_from_slice(&[0u8; TAG]);
        assert_eq!(a.1.check(b"abc", &st), Err(Refusal::Conflict));
        assert_eq!(a.1.open(&[0u8; 10]), Err(Refusal::Malformed));
        assert_eq!(a.1.check(b"abc", &st[..HEAD + TAG - 1]), Err(Refusal::Malformed));
        let mut wrong_kind = st.clone(); wrong_kind[9] = SEALED;
        assert_eq!(a.1.check(b"abc", &wrong_kind), Err(Refusal::Malformed));
        let mut j = Joiner::growth(1000, 2, 1056).unwrap();
        assert_eq!(j.take_stamped(&mut a.1, &st), Err(Refusal::Malformed));
        let mut jf = Joiner::new(1001, 2, 1056).unwrap();
        assert_eq!(jf.take_stamped(&mut a.1, &st), Err(Refusal::WrongTake));
        let mut jr = Joiner::growth(1001, 2, 1056).unwrap();
        let mut rs = header(78, 1, ROUND, 5, 0, (ROUND_HEAD + 2 * 1056) as u32).to_vec(); rs.extend_from_slice(&[0u8; TAG]);
        assert_eq!(jr.take_stamped(&mut a.1, &rs), Err(Refusal::Conflict));
    }
    #[test]
    fn b9_a_stored_round_pad_cut_twice_seals_two_messages_under_one_mask() {
        let ((mut a_s, a_r), (_b_s, mut b_r)) = pair(910, 8192);
        let fresh = stream(911, 2048);
        let stored_joined = fresh.clone();
        let (sh, st) = a_s.split_round(&a_r, 1000, &fresh, &[stream(912, 2048)]).unwrap();
        let mut jb = Joiner::growth(1000, 2, 2048).unwrap(); for x in &sh { jb.add(x.index, x).unwrap(); }
        let got = jb.take_stamped(&mut b_r, &st).unwrap();
        let (mut n_as, mut n_ar) = pads(1000, Role::A, fresh).unwrap();
        let (mut n_bs, mut n_br) = pads(1000, Role::B, got).unwrap();
        assert_eq!(n_br.open(&n_as.confirm().unwrap()), Ok(vec![]));
        assert_eq!(n_ar.open(&n_bs.confirm().unwrap()), Ok(vec![]));
        let m1 = b"PAY 0100 TO BOB, invoice 17".to_vec();
        let c1 = n_as.seal(&n_ar, &m1).unwrap();
        let _saved = (n_as.save(), n_ar.save());
        assert_eq!(n_br.open(&c1).unwrap(), m1);
        let (mut r_as, mut r_ar) = pads(1000, Role::A, stored_joined).unwrap();
        let _ = r_as.confirm().unwrap();
        assert_eq!(r_ar.open(&n_bs.confirm().unwrap()), Ok(vec![]));
        let m2 = b"meet at the north gate, 9pm".to_vec();
        let c2 = r_as.seal(&r_ar, &m2).unwrap();
        assert_eq!(&c1[..HEAD], &c2[..HEAD]);
        let x: Vec<u8> = c1[HEAD..HEAD + m1.len()].iter().zip(&c2[HEAD..]).map(|(p, q)| p ^ q).collect();
        let y: Vec<u8> = m1.iter().zip(&m2).map(|(p, q)| p ^ q).collect();
        assert_eq!(x, y);
    }
    #[test]
    fn b9_ends_that_number_roads_differently_need_not_refuse_every_share() {
        let sh = split(9, &stream(920, 64), &[stream(921, 64), stream(922, 64)]).unwrap();
        let b_road_of = |a_road: u16| match a_road { 0 => 1, 1 => 0, r => r };
        let mut j = Joiner::new(9, 3, 64).unwrap();
        let answers: Vec<_> = sh.iter().map(|s| j.add(b_road_of(s.index), s)).collect();
        assert_eq!(answers, vec![Err(Refusal::WrongRoad), Err(Refusal::WrongRoad), Ok(())]);
        assert!(!j.ready());
    }
    #[test]
    fn b9_a_confirmation_sent_again_loses_what_was_sealed_before_it() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(930, 8192);
        let m1 = a_s.seal(&a_r, b"sealed before the print was sent again").unwrap();
        let again = a_s.confirm().unwrap();
        assert_eq!(b_r.open(&again), Ok(vec![]));
        assert_eq!(b_r.open(&m1), Err(Refusal::Replayed));
    }
}
