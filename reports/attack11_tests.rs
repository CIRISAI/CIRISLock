// The eleventh review's tests, as the reviewer wrote them, appended to cirislock.rs version 11
// (history/cirislock_v11.rs). Both pass there: each shows what it names.

#[cfg(test)]
mod blind8_lock {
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
    #[test] // D1
    fn b8_a_stamp_tried_on_a_joiner_of_other_terms_is_not_always_counted() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(500, 8192);
        let mine = stream(501, 1200);
        let (sh, st) = a_s.split_round(&a_r, 2000, &mine, &[stream(502, 1200)]).unwrap();
        let other = split(2000, &stream(503, 1100), &[stream(504, 1100), stream(505, 1100)]).unwrap();
        let mut jo = Joiner::growth(2000, 3, 1100).unwrap(); for x in &other { jo.add(x.index, x).unwrap(); }
        assert_eq!(jo.take_stamped(&mut b_r, &st), Err(Refusal::Malformed));
        assert_eq!(b_r.fails(), 0); // not counted
        let mut jt = Joiner::growth(2000, 2, 1200).unwrap(); for x in &sh { jt.add(x.index, x).unwrap(); }
        assert_eq!(jt.take_stamped(&mut b_r, &st), Ok(mine));
    }
    #[test] // G2
    fn b8_a_stop_between_the_readers_save_and_storing_the_new_pad_loses_the_round() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(510, 8192);
        let mine = stream(511, 1056);
        let (sh, st) = a_s.split_round(&a_r, 2002, &mine, &[stream(512, 1056)]).unwrap();
        let mut jb = Joiner::growth(2002, 2, 1056).unwrap(); for x in &sh { jb.add(x.index, x).unwrap(); }
        let got = jb.take_stamped(&mut b_r, &st).unwrap();
        let saved = b_r.save();             // as README condition 3 orders, before acting
        drop(got); drop(jb);                // stop: the taken pad was not yet stored
        let mut b_r2 = RecvPad::load(&saved).unwrap();
        let mut again = Joiner::growth(2002, 2, 1056).unwrap(); for x in &sh { again.add(x.index, x).unwrap(); }
        assert_eq!(again.take_stamped(&mut b_r2, &st), Err(Refusal::Replayed));
        assert_eq!(again.take(), Err(Refusal::WrongTake));
    }
}
