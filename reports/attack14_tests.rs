// The fourteenth review's tests, as the reviewer wrote them, appended to cirislock.rs version 14
// (history/cirislock_v14.rs). Both pass there: each shows what it names.

#[cfg(test)]
mod blind11_lock {
    use super::*;
    fn stream(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed; (0..n).map(|_| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (x >> 33) as u8 }).collect()
    }
    fn pair(id: u64, seed: u64, bytes: usize) -> ((SendPad, RecvPad), (SendPad, RecvPad)) {
        let (mut a, mut b) = (pads(id, Role::A, stream(seed, bytes)).unwrap(), pads(id, Role::B, stream(seed, bytes)).unwrap());
        let (ca, cb) = (a.0.confirm().unwrap(), b.0.confirm().unwrap());
        assert_eq!(b.1.open(&ca), Ok(vec![])); assert_eq!(a.1.open(&cb), Ok(vec![]));
        (a, b)
    }
    #[test]
    fn b1_the_check_after_load_does_not_tell_two_peers_apart() {
        let ((dp_s, dp_r), (_p_s, mut p_r)) = pair(0, 1, 4096);   // D with P, pad 0
        let ((dq_s, dq_r), (_q_s, mut q_r)) = pair(0, 2, 4096);   // D with Q, pad 0
        let stored_under_q = (dp_s.save(), dp_r.save());           // the store swapped
        let (mut s, r) = (SendPad::load(&stored_under_q.0).unwrap(), RecvPad::load(&stored_under_q.1).unwrap());
        assert_eq!((s.pad_id(), s.dir(), r.pad_id(), r.dir()), (dq_s.pad_id(), dq_s.dir(), dq_r.pad_id(), dq_r.dir()));
        let for_q = s.seal(&r, b"for Q only").unwrap();
        assert_eq!(p_r.open(&for_q).unwrap(), b"for Q only");
        assert_eq!(q_r.open(&for_q), Err(Refusal::Forged));
    }
    #[test]
    fn b4_closing_one_receiver_ends_growth_for_the_pair() {
        let ((mut a_s, a_r), (mut b_s, mut b_r)) = pair(77, 3, 8192);
        let g = a_s.seal(&a_r, b"hello").unwrap(); let n = g.len();
        for k in 0..MAX_FAILS { let mut f = g.clone(); for (j, x) in (k + 1).to_le_bytes().iter().enumerate() { f[n - TAG + j] ^= x; } let _ = b_r.open(&f); }
        assert_eq!(b_s.split_round(&b_r, 1001, &stream(4, 1056), &[stream(5, 1056)]).err(), Some(Refusal::Closed));
        let (sh, st) = a_s.split_round(&a_r, 1000, &stream(6, 1056), &[stream(7, 1056)]).unwrap();
        let mut jb = Joiner::growth(1000, 2, 1056).unwrap(); for x in &sh { jb.add(x.index, x).unwrap(); }
        assert_eq!(jb.take_stamped(&mut b_r, &st), Err(Refusal::Closed));
    }
}
