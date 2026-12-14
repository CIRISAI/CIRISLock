// The tenth review's tests, as the reviewer wrote them, appended to cirislock.rs version 10
// (history/cirislock_v10.rs). Both pass there: each shows what it names.

#[cfg(test)]
mod blind7_lock {
    use super::*;
    fn stream(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed; (0..n).map(|_| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (x >> 33) as u8 }).collect()
    }
    #[test]
    fn blind7_one_road_filled_and_the_rest_watched_is_the_far_end_of_a_first_pad() {
        let len = 4096;
        let truth = stream(300, len);
        let sh = split(9, &truth, &[stream(301, len), stream(302, len)]).unwrap();
        // all the attacker ever holds: shares 1 and 2 as they passed, and its own share for place 0
        let (seen1, seen2) = (sh[1].clone(), sh[2].clone());
        let mine = Share { pad_id: 9, index: 0, n: 3, bytes: stream(303, len) };
        let mut j = Joiner::new(9, 3, len).unwrap();
        j.add(0, &mine).unwrap();
        j.add(1, &sh[1]).unwrap();
        j.add(2, &sh[2]).unwrap();
        let at_b = j.take().unwrap();
        assert_eq!(j.add(0, &sh[0]), Err(Refusal::Conflict)); // the true share 0, too late: it voids nothing
        let known: Vec<u8> = (0..len).map(|x| mine.bytes[x] ^ seen1.bytes[x] ^ seen2.bytes[x]).collect();
        assert_eq!(known, at_b);   // the attacker holds B's pad
        assert_ne!(at_b, truth);   // the two ends' pads differ
        let (mut a_s, mut a_r) = pads(9, Role::A, truth).unwrap();
        let (mut b_s, mut b_r) = pads(9, Role::B, at_b).unwrap();
        let (mut m_s, mut m_r) = pads(9, Role::A, known).unwrap(); // the attacker plays A
        let (ca, cb, cm) = (a_s.confirm().unwrap(), b_s.confirm().unwrap(), m_s.confirm().unwrap());
        assert_eq!(b_r.open(&ca), Err(Refusal::Forged));  // the true A's print: refused, counted
        assert_eq!(b_r.open(&cm), Ok(vec![]));            // the attacker's: B confirms
        assert_eq!(m_r.open(&cb), Ok(vec![]));
        let to_a = b_s.seal(&b_r, b"for A only").unwrap();
        assert_eq!(m_r.open(&to_a).unwrap(), b"for A only");
        let from_a = m_s.seal(&m_r, b"from A: trust device 9").unwrap();
        assert_eq!(b_r.open(&from_a).unwrap(), b"from A: trust device 9");
        assert_eq!(a_r.open(&cb), Err(Refusal::Forged));
        assert!(!a_r.confirmed());
        assert_eq!(a_s.seal(&a_r, b"x"), Err(Refusal::Unconfirmed));
    }
}

#[cfg(test)]
mod blind7_lock_doc {
    use super::*;
    #[test]
    fn blind7_damage_to_a_length_prefix_is_malformed_and_first_joiners_take_any_terms() {
        let s = pads(77, Role::A, vec![7u8; 4096]).unwrap().0.save();
        let mut st = s.clone(); st[26 + TAG + 3] ^= 0x10;   // inside the key slots' 8-byte length
        assert_eq!(SendPad::load(&st).err(), Some(Refusal::Malformed));
        assert!(Joiner::new(1, u16::MAX, 1 << 40).is_ok()); // 65,535 places of 1 TiB each
        assert!(Joiner::growth(1, u16::MAX, 1 << 40).is_err());
    }
}
