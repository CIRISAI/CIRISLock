
#[cfg(test)]
mod r5_claims {
    use super::*;
    fn b32(seed: u8) -> [u8; 32] { let mut b = [0u8; 32]; for (i, x) in b.iter_mut().enumerate() { *x = seed.wrapping_mul(29).wrapping_add(i as u8).wrapping_mul(11) ^ seed; } b }
    fn store(s: &Secret) { let _ = s.save(); }
    const X: &[u8] = &[0x58; 32];
    const T: &[u8] = b"names A,B";
    fn pair() -> (Secret, Secret) { let a = Secret::trade(&b32(1), &b32(2)).unwrap(); let b = Secret::trade(&b32(2), &b32(1)).unwrap(); store(&a); store(&b); (a, b) }
    /// one clean session, `i` initiating, with fresh bytes drawn from `n`
    fn clean(i: &mut Secret, r: &mut Secret, n: &mut u64) -> (Option<[u8; 32]>, Option<[u8; 32]>) {
        store(i); store(r);
        *n += 1; let fi = [b"fi..............".as_slice(), &n.to_be_bytes()].concat();
        *n += 1; let fr = [b"fr..............".as_slice(), &n.to_be_bytes()].concat();
        let out = {
        let o = i.offer(&fi).unwrap();
        let (mut hr, pr) = r.answer(&fi, &fr, X, T).unwrap();
        let (mut hi, mut pi) = o.open(&fr, X, T).unwrap();
        if let Ok(Some(p)) = hi.accept(&pr) { pi = p; }
        let mut again = false; let mut pr2 = pr;
        if let Ok(Some(p)) = hr.accept(&pi) { pr2 = p; again = true; }
        if again || !hi.confirmed() { let _ = hi.accept(&pr2); }
        let ki = if hi.confirmed() { hi.finish().unwrap() } else { None };
        let kr = if hr.confirmed() { hr.finish().unwrap() } else { None };
        (ki, kr) };
        store(i); store(r); out
    }
    fn parted(a: &mut Secret, b: &mut Secret, n: &mut u64) -> bool {
        (0..6).all(|k| { let o = if k % 2 == 0 { clean(a, b, n) } else { clean(b, a, n) }; o == (None, None) })
    }

    /// LINK.md:151-156. "it cannot have moved since it made the proof this half is waiting for,
    /// because it moves only on a proof, and the only proofs it could accept are ones this half's
    /// end made after that." In the responder's half, the far end (the initiator) accepts the
    /// responder's proof, which was made BEFORE the initiator's, moves on it, finishes, and the
    /// responder's half then accepts the initiator's proof made before that move.
    #[test]
    fn r5_the_far_end_moves_after_making_the_proof_this_half_accepts() {
        let (mut a, mut b) = pair();
        let mut n = 0;
        // a one ahead: b's confirmation lost
        { let o = a.offer(b"a fresh 00000001").unwrap();
          let (_hb, pb) = b.answer(b"a fresh 00000001", b"b fresh 00000001", X, T).unwrap();
          let (mut ha, _) = o.open(b"b fresh 00000001", X, T).unwrap();
          assert_eq!(ha.accept(&pb), Ok(None)); ha.finish().unwrap(); }
        store(&a); store(&b);
        // b initiates; a answers FIRST (its proof pa exists before b's)
        let ob = b.offer(b"b fresh 00000002").unwrap();
        let (mut ha, pa) = a.answer(b"b fresh 00000002", b"a fresh 00000002", X, T).unwrap();
        let (mut hb, pb_old) = ob.open(b"a fresh 00000002", X, T).unwrap();
        // b accepts a proof made before its own, and MOVES on it
        let pb_new = hb.accept(&pa).unwrap().expect("b moved after making pb_old");
        let vb_before_finish = b_value(&hb);
        hb.finish().unwrap(); // and moves again
        // a's half: pb_old (made before b moved) is refused, pb_new (made after b moved once) accepted
        assert_eq!(ha.accept(&pb_old), Err(Refusal::Unconfirmed));
        assert_eq!(ha.accept(&pb_new), Ok(None));
        ha.finish().unwrap();
        assert_eq!(a.value, b.value);
        let _ = (vb_before_finish, &mut n);
        store(&a); store(&b);
        // Same values, no move by accept: b finishes (moves) before a's half sees b's proof.
        let ob = b.offer(b"b fresh 00000003").unwrap();
        let (mut ha, pa) = a.answer(b"b fresh 00000003", b"a fresh 00000003", X, T).unwrap();
        let (mut hb, pb) = ob.open(b"a fresh 00000003", X, T).unwrap();
        assert_eq!(hb.accept(&pa), Ok(None));
        let vb0 = b_value(&hb); hb.finish().unwrap(); assert_ne!(vb0, b.value); // b has moved
        assert_eq!(ha.accept(&pb), Ok(None)); // a's half accepts a proof whose maker has since moved
        ha.finish().unwrap(); assert_eq!(a.value, b.value);
    }
    fn b_value(h: &Attempt) -> [u8; 32] { h.s.value }

    /// LINK.md:185 "with both ends' fresh bytes used twice, an end confirms on its own proof from
    /// the attempt in which it took the other role." Each end reusing ITS OWN bytes is not enough:
    /// the end must use as its own the bytes the OTHER end used in the other slot.
    #[test]
    fn r5_own_proof_in_the_other_role_needs_the_other_ends_bytes() {
        let (mut a, mut b) = pair();
        let (ia, rb, ra) = (b"a's offer bytes.", b"b's reply bytes.", b"a's reply bytes.");
        // an earlier attempt in which a answered with ra (its own responder bytes)
        { let (_h, _) = a.answer(b"b's offer bytes.", ra, X, T).unwrap(); }
        // a initiates with ia; b answers with rb; a's initiator proof leaves
        let o = a.offer(ia).unwrap();
        let (_hb, _) = b.answer(ia, rb, X, T).unwrap();
        let (h, pa_init) = o.open(rb, X, T).unwrap(); drop(h);
        // later a is the responder to a replay of its own offer bytes, reusing its own bytes ra
        let (mut h, _) = a.answer(ia, ra, X, T).unwrap();
        assert_eq!(h.accept(&pa_init), Err(Refusal::Unconfirmed)); drop(h);
        // only if a's "fresh" bytes are b's old ones does its own proof confirm it, with no far end
        let (mut h, _) = a.answer(ia, rb, X, T).unwrap();
        assert_eq!(h.accept(&pa_init), Ok(None));
    }

    /// LINK.md:233-234 "An end that answers twice with the same bytes is open to the same." Not
    /// run on the page (the random driver reuses only offers). Here it is, on the reference.
    #[test]
    fn r5_a_responder_that_answers_twice_with_the_same_bytes_is_parted() {
        let mut n = 100;
        let (mut a, mut b) = pair(); clean(&mut a, &mut b, &mut n);
        let r = b32(9); a.hold_round(r).unwrap(); b.hold_round(r).unwrap(); store(&a); store(&b);
        let v = a.value;
        // a offers the round's confirmation; b answers with rb; a opens and sends pa, then stops
        // before looking at b's proof (nothing changed at a; condition 6 is kept)
        let o = a.offer_round(b"a round fresh 01").unwrap();
        let (hb, _q) = b.answer_round(b"a round fresh 01", b"b round fresh 01", T).unwrap(); drop(hb); // pa lost on the way
        let (ha, pa) = o.open_round(b"b round fresh 01", T).unwrap(); drop(ha);
        a = Secret::load(&a.save()).unwrap();
        // a session: a confirms and finishes; b's confirmation is lost; a may drop the round
        { let o = a.offer(b"a sess fresh 001").unwrap();
          let (_hb, pb) = b.answer(b"a sess fresh 001", b"b sess fresh 001", X, T).unwrap();
          let (mut ha, _) = o.open(b"b sess fresh 001", X, T).unwrap();
          assert_eq!(ha.accept(&pb), Ok(None)); ha.finish().unwrap(); }
        store(&a); assert_eq!(a.void_round(), Ok(())); store(&a);
        assert_eq!(a.value, step(&v)); assert_eq!(b.value, v);
        // control: b answers a replay of a's old round offer with NEW bytes: pa matches nothing
        { let (mut hb, _) = b.answer_round(b"a round fresh 01", b"b round fresh 02", T).unwrap();
          assert_eq!(hb.accept(&pa), Err(Refusal::Unconfirmed)); }
        // b answers the replay with the bytes it used before: pa confirms, b mixes at v
        let (mut hb, _) = b.answer_round(b"a round fresh 01", b"b round fresh 01", T).unwrap();
        assert_eq!(hb.accept(&pa), Ok(None)); hb.finish().unwrap(); store(&b);
        assert_eq!(b.value, mixed(&v, &r));
        assert!(parted(&mut a, &mut b, &mut n));
    }

    /// The half rule's argument (LINK.md:151-156, `Offer` doc) needs fresh bytes the attacker
    /// cannot know before the end sends them. Bytes that are unique but predictable (a counter:
    /// "never used before" holds) let an attacker get the far end's proof for an offer that does
    /// not exist yet, and the pair is parted for good. "Uniform" on the page is load-bearing in
    /// the sense of unpredictable; nothing on the page says so or why.
    #[test]
    fn r5_unique_but_predictable_fresh_bytes_part_the_pair() {
        let mut n = 200;
        let (mut a, mut b) = pair(); clean(&mut a, &mut b, &mut n);
        let r = b32(10); a.hold_round(r).unwrap(); b.hold_round(r).unwrap(); store(&a); store(&b);
        let v = a.value;
        // a's next round offer will carry counter value 7; a has never used it
        let next_a: &[u8] = b"a counter 000007";
        // the attacker, in a's name, asks b for the round's confirmation with those bytes
        let q = { let (_h, q) = b.answer_round(next_a, b"b round fresh 77", T).unwrap(); q };
        // a session: b confirms and finishes, a's confirmation is lost; b drops the round
        { let o = a.offer(b"a counter 000006").unwrap();
          let (mut hb, _pb) = b.answer(b"a counter 000006", b"b sess fresh 066", X, T).unwrap();
          let (_ha, pa) = o.open(b"b sess fresh 066", X, T).unwrap();
          assert_eq!(hb.accept(&pa), Ok(None)); hb.finish().unwrap(); }
        store(&b); assert_eq!(b.void_round(), Ok(())); store(&b);
        assert_eq!((a.value, b.value), (v, step(&v)));
        // a offers the round with its next, never-used bytes; the attacker answers with b's old reply
        let (mut ha, _) = a.offer_round(next_a).unwrap().open_round(b"b round fresh 77", T).unwrap();
        assert_eq!(ha.accept(&q), Ok(None));
        ha.finish().unwrap(); store(&a);
        assert_eq!(a.value, mixed(&v, &r));
        assert!(parted(&mut a, &mut b, &mut n));
    }

    /// LINK.md:129 "It is a secret only after one session has confirmed under it and been
    /// finished." A round's confirmation, which has no exchange, makes it `proven()` too.
    #[test]
    fn r5_a_first_rounds_value_is_proven_by_a_rounds_confirmation_alone() {
        let v = round_value(&b32(40), b"ctx");
        let (mut a, mut b) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
        a.hold_round(b32(5)).unwrap(); b.hold_round(b32(5)).unwrap(); store(&a); store(&b);
        let o = a.offer_round(b"a fresh round 01").unwrap();
        let (mut hb, qb) = b.answer_round(b"a fresh round 01", b"b fresh round 01", T).unwrap();
        let (mut ha, qa) = o.open_round(b"b fresh round 01", T).unwrap();
        assert_eq!(ha.accept(&qb), Ok(None)); assert_eq!(hb.accept(&qa), Ok(None));
        assert_eq!(ha.finish(), Ok(None)); assert_eq!(hb.finish(), Ok(None));
        assert!(a.proven() && b.proven());
    }

    /// LINK.md:205 "A state that storage damaged or wrote in part is refused when loaded" and
    /// :132 "`load` refuses a state whose check fails (`Damaged`)": a state written in part that
    /// is short is refused as `Malformed`, the refusal a caller cannot tell from a writer's shape.
    #[test]
    fn r5_a_short_write_is_malformed_not_damaged() {
        let (a, _) = pair();
        let s = a.save();
        for len in [0usize, 36, 68, 75] { assert_eq!(Secret::load(&s[..len]).err(), Some(Refusal::Malformed)); }
    }

    /// LINK.md:131 "no device and no owner on two roads": one device twice on ONE road is refused too.
    #[test]
    fn r5_exclusive_refuses_one_device_twice_on_one_road() {
        let road = |rs: &[(u64, u64)]| Road { relays: rs.iter().map(|(d, o)| Relay { device: *d, owner: *o }).collect(), met: vec![true; rs.len() + 1], shaped: vec![true; rs.len() + 1] };
        assert!(!exclusive(&[road(&[(1, 10), (1, 10)]), road(&[(2, 20)])]));
    }
}
