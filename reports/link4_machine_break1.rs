
#[cfg(test)]
mod blind4_break {
    use super::*;
    fn b(seed: u8) -> [u8; 32] { [seed; 32] }
    const X: &[u8] = &[0x58; 32];

    /// B1: the responder's round proof, made under v, is used by the initiator after the
    /// responder has stepped past v in a session that confirmed at the responder only.
    #[test]
    fn stale_round_proof_parts_two_ends() {
        let mut a = Secret::trade(&b(1), &b(2)).unwrap();
        let mut bb = Secret::trade(&b(2), &b(1)).unwrap();
        a.save(); bb.save();
        // a first clean session so both are proven
        { let (mut ar, pr) = bb.open(Role::Responder, X, b"t0").unwrap();
          let (mut ai, pi) = a.open(Role::Initiator, X, b"t0").unwrap();
          assert_eq!(ai.accept(&pr), Ok(None)); assert_eq!(ar.accept(&pi), Ok(None));
          ai.finish().unwrap(); ar.finish().unwrap(); }
        a.save(); bb.save();
        let r = b(5);
        a.hold_round(r).unwrap(); bb.hold_round(r).unwrap();
        a.save(); bb.save();
        // 1. a sends its fresh bytes nA for a round's confirmation. 2. b answers: opens, sends nB + its proof.
        let tr = b"nA|nB";
        let p_b_round = { let (_ab, p) = bb.open_round(Role::Responder, tr).unwrap(); p };
        // the reply is delayed; b's attempt times out and is dropped.
        // 3. a session; b's proof to a is lost, a's proof reaches b.
        { let (mut ar, _pr_lost) = bb.open(Role::Responder, X, b"s1").unwrap();
          let (ai, pi) = a.open(Role::Initiator, X, b"s1").unwrap();
          assert_eq!(ar.accept(&pi), Ok(None));
          assert!(ar.finish().unwrap().is_some());
          drop(ai); }
        bb.save();
        // b has confirmed a session on the unmixed value: page and reference say it may drop.
        // (Not even needed for the parting.)
        // 4. the delayed reply reaches a; a opens its half of the round attempt with its own fresh nA.
        { let (mut ai, _p_a) = a.open_round(Role::Initiator, tr).unwrap();
          assert_eq!(ai.accept(&p_b_round), Ok(None)); // own-value match: confirmed
          assert_eq!(ai.finish(), Ok(None)); }          // a mixes at v
        a.save();
        assert!(bb.holds_round() && !a.holds_round());
        // From here no clean session ever confirms, in either role, any number of times.
        for k in 0..6u8 {
            let (first, second): (&mut Secret, &mut Secret) = if k % 2 == 0 { (&mut a, &mut bb) } else { (&mut bb, &mut a) };
            let t = [b's', k];
            let (mut ar, pr) = second.open(Role::Responder, X, &t).unwrap();
            let (mut ai, pi) = first.open(Role::Initiator, X, &t).unwrap();
            let x1 = ai.accept(&pr); let x2 = ar.accept(&pi);
            assert!(x1.is_err() && x2.is_err(), "k {k}: {:?} {:?}", x1, x2);
            drop(ai); drop(ar);
        }
        // nor a round's confirmation: a holds no round
        assert!(matches!(a.open_round(Role::Initiator, b"r2"), Err(Refusal::NoRound)));
        // and b may drop its round as the page allows; still parted
        assert_eq!(bb.void_round(), Ok(()));
        bb.save();
        let (mut ar, pr) = bb.open(Role::Responder, X, b"z").unwrap();
        let (mut ai, pi) = a.open(Role::Initiator, X, b"z").unwrap();
        assert!(ai.accept(&pr).is_err() && ar.accept(&pi).is_err());
    }
}
