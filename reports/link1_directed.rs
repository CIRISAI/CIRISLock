
#[cfg(test)]
mod directed {
    use super::*;
    fn bytes(seed: u8) -> [u8; 32] { let mut b = [0u8; 32]; for (i, x) in b.iter_mut().enumerate() { *x = seed.wrapping_mul(31).wrapping_add(i as u8).wrapping_mul(17) ^ seed; } b }
    fn pair() -> (Secret, Secret) { (Secret::trade(&bytes(1), &bytes(2)), Secret::trade(&bytes(2), &bytes(1))) }
    fn clean(i: &mut Secret, r: &mut Secret, t: &[u8]) -> (Option<[u8;32]>, Option<[u8;32]>) {
        let (mut ar, mut pr) = r.open(Role::Responder, b"x", t).unwrap();
        let (mut ai, mut pi) = i.open(Role::Initiator, b"x", t).unwrap();
        if let Ok(Some(p)) = i.accept(&mut ai, &pr) { pi = p; }
        let mut again = false;
        if let Ok(Some(p)) = r.accept(&mut ar, &pi) { pr = p; again = true; }
        if again || !ai.confirmed { let _ = i.accept(&mut ai, &pr); }
        let ki = if ai.confirmed { Some(i.finish(ai).unwrap()) } else { i.abandon(ai); None };
        let kr = if ar.confirmed { Some(r.finish(ar).unwrap()) } else { r.abandon(ar); None };
        (ki, kr)
    }
    fn parted(a: &mut Secret, b: &mut Secret) -> bool {
        for n in 0..8u8 { let (x, y) = if n % 2 == 0 { clean(a, b, &[7, n]) } else { let (y, x) = clean(b, a, &[7, n]); (x, y) }; if x.is_some() && x == y && a.value == b.value { return false; } }
        true
    }

    // M1: the state open_round changed (round_sent) is saved after its proof has left; a crash
    // in between, then void_round, parts the ends for good.
    #[test]
    fn m1_round_sent_saved_after_the_proof_left() {
        let (mut a, mut b) = pair();
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        let b_saved = b.save();                       // round held, round_sent = false
        let (mut aa, _pa) = a.open_round(Role::Initiator, b"r").unwrap();
        let (_ab, pb) = b.open_round(Role::Responder, b"r").unwrap(); // pb leaves; b crashes before saving
        assert_eq!(a.accept(&mut aa, &pb), Ok(None));
        a.finish(aa).unwrap();                        // a mixed
        let mut b = Secret::load(&b_saved).unwrap();  // b restarts one change late
        assert_eq!(b.void_round(), Ok(()));           // allowed: round_sent was lost
        assert!(parted(&mut a, &mut b));
        println!("M1: parted for good");
    }

    // M2: accept moved this end by mixing the held round; its new proof left before the save;
    // crash. The far end confirms and steps; this end is back at the old value with the round,
    // and its search (step^k(v), mixed(step^k(v), r)) never reaches step(mixed(v, r)).
    #[test]
    fn m2_round_move_saved_after_the_proof_left() {
        let (mut a, mut b) = pair();
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        // round: a mixes, b does not (a's proof lost)
        let (mut aa, _pa) = a.open_round(Role::Initiator, b"r").unwrap();
        let (ab, pb) = b.open_round(Role::Responder, b"r").unwrap();
        a.accept(&mut aa, &pb).unwrap(); a.finish(aa).unwrap(); b.abandon(ab);
        let b_saved = b.save();                       // v, round held, round_sent
        // session: b (initiator) catches up by the round and sends its new proof
        let (mut ar, pr) = a.open(Role::Responder, b"x", b"s").unwrap();
        let (mut bi, _pi) = b.open(Role::Initiator, b"x", b"s").unwrap();
        let np = b.accept(&mut bi, &pr).unwrap().expect("moved by round");
        // np leaves; b crashes before saving the move
        drop(bi);
        assert_eq!(a.accept(&mut ar, &np), Ok(None));
        a.finish(ar).unwrap();                        // a at step(mixed(v, r))
        let mut b = Secret::load(&b_saved).unwrap();
        assert!(parted(&mut a, &mut b));
        println!("M2: parted for good");
    }

    // Same as M2 for a plain step move: within SEARCH, repaired. Shows the margin covers steps only.
    #[test]
    fn m2_control_step_move_late_is_repaired() {
        let (mut a, mut b) = pair();
        clean(&mut a, &mut b, b"0");
        // a ahead: b's... make a ahead by one: a finishes, b does not
        let (mut ar, pr) = a.open(Role::Responder, b"x", b"1").unwrap();
        let (mut bi, pi) = b.open(Role::Initiator, b"x", b"1").unwrap();
        a.accept(&mut ar, &pi).unwrap(); a.finish(ar).unwrap(); b.abandon(bi); let _ = pr;
        let b_saved = b.save();
        let (mut ar, pr) = a.open(Role::Responder, b"x", b"2").unwrap();
        let (mut bi, _) = b.open(Role::Initiator, b"x", b"2").unwrap();
        let np = b.accept(&mut bi, &pr).unwrap().unwrap(); drop(bi);
        a.accept(&mut ar, &np).unwrap(); a.finish(ar).unwrap();
        let mut b = Secret::load(&b_saved).unwrap();
        assert!(!parted(&mut a, &mut b));
    }

    // M3: first round. One lost message leaves a proven and b unproven, and b cannot tell this
    // from a round altered on a road. If b drops what is unproven, the two are parted for good
    // (a holds a proven secret for b and, by condition 3, uses no session without it).
    #[test]
    fn m3_unproven_first_round_cannot_be_judged() {
        let v = bytes(40);
        // case 1: same value, a's proof lost
        let (mut a, mut b) = (Secret::from_round(v), Secret::from_round(v));
        let (mut ai, _pi) = a.open(Role::Initiator, b"", b"f").unwrap();
        let (mut br, pr) = b.open(Role::Responder, b"", b"f").unwrap();
        assert_eq!(a.accept(&mut ai, &pr), Ok(None)); a.finish(ai).unwrap();
        let rb1 = b.accept(&mut br, &bytes(99)); b.abandon(br); // b got nothing, or garbage
        assert!(a.proven() && !b.proven());
        // case 2: altered share, nothing lost
        let mut v2 = v; v2[0] ^= 1;
        let (mut a2, mut b2) = (Secret::from_round(v2), Secret::from_round(v));
        let (mut ai, pi) = a2.open(Role::Initiator, b"", b"f").unwrap();
        let (mut br, pr) = b2.open(Role::Responder, b"", b"f").unwrap();
        let _ = a2.accept(&mut ai, &pr); a2.abandon(ai);
        let rb2 = b2.accept(&mut br, &pi); b2.abandon(br);
        assert_eq!(rb1, rb2); assert!(!b2.proven());
        // b keeps it: one more handshake repairs case 1
        assert!(!parted(&mut a, &mut b));
        println!("M3: b's outcome in both cases: {:?}", rb1);
    }

    // M4: accept on a confirmed attempt returns Ok(None) for any bytes at all.
    #[test]
    fn m4_confirmed_attempt_accepts_garbage_as_ok_none() {
        let (mut a, mut b) = pair();
        let (mut aa, _) = a.open(Role::Initiator, b"x", b"t").unwrap();
        let (_bb, pb) = b.open(Role::Responder, b"x", b"t").unwrap();
        a.accept(&mut aa, &pb).unwrap();
        assert_eq!(a.accept(&mut aa, &[0u8; 32]), Ok(None));
        // and a garbage proof after confirmation does not spend a try or close it
        for _ in 0..10 { assert_eq!(a.accept(&mut aa, &[1u8; 32]), Ok(None)); }
    }

    // M5: an Attempt is not bound to the Secret that opened it.
    #[test]
    fn m5_attempt_used_on_another_secret_moves_it() {
        let (mut a, mut b) = pair();
        let mut c = Secret::trade(&bytes(7), &bytes(8));
        let c0 = c.value;
        let (mut aa, _) = a.open(Role::Initiator, b"x", b"t").unwrap();
        let (_bb, pb) = b.open(Role::Responder, b"x", b"t").unwrap();
        a.accept(&mut aa, &pb).unwrap();
        let k = c.finish(aa).unwrap();                // c steps on a's attempt; a stays Busy
        assert_ne!(c.value, c0);
        assert!(matches!(a.open(Role::Initiator, b"x", b"t2"), Err(Refusal::Busy)));
        let _ = k;
    }

    // M6: an Attempt dropped without abandon or finish leaves the Secret Busy until reload.
    #[test]
    fn m6_dropped_attempt_leaves_busy() {
        let (mut a, _) = pair();
        { let _ = a.open(Role::Initiator, b"x", b"t").unwrap(); }
        assert!(matches!(a.open(Role::Initiator, b"x", b"t2"), Err(Refusal::Busy)));
    }

    // M7: an end that mixed alone is NOT found by the other's next accept if that accept is in a
    // round attempt (round candidates are searched only for KIND_SESSION).
    #[test]
    fn m7_round_attempt_does_not_find_a_mixed_far_end() {
        let (mut a, mut b) = pair();
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        let (mut aa, _) = a.open_round(Role::Initiator, b"r").unwrap();
        let (ab, pb) = b.open_round(Role::Responder, b"r").unwrap();
        a.accept(&mut aa, &pb).unwrap(); a.finish(aa).unwrap(); b.abandon(ab);
        // a joins a new round 6; b still holds 5 and cannot hold 6
        a.hold_round(bytes(6)).unwrap(); assert_eq!(b.hold_round(bytes(6)), Err(Refusal::NoRound));
        let (mut aa, pa) = a.open_round(Role::Initiator, b"r2").unwrap();
        let (mut bb, pb) = b.open_round(Role::Responder, b"r2").unwrap();
        assert_eq!(b.accept(&mut bb, &pa), Err(Refusal::Unconfirmed));
        assert_eq!(a.accept(&mut aa, &pb), Err(Refusal::Unconfirmed));
        a.abandon(aa); b.abandon(bb);
        // an ordinary session repairs it
        assert!(!parted(&mut a, &mut b));
    }
}
