
#[cfg(test)]
mod blind4_break2 {
    use super::*;
    const X: &[u8] = &[0x58; 32];

    /// B1, second form: nothing is lost. Two replies are delayed past their responders' timeouts.
    #[test]
    fn two_delayed_replies_part_two_ends() {
        let mut x = Secret::trade(&[1; 32], &[2; 32]).unwrap();
        let mut y = Secret::trade(&[2; 32], &[1; 32]).unwrap();
        x.save(); y.save();
        { let (mut ar, pr) = y.open(Role::Responder, X, b"t0").unwrap(); let (mut ai, pi) = x.open(Role::Initiator, X, b"t0").unwrap();
          ai.accept(&pr).unwrap(); ar.accept(&pi).unwrap(); ai.finish().unwrap(); ar.finish().unwrap(); }
        x.save(); y.save();
        x.hold_round([5; 32]).unwrap(); y.hold_round([5; 32]).unwrap(); x.save(); y.save();
        // session T1: y (initiator) sent nY1; x (responder) opens, replies (nX1, P). The reply is delayed; x times out.
        let p_x_session = { let (_a, p) = x.open(Role::Responder, X, b"nY1|nX1").unwrap(); p };
        // round T0: x (initiator) sent nX0; y (responder) opens, replies (nY0, Q). y times out.
        let q_y_round = { let (_a, p) = y.open_round(Role::Responder, b"nX0|nY0").unwrap(); p };
        // y's reply reaches x: x opens its half of T0 with its own fresh nX0 and mixes at v
        { let (mut a, _) = x.open_round(Role::Initiator, b"nX0|nY0").unwrap(); assert_eq!(a.accept(&q_y_round), Ok(None)); assert_eq!(a.finish(), Ok(None)); }
        x.save();
        // x's delayed reply reaches y: y opens its half of T1 with its own fresh nY1, confirms, finishes, steps past v
        { let (mut a, _p_lost_or_not) = y.open(Role::Initiator, X, b"nY1|nX1").unwrap(); assert_eq!(a.accept(&p_x_session), Ok(None)); assert!(a.finish().unwrap().is_some()); }
        y.save();
        // y's proof for T1 reaches x, whose T1 attempt is gone. Now: parted for good.
        for k in 0..6u8 {
            let (i, r): (&mut Secret, &mut Secret) = if k % 2 == 0 { (&mut x, &mut y) } else { (&mut y, &mut x) };
            let t = [b'c', k];
            let (mut ar, pr) = r.open(Role::Responder, X, &t).unwrap();
            let (mut ai, pi) = i.open(Role::Initiator, X, &t).unwrap();
            assert!(ai.accept(&pr).is_err() && ar.accept(&pi).is_err(), "k {k}");
        }
        assert!(y.holds_round() && !x.holds_round());
    }
}
