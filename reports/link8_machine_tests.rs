    /// GAP G1: the round's name is kept by the layer above, outside the 78 stored bytes, and the
    /// page does not say it is made durable with the state (or before it). A layer that stores
    /// the state, then the name, and stops between them, holds a secret it cannot name; by the
    /// page's own rule it answers "frozen" for that round with "dropped" ("an end that holds
    /// nothing of the round answers dropped") and the clear drops a value the far end proved.
    #[test]
    fn blind8_a_name_stored_after_the_state_lets_the_clear_drop_a_proven_value() {
        let v = round_value(&[0x44u8; 32], b"ctx-of-round-8");
        // y took round 8: state stored, then the stop came before the name was stored
        let mut y = Secret::from_round(v).unwrap(); store(&y);
        let y_names: Vec<u64> = vec![]; // the name never reached storage
        let mut x = Secret::from_round(v).unwrap(); store(&x);
        // one session: y is proven, x's last proof is lost
        let (ky, kx) = run(&mut y, &mut x, false, X, b"s1", [false, true, true]);
        assert!(ky.is_some() && kx.is_none() && y.proven() && !x.proven());
        x.freeze().unwrap(); store(&x);
        // y's layer hears "frozen" for round 8 and finds no secret of round 8
        assert!(!y_names.contains(&8));
        let said = Said::Dropped; // the page's rule for an end that holds nothing of the round
        assert_eq!(said, Said::Dropped);
        assert!(x.heard_dropped().is_none());   // x drops the value
        assert!(y.proven());                    // y keeps it, proven: the two are parted
    }
