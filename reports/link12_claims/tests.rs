// The twelfth read's claims reader: its two tests, as it wrote them. It could run nothing; they
// were run here, appended to cirislink.rs version 13, and both pass. The first prints 39
// records, and `python3 outside12.py <a file of its stdout and stderr>` compares them with the reader's own
// implementation of every derivation: all 39 match.

#[cfg(test)]
mod outside12 {
    use super::*;

    fn emit(name: &str, bytes: &[u8]) {
        let hex: String = bytes
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect();

        eprintln!("OUTSIDE12 {} {}", name, hex);
    }

    fn emit_state(name: &str, s: &Secret) {
        let state = s.save();

        assert_eq!(state.len(), 78);

        emit(
            &format!("state.{}.body", name),
            &state[..70],
        );

        emit(
            &format!("state.{}.check", name),
            &state[70..],
        );

        emit(
            &format!("state.{}.full", name),
            &state,
        );

        let restored = Secret::load(&state).unwrap();

        assert_eq!(restored.save(), state);
    }

    fn roads() -> Vec<Road> {
        vec![
            Road {
                relays: vec![
                    Relay {
                        device: 0x0102030405060708,
                        owner: 0x1112131415161718,
                    },
                    Relay {
                        device: 0x2122232425262728,
                        owner: 0x3132333435363738,
                    },
                ],
                met: vec![true, false, true],
                shaped: vec![false, true, true],
            },
            Road {
                relays: vec![
                    Relay {
                        device: 0x8182838485868788,
                        owner: 0x9192939495969798,
                    },
                ],
                met: vec![false, true],
                shaped: vec![true, false],
            },
        ]
    }

    fn emit_path(
        prefix: &str,
        v: &[u8; 32],
        kind: u8,
        x: &[u8],
        fi: &[u8],
        fr: &[u8],
        rest: &[u8],
    ) -> [u8; 32] {
        let transcript = whole_transcript(fi, fr, rest);
        let k = kx(v, kind);
        let m = mid(v, kind, x);
        let p = prk(&m, &transcript);

        emit(
            &format!("{}.transcript", prefix),
            &transcript,
        );

        emit(&format!("{}.kx", prefix), &k);
        emit(&format!("{}.mid", prefix), &m);
        emit(&format!("{}.prk", prefix), &p);

        emit(
            &format!("{}.proof_i", prefix),
            &proof_of(&p, Role::Initiator),
        );

        emit(
            &format!("{}.proof_r", prefix),
            &proof_of(&p, Role::Responder),
        );

        assert_eq!(
            p,
            prk_under(v, kind, x, &transcript)
        );

        p
    }

    #[test]
    fn dump_reference_vectors() {
        let report = roads();

        let a_name: &[u8] = b"A\x00";
        let b_name: &[u8] = b"A\x00Z";

        let j_first: [u8; 32] =
            std::array::from_fn(|i| i as u8);

        let j_later: [u8; 32] =
            std::array::from_fn(|i| 0x80 + i as u8);

        let c_first = round_context(
            0x0102030405060708,
            false,
            a_name,
            b_name,
            &report,
        );

        let c_later = round_context(
            0x1122334455667789,
            true,
            b_name,
            a_name,
            &report,
        );

        let v = round_value(&j_first, &c_first);
        let r = round_value(&j_later, &c_later);

        emit("first.context", &c_first);
        emit(
            "first.joined_key",
            &hmac(&K_JOINED, &j_first),
        );
        emit("first.value", &v);

        emit("later.context", &c_later);
        emit(
            "later.joined_key",
            &hmac(&K_JOINED, &j_later),
        );
        emit("later.value", &r);

        emit("step", &step(&v));

        let mut a = Secret::from_round(v).unwrap();
        let mut b = Secret::from_round(v).unwrap();

        emit_state("initial", &a);
        let _stored_b = b.save();

        // One ordinary session.
        let fi = [0x31u8; 17];
        let fr = [0x42u8; 21];
        let x = [0x53u8; 37];

        let rest: &[u8] = b"A\x00:A\x00Z:\xff";

        let p_session = emit_path(
            "session",
            &v,
            KIND_SESSION,
            &x,
            &fi,
            &fr,
            rest,
        );

        let session_key = {
            let offer = a.offer(&fi).unwrap();

            let (mut responder, proof_r) =
                b.answer(&fi, &fr, &x, rest).unwrap();

            let (mut initiator, proof_i) =
                offer.open(&fr, &x, rest).unwrap();

            assert_eq!(
                proof_i,
                proof_of(&p_session, Role::Initiator)
            );

            assert_eq!(
                proof_r,
                proof_of(&p_session, Role::Responder)
            );

            assert_eq!(
                initiator.accept(&proof_r),
                Ok(None)
            );

            assert_eq!(
                responder.accept(&proof_i),
                Ok(None)
            );

            let ki = initiator.finish().unwrap().unwrap();
            let kr = responder.finish().unwrap().unwrap();

            assert_eq!(ki, kr);
            ki
        };

        emit_state("session", &a);
        let _stored_b = b.save();

        assert_eq!(a.value, step(&v));
        assert_eq!(a.value, b.value);

        assert_eq!(
            session_key,
            hmac(&p_session, &[T_KEY])
        );

        emit("session.key", &session_key);

        // Both ends hold the same later round.
        a.hold_round(r).unwrap();
        b.hold_round(r).unwrap();

        emit_state("held", &a);
        let _stored_b = b.save();

        let after_session = step(&v);

        let rfi = [0x64u8; 19];
        let rfr = [0x75u8; 23];

        let p_round = emit_path(
            "round",
            &after_session,
            KIND_ROUND,
            &r,
            &rfi,
            &rfr,
            rest,
        );

        // Ordinary successful round confirmation.
        {
            let offer = a.offer_round(&rfi).unwrap();

            let (mut responder, proof_r) =
                b.answer_round(&rfi, &rfr, rest).unwrap();

            let (mut initiator, proof_i) =
                offer.open_round(&rfr, rest).unwrap();

            assert_eq!(
                proof_i,
                proof_of(&p_round, Role::Initiator)
            );

            assert_eq!(
                proof_r,
                proof_of(&p_round, Role::Responder)
            );

            assert_eq!(
                initiator.accept(&proof_r),
                Ok(None)
            );

            assert_eq!(
                responder.accept(&proof_i),
                Ok(None)
            );

            assert_eq!(initiator.finish(), Ok(None));
            assert_eq!(responder.finish(), Ok(None));
        }

        emit_state("mixed", &a);
        let _stored_b = b.save();

        assert_eq!(a.value, mixed(&after_session, &r));
        assert_eq!(a.value, b.value);
        assert!(!a.holds_round());
        assert!(!b.holds_round());

        emit("mixed", &a.value);

        // Separate fixtures for the remaining state flags.
        let mut frozen = Secret::from_round(v).unwrap();
        let _initial = frozen.save();

        frozen.freeze().unwrap();
        emit_state("frozen", &frozen);

        let strong = Secret::trade(
            &[0x35u8; 32],
            &[0xcau8; 32],
        ).unwrap();

        emit_state("strong", &strong);
    }

    #[test]
    fn ordinary_clear_has_one_request_and_one_answer() {
        let joined = [0x49u8; 32];

        let context = round_context(
            8,
            false,
            b"A",
            b"B",
            &roads(),
        );

        let v = round_value(&joined, &context);

        let mut a = Secret::from_round(v).unwrap();
        let b = Secret::from_round(v).unwrap();

        let _stored_a = a.save();
        let _stored_b = b.save();

        let mut transmissions = Vec::new();

        // Local freeze, followed by the request.
        a.freeze().unwrap();
        let _stored_frozen = a.save();

        transmissions.push("frozen");

        // The peer processes the request and answers.
        match b.answer_clear() {
            Clear::Dropped => {
                // The external caller would durably remove
                // the stored state before sending this.
                transmissions.push("dropped");
            }
            _ => panic!("ordinary unproven clear did not drop"),
        }

        // Hearing the answer is a local operation.
        assert!(a.heard_dropped().is_none());

        assert_eq!(
            transmissions,
            vec!["frozen", "dropped"]
        );

        assert_eq!(transmissions.len(), 2);
    }
}
