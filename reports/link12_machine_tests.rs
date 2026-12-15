// The twelfth read's state machine reader: its one test, as it wrote it. It could run nothing;
// the test was run here, appended to cirislink.rs version 13, and passes.

#[cfg(test)]
mod outside12 {
    use super::*;

    #[test]
    fn derivation_table_matches_the_reference() {
        let v = [0x31u8; 32];
        let x = [0x72u8; 32];

        let initiator = [0x19u8; 16];
        let responder = [0x2au8; 16];
        let rest = b"ordinary conformance vector";

        let mut transcript = Vec::new();
        transcript.extend_from_slice(&16u64.to_be_bytes());
        transcript.extend_from_slice(&initiator);
        transcript.extend_from_slice(&16u64.to_be_bytes());
        transcript.extend_from_slice(&responder);
        transcript.extend_from_slice(rest);

        assert_eq!(
            whole_transcript(&initiator, &responder, rest),
            transcript
        );

        for kind in [KIND_SESSION, KIND_ROUND] {
            // LINK.md: kx = H(v, 03 || kind).
            let expected_kx = hmac(&v, &[0x03, kind]);

            // LINK.md: mid = H(kx, x).
            let expected_mid = hmac(&expected_kx, &x);

            // LINK.md: prk = H(mid, 04 || transcript).
            let mut prk_message = vec![0x04u8];
            prk_message.extend_from_slice(&transcript);
            let expected_prk = hmac(&expected_mid, &prk_message);

            assert_eq!(kx(&v, kind), expected_kx);
            assert_eq!(mid(&v, kind, &x), expected_mid);
            assert_eq!(prk(&expected_mid, &transcript), expected_prk);
            assert_eq!(
                prk_under(&v, kind, &x, &transcript),
                expected_prk
            );

            assert_eq!(
                proof_of(&expected_prk, Role::Initiator),
                hmac(&expected_prk, &[0x11, 0x01])
            );
            assert_eq!(
                proof_of(&expected_prk, Role::Responder),
                hmac(&expected_prk, &[0x11, 0x02])
            );

            if kind == KIND_ROUND {
                assert_eq!(
                    mixed(&v, &x),
                    hmac(&expected_mid, &[0x05])
                );
            }
        }

        assert_eq!(step(&v), hmac(&v, &[0x01]));
    }
}
