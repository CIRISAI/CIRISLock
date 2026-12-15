// The fifteenth review's tests, as the reader wrote them. It could run nothing; they were run
// here, appended to cirislock.rs version 15 (history/cirislock_v15.rs, saved as cirislock.rs:
// one test reads the file by that name). Three pass. `outside12_reference_test_inventory`
// fails: `mod tests` holds 44 tests, not the 43 it expects, and the reference has the 66 the
// page says.

#[cfg(test)]
mod outside12 {
    use super::*;

    #[test]
    fn outside12_unfit_frequency_arithmetic() {
        // q possible values of a uniform 61-bit word.
        let q = 1u128 << 61;
        assert_eq!(P, q - 1);

        // Exactly 0 and P among those q inputs reduce to zero.
        assert_eq!(word61(&0u64.to_le_bytes()), 0);
        assert_eq!(word61(&(P as u64).to_le_bytes()), 0);
        assert_eq!(word61(&1u64.to_le_bytes()), 1);
        assert_eq!(
            word61(&((P - 1) as u64).to_le_bytes()),
            P - 1
        );

        // Count pairs of 61-bit words for which either residue
        // is zero. This is arithmetic, not random sampling.
        let all_pairs = q * q;
        let good_pairs = (q - 2) * (q - 2);
        let rejected_pairs = all_pairs - good_pairs;

        assert_eq!(rejected_pairs, 4 * q - 4);
        assert_eq!(rejected_pairs, (1u128 << 63) - 4);

        // rejected_pairs / all_pairs
        // = 2^-59 - 2^-120.
        assert_eq!(
            rejected_pairs,
            (all_pairs >> 59) - (all_pairs >> 120)
        );

        // In particular it is about twice the probability
        // applicable to one specified half.
        let one_half_zero = 2 * q;
        assert_eq!(rejected_pairs, 2 * one_half_zero - 4);
    }

    #[test]
    fn outside12_two_intended_devices_share_one_pad() {
        // Fixed public fixture for functional testing only.
        // Not a source of production randomness.
        let joined = vec![7u8; 4096];

        let (mut a_send, mut a_recv) =
            pads(0, Role::A, joined.clone()).unwrap();
        let (mut b_send, mut b_recv) =
            pads(0, Role::B, joined).unwrap();

        assert_eq!(a_send.pad_id(), b_recv.pad_id());
        assert_eq!(b_send.pad_id(), a_recv.pad_id());
        assert_eq!(a_send.dir(), b_recv.dir());
        assert_eq!(b_send.dir(), a_recv.dir());
        assert_ne!(a_send.dir(), b_send.dir());

        let ca = a_send.confirm().unwrap();
        let cb = b_send.confirm().unwrap();

        assert_eq!(b_recv.open(&ca), Ok(Vec::new()));
        assert_eq!(a_recv.open(&cb), Ok(Vec::new()));

        let ab = a_send.seal(&a_recv, b"ordinary A to B").unwrap();
        let ba = b_send.seal(&b_recv, b"ordinary B to A").unwrap();

        assert_eq!(
            b_recv.open(&ab),
            Ok(b"ordinary A to B".to_vec())
        );
        assert_eq!(
            a_recv.open(&ba),
            Ok(b"ordinary B to A".to_vec())
        );
    }

    #[test]
    fn outside12_reference_test_inventory() {
        // Count the supplied reference's test attributes, not
        // those added in this review module.
        let source = include_str!("cirislock.rs");
        let original = source
            .split("mod outside12")
            .next()
            .unwrap();

        let sections = [
            ("mod tests {",    43usize),
            ("mod review9 {",   7usize),
            ("mod review10 {",  2usize),
            ("mod review11 {",  2usize),
            ("mod review12 {",  4usize),
            ("mod review13 {",  4usize),
            ("mod review14 {",  3usize),
        ];

        let mut total = 0usize;

        for i in 0..sections.len() {
            let (name, expected) = sections[i];
            let start = original.find(name).unwrap();
            let end = if i + 1 < sections.len() {
                original.find(sections[i + 1].0).unwrap()
            } else {
                original.len()
            };

            let count = original[start..end]
                .lines()
                .filter(|line| line.trim() == "#[test]")
                .count();

            eprintln!("{}: {} test attributes", name, count);
            assert_eq!(count, expected, "inventory of {}", name);
            total += count;
        }

        assert_eq!(total, 65);
    }

    #[test]
    fn outside12_split_join_identity() {
        // Ordinary examples of reconstruction over fixed-length
        // byte strings under XOR. The values are public fixtures.
        for len in [1usize, 2, 7, 16, 32, 1056] {
            for count in [2usize, 3, 4, 8] {
                let secret: Vec<u8> = (0..len)
                    .map(|i| {
                        (i as u8)
                            .wrapping_mul(17)
                            .wrapping_add(29)
                    })
                    .collect();

                let random: Vec<Vec<u8>> = (0..count - 1)
                    .map(|j| {
                        (0..len)
                            .map(|i| {
                                (i as u8)
                                    .wrapping_mul(31)
                                    .wrapping_add(j as u8)
                                    .wrapping_add(11)
                            })
                            .collect()
                    })
                    .collect();

                let shares = split(2, &secret, &random).unwrap();
                assert_eq!(shares.len(), count);

                let mut sum = vec![0u8; len];

                for share in &shares {
                    for (out, x) in sum.iter_mut().zip(&share.bytes) {
                        *out ^= *x;
                    }
                }

                assert_eq!(sum, secret);

                let mut joiner =
                    Joiner::new(2, count as u16, len).unwrap();

                for share in &shares {
                    joiner.add(share.index, share).unwrap();
                }

                assert!(joiner.ready());
                assert_eq!(joiner.take(), Ok(secret));
            }
        }
    }
}
