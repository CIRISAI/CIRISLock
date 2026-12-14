
#[cfg(test)]
mod r5_dump {
    use super::*;
    fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }
    fn pr(n: &str, b: &[u8]) { println!("DUMP {} {}", n, hex(b)); }
    fn fill(seed: u8, n: usize) -> Vec<u8> { (0..n).map(|i| (i as u8).wrapping_mul(37).wrapping_add(seed).wrapping_mul(13) ^ seed).collect() }
    fn a32(seed: u8) -> [u8; 32] { let mut a = [0u8; 32]; a.copy_from_slice(&fill(seed, 32)); a }

    #[test]
    fn dump_sha_hmac() {
        for len in (0..300).chain([511, 512, 513, 1000, 4095, 4096, 4097, 65537].into_iter()) {
            let d = fill((len % 251) as u8, len);
            pr(&format!("sha{}", len), &sha256(&d));
            pr(&format!("hmac{}", len), &hmac(&a32((len % 200) as u8), &d));
        }
    }

    #[test]
    fn dump_history() {
        let (ma, mb) = (a32(1), a32(2));
        let mut a = Secret::trade(&ma, &mb).unwrap();
        let mut b = Secret::trade(&mb, &ma).unwrap();
        pr("v0", &a.value);
        a.save(); b.save();
        // session 1, clean, a initiator
        let (fa, fb, x, t) = (fill(10, 16), fill(11, 20), fill(12, 32), b"names:A,B".to_vec());
        let o = a.offer(&fa).unwrap();
        let (mut hb, pb) = b.answer(&fa, &fb, &x, &t).unwrap();
        let (mut ha, pa) = o.open(&fb, &x, &t).unwrap();
        pr("s1_pb", &pb); pr("s1_pa", &pa);
        assert_eq!(ha.accept(&pb), Ok(None)); assert_eq!(hb.accept(&pa), Ok(None));
        let ka = ha.finish().unwrap().unwrap(); let kb = hb.finish().unwrap().unwrap();
        assert_eq!(ka, kb); pr("s1_key", &ka); pr("v1", &a.value);
        a.save(); b.save();
        // session 2: a's proof lost; a finishes, b does not
        let (fa, fb, x, t) = (fill(20, 17), fill(21, 16), fill(22, 40), b"names:A,B;2".to_vec());
        let o = a.offer(&fa).unwrap();
        let (hb, pb) = b.answer(&fa, &fb, &x, &t).unwrap();
        let (mut ha, pa) = o.open(&fb, &x, &t).unwrap();
        pr("s2_pb", &pb); pr("s2_pa", &pa);
        assert_eq!(ha.accept(&pb), Ok(None)); drop(hb);
        let ka = ha.finish().unwrap().unwrap(); pr("s2_key", &ka); pr("a_v2", &a.value);
        a.save(); b.save();
        // session 3: b initiator, b behind
        let (fb, fa, x, t) = (fill(30, 16), fill(31, 16), fill(32, 33), b"names:B,A;3".to_vec());
        let o = b.offer(&fb).unwrap();
        let (mut ha, pa) = a.answer(&fb, &fa, &x, &t).unwrap();
        let (mut hb, pb) = o.open(&fa, &x, &t).unwrap();
        pr("s3_pa", &pa); pr("s3_pb", &pb);
        let pb2 = hb.accept(&pa).unwrap().unwrap(); pr("s3_pb2", &pb2);
        assert_eq!(ha.accept(&pb), Err(Refusal::Unconfirmed));
        assert_eq!(ha.accept(&pb2), Ok(None));
        let ka = ha.finish().unwrap().unwrap(); let kb = hb.finish().unwrap().unwrap();
        assert_eq!(ka, kb); pr("s3_key", &ka); pr("v3", &a.value); assert_eq!(a.value, b.value);
        a.save(); b.save();
        // a later round over three roads, split by a for b
        let joined = a32(40);
        let shares = round_split(77, &joined, &[a32(41).to_vec(), a32(42).to_vec()]).unwrap();
        let roads = vec![
            Road { relays: vec![Relay { device: 0x0102030405060708, owner: 9 }], met: vec![true, false], shaped: vec![true, true] },
            Road { relays: vec![Relay { device: 2, owner: 20 }, Relay { device: 3, owner: 30 }], met: vec![true; 3], shaped: vec![false, true, true] },
            Road { relays: vec![Relay { device: 4, owner: 40 }], met: vec![true; 2], shaped: vec![true; 2] },
        ];
        let ctx = round_context(77, true, b"device-A", b"dev-B", &roads);
        pr("ctx_later", &ctx);
        let r = round_value(&joined, &ctx); pr("r_later", &r);
        pr("ctx_first", &round_context(77, false, b"device-A", b"dev-B", &roads));
        pr("r_first", &round_value(&joined, &round_context(77, false, b"device-A", b"dev-B", &roads)));
        a.hold_round(r).unwrap();
        let mut j = RoundJoin::new(77, 3).unwrap();
        for (i, s) in shares.iter().enumerate() { j.add(i as u16, s).unwrap(); }
        j.take_later(&mut b, b"device-A", b"dev-B", &roads).unwrap();
        assert_eq!(b.round, Some(r));
        pr("a_state_held", &a.save()); b.save();
        // round confirmation: a initiator; a confirms and mixes; a's proof lost
        let (fa, fb, t) = (fill(50, 16), fill(51, 16), b"names:A,B;r".to_vec());
        let o = a.offer_round(&fa).unwrap();
        let (hb, pb) = b.answer_round(&fa, &fb, &t).unwrap();
        let (mut ha, pa) = o.open_round(&fb, &t).unwrap();
        pr("r_pb", &pb); pr("r_pa", &pa);
        assert_eq!(ha.accept(&pb), Ok(None)); drop(hb);
        assert_eq!(ha.finish().unwrap(), None); pr("a_mixed", &a.value);
        pr("a_state_mixed", &a.save()); b.save();
        // session 5: a initiator on the mixed chain; b finds it by the mix
        let (fa, fb, x, t) = (fill(60, 16), fill(61, 16), fill(62, 32), b"names:A,B;5".to_vec());
        let o = a.offer(&fa).unwrap();
        let (mut hb, pb) = b.answer(&fa, &fb, &x, &t).unwrap();
        let (mut ha, pa) = o.open(&fb, &x, &t).unwrap();
        pr("s5_pb", &pb); pr("s5_pa", &pa);
        assert_eq!(ha.accept(&pb), Err(Refusal::Unconfirmed));
        let pb2 = hb.accept(&pa).unwrap().unwrap(); pr("s5_pb2", &pb2);
        assert_eq!(ha.accept(&pb2), Ok(None));
        let ka = ha.finish().unwrap().unwrap(); let kb = hb.finish().unwrap().unwrap();
        assert_eq!(ka, kb); pr("s5_key", &ka);
        pr("a_state_end", &a.save()); pr("b_state_end", &b.save());
    }
}
