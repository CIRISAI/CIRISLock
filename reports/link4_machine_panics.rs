
#[cfg(test)]
mod blind4_panics {
    use super::*;
    struct Rng(u64);
    impl Rng { fn n(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 } fn b(&mut self, k: u64) -> u64 { self.n() % k } }
    fn reseal(b: &mut Vec<u8>) { let c = hmac(&K_STATE, &b[..STATE_BODY]); b[STATE_BODY..].copy_from_slice(&c[..STATE - STATE_BODY]); }

    #[test]
    fn load_and_use_random_states() {
        let mut g = Rng(0x9e3779b97f4a7c15);
        let (mut acc, mut shapes) = (0u32, std::collections::BTreeSet::new());
        for _ in 0..200_000 {
            let mut b = vec![0u8; STATE];
            for x in b.iter_mut() { *x = g.n() as u8; }
            b[0] = 4; b[1] = (g.b(3)) as u8; b[2] = g.b(3) as u8; b[3] = g.b(3) as u8;
            if g.b(4) == 0 { for x in b[36..68].iter_mut() { *x = 0; } }
            if g.b(50) == 0 { for x in b[4..36].iter_mut() { *x = 0; } }
            if g.b(10) != 0 { reseal(&mut b); }
            let l = Secret::load(&b);
            if let Ok(mut s) = l {
                acc += 1; shapes.insert((b[1], b[2], b[3]));
                assert_eq!(s.save(), b, "load then save gives the bytes back");
                let x = [7u8; 32];
                let _ = s.void_round();
                { if let Ok((mut a, _)) = s.open(Role::Initiator, &x, b"t") { for _ in 0..6 { let mut p = [0u8; 32]; for q in p.iter_mut() { *q = g.n() as u8; } let _ = a.accept(&p); } let _ = a.finish(); } }
                { if let Ok((mut a, _)) = s.open_round(Role::Responder, b"t") { let mut p = [0u8; 32]; p[0] = 1; let _ = a.accept(&p); let _ = a.finish(); } }
                let _ = s.hold_round([3u8; 32]);
            }
        }
        println!("accepted {acc}; flag shapes (proven, held, settled): {:?}", shapes);
    }

    /// (proven 0, held 0, settled 0) is a state `save` gives: an unproven end that crossed by accept
    #[test]
    fn unproven_unsettled_is_reachable() {
        let v = round_value(&[9u8; 32], b"c");
        let (mut a, mut b) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
        a.hold_round([5u8; 32]).unwrap(); b.hold_round([5u8; 32]).unwrap(); a.save(); b.save();
        { let (mut ar, pr) = b.open_round(Role::Responder, b"r").unwrap(); let (mut ai, pi) = a.open_round(Role::Initiator, b"r").unwrap();
          assert_eq!(ai.accept(&pr), Ok(None)); ai.finish().unwrap(); let _ = (ar.accept(&[0u8;32]), pi); }
        a.save();
        let st;
        { let (_, pa) = a.open(Role::Initiator, &[7u8; 32], b"s").unwrap();
          let (mut ab, _) = b.open(Role::Responder, &[7u8; 32], b"s").unwrap();
          assert!(matches!(ab.accept(&pa), Ok(Some(_)))); st = ab.save(); }
        assert_eq!(&st[1..4], &[0, 0, 0]);
    }

    #[test]
    fn roundjoin_and_context_and_exclusive_random() {
        let mut g = Rng(12345);
        for _ in 0..100_000 {
            let n = g.b(6) as u16;
            let id = g.b(3);
            let mut j = match RoundJoin::new(id, n) { Ok(j) => j, Err(_) => continue };
            for _ in 0..g.b(12) {
                let len = if g.b(8) == 0 { g.b(40) as usize } else { 32 };
                let s = lock::Share { pad_id: g.b(3), index: g.b(7) as u16, n: g.b(7) as u16, bytes: (0..len).map(|_| g.n() as u8).collect() };
                let _ = j.add(g.b(7) as u16, &s);
            }
            let roads: Vec<Road> = (0..g.b(7)).map(|_| { let k = g.b(4) as usize; Road { relays: (0..k).map(|_| Relay { device: g.b(5), owner: g.b(5) }).collect(), met: (0..(k + g.b(3) as usize)).map(|_| g.b(5) != 0).collect(), shaped: (0..(k + g.b(3) as usize)).map(|_| g.b(5) != 0).collect() } }).collect();
            let _ = exclusive(&roads);
            let _ = round_context(id, g.b(2) == 0, b"A", &vec![1u8; g.b(70) as usize], &roads);
            match g.b(3) { 0 => { let _ = j.take_first(b"A", b"B", &roads); let _ = j.take_first(b"A", b"B", &roads); }
                           _ => { let mut s = Secret::trade(&[1u8; 32], &[2u8; 32]).unwrap(); let _ = j.take_later(&mut s, b"A", b"B", &roads); let _ = j.take_later(&mut s, b"A", b"B", &roads); } }
        }
        let _ = RoundJoin::new(1, u16::MAX).unwrap();
    }
}
