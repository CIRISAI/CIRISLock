#[cfg(test)]
mod adv_fuzz {
    use super::advc::*;
    struct Rng(u64);
    impl Rng { fn next(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 }
        fn below(&mut self, n: u64) -> u64 { if n == 0 { 0 } else { self.next() % n } }
        fn junk(&mut self, n: usize) -> Vec<u8> { (0..n).map(|_| self.next() as u8).collect() } }
    fn reseal(b: &mut Vec<u8>) { let c = hmac(&K_STATE, &b[..STATE_BODY]); b[STATE_BODY..].copy_from_slice(&c[..STATE - STATE_BODY]); }

    #[test]
    fn f1_load_accepts_exactly_what_save_gives_back() {
        let mut g = Rng(0x1234567);
        let mut accepted = std::collections::BTreeMap::new();
        for i in 0..400_000u64 {
            let len = if i % 50 == 0 { g.below(200) as usize } else { STATE };
            let mut b = g.junk(len);
            if len == STATE {
                // shape the flags often, and the zero patterns
                if g.below(2) == 0 { b[0] = 4; for k in 1..4 { b[k] = g.below(3) as u8; } }
                if g.below(8) == 0 { for x in b[36..68].iter_mut() { *x = 0; } }
                if g.below(16) == 0 { for x in b[4..36].iter_mut() { *x = 0; } }
                if g.below(4) != 0 { reseal(&mut b); }
            }
            let r = std::panic::catch_unwind(|| Secret::load(&b).map(|s| s.save()));
            match r {
                Err(_) => panic!("load panicked on {:?}", b),
                Ok(Ok(back)) => { assert_eq!(back, b, "save(load(b)) != b"); *accepted.entry((b[1], b[2], b[3])).or_insert(0u64) += 1; }
                Ok(Err(_)) => {}
            }
        }
        eprintln!("f1: accepted flag patterns (proven, held, settled): {:?}", accepted);
        assert!(!accepted.contains_key(&(0, 1, 0)) && !accepted.contains_key(&(1, 1, 0)));
    }

    /// Every flag pattern load accepts is one save gives: (proven 0, held 0, settled 0) by an
    /// unproven end that crosses.
    #[test]
    fn f2_unproven_unsettled_no_round_is_reachable() {
        let (mut a, mut b) = pair();
        let r = bytes(80);
        a.hold_round(r).unwrap(); b.hold_round(r).unwrap();
        run(&mut a, &mut b, true, [true, false, true]); // b mixes alone; a holds it
        assert!(b.proven());
        assert!(!a.proven() && a.holds_round());
        let (fi, fb) = (uniq("a"), uniq("b"));
        store(&a); store(&b);
        let (mut hb, _) = b.answer(&fi, &fb, X, b"t").unwrap();
        let (mut ha, pa) = a.offer(&fi).unwrap().open(&fb, X, b"t").unwrap();
        let _ = hb.accept(&pa);
        drop(hb);
        let (_, pb) = { let fi2 = fi.clone(); let _ = fi2; (0, Secret::load(&b.save()).unwrap().answer(&fi, &fb, X, b"t").unwrap().1) };
        assert!(matches!(ha.accept(&pb), Ok(Some(_))), "a crosses");
        let st = ha.save(); drop(ha);
        assert_eq!((st[1], st[2], st[3]), (0, 0, 0));
    }

    #[test]
    fn f3_calls_with_any_input_do_not_panic() {
        let mut g = Rng(0xfeedbeef);
        for i in 0..20_000u64 {
            let (mut a, _) = if i % 2 == 0 { proven_pair() } else { pair() };
            if g.below(2) == 0 { let _ = a.hold_round(bytes((i % 250) as u8 + 1)); store(&a); }
            let l = |g: &mut Rng| { let c = g.below(6); match c { 0 => 0, 1 => 15, 2 => 16, 3 => 31, 4 => 32, _ => g.below(300) as usize } };
            let (n1, n2, n3, n4) = (l(&mut g), l(&mut g), l(&mut g), l(&mut g));
            let (theirs, mine, x, t) = (g.junk(n1), g.junk(n2), g.junk(n3), g.junk(n4));
            let k = g.below(6);
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                match k {
                    0 => { let _ = a.answer(&theirs, &mine, &x, &t).map(|(mut h, _)| { let mut p = [0u8; 32]; p.copy_from_slice(&g.junk(32)); for _ in 0..6 { let _ = h.accept(&p); } let _ = h.finish(); }); }
                    1 => { let _ = a.answer_round(&theirs, &mine, &t).map(|(mut h, _)| { let _ = h.accept(&[0u8; 32]); let _ = h.finish(); }); }
                    2 => { let _ = a.offer(&mine).and_then(|o| o.open(&theirs, &x, &t)).map(|(mut h, p)| { let _ = h.accept(&p); let _ = h.finish(); }); }
                    3 => { let _ = a.offer_round(&mine).and_then(|o| o.open_round(&theirs, &t)); }
                    4 => { let _ = a.offer_round(&mine).and_then(|o| o.open(&theirs, &x, &t)); let _ = a.offer(&mine).and_then(|o| o.open_round(&theirs, &t)); }
                    _ => { let _ = a.void_round(); let _ = a.hold_round([0u8; 32]); let _ = a.save(); }
                }
            }));
            assert!(res.is_ok(), "panic at {i}");
        }
    }

    #[test]
    fn f4_round_join_context_exclusive_do_not_panic() {
        let mut g = Rng(0xabcdef01);
        for i in 0..20_000u64 {
            let nroads = g.below(6) as u16;
            let roads: Vec<Road> = (0..g.below(6)).map(|_| { let nr = g.below(4) as usize; Road { relays: (0..nr).map(|_| Relay { device: g.below(5), owner: g.below(5) }).collect(), met: (0..g.below(6)).map(|_| g.below(4) != 0).collect(), shaped: (0..g.below(6)).map(|_| g.below(4) != 0).collect() } }).collect();
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = exclusive(&roads);
                let (l1, l2) = (g.below(40) as usize, g.below(40) as usize); let (fa, fb) = (g.junk(l1), g.junk(l2)); let _ = round_context(g.next(), g.below(2) == 0, &fa, &fb, &roads);
                if let Ok(mut j) = RoundJoin::new(g.below(3), nroads) {
                    for _ in 0..g.below(12) {
                        let s = lock::Share { pad_id: g.below(3), index: g.below(7) as u16, n: g.below(7) as u16, bytes: Vec::new() }; let ln = if g.below(4) == 0 { g.below(40) as usize } else { 32 }; let s = lock::Share { bytes: g.junk(ln), ..s };
                        let _ = j.add(g.below(7) as u16, &s);
                    }
                    let _ = j.take_first(b"A", b"B", &roads);
                    let (mut s, _) = proven_pair();
                    let _ = j.take_later(&mut s, b"A", b"B", &roads);
                    let _ = j.take_first(b"A", b"B", &roads);
                }
                let nr = g.below(4); let mut rs = Vec::new(); for _ in 0..nr { let ln = if g.below(4) == 0 { 31 } else { 32 }; rs.push(g.junk(ln)); } let _ = round_split(g.next(), &bytes(1), &rs);
            }));
            assert!(res.is_ok(), "panic at {i}");
        }
    }
}
