// The ninth read's claims reader: the lines it added inside 'mod tests' of its copy of cirislink.rs
// (version 10, history/cirislink_v10.rs). Put them just before the reference's last line, the '}'
// that closes 'mod tests'.



    /// Blind 9: a copier (it holds a copy of B's stored state and breaks nothing) that is on every
    /// road of a later round. A round's confirmation has no exchange in it, so nothing but the
    /// secret says who is at the far end: the copier answers A's request for the round's
    /// confirmation in B's name, A mixes a round B never held, and the pair never confirms again.
    #[test]
    fn blind9_a_copier_on_every_road_of_a_later_round_parts_the_pair() {
        let (mut a, mut b) = proven_pair();
        let b_copy = b.save();                                     // the copier's copy of B's secret
        // A later round split for A in B's name: the copier is on every road, so it fills every
        // place (or reads every share of a round A split) and knows the value. B holds nothing of it.
        let roads = three_roads();
        let joined = [0x77u8; 32];
        let shares = round_split(9, &joined, &[[0x11u8; 32].to_vec(), [0x22u8; 32].to_vec()]).unwrap();
        let mut j = RoundJoin::new(9, 3).unwrap();
        for (i, sh) in shares.iter().enumerate() { j.add(i as u16, sh).unwrap(); }
        j.take_later(&mut a, b"B", b"A", &roads).unwrap(); store(&a);
        let r = round_value(&joined, &round_context(9, true, b"B", b"A", &roads));
        // The copier, as B, answers A's request for the round's confirmation (or offers it).
        let mut c = Secret::load(&b_copy).unwrap();
        c.hold_round(r).unwrap(); store(&c);
        let (ka, kc) = run(&mut a, &mut c, true, b"", b"A,B", NONE);
        assert_eq!((ka, kc), (Some(None), Some(None)));            // A confirmed and mixed the round in
        assert!(!a.holds_round() && !b.holds_round());
        // A and B, who keep every rule, never confirm again, whichever offers
        for i in 0..6u8 {
            assert_eq!(run(&mut a, &mut b, false, X, &[b's', i], NONE), (None, None));
            assert_eq!(run(&mut b, &mut a, false, X, &[b'u', i], NONE), (None, None));
        }
        // and the copier holds A's new value: the round healed nothing and parted the pair
        assert_eq!(a.value, c.value);
    }


    #[test]
    fn blind9_fuzz_join_context_exclusive() {
        let mut g = Rng(0x5eed9);
        for _ in 0..200_000 {
            let n = g.n(6) as u16; let id = g.n(4);
            if let Ok(mut j) = RoundJoin::new(id, n) {
                for _ in 0..g.n(8) {
                    let l = [0usize, 1, 31, 32, 33][g.n(5) as usize];
                    let sh = lock::Share { pad_id: g.n(4), index: g.n(7) as u16, n: g.n(6) as u16, bytes: g.b(l) };
                    let _ = j.add(g.n(7) as u16, &sh);
                }
                let roads: Vec<Road> = (0..g.n(6)).map(|_| { let k = g.n(3) as usize; Road { relays: (0..k).map(|_| Relay { device: g.n(5), owner: g.n(5) }).collect(), met: (0..g.n(4)).map(|_| g.n(2) == 1).collect(), shaped: (0..g.n(4)).map(|_| g.n(2) == 1).collect() } }).collect();
                let _ = exclusive(&roads);
                let (al, bl) = (g.n(3) as usize, g.n(3) as usize); let (f, t) = (g.b(al), g.b(bl));
                let _ = round_context(id, g.n(2) == 1, &f, &t, &roads);
                if g.n(2) == 0 { let _ = j.take_first(&f, &t, &roads); } else { let (mut a, _) = pair(); let _ = j.take_later(&mut a, &f, &t, &roads); }
            }
        }
    }

    // ---------------------------------------------------------------- blind 9: dump for an independent implementation
    struct Rng(u64);
    impl Rng {
        fn u(&mut self) -> u64 { self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15); let mut z = self.0; z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9); z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb); z ^ (z >> 31) }
        fn n(&mut self, n: u64) -> u64 { self.u() % n }
        fn b(&mut self, len: usize) -> Vec<u8> { (0..len).map(|_| self.u() as u8).collect() }
        fn b32(&mut self) -> [u8; 32] { let mut o = [0u8; 32]; o.copy_from_slice(&self.b(32)); o }
    }
    fn mk(value: [u8; 32], round: Option<[u8; 32]>) -> Secret { Secret { value, round, round_clear: false, proven: true, settled: true, strong: true, frozen: false, saved: std::cell::Cell::new(true) } }
    fn res(r: &Result<Option<[u8; 32]>, Refusal>) -> String { match r { Ok(None) => "none".into(), Ok(Some(p)) => format!("some:{}", hex(p)), Err(e) => format!("err:{:?}", e) } }

    #[test]
    fn zz_blind9_dump() {
        let Ok(path) = std::env::var("BLIND9_DUMP") else { return };
        let n: u64 = std::env::var("BLIND9_N").ok().and_then(|v| v.parse().ok()).unwrap_or(500);
        let mut out = String::new();
        let mut g = Rng(0x0b11d9);
        // derivations
        for _ in 0..n {
            let v = g.b32(); let kind = g.n(2) as u8; let xl = g.n(70) as usize; let x = g.b(xl);
            let (fl, rl, tl) = (g.n(40) as usize, g.n(40) as usize, g.n(40) as usize);
            let (fi, fr, rest) = (g.b(fl), g.b(rl), g.b(tl)); let r = g.b32();
            let t = whole_transcript(&fi, &fr, &rest);
            let m = mid(&v, kind, &x); let p = prk(&m, &t);
            assert_eq!(p, prk_under(&v, kind, &x, &t));
            out += &format!("D {} {} {} {} {} {} {} | {} {} {} {} {} {} {} {} {}\n", hex(&v), kind, hex(&x), hex(&fi), hex(&fr), hex(&rest), hex(&r),
                hex(&step(&v)), hex(&kx(&v, kind)), hex(&m), hex(&t), hex(&p), hex(&mixed(&v, &r)), hex(&hmac(&p, &[T_KEY])), hex(&proof_of(&p, Role::Initiator)), hex(&proof_of(&p, Role::Responder)));
        }
        // round contexts and values
        for _ in 0..n {
            let joined = g.b32(); let name = g.u(); let later = g.n(2) == 1;
            let (al, bl) = (g.n(10) as usize, g.n(10) as usize); let (from, to) = (g.b(al), g.b(bl));
            let roads: Vec<Road> = (0..g.n(5)).map(|_| {
                let relays: Vec<Relay> = (0..g.n(4)).map(|_| Relay { device: g.u() >> g.n(64), owner: g.u() >> g.n(64) }).collect();
                let met: Vec<bool> = (0..g.n(6)).map(|_| g.n(2) == 1).collect();
                let shaped: Vec<bool> = (0..g.n(6)).map(|_| g.n(2) == 1).collect();
                Road { relays, met, shaped } }).collect();
            let enc: Vec<String> = roads.iter().map(|r| format!("{};{};{}",
                r.relays.iter().map(|x| format!("{}:{}", x.device, x.owner)).collect::<Vec<_>>().join(","),
                r.met.iter().map(|b| if *b { '1' } else { '0' }).collect::<String>(),
                r.shaped.iter().map(|b| if *b { '1' } else { '0' }).collect::<String>())).collect();
            let ctx = round_context(name, later, &from, &to, &roads);
            out += &format!("R {} {} {} {} {} [{}] | {} {}\n", hex(&joined), name, later as u8, hex(&from), hex(&to), enc.join("/"), hex(&ctx), hex(&round_value(&joined, &ctx)));
        }
        // save, with any flags
        for _ in 0..n {
            let value = g.b32(); let round = if g.n(2) == 1 { Some(g.b32()) } else { None };
            let s = Secret { value, round, round_clear: g.n(2) == 1, proven: g.n(2) == 1, settled: g.n(2) == 1, strong: g.n(2) == 1, frozen: g.n(2) == 1, saved: std::cell::Cell::new(false) };
            out += &format!("S {} {} {} {} {} {} {} | {}\n", s.proven as u8, s.round.is_some() as u8, s.settled as u8, s.strong as u8, s.frozen as u8, hex(&value), round.map_or("-".to_string(), |r| hex(&r)), hex(&s.save()));
        }
        // load, of saved and mutated states
        for _ in 0..n * 4 {
            let mut value = g.b32(); if g.n(10) == 0 { value = [0u8; 32]; }
            let round = match g.n(3) { 0 => None, 1 => Some(g.b32()), _ => Some([0u8; 32]) };
            let s = Secret { value, round, round_clear: false, proven: g.n(2) == 1, settled: g.n(2) == 1, strong: g.n(2) == 1, frozen: g.n(2) == 1, saved: std::cell::Cell::new(false) };
            let mut b = s.save();
            match g.n(6) {
                0 => {}
                1 => { let i = g.n(78) as usize; b[i] ^= 1 << g.n(8); }
                2 => { let i = g.n(6) as usize; b[i] = g.n(4) as u8; let c = hmac(&K_STATE, &b[..STATE_BODY]); b[STATE_BODY..].copy_from_slice(&c[..8]); }
                3 => { for x in b[38..70].iter_mut() { *x = 0; } let c = hmac(&K_STATE, &b[..STATE_BODY]); b[STATE_BODY..].copy_from_slice(&c[..8]); }
                4 => { let l = g.n(90) as usize; b.resize(l, 0x08); }
                _ => { b[38] = g.n(3) as u8; let c = hmac(&K_STATE, &b[..STATE_BODY]); b[STATE_BODY..].copy_from_slice(&c[..8]); }
            }
            let r = match Secret::load(&b) { Ok(s) => format!("ok {} {} {} {} {} {} {}", s.proven as u8, s.round.is_some() as u8, s.settled as u8, s.strong as u8, s.frozen as u8, hex(&s.value), s.round.map_or("-".to_string(), |r| hex(&r))), Err(e) => format!("err {:?}", e) };
            out += &format!("L {} | {}\n", if b.is_empty() { "-".to_string() } else { hex(&b) }, r);
        }
        // accept and finish, through the public calls
        for _ in 0..n * 2 {
            let u = g.b32(); let round_kind = g.n(3) == 0; let r = g.b32();
            let held = round_kind || g.n(2) == 1;
            let xl = 32 + g.n(20) as usize; let x = g.b(xl);
            let (l1, l2, l3) = (16 + g.n(10) as usize, 16 + g.n(10) as usize, g.n(20) as usize); let (fi, fr, rest) = (g.b(l1), g.b(l2), g.b(l3));
            // the far end's value: one of the reachable shapes, or none
            let (w, how) = match g.n(4) {
                0 => { let k = g.n(7); let mut w = u; for _ in 0..k { w = step(&w); } (w, format!("ahead{}", k)) }
                1 | 2 => { let (b_, a_) = (g.n(6), g.n(6)); let mut w = u; for _ in 0..b_ { w = step(&w); } w = mixed(&w, &r); for _ in 0..a_ { w = step(&w); } (w, format!("mixed{}+{}", b_, a_)) }
                _ => (g.b32(), "random".to_string()),
            };
            let me_init = g.n(2) == 1;
            let mut me = mk(u, if held { Some(r) } else { None });
            let mut far = mk(w, if round_kind { Some(r) } else { None });
            let theirs = if round_kind {
                if me_init { far.answer_round(&fi, &fr, &rest).unwrap().1 } else { far.offer_round(&fi).unwrap().open_round(&fr, &rest).unwrap().1 }
            } else {
                if me_init { far.answer(&fi, &fr, &x, &rest).unwrap().1 } else { far.offer(&fi).unwrap().open(&fr, &x, &rest).unwrap().1 }
            };
            let (mut att, mine) = if round_kind {
                if me_init { me.offer_round(&fi).unwrap().open_round(&fr, &rest).unwrap() } else { me.answer_round(&fi, &fr, &rest).unwrap() }
            } else {
                if me_init { me.offer(&fi).unwrap().open(&fr, &x, &rest).unwrap() } else { me.answer(&fi, &fr, &x, &rest).unwrap() }
            };
            let a = att.accept(&theirs);
            let after = (att.s.value, att.s.round, att.s.settled);
            let fin = if att.confirmed() { match att.finish() { Ok(Some(k)) => format!("key:{}", hex(&k)), Ok(None) => "nokey".into(), Err(e) => format!("err:{:?}", e) } } else { drop(att); "unconfirmed".into() };
            out += &format!("A {} {} {} {} {} {} {} {} {} {} | {} {} {} {} {} {} {} {}\n", hex(&u), hex(&w), how, round_kind as u8, held as u8, hex(&r), me_init as u8, hex(&x), hex(&fi), hex(&fr),
                if rest.is_empty() { "-".to_string() } else { hex(&rest) }, hex(&mine), hex(&theirs), res(&a), hex(&after.0), after.1.map_or("-".to_string(), |r| hex(&r)), after.2 as u8, fin + &format!(" {} {}", hex(&me.value), me.round.map_or("-".to_string(), |r| hex(&r))));
        }
        std::fs::write(path, out).unwrap();
    }
