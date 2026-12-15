// The eleventh read's claims reader: the lines it added inside 'mod tests' of its copy of cirislink.rs
// (version 12, history/cirislink_v12.rs). Put them just before the reference's last line, the '}'
// that closes 'mod tests'.

    // ---- blind11 claims: a dump for an independent implementation
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 }
        fn bytes(&mut self, n: usize) -> Vec<u8> { (0..n).map(|_| self.next() as u8).collect() }
        fn b32(&mut self) -> [u8; 32] { let mut b = [0u8; 32]; b.copy_from_slice(&self.bytes(32)); b }
        fn upto(&mut self, n: u64) -> u64 { self.next() % n }
    }
    #[test]
    fn blind11_dump() {
        use std::io::Write;
        let mut f = std::fs::File::create("dump.txt").unwrap();
        let mut g = Rng(0x9e3779b97f4a7c15);
        for _case in 0..400 {
            let v = g.b32();
            let kind = g.upto(2) as u8;
            let xl = 32 + g.upto(50) as usize; let x = g.bytes(xl);
            let fil = 16 + g.upto(30) as usize; let fi = g.bytes(fil);
            let frl = 16 + g.upto(30) as usize; let fr = g.bytes(frl);
            let rl = g.upto(60) as usize; let rest = g.bytes(rl);
            let r = g.b32(); let joined = g.b32();
            let rid = g.next(); let later = g.upto(2) == 1;
            let fl = g.upto(12) as usize; let from = g.bytes(fl);
            let tl = g.upto(12) as usize; let to = g.bytes(tl);
            let nroads = g.upto(4) as usize;
            let mut roads = Vec::new();
            let mut rdesc = String::new();
            for _ in 0..nroads {
                let nrel = g.upto(4) as usize;
                let relays: Vec<Relay> = (0..nrel).map(|_| Relay { device: g.next(), owner: g.next() }).collect();
                let ml = g.upto(6) as usize; let met: Vec<bool> = (0..ml).map(|_| g.upto(2) == 1).collect();
                let sl = g.upto(6) as usize; let shaped: Vec<bool> = (0..sl).map(|_| g.upto(2) == 1).collect();
                rdesc.push_str(&format!("{}/", relays.iter().map(|r| format!("{:016x}.{:016x}", r.device, r.owner)).collect::<Vec<_>>().join(",")));
                rdesc.push_str(&format!("{}/", met.iter().map(|b| if *b {"1"} else {"0"}).collect::<String>()));
                rdesc.push_str(&format!("{};", shaped.iter().map(|b| if *b {"1"} else {"0"}).collect::<String>()));
                roads.push(Road { relays, met, shaped });
            }
            let t = whole_transcript(&fi, &fr, &rest);
            let p = prk_under(&v, kind, &x, &t);
            let ctx = round_context(rid, later, &from, &to, &roads);
            let flags: Vec<bool> = (0..5).map(|_| g.upto(2) == 1).collect();
            let s = Secret { value: v, round: if flags[1] { Some(r) } else { None }, round_clear: false, proven: flags[0], settled: flags[2], strong: flags[3], frozen: flags[4], saved: std::cell::Cell::new(false) };
            let st = s.save();
            writeln!(f, "case v={} kind={} x={} fi={} fr={} rest={} r={} joined={} rid={:016x} later={} from={} to={} roads={} flags={}",
                hex(&v), kind, hex(&x), hex(&fi), hex(&fr), hex(&rest), hex(&r), hex(&joined), rid, later as u8, hex(&from), hex(&to), if rdesc.is_empty() {"-".to_string()} else {rdesc}, flags.iter().map(|b| if *b {"1"} else {"0"}).collect::<String>()).unwrap();
            writeln!(f, "out step={} kx0={} kx1={} mid={} prk={} mixed={} key={} pi={} pr={} ctx={} rv={} state={}",
                hex(&step(&v)), hex(&kx(&v, 0)), hex(&kx(&v, 1)), hex(&mid(&v, kind, &x)), hex(&p), hex(&mixed(&v, &r)),
                hex(&hmac(&p, &[T_KEY])), hex(&proof_of(&p, Role::Initiator)), hex(&proof_of(&p, Role::Responder)), hex(&ctx), hex(&round_value(&joined, &ctx)), hex(&st)).unwrap();
            let a_ = g.upto(5) as usize; let b_ = g.upto(5 - a_ as u64) as usize; let plain = g.upto(3) == 0; let c_ = g.upto(6) as usize;
            let mut far = v;
            if plain { for _ in 0..c_ { far = step(&far); } } else { for _ in 0..b_ { far = step(&far); } far = mixed(&far, &r); for _ in 0..a_ { far = step(&far); } }
            let mut me = Secret { value: v, round: Some(r), round_clear: false, proven: true, settled: true, strong: true, frozen: false, saved: std::cell::Cell::new(true) };
            let mut fe = Secret { value: far, round: None, round_clear: false, proven: true, settled: true, strong: true, frozen: false, saved: std::cell::Cell::new(true) };
            let (_hf, pf) = fe.answer(&fi, &fr, &x, &rest).unwrap();
            let (mut hm, pm0) = me.offer(&fi).unwrap().open(&fr, &x, &rest).unwrap();
            let res = hm.accept(&pf);
            let rs = match res { Ok(None) => "same".to_string(), Ok(Some(q)) => format!("moved:{}", hex(&q)), Err(e) => format!("{:?}", e) };
            let st2 = hm.save();
            let key = if hm.confirmed() { hex(&hm.finish().unwrap().unwrap()) } else { drop(hm); "-".to_string() };
            let after = hex(&me.save());
            writeln!(f, "e2e plain={} c={} a={} b={} pf={} pm0={} res={} state={} key={} after={}", plain as u8, c_, a_, b_, hex(&pf), hex(&pm0), rs, hex(&st2), key, after).unwrap();
        }
    }

    /// blind11 claims C2: the attempt that first proves a first round's value can be a round's
    /// confirmation, under the caller's rules. Both ends unproven (every link proof of their
    /// first session lost); condition 3 lets an unproven end that was not traded at contact hold
    /// that session without the secret, and a round's confirmation runs inside it.
    #[test]
    fn blind11_a_first_rounds_value_first_proven_by_a_rounds_confirmation() {
        let v = round_value(&bytes(40), b"ctx");
        let (mut a, mut b) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
        store(&a); store(&b);
        // the session: every proof lost; neither confirms, neither is proven
        let (ka, kb) = run(&mut a, &mut b, false, X, b"session S (exchange only)", [true, true, true]);
        assert!(ka.is_none() && kb.is_none() && !a.proven() && !b.proven());
        // inside S (keys from the exchange alone), a later round is taken and confirmed
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        let (ka, kb) = run(&mut a, &mut b, true, b"", b"session S (exchange only)", NONE);
        assert_eq!((ka, kb), (Some(None), Some(None)));
        // both proven, no session under the value ever confirmed
        assert!(a.proven() && b.proven());
    }
