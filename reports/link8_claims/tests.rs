// The eighth read's claims reader: the test modules it appended to its copy of cirislink.rs
// (version 9, history/cirislink_v9.rs), after the reference's last line.


#[cfg(test)]
mod dump {
    use super::*;
    fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }
    struct R(u64);
    impl R {
        fn n(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 }
        fn b(&mut self, len: usize) -> Vec<u8> { (0..len).map(|_| self.n() as u8).collect() }
        fn a(&mut self) -> [u8; 32] { let mut o = [0u8; 32]; o.copy_from_slice(&self.b(32)); if all_zero(&o) { o[0] = 1; } o }
        fn r(&mut self, lo: usize, hi: usize) -> usize { lo + (self.n() as usize) % (hi - lo + 1) }
    }
    fn mk(v: [u8; 32], round: Option<[u8; 32]>) -> Secret {
        Secret { value: v, round, round_clear: false, proven: false, settled: true, strong: true, frozen: false, saved: std::cell::Cell::new(true) }
    }
    #[test]
    fn dump_derivations() {
        let mut out = String::new();
        let mut g = R(0x9e3779b97f4a7c15);
        for case in 0..300 {
            let v = g.a(); let kind = (g.n() & 1) as u8;
            let l1 = g.r(32, 90); let x = g.b(l1); let l2 = g.r(16, 70); let fi = g.b(l2); let l3 = g.r(16, 70); let fr = g.b(l3); let l4 = g.r(0, 70); let rest = g.b(l4);
            let r = g.a(); let joined = g.a();
            let l5 = g.r(0, 20); let from = g.b(l5); let l6 = g.r(0, 20); let to = g.b(l6);
            let rid = g.n(); let later = g.n() & 1 == 1;
            let nroads = g.r(0, 4);
            let mut roads = Vec::new();
            let mut rdesc = String::new();
            for _ in 0..nroads {
                let nr = g.r(0, 3);
                let relays: Vec<Relay> = (0..nr).map(|_| Relay { device: g.n(), owner: g.n() }).collect();
                let nm = g.r(0, 5); let ns = g.r(0, 5);
                let met: Vec<bool> = (0..nm).map(|_| g.n() & 1 == 1).collect();
                let shaped: Vec<bool> = (0..ns).map(|_| g.n() & 1 == 1).collect();
                rdesc.push_str(&format!("{}:", relays.len()));
                for rl in &relays { rdesc.push_str(&format!("{},{};", rl.device, rl.owner)); }
                rdesc.push_str(":"); for m in &met { rdesc.push(if *m {'1'} else {'0'}); }
                rdesc.push_str(":"); for s in &shaped { rdesc.push(if *s {'1'} else {'0'}); }
                rdesc.push('/');
                roads.push(Road { relays, met, shaped });
            }
            let t = whole_transcript(&fi, &fr, &rest);
            let m = mid(&v, kind, &x);
            let p = prk(&m, &t);
            let ctx = round_context(rid, later, &from, &to, &roads);
            // state
            let flags = [g.n() & 1 == 1, g.n() & 1 == 1, g.n() & 1 == 1, g.n() & 1 == 1, g.n() & 1 == 1];
            let st = Secret { value: v, round: if flags[1] { Some(r) } else { None }, round_clear: false, proven: flags[0], settled: flags[2], strong: flags[3], frozen: flags[4], saved: std::cell::Cell::new(false) };
            let saved = st.save();
            let loaded = match Secret::load(&saved) { Ok(_) => "ok".to_string(), Err(e) => format!("{:?}", e) };
            out.push_str(&format!("D {} v={} kind={} x={} fi={} fr={} rest={} r={} joined={} from={} to={} rid={} later={} roads={} flags={}{}{}{}{} | step={} kx={} mid={} prk={} mixed={} key={} pi={} pr={} ctx={} rv={} state={} load={}\n",
                case, hex(&v), kind, hex(&x), hex(&fi), hex(&fr), hex(&rest), hex(&r), hex(&joined), hex(&from), hex(&to), rid, later as u8, rdesc,
                flags[0] as u8, flags[1] as u8, flags[2] as u8, flags[3] as u8, flags[4] as u8,
                hex(&step(&v)), hex(&kx(&v, kind)), hex(&m), hex(&p), hex(&mixed(&v, &r)), hex(&hmac(&p, &[T_KEY])),
                hex(&proof_of(&p, Role::Initiator)), hex(&proof_of(&p, Role::Responder)), hex(&ctx), hex(&round_value(&joined, &ctx)), hex(&saved), loaded));
        }
        // the search, through the public API: B is k ahead of A, possibly by a mixed round
        for case in 0..400 {
            let v = g.a(); let r = g.a();
            let x = g.b(32); let fi = g.b(16); let fr = g.b(16); let rest = g.b(8);
            let a_holds = g.n() & 1 == 1;
            let kind_round = g.n() % 4 == 0;
            let mode = g.r(0, 2); // 0: steps ahead, 1: mixed then steps, 2: random value
            let a_ = g.r(0, 6); let b_ = g.r(0, 6);
            let bv = match mode {
                0 => { let mut w = v; for _ in 0..a_ { w = step(&w); } w }
                1 => { let mut w = v; for _ in 0..b_ { w = step(&w); } w = mixed(&w, &r); for _ in 0..a_ { w = step(&w); } w }
                _ => g.a(),
            };
            let mut a = mk(v, if a_holds || kind_round { Some(r) } else { None });
            let mut b = mk(bv, if kind_round { Some(r) } else { None });
            let (res, aval, aflags, bproof) = if kind_round {
                let (_ab, pb) = b.answer_round(&fi, &fr, &rest).unwrap();
                let (mut aa, _pa) = a.offer_round(&fi).unwrap().open_round(&fr, &rest).unwrap();
                let res = aa.accept(&pb);
                drop(aa);
                (res, a.value, format!("{}{}", a.round.is_some() as u8, a.settled as u8), pb)
            } else {
                let (_ab, pb) = b.answer(&fi, &fr, &x, &rest).unwrap();
                let (mut aa, _pa) = a.offer(&fi).unwrap().open(&fr, &x, &rest).unwrap();
                let res = aa.accept(&pb);
                drop(aa);
                (res, a.value, format!("{}{}", a.round.is_some() as u8, a.settled as u8), pb)
            };
            let rs = match res { Ok(None) => "own".to_string(), Ok(Some(p)) => format!("moved:{}", hex(&p)), Err(e) => format!("{:?}", e) };
            out.push_str(&format!("S {} v={} r={} x={} fi={} fr={} rest={} aholds={} kindround={} bproof={} | res={} aval={} aflags={}\n",
                case, hex(&v), hex(&r), hex(&x), hex(&fi), hex(&fr), hex(&rest), (a_holds || kind_round) as u8, kind_round as u8, hex(&bproof), rs, hex(&aval), aflags));
        }
        std::fs::write("dump.txt", out).unwrap();
    }
}

#[cfg(test)]
mod machine_dump {
    use super::*;
    fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }
    struct Op { role: Role, kind: u8, transcript: Vec<u8>, x: Vec<u8>, prk: [u8; 32], confirmed: bool, tries: u8, refused: [[u8; 32]; MAX_TRIES as usize] }
    enum H { Idle, Offered(u8, Vec<u8>), Open(Op) }
    struct D { s: Option<Secret>, h: H, stored: Option<Vec<u8>> }
    fn st(d: &D) -> String {
        match &d.s { None => "gone".into(), Some(s) => format!("{} {} {} {} {} {} {} {}", hex(&s.value), s.round.map(|r| hex(&r)).unwrap_or("-".into()), s.round_clear as u8, s.proven as u8, s.settled as u8, s.strong as u8, s.frozen as u8, s.saved.get() as u8) }
    }
    fn kp(a: &Attempt) -> Op { Op { role: a.role, kind: a.kind, transcript: a.transcript.clone(), x: a.x.clone(), prk: a.prk, confirmed: a.confirmed, tries: a.tries, refused: a.refused } }
    fn ag<'a>(s: &'a mut Secret, k: &Op) -> Attempt<'a> { Attempt { s, role: k.role, kind: k.kind, transcript: k.transcript.clone(), x: k.x.clone(), prk: k.prk, confirmed: k.confirmed, tries: k.tries, refused: k.refused } }
    #[test]
    fn machine() {
        let mut out = String::new();
        for seed in 0..400u64 {
            let mut state = seed.wrapping_mul(0x9e3779b97f4a7c15) ^ 0x1234567;
            let mut next = move |n: u64| -> u64 { state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (state >> 33) % n };
            let start = next(3);
            let (a, b) = match start {
                0 => (Secret::trade(&[1; 32], &[2; 32]).unwrap(), Secret::trade(&[2; 32], &[1; 32]).unwrap()),
                1 => (Secret::from_round([7; 32]).unwrap(), Secret::from_round([7; 32]).unwrap()),
                _ => (Secret::from_round([7; 32]).unwrap(), Secret::from_round([8; 32]).unwrap()),
            };
            out.push_str(&format!("SEED {} {}\n", seed, start));
            let mut d = [D { s: Some(a), h: H::Idle, stored: None }, D { s: Some(b), h: H::Idle, stored: None }];
            let mut offers: [Vec<(u8, Vec<u8>)>; 2] = [vec![], vec![]];
            let mut replies: [Vec<(Vec<u8>, Vec<u8>)>; 2] = [vec![], vec![]];
            let mut proofs: [Vec<[u8; 32]>; 2] = [vec![], vec![]];
            let mut ctr = 0u32;
            for _ in 0..150 {
                let e = next(2) as usize; let f = 1 - e;
                let r40 = next(44);
                let op = match r40 { 0..=5 => 0, 6..=7 => 1, 8..=13 => 2, 14..=19 => 3, 20..=25 => 4, 26..=28 => 6, 29 => 7, 30 => 8, 31 => 9, 32 => 10, 33 => 11, 34 => 12, 35 => 13, 36..=40 => 14, 41 => 15, _ => 16 };
                ctr += 1;
                let fresh = { let mut v = b"fresh-bytes.....".to_vec(); v.extend_from_slice(&ctr.to_be_bytes()); v };
                let x = vec![0x58u8; 32];
                let t = b"t".to_vec();
                if d[e].s.is_none() { if op == 16 { let s = Secret::from_round([7; 32]).unwrap(); d[e].s = Some(s); out.push_str(&format!("OP {} renew -> ok | {}\n", e, st(&d[e]))); } continue; }
                let h = std::mem::replace(&mut d[e].h, H::Idle);
                let res: String = match (op, h) {
                    (0, H::Idle) | (1, H::Idle) => {
                        let kind = if op == 1 { 1 } else { 0 };
                        let s = d[e].s.as_mut().unwrap();
                        let r = if kind == 1 { s.offer_round(&fresh).map(|_| ()) } else { s.offer(&fresh).map(|_| ()) };
                        match r { Ok(()) => { offers[e].push((kind, fresh.clone())); d[e].h = H::Offered(kind, fresh.clone()); format!("offer {} {} -> ok", kind, hex(&fresh)) }
                                  Err(z) => format!("offer {} {} -> {:?}", kind, hex(&fresh), z) }
                    }
                    (2, H::Idle) => {
                        if offers[f].is_empty() { continue; }
                        let (kind, theirs) = offers[f][offers[f].len() - 1 - (next(offers[f].len() as u64 + 0).min(1)) as usize].clone();
                        let s = d[e].s.as_mut().unwrap();
                        let r = if kind == 1 { s.answer_round(&theirs, &fresh, &t) } else { s.answer(&theirs, &fresh, &x, &t) };
                        match r { Ok((att, p)) => { let k = kp(&att); drop(att); replies[e].push((theirs.clone(), fresh.clone())); proofs[e].push(p); d[e].h = H::Open(k); format!("answer {} {} {} -> {}", kind, hex(&theirs), hex(&fresh), hex(&p)) }
                                  Err(z) => format!("answer {} {} {} -> {:?}", kind, hex(&theirs), hex(&fresh), z) }
                    }
                    (3, H::Offered(kind, mine)) => {
                        let fits: Vec<Vec<u8>> = replies[f].iter().filter(|r| r.0 == mine).map(|r| r.1.clone()).collect();
                        if fits.is_empty() { d[e].h = H::Offered(kind, mine); continue; }
                        let theirs = fits[next(fits.len() as u64) as usize].clone();
                        let s = d[e].s.as_mut().unwrap();
                        let o = if kind == 1 { s.offer_round(&mine) } else { s.offer(&mine) };
                        let o = match o { Ok(o) => o, Err(z) => { out.push_str(&format!("NOTE reoffer {:?}\n", z)); continue; } };
                        let r = if kind == 1 { o.open_round(&theirs, &t) } else { o.open(&theirs, &x, &t) };
                        match r { Ok((att, p)) => { let k = kp(&att); drop(att); proofs[e].push(p); d[e].h = H::Open(k); format!("open {} {} {} -> {}", kind, hex(&mine), hex(&theirs), hex(&p)) }
                                  Err(z) => format!("open {} -> {:?}", kind, z) }
                    }
                    (4, H::Open(k)) | (5, H::Open(k)) => {
                        let p = match next(6) { 0 => { let mut j = [0u8; 32]; for b in j.iter_mut() { *b = next(256) as u8; } j }
                                                1 if !proofs[e].is_empty() => proofs[e][next(proofs[e].len() as u64) as usize],
                                                _ if !proofs[f].is_empty() => proofs[f][proofs[f].len() - 1 - next(proofs[f].len().min(2) as u64) as usize],
                                                _ => { d[e].h = H::Open(k); continue } };
                        let s = d[e].s.as_mut().unwrap();
                        let mut a = ag(s, &k); let r = a.accept(&p); let k2 = kp(&a); drop(a);
                        if let Ok(Some(np)) = r { proofs[e].push(np); }
                        d[e].h = H::Open(k2);
                        format!("accept {} -> {}", hex(&p), match r { Ok(None) => "own".into(), Ok(Some(np)) => format!("moved {}", hex(&np)), Err(z) => format!("{:?}", z) })
                    }
                    (6, H::Open(k)) => {
                        let s = d[e].s.as_mut().unwrap();
                        let r = ag(s, &k).finish();
                        if r.is_err() { d[e].h = H::Open(k); }
                        format!("finish -> {}", match r { Ok(Some(key)) => format!("key {}", hex(&key)), Ok(None) => "none".into(), Err(z) => format!("{:?}", z) })
                    }
                    (7, h) => { drop(h); "drophalf -> ok".into() }
                    (8, H::Idle) => { let v = [100 + next(3) as u8; 32]; let r = d[e].s.as_mut().unwrap().hold_round(v); format!("hold {} -> {}", hex(&v), match r { Ok(()) => "ok".into(), Err(z) => format!("{:?}", z) }) }
                    (9, H::Idle) => { let r = d[e].s.as_mut().unwrap().void_round(); format!("void -> {}", match r { Ok(()) => "ok".into(), Err(z) => format!("{:?}", z) }) }
                    (10, H::Idle) => { let r = d[e].s.as_mut().unwrap().freeze(); format!("freeze -> {}", match r { Ok(()) => "ok".into(), Err(z) => format!("{:?}", z) }) }
                    (11, H::Idle) => { let s = d[e].s.take().unwrap(); match s.answer_clear() { Clear::Kept(s) => { d[e].s = Some(s); "answer_clear -> Kept".into() } Clear::Unsaved(s) => { d[e].s = Some(s); "answer_clear -> Unsaved".into() } Clear::Dropped => "answer_clear -> Dropped".into() } }
                    (12, H::Idle) => { d[e].s.as_mut().unwrap().heard_kept(); "heard_kept -> ok".into() }
                    (13, H::Idle) => { let s = d[e].s.take().unwrap(); match s.heard_dropped() { Some(s) => { d[e].s = Some(s); "heard_dropped -> kept".into() } None => "heard_dropped -> dropped".into() } }
                    (14, h) => { let b = match &h { H::Open(k) => ag(d[e].s.as_mut().unwrap(), k).save(), _ => d[e].s.as_ref().unwrap().save() }; d[e].h = h; d[e].stored = Some(b.clone()); format!("save -> {}", hex(&b)) }
                    (15, H::Idle) => { match &d[e].stored { None => continue, Some(b) => match Secret::load(b) { Ok(s) => { d[e].s = Some(s); "load -> ok".into() } Err(z) => format!("load -> {:?}", z) } } }
                    (_, h) => { d[e].h = h; continue }
                };
                out.push_str(&format!("OP {} {} | {}\n", e, res, st(&d[e])));
            }
        }
        std::fs::write("machine.txt", out).unwrap();
    }
}

#[cfg(test)]
mod claims_findings {
    use super::*;
    fn roads2() -> Vec<Road> { (0..2).map(|i| Road { relays: vec![Relay { device: 10 + i, owner: 20 + i }], met: vec![true; 2], shaped: vec![true; 2] }).collect() }
    fn join(round_id: u64, from: &[u8], to: &[u8]) -> Result<Secret, Refusal> {
        let shares = round_split(round_id, &[9u8; 32], &[vec![3u8; 32]]).unwrap();
        let mut j = RoundJoin::new(round_id, 2).unwrap();
        for s in &shares { j.add(s.index, s).unwrap(); }
        j.take_first(from, to, &roads2())
    }
    /// GAP: "sorts first, byte by byte" does not say where a name that is a proper prefix of the
    /// other sorts. The reference puts it first (Rust slice order): "ab" splits with even names.
    #[test]
    fn a_prefix_name_sorts_first_in_the_reference() {
        assert!(join(2, b"ab", b"abc").is_ok());
        assert_eq!(join(3, b"ab", b"abc").err(), Some(Refusal::Malformed));
        assert!(join(3, b"abc", b"ab").is_ok());
        // an implementer that compares the common prefix and calls a tie "not first" refuses both
        // honest rounds above with the other bit; one that orders by length first agrees here but
        // differs on b"b" vs b"ab":
        assert!(join(3, b"b", b"ab").is_ok()); // Rust: "b" > "ab"; length-first would say "b" < "ab"
    }
}
