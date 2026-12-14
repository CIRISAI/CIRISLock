// The seventh read's claims reader: what it added inside 'mod tests' of its copy of cirislink.rs
// (version 8, history/cirislink_v8.rs), after PARTED_WITH_REUSE: put these lines just before
// the reference's last line, the '}' that closes 'mod tests'.


    // ---------------------------------------------------------------- blind7 claims: dump test
    fn unhex(s: &str) -> Vec<u8> { if s == "-" { return Vec::new(); } (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }
    fn a32(s: &str) -> [u8; 32] { let v = unhex(s); let mut a = [0u8; 32]; a.copy_from_slice(&v); a }
    fn hx(b: &[u8]) -> String { if b.is_empty() { "-".into() } else { hex(b) } }
    #[test]
    fn blind7_dump() {
        let path = match std::env::var("LINK_CASES") { Ok(p) => p, Err(_) => return };
        let out_path = std::env::var("LINK_OUT").unwrap();
        let mut out = String::new();
        for line in std::fs::read_to_string(path).unwrap().lines() {
            let f: Vec<&str> = line.split(' ').collect();
            match f[0] {
                "D" => {
                    let kind: u8 = f[1].parse().unwrap();
                    let v = a32(f[2]); let x = unhex(f[3]); let fi = unhex(f[4]); let fr = unhex(f[5]); let rest = unhex(f[6]); let r = a32(f[7]);
                    let t = whole_transcript(&fi, &fr, &rest);
                    let m = mid(&v, kind, &x); let p = prk(&m, &t);
                    out += &format!("D {} {} {} {} {} {} {} {} {}\n", hex(&step(&v)), hex(&kx(&v, kind)), hex(&m), hex(&p), hex(&mixed(&v, &r)), hex(&hmac(&p, &[T_KEY])), hex(&proof_of(&p, Role::Initiator)), hex(&proof_of(&p, Role::Responder)), hex(&t));
                }
                "R" => {
                    let joined = a32(f[1]); let rid = u64::from_str_radix(f[2], 16).unwrap(); let later = f[3] == "1";
                    let from = unhex(f[4]); let to = unhex(f[5]);
                    let mut roads = Vec::new();
                    if f[6] != "-" { for part in f[6].split('|') {
                        let q: Vec<&str> = part.split('/').collect();
                        let relays = q[0].split(',').filter(|z| !z.is_empty()).map(|z| { let w: Vec<&str> = z.split('.').collect(); Relay { device: u64::from_str_radix(w[0], 16).unwrap(), owner: u64::from_str_radix(w[1], 16).unwrap() } }).collect();
                        roads.push(Road { relays, met: q[1].chars().map(|c| c == '1').collect(), shaped: q[2].chars().map(|c| c == '1').collect() });
                    } }
                    let ctx = round_context(rid, later, &from, &to, &roads);
                    out += &format!("R {} {}\n", hex(&ctx), hex(&round_value(&joined, &ctx)));
                }
                "S" => {
                    let b = |i: usize| f[i] == "1";
                    let s = Secret { value: a32(f[6]), round: if b(2) { Some(a32(f[7])) } else { None }, round_clear: false, proven: b(1), settled: b(3), strong: b(4), frozen: b(5), saved: std::cell::Cell::new(false) };
                    let st = s.save();
                    assert!(Secret::load(&st).is_ok());
                    out += &format!("S {}\n", hex(&st));
                }
                "A" => {
                    let role: u8 = f[1].parse().unwrap(); let kind: u8 = f[2].parse().unwrap();
                    let v = a32(f[3]); let has = f[4] == "1"; let r = a32(f[5]);
                    let x = unhex(f[6]); let fi = unhex(f[7]); let fr = unhex(f[8]); let rest = unhex(f[9]); let theirs = a32(f[10]);
                    let mut s = Secret { value: v, round: if has { Some(r) } else { None }, round_clear: false, proven: true, settled: true, strong: true, frozen: false, saved: std::cell::Cell::new(true) };
                    let (mut att, _) = match (role, kind) {
                        (1, 0) => s.offer(&fi).unwrap().open(&fr, &x, &rest).unwrap(),
                        (1, _) => s.offer_round(&fi).unwrap().open_round(&fr, &rest).unwrap(),
                        (_, 0) => s.answer(&fi, &fr, &x, &rest).unwrap(),
                        (_, _) => s.answer_round(&fi, &fr, &rest).unwrap(),
                    };
                    let res = att.accept(&theirs);
                    let after_accept = att.s.value;
                    match res {
                        Err(_) => { drop(att); out += &format!("A err {} {} {} - -\n", hex(&s.value), s.round.map_or("-".to_string(), |r| hex(&r)), if s.settled { 1 } else { 0 }); }
                        Ok(o) => {
                            let head = match o { None => "none".to_string(), Some(p) => format!("some:{}", hex(&p)) };
                            let key = att.finish().unwrap();
                            out += &format!("A {} {} {} {} {} {}\n", head, hex(&after_accept), s.round.map_or("-".to_string(), |r| hex(&r)), if s.settled { 1 } else { 0 }, key.map_or("-".to_string(), |k| hex(&k)), hex(&s.value));
                        }
                    }
                }
                _ => panic!(),
            }
        }
        let _ = hx(&[]);
        std::fs::write(out_path, out).unwrap();
    }


    // ---------------------------------------------------------------- blind7 claims: the clear's round name
    /// The layer above as the page states it, read at its minimum: it keeps the round's name and
    /// splitter "beside each secret that is not yet proven", so once a secret is proven the name
    /// is no longer kept; it believes a message "only for that secret"; and "an end that holds
    /// nothing of the round answers 'dropped'".
    struct Layer { s: Option<Secret>, round: Option<(u64, &'static [u8])> }
    impl Layer {
        fn after_change(&mut self) { if self.s.as_ref().map_or(false, |s| s.proven()) { self.round = None; } }
        /// hear "frozen" for round `r`; returns what this end says
        fn hear_frozen(&mut self, r: (u64, &'static [u8])) -> Said {
            if self.round != Some(r) { return Said::Dropped; } // holds nothing of the round it can name
            let s = self.s.take().unwrap();
            match s.answer_clear() { Clear::Kept(k) => { self.s = Some(k); Said::Kept } Clear::Unsaved(k) => { store(&k); self.s = Some(k); self.hear_frozen(r) } Clear::Dropped => Said::Dropped }
        }
    }
    #[test]
    fn blind7_a_proven_end_that_no_longer_keeps_the_round_name_answers_dropped() {
        let roads = vec![Road { relays: vec![Relay { device: 1, owner: 10 }], met: vec![true; 2], shaped: vec![true; 2] },
                         Road { relays: vec![Relay { device: 2, owner: 20 }], met: vec![true; 2], shaped: vec![true; 2] }];
        let name: (u64, &'static [u8]) = (7, b"A");
        let v = round_value(&[0x44u8; 32], &round_context(7, false, b"A", b"B", &roads));
        let mut a = Layer { s: Some(Secret::from_round(v).unwrap()), round: Some(name) };
        let mut b = Layer { s: Some(Secret::from_round(v).unwrap()), round: Some(name) };
        // a session, B the initiator: A's proof reaches B, B's proof to A is lost. B is proven, A is not.
        let (kb, ka) = run(b.s.as_mut().unwrap(), a.s.as_mut().unwrap(), false, X, b"s1", [false, true, true]);
        assert!(kb.is_some() && ka.is_none());
        b.after_change(); a.after_change();
        assert!(b.s.as_ref().unwrap().proven() && !a.s.as_ref().unwrap().proven());
        assert_eq!(b.round, None); // a proven secret: the page asks for no name beside it
        // A's time passes: it freezes, stores, says "frozen" for (7, A)
        a.s.as_mut().unwrap().freeze().unwrap(); store(a.s.as_ref().unwrap());
        let said = b.hear_frozen(name);
        assert_eq!(said, Said::Dropped);
        // A hears "dropped" for (7, A), signed by B, for its secret of that round: it drops
        let dropped = a.s.take().unwrap().heard_dropped().is_none();
        assert!(dropped);
        // B holds the value proven; A holds nothing. The clear dropped a value the far end proved.
        assert!(b.s.as_ref().unwrap().proven() && a.s.is_none());
    }

