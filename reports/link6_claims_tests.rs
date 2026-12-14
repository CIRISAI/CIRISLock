// The sixth read's claims reader: what it added to its copy of cirislink.rs (version 7).
// Put in place of the reference's last line, the '}' that closes its 'mod tests': the lines
// down to the first '}' at column 0 finish that module, and the two modules after it follow.


    /// blind6: the clear with a caller that stores after `finish` before it uses the key, as
    /// condition 6 lists, but not at once: it may stop in between and load its last stored
    /// state. "kept" is answered from the state in memory. With `kept_stored`, the one rule
    /// added: a pending store is made before "kept" is said. Returns whether some end dropped
    /// a value the far end had proven and stored.
    fn blind6_lazy_history(seed: u64, steps: usize, kept_stored: bool) -> bool {
        let mut state = seed.wrapping_mul(0x9e3779b97f4a7c15) ^ 0x0b11d6;
        let mut next = move |n: u64| -> u64 { state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (state >> 33) % n };
        let v = round_value(&bytes(60), b"ctx");
        let dev = |v: [u8; 32]| { let s = Secret::from_round(v).unwrap(); let stored = s.save(); Clearing { s: Some(s), half: Half::Idle, stored: Some(stored), next_round: 0 } };
        let mut d = [dev(v), dev(v)];
        let mut told: [Vec<Said>; 2] = [Vec::new(), Vec::new()];
        let mut pending = [false; 2];
        for step in 0..steps {
            let e = next(2) as usize; let f = 1 - e;
            let pick = next(12);
            match if pick < 2 { 0 } else if pick < 4 { 1 } else if pick < 8 { 2 } else if pick < 10 { 3 } else { 4 } {
                0 => {
                    let ok = d.iter().all(|x| x.s.as_ref().map_or(false, |s| !s.frozen()));
                    if !ok { continue; }
                    for k in 0..2 { if pending[k] { d[k].stored = Some(d[k].s.as_ref().unwrap().save()); pending[k] = false; } }
                    let lost = [next(2) == 0, next(2) == 0, next(2) == 0];
                    let t = [step as u8, (step >> 8) as u8, 7];
                    let (lo, hi) = d.split_at_mut(1);
                    let (a, b) = (lo[0].s.as_mut().unwrap(), hi[0].s.as_mut().unwrap());
                    let (ka, kb) = if e == 0 { run_unstored(a, b, false, X, &t, lost) } else { let (kb, ka) = run_unstored(b, a, false, X, &t, lost); (ka, kb) };
                    for (k, out) in [(0usize, ka), (1usize, kb)] {
                        if out.is_some() { if next(2) == 0 { d[k].stored = Some(d[k].s.as_ref().unwrap().save()); } else { pending[k] = true; } }
                    }
                }
                1 => {
                    if pending[e] { continue; }
                    if let Some(s) = d[e].s.as_mut() { if s.freeze().is_ok() { d[e].stored = Some(s.save()); told[f].push(Said::Frozen); } }
                }
                2 => {
                    if told[e].is_empty() { continue; }
                    let said = told[e][next(told[e].len() as u64) as usize];
                    if kept_stored && said == Said::Frozen && pending[e] { d[e].stored = Some(d[e].s.as_ref().unwrap().save()); pending[e] = false; }
                    hear(&mut d, &mut told, e, said);
                    if d[e].s.as_ref().map_or(true, |s| s.saved.get()) { pending[e] = false; }
                }
                3 => { if let Some(st) = d[e].stored.as_ref() { if d[e].s.is_some() { d[e].s = Some(Secret::load(st).unwrap()); pending[e] = false; } } }
                _ => { if pending[e] { d[e].stored = Some(d[e].s.as_ref().unwrap().save()); pending[e] = false; } }
            }
            for k in 0..2 {
                if d[k].s.is_none() && !pending[1 - k] && d[1 - k].s.as_ref().map_or(false, |s| s.proven()) { return true; }
            }
        }
        false
    }

    #[test]
    fn blind6_kept_from_memory_drops_a_proven_value_in_random_histories() {
        // found by a search over seeds 0..20,000 (BLIND6_LAZY=20000): 4 histories break, 0 once fixed
        for seed in [2504u64, 17100, 18668, 19373] {
            assert!(blind6_lazy_history(seed, 120, false), "seed {seed}");
            assert!(!blind6_lazy_history(seed, 120, true), "seed {seed}");
        }
        if let Some(n) = std::env::var("BLIND6_LAZY").ok().and_then(|v| v.parse::<u64>().ok()) {
            let broken: Vec<u64> = (0..n).filter(|s| blind6_lazy_history(*s, 120, false)).collect();
            let fixed: Vec<u64> = (0..n).filter(|s| blind6_lazy_history(*s, 120, true)).collect();
            eprintln!("kept said from memory: {} of {n} break; kept said only once stored: {}", broken.len(), fixed.len());
        }
    }

}

// ---------------------------------------------------------------- blind6 claims: vector dump
#[cfg(test)]
mod dump {
    use super::*;
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 { self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); let mut z = self.0; z ^= z >> 31; z = z.wrapping_mul(0xbf58476d1ce4e5b9); z ^ (z >> 29) }
        fn below(&mut self, n: u64) -> u64 { self.next() % n }
        fn bytes(&mut self, n: usize) -> Vec<u8> { (0..n).map(|_| self.next() as u8).collect() }
        fn b32(&mut self) -> [u8; 32] { let mut b = [0u8; 32]; for x in b.iter_mut() { *x = self.next() as u8; } if all_zero(&b) { b[0] = 1; } b }
    }
    fn h(b: &[u8]) -> String { if b.is_empty() { "-".into() } else { b.iter().map(|x| format!("{:02x}", x)).collect() } }
    fn st(s: &Secret) -> String { format!("{}{}{}{}{} {} {}", s.proven as u8, s.round.is_some() as u8, s.settled as u8, s.strong as u8, s.frozen as u8, h(&s.value), h(&s.round.unwrap_or([0u8; 32]))) }

    #[test]
    fn blind6_dump_vectors() {
        let path = match std::env::var("BLIND6_DUMP") { Ok(p) => p, Err(_) => return };
        let mut out = String::new();
        let mut g = Rng(0x0b11d6);
        let n: usize = std::env::var("BLIND6_N").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
        for _ in 0..n {
            // P: each derivation on its own
            let v = g.b32(); let r = g.b32();
            let xl = 32 + g.below(64) as usize; let x = g.bytes(xl);
            let fi = { let n__ = 16 + g.below(40) as usize; g.bytes(n__) }; let fr = { let n__ = 16 + g.below(40) as usize; g.bytes(n__) };
            let rest = { let n__ = g.below(90) as usize; g.bytes(n__) };
            let t = whole_transcript(&fi, &fr, &rest);
            let p0 = prk_under(&v, KIND_SESSION, &x, &t);
            out += &format!("P {} {} {} {} {} {} | {} {} {} {} {} {} {} {} {} {}\n", h(&v), h(&x), h(&fi), h(&fr), h(&rest), h(&r),
                h(&step(&v)), h(&kx(&v, 0)), h(&kx(&v, 1)), h(&mid(&v, 0, &x)), h(&mid(&v, 1, &r)), h(&p0), h(&mixed(&v, &r)),
                h(&hmac(&p0, &[T_KEY])), h(&proof_of(&p0, Role::Initiator)), h(&proof_of(&p0, Role::Responder)));

            // A: through the API. End `a` at v holds round r; end `b` is at a target value.
            let case = g.below(8);
            let (a_b, b_a) = (g.b32(), g.b32()); let _ = (a_b, b_a);
            let mut a = Secret::trade(&v, &[0u8; 32]).unwrap();
            let hold = case >= 3 || g.below(2) == 0;
            if hold { a.hold_round(r).unwrap(); }
            let (tag, target): (String, [u8; 32]) = match case {
                0 => ("own".into(), v),
                1 | 2 => { let k = 1 + g.below(5); let mut w = v; for _ in 0..k { w = step(&w); } (format!("step{k}"), w) }
                _ => { let b = g.below(6); let aa = g.below(6); let mut base = v; for _ in 0..b { base = step(&base); } let mut m = mixed(&base, &r); for _ in 0..aa { m = step(&m); } (format!("mixed{aa}.{b}"), m) }
            };
            let mut b = Secret::from_round(target).unwrap();
            store_(&a); store_(&b);
            let a_init = g.below(2) == 0;
            let (pa, pb, res, fin);
            if a_init {
                let (_, q) = b.answer(&fi, &fr, &x, &rest).unwrap(); pb = q;
                let (mut att, q) = a.offer(&fi).and_then(|o| o.open(&fr, &x, &rest)).unwrap(); pa = q;
                res = att.accept(&pb);
                fin = att.finish();
            } else {
                let (_, q) = b.offer(&fi).and_then(|o| o.open(&fr, &x, &rest)).unwrap(); pb = q;
                let (mut att, q) = a.answer(&fi, &fr, &x, &rest).unwrap(); pa = q;
                res = att.accept(&pb);
                fin = att.finish();
            }
            let res_s = match res { Ok(None) => "own".to_string(), Ok(Some(p)) => h(&p), Err(e) => format!("{e:?}") };
            let fin_s = match fin { Ok(Some(k)) => h(&k), Ok(None) => "none".into(), Err(e) => format!("{e:?}") };
            out += &format!("A {} {} {} {} {} {} {} {} {} {} | {} {} {} {} {}\n", tag, a_init as u8, hold as u8, h(&v), h(&r), h(&target), h(&x), h(&fi), h(&fr), h(&rest),
                h(&pa), h(&pb), res_s, fin_s, h(&a.save()));
            out += &format!("S {} {}\n", st(&a), h(&a.save()));

            // R: a round's confirmation, both ends hold r, b possibly ahead by steps on the same chain
            let k = g.below(3);
            let mut a = Secret::trade(&v, &[0u8; 32]).unwrap(); a.hold_round(r).unwrap();
            let mut w = v; for _ in 0..k { w = step(&w); }
            let mut b = Secret::from_round(w).unwrap(); b.hold_round(r).unwrap();
            store_(&a); store_(&b);
            let (mut ab, qb) = b.answer_round(&fi, &fr, &rest).unwrap();
            let (mut aa, qa) = a.offer_round(&fi).and_then(|o| o.open_round(&fr, &rest)).unwrap();
            let ra = aa.accept(&qb);
            let ra_s = match ra { Ok(None) => "own".to_string(), Ok(Some(p)) => h(&p), Err(e) => format!("{e:?}") };
            let qa2 = match ra { Ok(Some(p)) => p, _ => qa };
            let rb = ab.accept(&qa2);
            let rb_s = match rb { Ok(None) => "own".to_string(), Ok(Some(p)) => h(&p), Err(e) => format!("{e:?}") };
            let fa = aa.finish(); let fb = ab.finish();
            out += &format!("R {} {} {} {} {} {} | {} {} {} {} {:?} {:?} {} {}\n", k, h(&v), h(&r), h(&fi), h(&fr), h(&rest), h(&qa), h(&qb), ra_s, rb_s, fa, fb, h(&a.value), h(&a.save()));
            out += &format!("S {} {}\n", st(&a), h(&a.save()));

            // C: a round's context and value, through round_split and RoundJoin
            let nroads = 2 + g.below(3) as usize;
            let mut roads = Vec::new();
            for _ in 0..nroads {
                let nr = g.below(4) as usize;
                let relays: Vec<Relay> = (0..nr).map(|_| Relay { device: g.next(), owner: g.next() }).collect();
                let ml = if g.below(4) == 0 { g.below(6) as usize } else { nr + 1 };
                let sl = if g.below(4) == 0 { g.below(6) as usize } else { nr + 1 };
                let met: Vec<bool> = (0..ml).map(|_| g.below(3) != 0).collect();
                let shaped: Vec<bool> = (0..sl).map(|_| g.below(3) != 0).collect();
                roads.push(Road { relays, met, shaped });
            }
            let rid = g.next(); let later = g.below(2) == 1;
            let from = { let n__ = g.below(20) as usize; g.bytes(n__) }; let to = { let n__ = g.below(20) as usize; g.bytes(n__) };
            let joined = g.b32();
            let rnd: Vec<Vec<u8>> = (0..nroads - 1).map(|_| g.bytes(32)).collect();
            let shares = round_split(rid, &joined, &rnd).unwrap();
            let mut j = RoundJoin::new(rid, nroads as u16).unwrap();
            for s in &shares { j.add(s.index, s).unwrap(); }
            let got = if later { let mut s = Secret::trade(&v, &[0u8; 32]).unwrap(); j.take_later(&mut s, &from, &to, &roads).unwrap(); s.round.unwrap() } else { j.take_first(&from, &to, &roads).unwrap().value };
            let ctx = round_context(rid, later, &from, &to, &roads);
            let rs: Vec<String> = roads.iter().map(|r| format!("{};{};{}", r.relays.iter().map(|x| format!("{}:{}", x.device, x.owner)).collect::<Vec<_>>().join(","), r.met.iter().map(|f| if *f { "1" } else { "0" }).collect::<String>(), r.shaped.iter().map(|f| if *f { "1" } else { "0" }).collect::<String>())).collect();
            out += &format!("C {} {} {} {} {} {} | {} {} {}\n", rid, later as u8, h(&from), h(&to), h(&joined), rs.join("/"), h(&ctx), h(&round_value(&joined, &ctx)), h(&got));
        }
        std::fs::write(&path, out).unwrap();
    }
    fn store_(s: &Secret) { let mut b = s.save(); wipe(&mut b); }
}

#[cfg(test)]
mod blind6_claims {
    use super::*;
    const FI: &[u8] = b"initiator fresh.";
    const FR: &[u8] = b"responder fresh.";
    const X: &[u8] = &[0x58; 32];
    fn bytes(seed: u8) -> [u8; 32] { let mut b = [0u8; 32]; for (i, x) in b.iter_mut().enumerate() { *x = seed.wrapping_mul(31).wrapping_add(i as u8).wrapping_mul(17) ^ seed; } b }
    fn store(s: &Secret) { let mut st = s.save(); wipe(&mut st); }

    /// "kept" said from a proven state that is not yet stored. `finish` returns, the caller has
    /// not yet stored (it may not use the key, and does not), a "frozen" arrives, `answer_clear`
    /// says Kept without asking for a save, the device stops and loads its last stored state,
    /// which is not proven. The far end thaws on that "kept", becomes proven in the next
    /// session, and the same "frozen", delivered late, makes this end drop.
    #[test]
    fn blind6_kept_from_an_unstored_proven_state_lets_a_late_frozen_drop_a_value_the_far_end_proved() {
        let v = round_value(&bytes(40), b"ctx");
        let (mut x, mut y) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
        store(&x);
        let y_stored = y.save();
        // session 1: x offers, y answers. y's proof is lost; x's proof reaches y; y finishes.
        {
            let (mut ay, _py_lost) = y.answer(FI, FR, X, b"s1").unwrap();
            let (_ax, px) = x.offer(FI).and_then(|o| o.open(FR, X, b"s1")).unwrap();
            assert_eq!(ay.accept(&px), Ok(None));
            assert!(ay.finish().unwrap().is_some()); // the key is not used
        }
        assert!(y.proven() && !x.proven());
        assert!(!y.saved.get()); // the reference knows y has not stored since it changed
        // x, not proven, freezes, stores, says "frozen"
        x.freeze().unwrap();
        store(&x);
        // y hears "frozen": answer_clear does not refuse an unsaved state, and says Kept
        let y_mem = match y.answer_clear() { Clear::Kept(s) => s, Clear::Dropped => panic!("y is proven in memory") };
        // ... y stops before storing, and loads its last stored state
        drop(y_mem);
        let mut y = Secret::load(&y_stored).unwrap();
        assert!(!y.proven());
        // x hears "kept" and thaws
        x.heard_kept();
        store(&x); store(&y);
        // session 2: y's proof reaches x, x's proof to y is lost
        {
            let (_ay, py) = y.answer(b"x fresh, sess. 2", b"y fresh, sess. 2", X, b"s2").unwrap();
            let (mut ax, _px_lost) = x.offer(b"x fresh, sess. 2").and_then(|o| o.open(b"y fresh, sess. 2", X, b"s2")).unwrap();
            assert_eq!(ax.accept(&py), Ok(None));
            assert!(ax.finish().unwrap().is_some());
        }
        store(&x);
        assert!(x.proven() && !y.proven());
        // the first "frozen", late or repeated, reaches y again
        match y.answer_clear() {
            Clear::Kept(_) => panic!("not reached"),
            Clear::Dropped => {}
        }
        // y has dropped; x is proven and keeps its value whatever it hears
        let x = x.heard_dropped().expect("a proven end keeps its value");
        assert!(x.proven());
    }

    /// Checking the page's condition 5, first bullet (its cited test is not in the given files):
    /// fresh bytes that can be guessed part the pair for good.
    #[test]
    fn blind6_guessable_fresh_bytes_part_the_pair() {
        let (mut a, mut b) = (Secret::trade(&bytes(1), &bytes(2)).unwrap(), Secret::trade(&bytes(2), &bytes(1)).unwrap());
        store(&a); store(&b);
        let r = bytes(9);
        a.hold_round(r).unwrap(); b.hold_round(r).unwrap(); store(&a); store(&b);
        let v = a.value;
        // A's fresh bytes are a counter: its next round offer will carry "A counter 00002".
        let guessed = b"A counter 000002";
        // the attacker asks B for a round's confirmation in A's name with those bytes
        let (half, q) = b.answer_round(guessed, b"B fresh, round 1", b"names").unwrap();
        drop(half);
        // a session: B confirms and finishes, A's copy of B's proof is lost
        {
            let (mut hb, _lost) = b.answer(b"A counter 000001", b"B fresh, sess. 1", X, b"names").unwrap();
            let (_ha, pa) = a.offer(b"A counter 000001").and_then(|o| o.open(b"B fresh, sess. 1", X, b"names")).unwrap();
            assert_eq!(hb.accept(&pa), Ok(None));
            hb.finish().unwrap();
        }
        store(&b);
        assert_eq!(b.void_round(), Ok(())); store(&b); // B may drop the round, and does
        // A offers the round with its next bytes; the attacker answers with B's old reply
        let (mut h, _) = a.offer_round(guessed).unwrap().open_round(b"B fresh, round 1", b"names").unwrap();
        assert_eq!(h.accept(&q), Ok(None));
        h.finish().unwrap(); store(&a);
        assert_eq!(a.value, mixed(&v, &r));
        // no session confirms again, in either order of the roles
        for n in 0..6u8 {
            let fi = [b'i', n, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]; let fr = [b'r', n, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            let (i, rr) = if n % 2 == 0 { (&mut a, &mut b) } else { (&mut b, &mut a) };
            let (mut hr, pr) = rr.answer(&fi, &fr, X, b"t").unwrap();
            let (mut hi, pi) = i.offer(&fi).and_then(|o| o.open(&fr, X, b"t")).unwrap();
            assert_eq!(hi.accept(&pr), Err(Refusal::Unconfirmed));
            assert_eq!(hr.accept(&pi), Err(Refusal::Unconfirmed));
        }
    }

    /// The same history with one rule added: "kept" leaves only once the proven state is stored.
    /// Then y never reloads an unproven state after saying "kept", and the late "frozen" is
    /// answered "kept" again.
    #[test]
    fn blind6_with_kept_sent_only_from_a_stored_state_the_late_frozen_changes_nothing() {
        let v = round_value(&bytes(40), b"ctx");
        let (mut x, mut y) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
        store(&x); store(&y);
        {
            let (mut ay, _lost) = y.answer(FI, FR, X, b"s1").unwrap();
            let (_ax, px) = x.offer(FI).and_then(|o| o.open(FR, X, b"s1")).unwrap();
            assert_eq!(ay.accept(&px), Ok(None));
            ay.finish().unwrap();
        }
        x.freeze().unwrap(); store(&x);
        let y_stored = y.save(); // stored before "kept"
        let y = match y.answer_clear() { Clear::Kept(s) => s, _ => panic!() };
        drop(y);
        let y = Secret::load(&y_stored).unwrap();
        assert!(y.proven());
        assert!(matches!(y.answer_clear(), Clear::Kept(_)));
    }

    /// A frozen end that is handed its own "frozen" back as if from the far end drops, while the
    /// far end is proven. The page says each message is signed by its sender and names the round
    /// and both devices; it does not say the receiver refuses one whose signer is not the far
    /// device, or which of the two named devices sent it.
    #[test]
    fn blind6_a_reflected_frozen_drops_a_frozen_end_whose_far_end_is_proven() {
        let v = round_value(&bytes(40), b"ctx");
        let (mut x, mut y) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
        store(&x); store(&y);
        {
            let (mut ay, _lost) = y.answer(FI, FR, X, b"s1").unwrap();
            let (_ax, px) = x.offer(FI).and_then(|o| o.open(FR, X, b"s1")).unwrap();
            assert_eq!(ay.accept(&px), Ok(None));
            ay.finish().unwrap();
        }
        store(&y);
        x.freeze().unwrap(); store(&x);
        // x's own "frozen" reflected to x: the reference cannot tell, and drops
        assert!(matches!(x.answer_clear(), Clear::Dropped));
        assert!(y.proven());
    }
}
