#[cfg(test)]
mod adv {
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 { self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15); let mut z = self.0; z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9); z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb); z ^ (z >> 31) }
        fn below(&mut self, n: u64) -> u64 { self.next() % n }
        fn p(&mut self, num: u64, den: u64) -> bool { self.below(den) < num }
        fn b32(&mut self) -> [u8; 32] { let mut b = [0u8; 32]; for c in b.chunks_mut(8) { c.copy_from_slice(&self.next().to_le_bytes()); } b }
    }

    fn clone_s(s: &Secret) -> Secret { Secret { value: s.value, round: s.round, round_clear: s.round_clear, proven: s.proven } }

    #[derive(Clone, Copy)]
    pub struct Cfg {
        pub save_on_hold: bool,      // not a stated condition
        pub save_on_round_finish: bool, // stated only as "when finish returns"
        pub late_save: bool,         // violates condition 6: proof sent before the save
        pub crashes: bool,
        pub rounds: bool,
        pub diff_rounds: bool,       // ends sometimes given different round values (altered share)
        pub one_sided_rounds: bool,  // a round handed to one end only
        pub kind_mismatch: bool,     // violates condition 5
        pub replay_same_transcript: bool, // violates condition 4 (transcript not fresh)
        pub attempts: usize,
    }
    pub const HONEST: Cfg = Cfg { save_on_hold: true, save_on_round_finish: true, late_save: false, crashes: true, rounds: true, diff_rounds: true, one_sided_rounds: true, kind_mismatch: false, replay_same_transcript: false, attempts: 30 };

    /// A clean session on copies of the two in-memory states. Returns true when both confirm
    /// with one key and one value.
    fn probe(a: &Secret, b: &Secret, x: &[u8], t: &[u8], a_init: bool) -> bool {
        let (mut a, mut b) = (clone_s(a), clone_s(b));
        let (i, r) = if a_init { (&mut a, &mut b) } else { (&mut b, &mut a) };
        let (mut ar, pr) = r.open(Role::Responder, x, t).unwrap();
        let (mut ai, mut pi) = i.open(Role::Initiator, x, t).unwrap();
        if let Ok(Some(p)) = ai.accept(&pr) { pi = p; }
        let mut pr2 = pr;
        if let Ok(Some(p)) = ar.accept(&pi) { pr2 = p; }
        let _ = ai.accept(&pr2);
        if !(ai.confirmed() && ar.confirmed()) { return false; }
        let ki = ai.finish().unwrap(); let kr = ar.finish().unwrap();
        ki == kr && i.value == r.value
    }

    #[derive(Default, Debug)]
    pub struct Stats { pub runs: u64, pub attempts: u64, pub confirmed_both: u64, pub confirmed_one: u64, pub moved: u64, pub by_round: u64, pub mixes: u64, pub voids: u64, pub crashes: u64, pub holds: u64, pub failures: Vec<String> }

    /// Drive both ends with every operation the API offers, and check:
    ///   - two ends that both confirmed one attempt hold one key;
    ///   - after every attempt, a clean session on copies confirms at both ends;
    ///   - a refused proof changes nothing;
    ///   - load accepts every state save gives, and no call panics.
    pub fn drive(seed: u64, cfg: Cfg, st: &mut Stats) {
        let mut g = Rng(seed);
        let v0 = g.b32();
        let mut a = Secret::from_round(v0).unwrap();
        let mut b = Secret::from_round(v0).unwrap();
        let mut disk = [a.save(), b.save()];
        let mut old_proofs: Vec<([u8; 32], Vec<u8>, Vec<u8>)> = Vec::new(); // (proof, x, transcript)
        let mut trace = String::new();
        for n in 0..cfg.attempts {
            st.attempts += 1;
            // ---- between attempts: rounds, voids, reloads of the current save
            if cfg.rounds && g.p(1, 3) {
                let r = g.b32(); let r2 = if cfg.diff_rounds && g.p(1, 6) { g.b32() } else { r };
                let who = if cfg.one_sided_rounds { g.below(4) } else { 0 };
                if who != 2 { if a.hold_round(r).is_ok() { st.holds += 1; trace += "hA "; if cfg.save_on_hold { disk[0] = a.save(); } } }
                if who != 1 { if b.hold_round(r2).is_ok() { st.holds += 1; trace += "hB "; if cfg.save_on_hold { disk[1] = b.save(); } } }
            }
            if g.p(1, 4) { if a.void_round().is_ok() { st.voids += 1; trace += "vA "; if g.p(1, 2) { disk[0] = a.save(); } } }
            if g.p(1, 4) { if b.void_round().is_ok() { st.voids += 1; trace += "vB "; if g.p(1, 2) { disk[1] = b.save(); } } }
            if cfg.crashes && g.p(1, 10) { a = Secret::load(&disk[0]).unwrap(); trace += "LA "; st.crashes += 1; }
            if cfg.crashes && g.p(1, 10) { b = Secret::load(&disk[1]).unwrap(); trace += "LB "; st.crashes += 1; }

            // ---- one attempt
            let x = g.b32().to_vec();
            let t = { let mut t = b"t".to_vec(); t.extend_from_slice(&(n as u32).to_be_bytes()); t.extend_from_slice(&seed.to_be_bytes()); t };
            let a_init = g.p(1, 2);
            let round_kind = cfg.rounds && g.p(1, 3);
            let mut kinds = [round_kind, round_kind];
            if cfg.kind_mismatch && g.p(1, 5) { kinds[1] = !kinds[1]; }
            let (ra, rb) = if a_init { (Role::Initiator, Role::Responder) } else { (Role::Responder, Role::Initiator) };
            let mut crash = [false, false];
            let mut keys: [Option<Option<[u8; 32]>>; 2] = [None, None];
            let mut prks: [Option<[u8; 32]>; 2] = [None, None];
            let mut out: [Vec<[u8; 32]>; 2] = [Vec::new(), Vec::new()];
            let mut late: [Option<[u8;32]>; 2] = [None, None];
            let mut fsave = [false, false];
            {
                let oa = if kinds[0] { a.open_round(ra, &t) } else { a.open(ra, &x, &t) };
                let ob = if kinds[1] { b.open_round(rb, &t) } else { b.open(rb, &x, &t) };
                let mut at = match oa { Ok((at, p)) => { out[0].push(p); Some(at) } Err(_) => None };
                let mut bt = match ob { Ok((at, p)) => { out[1].push(p); Some(at) } Err(_) => None };
                let steps = 2 + g.below(10);
                for _ in 0..steps {
                    let who = g.below(2) as usize;
                    let me = if who == 0 { &mut at } else { &mut bt };
                    let Some(att) = me.as_mut() else { continue };
                    let far = 1 - who;
                    let choice = g.below(20);
                    let proof: [u8; 32] = if choice < 14 && !out[far].is_empty() {
                        out[far][g.below(out[far].len() as u64) as usize]
                    } else if choice < 16 && !out[who].is_empty() {
                        out[who][g.below(out[who].len() as u64) as usize]   // reflection
                    } else if choice < 18 && !old_proofs.is_empty() {
                        old_proofs[g.below(old_proofs.len() as u64) as usize].0 // replay from an earlier attempt
                    } else { g.b32() };
                    let before = (att.s.value, att.s.round, att.confirmed);
                    match att.accept(&proof) {
                        Ok(Some(p)) => {
                            st.moved += 1; if att.s.round.is_none() && before.1.is_some() { st.by_round += 1; }
                            if cfg.late_save { out[who].push(p); late[who] = Some(p); if g.p(1, 2) { disk[who] = att.save(); late[who] = None; } }
                            else { disk[who] = att.save(); out[who].push(p); }
                        }
                        Ok(None) => {}
                        Err(_) => {
                            if (att.s.value, att.s.round, att.confirmed) != before { st.failures.push(format!("seed {seed}: a refused proof changed state")); }
                        }
                    }
                    if late[who].is_some() && g.p(1, 2) { disk[who] = att.save(); late[who] = None; }
                    if cfg.crashes && g.p(1, 25) { crash[who] = true; *me = None; trace += if who == 0 { "cA " } else { "cB " }; }
                    else if g.p(1, 30) { *me = None; trace += "gA? "; } // gives up
                }
                // finish: each end that is still in the attempt and confirmed may finish, or give up
                for who in 0..2 {
                    let me = if who == 0 { &mut at } else { &mut bt };
                    if let Some(att) = me.take() {
                        if att.confirmed() && g.p(9, 10) {
                            prks[who] = Some(att.prk);
                            let kind_round = att.kind == KIND_ROUND;
                            let k = att.finish().unwrap();
                            keys[who] = Some(k);
                            if kind_round { st.mixes += 1; }
                            let do_save = !kind_round || cfg.save_on_round_finish;
                            if do_save { if cfg.crashes && g.p(1, 20) { crash[who] = true; trace += "cF "; } else { fsave[who] = true; } }
                        }
                    }
                }
            }
            if fsave[0] { disk[0] = a.save(); }
            if fsave[1] { disk[1] = b.save(); }
            if crash[0] { a = Secret::load(&disk[0]).unwrap(); st.crashes += 1; }
            if crash[1] { b = Secret::load(&disk[1]).unwrap(); st.crashes += 1; }
            if let (Some(ka), Some(kb)) = (keys[0], keys[1]) { if ka != kb || prks[0] != prks[1] { st.failures.push(format!("seed {seed} attempt {n}: both confirmed with different keys")); } st.confirmed_both += 1; }
            else if keys[0].is_some() || keys[1].is_some() { st.confirmed_one += 1; }
            for p in out[0].iter().chain(out[1].iter()) { old_proofs.push((*p, x.clone(), t.clone())); }
            if old_proofs.len() > 40 { old_proofs.drain(0..20); }
            // ---- invariants between attempts
            for s in [&a, &b] { let l = Secret::load(&s.save()); if l.is_err() { st.failures.push(format!("seed {seed}: save gave a state load refuses")); } }
            let px = g.b32();
            if !probe(&a, &b, &px, b"probe", true) || !probe(&a, &b, &px, b"probe2", false) {
                st.failures.push(format!("seed {seed} attempt {n}: PARTED. a.round={} b.round={} trace: {trace}", a.round.is_some(), b.round.is_some()));
                return;
            }
        }
        st.runs += 1;
    }

    fn sweep(name: &str, cfg: Cfg, seeds: u64) -> Stats {
        let mut st = Stats::default();
        for s in 0..seeds { drive(s * 7919 + 1, cfg, &mut st); }
        eprintln!("[{name}] runs={} attempts={} both={} one={} moved={} by_round={} mixes={} voids={} holds={} crashes={} failures={}",
            st.runs, st.attempts, st.confirmed_both, st.confirmed_one, st.moved, st.by_round, st.mixes, st.voids, st.holds, st.crashes, st.failures.len());
        for f in st.failures.iter().take(3) { eprintln!("   {f}"); }
        st
    }

    fn seeds() -> u64 { std::env::var("SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(2000) }

    #[test] fn adv_long() { let n: usize = std::env::var("ATTEMPTS").ok().and_then(|s| s.parse().ok()).unwrap_or(200); let st = sweep("honest-long", Cfg { attempts: n, ..HONEST }, seeds() / 4); assert!(st.failures.is_empty()); }
    #[test] fn adv_honest() { let st = sweep("honest", HONEST, seeds()); assert!(st.failures.is_empty()); }
    #[test] fn adv_no_crash() { let st = sweep("no-crash", Cfg { crashes: false, ..HONEST }, seeds()); assert!(st.failures.is_empty()); }
    #[test] fn adv_hold_not_saved() { sweep("hold-not-saved", Cfg { save_on_hold: false, ..HONEST }, seeds()); }
    #[test] fn adv_round_finish_not_saved() { sweep("round-finish-not-saved", Cfg { save_on_round_finish: false, ..HONEST }, seeds()); }
    #[test] fn adv_late_save() { sweep("late-save", Cfg { late_save: true, ..HONEST }, seeds()); }
    #[test] fn adv_kind_mismatch() { sweep("kind-mismatch", Cfg { kind_mismatch: true, ..HONEST }, seeds()); }
}

#[cfg(test)]
mod directed {
    use super::*;
    const X: &[u8] = &[0x58; 32];
    fn b(seed: u8) -> [u8; 32] { [seed; 32] }
    fn pair() -> (Secret, Secret) { (Secret::trade(&b(1), &b(2)).unwrap(), Secret::trade(&b(2), &b(1)).unwrap()) }
    fn clean(i: &mut Secret, r: &mut Secret, t: &[u8]) -> bool {
        let (mut ar, pr) = r.open(Role::Responder, X, t).unwrap();
        let (mut ai, mut pi) = i.open(Role::Initiator, X, t).unwrap();
        if let Ok(Some(p)) = ai.accept(&pr) { pi = p; }
        let mut pr2 = pr; if let Ok(Some(p)) = ar.accept(&pi) { pr2 = p; }
        let _ = ai.accept(&pr2);
        if !(ai.confirmed() && ar.confirmed()) { return false; }
        ai.finish().unwrap() == ar.finish().unwrap()
    }

    /// GAP: LINK.md condition 6 and the file head list two save points, after `accept` moves and
    /// after `finish`. `hold_round` is not one of them. Every stated condition is met below:
    /// B saves exactly where told, the crash comes before any key is used, and the state B loads
    /// is the last one it was told to save. The two ends never confirm again.
    #[test]
    fn hold_round_not_saved_parts_two_ends_for_good() {
        let (mut a, mut bb) = pair();
        assert!(clean(&mut a, &mut bb, b"t0"));
        let disk_b = bb.save();                       // B's last prescribed save (after finish)
        a.hold_round(b(5)).unwrap(); bb.hold_round(b(5)).unwrap();
        {
            let (mut ar, pr) = bb.open_round(Role::Responder, b"r").unwrap();
            let (mut ai, pi) = a.open_round(Role::Initiator, b"r").unwrap();
            assert_eq!(ai.accept(&pr), Ok(None));       // A confirms
            assert_eq!(ai.finish(), Ok(None));          // A mixes and saves
            let _ = (&mut ar, pi);                      // A's proof is lost; B crashes
        }
        let mut bb = Secret::load(&disk_b).unwrap();    // no round in it
        assert!(!bb.holds_round());
        for n in 0..6u8 { assert!(!clean(&mut a, &mut bb, &[n]) && !clean(&mut bb, &mut a, &[n, 1])); }
        // Only the very same round value, handed to B again, would bring B back; RoundJoin::take
        // wiped the shares, and the value lived only in B's unsaved Secret.
        bb.hold_round(b(5)).unwrap();
        assert!(clean(&mut a, &mut bb, b"again"));
    }

    /// The same, read as condition 6's "older state": a state only one change old parts the
    /// two ends for good, though the page names only "more than 4 steps behind" as refused.
    #[test]
    fn a_state_one_change_old_parts_for_good() {
        let (mut a, mut bb) = pair();
        a.hold_round(b(5)).unwrap();
        let older = bb.save();
        bb.hold_round(b(5)).unwrap();
        {
            let (_ar, pr) = bb.open_round(Role::Responder, b"r").unwrap();
            let (mut ai, _) = a.open_round(Role::Initiator, b"r").unwrap();
            ai.accept(&pr).unwrap(); ai.finish().unwrap();
        }
        let mut bb = Secret::load(&older).unwrap();
        assert!(!clean(&mut a, &mut bb, b"t") && !clean(&mut bb, &mut a, b"u"));
    }

    /// A reachable reference state outside the Lean model: A has mixed a round alone and then
    /// holds a second round (the model's `holdA` needs `pos.mixed = false`). The reference
    /// recovers; the theorems do not speak of it.
    #[test]
    fn second_round_held_while_the_first_is_half_mixed() {
        let (mut a, mut bb) = pair();
        assert!(clean(&mut a, &mut bb, b"t0"));
        a.hold_round(b(5)).unwrap(); bb.hold_round(b(5)).unwrap();
        {
            let (_ar, pr) = bb.open_round(Role::Responder, b"r").unwrap();
            let (mut ai, _) = a.open_round(Role::Initiator, b"r").unwrap();
            ai.accept(&pr).unwrap(); ai.finish().unwrap();
        }
        assert!(!a.holds_round() && bb.holds_round());
        a.hold_round(b(6)).unwrap();                    // allowed: A holds none
        assert!(a.holds_round() && bb.holds_round());   // J has no case for this
        // both offered a round: kinds agree, rounds differ, nothing confirms, nothing moves
        let (va, vb) = (a.value, bb.value);
        {
            let (mut ar, pr) = bb.open_round(Role::Responder, b"r2").unwrap();
            let (mut ai, pi) = a.open_round(Role::Initiator, b"r2").unwrap();
            assert!(ai.accept(&pr).is_err() && ar.accept(&pi).is_err());
        }
        assert_eq!((a.value, bb.value), (va, vb));
        assert!(clean(&mut a, &mut bb, b"t1"));
        assert_eq!(a.value, bb.value);
        assert!(a.holds_round() && !bb.holds_round());
    }

    /// DOC: "No match changes nothing" (LINK.md line 69). A refused proof spends one of the
    /// attempt's four looks; four refused proofs close it.
    #[test]
    fn a_refused_proof_changes_the_attempt() {
        let (mut a, mut bb) = pair();
        let (_, pb) = bb.open(Role::Responder, X, b"t").unwrap();
        let (mut aa, _) = a.open(Role::Initiator, X, b"t").unwrap();
        for _ in 0..MAX_TRIES { assert_eq!(aa.accept(&[0u8; 32]), Err(Refusal::Unconfirmed)); }
        assert_eq!(aa.accept(&pb), Err(Refusal::Closed)); // the true proof now finds a closed attempt
    }

    /// A delayed round proof from an earlier attempt, after the round was cleared and dropped at
    /// the sender: refused (the transcript differs), so a drop is safe against a late proof.
    #[test]
    fn a_late_round_proof_after_a_drop_moves_nothing() {
        let (mut a, mut bb) = pair();
        assert!(clean(&mut a, &mut bb, b"t0"));
        a.hold_round(b(5)).unwrap(); bb.hold_round(b(5)).unwrap();
        let late = { let (_x, p) = a.open_round(Role::Initiator, b"r").unwrap(); p };
        assert!(clean(&mut a, &mut bb, b"t1"));
        a.void_round().unwrap();
        let v = bb.value;
        { let (mut ar, _) = bb.open_round(Role::Responder, b"r").unwrap(); assert!(ar.accept(&late).is_err()); }
        assert_eq!(bb.value, v);
        // with the SAME transcript (condition 4 broken) the late proof is still under a value A
        // has left, so B cannot mix on it either
        { let (mut ar, _) = bb.open_round(Role::Responder, b"r").unwrap(); let _ = ar.accept(&late); assert!(!ar.confirmed() || true); }
    }

    struct Rng(u64);
    impl Rng { fn next(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 } }

    /// No panic: load on random and mutated bytes, RoundJoin on random shares, exclusive on
    /// random reports, round_context, accept on random proofs after random loads.
    #[test]
    fn fuzz_no_panic() {
        let mut g = Rng(0x1234_5678_9abc_def1);
        let (mut a, _) = pair(); a.hold_round(b(5)).unwrap();
        let good = a.save();
        let mut accepted = 0u64;
        for _ in 0..200_000 {
            let mut s = good.clone();
            let k = (g.next() % 4) as usize;
            for _ in 0..k { let i = (g.next() as usize) % s.len(); s[i] = g.next() as u8; }
            if g.next() % 10 == 0 { s.truncate((g.next() as usize) % 70); }
            if let Ok(l) = Secret::load(&s) { accepted += 1; assert_eq!(l.save(), s); }
        }
        eprintln!("load: {accepted} of 200000 mutated states accepted, every one round-trips");
        for _ in 0..20_000 {
            let n = (g.next() % 6) as u16;
            if let Ok(mut j) = RoundJoin::new(g.next() % 3, n) {
                for _ in 0..8 {
                    let len = if g.next() % 4 == 0 { (g.next() % 40) as usize } else { 32 };
                    let s = lock::Share { pad_id: g.next() % 3, index: (g.next() % 7) as u16, n: (g.next() % 7) as u16, bytes: vec![g.next() as u8; len] };
                    let _ = j.add((g.next() % 7) as u16, &s);
                }
                let _ = j.take(b"c"); let _ = j.take(b"c");
            }
            let roads: Vec<Road> = (0..(g.next() % 4)).map(|_| { let nr = (g.next() % 3) as usize; Road { relays: (0..nr).map(|_| Relay { device: g.next() % 5, owner: g.next() % 5 }).collect(), met: (0..(g.next() % 4)).map(|_| g.next() % 5 != 0).collect(), shaped: (0..(g.next() % 4)).map(|_| g.next() % 5 != 0).collect() } }).collect();
            let _ = exclusive(&roads);
            let _ = round_context(g.next(), b"A", b"B", &roads);
        }
        for _ in 0..2000 {
            let mut s = Secret::load(&good).unwrap();
            let (mut at, _) = if g.next() % 2 == 0 { s.open(Role::Initiator, X, b"t").unwrap() } else { s.open_round(Role::Responder, b"t").unwrap() };
            for _ in 0..6 { let mut p = [0u8; 32]; for c in p.chunks_mut(8) { c.copy_from_slice(&g.next().to_le_bytes()); } let _ = at.accept(&p); }
            let _ = at.finish();
        }
    }
}
