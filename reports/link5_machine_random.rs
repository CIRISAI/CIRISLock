#[cfg(test)]
mod adv_random {
    use super::advc::*;
    #[derive(Clone)]
    struct Kept { role: Role, kind: u8, transcript: Vec<u8>, x: Vec<u8>, prk: [u8; 32], confirmed: bool, tries: u8, refused: [[u8; 32]; MAX_TRIES as usize] }
    fn keep(a: &Attempt) -> Kept { Kept { role: a.role, kind: a.kind, transcript: a.transcript.clone(), x: a.x.clone(), prk: a.prk, confirmed: a.confirmed, tries: a.tries, refused: a.refused } }
    fn again<'a>(s: &'a mut Secret, k: &Kept) -> Attempt<'a> { Attempt { s, role: k.role, kind: k.kind, transcript: k.transcript.clone(), x: k.x.clone(), prk: k.prk, confirmed: k.confirmed, tries: k.tries, refused: k.refused } }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 }
        fn below(&mut self, n: u64) -> u64 { if n == 0 { 0 } else { self.next() % n } }
        fn pm(&mut self, per_mille: u64) -> bool { self.below(1000) < per_mille }
        fn junk(&mut self, n: usize) -> Vec<u8> { (0..n).map(|_| self.next() as u8).collect() }
    }
    #[derive(Clone, Copy, PartialEq, Debug)]
    pub enum Mode { Keep, ReuseInit, ReuseResp, TwoHalves, UnstoredSend, OldLoad, CarryAcrossStop }
    enum H { Off { round: bool, fresh: Vec<u8> }, Open(Kept) }
    struct Dev { s: Secret, halves: Vec<H>, stored: Vec<Vec<u8>>, dirty: bool, taken: usize, my_offers: Vec<(bool, Vec<u8>)>, my_mines: Vec<Vec<u8>> }
    impl Dev {
        fn store(&mut self) { let st = self.s.save(); if self.stored.last() != Some(&st) { self.stored.push(st); } self.dirty = false; }
        fn crash(&mut self, old: bool) {
            self.halves.clear();
            let n = self.stored.len();
            let st = if old && n >= 2 { self.stored[n - 2].clone() } else { self.stored[n - 1].clone() };
            self.s = Secret::load(&st).unwrap(); self.dirty = false;
        }
        fn snap(&self) -> ([u8; 32], Option<[u8; 32]>, bool, bool) { (self.s.value, self.s.round, self.s.proven, self.s.settled) }
    }
    pub struct Stats { pub ev: [u64; 12], pub finishes: u64, pub mixes: u64, pub crosses: u64, pub moves: u64, pub voids: u64, pub closed: u64, pub loads: u64 }


    /// The model's J, read off two real states.
    fn j_holds(a: &Secret, b: &Secret, live: bool) -> Result<(), String> {
        if a.value == b.value || step(&a.value) == b.value || step(&b.value) == a.value { return Ok(()); }
        for (x, y) in [(a, b), (b, a)] {
            if let Some(r) = x.round { if y.value == mixed(&x.value, &r) {
                if y.round.is_some() || y.settled || (live && x.round_clear) { return Err(format!("J case 2 shape wrong: y.round {} y.settled {} x.clear {}", y.round.is_some(), y.settled, x.round_clear)); }
                return Ok(());
            } }
        }
        Err("neither near nor one-mixed".into())
    }
    /// Returns Err(description) when a property fails.
    pub fn history(seed: u64, steps: usize, mode: Mode, start: u8, st: &mut Stats) -> Result<(), String> {
        let mut g = Rng(seed.wrapping_mul(0x9e3779b97f4a7c15) | 1);
        for _ in 0..4 { g.next(); }
        let (a, b) = match start {
            0 => proven_pair(),
            1 => pair(),
            _ => { let v = round_value(&bytes(40), b"ctx"); let (a, b) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap()); store(&a); store(&b); (a, b) }
        };
        let mk = |s: Secret| { let st = s.save(); Dev { s, halves: Vec::new(), stored: vec![st], dirty: false, taken: 0, my_offers: Vec::new(), my_mines: Vec::new() } };
        let mut d = [mk(a), mk(b)];
        // the network: everything ever sent
        let mut offers: Vec<(usize, bool, Vec<u8>)> = Vec::new();
        let mut replies: Vec<(usize, bool, Vec<u8>, Vec<u8>)> = Vec::new();
        let mut proofs: Vec<(usize, Vec<u8>, [u8; 32])> = Vec::new();
        let mut keys: Vec<(usize, Vec<u8>, [u8; 32])> = Vec::new();
        // rounds announced by the layer above: (value at end 0, value at end 1)
        let mut rounds: Vec<[[u8; 32]; 2]> = Vec::new();
        let mut ctr = 0u64;
        let mut fresh = |tag: u8| { ctr += 1; let mut f = vec![tag; 8]; f.extend_from_slice(&ctr.to_be_bytes()); f };
        let maxh = if mode == Mode::TwoHalves { 2 } else { 1 };
        for stepn in 0..steps {
            let e = g.below(2) as usize; let f = 1 - e;
            let pick = g.below(100);
            // the layer above announces a round now and then
            if g.pm(if std::env::var("ADV_ROUNDY").is_ok() { 120 } else { 30 }) {
                let k = rounds.len() as u8;
                let base = hmac(&[k; 32], b"round");
                let mut alt = base; alt[0] ^= 1;
                rounds.push(if g.pm(150) { if g.pm(500) { [base, alt] } else { [alt, base] } } else { [base, base] });
            }
            let idle_ok = d[e].halves.len() < maxh;
            if pick < 40 && idle_ok && (d[e].halves.is_empty() || mode == Mode::TwoHalves) {
                // idle actions
                let q = g.below(100);
                if q < 15 {
                    // offer
                    let round = d[e].s.holds_round() && g.pm(if std::env::var("ADV_ROUNDY").is_ok() { 850 } else { 500 });
                    if d[e].dirty { d[e].store(); }
                    let fr = if mode == Mode::ReuseInit && !d[e].my_offers.is_empty() && g.pm(300) {
                        let o = d[e].my_offers[g.below(d[e].my_offers.len() as u64) as usize].clone(); if o.0 && !d[e].s.holds_round() { continue; } if o.0 != round { continue; } o.1 } else { fresh(b'i') };
                    let ok = if round { d[e].s.offer_round(&fr).map(|_| ()) } else { d[e].s.offer(&fr).map(|_| ()) };
                    if let Err(x) = ok { return Err(format!("offer refused {x:?}")); }
                    d[e].my_offers.push((round, fr.clone()));
                    offers.push((e, round, fr.clone()));
                    d[e].halves.push(H::Off { round, fresh: fr }); st.ev[0] += 1;
                } else if q < 70 {
                    // answer an offer
                    let (mut round, theirs) = if offers.is_empty() || g.pm(20) { (g.pm(300), g.junk(16)) } else {
                        let dedupe = g.pm(900);
                        let far: Vec<&(usize, bool, Vec<u8>)> = offers.iter().filter(|o| o.0 == f && !(dedupe && replies.iter().any(|r| r.0 == e && r.2 == o.2))).collect();
                        if far.is_empty() && g.pm(900) { continue; }
                        let o = if !far.is_empty() && g.pm(850) { far[far.len() - 1 - g.below((far.len() as u64).min(2)) as usize] } else { &offers[g.below(offers.len() as u64) as usize] };
                        (o.1, o.2.clone()) };
                    if g.pm(50) { round = !round; }
                    if round && !d[e].s.holds_round() { continue; }
                    if d[e].dirty { d[e].store(); }
                    let mine = if mode == Mode::ReuseResp && !d[e].my_mines.is_empty() && g.pm(300) { d[e].my_mines[g.below(d[e].my_mines.len() as u64) as usize].clone() } else { fresh(b'r') };
                    let s = &mut d[e].s;
                    let r = if round { s.answer_round(&theirs, &mine, b"t") } else { s.answer(&theirs, &mine, X, b"t") };
                    let (att, p) = match r { Ok(x) => x, Err(x) => return Err(format!("answer refused {x:?}")) };
                    let k = keep(&att); drop(att);
                    d[e].my_mines.push(mine.clone());
                    replies.push((e, round, theirs, mine));
                    proofs.push((e, k.transcript.clone(), p));
                    d[e].halves.push(H::Open(k)); st.ev[1] += 1;
                } else if q < 85 {
                    // take the newest announced round not yet taken
                    if d[e].taken < rounds.len() {
                        let v = rounds[rounds.len() - 1][e];
                        if d[e].s.hold_round(v).is_ok() { d[e].taken = rounds.len(); d[e].dirty = true; if g.pm(700) { d[e].store(); } }
                    }
                } else if q < 94 {
                    if d[e].s.void_round().is_ok() { st.voids += 1; d[e].dirty = true; if g.pm(700) { d[e].store(); } }
                } else {
                    d[e].crash(mode == Mode::OldLoad && g.pm(300)); st.loads += 1;
                }
                continue;
            }
            if d[e].halves.is_empty() { continue; }
            let hi = g.below(d[e].halves.len() as u64) as usize;
            let h = d[e].halves.remove(hi);
            match h {
                H::Off { round, fresh: mine } => {
                    if pick < 94 {
                        let fits: Vec<&(usize, bool, Vec<u8>, Vec<u8>)> = replies.iter().filter(|r| r.2 == mine).collect();
                        let theirs = if !fits.is_empty() && g.pm(600) { fits[fits.len() - 1].3.clone() } else if !fits.is_empty() && g.pm(750) { fits[g.below(fits.len() as u64) as usize].3.clone() }
                            else if fits.is_empty() && g.pm(985) { d[e].halves.insert(hi.min(d[e].halves.len()), H::Off { round, fresh: mine }); continue; } else if !replies.is_empty() && g.pm(800) { replies[g.below(replies.len() as u64) as usize].3.clone() }
                            else if g.pm(300) { g.junk(16) } else { d[e].halves.insert(hi.min(d[e].halves.len()), H::Off { round, fresh: mine }); continue; };
                        let kind = if round { KIND_ROUND } else { KIND_SESSION };
                        let s = &mut d[e].s;
                        let o = Offer { s, kind, fresh: mine.clone() };
                        let r = if round { o.open_round(&theirs, b"t") } else { o.open(&theirs, X, b"t") };
                        let (att, p) = match r { Ok(x) => x, Err(x) => return Err(format!("open refused {x:?}")) };
                        let k = keep(&att); drop(att);
                        proofs.push((e, k.transcript.clone(), p));
                        d[e].halves.push(H::Open(k)); st.ev[2] += 1;
                    } else if pick < 97 { st.ev[3] += 1;
                        // give up
                        if mode == Mode::CarryAcrossStop && g.pm(300) { d[e].crash(false); st.loads += 1; d[e].halves.push(H::Off { round, fresh: mine }); }
                    } else { d[e].crash(mode == Mode::OldLoad && g.pm(300)); st.loads += 1; if mode == Mode::CarryAcrossStop && g.pm(500) && (!round || d[e].s.holds_round()) { d[e].halves.push(H::Off { round, fresh: mine }); } }
                }
                H::Open(k) => {
                    if k.confirmed && pick < 75 {
                        let was_round = k.kind == KIND_ROUND;
                        let t = k.transcript.clone();
                        let key = match again(&mut d[e].s, &k).finish() { Ok(x) => x, Err(x) => return Err(format!("finish refused {x:?}")) };
                        st.finishes += 1; if was_round { st.mixes += 1; }
                        d[e].dirty = true;
                        if g.pm(700) { d[e].store(); }
                        if let Some(key) = key {
                            for (who, kt, kk) in &keys { if *kt == t && *who != e && *kk != key { return Err(format!("step {stepn}: two ends finished one transcript with two keys (finisher e{e} role {:?}; earlier finishes of it: {:?})", k.role, keys.iter().filter(|q| q.1 == t).map(|q| q.0).collect::<Vec<_>>())); } }
                            keys.push((e, t, key));
                        }
                    } else if pick < 90 {
                        let p = {
                            let refl = g.pm(60);
                            let same: Vec<&(usize, Vec<u8>, [u8; 32])> = proofs.iter().filter(|p| p.1 == k.transcript && (refl || p.0 == f)).collect();
                            let c = g.below(100);
                            if c < 85 && same.is_empty() && g.pm(900) { d[e].halves.push(H::Open(k)); continue; }
                            if c < 85 && !same.is_empty() { same[g.below(same.len() as u64) as usize].2 }
                            else if c < 93 && !proofs.is_empty() { proofs[g.below(proofs.len() as u64) as usize].2 }
                            else if c < 95 { let mut j = [0u8; 32]; j.copy_from_slice(&g.junk(32)); j }
                            else { let far: Vec<&(usize, Vec<u8>, [u8; 32])> = proofs.iter().filter(|p| p.0 == f).collect(); if far.is_empty() { d[e].halves.push(H::Open(k)); continue; } far[far.len() - 1].2 }
                        };
                        let before = d[e].snap();
                        let held_before = d[e].s.holds_round();
                        let mut att = again(&mut d[e].s, &k);
                        let out = att.accept(&p);
                        if std::env::var("ADV_TRACE").is_ok() { let src = proofs.iter().find(|q| q.2 == p).map(|q| (q.0, q.1 == k.transcript)); eprintln!("{stepn} e{e} role {:?} kind {} accept src {:?} -> {:?} tries {}", k.role, k.kind, src, out.map(|o| o.is_some()), k.tries); }
                        let k2 = keep(&att); drop(att);
                        match out {
                            Ok(Some(moved)) => {
                                st.moves += 1; if held_before && !d[e].s.holds_round() { st.crosses += 1; }
                                if mode == Mode::UnstoredSend && g.pm(400) {
                                    proofs.push((e, k2.transcript.clone(), moved)); // sent before stored
                                    if g.pm(500) { d[e].crash(false); st.loads += 1; continue; }
                                    d[e].store();
                                } else {
                                    d[e].store();
                                    proofs.push((e, k2.transcript.clone(), moved));
                                }
                            }
                            Ok(None) => { st.ev[4] += 1; if before != d[e].snap() { return Err("Ok(None) changed state".into()); } }
                            Err(x) => { st.ev[5] += 1;
                                if x == Refusal::Closed { st.closed += 1; }
                                if before != d[e].snap() { return Err(format!("step {stepn}: a refused proof changed the secret")); }
                            }
                        }
                        d[e].halves.push(H::Open(k2));
                    } else if pick < 97 { st.ev[6] += 1;
                        // give up
                    } else if pick < 98 { d[e].halves.push(H::Open(k)); } else { d[e].crash(mode == Mode::OldLoad && g.pm(300)); st.loads += 1; }
                }
            }
            if stepn % 10 == 9 || (mode == Mode::Keep && std::env::var("ADV_EVERY").is_ok()) {
                // from the stored states, and from the live ones with their halves given up
                let s0 = Secret::load(d[0].stored.last().unwrap()).unwrap();
                let s1 = Secret::load(d[1].stored.last().unwrap()).unwrap();
                if mode == Mode::Keep { if let Err(x) = j_holds(&s0, &s1, false) { return Err(format!("step {stepn}: stored J fails: {x}")); }
                    if d[0].halves.is_empty() && d[1].halves.is_empty() { if let Err(x) = j_holds(&d[0].s, &d[1].s, true) { return Err(format!("step {stepn}: live J fails: {x}")); } } }
                if !clean_both(&s0, &s1) { return Err(format!("step {stepn}: stored states do not confirm cleanly")); }
                if !clean_both(&d[0].s, &d[1].s) { return Err(format!("step {stepn}: live states do not confirm cleanly")); }
            }
        }
        let s0 = Secret::load(d[0].stored.last().unwrap()).unwrap();
        let s1 = Secret::load(d[1].stored.last().unwrap()).unwrap();
        if !clean_both(&s0, &s1) { return Err("end: stored states do not confirm cleanly".into()); }
        Ok(())
    }

    fn sweep(mode: Mode, n: u64, steps: usize) -> (u64, Vec<(u64, u8, String)>, Stats) {
        let mut st = Stats { ev: [0; 12], finishes: 0, mixes: 0, crosses: 0, moves: 0, voids: 0, closed: 0, loads: 0 };
        let mut bad = Vec::new();
        let base: u64 = std::env::var("ADV_BASE").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
        for seed in base..base + n {
            let start = (seed % 3) as u8;
            if let Err(e) = history(seed, steps, mode, start, &mut st) { bad.push((seed, start, e)); }
        }
        (n, bad, st)
    }
    fn report(mode: Mode, n: u64, bad: &[(u64, u8, String)], st: &Stats) {
        eprintln!("ev {:?}", st.ev); eprintln!("{mode:?}: {n} histories, {} failed; finishes {} mixes {} crosses {} moves {} voids {} closed {} loads {}", bad.len(), st.finishes, st.mixes, st.crosses, st.moves, st.voids, st.closed, st.loads);
        for b in bad.iter().take(5) { eprintln!("   seed {} start {}: {}", b.0, b.1, b.2); }
    }
    fn n_env(def: u64) -> u64 { std::env::var("ADV_N").ok().and_then(|v| v.parse().ok()).unwrap_or(def) }

    #[test] fn r0_keep_every_condition() { let (n, bad, st) = sweep(Mode::Keep, n_env(500), 1000); report(Mode::Keep, n, &bad, &st); assert!(bad.is_empty()); }
    #[test] fn r1_initiator_reuse() { let (n, bad, st) = sweep(Mode::ReuseInit, n_env(500), 1000); report(Mode::ReuseInit, n, &bad, &st); }
    #[test] fn r2_responder_reuse() { let (n, bad, st) = sweep(Mode::ReuseResp, n_env(500), 1000); report(Mode::ReuseResp, n, &bad, &st); }
    #[test] fn r3_two_halves() { let (n, bad, st) = sweep(Mode::TwoHalves, n_env(500), 1000); report(Mode::TwoHalves, n, &bad, &st); }
    #[test] fn r4_unstored_send() { let (n, bad, st) = sweep(Mode::UnstoredSend, n_env(500), 1000); report(Mode::UnstoredSend, n, &bad, &st); }
    #[test] fn r5_old_load() { let (n, bad, st) = sweep(Mode::OldLoad, n_env(500), 1000); report(Mode::OldLoad, n, &bad, &st); }
    #[test] fn r6_offer_carried_across_a_stop() { let (n, bad, st) = sweep(Mode::CarryAcrossStop, n_env(500), 1000); report(Mode::CarryAcrossStop, n, &bad, &st); }
}
