// The tenth read's state machine reader: the lines it appended to its copy of cirislink.rs
// (version 11, history/cirislink_v11.rs), after its last line: the modules blind10 and
// blind10_directed.


// ================================================================ blind review 10: the machine
#[cfg(test)]
mod blind10 {
    use super::*;

    pub struct Rng(pub u64);
    impl Rng {
        pub fn next(&mut self, n: u64) -> u64 { self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (self.0 >> 33) % n }
    }

    #[derive(Clone)]
    pub struct K { pub role: Role, pub kind: u8, pub transcript: Vec<u8>, pub x: Vec<u8>, pub prk: [u8; 32], pub confirmed: bool, pub tries: u8, pub refused: [[u8; 32]; MAX_TRIES as usize] }
    pub fn keep(a: &Attempt) -> K { K { role: a.role, kind: a.kind, transcript: a.transcript.clone(), x: a.x.clone(), prk: a.prk, confirmed: a.confirmed, tries: a.tries, refused: a.refused } }
    pub fn again<'a>(s: &'a mut Secret, k: &K) -> Attempt<'a> { Attempt { s, role: k.role, kind: k.kind, transcript: k.transcript.clone(), x: k.x.clone(), prk: k.prk, confirmed: k.confirmed, tries: k.tries, refused: k.refused } }

    #[derive(Clone)]
    pub enum H { Idle, Offered { round: bool, fresh: [u8; 16] }, Open(K) }
    #[derive(Clone, Copy, PartialEq, Debug)]
    pub enum Said { Frozen, Kept, Dropped }

    pub struct Dev {
        pub s: Option<Secret>,
        pub half: H,
        pub stored: Option<Vec<u8>>,
        pub pend_proofs: Vec<[u8; 32]>,
        pub pend_said: Vec<Said>,
        pub pend_key: Option<(Vec<u8>, [u8; 32])>,
        pub next_round: u8,
    }

    pub fn round_val(k: u8, e: usize, altered: &[bool]) -> [u8; 32] {
        let mut v = [0x77u8; 32]; v[0] = k; v[1] = 0x31;
        if altered[k as usize % altered.len()] && e == 1 { v[2] ^= 1; }
        v
    }

    /// Store what the device holds and publish what was waiting on the store.
    pub fn store(d: &mut Dev, proofs: &mut Vec<[u8; 32]>, told_far: &mut Vec<Said>, keys: &mut Vec<(Vec<u8>, [u8; 32])>) {
        if let Some(s) = d.s.as_ref() { d.stored = Some(s.save()); }
        proofs.extend(d.pend_proofs.drain(..));
        told_far.extend(d.pend_said.drain(..));
        if let Some(k) = d.pend_key.take() { keys.push(k); }
    }
    pub fn dirty(d: &Dev) -> bool { d.s.as_ref().map_or(false, |s| !s.saved.get()) }

    pub struct Cfg { pub stop_p: u64, pub freeze_p: u64, pub check_j: bool, pub first: bool, pub same: bool, pub lazy: bool, pub kept_at_once: bool, pub stops: bool, pub altered_rounds: bool }

    /// Returns Err(text) on a violation.
    pub fn history(seed: u64, steps: usize, cfg: &Cfg) -> Result<(), String> {
        let mut rng = Rng(seed.wrapping_mul(0x9e3779b97f4a7c15) ^ 0xb10d10);
        let altered: Vec<bool> = (0..8).map(|_| cfg.altered_rounds && rng.next(3) == 0).collect();
        let (sa, sb) = if cfg.first {
            let va = round_value(&[0x41u8; 32], b"first");
            let vb = if cfg.same { va } else { round_value(&[0x42u8; 32], b"first") };
            (Secret::from_round(va).unwrap(), Secret::from_round(vb).unwrap())
        } else { (Secret::trade(&[1u8; 32], &[2u8; 32]).unwrap(), Secret::trade(&[2u8; 32], &[1u8; 32]).unwrap()) };
        let dev = |s: Secret| { let st = s.save(); Dev { s: Some(s), half: H::Idle, stored: Some(st), pend_proofs: vec![], pend_said: vec![], pend_key: None, next_round: 0 } };
        let mut d = [dev(sa), dev(sb)];
        let mut offers: [Vec<(bool, [u8; 16])>; 2] = [vec![], vec![]];
        let mut replies: [Vec<([u8; 16], [u8; 16])>; 2] = [vec![], vec![]];
        let mut proofs: [Vec<[u8; 32]>; 2] = [vec![], vec![]];
        let mut told: [Vec<Said>; 2] = [vec![], vec![]];
        let mut keys: Vec<(Vec<u8>, [u8; 32])> = vec![];
        let mut drawn = 0u64;
        let mut fresh = move || { drawn += 1; let mut f = *b"fresh.. ........"; f[8..].copy_from_slice(&drawn.to_be_bytes()); f };
        let mut trace: Vec<String> = vec![];
        for stepno in 0..steps {
            let e = rng.next(2) as usize; let f = 1 - e;
            let pick = rng.next(100);
            // --- the clear's messages and the store, stops, freezes
            if pick < 6 {
                if told[e].is_empty() { continue; }
                let said = told[e][rng.next(told[e].len() as u64) as usize];
                trace.push(format!("{stepno}: {e} hears {said:?}"));
                hear(&mut d, &mut told, &mut proofs, &mut keys, e, said, cfg, &mut rng);
            } else if pick < 12 {
                if !cfg.lazy || dirty(&d[e]) || !d[e].pend_proofs.is_empty() || !d[e].pend_said.is_empty() || d[e].pend_key.is_some() {
                    let (a, b) = told.split_at_mut(1); let tf = if f == 0 { &mut a[0] } else { &mut b[0] };
                    store(&mut d[e], &mut proofs[e], tf, &mut keys);
                    trace.push(format!("{stepno}: {e} stores"));
                }
            } else if pick < 12 + cfg.stop_p && cfg.stops {
                // stop: what was not stored is lost, and so is the half
                let dv = &mut d[e];
                if let Some(st) = dv.stored.as_ref() { if dv.s.is_some() { dv.s = Some(Secret::load(st).unwrap()); } }
                dv.half = H::Idle; dv.pend_proofs.clear(); dv.pend_said.clear(); dv.pend_key = None;
                trace.push(format!("{stepno}: {e} stops and loads"));
            } else if pick < 12 + cfg.stop_p + cfg.freeze_p {
                let dv = &mut d[e];
                if let (H::Idle, Some(s)) = (&dv.half, dv.s.as_mut()) {
                    if s.freeze().is_ok() {
                        dv.pend_said.push(Said::Frozen);
                        trace.push(format!("{stepno}: {e} freezes"));
                        if !cfg.lazy { let (a, b) = told.split_at_mut(1); let tf = if f == 0 { &mut a[0] } else { &mut b[0] }; store(&mut d[e], &mut proofs[e], tf, &mut keys); }
                    }
                }
            } else {
                step_machine(&mut d, e, pick, &mut rng, &mut offers, &mut replies, &mut proofs, &mut told, &mut keys, &mut fresh, &altered, cfg, &mut trace, stepno)?;
            }
            // the model's shapes, on the reference's values, wherever neither end has a half open
            if cfg.check_j && (!cfg.first || cfg.same) {
                if let (H::Idle, H::Idle, Some(sa), Some(sb)) = (&d[0].half, &d[1].half, d[0].s.as_ref(), d[1].s.as_ref()) {
                    if let Err(w) = j_shape(sa, sb) { return Err(format!("{stepno}: not a shape of the model: {w}\n{}", trace.join("\n"))); }
                    // and if either or both stopped now
                    let la = d[0].stored.as_ref().map(|b| Secret::load(b).unwrap());
                    let lb = d[1].stored.as_ref().map(|b| Secret::load(b).unwrap());
                    if let (Some(la), Some(lb)) = (la.as_ref(), lb.as_ref()) {
                        for (x, y, w) in [(la, sb, "stored a"), (sa, lb, "stored b"), (la, lb, "both stored")] {
                            if let Err(m) = j_shape(x, y) { return Err(format!("{stepno}: {w}: not a shape of the model: {m}\n{}", trace.join("\n"))); }
                        }
                    }
                }
            }
            // the one key
            for (i, (t, k)) in keys.iter().enumerate() { for (t2, k2) in &keys[i + 1..] { if t == t2 && k != k2 { return Err(format!("two keys for one transcript\n{}", trace.join("\n"))); } } }
            // the clear: no end drops a value the far end has proven
            for x in 0..2 { if d[x].s.is_none() && d[1 - x].s.as_ref().map_or(false, |s| s.proven()) { return Err(format!("{x} dropped, far end proven\n{}", trace.join("\n"))); } }
        }
        // the end: give halves up, store everything, end the clear
        for x in 0..2 { d[x].half = H::Idle; let (a, b) = told.split_at_mut(1); let tf = if x == 0 { &mut b[0] } else { &mut a[0] }; store(&mut d[x], &mut proofs[x], tf, &mut keys); }
        let mut heard = [0usize; 2];
        for _ in 0..8 {
            for x in 0..2 {
                if let Some(s) = d[x].s.as_mut() {
                    if !s.proven() && !s.strong() && s.freeze().is_ok() { d[x].pend_said.push(Said::Frozen); }
                    else if s.frozen() { d[x].pend_said.push(Said::Frozen); }
                }
                let (a, b) = told.split_at_mut(1); let tf = if x == 0 { &mut b[0] } else { &mut a[0] };
                store(&mut d[x], &mut proofs[x], tf, &mut keys);
            }
            for x in 0..2 { while heard[x] < told[x].len() { let said = told[x][heard[x]]; heard[x] += 1; hear(&mut d, &mut told, &mut proofs, &mut keys, x, said, &Cfg { stop_p: cfg.stop_p, freeze_p: cfg.freeze_p, kept_at_once: false, check_j: cfg.check_j, first: cfg.first, same: cfg.same, lazy: cfg.lazy, stops: cfg.stops, altered_rounds: cfg.altered_rounds }, &mut rng); } }
            for x in 0..2 { let (a, b) = told.split_at_mut(1); let tf = if x == 0 { &mut b[0] } else { &mut a[0] }; store(&mut d[x], &mut proofs[x], tf, &mut keys); }
            for x in 0..2 { if d[x].s.is_none() && d[1 - x].s.as_ref().map_or(false, |s| s.proven()) { return Err(format!("end: {x} dropped, far end proven\n{}", trace.join("\n"))); } }
            if d.iter().all(|dv| dv.s.as_ref().map_or(true, |s| !s.frozen())) && heard[0] == told[0].len() && heard[1] == told[1].len() { break; }
        }
        if std::env::var("B10_STATS").is_ok() {
            STATS.with(|st| { let mut st = st.borrow_mut(); for t in &trace { for key in ["moves", "finishes a round", "finishes a session", "voids", "freezes", "hears Kept", "hears Dropped", "hears Frozen", "stops", "holds round"] { if t.contains(key) { *st.entry(key).or_insert(0) += 1; } } }
                let dropped = d.iter().filter(|dv| dv.s.is_none()).count(); *st.entry(["none dropped", "one dropped", "both dropped"][dropped]).or_insert(0) += 1; });
        }
        if d.iter().any(|dv| dv.s.as_ref().map_or(false, |s| s.frozen())) { return Err(format!("an end stays frozen\n{}", trace.join("\n"))); }
        match (d[0].s.is_some(), d[1].s.is_some()) {
            (false, false) => return Ok(()),
            (true, true) => {}
            _ => return Err(format!("one end kept, the other dropped\n{}", trace.join("\n"))),
        }
        if cfg.first && !cfg.same { return Err(format!("two values both kept\n{}", trace.join("\n"))); }
        for swap in [false, true] {
            let (mut ca, mut cb) = (Secret::load(d[0].stored.as_ref().unwrap()).unwrap(), Secret::load(d[1].stored.as_ref().unwrap()).unwrap());
            let (ka, kb) = if swap { let (kb, ka) = super::tests_run(&mut cb, &mut ca, false, b"clean"); (ka, kb) } else { super::tests_run(&mut ca, &mut cb, false, b"clean") };
            if !(matches!(ka, Some(Some(_))) && ka == kb && ca.value == cb.value) { return Err(format!("parted (swap {swap})\n{}", trace.join("\n"))); }
            // and rounds go on: both drop what they hold, take one new round, confirm it, and a session follows
            for c in [&mut ca, &mut cb] { if c.holds_round() { if c.void_round().is_err() { return Err(format!("cannot void after a clean session\n{}", trace.join("\n"))); } } c.save(); }
            ca.hold_round([0x99; 32]).map_err(|r| format!("a cannot hold: {r:?}\n{}", trace.join("\n")))?;
            cb.hold_round([0x99; 32]).map_err(|r| format!("b cannot hold: {r:?}\n{}", trace.join("\n")))?;
            let (ka, kb) = super::tests_run(&mut ca, &mut cb, true, b"rclean");
            if (ka, kb) != (Some(None), Some(None)) { return Err(format!("a clean round did not confirm\n{}", trace.join("\n"))); }
            let (ka, kb) = super::tests_run(&mut cb, &mut ca, false, b"clean2");
            if !(matches!(ka, Some(Some(_))) && ka == kb) { return Err(format!("no session after the round\n{}", trace.join("\n"))); }
        }
        Ok(())
    }

    fn hear(d: &mut [Dev; 2], told: &mut [Vec<Said>; 2], proofs: &mut [Vec<[u8; 32]>; 2], keys: &mut Vec<(Vec<u8>, [u8; 32])>, e: usize, said: Said, cfg: &Cfg, rng: &mut Rng) {
        let f = 1 - e;
        match said {
            Said::Frozen => {
                if d[e].s.is_none() { told[f].push(Said::Dropped); return; }
                // a stored state that is proven or strong may say "kept" at once, keeping its half
                if cfg.kept_at_once && rng.next(2) == 0 {
                    if let Some(st) = d[e].stored.as_ref() { let l = Secret::load(st).unwrap(); if l.proven() || l.strong() { told[f].push(Said::Kept); return; } }
                }
                d[e].half = H::Idle;
                let mut s = d[e].s.take().unwrap();
                loop {
                    match s.answer_clear() {
                        Clear::Kept(k) => { d[e].s = Some(k); told[f].push(Said::Kept); break; }
                        Clear::Unsaved(k) => { d[e].s = Some(k); let (a, b) = told.split_at_mut(1); let tf = if f == 0 { &mut a[0] } else { &mut b[0] }; store(&mut d[e], &mut proofs[e], tf, keys); s = d[e].s.take().unwrap(); }
                        Clear::Dropped => { d[e].stored = None; d[e].pend_proofs.clear(); d[e].pend_said.clear(); d[e].pend_key = None; told[f].push(Said::Dropped); break; }
                    }
                }
            }
            Said::Kept => { if let Some(s) = d[e].s.as_mut() { if s.frozen() { s.heard_kept(); } } }
            Said::Dropped => {
                if let Some(s) = d[e].s.take() {
                    if s.frozen() { d[e].half = H::Idle; d[e].stored = None; d[e].pend_proofs.clear(); d[e].pend_said.clear(); d[e].pend_key = None; }
                    else { d[e].s = Some(s); }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn step_machine(d: &mut [Dev; 2], e: usize, pick: u64, rng: &mut Rng, offers: &mut [Vec<(bool, [u8; 16])>; 2], replies: &mut [Vec<([u8; 16], [u8; 16])>; 2],
                    proofs: &mut [Vec<[u8; 32]>; 2], told: &mut [Vec<Said>; 2], keys: &mut Vec<(Vec<u8>, [u8; 32])>, fresh: &mut dyn FnMut() -> [u8; 16], altered: &[bool], cfg: &Cfg, trace: &mut Vec<String>, stepno: usize) -> Result<(), String> {
        let f = 1 - e;
        let (tl, tr) = told.split_at_mut(1); let told_f: &mut Vec<Said> = if f == 0 { &mut tl[0] } else { &mut tr[0] };
        let (pl, pr) = proofs.split_at_mut(1); let (proofs_e, proofs_f): (&mut Vec<[u8; 32]>, &mut Vec<[u8; 32]>) = if e == 0 { (&mut pl[0], &mut pr[0]) } else { (&mut pr[0], &mut pl[0]) };
        let dv = &mut d[e];
        let Some(s) = dv.s.as_mut() else { return Ok(()) };
        // with eager stores, nothing is ever left unstored
        let half = std::mem::replace(&mut dv.half, H::Idle);
        match half {
            H::Idle if pick < 40 => {
                let round = s.holds_round() && rng.next(2) == 0;
                let fr = fresh();
                let ok = if round { s.offer_round(&fr).is_ok() } else { s.offer(&fr).is_ok() };
                if !ok { return Ok(()); }
                offers[e].push((round, fr));
                dv.half = H::Offered { round, fresh: fr };
                trace.push(format!("{stepno}: {e} offers {} {:?}", if round { "round" } else { "session" }, &fr[8..]));
            }
            H::Idle if pick < 65 => {
                if offers[f].is_empty() { return Ok(()); }
                let n = offers[f].len() as u64;
                let (round, theirs) = offers[f][if rng.next(4) != 0 { n - 1 } else { rng.next(n) } as usize];
                let mine = fresh();
                let r = if round { s.answer_round(&theirs, &mine, b"t") } else { s.answer(&theirs, &mine, X10, b"t") };
                let Ok((att, proof)) = r else { return Ok(()) };
                let k = keep(&att); drop(att);
                replies[e].push((theirs, mine)); proofs_e.push(proof);
                dv.half = H::Open(k);
                trace.push(format!("{stepno}: {e} answers {:?} with {:?}", &theirs[8..], &mine[8..]));
            }
            H::Idle if pick < 82 => {
                if rng.next(3) != 0 {
                    let v = round_val(dv.next_round, e, altered);
                    if s.hold_round(v).is_ok() { dv.next_round += 1; trace.push(format!("{stepno}: {e} holds round {}", dv.next_round - 1)); }
                } else if s.void_round().is_ok() { trace.push(format!("{stepno}: {e} voids")); }
                if !cfg.lazy && dirty(dv) { store(dv, proofs_e, told_f, keys); }
            }
            H::Idle => {}
            H::Offered { round, fresh: mine } if pick < 70 => {
                let fits: Vec<[u8; 16]> = replies[f].iter().filter(|r| r.0 == mine).map(|r| r.1).collect();
                let theirs = if !fits.is_empty() && rng.next(8) != 0 { fits[rng.next(fits.len() as u64) as usize] }
                    else if !replies[f].is_empty() && rng.next(4) == 0 { replies[f][rng.next(replies[f].len() as u64) as usize].1 }
                    else { dv.half = H::Offered { round, fresh: mine }; return Ok(()) };
                let r = if round { s.offer_round(&mine).unwrap().open_round(&theirs, b"t") } else { s.offer(&mine).unwrap().open(&theirs, X10, b"t") };
                let (att, proof) = r.unwrap();
                let k = keep(&att); drop(att);
                proofs_e.push(proof);
                dv.half = H::Open(k);
                trace.push(format!("{stepno}: {e} opens {:?} on {:?}", &mine[8..], &theirs[8..]));
            }
            H::Offered { .. } if pick >= 92 => { trace.push(format!("{stepno}: {e} gives its offer up")); }
            kept @ H::Offered { .. } => dv.half = kept,
            H::Open(k) if k.confirmed && pick < 70 => {
                let t = k.transcript.clone();
                let key = again(s, &k).finish().unwrap();
                trace.push(format!("{stepno}: {e} finishes {}", if key.is_some() { "a session" } else { "a round" }));
                if let Some(key) = key { dv.pend_key = Some((t, key)); }
                if !cfg.lazy { store(dv, proofs_e, told_f, keys); }
            }
            H::Open(k) if pick < 88 => {
                let p = match rng.next(10) {
                    0 => { let mut junk = [0u8; 32]; for x in junk.iter_mut() { *x = rng.next(256) as u8; } junk }
                    1 if !proofs_e.is_empty() => proofs_e[rng.next(proofs_e.len() as u64) as usize],
                    _ if !proofs_f.is_empty() => { let n = proofs_f.len() as u64; proofs_f[if rng.next(4) != 0 { n - 1 - rng.next(n.min(3)) } else { rng.next(n) } as usize] }
                    _ => { dv.half = H::Open(k); return Ok(()) }
                };
                let before = (s.value, s.round, s.proven, s.settled);
                let mut att = again(s, &k);
                let out = att.accept(&p);
                let k = keep(&att); drop(att);
                match out {
                    Ok(Some(moved)) => { dv.pend_proofs.push(moved); trace.push(format!("{stepno}: {e} moves")); if !cfg.lazy { store(dv, proofs_e, told_f, keys); } }
                    Ok(None) => { if !k.confirmed { return Err("confirmed nothing".into()); } }
                    Err(_) => { if before != (s.value, s.round, s.proven, s.settled) { return Err(format!("{e}: a refused proof moved the secret")); } }
                }
                dv.half = H::Open(k);
            }
            H::Open(_) if pick >= 94 => { trace.push(format!("{stepno}: {e} gives its half up")); }
            kept => dv.half = kept,
        }
        Ok(())
    }


    /// `J` of lean/Link.lean on reference values: one chain and near; or one end mixed alone,
    /// holds no round, is unsettled, and the other holds that round at the value it was mixed at
    /// and may not drop it. Also `drop_is_safe` and `settled_means_followed`.
    pub fn j_shape(a: &Secret, b: &Secret) -> Result<(), String> {
        let near = |x: &Secret, y: &Secret| x.value == y.value || step(&x.value) == y.value || step(&y.value) == x.value;
        let alone = |m: &Secret, o: &Secret| o.round.map_or(false, |r| mixed(&o.value, &r) == m.value) && m.round.is_none() && !m.settled && !o.round_clear;
        let j = near(a, b) || alone(a, b) || alone(b, a);
        if !j { return Err(format!("a {:?} b {:?}", (a.round.is_some(), a.round_clear, a.settled), (b.round.is_some(), b.round_clear, b.settled))); }
        for (x, y) in [(a, b), (b, a)] {
            if x.round.is_some() && x.round_clear && !near(x, y) { return Err("a droppable round while the far end mixed it".into()); }
            if x.settled && !(near(x, y) || x.round.map_or(false, |r| mixed(&x.value, &r) == y.value)) { return Err("settled, far end not followed".into()); }
        }
        Ok(())
    }

    pub const X10: &[u8] = &[0x58; 32];
    thread_local! { pub static STATS: std::cell::RefCell<std::collections::BTreeMap<&'static str, u64>> = std::cell::RefCell::new(std::collections::BTreeMap::new()); }

    #[test]
    fn blind10_combined_machine() {
        let n: u64 = std::env::var("B10_N").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
        let steps: usize = std::env::var("B10_STEPS").ok().and_then(|v| v.parse().ok()).unwrap_or(250);
        let mut fails = 0;
        let cfgs = [
            Cfg { stop_p: 4, freeze_p: 3, check_j: true, first: false, same: true, lazy: false, kept_at_once: false, stops: true, altered_rounds: false },
            Cfg { stop_p: 4, freeze_p: 3, check_j: true, first: false, same: true, lazy: true, kept_at_once: false, stops: true, altered_rounds: true },
            Cfg { stop_p: 4, freeze_p: 3, check_j: true, first: true, same: true, lazy: false, kept_at_once: true, stops: true, altered_rounds: false },
            Cfg { stop_p: 4, freeze_p: 3, check_j: true, first: true, same: true, lazy: true, kept_at_once: true, stops: true, altered_rounds: true },
            Cfg { stop_p: 4, freeze_p: 3, check_j: true, first: true, same: false, lazy: true, kept_at_once: true, stops: true, altered_rounds: true },
            Cfg { stop_p: 1, freeze_p: 0, check_j: true, first: false, same: true, lazy: true, kept_at_once: false, stops: true, altered_rounds: false },
            Cfg { stop_p: 1, freeze_p: 1, check_j: true, first: true, same: true, lazy: true, kept_at_once: true, stops: true, altered_rounds: false },
            Cfg { stop_p: 0, freeze_p: 0, check_j: true, first: false, same: true, lazy: false, kept_at_once: false, stops: false, altered_rounds: true },
        ];
        for (ci, cfg) in cfgs.iter().enumerate() {
            for seed in 0..n {
                if let Err(msg) = history(seed, steps, cfg) {
                    fails += 1;
                    if fails <= 3 { eprintln!("cfg {ci} seed {seed}: {}", msg.lines().next().unwrap_or("")); if std::env::var("B10_TRACE").is_ok() { eprintln!("{msg}"); } }
                }
            }
        }
        if std::env::var("B10_STATS").is_ok() { STATS.with(|st| eprintln!("{:?}", st.borrow())); }
        assert_eq!(fails, 0);
    }
}

#[cfg(test)]
pub(crate) fn tests_run(i: &mut Secret, r: &mut Secret, round: bool, t: &[u8]) -> (Option<Option<[u8; 32]>>, Option<Option<[u8; 32]>>) {
    const FI: &[u8] = b"initiator fresh.";
    const FR: &[u8] = b"responder fresh.";
    let x: &[u8] = &[0x58; 32];
    i.save(); r.save();
    let (mut ar, mut pr) = if round { r.answer_round(FI, FR, t).unwrap() } else { r.answer(FI, FR, x, t).unwrap() };
    let (mut ai, mut pi) = if round { i.offer_round(FI).and_then(|o| o.open_round(FR, t)).unwrap() } else { i.offer(FI).and_then(|o| o.open(FR, x, t)).unwrap() };
    if let Ok(Some(p)) = ai.accept(&pr) { pi = p; }
    let mut again = false;
    if let Ok(Some(p)) = ar.accept(&pi) { pr = p; again = true; }
    if again || !ai.confirmed() { let _ = ai.accept(&pr); }
    let ki = if ai.confirmed() { Some(ai.finish().unwrap()) } else { drop(ai); None };
    let kr = if ar.confirmed() { Some(ar.finish().unwrap()) } else { drop(ar); None };
    i.save(); r.save();
    (ki, kr)
}

#[cfg(test)]
mod blind10_directed {
    use super::*;
    fn st(s: &Secret) { let mut b = s.save(); wipe(&mut b); }
    const X: &[u8] = &[0x58; 32];

    /// The ninth read's history, with the round's confirmation "inside" session S, and a copier of
    /// B that is ON THE PATH of S. S's exchange transcript is the running hash of what S's handshake
    /// put on the wire and the two names: the copier computes it as A does. The copier also knows
    /// the value A and B stepped to (step is public, and it holds B's value from before S) and the
    /// round's value (it is on every road). If the round's frames are not hidden and authenticated
    /// by S's keys, nothing in the derivation stops it: A accepts its proof, mixes, and the pair
    /// never confirms again. The transcript binding adds nothing here; only the channel does.
    #[test]
    fn b10_inside_a_session_only_the_channel_stops_an_on_path_copier() {
        let (mut a, mut b) = (Secret::trade(&[1u8; 32], &[2u8; 32]).unwrap(), Secret::trade(&[2u8; 32], &[1u8; 32]).unwrap());
        st(&a); st(&b);
        let b_copy = b.save();                                       // the copier's copy of B, before S
        // session S between the real A and the real B; its exchange gave x_s, which the copier lacks
        let x_s = [0x5au8; 32];
        let t_s: &[u8] = b"running hash of S's handshake on the wire, with the names A and B";
        let (ka, kb) = super::tests_run(&mut a, &mut b, false, t_s);
        let _ = x_s;
        assert!(matches!(ka, Some(Some(_))) && ka == kb);
        // the copier follows the step: step is a public function of the value it copied
        let mut c = Secret::load(&b_copy).unwrap();
        c.value = step(&c.value);
        assert_eq!(c.value, a.value);
        // a later round "split by B" whose value the copier knows (it is on every road)
        let r = [0x77u8; 32];
        a.hold_round(r).unwrap(); st(&a);
        c.hold_round(r).unwrap(); st(&c);
        // A offers the round's confirmation inside S; the copier reads A's fresh bytes and answers,
        // with S's exchange transcript, which it computed from the wire
        let fa: &[u8] = b"A round fresh 01";
        let fc: &[u8] = b"C round fresh 01";
        let (mut hc, pc) = c.answer_round(fa, fc, t_s).unwrap();
        let (mut ha, pa) = a.offer_round(fa).unwrap().open_round(fc, t_s).unwrap();
        assert_eq!(ha.accept(&pc), Ok(None));                        // A takes the copier's proof
        assert_eq!(ha.finish(), Ok(None)); st(&a);                   // and mixes the round in
        assert_eq!(hc.accept(&pa), Ok(None)); drop(hc);
        assert!(!a.holds_round() && !b.holds_round());
        for i in 0..6u8 {                                            // A and B never confirm again
            assert_eq!(super::tests_run(&mut a, &mut b, false, &[b's', i]), (None, None));
            assert_eq!(super::tests_run(&mut b, &mut a, false, &[b'u', i]), (None, None));
        }
    }

    /// Condition 5's first bullet, by a history version 11 allows: the round's confirmation runs
    /// inside session S, and what the attacker obtains is a SESSION proof. It needs A's session
    /// fresh bytes to be guessable and an exchange in which the initiator contributes nothing fresh
    /// beyond them (B encapsulates to A's static key, so A derives the same x from B's replayed
    /// reply, and the exchange transcript is the same at both ends).
    #[test]
    fn b10_guessable_session_bytes_part_the_pair_with_rounds_inside_a_session() {
        let (mut a, mut b) = (Secret::trade(&[1u8; 32], &[2u8; 32]).unwrap(), Secret::trade(&[2u8; 32], &[1u8; 32]).unwrap());
        st(&a); st(&b);
        let r = [0x66u8; 32];
        a.hold_round(r).unwrap(); b.hold_round(r).unwrap(); st(&a); st(&b);
        // session S, A's bytes are a counter: 0001
        let x_s: &[u8] = &[0x51; 32];
        let t_s: &[u8] = b"S: names A,B; offer 0001; reply";
        let (ka, kb) = {
            let o = a.offer(b"A counter 0000001").unwrap();
            let (mut hb, pb) = b.answer(b"A counter 0000001", b"B random fresh 1", x_s, t_s).unwrap();
            let (mut ha, pa) = o.open(b"B random fresh 1", x_s, t_s).unwrap();
            assert_eq!(ha.accept(&pb), Ok(None)); assert_eq!(hb.accept(&pa), Ok(None));
            (ha.finish().unwrap(), hb.finish().unwrap())
        };
        assert!(ka.is_some() && ka == kb); st(&a); st(&b);
        // the attacker starts a session with B in A's name with A's NEXT counter bytes; B answers
        // (it has no half open), its reply encapsulates to A's static key, and B gives the half up
        let x_static: &[u8] = &[0x52; 32];                         // what A will decapsulate from that reply
        let t_2: &[u8] = b"S2: names A,B; offer 0002; reply ct";
        let p_old = { let (_h, p) = b.answer(b"A counter 0000002", b"B random fresh 2", x_static, t_2).unwrap(); p };
        // inside S, the round's confirmation: B mixes, A's confirmation is lost
        let tr: &[u8] = t_s;
        let (mut hb, _pb) = b.answer_round(b"A round fresh 01", b"B round fresh 01", tr).unwrap();
        let pa = { let (_ha, pa) = a.offer_round(b"A round fresh 01").unwrap().open_round(b"B round fresh 01", tr).unwrap(); pa };
        assert_eq!(hb.accept(&pa), Ok(None)); assert_eq!(hb.finish(), Ok(None)); st(&b);
        assert_eq!(a.void_round(), Err(Refusal::Pending));        // A has made a proof for the round
        // A's next session uses counter 0002; the attacker hands it B's old reply and proof
        { let (mut ha, _) = a.offer(b"A counter 0000002").unwrap().open(b"B random fresh 2", x_static, t_2).unwrap();
          assert_eq!(ha.accept(&p_old), Ok(None));
          assert!(ha.finish().unwrap().is_some()); }
        st(&a);
        assert_eq!(a.void_round(), Ok(()));                        // the mark says B cannot have mixed it
        st(&a);
        for i in 0..6u8 {
            assert_eq!(super::tests_run(&mut a, &mut b, false, &[b's', i]), (None, None));
            assert_eq!(super::tests_run(&mut b, &mut a, false, &[b'u', i]), (None, None));
        }
    }
}
