// Random adversary over both ends of CIRISLink. Included into a copy of cirislink.rs as
// `#[cfg(test)] mod fuzz { include!("fuzz_body.rs"); }` so that private fields are visible.
use super::*;
use std::cell::Cell;

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 { let mut x = self.0; x ^= x >> 12; x ^= x << 25; x ^= x >> 27; self.0 = x; x.wrapping_mul(0x2545F4914F6CDD1D) }
    pub fn below(&mut self, n: u64) -> u64 { self.next() % n }
    pub fn p(&mut self, permille: u64) -> bool { self.below(1000) < permille }
    pub fn b32(&mut self) -> [u8; 32] { let mut b = [0u8; 32]; for c in b.chunks_mut(8) { c.copy_from_slice(&self.next().to_le_bytes()); } b }
}

#[derive(Clone, Copy, Default)]
pub struct Cfg {
    /// caller sends the proof `accept` returned before storing the moved state
    pub send_before_store: bool,
    /// transcripts are drawn from a small reused set (fresh-bytes condition broken)
    pub stale_transcript: bool,
    /// sometimes load the state stored one change before the newest
    pub load_older: bool,
    /// roles and kinds chosen at random at each end (condition 5 broken)
    pub mismatch: bool,
    /// some histories start from a first round whose values differ (altered share)
    pub first_round_differs: bool,
    /// the caller does not store after hold_round (the v2 fault); if `open` refuses Unsaved it stores and retries
    pub lazy_hold: bool,
    /// no deliveries from old attempts and no random bytes: only this attempt's wire, losses, duplicates, reflection
    pub quiet: bool,
    /// permille chance that an end takes a round between attempts
    pub hold_p: u64,
}

impl Cfg { pub fn is_compliant(&self) -> bool { std::env::var("SOFT").is_err() && !(self.send_before_store || self.stale_transcript || self.load_older || self.mismatch || self.lazy_hold) } }

pub struct End { pub s: Secret, pub store: Vec<u8>, pub history: Vec<Vec<u8>> }
impl End {
    fn keep(&mut self) { let b = self.s.save(); assert!(!(b[2] == 1 && b[3] == 0), "save produced a round held while unsettled"); self.history.push(b.clone()); self.store = b; }
    fn keep_bytes(&mut self, b: Vec<u8>) { assert!(!(b[2] == 1 && b[3] == 0), "save produced a round held while unsettled"); self.history.push(b.clone()); self.store = b; }
}

pub fn clone_s(s: &Secret) -> Secret {
    Secret { value: s.value, round: s.round, round_clear: s.round_clear, proven: s.proven, settled: s.settled, saved: Cell::new(s.saved.get()) }
}
type Snap = ([u8; 32], Option<[u8; 32]>, bool, bool, bool);
fn snap(s: &Secret) -> Snap { (s.value, s.round, s.round_clear, s.proven, s.settled) }

pub fn near(a: &[u8; 32], b: &[u8; 32]) -> bool { a == b || step(a) == *b || step(b) == *a }
/// Lean's J, read on the reference.
pub fn j_holds(a: &Secret, b: &Secret) -> bool {
    if near(&a.value, &b.value) { return true; }
    let one = |x: &Secret, y: &Secret| match y.round { Some(r) => !y.round_clear && x.round.is_none() && !x.settled && x.value == mixed(&y.value, &r), None => false };
    one(a, b) || one(b, a)
}
/// steps along one chain between two values (either direction), up to 8
pub fn gap(a: &[u8; 32], b: &[u8; 32]) -> Option<u64> {
    let (mut x, mut y) = (*a, *b);
    for k in 0..=8u64 { if x == *b || y == *a { return Some(k); } x = step(&x); y = step(&y); }
    None
}
/// moves from `a` (holding `r`) to `b` along mixing then stepping, up to 8
pub fn cross_gap(a: &Secret, b: &[u8; 32]) -> Option<u64> {
    let r = a.round?; let mut base = a.value;
    for i in 0..=8u64 { let mut m = mixed(&base, &r); for j in 0..=(8 - i) { if m == *b { return Some(i + j); } m = step(&m); } base = step(&base); }
    None
}
pub fn j_mixed_alone(a: &Secret, b: &Secret) -> bool { !near(&a.value, &b.value) && j_holds(a, b) }

/// A clean session between clones of two states, `first` the initiator. Returns (key_i, key_r, i_after, r_after).
pub fn clean(i: &Secret, r: &Secret, round: bool, t: &[u8]) -> Result<(Option<[u8; 32]>, Option<[u8; 32]>, Secret, Secret), String> {
    let (mut i, mut r) = (clone_s(i), clone_s(r));
    i.saved.set(true); r.saved.set(true);
    let x = [0x5au8; 32];
    let ki; let kr;
    {
        let (mut ar, mut pr) = if round { r.open_round(Role::Responder, t).map_err(|e| format!("open_round r {e:?}"))? } else { r.open(Role::Responder, &x, t).map_err(|e| format!("open r {e:?}"))? };
        let (mut ai, mut pi) = if round { i.open_round(Role::Initiator, t).map_err(|e| format!("open_round i {e:?}"))? } else { i.open(Role::Initiator, &x, t).map_err(|e| format!("open i {e:?}"))? };
        if let Ok(Some(p)) = ai.accept(&pr) { pi = p; }
        let mut again = false;
        if let Ok(Some(p)) = ar.accept(&pi) { pr = p; again = true; }
        if again || !ai.confirmed() { let _ = ai.accept(&pr); }
        if !ai.confirmed() || !ar.confirmed() { return Err(format!("clean {} did not confirm: i {} r {}", if round {"round"} else {"session"}, ai.confirmed(), ar.confirmed())); }
        ki = ai.finish().unwrap(); kr = ar.finish().unwrap();
    }
    Ok((ki, kr, i, r))
}

/// From any reached state: a clean session confirms both at one key and one value; after it both
/// are settled, and an end that holds a round may drop it; if both hold one round, a clean round
/// and a clean session bring both to one value with no round.
pub fn liveness(a: &Secret, b: &Secret) -> Result<(), String> {
    for swap in [false, true] {
        let (i, r) = if swap { (b, a) } else { (a, b) };
        let (ki, kr, i2, r2) = clean(i, r, false, b"live-1")?;
        if ki.is_none() || ki != kr { return Err("clean session keys differ".into()); }
        if i2.value != r2.value { return Err("clean session values differ".into()); }
        if !i2.settled || !r2.settled { return Err("not settled after a clean session".into()); }
        for e in [&i2, &r2] { if e.round.is_some() && !e.round_clear { return Err("holds a round it may not drop after a clean session".into()); } }
        if i2.round.is_some() && i2.round == r2.round {
            let (_, _, i3, r3) = clean(&i2, &r2, true, b"live-r")?;
            if i3.value != r3.value { return Err("clean round values differ".into()); }
            let (ki, kr, i4, r4) = clean(&i3, &r3, false, b"live-2")?;
            if ki != kr || i4.value != r4.value || i4.round.is_some() || r4.round.is_some() { return Err("after a clean round and session not one value".into()); }
        }
    }
    Ok(())
}

#[derive(Default, Debug)]
pub struct Stats {
    pub histories: u64, pub episodes: u64, pub deliveries: u64, pub moves: u64, pub crosses: u64,
    pub finishes: u64, pub round_finishes: u64, pub crashes: u64, pub mixed_alone_states: u64,
    pub voids: u64, pub holds: u64, pub closed: u64, pub multi_round_histories: u64, pub both_confirmed: u64,
    pub older_loads: u64, pub load_refusals: u64, pub j_broken: u64, pub max_gap: u64, pub max_cross_gap: u64,
}

thread_local! { pub static TR: std::cell::Cell<bool> = std::cell::Cell::new(false); }
macro_rules! tr { ($($a:tt)*) => { if TR.with(|t| t.get()) { println!($($a)*); } } }
pub fn fp(v: &[u8; 32]) -> String { format!("{:02x}{:02x}", v[0], v[1]) }
pub fn show(s: &Secret) -> String { format!("v={} r={} clear={} settled={} proven={}", fp(&s.value), s.round.map(|r| fp(&r)).unwrap_or("-".into()), s.round_clear as u8, s.settled as u8, s.proven as u8) }
struct Wire { to: u8, p: [u8; 32] }

#[derive(Debug)]
pub enum Fail { Safety(String), Liveness(String), J(String), Panic(String) }

/// One history. Returns Err on the first property that fails.
pub fn history(seed: u64, cfg: Cfg, episodes: usize, st: &mut Stats) -> Result<(), Fail> {
    let mut rng = Rng(seed | 1);
    let differs = cfg.first_round_differs && rng.p(200);
    let start = rng.below(3);
    let (sa, sb) = if start == 0 || differs {
        let v = rng.b32();
        let w = if differs { rng.b32() } else { v };
        (Secret::from_round(v).unwrap(), Secret::from_round(w).unwrap())
    } else { let (m, t) = (rng.b32(), rng.b32()); (Secret::trade(&m, &t).unwrap(), Secret::trade(&t, &m).unwrap()) };
    let mut ea = End { s: sa, store: vec![], history: vec![] }; ea.keep();
    let mut eb = End { s: sb, store: vec![], history: vec![] }; eb.keep();
    let mut pool: Vec<[u8; 32]> = vec![];
    let mut transcripts: Vec<Vec<u8>> = vec![];
    // round values: a small set, so the two ends often hold the same one
    let rounds: Vec<[u8; 32]> = (0..3).map(|_| rng.b32()).collect();
    let mut rounds_mixed = 0u32;
    st.histories += 1;
    for ep in 0..episodes {
        st.episodes += 1;
        tr!("ep {ep}: A {}  B {}", show(&ea.s), show(&eb.s));
        // ---- between attempts: holds, voids, crashes
        for e in [&mut ea, &mut eb] {
            if rng.p(if cfg.hold_p == 0 { 250 } else { cfg.hold_p }) {
                let lim = if rng.p(800) { 1 } else { 3 }; let v = rounds[rng.below(lim) as usize];
                if e.s.hold_round(v).is_ok() { st.holds += 1; tr!("  hold {}", fp(&v)); if cfg.lazy_hold { } else if rng.p(50) { st.crashes += 1; e.s = Secret::load(&e.store).unwrap(); } else { e.keep(); } }
            }
            if rng.p(150) && e.s.void_round().is_ok() { st.voids += 1; tr!("  void"); if rng.p(50) { st.crashes += 1; e.s = Secret::load(&e.store).unwrap(); } else { e.keep(); } }
            if rng.p(40) { st.crashes += 1; e.s = Secret::load(&e.store).unwrap(); }
            if cfg.load_older && rng.p(30) && e.history.len() >= 2 {
                let old = e.history[e.history.len() - 2].clone();
                st.older_loads += 1; tr!("  LOADS ONE-OLDER state");
                match Secret::load(&old) { Ok(s) => { e.s = s; e.store = old; } Err(_) => st.load_refusals += 1 }
            }
        }
        tr!("  pre: A {}  B {}", show(&ea.s), show(&eb.s));
        if !differs {
            if let Some(g) = gap(&ea.s.value, &eb.s.value) { st.max_gap = st.max_gap.max(g); if std::env::var("GAPFAIL").ok().and_then(|v| v.parse::<u64>().ok()).map_or(false, |l| g >= l) { return Err(Fail::J(format!("seed {seed} ep {ep}: gap {g}"))); } }
            for (x, y) in [(&ea.s, &eb.s), (&eb.s, &ea.s)] { if let Some(g) = cross_gap(x, &y.value) { st.max_cross_gap = st.max_cross_gap.max(g); } }
        }
        if !differs {
            if !j_holds(&ea.s, &eb.s) { if cfg.is_compliant() { return Err(Fail::J(format!("seed {seed} ep {ep} before attempt"))); } st.j_broken += 1; }
            if j_mixed_alone(&ea.s, &eb.s) { st.mixed_alone_states += 1; }
            for (x, y) in [(&ea.s, &eb.s), (&eb.s, &ea.s)] {
                if x.round.is_some() && x.round_clear && !near(&x.value, &y.value) { if cfg.is_compliant() { return Err(Fail::Safety(format!("seed {seed} ep {ep}: may drop a round and the far end is not near"))); } st.j_broken += 1; }
                if x.round.is_some() && x.round_clear {
                    let mut xv = clone_s(x); xv.void_round().unwrap(); xv.saved.set(true);
                    if let Err(m) = liveness(&xv, y) { return Err(Fail::Liveness(format!("seed {seed} ep {ep}: after a void that was allowed: {m}"))); }
                }
            }
            if let Err(m) = liveness(&ea.s, &eb.s) { return Err(Fail::Liveness(format!("seed {seed} ep {ep}: {m}"))); }
        }
        // ---- one attempt
        let t: Vec<u8> = if cfg.stale_transcript && !transcripts.is_empty() && rng.p(500) { transcripts[rng.below(transcripts.len() as u64) as usize].clone() } else { let mut t = b"t".to_vec(); t.extend_from_slice(&rng.next().to_le_bytes()); t };
        transcripts.push(t.clone());
        let x = rng.b32();
        let a_init = rng.p(500);
        let want_round = rng.p(400);
        let pa: *mut Secret = &mut ea.s; let pb: *mut Secret = &mut eb.s;
        let mut ats: [Option<Attempt<'_>>; 2] = [None, None];
        let mut wire: Vec<Wire> = vec![];
        let mut own: [Vec<[u8; 32]>; 2] = [vec![], vec![]];
        let mut crashed = [false, false];
        let mut keys: [Option<Option<[u8; 32]>>; 2] = [None, None];
        let mut opened_kind = [255u8; 2];
        for k in 0..2usize {
            if rng.p(60) { continue; } // this end does not take part
            let p = if k == 0 { pa } else { pb };
            let s = unsafe { &mut *p };
            let role = if cfg.mismatch && rng.p(200) { if rng.p(500) { Role::Initiator } else { Role::Responder } } else if (k == 0) == a_init { Role::Initiator } else { Role::Responder };
            let round = if cfg.mismatch && rng.p(200) { rng.p(500) } else { want_round && s.round.is_some() };
            let xx = if cfg.mismatch && rng.p(100) { rng.b32() } else { x };
            let mut r = if round { s.open_round(role, &t) } else { s.open(role, &xx, &t) };
            if cfg.lazy_hold && matches!(r, Err(Refusal::Unsaved)) {
                st.load_refusals += 1; drop(r);
                let b = unsafe { &*p }.save(); if k == 0 { ea.keep_bytes(b) } else { eb.keep_bytes(b) }
                let s = unsafe { &mut *p };
                r = if round { s.open_round(role, &t) } else { s.open(role, &xx, &t) };
            }
            match r {
                Ok((at, proof)) => { tr!("  {} opens {} as {:?} proof {}", k, if round {"ROUND"} else {"session"}, role, fp(&proof)); opened_kind[k] = round as u8; wire.push(Wire { to: 1 - k as u8, p: proof }); own[k].push(proof); pool.push(proof); ats[k] = Some(at); }
                Err(Refusal::NoRound) => {}
                Err(e) => return Err(Fail::Safety(format!("seed {seed} ep {ep}: open refused {e:?} on a stored state"))),
            }
        }
        for _stepn in 0..30 {
            if ats[0].is_none() && ats[1].is_none() { break; }
            let k = rng.below(2) as usize;
            if ats[k].is_none() { continue; }
            let choice = rng.below(100);
            if choice < 8 { // crash
                ats[k] = None; crashed[k] = true; st.crashes += 1; tr!("  {k} crashes"); continue;
            }
            if choice < 12 { ats[k] = None; continue; } // gives up
            if choice < 30 && ats[k].as_ref().unwrap().confirmed() {
                let at = ats[k].take().unwrap();
                let kind = at.kind;
                match at.finish() {
                    Ok(key) => {
                        tr!("  {k} finishes");
                        st.finishes += 1; if kind == KIND_ROUND { st.round_finishes += 1; rounds_mixed += 1; }
                        keys[k] = Some(key);
                        let e = if k == 0 { &mut ea } else { &mut eb };
                        let _ = e; // stored below (or crash before)
                        if rng.p(80) { crashed[k] = true; st.crashes += 1; tr!("  {k} crashes after finish before store"); } else {
                            let s = unsafe { &*(if k == 0 { pa } else { pb }) };
                            let b = s.save();
                            if k == 0 { ea.keep_bytes(b) } else { eb.keep_bytes(b) }
                        }
                    }
                    Err(e) => return Err(Fail::Safety(format!("seed {seed}: finish of a confirmed attempt refused {e:?}"))),
                }
                continue;
            }
            // a delivery to end k
            let (proof, random): ([u8; 32], bool) = match rng.below(10) {
                0..=4 => { let mine: Vec<usize> = (0..wire.len()).filter(|&i| wire[i].to as usize == k).collect(); if mine.is_empty() { continue; } let i = mine[rng.below(mine.len() as u64) as usize]; let p = wire[i].p; if rng.p(300) { wire.remove(i); } (p, false) }
                5 => { if cfg.quiet || pool.is_empty() { continue; } (pool[rng.below(pool.len() as u64) as usize], false) }
                6 => { if own[k].is_empty() { continue; } (own[k][rng.below(own[k].len() as u64) as usize], false) }
                7 => { if cfg.quiet { continue; } (rng.b32(), true) }
                _ => { if wire.is_empty() { continue; } let i = rng.below(wire.len() as u64) as usize; wire.remove(i); continue; } // loss
            };
            st.deliveries += 1;
            let at = ats[k].as_mut().unwrap();
            let before = snap(at.s);
            let was_confirmed = at.confirmed();
            match at.accept(&proof) {
                Err(e) => {
                    if snap(at.s) != before { return Err(Fail::Safety(format!("seed {seed} ep {ep}: refused proof ({e:?}) changed the secret"))); }
                    if e == Refusal::Closed { st.closed += 1; }
                }
                Ok(None) => { if !was_confirmed { tr!("  {k} accepts {} -> confirmed", fp(&proof)); } if random && !was_confirmed { return Err(Fail::Safety(format!("seed {seed}: random bytes confirmed"))); } }
                Ok(Some(np)) => {
                    if random { return Err(Fail::Safety(format!("seed {seed}: random bytes moved the secret"))); }
                    st.moves += 1; tr!("  {k} accepts {} -> MOVES to {} (round {}) new proof {}", fp(&proof), fp(&at.s.value), at.s.round.is_some(), fp(&np));
                    if before.1.is_some() && at.s.round.is_none() { st.crosses += 1; }
                    let b = at.save();
                    if cfg.send_before_store {
                        wire.push(Wire { to: 1 - k as u8, p: np }); own[k].push(np); pool.push(np);
                        if rng.p(150) { ats[k] = None; crashed[k] = true; st.crashes += 1; tr!("  {k} crashes after sending, before store"); continue; }
                        if k == 0 { ea.store = b.clone(); ea.history.push(b) } else { eb.store = b.clone(); eb.history.push(b) }
                    } else {
                        if rng.p(80) { ats[k] = None; crashed[k] = true; st.crashes += 1; tr!("  {k} crashes before store"); continue; }
                        if k == 0 { ea.store = b.clone(); ea.history.push(b) } else { eb.store = b.clone(); eb.history.push(b) }
                        wire.push(Wire { to: 1 - k as u8, p: np }); own[k].push(np); pool.push(np);
                    }
                }
            }
            if let (Some(x0), Some(x1)) = (&ats[0], &ats[1]) {
                if x0.confirmed() && x1.confirmed() && x0.kind == x1.kind && x0.transcript == x1.transcript && x0.x == x1.x {
                    st.both_confirmed += 1;
                    if hmac(&x0.prk, &[T_KEY]) != hmac(&x1.prk, &[T_KEY]) { return Err(Fail::Safety(format!("seed {seed} ep {ep}: both confirmed, keys differ"))); }
                }
            }
        }
        drop(ats);
        if let (Some(k0), Some(k1)) = (keys[0], keys[1]) {
            if opened_kind[0] == opened_kind[1] && k0 != k1 && !cfg.mismatch { return Err(Fail::Safety(format!("seed {seed} ep {ep}: both finished, keys differ"))); }
        }
        // the caller always stores what it holds once the attempt is over (a moved, dropped attempt)
        for k in 0..2 {
            let e = if k == 0 { &mut ea } else { &mut eb };
            if crashed[k] { e.s = Secret::load(&e.store).unwrap(); } else if !e.s.saved.get() { e.keep(); }
        }
    }
    if rounds_mixed >= 2 { st.multi_round_histories += 1; }
    if !differs {
        if !j_holds(&ea.s, &eb.s) { if cfg.is_compliant() { return Err(Fail::J(format!("seed {seed} at end"))); } st.j_broken += 1; }
        if let Err(m) = liveness(&ea.s, &eb.s) { return Err(Fail::Liveness(format!("seed {seed} at end: {m}"))); }
    }
    Ok(())
}

pub fn campaign(name: &str, cfg: Cfg, n: u64, episodes: usize) -> (Stats, Vec<String>) {
    let mut st = Stats::default();
    let mut fails = vec![];
    for seed in 1..=n {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { let mut s2 = Stats::default(); let r = history(seed * 0x9E3779B97F4A7C15, cfg, episodes, &mut s2); (r, s2) }));
        match r {
            Ok((r, s2)) => {
                macro_rules! add { ($($f:ident),*) => { $( st.$f += s2.$f; )* } }
                add!(histories, episodes, deliveries, moves, crosses, finishes, round_finishes, crashes, mixed_alone_states, voids, holds, closed, multi_round_histories, both_confirmed, older_loads, load_refusals, j_broken); st.max_gap = st.max_gap.max(s2.max_gap); st.max_cross_gap = st.max_cross_gap.max(s2.max_cross_gap);
                if let Err(f) = r { if fails.len() < 8 { fails.push(format!("{f:?}")); } else { fails.push(String::new()); } }
            }
            Err(_) => fails.push(format!("panic seed {seed}")),
        }
    }
    let nf = fails.len();
    fails.retain(|f| !f.is_empty());
    println!("CAMPAIGN {name}: failures {nf} of {n}\n  {:?}", st);
    for f in &fails { println!("  {f}"); }
    (st, fails)
}

#[test] fn trace_one() { if let Ok(v) = std::env::var("TRACE_SEED") { let seed: u64 = v.parse().unwrap(); TR.with(|t| t.set(true)); let mode = std::env::var("TRACE_MODE").unwrap_or_default(); let cfg = match mode.as_str() { "sbs" => Cfg { send_before_store: true, ..Default::default() }, "older" => Cfg { load_older: true, ..Default::default() }, "stale" => Cfg { stale_transcript: true, ..Default::default() }, _ => Cfg::default() }; let mut st = Stats::default(); println!("{:?}", history(seed, cfg, 14, &mut st)); } }
fn env_n(d: u64) -> u64 { std::env::var("FUZZ_N").ok().and_then(|v| v.parse().ok()).unwrap_or(d) }

#[test] fn fuzz_quiet() { let (_, f) = campaign("quiet", Cfg { quiet: true, hold_p: 500, ..Default::default() }, env_n(3000), 20); assert!(f.is_empty()); }
#[test] fn fuzz_lazy_hold() { campaign("lazy_hold", Cfg { lazy_hold: true, ..Default::default() }, env_n(3000), 14); }
#[test] fn fuzz_compliant() { let (_, f) = campaign("compliant", Cfg::default(), env_n(3000), 14); assert!(f.is_empty()); }
#[test] fn fuzz_send_before_store() { campaign("send_before_store", Cfg { send_before_store: true, ..Default::default() }, env_n(3000), 14); }
#[test] fn fuzz_stale_transcript() { campaign("stale_transcript", Cfg { stale_transcript: true, ..Default::default() }, env_n(3000), 14); }
#[test] fn fuzz_load_older() { campaign("load_older", Cfg { load_older: true, ..Default::default() }, env_n(3000), 14); }
#[test] fn fuzz_mismatch() { campaign("mismatch", Cfg { mismatch: true, ..Default::default() }, env_n(3000), 14); }
#[test] fn fuzz_first_round_differs() { campaign("first_round_differs", Cfg { first_round_differs: true, ..Default::default() }, env_n(3000), 14); }
