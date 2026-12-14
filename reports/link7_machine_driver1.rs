// A blind reviewer's driver for the link's state machine: sessions, rounds, halves at different
// times, the clear, stops with lazy stores that condition 6 allows, and an attacker on the wire.
use super::*;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
pub static C_KEPT: AtomicU64 = AtomicU64::new(0);
pub static C_KEPT_UNSAVED: AtomicU64 = AtomicU64::new(0);
pub static C_FROZE: AtomicU64 = AtomicU64::new(0);
pub static C_FIN: AtomicU64 = AtomicU64::new(0);
pub static C_END_BOTH: AtomicU64 = AtomicU64::new(0);
pub static C_END_NONE: AtomicU64 = AtomicU64::new(0);
pub static C_MIX: AtomicU64 = AtomicU64::new(0);
pub static C_CROSS: AtomicU64 = AtomicU64::new(0);
pub static C_VOID: AtomicU64 = AtomicU64::new(0);

pub struct K { role: Role, kind: u8, transcript: Vec<u8>, x: Vec<u8>, prk: [u8; 32], confirmed: bool, tries: u8, refused: [[u8; 32]; MAX_TRIES as usize] }
pub fn keep(a: &Attempt) -> K { K { role: a.role, kind: a.kind, transcript: a.transcript.clone(), x: a.x.clone(), prk: a.prk, confirmed: a.confirmed, tries: a.tries, refused: a.refused } }
pub fn again<'a>(s: &'a mut Secret, k: &K) -> Attempt<'a> { Attempt { s, role: k.role, kind: k.kind, transcript: k.transcript.clone(), x: k.x.clone(), prk: k.prk, confirmed: k.confirmed, tries: k.tries, refused: k.refused } }

pub enum Half { Idle, Offered { round: bool, fresh: [u8; 16] }, Open(K) }

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Said { Frozen, Kept, Dropped }

pub struct Dev {
    pub s: Option<Secret>,
    pub stored: Option<Vec<u8>>,
    pub half: Half,
    pub next_round: u8,
    pub answered: Vec<[u8; 16]>,
    pub deleted: bool,
    /// keys of finished sessions not yet stored: not used yet
    pub unsaved_keys: Vec<(Vec<u8>, [u8; 32])>,
    /// a moved proof not sent because its state is not stored yet
    pub withheld: Vec<[u8; 32]>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Start { Trade, FirstSame, FirstDiff }

#[derive(Clone, Copy)]
pub struct Cfg { pub start: Start, pub lazy: bool, pub attacker: bool, pub clear: bool, pub alter: bool, pub log: bool, pub freeze_pct: u64 }

pub struct Rng(u64);
impl Rng {
    pub fn new(seed: u64) -> Rng { Rng(seed.wrapping_mul(0x9e3779b97f4a7c15) ^ 0xdeadbeefcafef00d) }
    pub fn n(&mut self, n: u64) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 % n }
}

fn b32(seed: u8) -> [u8; 32] { let mut b = [0u8; 32]; for (i, x) in b.iter_mut().enumerate() { *x = seed.wrapping_mul(31).wrapping_add(i as u8).wrapping_mul(17) ^ seed; } b }
const XX: &[u8] = &[0x58; 32];

fn store(dv: &mut Dev, proofs: &mut Vec<[u8; 32]>, keys: &mut Vec<(Vec<u8>, [u8; 32])>) {
    if let Some(s) = dv.s.as_ref() { dv.stored = Some(s.save()); }
    keys.extend(dv.unsaved_keys.drain(..));
    proofs.extend(dv.withheld.drain(..));
}
fn stop(dv: &mut Dev) {
    dv.half = Half::Idle;
    dv.unsaved_keys.clear();
    dv.withheld.clear();
    dv.s = dv.stored.as_ref().map(|st| Secret::load(st).expect("a stored state loads"));
}

/// Hear a message of the clear. Returns a log line.
fn hear(d: &mut [Dev; 2], told: &mut [Vec<Said>; 2], e: usize, said: Said, rng: &mut Rng, lazy: bool, proofs: &mut [Vec<[u8; 32]>; 2], keys: &mut Vec<(Vec<u8>, [u8; 32])>) -> String {
    let f = 1 - e;
    d[e].half = Half::Idle;
    let s = d[e].s.take();
    match (said, s) {
        (Said::Frozen, None) => { told[f].push(Said::Dropped); format!("{e} hears frozen, holds nothing: dropped") }
        (Said::Frozen, Some(s)) => match s.answer_clear() {
            Clear::Kept(k) => { C_KEPT.fetch_add(1, Relaxed); if !k.saved.get() { C_KEPT_UNSAVED.fetch_add(1, Relaxed); } d[e].s = Some(k); told[f].push(Said::Kept); format!("{e} hears frozen: kept") }
            Clear::Unsaved(k) => {
                d[e].s = Some(k);
                if !lazy || rng.n(2) == 0 {
                    let (pe, _) = if e == 0 { let (a, b) = proofs.split_at_mut(1); (&mut a[0], &mut b[0]) } else { let (a, b) = proofs.split_at_mut(1); (&mut b[0], &mut a[0]) };
                    store(&mut d[e], pe, keys);
                    let s = d[e].s.take().unwrap();
                    match s.answer_clear() { Clear::Kept(k) => { d[e].s = Some(k); told[f].push(Said::Kept); format!("{e} hears frozen: stores, kept") } _ => panic!("stored but not kept") }
                } else { format!("{e} hears frozen: unsaved, says nothing") }
            }
            Clear::Dropped => { d[e].stored = None; d[e].deleted = true; d[e].unsaved_keys.clear(); d[e].withheld.clear(); told[f].push(Said::Dropped); format!("{e} hears frozen: dropped") }
        },
        (Said::Kept, Some(mut s)) => { let was = s.frozen(); s.heard_kept(); d[e].s = Some(s); if was && (!lazy || rng.n(2) == 0) { let pe = &mut proofs[e]; store(&mut d[e], pe, keys); } format!("{e} hears kept (was frozen {was})") }
        (Said::Dropped, Some(s)) => match s.heard_dropped() {
            Some(s) => { d[e].s = Some(s); format!("{e} hears dropped, keeps") }
            None => { d[e].stored = None; d[e].deleted = true; d[e].unsaved_keys.clear(); d[e].withheld.clear(); format!("{e} hears dropped, drops") }
        },
        (x, None) => format!("{e} hears {x:?}, holds nothing"),
    }
}

pub fn history(seed: u64, steps: usize, cfg: Cfg) -> Result<(), String> {
    let mut rng = Rng::new(seed);
    let mut log: Vec<String> = Vec::new();
    let (va, vb) = match cfg.start {
        Start::Trade => (None, None),
        Start::FirstSame => { let v = round_value(&b32(60), b"ctx"); (Some(v), Some(v)) }
        Start::FirstDiff => (Some(round_value(&b32(60), b"ctx")), Some(round_value(&b32(61), b"ctx"))),
    };
    let mk = |v: Option<[u8; 32]>, me: u8| -> Secret { match v { Some(v) => Secret::from_round(v).unwrap(), None => if me == 0 { Secret::trade(&b32(1), &b32(2)).unwrap() } else { Secret::trade(&b32(2), &b32(1)).unwrap() } } };
    let dev = |s: Secret| { let st = s.save(); Dev { s: Some(s), stored: Some(st), half: Half::Idle, next_round: 0, answered: Vec::new(), deleted: false, unsaved_keys: Vec::new(), withheld: Vec::new() } };
    let mut d = [dev(mk(va, 0)), dev(mk(vb, 1))];
    // the wire: offers and replies by who sent them; index 2 is the attacker
    let mut offers: [Vec<(bool, [u8; 16])>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    let mut replies: [Vec<([u8; 16], [u8; 16])>; 3] = [Vec::new(), Vec::new(), Vec::new()];
    let mut proofs: [Vec<[u8; 32]>; 2] = [Vec::new(), Vec::new()];
    let mut junk: Vec<[u8; 32]> = Vec::new();
    let mut told: [Vec<Said>; 2] = [Vec::new(), Vec::new()];
    let mut keys: Vec<(Vec<u8>, [u8; 32])> = Vec::new();
    let mut pairs: std::collections::HashMap<[u8; 32], Vec<u8>> = std::collections::HashMap::new();
    let mut drawn = 0u64;
    let mut fresh = move |tag: u8| { drawn += 1; let mut f = *b"fresh.. ........"; f[6] = tag; f[8..].copy_from_slice(&drawn.to_be_bytes()); f };
    for step in 0..steps {
        // the attacker
        if cfg.attacker && rng.n(100) < 6 {
            match rng.n(3) {
                0 => { let mut j = [0u8; 32]; for x in j.iter_mut() { *x = rng.n(256) as u8; } junk.push(j); }
                1 => { let r = rng.n(2) == 0; offers[2].push((r, fresh(b'A'))); }
                _ => { let all: Vec<[u8; 16]> = offers[0].iter().chain(offers[1].iter()).map(|o| o.1).collect(); if !all.is_empty() { let t = all[rng.n(all.len() as u64) as usize]; replies[2].push((t, fresh(b'A'))); } }
            }
        }
        let e = rng.n(2) as usize;
        let f = 1 - e;
        let pick = rng.n(100);
        if cfg.clear && pick < 7 {
            if !told[e].is_empty() { let said = told[e][rng.n(told[e].len() as u64) as usize]; let l = hear(&mut d, &mut told, e, said, &mut rng, cfg.lazy, &mut proofs, &mut keys); if cfg.log { log.push(format!("{step}: {l}")); } }
        } else {
            let lazy = cfg.lazy;
            let dv = &mut d[e];
            if dv.s.is_none() { continue; }
            let half = std::mem::replace(&mut dv.half, Half::Idle);
            match half {
                Half::Idle => {
                    let s = dv.s.as_mut().unwrap();
                    if cfg.clear && pick < 12 && rng.n(100) < cfg.freeze_pct {
                        match s.freeze() {
                            Ok(()) => {
                                if !lazy || rng.n(2) == 0 { C_FROZE.fetch_add(1, Relaxed); store(dv, &mut proofs[e], &mut keys); told[f].push(Said::Frozen); if cfg.log { log.push(format!("{step}: {e} freezes, stores, says frozen")); } }
                                else if cfg.log { log.push(format!("{step}: {e} freezes, unsaved")); }
                            }
                            Err(r) => assert_eq!(r, Refusal::Kept),
                        }
                    } else if s.frozen() {
                        if pick < 60 { if dv.stored.as_ref().map_or(false, |st| st[5] == 1) && dv.s.as_ref().unwrap().saved.get() { told[f].push(Said::Frozen); } }
                        else if pick < 80 { stop(dv); if cfg.log { log.push(format!("{step}: {e} stops (frozen)")); } }
                        else { store(dv, &mut proofs[e], &mut keys); }
                    } else if pick < 38 {
                        if !s.saved.get() { if !lazy || rng.n(2) == 0 { store(dv, &mut proofs[e], &mut keys); } else { continue; } }
                        let s = dv.s.as_mut().unwrap();
                        let round = s.holds_round() && rng.n(2) == 0;
                        let fr = fresh(b'0' + e as u8);
                        let ok = if round { s.offer_round(&fr).is_ok() } else { s.offer(&fr).is_ok() };
                        assert!(ok, "seed {seed}: offer refused");
                        offers[e].push((round, fr));
                        dv.half = Half::Offered { round, fresh: fr };
                        if cfg.log { log.push(format!("{step}: {e} offers {} {:?}", if round { "round" } else { "session" }, &fr[8..])); }
                    } else if pick < 66 {
                        let mut pool: Vec<(bool, [u8; 16])> = offers[f].clone(); pool.extend(offers[2].iter().cloned());
                        pool.retain(|o| !dv.answered.contains(&o.1));
                        if pool.is_empty() { continue; }
                        let n = pool.len() as u64;
                        let (round, theirs) = pool[if rng.n(3) != 0 { n - 1 } else { rng.n(n) } as usize];
                        if !s.saved.get() { if !lazy || rng.n(2) == 0 { store(dv, &mut proofs[e], &mut keys); } else { continue; } }
                        let s = dv.s.as_mut().unwrap();
                        if round && !s.holds_round() { continue; }
                        let mine = fresh(b'0' + e as u8);
                        let (att, proof) = if round { s.answer_round(&theirs, &mine, b"t").unwrap() } else { s.answer(&theirs, &mine, XX, b"t").unwrap() };
                        let k = keep(&att); drop(att);
                        pairs.insert(proof, k.transcript[..48].to_vec());
                        dv.answered.push(theirs);
                        replies[e].push((theirs, mine)); proofs[e].push(proof);
                        dv.half = Half::Open(k);
                        if cfg.log { log.push(format!("{step}: {e} answers {} {:?} with {:?}", if round { "round" } else { "session" }, &theirs[6..], &mine[8..])); }
                    } else if pick < 80 {
                        if rng.n(3) != 0 {
                            let mut v = b32(100 + dv.next_round);
                            if cfg.alter && rng.n(8) == 0 { v[0] ^= 0x80; }
                            if s.hold_round(v).is_ok() { dv.next_round += 1; if !lazy || rng.n(2) == 0 { store(dv, &mut proofs[e], &mut keys); } if cfg.log { log.push(format!("{step}: {e} holds round {}", dv.next_round - 1)); } }
                        } else if s.void_round().is_ok() { C_VOID.fetch_add(1, Relaxed); if !lazy || rng.n(2) == 0 { store(dv, &mut proofs[e], &mut keys); } if cfg.log { log.push(format!("{step}: {e} voids round")); } }
                    } else if pick < 90 { stop(dv); if cfg.log { log.push(format!("{step}: {e} stops")); } }
                    else { store(dv, &mut proofs[e], &mut keys); }
                }
                Half::Offered { round, fresh: mine } => {
                    if pick < 75 {
                        let mut pool: Vec<[u8; 16]> = replies[f].iter().chain(replies[2].iter()).filter(|r| r.0 == mine).map(|r| r.1).collect();
                        if pool.is_empty() || rng.n(6) == 0 { pool = replies[f].iter().chain(replies[2].iter()).map(|r| r.1).collect(); }
                        if pool.is_empty() { dv.half = Half::Offered { round, fresh: mine }; continue; }
                        let theirs = pool[rng.n(pool.len() as u64) as usize];
                        let s = dv.s.as_mut().unwrap();
                        let (att, proof) = if round { s.offer_round(&mine).unwrap().open_round(&theirs, b"t").unwrap() } else { s.offer(&mine).unwrap().open(&theirs, XX, b"t").unwrap() };
                        let k = keep(&att); drop(att);
                        pairs.insert(proof, k.transcript[..48].to_vec());
                        proofs[e].push(proof);
                        dv.half = Half::Open(k);
                        if cfg.log { log.push(format!("{step}: {e} opens {:?} on {:?}", &mine[8..], &theirs[6..])); }
                    } else if pick < 94 { dv.half = Half::Offered { round, fresh: mine }; }
                    else if pick < 98 { if cfg.log { log.push(format!("{step}: {e} gives up offer")); } }
                    else { stop(dv); if cfg.log { log.push(format!("{step}: {e} stops (offered)")); } }
                }
                Half::Open(k) => {
                    if k.confirmed && pick < 55 {
                        let t = k.transcript.clone();
                        let s = dv.s.as_mut().unwrap();
                        let kind_round = k.kind == KIND_ROUND; let key = again(s, &k).finish().unwrap(); C_FIN.fetch_add(1, Relaxed); if kind_round { C_MIX.fetch_add(1, Relaxed); }
                        if let Some(key) = key { dv.unsaved_keys.push((t, key)); }
                        if !lazy || rng.n(4) == 0 { store(dv, &mut proofs[e], &mut keys); }
                        if cfg.log { log.push(format!("{step}: {e} finishes (proven {})", dv.s.as_ref().unwrap().proven())); }
                    } else if pick < 92 {
                        let fit: Vec<[u8; 32]> = proofs[f].iter().filter(|p| pairs.get(*p).map_or(false, |t| t[..] == k.transcript[..48])).cloned().collect();
                        let p = match rng.n(12) {
                            2..=8 if !fit.is_empty() => fit[rng.n(fit.len() as u64) as usize],
                            0 if !junk.is_empty() => junk[rng.n(junk.len() as u64) as usize],
                            1 if !proofs[e].is_empty() => proofs[e][rng.n(proofs[e].len() as u64) as usize],
                            _ if !proofs[f].is_empty() => { let n = proofs[f].len() as u64; proofs[f][if rng.n(3) != 0 { n - 1 - rng.n(n.min(4)) } else { rng.n(n) } as usize] }
                            _ => { dv.half = Half::Open(k); continue }
                        };
                        let s = dv.s.as_mut().unwrap();
                        let before = (s.value, s.round, s.proven, s.settled, s.frozen);
                        let mut att = again(s, &k);
                        let out = att.accept(&p);
                        let k = keep(&att); drop(att);
                        let s = dv.s.as_ref().unwrap();
                        match out {
                            Ok(Some(moved)) => {
                                pairs.insert(moved, k.transcript[..48].to_vec());
                                if s.round.is_none() && before.1.is_some() { C_CROSS.fetch_add(1, Relaxed); }
                                if !lazy || rng.n(2) == 0 { store(dv, &mut proofs[e], &mut keys); proofs[e].push(moved); } else { dv.withheld.push(moved); }
                                if cfg.log { log.push(format!("{step}: {e} moves")); }
                            }
                            _ => if before != (s.value, s.round, s.proven, s.settled, s.frozen) { return Err(format!("seed {seed}: a proof that moved nothing changed the secret")); }
                        }
                        dv.half = Half::Open(k);
                    } else if pick < 97 { if cfg.log { log.push(format!("{step}: {e} gives up half")); } }
                    else { stop(dv); if cfg.log { log.push(format!("{step}: {e} stops (open)")); } }
                }
            }
        }
        // after every step: no end has dropped a value the far end holds proven
        for x in 0..2 {
            if d[x].deleted {
                if let Some(s) = d[1 - x].s.as_ref() { if s.proven() { return Err(format!("seed {seed} step {step}: {x} dropped and {} is proven (stored {:?})\n{}", 1 - x, d[1 - x].stored.as_ref().map(|st| st[1]), log.join("\n"))); } }
            }
        }
        // two keys for one transcript
        for i in 0..keys.len() { for j in i + 1..keys.len() { if keys[i].0 == keys[j].0 && keys[i].1 != keys[j].1 { return Err(format!("seed {seed}: two keys for one transcript\n{}", log.join("\n"))); } } }
    }
    // the end: give up halves, store what is pending, deliver every message of the clear until
    // nothing is left, a frozen end saying "frozen" again each time round
    for e in 0..2 { d[e].half = Half::Idle; let pe = &mut proofs[e]; store(&mut d[e], pe, &mut keys); }
    let mut heard = [0usize; 2];
    for _ in 0..8 {
        for e in 0..2 { if let Some(s) = d[e].s.as_ref() { if s.frozen() { told[1 - e].push(Said::Frozen); } } }
        for e in 0..2 { while heard[e] < told[e].len() { let said = told[e][heard[e]]; heard[e] += 1; let l = hear(&mut d, &mut told, e, said, &mut rng, false, &mut proofs, &mut keys); if cfg.log { log.push(format!("end: {l}")); } } }
        if d.iter().all(|dv| dv.s.as_ref().map_or(true, |s| !s.frozen())) && heard[0] == told[0].len() && heard[1] == told[1].len() { break; }
    }
    if d.iter().any(|dv| dv.s.as_ref().map_or(false, |s| s.frozen())) { return Err(format!("seed {seed}: an end is still frozen\n{}", log.join("\n"))); }
    match (d[0].s.is_some(), d[1].s.is_some()) {
        (false, false) => { C_END_NONE.fetch_add(1, Relaxed); Ok(()) },
        (true, true) => {
            C_END_BOTH.fetch_add(1, Relaxed);
            if cfg.start == Start::FirstDiff {
                // two values: a clear drops both
                return Ok(());
            }
            for swap in [false, true] {
                let (mut ca, mut cb) = (Secret::load(d[0].stored.as_ref().unwrap()).unwrap(), Secret::load(d[1].stored.as_ref().unwrap()).unwrap());
                let (i, r) = if swap { (&mut cb, &mut ca) } else { (&mut ca, &mut cb) };
                let (ai, pi0) = { let o = i.offer(b"clean initiator.").unwrap(); o.open(b"clean responder.", XX, b"clean").unwrap() };
                let mut ai = ai; let mut pi = pi0;
                let (mut ar, mut pr) = r.answer(b"clean initiator.", b"clean responder.", XX, b"clean").unwrap();
                if let Ok(Some(p)) = ai.accept(&pr) { pi = p; }
                let mut again2 = false;
                if let Ok(Some(p)) = ar.accept(&pi) { pr = p; again2 = true; }
                if again2 || !ai.confirmed() { let _ = ai.accept(&pr); }
                let ok = ai.confirmed() && ar.confirmed();
                let ki = if ai.confirmed() { ai.finish().ok() } else { drop(ai); None };
                let kr = if ar.confirmed() { ar.finish().ok() } else { drop(ar); None };
                if !(ok && ki == kr && ca.value == cb.value) { return Err(format!("seed {seed}: parted (swap {swap}) proven {} {} settled {} {} held {} {}\n{}", ca.proven, cb.proven, ca.settled, cb.settled, ca.holds_round(), cb.holds_round(), log.join("\n"))); }
            }
            Ok(())
        }
        (a, _) => {
            let holder = if a { 0 } else { 1 };
            let s = d[holder].s.as_ref().unwrap();
            Err(format!("seed {seed}: {holder} holds (proven {} strong {}) and the other dropped\n{}", s.proven(), s.strong(), log.join("\n")))
        }
    }
}

#[test]
fn blind_machine_driver() {
    let n: u64 = std::env::var("M1_N").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
    let steps: usize = std::env::var("M1_STEPS").ok().and_then(|v| v.parse().ok()).unwrap_or(250);
    let only: Option<u64> = std::env::var("M1_SEED").ok().and_then(|v| v.parse().ok());
    let mut fails = Vec::new();
    for start in [Start::Trade, Start::FirstSame, Start::FirstDiff] {
        for lazy in [false, true] {
            for attacker in [false, true] {
                for (alter, freeze_pct) in [(false, 100u64), (true, 100), (false, 8), (true, 8)] {
                    if std::env::var("M1_LAZY_ONLY").is_ok() && !lazy { continue; }
                    let cfg = Cfg { start, lazy, attacker, clear: start != Start::Trade, alter, log: only.is_some(), freeze_pct };
                    let range: Vec<u64> = match only { Some(s) => vec![s], None => (0..n).collect() };
                    for seed in range {
                        if let Err(m) = history(seed, steps, cfg) {
                            if fails.len() < 3 { eprintln!("FAIL start {start:?} lazy {lazy} attacker {attacker} alter {alter} fp {freeze_pct}: {}", if only.is_some() { m.clone() } else { m.lines().next().unwrap().to_string() }); }
                            fails.push((start, lazy, attacker, alter, freeze_pct, seed));
                        }
                    }
                }
            }
        }
    }
    eprintln!("kept {} kept-unsaved {} froze {} finished {} mixed {} crossed {} voided {} end-both {} end-none {}", C_KEPT.load(Relaxed), C_KEPT_UNSAVED.load(Relaxed), C_FROZE.load(Relaxed), C_FIN.load(Relaxed), C_MIX.load(Relaxed), C_CROSS.load(Relaxed), C_VOID.load(Relaxed), C_END_BOTH.load(Relaxed), C_END_NONE.load(Relaxed));
    eprintln!("failures: {}", fails.len());
    for f in fails.iter().take(20) { eprintln!("  {f:?}"); }
    assert!(fails.is_empty());
}
