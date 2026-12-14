// A blind reviewer's driver for the link's whole machine: a first round made from real shares over
// three roads (sometimes with one share altered, or a second share put on one road), later rounds
// split by either end and joined from real shares, sessions and rounds' confirmations with halves
// opened at different times, the clear interleaved with everything, every message ever sent kept
// deliverable for ever (delayed, repeated, reordered, reflected), and devices that crash between a
// change and its store (legal: nothing made under the new state has left) and that stop and load.
use super::*;
thread_local! { pub static STATS: std::cell::RefCell<[u64; 14]> = std::cell::RefCell::new([0; 14]); }

#[derive(Clone)]
pub struct Kept { role: Role, kind: u8, transcript: Vec<u8>, x: Vec<u8>, prk: [u8; 32], confirmed: bool, tries: u8, refused: [[u8; 32]; MAX_TRIES as usize] }
pub fn keep(a: &Attempt) -> Kept { Kept { role: a.role, kind: a.kind, transcript: a.transcript.clone(), x: a.x.clone(), prk: a.prk, confirmed: a.confirmed, tries: a.tries, refused: a.refused } }
pub fn again<'a>(s: &'a mut Secret, k: &Kept) -> Attempt<'a> { Attempt { s, role: k.role, kind: k.kind, transcript: k.transcript.clone(), x: k.x.clone(), prk: k.prk, confirmed: k.confirmed, tries: k.tries, refused: k.refused } }

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Said { Frozen, Kept, Dropped }
pub enum Half { Idle, Offered { round: bool, fresh: [u8; 16] }, Open(Kept) }

pub struct Dev {
    pub s: Option<Secret>,
    pub stored: Option<Vec<u8>>,
    pub half: Half,
    pub join: Option<RoundJoin>,
    pub never_join: bool,
    pub later: Vec<(u64, RoundJoin)>,
    pub next_id: u64,
    pub was_proven: bool,
}

pub const X0: &[u8] = &[0x58; 32];

fn roads3() -> Vec<Road> {
    [(1u64, 10u64), (2, 20), (3, 30)].iter().map(|(d, o)| Road { relays: vec![Relay { device: *d, owner: *o }], met: vec![true; 2], shaped: vec![true; 2] }).collect()
}
fn name(e: usize) -> &'static [u8] { if e == 0 { b"A" } else { b"B" } }

pub struct Cfg { pub freeze: u64, pub steps: usize, pub first_round: bool, pub tamper: u8, pub crash: u64, pub later_rounds: bool, pub clear: bool, pub forged: bool }

/// Returns (dropped both, kept both).
pub fn history(seed: u64, cfg: &Cfg) -> (bool, bool) {
    let mut st = seed.wrapping_mul(0x9e3779b97f4a7c15) ^ 0x1234_5678_9abc_def1;
    let mut next = move |n: u64| -> u64 { st ^= st << 13; st ^= st >> 7; st ^= st << 17; st % n };
    let mut drawn = 0u64;
    let mut fresh = move || { drawn += 1; let mut f = *b"fresh.. ........"; f[8..].copy_from_slice(&drawn.to_be_bytes()); f };
    let mut rbytes = |next: &mut dyn FnMut(u64) -> u64| { let mut b = [0u8; 32]; for x in b.iter_mut() { *x = next(256) as u8; } b };

    let roads = roads3();
    // the two devices
    let mut d: [Dev; 2] = [
        Dev { s: None, stored: None, half: Half::Idle, join: None, never_join: false, later: Vec::new(), next_id: 1, was_proven: false },
        Dev { s: None, stored: None, half: Half::Idle, join: None, never_join: false, later: Vec::new(), next_id: 1, was_proven: false },
    ];
    // every share ever sent to an end: (round id, later, road, share)
    let mut shares: [Vec<(u64, bool, u16, lock::Share)>; 2] = [Vec::new(), Vec::new()];
    const FIRST_ID: u64 = 0x1000;
    if cfg.first_round {
        // A splits a first round for B
        let joined = rbytes(&mut next);
        let rnd = vec![rbytes(&mut next).to_vec(), rbytes(&mut next).to_vec()];
        let sh = round_split(FIRST_ID, &joined, &rnd).unwrap();
        let v = round_value(&joined, &round_context(FIRST_ID, false, b"A", b"B", &roads));
        let s = Secret::from_round(v).unwrap();
        d[0].stored = Some(s.save()); d[0].s = Some(s);
        for (i, s) in sh.iter().enumerate() {
            let mut s = s.clone();
            if i == 1 && cfg.tamper == 1 { s.bytes[5] ^= 0x40; }
            shares[1].push((FIRST_ID, false, i as u16, s.clone()));
            if i == 1 && cfg.tamper == 2 { let mut o = s.clone(); o.bytes[7] ^= 1; shares[1].push((FIRST_ID, false, 1, o)); }
        }
        d[1].join = Some(RoundJoin::new(FIRST_ID, 3).unwrap());
    } else {
        let a = Secret::trade(&[1u8; 32], &[2u8; 32]).unwrap();
        let b = Secret::trade(&[2u8; 32], &[1u8; 32]).unwrap();
        d[0].stored = Some(a.save()); d[0].s = Some(a);
        d[1].stored = Some(b.save()); d[1].s = Some(b);
    }

    let mut offers: [Vec<(bool, [u8; 16])>; 2] = [Vec::new(), Vec::new()];
    let mut replies: [Vec<([u8; 16], [u8; 16])>; 2] = [Vec::new(), Vec::new()];
    let mut proofs: [Vec<[u8; 32]>; 2] = [Vec::new(), Vec::new()];
    let mut ptx: [Vec<Vec<u8>>; 2] = [Vec::new(), Vec::new()];
    let mut told: [Vec<Said>; 2] = [Vec::new(), Vec::new()];
    let mut keys: Vec<(Vec<u8>, [u8; 32])> = Vec::new();

    macro_rules! check {
        () => {
            for e in 0..2 {
                if let Some(s) = d[e].s.as_ref() { if s.proven() { d[e].was_proven = true; } }
                if !cfg.forged {
                    if d[e].was_proven { assert!(d[e].s.is_some(), "seed {seed}: a proven end lost its value"); }
                }
            }
            if !cfg.forged {
                for e in 0..2 {
                    // an end that held the value and dropped it leaves the far end not proven
                    if cfg.first_round && d[e].s.is_none() && d[e].join.is_none() {
                        if let Some(fs) = d[1 - e].s.as_ref() { assert!(!fs.proven(), "seed {seed}: end {e} dropped and the far end is proven"); }
                    }
                }
            } else {
                for e in 0..2 { if d[e].was_proven { assert!(d[e].s.is_some(), "seed {seed}: forged: a proven end lost its value"); } }
            }
        };
    }
    // a crash now: the device comes back with what it stored, nothing more; it loses its half
    // and its joiners (they are not stored), and keeps its record of rounds it may never join
    macro_rules! crash {
        ($e:expr) => {{
            let e = $e;
            STATS.with(|c| c.borrow_mut()[4] += 1);
            d[e].half = Half::Idle;
            d[e].s = d[e].stored.as_ref().map(|b| Secret::load(b).unwrap());
            d[e].later.clear();
            if cfg.first_round && e == 1 && d[e].s.is_none() && !d[e].never_join { d[e].join = Some(RoundJoin::new(FIRST_ID, 3).unwrap()); }
        }};
    }
    macro_rules! store_or_crash {
        ($e:expr) => {{
            let e = $e;
            if cfg.crash > 0 && next(cfg.crash) == 0 { crash!(e); false } else { d[e].stored = d[e].s.as_ref().map(|s| s.save()); true }
        }};
    }

    for _ in 0..cfg.steps {
        let e = next(2) as usize;
        let f = 1 - e;
        let pick = next(120);
        // ---- the clear's messages
        if pick < 8 && cfg.clear {
            let said = if cfg.forged && next(3) == 0 { [Said::Frozen, Said::Kept, Said::Dropped][next(3) as usize] }
                else if !told[e].is_empty() { told[e][next(told[e].len() as u64) as usize] } else { continue };
            hear(&mut d, &mut told, e, said, &mut next, cfg, FIRST_ID, &mut |dv: &mut Dev, n: &mut dyn FnMut(u64) -> u64| { if cfg.crash > 0 && n(cfg.crash) == 0 { None } else { Some(dv.s.as_ref().map(|s| s.save())) } });
            check!();
            continue;
        }
        if pick < 14 && cfg.clear {
            if next(cfg.freeze) != 0 { continue; }
            if !matches!(d[e].half, Half::Idle) { continue; }
            if let Some(s) = d[e].s.as_mut() {
                match s.freeze() {
                    Ok(()) => { if store_or_crash!(e) { told[f].push(Said::Frozen); } }
                    Err(r) => { assert_eq!(r, Refusal::Kept); }
                }
            }
            check!();
            continue;
        }
        // ---- shares
        if pick < 24 {
            if shares[e].is_empty() { continue; }
            let (id, later, road, sh) = shares[e][next(shares[e].len() as u64) as usize].clone();
            if !later {
                if d[e].never_join || d[e].s.is_some() { continue; }
                if d[e].join.is_none() { continue; }
                let j = d[e].join.as_mut().unwrap();
                let _ = j.add(road, &sh);
                match j.take_first(b"A", b"B", &roads) {
                    Ok(s) => { d[e].join = None; d[e].s = Some(s); if !store_or_crash!(e) { /* lost: the device rejoins from repeated shares */ } }
                    Err(Refusal::NotReady) | Err(Refusal::Conflict) => {}
                    Err(r) => panic!("seed {seed}: take_first {r:?}"),
                }
            } else {
                if !matches!(d[e].half, Half::Idle) { continue; }
                let pos = match d[e].later.iter().position(|(i, _)| *i == id) { Some(p) => p, None => { d[e].later.push((id, RoundJoin::new(id, 3).unwrap())); d[e].later.len() - 1 } };
                let _ = d[e].later[pos].1.add(road, &sh);
                let s = match d[e].s.as_mut() { Some(s) => s, None => continue };
                let from = name(f); let to = name(e);
                match d[e].later[pos].1.take_later(s, from, to, &roads) {
                    Ok(()) => { d[e].later.remove(pos); store_or_crash!(e); }
                    Err(_) => {}
                }
            }
            check!();
            continue;
        }
        let s = match d[e].s.as_mut() { Some(s) => s, None => continue };
        match std::mem::replace(&mut d[e].half, Half::Idle) {
            // split a later round
            Half::Idle if pick < 30 && cfg.later_rounds => {
                if s.holds_round() || !s.settled || s.frozen() { continue; }
                let id = d[e].next_id * 2 + e as u64; d[e].next_id += 1;
                let joined = rbytes(&mut next);
                let rnd = vec![rbytes(&mut next).to_vec(), rbytes(&mut next).to_vec()];
                let sh = round_split(id, &joined, &rnd).unwrap();
                let v = round_value(&joined, &round_context(id, true, name(e), name(f), &roads));
                let s = d[e].s.as_mut().unwrap();
                s.hold_round(v).unwrap();
                if store_or_crash!(e) {
                    for (i, s) in sh.iter().enumerate() {
                        let mut s = s.clone();
                        if i == 2 && cfg.tamper == 3 && next(2) == 0 { s.bytes[9] ^= 0x10; }
                        shares[f].push((id, true, i as u16, s));
                    }
                }
            }
            Half::Idle if pick < 40 => {
                if s.frozen() { continue; }
                let round = s.holds_round() && next(3) != 0;
                let fr = fresh();
                let ok = if round { s.offer_round(&fr).is_ok() } else { s.offer(&fr).is_ok() };
                assert!(ok, "seed {seed}: offer refused");
                offers[e].push((round, fr)); STATS.with(|c| c.borrow_mut()[6] += 1);
                d[e].half = Half::Offered { round, fresh: fr };
            }
            Half::Idle if pick < 80 => {
                if s.frozen() { continue; }
                // answer an offer: the far end's, or this end's own reflected back
                let src = if next(10) == 0 { e } else { f };
                if offers[src].is_empty() { continue; }
                let n = offers[src].len() as u64;
                let newest_open = !replies[e].iter().any(|r| r.0 == offers[src][n as usize - 1].1);
                let (mut round, theirs) = if newest_open && next(10) != 0 { offers[src][n as usize - 1] } else if next(8) == 0 { offers[src][next(n) as usize] } else { continue };
                if next(20) == 0 { round = !round; }
                if round && !s.holds_round() { continue; }
                let mine = fresh();
                let (att, proof) = if round { s.answer_round(&theirs, &mine, b"t").unwrap() } else { s.answer(&theirs, &mine, X0, b"t").unwrap() };
                let k = keep(&att); drop(att);
                replies[e].push((theirs, mine)); proofs[e].push(proof); ptx[e].push(k.transcript.clone()); STATS.with(|c| c.borrow_mut()[7] += 1);
                d[e].half = Half::Open(k);
            }
            Half::Idle if pick < 88 => {
                if next(2) == 0 { if s.void_round().is_ok() { store_or_crash!(e); } }
            }
            Half::Idle if pick < 94 => crash!(e),
            Half::Idle => {}
            Half::Offered { round, fresh: mine } if pick < 80 => {
                let src = if next(12) == 0 { e } else { f };
                let fits: Vec<[u8; 16]> = replies[src].iter().filter(|r| r.0 == mine).map(|r| r.1).collect();
                let theirs = if !fits.is_empty() && next(8) != 0 { fits[next(fits.len() as u64) as usize] }
                    else if !replies[src].is_empty() && next(4) == 0 { replies[src][next(replies[src].len() as u64) as usize].1 }
                    else { d[e].half = Half::Offered { round, fresh: mine }; continue };
                let (att, proof) = if round { s.offer_round(&mine).unwrap().open_round(&theirs, b"t").unwrap() } else { s.offer(&mine).unwrap().open(&theirs, X0, b"t").unwrap() };
                let k = keep(&att); drop(att);
                proofs[e].push(proof); ptx[e].push(k.transcript.clone()); STATS.with(|c| c.borrow_mut()[8] += 1);
                d[e].half = Half::Open(k);
            }
            Half::Offered { .. } if pick >= 110 => {}
            kept @ Half::Offered { .. } => d[e].half = kept,
            Half::Open(k) if k.confirmed && pick < 70 => {
                let t = k.transcript.clone();
                let kind = k.kind;
                let key = again(s, &k).finish().unwrap();
                if store_or_crash!(e) {
                    STATS.with(|c| c.borrow_mut()[if kind == KIND_ROUND { 1 } else { 0 }] += 1);
                    if let Some(key) = key {
                        if let Some((_, other)) = keys.iter().find(|(kt, _)| *kt == t) { assert!(*other == key, "seed {seed}: two ends finished one session with two keys"); }
                        keys.push((t, key));
                    }
                }
            }
            Half::Open(k) if pick < 100 => {
                let fit: Vec<usize> = (0..proofs[f].len()).filter(|i| ptx[f][*i] == k.transcript).collect();
                let p = match next(10) {
                    _ if !fit.is_empty() && next(3) != 0 => proofs[f][fit[next(fit.len() as u64) as usize]],
                    0 => rbytes(&mut next),
                    1 if !proofs[e].is_empty() => proofs[e][next(proofs[e].len() as u64) as usize],
                    _ if !proofs[f].is_empty() => { let n = proofs[f].len() as u64; proofs[f][if next(4) != 0 { n - 1 - next(n.min(3)) } else { next(n) } as usize] }
                    _ => { d[e].half = Half::Open(k); continue }
                };
                if fit.is_empty() && !k.confirmed && next(3) == 0 { continue; } // a dead half: give it up
                let s = d[e].s.as_mut().unwrap();
                let before = (s.value, s.round, s.proven, s.settled);
                let mut att = again(s, &k);
                let out = att.accept(&p);
                STATS.with(|c| c.borrow_mut()[match out { Ok(None) => 9, Ok(Some(_)) => 10, Err(Refusal::Unconfirmed) => 11, Err(Refusal::Closed) => 12, _ => 13 }] += 1);
                let k = keep(&att); drop(att);
                match out {
                    Ok(Some(moved)) => { STATS.with(|c| c.borrow_mut()[if d[e].s.as_ref().unwrap().settled { 2 } else { 3 }] += 1); if store_or_crash!(e) { proofs[e].push(moved); ptx[e].push(k.transcript.clone()); d[e].half = Half::Open(k); } }
                    _ => { let s = d[e].s.as_ref().unwrap(); assert!(before == (s.value, s.round, s.proven, s.settled), "seed {seed}: a proof that moved nothing changed the secret"); if !(out == Err(Refusal::Closed) && next(2) == 0) { d[e].half = Half::Open(k); } }
                }
            }
            _ if pick >= 110 => { if next(2) == 0 { crash!(e); } }
            kept => d[e].half = kept,
        }
        check!();
    }

    // ---- the end: give up halves, finish the clear, then a clean session
    for dv in d.iter_mut() { dv.half = Half::Idle; dv.later.clear(); }
    let quiet = |d: &mut [Dev; 2], told: &mut [Vec<Said>; 2], next: &mut dyn FnMut(u64) -> u64| {
        let mut heard = [0usize; 2];
        // every message sent so far is delivered once more, in order, then whatever they cause
        for _ in 0..20 {
            for e in 0..2 {
                while heard[e] < told[e].len() { let said = told[e][heard[e]]; heard[e] += 1; hear(d, told, e, said, next, &Cfg { freeze: 1, steps: 0, first_round: cfg.first_round, tamper: 0, crash: 0, later_rounds: false, clear: true, forged: false }, FIRST_ID, &mut |dv: &mut Dev, _n: &mut dyn FnMut(u64) -> u64| Some(dv.s.as_ref().map(|s| s.save()))); }
            }
            // a frozen end says "frozen" again until it hears an answer
            let mut again_ = false;
            for e in 0..2 { if d[e].s.as_ref().map_or(false, |s| s.frozen()) { told[1 - e].push(Said::Frozen); again_ = true; } }
            if !again_ { break; }
        }
        assert!(d.iter().all(|dv| dv.s.as_ref().map_or(true, |s| !s.frozen())), "seed {seed}: an end is still frozen");
    };
    if cfg.forged { return (false, false); }
    quiet(&mut d, &mut told, &mut next);
    check!();
    for _round in 0..3 {
        match (d[0].s.is_some(), d[1].s.is_some()) {
            (true, true) => {
                let (mut a, mut b) = (d[0].s.take().unwrap(), d[1].s.take().unwrap());
                let _ = a.save(); let _ = b.save();
                let ok = clean(&mut a, &mut b);
                let ok2 = if ok { let _ = a.save(); let _ = b.save(); clean(&mut b, &mut a) } else { false };
                if ok && ok2 {
                    // nothing is stuck: a held round can be dropped, and a new one taken
                    for s in [&mut a, &mut b] { if s.holds_round() { s.void_round().expect("a round is stuck"); } s.hold_round([7u8; 32]).expect("no round can be taken"); }
                    return (false, true);
                }
                assert!(!(a.proven() && !a.strong()) && !(b.proven() && !b.strong()), "seed {seed}: PARTED: a proven end and a far end that holds a value never confirm (a {} b {})", a.proven(), b.proven());
                d[0].s = Some(a); d[1].s = Some(b);
                d[0].stored = d[0].s.as_ref().map(|s| s.save()); d[1].stored = d[1].s.as_ref().map(|s| s.save());
                // neither is proven: the clear ends it
                let s0 = d[0].s.as_mut().unwrap(); s0.freeze().unwrap(); d[0].stored = Some(s0.save()); told[1].push(Said::Frozen);
                quiet(&mut d, &mut told, &mut next);
                check!();
            }
            (false, false) => return (true, false),
            (true, false) | (false, true) => {
                let e = if d[0].s.is_some() { 0 } else { 1 };
                let s = d[e].s.as_mut().unwrap();
                assert!(!s.proven() || s.strong(), "seed {seed}: one end proven, the other holds nothing");
                if s.strong() { return (false, false); }
                s.freeze().unwrap(); d[e].stored = Some(s.save()); told[1 - e].push(Said::Frozen);
                quiet(&mut d, &mut told, &mut next);
                check!();
            }
        }
    }
    panic!("seed {seed}: the end did not settle");
}

fn clean(a: &mut Secret, b: &mut Secret) -> bool {
    let (fa, fb) = (b"clean-initiator!", b"clean-responder!");
    let (mut ar, pr) = match b.answer(fa, fb, X0, b"clean") { Ok(x) => x, Err(_) => return false };
    let (mut ai, mut pi) = match a.offer(fa).and_then(|o| o.open(fb, X0, b"clean")) { Ok(x) => x, Err(_) => return false };
    if let Ok(Some(p)) = ai.accept(&pr) { pi = p; }
    let mut pr2 = None;
    if let Ok(Some(p)) = ar.accept(&pi) { pr2 = Some(p); }
    if let Some(p) = pr2 { let _ = ai.accept(&p); }
    if !(ai.confirmed() && ar.confirmed()) { return false; }
    let (ki, kr) = (ai.finish().unwrap(), ar.finish().unwrap());
    ki.is_some() && ki == kr && a.value == b.value
}

/// End `e` hears `said`, as the page says: on "frozen" it gives up its half and answers; an end
/// that holds nothing answers "dropped" and gives up its joiner for good. `persist` stores the
/// state after a change, or returns None for a crash before the store.
fn hear(d: &mut [Dev; 2], told: &mut [Vec<Said>; 2], e: usize, said: Said, next: &mut dyn FnMut(u64) -> u64, cfg: &Cfg, first_id: u64,
        persist: &mut dyn FnMut(&mut Dev, &mut dyn FnMut(u64) -> u64) -> Option<Option<Vec<u8>>>) {
    let f = 1 - e;
    let dv = &mut d[e];
    match said {
        Said::Frozen => {
            dv.half = Half::Idle;
            match dv.s.take() {
                None => { if cfg.first_round { dv.join = None; dv.never_join = true; } told[f].push(Said::Dropped); }
                Some(s) => match s.answer_clear() {
                    Clear::Kept(s) => { dv.s = Some(s); told[f].push(Said::Kept); }
                    Clear::Dropped => {
                        if cfg.crash > 0 && next(cfg.crash) == 0 {
                            // crash before the stored state was deleted: it comes back with it, and nothing was said
                            dv.s = dv.stored.as_ref().map(|b| Secret::load(b).unwrap());
                        } else { dv.stored = None; dv.join = None; if cfg.first_round { dv.never_join = true; } told[f].push(Said::Dropped); }
                    }
                },
            }
        }
        Said::Kept => {
            if let Some(s) = dv.s.as_mut() {
                let was = s.frozen();
                s.heard_kept();
                if was { match persist(dv, next) { Some(st) => dv.stored = st, None => { dv.s = dv.stored.as_ref().map(|b| Secret::load(b).unwrap()); dv.half = Half::Idle; } } }
            }
        }
        Said::Dropped => {
            if let Some(s) = dv.s.take() {
                match s.heard_dropped() {
                    Some(s) => dv.s = Some(s),
                    None => {
                        if cfg.crash > 0 && next(cfg.crash) == 0 { dv.s = dv.stored.as_ref().map(|b| Secret::load(b).unwrap()); }
                        else { dv.stored = None; dv.half = Half::Idle; }
                    }
                }
            }
        }
    }
    let _ = first_id;
}

#[test]
fn review_machine_random() {
    let n: u64 = std::env::var("RM_N").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
    let steps: usize = std::env::var("RM_STEPS").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
    let fr: u64 = std::env::var("RM_FREEZE").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
    let mut tally = [[0u64; 2]; 8];
    let mut per = [[0u64; 14]; 8];
    for seed in 0..n {
        for (ci, cfg) in [
            Cfg { freeze: fr, steps, first_round: false, tamper: 0, crash: 0, later_rounds: true, clear: false, forged: false },
            Cfg { freeze: fr, steps, first_round: false, tamper: 0, crash: 6, later_rounds: true, clear: false, forged: false },
            Cfg { freeze: fr, steps, first_round: false, tamper: 3, crash: 6, later_rounds: true, clear: false, forged: false },
            Cfg { freeze: fr, steps, first_round: true, tamper: 0, crash: 0, later_rounds: true, clear: true, forged: false },
            Cfg { freeze: fr, steps, first_round: true, tamper: 0, crash: 6, later_rounds: true, clear: true, forged: false },
            Cfg { freeze: fr, steps, first_round: true, tamper: 1, crash: 6, later_rounds: true, clear: true, forged: false },
            Cfg { freeze: fr, steps, first_round: true, tamper: 2, crash: 6, later_rounds: true, clear: true, forged: false },
            Cfg { freeze: fr, steps, first_round: true, tamper: 0, crash: 6, later_rounds: true, clear: true, forged: true },
        ].iter().enumerate() {
            let before = STATS.with(|c| *c.borrow());
            let (dropped, kept) = history(seed, cfg);
            let after = STATS.with(|c| *c.borrow());
            for i in 0..14 { per[ci][i] += after[i] - before[i]; }
            if dropped { tally[ci][0] += 1; }
            if kept { tally[ci][1] += 1; }
        }
    }
    eprintln!("per config: sessions finished, rounds mixed, forward moves, crossing moves, crashes: {:?}", per);
    eprintln!("review_machine_random: {n} seeds x 8 configs, (dropped, kept) per config: {tally:?}");
}
