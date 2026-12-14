// Ninth blind read, the machine. Included by the work copy of cirislink.rs:
//   #[cfg(test)] #[path = "review9.rs"] mod review9;
use super::*;

const X: &[u8] = &[0x58; 32];

#[derive(Clone)]
pub(crate) struct KeptA { role: Role, kind: u8, transcript: Vec<u8>, x: Vec<u8>, prk: [u8; 32], confirmed: bool, tries: u8, refused: [[u8; 32]; MAX_TRIES as usize] }
pub(crate) fn keep(a: &Attempt) -> KeptA { KeptA { role: a.role, kind: a.kind, transcript: a.transcript.clone(), x: a.x.clone(), prk: a.prk, confirmed: a.confirmed, tries: a.tries, refused: a.refused } }
pub(crate) fn again<'a>(s: &'a mut Secret, k: &KeptA) -> Attempt<'a> { Attempt { s, role: k.role, kind: k.kind, transcript: k.transcript.clone(), x: k.x.clone(), prk: k.prk, confirmed: k.confirmed, tries: k.tries, refused: k.refused } }

type F = [u8; 16];
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
pub(crate) static ST: [AtomicU64; 12] = [const { AtomicU64::new(0) }; 12];
fn bump(i: usize) { ST[i].fetch_add(1, Relaxed); }
// 0 finishes of a session, 1 finishes of a round, 2 moves by accept, 3 moves by mixed (cross), 4 stops,
// 5 freezes, 6 drops by clear, 7 kept answers, 8 histories both dropped, 9 histories both kept, 10 voids, 11 holds

#[derive(Clone)]
enum Half { Idle, Offered { round: bool, fresh: F }, Open { k: KeptA, n: F, m: F, init: bool } }

#[derive(Clone, Copy, PartialEq, Debug)]
enum Said { Frozen, Kept, Dropped }

struct Dev {
    s: Option<Secret>,
    /// newest stored state; None once deleted
    stored: Option<Vec<u8>>,
    half: Half,
    /// offers this life has answered (forgotten at a stop)
    answered: Vec<F>,
    /// index of the next later round this end may take
    next_round: usize,
    /// this end recorded the first round's name as dropped
    dropped_name: bool,
    /// the secret was made by a first round (the clear applies)
    first_round: bool,
}

struct Net {
    offers: [Vec<(bool, F)>; 2],
    replies: [Vec<(F, F)>; 2],
    proofs: [Vec<(F, F, bool, bool, [u8; 32])>; 2], // (n, m, from_init, round, proof)
    told: [Vec<Said>; 2],
}

fn rng(seed: u64) -> impl FnMut(u64) -> u64 {
    let mut state = seed.wrapping_mul(0x9e3779b97f4a7c15) ^ 0x1234_5678_9abc_def1;
    move |n: u64| -> u64 { state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); if n == 0 { 0 } else { (state >> 33) % n } }
}

fn store(d: &mut Dev) { if let Some(s) = d.s.as_ref() { d.stored = Some(s.save()); } }

fn bytes32(seed: u64) -> [u8; 32] { let mut b = [0u8; 32]; for i in 0..32 { b[i] = (seed.wrapping_mul(0x9e37_79b9).wrapping_add(i as u64 * 131) >> 3) as u8 ^ (i as u8); } b[0] |= 1; b }

/// How the history starts.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Start { Traded, FirstSame, FirstDiff }

/// One history. Returns Err(message) on any property that fails.
pub(crate) fn history(seed: u64, steps: usize, start: Start, alt_rounds: u64, lazy: bool) -> Result<(), String> {
    let mut next = rng(seed);
    let mut drawn = 0u64;
    let mut fresh = move || -> F { drawn += 1; let mut f = *b"r9fresh.........";  f[8..].copy_from_slice(&drawn.to_be_bytes()); f };
    // later rounds: value at end 0 and at end 1; one share altered in some
    let rounds: Vec<[[u8; 32]; 2]> = (0..40u64).map(|k| {
        let a = bytes32(seed * 1000 + k + 1);
        let b = if next(100) < alt_rounds { let mut b = a; b[5] ^= 0x40; b } else { a };
        [a, b]
    }).collect();
    let (s0, s1) = match start {
        Start::Traded => (Secret::trade(&bytes32(seed + 7), &bytes32(seed + 9)).unwrap(), Secret::trade(&bytes32(seed + 9), &bytes32(seed + 7)).unwrap()),
        Start::FirstSame => { let v = bytes32(seed + 11); (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap()) }
        Start::FirstDiff => { let v = bytes32(seed + 11); let mut w = v; w[3] ^= 1; (Secret::from_round(v).unwrap(), Secret::from_round(w).unwrap()) }
    };
    let first = !matches!(start, Start::Traded);
    let mk = |s: Secret| { let st = s.save(); Dev { s: Some(s), stored: Some(st), half: Half::Idle, answered: vec![], next_round: 0, dropped_name: false, first_round: first } };
    let mut d = [mk(s0), mk(s1)];
    let mut net = Net { offers: [vec![], vec![]], replies: [vec![], vec![]], proofs: [vec![], vec![]], told: [vec![], vec![]] };
    // keys by pair (n, m): every key any end finished for it
    let mut keys: Vec<(F, F, usize, [u8; 32])> = Vec::new();

    let check_drop = |d: &[Dev; 2], when: &str| -> Result<(), String> {
        for e in 0..2 {
            if d[e].dropped_name {
                let f = 1 - e;
                let mem = d[f].s.as_ref().map_or(false, |s| s.proven());
                let st = d[f].stored.as_ref().map_or(false, |b| Secret::load(b).unwrap().proven());
                if mem || st { return Err(format!("seed {seed}: end {e} dropped a value end {f} has proven (mem {mem}, stored {st}) at {when}")); }
            }
        }
        Ok(())
    };

    for step in 0..steps {
        let e = next(2) as usize; let f = 1 - e;
        let pick = next(1000);
        // the clear: hear a message
        if pick < 40 {
            if net.told[e].is_empty() { continue; }
            let said = net.told[e][next(net.told[e].len() as u64) as usize];
            hear(&mut d, &mut net, e, said, &mut next)?;
            check_drop(&d, &format!("step {step} hear {said:?}"))?;
            continue;
        }
        // a stop: reload the newest stored state
        if pick < 52 {
            bump(4);
            let dv = &mut d[e];
            dv.half = Half::Idle; dv.answered.clear();
            dv.s = dv.stored.as_ref().map(|b| Secret::load(b).unwrap());
            continue;
        }
        // store now
        if pick < 70 { let dv = &mut d[e]; dv.half = std::mem::replace(&mut dv.half, Half::Idle); store(dv); continue; }
        let dv = &mut d[e];
        let Some(s) = dv.s.as_mut() else { continue };
        let half = std::mem::replace(&mut dv.half, Half::Idle);
        match half {
            Half::Idle => {
                let q = next(100);
                if q < 2 && dv.first_round {
                    // freeze, store, say "frozen"
                    if s.freeze().is_ok() { bump(5); dv.stored = Some(s.save()); net.told[f].push(Said::Frozen); }
                } else if q < 35 {
                    if s.frozen() { continue; }
                    let roundy = std::env::var("R9_ROUNDY").is_ok();
                    let round = s.holds_round() && (if roundy { next(5) != 0 } else { next(2) == 0 });
                    let fr = fresh();
                    let _ = s.save(); dv.stored = Some(s.save());
                    let ok = if round { s.offer_round(&fr).is_ok() } else { s.offer(&fr).is_ok() };
                    if !ok { return Err(format!("seed {seed}: an offer was refused")); }
                    net.offers[e].push((round, fr));
                    dv.half = Half::Offered { round, fresh: fr };
                } else if q < 65 {
                    if s.frozen() || net.offers[f].is_empty() { continue; }
                    let n = net.offers[f].len() as u64;
                    let (mut round, mut theirs) = net.offers[f][if next(3) != 0 { n - 1 } else { next(n) } as usize];
                    // the network reflects: an end's own offer, or any fresh bytes ever sent, shown as an offer
                    match next(20) {
                        0 if !net.offers[e].is_empty() => { let o = net.offers[e][next(net.offers[e].len() as u64) as usize]; round = o.0; theirs = o.1; }
                        1 if !net.replies[f].is_empty() => { theirs = net.replies[f][next(net.replies[f].len() as u64) as usize].1; round = next(2) == 0; }
                        2 if !net.replies[e].is_empty() => { theirs = net.replies[e][next(net.replies[e].len() as u64) as usize].1; round = next(2) == 0; }
                        _ => {}
                    }
                    if dv.answered.contains(&theirs) { continue; }
                    if round && !s.holds_round() { continue; }
                    let mine = fresh();
                    dv.stored = Some(s.save());
                    let (att, proof) = if round { s.answer_round(&theirs, &mine, b"t").map_err(|r| format!("seed {seed}: answer_round {r:?}"))? } else { s.answer(&theirs, &mine, X, b"t").map_err(|r| format!("seed {seed}: answer {r:?}"))? };
                    let k = keep(&att); drop(att);
                    dv.answered.push(theirs);
                    net.replies[e].push((theirs, mine)); net.proofs[e].push((theirs, mine, false, round, proof));
                    dv.half = Half::Open { k, n: theirs, m: mine, init: false };
                } else if q < 80 {
                    // take the next later round, when this end may
                    if dv.next_round < rounds.len() && !s.holds_round() && !s.frozen() && (std::env::var("R9_ROUNDY").is_ok() || next(2) == 0) {
                        if s.hold_round(rounds[dv.next_round][e]).is_ok() { bump(11); dv.next_round += 1; if !lazy { store(dv); } }
                    } else if s.void_round().is_ok() { bump(10); if !lazy { store(dv); } }
                } else {}
            }
            Half::Offered { round, fresh: mine } => {
                let q = next(100);
                if q < 60 {
                    let mut fits: Vec<F> = net.replies[f].iter().filter(|r| r.0 == mine).map(|r| r.1).collect();
                    // the network reflects: this end's own replies' bytes, or any bytes ever sent
                    if next(15) == 0 { fits = net.replies[e].iter().map(|r| r.1).chain(net.offers[f].iter().map(|o| o.1)).collect(); }
                    if fits.is_empty() { if next(3) != 0 { dv.half = Half::Offered { round, fresh: mine }; } continue; }
                    let theirs = fits[next(fits.len() as u64) as usize];
                    let o = if round { s.offer_round(&mine) } else { s.offer(&mine) }.map_err(|r| format!("seed {seed}: reopen offer {r:?}"))?;
                    let (att, proof) = if round { o.open_round(&theirs, b"t") } else { o.open(&theirs, X, b"t") }.map_err(|r| format!("seed {seed}: open {r:?}"))?;
                    let k = keep(&att); drop(att);
                    net.proofs[e].push((mine, theirs, true, round, proof));
                    dv.half = Half::Open { k, n: mine, m: theirs, init: true };
                } else if q < 90 { dv.half = Half::Offered { round, fresh: mine }; }
                // else: give the offer up
            }
            Half::Open { k, n, m, init } => {
                let q = next(100);
                if k.confirmed && q < 40 {
                    let key = again(s, &k).finish().map_err(|r| format!("seed {seed}: finish {r:?}"))?;
                    if let Some(key) = key { keys.push((n, m, e, key)); bump(0); } else { bump(1); }
                    if !lazy || next(2) == 0 { store(dv); }
                } else if q < 85 {
                    // a proof from the network: of this pair more often, else any, own, or junk
                    let pick = next(10);
                    let p = if pick == 0 { let mut j = [0u8; 32]; for x in j.iter_mut() { *x = next(256) as u8; } j }
                        else if pick == 1 && !net.proofs[e].is_empty() { net.proofs[e][next(net.proofs[e].len() as u64) as usize].4 }
                        else {
                            let fit: Vec<[u8; 32]> = net.proofs[f].iter().filter(|p| p.0 == n && p.1 == m && p.2 != init).map(|p| p.4).collect();
                            if !fit.is_empty() && pick < 8 { fit[next(fit.len() as u64) as usize] }
                            else if !net.proofs[f].is_empty() { net.proofs[f][next(net.proofs[f].len() as u64) as usize].4 }
                            else { dv.half = Half::Open { k, n, m, init }; continue }
                        };
                    let before = (s.value, s.round, s.proven, s.settled);
                    let mut att = again(s, &k);
                    let out = att.accept(&p);
                    let k2 = keep(&att); drop(att);
                    match out {
                        Ok(Some(moved)) => {
                            if s.round.is_none() && before.1.is_some() && k2.kind == KIND_SESSION { bump(3); } else { bump(2); }
                            // store before the new proof leaves; or stop before storing (nothing left)
                            if lazy && next(5) == 0 {
                                dv.half = Half::Idle; dv.answered.clear();
                                dv.s = dv.stored.as_ref().map(|b| Secret::load(b).unwrap());
                                continue;
                            }
                            store(dv);
                            let round = k2.kind == KIND_ROUND;
                            net.proofs[e].push((n, m, init, round, moved));
                        }
                        _ => if before != (s.value, s.round, s.proven, s.settled) { return Err(format!("seed {seed}: a refused proof changed the secret")); }
                    }
                    dv.half = Half::Open { k: k2, n, m, init };
                } else if q < 95 { dv.half = Half::Open { k, n, m, init }; }
                // else give the half up
            }
        }
        check_drop(&d, &format!("step {step}"))?;
        // the shapes of lean/Link.lean's J, read on the reference's values, whenever no end has a half
        if !matches!(start, Start::FirstDiff) && matches!(d[0].half, Half::Idle) && matches!(d[1].half, Half::Idle) {
            if let (Some(a), Some(b)) = (d[0].s.as_ref(), d[1].s.as_ref()) {
                if !j_holds(a, b) { return Err(format!("seed {seed}: at step {step} the two ends are in none of J's shapes")); }
                bump_j();
            }
        }
    }
    // two keys for one pair?
    for (i, a) in keys.iter().enumerate() { for b in &keys[i + 1..] { if a.0 == b.0 && a.1 == b.1 && a.3 != b.3 { return Err(format!("seed {seed}: one session finished with two keys (ends {} {})", a.2, b.2)); } } }
    // the end: give up halves, store, finish the clear
    for dv in d.iter_mut() { dv.half = Half::Idle; store(dv); }
    if first {
        let mut heard = [0usize; 2];
        for _round in 0..8 {
            for e in 0..2 { if let Some(s) = d[e].s.as_mut() { if !s.proven() && s.freeze().is_ok() { d[e].stored = Some(s.save()); net.told[1 - e].push(Said::Frozen); } } }
            for e in 0..2 { while heard[e] < net.told[e].len() { let said = net.told[e][heard[e]]; heard[e] += 1; hear(&mut d, &mut net, e, said, &mut |_| 1)?; check_drop(&d, "end")?; } }
            for dv in d.iter_mut() { store(dv); }
            if d.iter().all(|dv| dv.s.as_ref().map_or(true, |s| !s.frozen())) && heard[0] == net.told[0].len() && heard[1] == net.told[1].len() { break; }
        }
        if d.iter().any(|dv| dv.s.as_ref().map_or(false, |s| s.frozen())) { return Err(format!("seed {seed}: an end stayed frozen")); }
    }
    match (d[0].s.as_ref().is_some(), d[1].s.as_ref().is_some()) {
        (false, false) => { bump(8); return Ok(()) },
        (true, true) => {}
        _ => return Err(format!("seed {seed}: one end holds the value and the other dropped it")),
    }
    if matches!(start, Start::FirstDiff) { return Err(format!("seed {seed}: two ends that never shared a value both kept it")); }
    bump(9);
    for swap in [false, true] {
        let mut a = Secret::load(d[0].stored.as_ref().unwrap()).unwrap();
        let mut b = Secret::load(d[1].stored.as_ref().unwrap()).unwrap();
        let (ka, kb) = if swap { let (kb, ka) = clean(&mut b, &mut a); (ka, kb) } else { clean(&mut a, &mut b) };
        if !(ka.is_some() && ka == kb && a.value == b.value) { return Err(format!("seed {seed}: parted (swap {swap})")); }
    }
    Ok(())
}

/// One clean session, in the wire's order: `i` the initiator.
pub(crate) fn clean(i: &mut Secret, r: &mut Secret) -> (Option<Option<[u8; 32]>>, Option<Option<[u8; 32]>>) {
    let _ = i.save(); let _ = r.save();
    let fi = *b"clean initiator.";
    let fr = *b"clean responder.";
    let (mut ar, mut pr) = r.answer(&fi, &fr, X, b"c").unwrap();
    let (mut ai, mut pi) = i.offer(&fi).unwrap().open(&fr, X, b"c").unwrap();
    if let Ok(Some(p)) = ai.accept(&pr) { pi = p; }
    let mut again_ = false;
    if let Ok(Some(p)) = ar.accept(&pi) { pr = p; again_ = true; }
    if again_ || !ai.confirmed() { let _ = ai.accept(&pr); }
    let ki = if ai.confirmed() { Some(ai.finish().unwrap()) } else { None };
    let kr = if ar.confirmed() { Some(ar.finish().unwrap()) } else { None };
    (ki, kr)
}

/// End `e` hears `said` from the far end (signed: it is the far end's).
fn hear(d: &mut [Dev; 2], net: &mut Net, e: usize, said: Said, next: &mut dyn FnMut(u64) -> u64) -> Result<(), String> {
    let f = 1 - e;
    let dv = &mut d[e];
    match said {
        Said::Frozen => {
            if dv.s.is_none() { net.told[f].push(Said::Dropped); return Ok(()); }
            // an end whose STORED state is proven may say "kept" at once, keeping its half
            let stored_proven = dv.stored.as_ref().map_or(false, |b| { let l = Secret::load(b).unwrap(); l.proven() || l.strong() });
            if stored_proven && next(2) == 0 { net.told[f].push(Said::Kept); return Ok(()); }
            dv.half = Half::Idle;
            let mut s = dv.s.take().unwrap();
            loop {
                match s.answer_clear() {
                    Clear::Kept(k) => { bump(7); dv.s = Some(k); net.told[f].push(Said::Kept); break; }
                    Clear::Unsaved(k) => { dv.stored = Some(k.save()); s = k; }
                    Clear::Dropped => { bump(6); dv.stored = None; dv.dropped_name = true; net.told[f].push(Said::Dropped); break; }
                }
            }
        }
        Said::Kept => { if let Some(s) = dv.s.as_mut() { if s.frozen() { s.heard_kept(); dv.stored = Some(s.save()); } } }
        Said::Dropped => {
            if let Some(s) = dv.s.take() {
                let frozen = s.frozen();
                match s.heard_dropped() { Some(s) => dv.s = Some(s), None => { assert!(frozen); dv.stored = None; dv.dropped_name = true; dv.half = Half::Idle; } }
            }
        }
    }
    Ok(())
}

#[test]
fn review9_random_histories() {
    let n: u64 = std::env::var("R9_N").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
    let steps: usize = std::env::var("R9_STEPS").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
    let mut fails = Vec::new();
    for seed in 0..n {
        for (start, alt, lazy) in [(Start::Traded, 0, false), (Start::Traded, 30, true), (Start::FirstSame, 0, true), (Start::FirstSame, 30, true), (Start::FirstDiff, 20, true)] {
            if let Err(m) = history(seed, steps, start, alt, lazy) { fails.push(format!("{start:?} alt {alt} lazy {lazy}: {m}")); }
        }
    }
    for m in fails.iter().take(20) { eprintln!("{m}"); }
    eprintln!("stats: {:?} J checks {}", ST.iter().map(|a| a.load(Relaxed)).collect::<Vec<_>>(), JCHECKS.load(Relaxed));
    assert!(fails.is_empty(), "{} failures", fails.len());
}

fn pair() -> (Secret, Secret) {
    let (a, b) = (Secret::trade(&bytes32(1), &bytes32(2)).unwrap(), Secret::trade(&bytes32(2), &bytes32(1)).unwrap());
    let _ = a.save(); let _ = b.save(); (a, b)
}

/// LINK.md "What the Lean model leaves out", and lean/Link.lean's head: "at one value an end
/// holds at most one round. `void_round` needs the mark that only a finished session sets, a
/// finished session steps the value". The mark is set by the finish that steps the value, and
/// the round it held is still held at the new value: it can be dropped there and another taken
/// there. One end, one value, two rounds.
#[test]
fn review9_one_value_two_rounds() {
    let (mut a, mut b) = pair();
    let (r1, r2) = (bytes32(501), bytes32(502));
    a.hold_round(r1).unwrap(); b.hold_round(r1).unwrap();
    let (ka, kb) = clean(&mut a, &mut b);
    assert!(ka.is_some() && ka == kb);
    let v = a.value;
    assert_eq!(a.round, Some(r1));                  // at v, a holds r1
    a.void_round().unwrap();                        // the mark the finish set lets it go, at v
    a.hold_round(r2).unwrap();                      // and a takes r2, still at v
    assert_eq!((a.value, a.round), (v, Some(r2)));  // at v, a has held r1 and then r2
    // what the conclusion needs still holds: after a PROOF for a round at a value, the end
    // holds that round for as long as it stays at that value
    let _ = a.save();
    { let _ = a.answer_round(b"some offer bytes", b"a's fresh bytes!", b"t").unwrap(); }
    assert_eq!(a.void_round(), Err(Refusal::Pending));
}

/// cirislink.rs, the field `settled`: "no round was mixed in since the last session that
/// confirmed: both ends are on one chain". A settled end's far end may have mixed a round in
/// that this end holds (`settled_means_followed` says exactly that): the two are then on two
/// chains.
#[test]
fn review9_settled_does_not_mean_one_chain() {
    let (mut a, mut b) = pair();
    let (ka, kb) = clean(&mut a, &mut b); assert!(ka.is_some() && ka == kb);
    let r = bytes32(503);
    a.hold_round(r).unwrap(); b.hold_round(r).unwrap();
    let _ = a.save(); let _ = b.save();
    // the round's confirmation: b takes a's proof and mixes; b's proof to a is lost
    let (mut hb, _pb) = b.answer_round(b"a round offer...", b"b round reply...", b"t").unwrap();
    let pa = { let (_ha, pa) = a.offer_round(b"a round offer...").unwrap().open_round(b"b round reply...", b"t").unwrap(); pa };
    assert_eq!(hb.accept(&pa), Ok(None)); assert_eq!(hb.finish(), Ok(None));
    assert!(a.settled && !b.settled);
    assert_ne!(a.value, b.value);
    assert_eq!(b.value, mixed(&a.value, &r));        // b is on the chain the round began; a is not
}

/// LINK.md constraint 5: "After any losses, in any order, one attempt with nothing lost and
/// nothing added gives both ends one key and one value, unless the two have cleared it". One
/// lost "kept" leaves an end frozen, and a frozen end opens and answers nothing: no attempt can
/// run until the clear's messages are said and heard again.
#[test]
fn review9_a_lost_kept_blocks_every_attempt_until_the_clear_is_heard_again() {
    let v = bytes32(601);
    let (mut x, mut y) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
    let _ = x.save(); let _ = y.save();
    // y takes x's proof and finishes; y's proof is lost: y proven, x not
    { let (mut hy, _lost) = y.answer(b"x offers.........", b"y answers.......", X, b"t").unwrap();
      let px = { let (_hx, px) = x.offer(b"x offers.........").unwrap().open(b"y answers.......", X, b"t").unwrap(); px };
      assert_eq!(hy.accept(&px), Ok(None)); assert!(hy.finish().unwrap().is_some()); }
    let _ = y.save();
    x.freeze().unwrap(); let _ = x.save();                  // x says "frozen"
    let y = match y.answer_clear() { Clear::Kept(y) => y, _ => panic!() };   // y says "kept": lost
    let _ = y;
    // nothing lost from here on, but x opens nothing and answers nothing
    assert_eq!(x.offer(b"x offers again...").err(), Some(Refusal::Frozen));
    assert_eq!(x.answer(b"y offers.........", b"x answers.......", X, b"t").err(), Some(Refusal::Frozen));
}

static JCHECKS: AtomicU64 = AtomicU64::new(0);
fn bump_j() { JCHECKS.fetch_add(1, Relaxed); }
/// J of lean/Link.lean on values: one value, or one step apart on one chain; or one end at the
/// start of the chain the far end's HELD round makes at the far end's value, holding no round and
/// not settled, the far end unable to drop its round.
fn j_holds(a: &Secret, b: &Secret) -> bool {
    let near = |x: &[u8; 32], y: &[u8; 32]| x == y || step(x) == *y || step(y) == *x;
    let one = |x: &Secret, y: &Secret| y.round.map_or(false, |r| !y.round_clear && x.value == mixed(&y.value, &r) && x.round.is_none() && !x.settled);
    near(&a.value, &b.value) || one(a, b) || one(b, a)
}

#[test]
fn review9_j_counted() { let _ = JCHECKS.load(Relaxed); }
