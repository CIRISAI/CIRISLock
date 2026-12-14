// A blind reviewer's second driver: whole attempts with any message lost, halves given up and
// stops at any point, stores made late where condition 6 allows it (a finished session stored
// before its key is used, a moved state stored before its proof is sent), later rounds held,
// confirmed, mixed and voided, and the clear, with every message of the clear ever sent
// deliverable any number of times.
use super::*;

pub struct R(u64);
impl R { pub fn new(s: u64) -> R { R(s.wrapping_mul(0x9e3779b97f4a7c15) ^ 0x1234_5678_9abc_def1) } pub fn n(&mut self, n: u64) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 % n } pub fn p(&mut self, pct: u64) -> bool { self.n(100) < pct } }

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Said { Frozen, Kept, Dropped }

pub struct D { pub s: Option<Secret>, pub stored: Option<Vec<u8>>, pub deleted: bool, pub next_round: u8, pub keys: Vec<(Vec<u8>, [u8; 32])> }

fn b32(seed: u8) -> [u8; 32] { let mut b = [0u8; 32]; for (i, x) in b.iter_mut().enumerate() { *x = seed.wrapping_mul(31).wrapping_add(i as u8).wrapping_mul(17) ^ seed; } b }
const XX: &[u8] = &[0x58; 32];

fn store(d: &mut D, used: &mut Vec<(Vec<u8>, [u8; 32])>) { if let Some(s) = d.s.as_ref() { d.stored = Some(s.save()); used.extend(d.keys.drain(..)); } }
fn stop(d: &mut D) { d.keys.clear(); d.s = d.stored.as_ref().map(|st| Secret::load(st).expect("stored state loads")); }

pub struct Out { pub dropped_both: bool }

pub fn history(seed: u64, steps: usize, same: bool, rounds: bool, lazy: bool, freeze_pct: u64, log_on: bool) -> Result<Out, String> {
    let mut r = R::new(seed);
    let mut log: Vec<String> = Vec::new();
    let va = round_value(&b32(60), b"ctx");
    let vb = if same { va } else { round_value(&b32(61), b"ctx") };
    let mk = |v: [u8; 32]| { let s = Secret::from_round(v).unwrap(); let st = s.save(); D { s: Some(s), stored: Some(st), deleted: false, next_round: 0, keys: Vec::new() } };
    let mut d = [mk(va), mk(vb)];
    let mut told: [Vec<Said>; 2] = [Vec::new(), Vec::new()];
    let mut used: Vec<(Vec<u8>, [u8; 32])> = Vec::new();
    let mut old_proofs: Vec<[u8; 32]> = Vec::new();
    let mut ctr = 0u64;
    macro_rules! lg { ($($t:tt)*) => { if log_on { log.push(format!($($t)*)); } } }
    for step in 0..steps {
        let e = r.n(2) as usize; let f = 1 - e;
        let pick = r.n(100);
        if pick < 40 {
            // an attempt, e the initiator
            if d[0].s.is_none() || d[1].s.is_none() { continue; }
            if d[0].s.as_ref().unwrap().frozen() || d[1].s.as_ref().unwrap().frozen() { continue; }
            for k in [e, f] { if !d[k].s.as_ref().unwrap().saved.get() { if !lazy || r.p(50) { let (dk, u) = (&mut d[k], &mut used); store(dk, u); } } }
            if !d[0].s.as_ref().unwrap().saved.get() || !d[1].s.as_ref().unwrap().saved.get() { continue; }
            let round = rounds && d[0].s.as_ref().unwrap().holds_round() && d[1].s.as_ref().unwrap().holds_round() && r.p(50);
            ctr += 1;
            let mut fi = *b"init fresh......"; fi[8..].copy_from_slice(&ctr.to_be_bytes());
            let mut fr = *b"resp fresh......"; fr[8..].copy_from_slice(&ctr.to_be_bytes());
            let t = [b't', (step & 0xff) as u8];
            let (lo, hi) = d.split_at_mut(1);
            let (di, dr) = if e == 0 { (&mut lo[0], &mut hi[0]) } else { (&mut hi[0], &mut lo[0]) };
            let (mut si, mut sr) = (di.s.take().unwrap(), dr.s.take().unwrap());
            let (mut stop_i, mut stop_r) = (false, false);
            {
                let (mut ar, pr0) = if round { sr.answer_round(&fi, &fr, &t).unwrap() } else { sr.answer(&fi, &fr, XX, &t).unwrap() };
                let (mut ai, pi0) = if round { si.offer_round(&fi).unwrap().open_round(&fr, &t).unwrap() } else { si.offer(&fi).unwrap().open(&fr, XX, &t).unwrap() };
                old_proofs.push(pr0); old_proofs.push(pi0);
                // the attacker or the network replays proofs of earlier attempts now and then
                if r.p(15) && !old_proofs.is_empty() { let p = old_proofs[r.n(old_proofs.len() as u64) as usize]; let _ = ai.accept(&p); }
                if r.p(15) && !old_proofs.is_empty() { let p = old_proofs[r.n(old_proofs.len() as u64) as usize]; let _ = ar.accept(&p); }
                let mut pi = Some(pi0);
                let mut pr1 = None;
                let mut i_unsent_move = false; let mut r_unsent_move = false;
                if r.p(80) {
                    if let Ok(Some(p)) = ai.accept(&pr0) {
                        // moved: store before the new proof is sent, or keep it back
                        if !lazy || r.p(50) { di.stored = Some(ai.save()); pi = Some(p); old_proofs.push(p); } else { pi = None; i_unsent_move = true; }
                    }
                }
                if r.p(10) { stop_i = true; }
                if let Some(p) = pi { if r.p(80) {
                    if let Ok(Some(p)) = ar.accept(&p) {
                        if !lazy || r.p(50) { dr.stored = Some(ar.save()); pr1 = Some(p); old_proofs.push(p); } else { r_unsent_move = true; }
                    }
                } }
                if r.p(10) { stop_r = true; }
                if !stop_i { if let Some(p) = pr1 { if r.p(80) { let _ = ai.accept(&p); } } else if !ai.confirmed() && r.p(80) { let _ = ai.accept(&pr0); } }
                let _ = (i_unsent_move, r_unsent_move);
                // finish or give up, each end on its own
                for (who, att, stopped) in [(0, ai, stop_i), (1, ar, stop_r)] {
                    let dd: &mut D = if who == 0 { &mut *di } else { &mut *dr };
                    if !stopped && att.confirmed() && r.p(90) {
                        let tr = att.transcript.clone();
                        let key = att.finish().unwrap();
                        if let Some(k) = key { dd.keys.push((tr, k)); }
                        lg!("{step}: {} finishes {}", if who == 0 { e } else { f }, if round { "round" } else { "session" });
                    } else { drop(att); }
                }
            }
            di.s = Some(si); dr.s = Some(sr);
            for (dd, stopped) in [(&mut *di, stop_i), (&mut *dr, stop_r)] {
                if stopped { stop(dd); continue; }
                if !dd.s.as_ref().unwrap().saved.get() && (!lazy || r.p(30)) { store(dd, &mut used); }
            }
        } else if pick < 50 {
            // freeze
            if r.n(100) >= freeze_pct { continue; }
            if let Some(s) = d[e].s.as_mut() {
                if s.freeze().is_ok() {
                    if !lazy || r.p(60) { let (de, u) = (&mut d[e], &mut used); store(de, u); told[f].push(Said::Frozen); lg!("{step}: {e} freezes, says frozen"); }
                    else { lg!("{step}: {e} freezes, unsaved"); }
                }
            }
        } else if pick < 68 {
            // hear a message of the clear: any ever sent to e
            if told[e].is_empty() { continue; }
            let said = told[e][if r.p(50) { told[e].len() - 1 } else { r.n(told[e].len() as u64) as usize }];
            let s = d[e].s.take();
            match (said, s) {
                (Said::Frozen, None) => { told[f].push(Said::Dropped); lg!("{step}: {e} hears frozen, holds nothing: dropped"); }
                (Said::Frozen, Some(s)) => match s.answer_clear() {
                    Clear::Kept(k) => { d[e].s = Some(k); told[f].push(Said::Kept); lg!("{step}: {e} hears frozen: kept"); }
                    Clear::Unsaved(k) => { d[e].s = Some(k); if !lazy || r.p(50) { let (de, u) = (&mut d[e], &mut used); store(de, u); let k = d[e].s.take().unwrap(); match k.answer_clear() { Clear::Kept(k) => { d[e].s = Some(k); told[f].push(Said::Kept); lg!("{step}: {e} hears frozen: stores, kept"); } _ => panic!() } } else { lg!("{step}: {e} hears frozen: unsaved"); } }
                    Clear::Dropped => { d[e].stored = None; d[e].deleted = true; told[f].push(Said::Dropped); lg!("{step}: {e} hears frozen: dropped"); }
                },
                (Said::Kept, Some(mut s)) => { let was = s.frozen(); s.heard_kept(); d[e].s = Some(s); if was { if !lazy || r.p(50) { let (de, u) = (&mut d[e], &mut used); store(de, u); } } lg!("{step}: {e} hears kept (frozen {was})"); }
                (Said::Dropped, Some(s)) => match s.heard_dropped() { Some(s) => d[e].s = Some(s), None => { d[e].stored = None; d[e].deleted = true; lg!("{step}: {e} hears dropped: drops"); } },
                (_, None) => {}
            }
        } else if pick < 76 {
            // a frozen end says "frozen" again, once its frozen state is stored
            if let Some(s) = d[e].s.as_ref() { if s.frozen() && s.saved.get() { told[f].push(Said::Frozen); } }
        } else if pick < 86 {
            if !rounds { continue; }
            if let Some(s) = d[e].s.as_mut() {
                if r.p(60) { let v = b32(100 + d[e].next_round); if s.hold_round(v).is_ok() { d[e].next_round += 1; lg!("{step}: {e} holds round {}", d[e].next_round - 1); } }
                else if s.void_round().is_ok() { lg!("{step}: {e} voids"); }
                if !lazy || r.p(50) { let (de, u) = (&mut d[e], &mut used); store(de, u); }
            }
        } else if pick < 93 { stop(&mut d[e]); lg!("{step}: {e} stops"); }
        else { let (de, u) = (&mut d[e], &mut used); store(de, u); }
        for x in 0..2 {
            if d[x].deleted { if let Some(s) = d[1 - x].s.as_ref() { if s.proven() { return Err(format!("seed {seed} step {step}: {x} dropped while {} holds it proven\n{}", 1 - x, log.join("\n"))); } } }
        }
        for i in 0..used.len() { for j in i + 1..used.len() { if used[i].0 == used[j].0 && used[i].1 != used[j].1 { return Err(format!("seed {seed}: two keys\n{}", log.join("\n"))); } } }
    }
    // the end: store what is pending, then every message heard in order until none is left
    for k in 0..2 { let (dk, u) = (&mut d[k], &mut used); store(dk, u); }
    let mut heard = [0usize; 2];
    for _ in 0..8 {
        for k in 0..2 { if let Some(s) = d[k].s.as_ref() { if s.frozen() { told[1 - k].push(Said::Frozen); } } }
        for k in 0..2 {
            while heard[k] < told[k].len() {
                let said = told[k][heard[k]]; heard[k] += 1;
                let s = d[k].s.take();
                match (said, s) {
                    (Said::Frozen, None) => told[1 - k].push(Said::Dropped),
                    (Said::Frozen, Some(s)) => match s.answer_clear() {
                        Clear::Kept(s) => { d[k].s = Some(s); told[1 - k].push(Said::Kept); }
                        Clear::Unsaved(s) => { d[k].stored = Some(s.save()); match s.answer_clear() { Clear::Kept(s) => { d[k].s = Some(s); told[1 - k].push(Said::Kept); } _ => panic!() } }
                        Clear::Dropped => { d[k].stored = None; d[k].deleted = true; told[1 - k].push(Said::Dropped); }
                    },
                    (Said::Kept, Some(mut s)) => { s.heard_kept(); d[k].stored = Some(s.save()); d[k].s = Some(s); }
                    (Said::Dropped, Some(s)) => match s.heard_dropped() { Some(s) => d[k].s = Some(s), None => { d[k].stored = None; d[k].deleted = true; } },
                    (_, None) => {}
                }
                for x in 0..2 { if d[x].deleted { if let Some(s) = d[1 - x].s.as_ref() { if s.proven() { return Err(format!("seed {seed} end: {x} dropped while {} holds it proven\n{}", 1 - x, log.join("\n"))); } } } }
            }
        }
        if heard[0] == told[0].len() && heard[1] == told[1].len() && d.iter().all(|x| x.s.as_ref().map_or(true, |s| !s.frozen())) { break; }
    }
    match (d[0].s.take(), d[1].s.take()) {
        (None, None) => Ok(Out { dropped_both: true }),
        (Some(mut a), Some(mut b)) => {
            if a.frozen() || b.frozen() { return Err(format!("seed {seed}: still frozen")); }
            if !same { return Ok(Out { dropped_both: false }); }
            let _ = a.save(); let _ = b.save();
            for swap in [false, true] {
                let (i, rr) = if swap { (&mut b, &mut a) } else { (&mut a, &mut b) };
                let (mut ar, mut pr) = rr.answer(b"clean initiator.", b"clean responder.", XX, b"clean").unwrap();
                let (mut ai, mut pi) = i.offer(b"clean initiator.").unwrap().open(b"clean responder.", XX, b"clean").unwrap();
                if let Ok(Some(p)) = ai.accept(&pr) { pi = p; }
                let mut ag = false; if let Ok(Some(p)) = ar.accept(&pi) { pr = p; ag = true; }
                if ag || !ai.confirmed() { let _ = ai.accept(&pr); }
                if !(ai.confirmed() && ar.confirmed()) { return Err(format!("seed {seed}: parted (swap {swap})\n{}", log.join("\n"))); }
                let (ki, kr) = (ai.finish().unwrap(), ar.finish().unwrap());
                if ki != kr { return Err(format!("seed {seed}: two keys in the clean session")); }
                let _ = i.save(); let _ = rr.save();
            }
            Ok(Out { dropped_both: false })
        }
        (a, _) => Err(format!("seed {seed}: one end holds the value (end {}) and the other dropped it\n{}", if a.is_some() { 0 } else { 1 }, log.join("\n"))),
    }
}

#[test]
fn blind_attempt_driver() {
    let n: u64 = std::env::var("M3_N").ok().and_then(|v| v.parse().ok()).unwrap_or(2000);
    let only: Option<u64> = std::env::var("M3_SEED").ok().and_then(|v| v.parse().ok());
    let mut fails = 0; let mut dropped = 0u64; let mut total = 0u64;
    for same in [true, false] { for rounds in [false, true] { for lazy in [false, true] { for fp in [100u64, 20] {
        let range: Vec<u64> = match only { Some(s) => vec![s], None => (0..n).collect() };
        for seed in range {
            total += 1;
            match history(seed, 300, same, rounds, lazy, fp, only.is_some()) {
                Ok(o) => if o.dropped_both { dropped += 1; },
                Err(m) => { fails += 1; if fails <= 3 { eprintln!("FAIL same {same} rounds {rounds} lazy {lazy} fp {fp}: {}", if only.is_some() { m.clone() } else { m.lines().next().unwrap().to_string() }); } }
            }
        }
    } } } }
    eprintln!("histories {total}, dropped at both ends {dropped}, failures {fails}");
    assert_eq!(fails, 0);
}
