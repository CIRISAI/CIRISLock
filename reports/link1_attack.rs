
#[cfg(test)]
mod attack {
    use super::*;

    struct Rng(u64);
    impl Rng { fn next(&mut self) -> u64 { let mut x = self.0; x ^= x << 13; x ^= x >> 7; x ^= x << 17; self.0 = x; x } fn n(&mut self, k: u64) -> u64 { self.next() % k } }

    fn bytes(seed: u8) -> [u8; 32] { let mut b = [0u8; 32]; for (i, x) in b.iter_mut().enumerate() { *x = seed.wrapping_mul(31).wrapping_add(i as u8).wrapping_mul(17) ^ seed; } b }

    struct End { s: Secret, att: Option<(Attempt, u32)>, saved: Vec<u8>, prev_saved: Vec<u8>, opened: Vec<u32> }
    impl End {
        fn persist(&mut self, late: bool) { let now = self.s.save(); if now != self.saved { self.prev_saved = std::mem::replace(&mut self.saved, now); } let _ = late; }
    }

    /// Clean handshake, roles given, fresh transcript; nothing lost. Returns keys.
    fn clean(i: &mut Secret, r: &mut Secret, t: &[u8]) -> (Option<[u8;32]>, Option<[u8;32]>) {
        let (mut ar, mut pr) = r.open(Role::Responder, b"x", t).unwrap();
        let (mut ai, mut pi) = i.open(Role::Initiator, b"x", t).unwrap();
        if let Ok(Some(p)) = i.accept(&mut ai, &pr) { pi = p; }
        let mut again = false;
        if let Ok(Some(p)) = r.accept(&mut ar, &pi) { pr = p; again = true; }
        if again || !ai.confirmed { let _ = i.accept(&mut ai, &pr); }
        let ki = if ai.confirmed { Some(i.finish(ai).unwrap()) } else { i.abandon(ai); None };
        let kr = if ar.confirmed { Some(r.finish(ar).unwrap()) } else { r.abandon(ar); None };
        (ki, kr)
    }

    /// late: probability (per mille) that a crash restores the state one change late.
    fn trial(seed: u64, steps: usize, late_pm: u64, allow_void: bool, log: bool) -> Result<(), String> {
        let mut g = Rng(seed | 1);
        let base = Secret::trade(&bytes(1), &bytes(2));
        let sv = base.save();
        let mut e = [
            End { s: Secret::load(&sv).unwrap(), att: None, saved: sv.clone(), prev_saved: sv.clone(), opened: vec![] },
            End { s: Secret::load(&sv).unwrap(), att: None, saved: sv.clone(), prev_saved: sv.clone(), opened: vec![] },
        ];
        let mut pool: Vec<(usize, u32, [u8; 32])> = Vec::new();
        let mut next_t: u32 = 1;
        let mut keys: std::collections::HashMap<(usize, u32), [u8; 32]> = Default::default();
        let mut trace = String::new();
        for _ in 0..steps {
            let k = g.n(2) as usize;
            let op = g.n(10);
            match op {
                0 | 1 => { // open
                    if e[k].att.is_some() { continue; }
                    // transcript: new or one the other end opened and this end did not
                    let cand: Vec<u32> = e[1 - k].opened.iter().copied().filter(|t| !e[k].opened.contains(t)).collect();
                    let t = if !cand.is_empty() && g.n(3) != 0 { cand[g.n(cand.len() as u64) as usize] } else { next_t += 1; next_t };
                    let role = if g.n(2) == 0 { Role::Initiator } else { Role::Responder };
                    let tb = t.to_be_bytes();
                    let round = e[k].s.holds_round() && g.n(2) == 0;
                    let res = if round { e[k].s.open_round(role, &tb) } else { e[k].s.open(role, b"x", &tb) };
                    if let Ok((a, p)) = res { e[k].opened.push(t); e[k].att = Some((a, t)); pool.push((k, t, p)); trace += &format!("{k}:open{}({:?},t{t}) ", if round {"R"} else {""}, role); }
                }
                2 | 3 | 4 => { // deliver some proof
                    if pool.is_empty() { continue; }
                    let (from, pt, p) = pool[g.n(pool.len() as u64) as usize];
                    if let Some((a, t)) = e[k].att.as_mut() {
                        let t = *t;
                        let r = e[k].s.accept(a, &p);
                        if let Ok(Some(np)) = r { pool.push((k, t, np)); }
                        trace += &format!("{k}:accept(from{from},t{pt})->{:?} ", r.map(|o| o.is_some()));
                    }
                }
                5 => { // finish
                    if let Some((a, t)) = e[k].att.take() {
                        if a.confirmed { let key = e[k].s.finish(a).unwrap(); keys.insert((k, t), key); trace += &format!("{k}:finish(t{t}) "); }
                        else { e[k].att = Some((a, t)); }
                    }
                }
                6 => { if let Some((a, t)) = e[k].att.take() { e[k].s.abandon(a); trace += &format!("{k}:abandon(t{t}) "); } }
                7 => { let rv = bytes(50 + g.n(2) as u8); if e[k].s.hold_round(rv).is_ok() { trace += &format!("{k}:hold({}) ", rv[0]); } }
                8 => { if allow_void && e[k].s.void_round().is_ok() { trace += &format!("{k}:void "); } }
                _ => { // crash
                    if g.n(3) != 0 { continue; }
                    let src = if g.n(1000) < late_pm { e[k].prev_saved.clone() } else { e[k].saved.clone() };
                    e[k].att = None; // attempt lost
                    e[k].s = Secret::load(&src).unwrap();
                    e[k].saved = src.clone();
                    trace += &format!("{k}:crash{} ", if src == e[k].prev_saved && late_pm > 0 { "L" } else { "" });
                }
            }
            e[0].persist(false); e[1].persist(false);
            for t in 0..=next_t { if let (Some(a), Some(b)) = (keys.get(&(0, t)), keys.get(&(1, t))) { if a != b { return Err(format!("DIFFERENT KEYS t{t}: {trace}")); } } }
        }
        let _ = log;
        for k in 0..2 { if let Some((a, _)) = e[k].att.take() { e[k].s.abandon(a); } }
        let [mut a, mut b] = e;
        let (x, y) = if g.n(2) == 0 { clean(&mut a.s, &mut b.s, b"final") } else { let (y, x) = clean(&mut b.s, &mut a.s, b"final"); (x, y) };
        if !(x.is_some() && x == y && a.s.value == b.s.value) {
            // try more to tell transient from permanent
            let mut ok = false;
            for n in 0..6u8 { let (x, y) = clean(&mut a.s, &mut b.s, &[9, n]); if x.is_some() && x == y && a.s.value == b.s.value { ok = true; break; } }
            return Err(format!("{} after: {trace}", if ok { "NEEDED MORE THAN ONE" } else { "PARTED" }));
        }
        Ok(())
    }

    #[test]
    fn fuzz_exact_saves() {
        let mut fails = 0;
        for seed in 1..200000u64 { for steps in [12usize, 30, 60] { if let Err(m) = trial(seed * 7919 + steps as u64, steps, 0, true, false) { fails += 1; if fails < 4 { println!("seed {seed} steps {steps}: {m}"); } } } }
        println!("exact saves: {fails} failures");
    }
    #[test]
    fn fuzz_late_saves() {
        let mut fails = 0;
        for seed in 1..50000u64 { if let Err(m) = trial(seed * 104729, 30, 1000, true, false) { fails += 1; if fails < 4 { println!("seed {seed}: {m}"); } } }
        println!("late saves: {fails} failures");
    }
}
