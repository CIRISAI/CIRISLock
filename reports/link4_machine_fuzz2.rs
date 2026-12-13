
#[cfg(test)]
mod blind4_fuzz {
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn n(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 }
        fn below(&mut self, k: u64) -> u64 { self.n() % k }
        fn coin(&mut self, p: u64) -> bool { self.below(100) < p }
    }

    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Kind { Session, Round }
    struct Tr { kind: Kind, init: usize, opened: [bool; 2], keys: [Option<Option<[u8; 32]>>; 2] }

    struct End {
        sec: Box<Secret>,
        att: Option<(Attempt<'static>, usize)>,
        stored: Vec<u8>,
        next_round: u8,
    }
    impl End {
        fn sec_mut(&mut self) -> &'static mut Secret { unsafe { &mut *(&mut *self.sec as *mut Secret) } }
        fn value(&self) -> [u8; 32] { match &self.att { Some((a, _)) => a.s.value, None => self.sec.value } }
        fn round(&self) -> Option<[u8; 32]> { match &self.att { Some((a, _)) => a.s.round, None => self.sec.round } }
        fn store(&mut self) { self.stored = match &self.att { Some((a, _)) => a.save(), None => self.sec.save() }; }
        fn drop_att(&mut self) { self.att = None; }
        fn crash(&mut self) { self.att = None; self.sec = Box::new(Secret::load(&self.stored).unwrap()); }
    }

    pub struct Opts { pub stagger: bool, pub void: bool, pub save_late: bool, pub replays: bool }
    pub static mut NORAND: bool = false;

    fn rv(k: u8) -> [u8; 32] { [0x40 ^ k; 32] }

    /// One clean session between copies of the two ends: true when both confirm at one key and value.
    fn clean(a: &[u8], b: &[u8], first_init: usize) -> (bool, String) {
        let mut s = [Secret::load(a).unwrap(), Secret::load(b).unwrap()];
        let (si, sr) = if first_init == 0 { let (x, y) = s.split_at_mut(1); (&mut x[0], &mut y[0]) } else { let (x, y) = s.split_at_mut(1); (&mut y[0], &mut x[0]) };
        let x = [0x58u8; 32];
        let (mut ar, mut pr) = sr.open(Role::Responder, &x, b"clean").unwrap();
        let (mut ai, mut pi) = si.open(Role::Initiator, &x, b"clean").unwrap();
        if let Ok(Some(p)) = ai.accept(&pr) { pi = p; }
        let mut again = false;
        if let Ok(Some(p)) = ar.accept(&pi) { pr = p; again = true; }
        if again || !ai.confirmed() { let _ = ai.accept(&pr); }
        let ok = ai.confirmed() && ar.confirmed();
        if !ok { return (false, format!("ci {} cr {}", ai.confirmed(), ar.confirmed())); }
        let ki = ai.finish().unwrap(); let kr = ar.finish().unwrap();
        if ki != kr { return (false, "keys differ".into()); }
        if si.value != sr.value { return (false, "values differ".into()); }
        (true, String::new())
    }

    pub fn run(seed: u64, steps: usize, o: &Opts) -> Result<(), String> {
        let mut g = Rng(seed | 1);
        let mk = |m: u8, t: u8| { let mut s = Secret::trade(&[m; 32], &[t; 32]).unwrap(); let st = s.save(); (s, st) };
        let (s0, st0) = mk(1, 2); let (s1, st1) = mk(2, 1);
        let mut e = [End { sec: Box::new(s0), att: None, stored: st0, next_round: 0 }, End { sec: Box::new(s1), att: None, stored: st1, next_round: 0 }];
        let mut trs: Vec<Tr> = Vec::new();
        let mut pool: Vec<(usize, usize, [u8; 32])> = Vec::new(); // (maker, transcript, proof)
        let mut log: Vec<String> = Vec::new();
        for step in 0..steps {
            let act = g.below(100);
            let who = g.below(2) as usize;
            if act < 12 {
                // a new attempt
                if !o.stagger { e[0].drop_att(); e[1].drop_att(); }
                let kind = if g.coin(35) { Kind::Round } else { Kind::Session };
                trs.push(Tr { kind, init: who, opened: [false; 2], keys: [None, None] });
                let t = trs.len() - 1;
                log.push(format!("{step}: new t{t} {:?} init {who}", kind));
                if !o.stagger {
                    for end in [1 - who, who] {
                        let role = if end == who { Role::Initiator } else { Role::Responder };
                        let tb = (t as u64).to_be_bytes();
                        let s = e[end].sec_mut();
                        let r = if kind == Kind::Round { s.open_round(role, &tb) } else { s.open(role, &[0x58u8; 32], &tb) };
                        trs[t].opened[end] = true;
                        if let Ok((a, p)) = r { pool.push((end, t, p)); e[end].att = Some((a, t)); log.push(format!("  open {end}")); }
                        else if let Err(x) = r { log.push(format!("  open {end} refused {:?}", x)); }
                    }
                }
            } else if act < 22 && o.stagger {
                // an end opens its half of some attempt it has not opened
                if trs.is_empty() { continue; }
                let t = trs.len() - 1 - (g.below(trs.len().min(4) as u64) as usize);
                if trs[t].opened[who] { continue; }
                e[who].drop_att();
                let role = if trs[t].init == who { Role::Initiator } else { Role::Responder };
                let tb = (t as u64).to_be_bytes();
                let kind = trs[t].kind;
                let s = e[who].sec_mut();
                let r = if kind == Kind::Round { s.open_round(role, &tb) } else { s.open(role, &[0x58u8; 32], &tb) };
                trs[t].opened[who] = true;
                match r { Ok((a, p)) => { pool.push((who, t, p)); e[who].att = Some((a, t)); log.push(format!("{step}: open {who} t{t}")); }
                          Err(x) => log.push(format!("{step}: open {who} t{t} refused {:?}", x)) }
            } else if act < 60 {
                // deliver something to `who`
                if e[who].att.is_none() || pool.is_empty() { continue; }
                let cur_t = e[who].att.as_ref().unwrap().1;
                let pick: [u8; 32] = if !unsafe{NORAND} && g.coin(5) { let mut b = [0u8; 32]; for x in b.iter_mut() { *x = g.n() as u8; } b }
                    else {
                        let cands: Vec<usize> = (0..pool.len()).filter(|&i| o.replays || pool[i].1 == cur_t).collect();
                        if cands.is_empty() { continue; }
                        pool[cands[g.below(cands.len() as u64) as usize]].2 };
                let (v0, r0) = (e[who].value(), e[who].round());
                let res = e[who].att.as_mut().unwrap().0.accept(&pick);
                log.push(format!("{step}: deliver to {who} (t{cur_t}) -> {:?}", res.map(|x| x.is_some())));
                if unsafe{NORAND} && res == Err(Refusal::Closed) { return Err(format!("closed by this attempt's own frames\n{}", log.join("\n"))); }
                match res {
                    Err(_) => { if (v0, r0) != (e[who].value(), e[who].round()) { return Err(format!("refused proof moved state\n{}", log.join("\n"))); } }
                    Ok(Some(p)) => {
                        if o.save_late && g.coin(50) {
                            // breaks condition 6: send before storing; maybe crash
                            pool.push((who, cur_t, p));
                            if g.coin(50) { e[who].crash(); log.push("  crash before store".into()); continue; }
                            e[who].store();
                        } else { e[who].store(); pool.push((who, cur_t, p)); }
                    }
                    Ok(None) => {}
                }
                // both confirmed one attempt: one value
                if let (Some((a0, t0)), Some((a1, t1))) = (&e[0].att, &e[1].att) {
                    if t0 == t1 && a0.confirmed() && a1.confirmed() && a0.s.value != a1.s.value { return Err(format!("confirmed ends disagree\n{}", log.join("\n"))); }
                }
            } else if act < 72 {
                // finish
                if let Some((a, t)) = e[who].att.take() {
                    if a.confirmed() {
                        let k = a.finish().unwrap();
                        e[who].store();
                        log.push(format!("{step}: finish {who} t{t}"));
                        trs[t].keys[who] = Some(k);
                        if let (Some(x), Some(y)) = (trs[t].keys[0], trs[t].keys[1]) { if x != y { return Err(format!("keys differ t{t}\n{}", log.join("\n"))); } }
                    } else { log.push(format!("{step}: drop {who} t{t}")); }
                }
            } else if act < 78 {
                e[who].drop_att(); log.push(format!("{step}: drop {who}"));
            } else if act < 86 {
                // take the next round, when this end may
                if e[who].att.is_some() { continue; }
                let k = e[who].next_round;
                if e[who].sec.hold_round(rv(k)).is_ok() { e[who].next_round += 1; e[who].store(); log.push(format!("{step}: hold {who} r{k}")); }
            } else if act < 90 {
                if !o.void || e[who].att.is_some() { continue; }
                if e[who].sec.void_round().is_ok() { e[who].store(); log.push(format!("{step}: void {who}")); }
            } else if act < 95 {
                e[who].crash(); log.push(format!("{step}: crash {who}"));
            } else {
                // liveness: from here, a clean session confirms both at one value
                for end in 0..2 { if e[end].att.is_none() { let st = e[end].sec.save(); e[end].stored = st; } }
                let (a, b) = (e[0].stored.clone(), e[1].stored.clone());
                for fi in 0..2 {
                    let (ok, why) = clean(&a, &b, fi);
                    if !ok { return Err(format!("not live (init {fi}): {why}\n{}", log.join("\n"))); }
                }
            }
        }
        Ok(())
    }

    fn many(o: &Opts, n: u64, steps: usize) -> (u64, Option<String>) {
        let mut fails = 0; let mut first = None;
        for seed in 1..=n { if let Err(m) = run(seed * 7919, steps, o) { fails += 1; if first.is_none() { first = Some(format!("seed {}\n{}", seed * 7919, m)); } } }
        (fails, first)
    }

    fn report(name: &str, o: Opts, n: u64, steps: usize) {
        let (f, first) = many(&o, n, steps);
        println!("== {name}: {f} of {n} histories failed ({steps} steps each)");
        if let Some(m) = first { let lines: Vec<&str> = m.lines().collect(); let tail = if lines.len() > 60 { &lines[lines.len()-60..] } else { &lines[..] }; println!("{}\n{}", lines[0], tail.join("\n")); }
    }

    #[test] fn own_frames_close_nothing() { unsafe { NORAND = true; } report("atomic, only this attempt's frames repeated and reflected", Opts { stagger: false, void: true, save_late: false, replays: false }, 3000, 300); }
    #[test] fn atomic_attempts_compliant() { report("atomic, compliant, void, replays", Opts { stagger: false, void: true, save_late: false, replays: true }, 4000, 300); }
    #[test] fn atomic_attempts_no_void() { report("atomic, compliant, no void", Opts { stagger: false, void: false, save_late: false, replays: true }, 2000, 300); }
    #[test] fn staggered_compliant() { report("staggered halves, compliant, void", Opts { stagger: true, void: true, save_late: false, replays: true }, 4000, 300); }
    #[test] fn staggered_no_void() { report("staggered halves, compliant, no void", Opts { stagger: true, void: false, save_late: false, replays: true }, 4000, 300); }
    #[test] fn atomic_save_late() { report("atomic, condition 6 broken (send before store)", Opts { stagger: false, void: true, save_late: true, replays: true }, 2000, 300); }
}
