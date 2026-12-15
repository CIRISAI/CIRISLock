// The eleventh read's state machine reader: the lines it added inside 'mod tests' of its copy of
// cirislink.rs (version 12, history/cirislink_v12.rs), just before the reference's last line.



    // ======================= blind11 machine driver =======================
    struct Dv { s: Option<Secret>, half: Half, stored: Option<Vec<u8>>, outbox: Vec<[u8; 32]>, key: Option<(Vec<u8>, [u8; 32])>, next_round: u8, ever_dropped: bool }
    fn peek(s: &Secret) -> Vec<u8> { let was = s.saved.get(); let b = s.save(); s.saved.set(was); b }
    fn stored_proven(dv: &Dv) -> bool { dv.stored.as_ref().map_or(false, |b| Secret::load(b).unwrap().proven()) }
    fn m11_store(dv: &mut Dv, proofs: &mut Vec<[u8; 32]>, keys: &mut Vec<(Vec<u8>, [u8; 32])>) -> Result<(), String> {
        if let Some(s) = dv.s.as_ref() { dv.stored = Some(s.save()); }
        proofs.extend(dv.outbox.drain(..));
        if let Some((t, k)) = dv.key.take() {
            if let Some((_, o)) = keys.iter().find(|(kt, _)| *kt == t) { if *o != k { return Err("two keys for one transcript".into()); } }
            keys.push((t, k));
        }
        Ok(())
    }

    /// mode 0: traded; 1: first round, one value; 2: first round, two values.
    /// Every store is lazy: a change is stored only when the caller chooses, and nothing made
    /// under an unstored state leaves (a moved proof waits in the outbox, a key is used only
    /// once stored, "frozen" and "kept" only from a stored state, "dropped" after the delete).
    /// Stops lose everything unstored. Returns Err(reason) on a violated property.
    fn m11_history(seed: u64, steps: usize, mode: u8, kept_at_once: bool) -> Result<u8, String> {
        let mut st = seed.wrapping_mul(0x9e3779b97f4a7c15) ^ 0x1111_2222_3333;
        let mut next = move |n: u64| -> u64 { st = st.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (st >> 33) % n };
        let (sa, sb) = match mode {
            0 => (Secret::trade(&bytes(1), &bytes(2)).unwrap(), Secret::trade(&bytes(2), &bytes(1)).unwrap()),
            1 => { let v = round_value(&bytes(60), b"ctx"); (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap()) }
            _ => (Secret::from_round(round_value(&bytes(60), b"ctx")).unwrap(), Secret::from_round(round_value(&bytes(61), b"ctx")).unwrap()),
        };
        let dev = |s: Secret| { let stored = Some(s.save()); Dv { s: Some(s), half: Half::Idle, stored, outbox: vec![], key: None, next_round: 0, ever_dropped: false } };
        let mut d = [dev(sa), dev(sb)];
        let mut offers: [Vec<(bool, [u8; 16])>; 2] = [vec![], vec![]];
        let mut replies: [Vec<([u8; 16], [u8; 16])>; 2] = [vec![], vec![]];
        let mut proofs: [Vec<[u8; 32]>; 2] = [vec![], vec![]];
        let mut told: [Vec<Said>; 2] = [vec![], vec![]];
        let mut keys: Vec<(Vec<u8>, [u8; 32])> = vec![];
        let mut drawn = 0u64;
        let mut fresh = move || { drawn += 1; let mut f = *b"fresh.. ........"; f[8..].copy_from_slice(&drawn.to_be_bytes()); f };
        let check = |d: &[Dv; 2]| -> Result<(), String> {
            for e in 0..2 { if d[e].ever_dropped { let f = &d[1 - e];
                if f.s.as_ref().map_or(false, |s| s.proven()) || stored_proven(f) { return Err(format!("end {e} dropped and far end proven")); } } }
            Ok(())
        };
        for _ in 0..steps {
            let e = next(2) as usize; let f = 1 - e;
            let pick = next(100);
            if mode != 0 && pick < 8 {
                if told[e].is_empty() { continue; }
                let said = told[e][next(told[e].len() as u64) as usize];
                let dv = &mut d[e];
                match said {
                    Said::Frozen => {
                        if dv.s.is_none() { if dv.stored.is_none() { told[f].push(Said::Dropped); } continue; }
                        if kept_at_once && stored_proven(dv) && next(2) == 0 { told[f].push(Said::Kept); continue; }
                        dv.half = Half::Idle;
                        let s = dv.s.take().unwrap();
                        match s.answer_clear() {
                            Clear::Kept(k) => { dv.s = Some(k); told[f].push(Said::Kept); }
                            Clear::Unsaved(k) => { dv.s = Some(k); if next(2) == 0 { m11_store(dv, &mut proofs[e], &mut keys)?; } }
                            Clear::Dropped => { dv.stored = None; dv.ever_dropped = true; dv.outbox.clear(); dv.key = None; told[f].push(Said::Dropped); }
                        }
                    }
                    Said::Kept => { if let Some(s) = dv.s.as_mut() { if s.frozen() { dv.half = Half::Idle; s.heard_kept(); } } }
                    Said::Dropped => { if dv.s.as_ref().map_or(false, |s| s.frozen()) { dv.half = Half::Idle; let s = dv.s.take().unwrap(); match s.heard_dropped() { Some(s) => dv.s = Some(s), None => { dv.stored = None; dv.ever_dropped = true; dv.outbox.clear(); dv.key = None; } } } }
                }
                check(&d)?; continue;
            }
            let dv = &mut d[e];
            if dv.s.is_none() { continue; }
            if pick >= 94 { m11_store(dv, &mut proofs[e], &mut keys)?; continue; }
            if pick >= 90 {
                dv.half = Half::Idle; dv.outbox.clear(); dv.key = None;
                dv.s = Some(Secret::load(dv.stored.as_ref().unwrap()).unwrap()); continue;
            }
            let s = dv.s.as_mut().unwrap();
            match std::mem::replace(&mut dv.half, Half::Idle) {
                Half::Idle if pick < 14 && mode != 0 => {
                    if !s.frozen() { let _ = s.freeze(); }
                    else if dv.stored.as_ref() == Some(&peek(s)) { told[f].push(Said::Frozen); }
                }
                Half::Idle if pick < 40 => {
                    let round = s.holds_round() && next(2) == 0;
                    let fr = fresh();
                    let ok = if round { s.offer_round(&fr).is_ok() } else { s.offer(&fr).is_ok() };
                    if ok { offers[e].push((round, fr)); dv.half = Half::Offered { round, fresh: fr }; }
                }
                Half::Idle if pick < 70 && !offers[f].is_empty() => {
                    let n = offers[f].len() as u64;
                    let (mut round, theirs) = offers[f][if next(3) != 0 { n - 1 } else { next(n) } as usize];
                    if next(20) == 0 { round = !round; }
                    let mine = fresh();
                    let r = if round { s.answer_round(&theirs, &mine, b"t") } else { s.answer(&theirs, &mine, X, b"t") };
                    if let Ok((att, proof)) = r { let k = keep(&att); drop(att); replies[e].push((theirs, mine)); proofs[e].push(proof); dv.half = Half::Open(k); }
                }
                Half::Idle if pick < 86 => {
                    if next(3) != 0 {
                        let k = dv.next_round; let v = if next(10) == 0 { bytes(200u8.wrapping_add(k)) } else { bytes(100 + k) };
                        if s.hold_round(v).is_ok() { dv.next_round += 1; }
                    } else { let _ = s.void_round(); }
                }
                Half::Idle => {}
                Half::Offered { round, fresh: mine } if pick < 70 => {
                    let fits: Vec<[u8; 16]> = replies[f].iter().filter(|r| r.0 == mine).map(|r| r.1).collect();
                    let theirs = if !fits.is_empty() && next(8) != 0 { fits[next(fits.len() as u64) as usize] }
                        else if !replies[f].is_empty() && next(4) == 0 { replies[f][next(replies[f].len() as u64) as usize].1 }
                        else { dv.half = Half::Offered { round, fresh: mine }; continue };
                    let (att, proof) = if round { s.offer_round(&mine).unwrap().open_round(&theirs, b"t").unwrap() } else { s.offer(&mine).unwrap().open(&theirs, X, b"t").unwrap() };
                    let k = keep(&att); drop(att);
                    proofs[e].push(proof);
                    dv.half = Half::Open(k);
                }
                Half::Offered { .. } if pick >= 80 => {}
                kept @ Half::Offered { .. } => dv.half = kept,
                Half::Open(k) if k.confirmed && pick < 60 => {
                    let t = k.transcript.clone();
                    if let Some(key) = again(s, &k).finish().unwrap() { dv.key = Some((t, key)); }
                }
                Half::Open(k) if pick < 82 => {
                    let p = match next(10) {
                        0 => { let mut junk = [0u8; 32]; for x in junk.iter_mut() { *x = next(256) as u8; } junk }
                        1 if !proofs[e].is_empty() => proofs[e][next(proofs[e].len() as u64) as usize],
                        _ if !proofs[f].is_empty() => { let n = proofs[f].len() as u64; proofs[f][if next(4) != 0 { n - 1 - next(n.min(3)) } else { next(n) } as usize] }
                        _ => { dv.half = Half::Open(k); continue }
                    };
                    let before = (s.value, s.round, s.proven, s.settled);
                    let mut att = again(s, &k);
                    let out = att.accept(&p);
                    let k = keep(&att); drop(att);
                    match out { Ok(Some(moved)) => dv.outbox.push(moved), _ => if before != (s.value, s.round, s.proven, s.settled) { return Err("moved without a match".into()); } }
                    dv.half = Half::Open(k);
                }
                Half::Open(_) if pick >= 86 => {}
                kept => dv.half = kept,
            }
            check(&d)?;
        }
        for e in 0..2 { d[e].half = Half::Idle; let (lo, hi) = proofs.split_at_mut(1); let pr = if e == 0 { &mut lo[0] } else { &mut hi[0] }; m11_store(&mut d[e], pr, &mut keys)?; }
        if mode != 0 {
            let mut heard = [0usize; 2];
            for _ in 0..8 {
                for e in 0..2 { if let Some(s) = d[e].s.as_mut() { if s.freeze().is_ok() { d[e].stored = Some(s.save()); } if s.frozen() { told[1 - e].push(Said::Frozen); } } }
                for e in 0..2 {
                    while heard[e] < told[e].len() {
                        let said = told[e][heard[e]]; heard[e] += 1; let f = 1 - e; let dv = &mut d[e];
                        match (said, dv.s.take()) {
                            (Said::Frozen, None) => told[f].push(Said::Dropped),
                            (Said::Frozen, Some(s)) => match s.answer_clear() {
                                Clear::Kept(k) => { dv.s = Some(k); told[f].push(Said::Kept); }
                                Clear::Unsaved(k) => { dv.stored = Some(k.save()); dv.s = Some(k); heard[e] -= 1; }
                                Clear::Dropped => { dv.stored = None; dv.ever_dropped = true; told[f].push(Said::Dropped); }
                            },
                            (Said::Kept, Some(mut s)) => { s.heard_kept(); dv.stored = Some(s.save()); dv.s = Some(s); }
                            (Said::Dropped, Some(s)) => match s.heard_dropped() { Some(s) => dv.s = Some(s), None => { dv.stored = None; dv.ever_dropped = true; } },
                            (_, None) => {}
                        }
                        check(&d)?;
                    }
                }
                if d.iter().all(|x| x.s.as_ref().map_or(true, |s| !s.frozen())) { break; }
            }
            if d.iter().any(|x| x.s.as_ref().map_or(false, |s| s.frozen())) { return Err("still frozen".into()); }
        }
        match (d[0].s.take(), d[1].s.take()) {
            (None, None) => Ok(2),
            (Some(a), Some(b)) => {
                for swap in [false, true] {
                    let (mut ca, mut cb) = (Secret::load(&a.save()).unwrap(), Secret::load(&b.save()).unwrap());
                    let (ka, kb) = if swap { run(&mut cb, &mut ca, false, X, b"clean", NONE) } else { run(&mut ca, &mut cb, false, X, b"clean", NONE) };
                    if !(matches!(ka, Some(Some(_))) && ka == kb && ca.value == cb.value) { return Err(format!("parted: proven {} {}", a.proven(), b.proven())); }
                }
                Ok(1)
            }
            _ => Err("one kept, one dropped".into()),
        }
    }

    #[test]
    fn m11_random() {
        let n: u64 = std::env::var("M11").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
        let mut fails = vec![]; let mut tally = [[0u64; 3]; 3];
        for seed in 0..n { for mode in 0..3u8 { for ko in [false, true] {
            match m11_history(seed, 300, mode, ko) { Ok(c) => tally[mode as usize][c as usize] += 1, Err(r) => fails.push((seed, mode, ko, r)) }
        } } }
        eprintln!("tally {:?}", tally);
        for f in fails.iter().take(20) { eprintln!("FAIL {:?}", f); }
        assert!(fails.is_empty(), "{} failures", fails.len());
    }

    /// blind11 G: a caller that keeps a half as bytes across `freeze` (the page asks it to give
    /// up its half before answering a clear, but says nothing of the half it holds when it
    /// freezes) finishes that half while frozen: the state is proven AND frozen, a shape `load`
    /// refuses, so the next stop loses the secret.
    #[test]
    fn m11_a_half_kept_across_freeze_finishes_into_a_state_load_refuses() {
        let v = round_value(&bytes(70), b"ctx");
        let (mut x, mut y) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
        store(&x); store(&y);
        let fy: &[u8] = b"y offers, fresh."; let fx: &[u8] = b"x answers fresh.";
        let (kx, _px) = { let (a, p) = x.answer(fy, fx, X, b"t").unwrap(); (keep(&a), p) };
        let py = { let (_a, p) = y.offer(fy).unwrap().open(fx, X, b"t").unwrap(); p };
        x.freeze().unwrap();
        let frozen_state = x.save();                       // stored, then "frozen" is said
        assert!(Secret::load(&frozen_state).unwrap().frozen());
        let mut ax = again(&mut x, &kx);
        assert_eq!(ax.accept(&py), Ok(None));
        assert!(ax.finish().unwrap().is_some());
        assert!(x.proven() && x.frozen());
        assert_eq!(Secret::load(&x.save()).err(), Some(Refusal::Malformed));
    }
