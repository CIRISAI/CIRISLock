
    // ================================================================ blind8 machine review
    // A driver that joins the staggered network, the clear, later rounds (same or altered),
    // first-round values (same or altered), lazy stores within what condition 6 allows, stops
    // that lose what was not stored, and the MAY-say-"kept"-keeping-the-half rule.

    static ST: [std::sync::atomic::AtomicU64; 4] = [std::sync::atomic::AtomicU64::new(0), std::sync::atomic::AtomicU64::new(0), std::sync::atomic::AtomicU64::new(0), std::sync::atomic::AtomicU64::new(0)];
    static FRZ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    struct MDev { s: Option<Secret>, half: Half, stored: Option<Vec<u8>>, held_k: Option<u64>, pend: Vec<[u8; 32]>, frozen_sent: bool }

    #[derive(Debug)]
    enum MFail { Parted(u64), DroppedProven(u64), TwoKeys(u64), Stuck(u64), OneKept(u64) }

    fn m_history(seed: u64, steps: usize, same_first: bool, lazy: bool) -> Result<bool, MFail> {
        let mut state = seed.wrapping_mul(0x9e3779b97f4a7c15) ^ 0x1234_5678_9abc_def1;
        let mut next = move |n: u64| -> u64 { state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (state >> 33) % n };
        let va = round_value(&bytes(60), b"ctx");
        let vb = if same_first { va } else { round_value(&bytes(61), b"ctx") };
        let dev = |v: [u8; 32]| { let s = Secret::from_round(v).unwrap(); let stored = s.save(); MDev { s: Some(s), half: Half::Idle, stored: Some(stored), held_k: None, pend: vec![], frozen_sent: false } };
        let mut d = [dev(va), dev(vb)];
        let mut offers: [Vec<(bool, [u8; 16])>; 2] = [Vec::new(), Vec::new()];
        let mut replies: [Vec<([u8; 16], [u8; 16])>; 2] = [Vec::new(), Vec::new()];
        let mut proofs: [Vec<[u8; 32]>; 2] = [Vec::new(), Vec::new()];
        let mut told: [Vec<Said>; 2] = [Vec::new(), Vec::new()];
        let mut keys: Vec<(Vec<u8>, [u8; 32])> = Vec::new();
        let mut drawn = 0u64;
        let mut fresh = move || { drawn += 1; let mut f = *b"fresh.. ........"; f[8..].copy_from_slice(&drawn.to_be_bytes()); f };
        let mut later_rounds = 0u64; // rounds split so far; round k has value bytes(100+k)
        // store: write what save gives; any proof withheld until now may leave
        fn store_now(dv: &mut MDev, proofs: &mut Vec<[u8; 32]>) {
            if let Some(s) = dv.s.as_ref() { dv.stored = Some(s.save()); }
            proofs.extend(dv.pend.drain(..));
        }
        fn stop(dv: &mut MDev) {
            dv.half = Half::Idle; dv.pend.clear();
            dv.s = dv.stored.as_ref().map(|b| Secret::load(b).unwrap());
            dv.held_k = None; // not tracked across a stop; only used to pick a round value
        }
        let proven_any = |dv: &MDev| dv.s.as_ref().map_or(false, |s| s.proven()) || dv.stored.as_ref().map_or(false, |b| b[1] == 1);
        for _ in 0..steps {
            let e = next(2) as usize; let f = 1 - e;
            let pick = next(100);
            // hear a message of the clear
            if pick < 8 {
                if told[e].is_empty() { continue; }
                let said = told[e][next(told[e].len() as u64) as usize];
                let dv = &mut d[e];
                match (said, dv.s.is_some()) {
                    (_, false) => { if said == Said::Frozen { told[f].push(Said::Dropped); } }
                    (Said::Frozen, true) => {
                        // MAY: stored proven, keep the half, say "kept"
                        let stored_proven = dv.stored.as_ref().map_or(false, |b| b[1] == 1 || b[4] == 1);
                        if stored_proven && next(2) == 0 { told[f].push(Said::Kept); continue; }
                        dv.half = Half::Idle;
                        let s = dv.s.take().unwrap();
                        match s.answer_clear() {
                            Clear::Kept(k) => { dv.s = Some(k); told[f].push(Said::Kept); }
                            Clear::Unsaved(k) => { dv.s = Some(k); if next(2) == 0 { store_now(dv, &mut proofs[e]); } else { stop(dv); } }
                            Clear::Dropped => { dv.stored = None; dv.pend.clear(); told[f].push(Said::Dropped); }
                        }
                    }
                    (Said::Kept, true) => {
                        let s = dv.s.as_mut().unwrap();
                        if s.frozen() { dv.half = Half::Idle; }
                        s.heard_kept();
                        if !lazy || next(2) == 0 { store_now(dv, &mut proofs[e]); }
                    }
                    (Said::Dropped, true) => {
                        if dv.s.as_ref().unwrap().frozen() {
                            dv.half = Half::Idle;
                            let s = dv.s.take().unwrap();
                            assert!(s.heard_dropped().is_none());
                            dv.stored = None; dv.pend.clear();
                        }
                    }
                }
            } else {
                let dv = &mut d[e];
                if dv.s.is_none() { continue; }
                match std::mem::replace(&mut dv.half, Half::Idle) {
                    Half::Idle if pick < 12 => {
                        if next(FRZ.load(std::sync::atomic::Ordering::Relaxed)) != 0 { continue; }
                        let s = dv.s.as_mut().unwrap();
                        if s.freeze().is_ok() { store_now(dv, &mut proofs[e]); told[f].push(Said::Frozen); }
                    }
                    Half::Idle if pick < 38 => {
                        let s = dv.s.as_mut().unwrap();
                        if s.frozen() { continue; }
                        if !s.saved.get() { store_now(dv, &mut proofs[e]); }
                        let s = dv.s.as_mut().unwrap();
                        let round = s.holds_round() && next(2) == 0;
                        let fr = fresh();
                        assert!(if round { s.offer_round(&fr).is_ok() } else { s.offer(&fr).is_ok() });
                        offers[e].push((round, fr));
                        dv.half = Half::Offered { round, fresh: fr };
                    }
                    Half::Idle if pick < 66 && !offers[f].is_empty() => {
                        let s = dv.s.as_mut().unwrap();
                        if s.frozen() { continue; }
                        let n = offers[f].len() as u64;
                        let (round, theirs) = offers[f][if next(4) != 0 { n - 1 } else { next(n) } as usize];
                        // an end answers one offer's fresh bytes once
                        if replies[e].iter().any(|r| r.0 == theirs) { continue; }
                        if round && !s.holds_round() { continue; }
                        if !s.saved.get() { store_now(dv, &mut proofs[e]); }
                        let s = dv.s.as_mut().unwrap();
                        let mine = fresh();
                        let (att, proof) = if round { s.answer_round(&theirs, &mine, b"t").unwrap() } else { s.answer(&theirs, &mine, X, b"t").unwrap() };
                        let k = keep(&att); drop(att);
                        replies[e].push((theirs, mine)); proofs[e].push(proof);
                        dv.half = Half::Open(k);
                    }
                    Half::Idle if pick < 80 => {
                        let s = dv.s.as_mut().unwrap();
                        match next(4) {
                            0 => { later_rounds += 1; }
                            1 | 2 => {
                                if later_rounds > 0 {
                                    let k = later_rounds - 1;
                                    let mut v = bytes(100u8.wrapping_add(k as u8));
                                    if next(8) == 0 { v[0] ^= 1 + e as u8; } // a share altered on one road
                                    if s.hold_round(v).is_ok() { dv.held_k = Some(k); if !lazy || next(2) == 0 { store_now(dv, &mut proofs[e]); } }
                                }
                            }
                            _ => { if s.void_round().is_ok() { dv.held_k = None; if !lazy || next(2) == 0 { store_now(dv, &mut proofs[e]); } } }
                        }
                    }
                    Half::Idle if pick < 88 => stop(dv),
                    Half::Idle => { store_now(dv, &mut proofs[e]); }
                    Half::Offered { round, fresh: mine } if pick < 66 => {
                        let fits: Vec<[u8; 16]> = replies[f].iter().filter(|r| r.0 == mine).map(|r| r.1).collect();
                        if fits.is_empty() { dv.half = Half::Offered { round, fresh: mine }; continue; }
                        let theirs = fits[next(fits.len() as u64) as usize];
                        let s = dv.s.as_mut().unwrap();
                        let (att, proof) = if round { s.offer_round(&mine).unwrap().open_round(&theirs, b"t").unwrap() } else { s.offer(&mine).unwrap().open(&theirs, X, b"t").unwrap() };
                        let k = keep(&att); drop(att);
                        proofs[e].push(proof);
                        dv.half = Half::Open(k);
                    }
                    Half::Offered { .. } if pick >= 90 => { if next(3) == 0 { stop(dv); } }
                    kept @ Half::Offered { .. } => dv.half = kept,
                    Half::Open(k) if k.confirmed && pick < 60 => {
                        let t = k.transcript.clone();
                        let s = dv.s.as_mut().unwrap();
                        let kind = k.kind; let key = again(s, &k).finish().unwrap(); ST[kind as usize].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        // the key is used only once stored; storing may be late
                        if !lazy || next(2) == 0 {
                            store_now(dv, &mut proofs[e]);
                            if let Some(key) = key {
                                if let Some((_, other)) = keys.iter().find(|(kt, _)| *kt == t) { if *other != key { return Err(MFail::TwoKeys(seed)); } }
                                keys.push((t, key));
                            }
                        }
                    }
                    Half::Open(k) if pick < 85 => {
                        let p = match next(10) {
                            0 if !proofs[e].is_empty() => proofs[e][next(proofs[e].len() as u64) as usize],
                            _ if !proofs[f].is_empty() => { let n = proofs[f].len() as u64; proofs[f][if next(3) != 0 { n - 1 - next(n.min(4)) } else { next(n) } as usize] }
                            _ => { dv.half = Half::Open(k); continue }
                        };
                        let s = dv.s.as_mut().unwrap();
                        let mut att = again(s, &k);
                        let out = att.accept(&p);
                        let k = keep(&att); drop(att);
                        if let Ok(Some(moved)) = out { ST[2].fetch_add(1, std::sync::atomic::Ordering::Relaxed); if !dv.s.as_ref().unwrap().holds_round() && k.kind==0 { ST[3].fetch_add(1, std::sync::atomic::Ordering::Relaxed); }
                            dv.pend.push(moved);
                            if !lazy || next(2) == 0 { store_now(dv, &mut proofs[e]); }
                        }
                        dv.half = Half::Open(k);
                    }
                    Half::Open(_) if pick >= 92 => { if next(2) == 0 { stop(dv); } }
                    kept => dv.half = kept,
                }
            }
            for x in 0..2 {
                if d[x].s.is_none() && proven_any(&d[1 - x]) { return Err(MFail::DroppedProven(seed)); }
            }
        }
        // the end: every device stops (losing what it did not store), then the clear runs to its end
        for dv in d.iter_mut() { stop(dv); }
        let mut heard = [0usize; 2];
        for _ in 0..8 {
            for e in 0..2 {
                if let Some(s) = d[e].s.as_mut() { if s.freeze().is_ok() { d[e].stored = Some(s.save()); told[1 - e].push(Said::Frozen); } else if s.frozen() { told[1 - e].push(Said::Frozen); } }
            }
            for e in 0..2 {
                while heard[e] < told[e].len() {
                    let said = told[e][heard[e]]; heard[e] += 1; let f = 1 - e;
                    let dv = &mut d[e];
                    match (said, dv.s.take()) {
                        (Said::Frozen, None) => told[f].push(Said::Dropped),
                        (Said::Frozen, Some(s)) => match s.answer_clear() {
                            Clear::Kept(k) => { dv.s = Some(k); told[f].push(Said::Kept); }
                            Clear::Unsaved(k) => { dv.stored = Some(k.save()); dv.s = Some(k); heard[e] -= 1; }
                            Clear::Dropped => { dv.stored = None; told[f].push(Said::Dropped); }
                        },
                        (Said::Kept, Some(mut s)) => { s.heard_kept(); dv.stored = Some(s.save()); dv.s = Some(s); }
                        (Said::Dropped, Some(s)) => match s.heard_dropped() { Some(s) => dv.s = Some(s), None => dv.stored = None },
                        (_, None) => {}
                    }
                    for x in 0..2 { if d[x].s.is_none() && proven_any(&d[1 - x]) { return Err(MFail::DroppedProven(seed)); } }
                }
            }
            if d.iter().all(|dv| dv.s.as_ref().map_or(true, |s| !s.frozen())) && heard[0] == told[0].len() && heard[1] == told[1].len() { break; }
        }
        if d.iter().any(|dv| dv.s.as_ref().map_or(false, |s| s.frozen())) { return Err(MFail::Stuck(seed)); }
        match (d[0].s.take(), d[1].s.take()) {
            (None, None) => Ok(true),
            (Some(mut a), Some(mut b)) => {
                for swap in [false, true] {
                    let (mut ca, mut cb) = (Secret::load(&a.save()).unwrap(), Secret::load(&b.save()).unwrap());
                    let (ka, kb) = if swap { run(&mut cb, &mut ca, false, X, b"clean", NONE) } else { run(&mut ca, &mut cb, false, X, b"clean", NONE) };
                    if !(matches!(ka, Some(Some(_))) && ka == kb && ca.value == cb.value) { return Err(MFail::Parted(seed)); }
                }
                let _ = (&mut a, &mut b);
                Ok(false)
            }
            _ => Err(MFail::OneKept(seed)),
        }
    }

    #[test]
    fn blind8_machine_random() {
        let n: u64 = std::env::var("M_N").ok().and_then(|v| v.parse().ok()).unwrap_or(2000);
        let mut fails = vec![];
        FRZ.store(std::env::var("M_FRZ").ok().and_then(|v| v.parse().ok()).unwrap_or(1), std::sync::atomic::Ordering::Relaxed);
        let mut dropped = 0;
        for seed in 0..n {
            for (same, lazy) in [(true, false), (true, true), (false, false), (false, true)] {
                match m_history(seed, 300, same, lazy) {
                    Ok(dr) => { if dr { dropped += 1; } }
                    Err(f) => { fails.push((same, lazy, format!("{f:?}"))); }
                }
            }
        }
        eprintln!("stats {:?}", ST.iter().map(|a| a.load(std::sync::atomic::Ordering::Relaxed)).collect::<Vec<_>>());
        eprintln!("dropped {dropped}; fails {}: {:?}", fails.len(), &fails[..fails.len().min(20)]);
        assert!(fails.is_empty());
    }
