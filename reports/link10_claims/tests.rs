// The tenth read's claims reader: the lines it added to its copy of cirislink.rs (version 11,
// history/cirislink_v11.rs): the first block after line 2317 of that file, inside 'mod tests',
// and the second, a module of its own, after line 2546.
// ---- block 1
    #[test]
    fn blind10_frozen_refusals_and_flags() {
        // a first round's value holding a later round, then frozen
        let mut a = Secret::from_round(bytes(40)).unwrap();
        a.hold_round(bytes(5)).unwrap(); store(&a);
        a.freeze().unwrap();
        assert_eq!(a.offer(FI).err(), Some(Refusal::Frozen));
        assert_eq!(a.offer_round(FI).err(), Some(Refusal::Frozen));
        assert_eq!(a.answer(FI, FR, X, b"t").err(), Some(Refusal::Frozen));
        assert_eq!(a.answer_round(FI, FR, b"t").err(), Some(Refusal::Frozen));
        // void_round is not refused for being frozen (the mark refuses it here)
        assert_eq!(a.void_round(), Err(Refusal::Pending));
        // a frozen state holding a round loads
        let l = Secret::load(&a.save()).unwrap(); assert!(l.frozen() && l.holds_round());
        // take_later on a frozen secret with no round
        let mut b = Secret::from_round(bytes(41)).unwrap(); b.freeze().unwrap();
        let shares = round_split(8, &bytes(42), &[bytes(43).to_vec(), bytes(44).to_vec()]).unwrap();
        let mut j = RoundJoin::new(8, 3).unwrap();
        for (i, s) in shares.iter().enumerate() { j.add(i as u16, s).unwrap(); }
        assert_eq!(j.take_later(&mut b, b"A", b"B", &three_roads()), Err(Refusal::Frozen));
        assert_eq!(b.hold_round(bytes(6)), Err(Refusal::Frozen));
        // the joiner was not used up
        assert!(j.take_first(b"A", b"B", &three_roads()).is_ok());
    }

    /// Blind read 10, claims C1. The round's confirmation "inside a session": its proofs are made
    /// from the value, the round's value, both fresh strings and the session's EXCHANGE TRANSCRIPT.
    /// The session's exchange output `x` is in none of them. The exchange transcript is a hash of
    /// what crossed the wire, so a copier of B's secret that is on every road of the round and
    /// reads the wire holds every input of B's proof. With the round's frames readable and
    /// writable by it, A confirms the round in B's name, mixes it, and A and B never confirm
    /// again. What stops this is only that the frames travel sealed under the session's keys:
    /// the session's cipher, not the transcript and not any HMAC assumption.
    #[test]
    fn blind10_a_wire_reading_copier_confirms_a_round_inside_a_session_unless_its_frames_are_sealed() {
        let (mut a, mut b) = proven_pair();
        // A and B run a real session S. Its exchange transcript is computed from public bytes.
        let t_s: &[u8] = b"hash(A's offer || reply data || name A || name B)";
        let (ka, kb) = run(&mut a, &mut b, false, X, t_s, NONE);
        assert!(matches!(ka, Some(Some(_))) && ka == kb);
        // the copier holds B's secret as it stands (a copy taken now, or an older one stepped on)
        let b_copy = b.save();
        // the copier is on every road of a later round "split by B"; A takes it
        let roads = three_roads();
        let joined = [0x77u8; 32];
        let shares = round_split(9, &joined, &[[0x11u8; 32].to_vec(), [0x22u8; 32].to_vec()]).unwrap();
        let mut j = RoundJoin::new(9, 3).unwrap();
        for (i, sh) in shares.iter().enumerate() { j.add(i as u16, sh).unwrap(); }
        j.take_later(&mut a, b"B", b"A", &roads).unwrap(); store(&a);
        let r = round_value(&joined, &round_context(9, true, b"B", b"A", &roads));
        let mut c = Secret::load(&b_copy).unwrap();
        c.hold_round(r).unwrap(); store(&c);
        // inside S, A offers the round with random fresh bytes; the copier reads them and t_s off
        // the wire and answers in B's name with the SAME transcript A gives
        let fi: &[u8] = b"A round fresh, drawn at random..";
        let fr: &[u8] = b"copier's own fresh bytes........";
        let (mut hc, pc) = c.answer_round(fi, fr, t_s).unwrap();
        let (mut ha, pa) = a.offer_round(fi).unwrap().open_round(fr, t_s).unwrap();
        assert_eq!(ha.accept(&pc), Ok(None));                    // A takes the copier's proof
        assert_eq!(hc.accept(&pa), Ok(None));
        assert_eq!(ha.finish(), Ok(None)); store(&a);
        assert!(!a.holds_round() && !b.holds_round());
        for i in 0..6u8 {
            assert_eq!(run(&mut a, &mut b, false, X, &[b's', i], NONE), (None, None));
            assert_eq!(run(&mut b, &mut a, false, X, &[b'u', i], NONE), (None, None));
        }
    }

    #[test]
    fn range_staggered() {
        let from: u64 = std::env::var("LINK_FROM").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
        let to: u64 = std::env::var("LINK_TO").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
        let reuse = std::env::var("LINK_REUSE").is_ok();
        let mut parted = 0u64;
        for seed in from..to { if !staggered_history(seed, 200, reuse) { parted += 1; eprintln!("PARTED seed {seed} reuse {reuse}"); } }
        eprintln!("RANGE {from}..{to} reuse {reuse}: parted {parted}");
    }

// ---- block 2
    }
}

#[cfg(test)]
mod dump {
    use super::*;
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 { self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15); let mut z = self.0; z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9); z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb); z ^ (z >> 31) }
        fn rb(&mut self, lo: usize, hi: usize) -> Vec<u8> { let n = self.range(lo, hi); self.bytes(n) }
        fn bytes(&mut self, n: usize) -> Vec<u8> { (0..n).map(|_| self.next() as u8).collect() }
        fn b32(&mut self) -> [u8; 32] { let mut b = [0u8; 32]; for x in b.iter_mut() { *x = self.next() as u8; } b }
        fn range(&mut self, lo: usize, hi: usize) -> usize { lo + (self.next() as usize) % (hi - lo + 1) }
    }
    fn h(b: &[u8]) -> String { if b.is_empty() { "-".into() } else { b.iter().map(|x| format!("{:02x}", x)).collect() } }
    fn sec(v: [u8; 32], r: Option<[u8; 32]>) -> Secret { Secret { value: v, round: r, round_clear: false, proven: true, settled: true, strong: true, frozen: false, saved: std::cell::Cell::new(true) } }

    #[test]
    fn dump_vectors() {
        let n: usize = std::env::var("LINK_DUMP_N").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
        let path = std::env::var("LINK_DUMP").unwrap_or("/dev/null".into());
        let mut out = String::new();
        let mut g = Rng(0x1234_5678);
        for _ in 0..n {
            let v = g.b32(); let r = g.b32();
            let x = g.rb(32, 90); let fi = g.rb(16, 70); let fr = g.rb(16, 70); let rest = g.rb(0, 140);
            let t = whole_transcript(&fi, &fr, &rest);
            let m0 = mid(&v, KIND_SESSION, &x); let p = prk(&m0, &t);
            out += &format!("D {} {} {} {} {} {} {} {} {} {} {} {} {} {} {} {}\n", h(&v), h(&x), h(&fi), h(&fr), h(&rest), h(&r), h(&step(&v)), h(&kx(&v, 0)), h(&kx(&v, 1)), h(&m0), h(&mid(&v, 1, &r)), h(&p), h(&mixed(&v, &r)), h(&hmac(&p, &[T_KEY])), h(&proof_of(&p, Role::Initiator)), h(&proof_of(&p, Role::Responder)));
            // a whole session through the public calls
            let (mut a, mut b) = (Secret::trade(&v, &[0u8; 32]).unwrap(), Secret::trade(&v, &[0u8; 32]).unwrap());
            a.save(); b.save();
            let (mut ab, pr) = b.answer(&fi, &fr, &x, &rest).unwrap();
            let (mut aa, pi) = a.offer(&fi).unwrap().open(&fr, &x, &rest).unwrap();
            assert_eq!(aa.accept(&pr), Ok(None)); assert_eq!(ab.accept(&pi), Ok(None));
            let (ka, kb) = (aa.finish().unwrap().unwrap(), ab.finish().unwrap().unwrap()); assert_eq!(ka, kb);
            out += &format!("S {} {} {} {} {} {} {} {} {}\n", h(&v), h(&x), h(&fi), h(&fr), h(&rest), h(&pr), h(&pi), h(&ka), h(&a.value));
            // a round's confirmation through the public calls
            let (mut a, mut b) = (sec(v, Some(r)), sec(v, Some(r)));
            let (mut ab, pr) = b.answer_round(&fi, &fr, &rest).unwrap();
            let (mut aa, pi) = a.offer_round(&fi).unwrap().open_round(&fr, &rest).unwrap();
            assert_eq!(aa.accept(&pr), Ok(None)); assert_eq!(ab.accept(&pi), Ok(None));
            assert_eq!(aa.finish(), Ok(None)); assert_eq!(ab.finish(), Ok(None)); assert_eq!(a.value, b.value);
            out += &format!("R {} {} {} {} {} {} {} {}\n", h(&v), h(&r), h(&fi), h(&fr), h(&rest), h(&pr), h(&pi), h(&a.value));
            // contexts from structured reports, and round values
            let nroads = g.range(0, 4);
            let mut roads = Vec::new(); let mut enc = vec![nroads as u8];
            for _ in 0..nroads {
                let k = g.range(0, 3);
                let relays: Vec<Relay> = (0..k).map(|_| Relay { device: g.next(), owner: g.next() }).collect();
                let met: Vec<bool> = (0..g.range(0, 4)).map(|_| g.next() & 1 == 1).collect();
                let shaped: Vec<bool> = (0..g.range(0, 4)).map(|_| g.next() & 1 == 1).collect();
                enc.push(k as u8); for rl in &relays { enc.extend_from_slice(&rl.device.to_be_bytes()); enc.extend_from_slice(&rl.owner.to_be_bytes()); }
                enc.push(met.len() as u8); enc.extend(met.iter().map(|m| *m as u8));
                enc.push(shaped.len() as u8); enc.extend(shaped.iter().map(|m| *m as u8));
                roads.push(Road { relays, met, shaped });
            }
            let name = g.next(); let later = g.next() & 1 == 1;
            let from = g.rb(0, 12); let to = g.rb(0, 12);
            let ctx = round_context(name, later, &from, &to, &roads);
            out += &format!("X {} {} {} {} {} {}\n", h(&name.to_be_bytes()), h(&[later as u8]), h(&from), h(&to), h(&enc), h(&ctx));
            let j = g.b32();
            out += &format!("V {} {} {}\n", h(&j), h(&ctx), h(&round_value(&j, &ctx)));
            // stored states
            let fl: Vec<u8> = (0..5).map(|_| (g.next() & 1) as u8).collect();
            let held = fl[1] == 1;
            let s = Secret { value: v, round: if held { Some(r) } else { None }, round_clear: false, proven: fl[0] == 1, settled: fl[2] == 1, strong: fl[3] == 1, frozen: fl[4] == 1, saved: std::cell::Cell::new(false) };
            let st = s.save();
            out += &format!("T {} {} {} {}\n", h(&fl), h(&v), h(&if held { r } else { [0u8; 32] }), h(&st));
            // accept, at every kind of far position
            for case in 0..10 {
                let kind = if g.next() % 3 == 0 { KIND_ROUND } else { KIND_SESSION };
                let holds = kind == KIND_ROUND || g.next() & 1 == 1;
                let me_init = g.next() & 1 == 1;
                let xx: Vec<u8> = if kind == KIND_ROUND { r.to_vec() } else { x.clone() };
                // the far end's value
                let far = match case {
                    0 => v,
                    1..=4 => { let mut w = v; for _ in 0..case { w = step(&w); } w }
                    5 | 6 => { let b = g.range(0, 4); let a2 = g.range(0, 4 - b); let mut w = v; for _ in 0..b { w = step(&w); } let mut m = mixed(&w, &r); for _ in 0..a2 { m = step(&m); } m }
                    7 => { let mut w = v; for _ in 0..5 { w = step(&w); } w }
                    8 => { let mut w = v; for _ in 0..2 { w = step(&w); } let mut m = mixed(&w, &r); for _ in 0..3 { m = step(&m); } m }
                    _ => g.b32(),
                };
                let far_role = if me_init { Role::Responder } else { Role::Initiator };
                let theirs = proof_of(&prk_under(&far, kind, &xx, &t), far_role);
                let mut s = sec(v, if holds { Some(r) } else { None });
                let (outc, key, after) = {
                    let (mut att, _) = if kind == KIND_ROUND {
                        if me_init { s.offer_round(&fi).unwrap().open_round(&fr, &rest).unwrap() } else { s.answer_round(&fi, &fr, &rest).unwrap() }
                    } else if me_init { s.offer(&fi).unwrap().open(&fr, &x, &rest).unwrap() } else { s.answer(&fi, &fr, &x, &rest).unwrap() };
                    let res = att.accept(&theirs);
                    let enc = match res {
                        Err(_) => b"N".to_vec(), Ok(None) => b"O".to_vec(),
                        Ok(Some(p)) => { let mut e = b"M".to_vec(); e.extend_from_slice(&att.s.value); e.extend_from_slice(&p); e.push(if att.s.round.is_none() && holds { 1 } else { 0 }); e }
                    };
                    if att.confirmed() { let k = att.finish().unwrap(); (enc, Some(k), Some(s.value)) } else { (enc, None, None) }
                };
                let rs = if holds { h(&r) } else { "-".to_string() };
                out += &format!("A {} {} {} {} {} {} {} {} {} {}\n", h(&v), rs, h(&[kind]), h(&xx), h(&fi), h(&fr), h(&rest), h(&[if me_init { 1 } else { 2 }]), h(&theirs), h(&outc));
                if let (Some(k), Some(af)) = (key, after) {
                    out += &format!("F {} {} {} {} {} {} {} {} {} {} {}\n", h(&v), rs, h(&[kind]), h(&xx), h(&fi), h(&fr), h(&rest), h(&[if me_init { 1 } else { 2 }]), h(&theirs), h(&k.map(|k| k.to_vec()).unwrap_or_default()), h(&af));
                }
            }
        }
        std::fs::write(&path, out).unwrap();
