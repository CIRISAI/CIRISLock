
// Appended to a copy of cirislink.rs by build.sh. Blind review 3, claims lane.
#[cfg(test)]
mod review {
    use super::*;
    use std::io::Write;

    fn b(seed: u8) -> [u8; 32] { let mut o = [0u8; 32]; for (i, x) in o.iter_mut().enumerate() { *x = seed.wrapping_mul(37).wrapping_add((i as u8).wrapping_mul(11)) ^ 0x5a; } o }
    fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }
    fn store(s: &Secret) { let _ = s.save(); }
    fn pair() -> (Secret, Secret) { let a = Secret::trade(&b(1), &b(2)).unwrap(); let c = Secret::trade(&b(2), &b(1)).unwrap(); store(&a); store(&c); (a, c) }
    const X: &[u8] = &[0x58; 32];

    /// Full handshake, nothing lost; both store.
    fn session(i: &mut Secret, r: &mut Secret, t: &[u8]) -> (Option<[u8; 32]>, Option<[u8; 32]>) {
        store(i); store(r);
        let (mut ar, mut pr) = r.open(Role::Responder, X, t).unwrap();
        let (mut ai, mut pi) = i.open(Role::Initiator, X, t).unwrap();
        if let Ok(Some(p)) = ai.accept(&pr) { pi = p; }
        if let Ok(Some(p)) = ar.accept(&pi) { pr = p; let _ = ai.accept(&pr); }
        let ki = if ai.confirmed() { ai.finish().unwrap() } else { drop(ai); None };
        let kr = if ar.confirmed() { ar.finish().unwrap() } else { drop(ar); None };
        store(i); store(r);
        (ki, kr)
    }

    /// Vectors for the independent Python check (check.py): SHA-256 and HMAC on many lengths,
    /// and every line of the derivation block.
    #[test]
    fn dump_vectors_for_python() {
        let mut f = std::fs::File::create("vectors.txt").unwrap();
        for len in 0..=300usize {
            let m: Vec<u8> = (0..len).map(|i| (i * 7 + len) as u8).collect();
            writeln!(f, "sha {} {}", hex(&m), hex(&sha256(&m))).unwrap();
            let k = b(len as u8);
            writeln!(f, "hmac {} {} {}", hex(&k), hex(&m), hex(&hmac(&k, &m))).unwrap();
        }
        let v = b(9); let x = b(10); let t = b"transcript-bytes"; let r = b(11);
        writeln!(f, "v {}", hex(&v)).unwrap();
        writeln!(f, "x {}", hex(&x)).unwrap();
        writeln!(f, "t {}", hex(t)).unwrap();
        writeln!(f, "r {}", hex(&r)).unwrap();
        writeln!(f, "step {}", hex(&step(&v))).unwrap();
        writeln!(f, "kx0 {}", hex(&kx(&v, KIND_SESSION))).unwrap();
        writeln!(f, "kx1 {}", hex(&kx(&v, KIND_ROUND))).unwrap();
        let p = prk_under(&v, KIND_SESSION, &x, t);
        writeln!(f, "prk {}", hex(&p)).unwrap();
        writeln!(f, "key {}", hex(&hmac(&p, &[T_KEY]))).unwrap();
        writeln!(f, "proofI {}", hex(&proof_of(&p, Role::Initiator))).unwrap();
        writeln!(f, "proofR {}", hex(&proof_of(&p, Role::Responder))).unwrap();
        writeln!(f, "mixed {}", hex(&mixed(&v, &r))).unwrap();
        writeln!(f, "rproofI {}", hex(&proof_of(&prk_under(&v, KIND_ROUND, &r, t), Role::Initiator))).unwrap();
        writeln!(f, "rv {}", hex(&round_value(&r, b"ctx"))).unwrap();
        // the reference's own session, end to end, against the formulas
        let mut a = Secret::from_round(v).unwrap(); let mut c = Secret::from_round(v).unwrap();
        store(&a); store(&c);
        let (ar, pr) = c.open(Role::Responder, &x, t).unwrap(); drop(ar);
        writeln!(f, "openR {}", hex(&pr)).unwrap();
        let (k, _) = session(&mut a, &mut c, t);
        let _ = k;
        let ctx = round_context(7, b"A", b"B", &[Road { relays: vec![Relay { device: 1, owner: 2 }], met: vec![true, false], shaped: vec![true, true] }]);
        writeln!(f, "ctx {}", hex(&ctx)).unwrap();
    }

    /// O: "A network that only repeats what the two ends sent closes nothing." (LINK.md, makes
    /// plain; cirislink.rs:179-181). The far end's honest proofs from three earlier attempts that
    /// timed out, and this end's own proof reflected, are four different proofs the two ends did
    /// send. Replayed into a fresh attempt they close it before the far end's real proof arrives.
    #[test]
    fn replaying_old_honest_proofs_closes_an_attempt() {
        let (mut a, mut c) = pair();
        session(&mut a, &mut c, b"t0");
        let mut old = Vec::new();
        for n in 0..3u8 { // three attempts the network lets time out: it records c's proofs
            let (ac, pc) = c.open(Role::Responder, X, &[b'o', n]).unwrap(); drop(ac);
            old.push(pc);
        }
        let (mut ac, pc) = c.open(Role::Responder, X, b"t-new").unwrap();
        let (mut aa, pa) = a.open(Role::Initiator, X, b"t-new").unwrap();
        assert_eq!(aa.accept(&pa), Err(Refusal::Unconfirmed)); // its own proof, reflected
        for p in &old { assert_eq!(aa.accept(p), Err(Refusal::Unconfirmed)); }
        assert_eq!(aa.accept(&pc), Err(Refusal::Closed)); // the honest, matching proof: too late
        assert!(!aa.confirmed());
        let _ = ac.accept(&pa);
    }

    /// D/F: `load` takes a flag combination no state reaches: a round held and unsettled.
    /// `hold_round` needs `settled`, and every path that unsettles clears the round.
    #[test]
    fn load_takes_a_state_no_secret_reaches() {
        let (mut a, _c) = pair();
        a.hold_round(b(5)).unwrap();
        let mut st = a.save();
        assert_eq!(&st[..4], &[3, 0, 1, 1]);
        st[3] = 0; // unsettled, round held
        let mut l = Secret::load(&st).expect("accepted");
        assert!(l.holds_round());
        assert!(l.open_round(Role::Initiator, b"r").is_ok());
    }

    /// G: a saved state carries no check. One flipped bit in storage loads without complaint
    /// and the pair never confirms again: the very sign condition 2 tells the owner to read as
    /// a copy. (The lock's state has `Damaged`; this one does not.)
    #[test]
    fn a_damaged_state_loads_and_looks_like_a_copy() {
        let (mut a, mut c) = pair();
        session(&mut a, &mut c, b"t0");
        let mut st = a.save();
        st[10] ^= 0x01;
        let mut a2 = Secret::load(&st).expect("no damage check");
        for n in 0..3u8 {
            let (ka, kc) = session(&mut a2, &mut c, &[b'd', n]);
            assert!(ka.is_none() && kc.is_none());
        }
    }

    /// G: opening a round's confirmation, which a stranger can ask for, makes a held round
    /// Pending again, so an injector who answers each settling session with a request for the
    /// round's confirmation keeps a void round from being dropped.
    #[test]
    fn a_request_for_the_rounds_confirmation_makes_it_pending_again() {
        let (mut a, mut c) = pair();
        session(&mut a, &mut c, b"t0");
        a.hold_round(b(5)).unwrap(); c.hold_round(b(6)).unwrap(); // altered on a road: void
        session(&mut a, &mut c, b"t1");
        // a stranger, holding nothing, asks a for the round's confirmation; a answers
        let (at, _p) = a.open_round(Role::Responder, b"stranger").unwrap(); drop(at);
        assert_eq!(a.void_round(), Err(Refusal::Pending));
    }

    /// D: the doc of `accept` says "up to SEARCH moves in all"; the furthest candidate on the
    /// round path is a mix and SEARCH steps, SEARCH+1 moves.
    #[test]
    fn accept_reaches_a_mix_and_four_steps() {
        let (mut a, mut c) = pair();
        session(&mut a, &mut c, b"t0");
        a.hold_round(b(5)).unwrap(); store(&a);
        let mut far = mixed(&a.value, &b(5));
        for _ in 0..SEARCH { far = step(&far); }
        let mut f = Secret::from_round(far).unwrap(); store(&f);
        let (_af, pf) = f.open(Role::Responder, X, b"t").unwrap();
        let (mut aa, _) = a.open(Role::Initiator, X, b"t").unwrap();
        assert!(matches!(aa.accept(&pf), Ok(Some(_))));
    }

    /// The context encoding is injective for every size that fits in u32: decode it back.
    #[test]
    fn round_context_decodes_back() {
        fn rd(t: &[u8], i: &mut usize, n: usize) -> Vec<u8> { let o = t[*i..*i + n].to_vec(); *i += n; o }
        fn u32_(t: &[u8], i: &mut usize) -> usize { u32::from_be_bytes(rd(t, i, 4).try_into().unwrap()) as usize }
        let mut seed = 1u64;
        let mut rnd = || { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed };
        for _ in 0..20000 {
            let id = rnd();
            let fl = (rnd() % 4) as usize; let tl = (rnd() % 4) as usize;
            let from: Vec<u8> = (0..fl).map(|_| rnd() as u8 % 3).collect();
            let to: Vec<u8> = (0..tl).map(|_| rnd() as u8 % 3).collect();
            let roads: Vec<Road> = (0..rnd() % 4).map(|_| {
                let nr = (rnd() % 3) as usize;
                Road { relays: (0..nr).map(|_| Relay { device: rnd() % 3, owner: rnd() % 3 }).collect(),
                       met: (0..rnd() % 4).map(|_| rnd() % 2 == 0).collect(), shaped: (0..rnd() % 4).map(|_| rnd() % 2 == 0).collect() }
            }).collect();
            let t = round_context(id, &from, &to, &roads);
            let mut i = 0;
            assert_eq!(rd(&t, &mut i, 18), b"ciris-link/3/round".to_vec());
            assert_eq!(u64::from_be_bytes(rd(&t, &mut i, 8).try_into().unwrap()), id);
            let n = u32_(&t, &mut i); assert_eq!(rd(&t, &mut i, n), from);
            let n = u32_(&t, &mut i); assert_eq!(rd(&t, &mut i, n), to);
            assert_eq!(u32_(&t, &mut i), roads.len());
            for road in &roads {
                let nr = u32_(&t, &mut i); assert_eq!(nr, road.relays.len());
                for r in &road.relays { assert_eq!(rd(&t, &mut i, 8), r.device.to_be_bytes().to_vec()); assert_eq!(rd(&t, &mut i, 8), r.owner.to_be_bytes().to_vec()); }
                for fl in [&road.met, &road.shaped] { let n = u32_(&t, &mut i); assert_eq!(rd(&t, &mut i, n), fl.iter().map(|x| *x as u8).collect::<Vec<u8>>()); }
            }
            assert_eq!(i, t.len());
        }
    }

    /// `exclusive` and the joiner do not depend on each other: nothing ties the number of roads
    /// in the report to the joiner's count, so a context can name two roads while the value was
    /// joined from three (or the reverse). Shown here only to record that the caller ties them.
    #[test]
    fn report_and_joiner_are_not_tied() {
        let two = vec![Road { relays: vec![Relay { device: 1, owner: 1 }], met: vec![true; 2], shaped: vec![true; 2] },
                       Road { relays: vec![Relay { device: 2, owner: 2 }], met: vec![true; 2], shaped: vec![true; 2] }];
        assert!(exclusive(&two));
        let shares = round_split(7, &b(40), &[b(41).to_vec(), b(42).to_vec()]).unwrap();
        let mut j = RoundJoin::new(7, 3).unwrap();
        for (i, s) in shares.iter().enumerate() { j.add(i as u16, s).unwrap(); }
        assert!(j.take(&round_context(7, b"A", b"B", &two)).is_ok());
    }

    /// `exclusive` is quadratic in relays; 20000 distinct relays take on the order of 10^8
    /// comparisons. Not a loop; recorded for challenge 7.
    #[test]
    fn exclusive_is_quadratic() {
        let road = |base: u64| Road { relays: (0..10000).map(|k| Relay { device: base + k, owner: base + k }).collect(), met: vec![true; 10001], shaped: vec![true; 10001] };
        let t = std::time::Instant::now();
        assert!(exclusive(&[road(0), road(1_000_000)]));
        eprintln!("exclusive over 20000 relays: {:?}", t.elapsed());
    }
}
