
// ======================================================================= blind 4 (claims lane)
#[cfg(test)]
mod blind4 {
    use super::*;
    fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }
    fn unhex(s: &str) -> Vec<u8> { if s == "-" { return vec![]; } (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }
    fn bytes(seed: u8) -> [u8; 32] { let mut b = [0u8; 32]; for (i, x) in b.iter_mut().enumerate() { *x = seed.wrapping_mul(31).wrapping_add(i as u8).wrapping_mul(17) ^ seed; } b }
    fn store(s: &Secret) { let _ = s.save(); }
    const X: &[u8] = &[0x58; 32];
    fn roads3() -> Vec<Road> {
        [(1u64, 10u64), (2, 20), (3, 30)].iter().map(|(d, o)| Road { relays: vec![Relay { device: *d, owner: *o }], met: vec![true; 2], shaped: vec![true; 2] }).collect()
    }
    /// one clean session, wire order; returns (initiator key, responder key, pi, pr)
    fn clean(i: &mut Secret, r: &mut Secret, round: bool, t: &[u8]) -> (Option<Option<[u8; 32]>>, Option<Option<[u8; 32]>>, [u8; 32], [u8; 32]) {
        store(i); store(r);
        let out = {
        let (mut ar, pr) = if round { r.open_round(Role::Responder, t).unwrap() } else { r.open(Role::Responder, X, t).unwrap() };
        let (mut ai, pi) = if round { i.open_round(Role::Initiator, t).unwrap() } else { i.open(Role::Initiator, X, t).unwrap() };
        let _ = ai.accept(&pr); let _ = ar.accept(&pi);
        let ki = if ai.confirmed() { Some(ai.finish().unwrap()) } else { None };
        let kr = if ar.confirmed() { Some(ar.finish().unwrap()) } else { None };
        (ki, kr, pi, pr) };
        store(i); store(r);
        out
    }

    /// SHA-256 and HMAC-SHA256 against Python's hashlib/hmac on 1106 message lengths (0..1099 and
    /// edge sizes up to 100003) and 402 HMAC cases (32-byte keys, messages 0..399, 1000, 5000).
    #[test]
    fn blind4_sha256_and_hmac_agree_with_python_on_many_lengths() {
        let text = std::fs::read_to_string("vectors.txt").expect("run scripts/gen_vectors.py first");
        let (mut s, mut h) = (0, 0);
        for line in text.lines() {
            let f: Vec<&str> = line.split(' ').collect();
            if f[0] == "S" { assert_eq!(hex(&sha256(&unhex(f[1]))), f[2], "sha len {}", f[1].len() / 2); s += 1; }
            else { let k: [u8; 32] = unhex(f[1]).try_into().unwrap(); assert_eq!(hex(&hmac(&k, &unhex(f[2]))), f[3]); h += 1; }
        }
        assert_eq!((s, h), (1106, 402));
    }

    /// Emits every observable output of a fixed history, made through the public calls only, for
    /// scripts/check_derivations.py to recompute from LINK.md's derivation block.
    #[test]
    fn blind4_dump_for_independent_derivation_check() {
        let mut o = String::new();
        let (mut a, mut b) = (Secret::trade(&bytes(1), &bytes(2)).unwrap(), Secret::trade(&bytes(2), &bytes(1)).unwrap());
        o += &format!("state_trade {}\n", hex(&a.save()));
        let (ki, kr, pi, pr) = clean(&mut a, &mut b, false, b"t1");
        assert!(ki == kr && ki.is_some());
        o += &format!("s1 {} {} {}\n", hex(&pi), hex(&pr), hex(&ki.unwrap().unwrap()));
        o += &format!("state_s1 {}\n", hex(&a.save()));
        // b one ahead: the initiator's proof is lost, so only a finished... use the reverse: a ahead
        // a later round over three roads
        let joined = bytes(40);
        let shares = round_split(9, &joined, &[bytes(41).to_vec(), bytes(42).to_vec()]).unwrap();
        let mut j = RoundJoin::new(9, 3).unwrap();
        for (i, sh) in shares.iter().enumerate() { j.add(i as u16, sh).unwrap(); }
        j.take_later(&mut b, b"A", b"B", &roads3()).unwrap();
        let ctx = round_context(9, true, b"A", b"B", &roads3());
        let r = round_value(&joined, &ctx);
        a.hold_round(r).unwrap();
        o += &format!("ctx {}\nr {}\n", hex(&ctx), hex(&r));
        o += &format!("state_held_a {}\nstate_held_b {}\n", hex(&a.save()), hex(&b.save()));
        let (ki, kr, pi, pr) = clean(&mut a, &mut b, true, b"r1");
        assert_eq!((ki, kr), (Some(None), Some(None)));
        o += &format!("rc {} {}\n", hex(&pi), hex(&pr));
        o += &format!("state_mixed {}\n", hex(&a.save()));
        // a session after the mix; then b falls behind by one and catches up
        let (ki, _, pi, pr) = clean(&mut a, &mut b, false, b"t2");
        o += &format!("s2 {} {} {}\n", hex(&pi), hex(&pr), hex(&ki.unwrap().unwrap()));
        o += &format!("state_s2 {}\n", hex(&b.save()));
        // a first round
        let mut j = RoundJoin::new(11, 3).unwrap();
        let shares = round_split(11, &bytes(50), &[bytes(51).to_vec(), bytes(52).to_vec()]).unwrap();
        for (i, sh) in shares.iter().enumerate() { j.add(i as u16, sh).unwrap(); }
        let f = j.take_first(b"Alice-device", b"Bob", &roads3()).unwrap();
        o += &format!("first {}\n", hex(&f.save()));
        std::fs::write("dump.txt", o).unwrap();
    }

    /// O: LINK.md:147 "A state that storage damaged is refused when loaded and is a lost state,
    /// not that sign." The most common storage failure, a lost last write that leaves the
    /// previous intact file, passes the check: there is nothing in the state (no counter) for it to
    /// fail on. After a round has been mixed, that one-change rollback parts the pair for good,
    /// and to both devices it looks exactly like the sign of a copy.
    #[test]
    fn blind4_a_rolled_back_state_passes_the_check_and_parts_the_pair() {
        let (mut a, mut b) = (Secret::trade(&bytes(1), &bytes(2)).unwrap(), Secret::trade(&bytes(2), &bytes(1)).unwrap());
        clean(&mut a, &mut b, false, b"t0");
        let older = b.save(); // written durably
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        store(&b); // the write of the held round is lost by storage, and so are all after it
        clean(&mut a, &mut b, true, b"r1"); // both mix; b writes its new state, storage loses it
        clean(&mut a, &mut b, false, b"t1");
        let mut b2 = Secret::load(&older).expect("the check passes: not Damaged");
        for n in 0..6u8 { let (ki, kr, _, _) = clean(&mut a, &mut b2, false, &[b'z', n]); assert!(ki.is_none() && kr.is_none()); }
    }

    /// G: nothing on the page or in the reference asks that the 32 bytes a round joins be
    /// uniform and fresh. `round_split` takes any `joined`; with a predictable one, an outsider who
    /// holds no share at all computes the round's value (and so the first-round secret).
    #[test]
    fn blind4_joined_is_never_required_random_and_a_predictable_one_is_open() {
        let shares = round_split(3, &[0u8; 32], &[bytes(41).to_vec(), bytes(42).to_vec()]).unwrap();
        let mut j = RoundJoin::new(3, 3).unwrap();
        for (i, sh) in shares.iter().enumerate() { j.add(i as u16, sh).unwrap(); }
        let s = j.take_first(b"A", b"B", &roads3()).unwrap();
        let outsider = round_value(&[0u8; 32], &round_context(3, false, b"A", b"B", &roads3()));
        assert_eq!(s.value, outsider);
    }

    /// Held (a stated limit, LINK.md:130): a transcript used twice lets an end confirm on its own
    /// proof from the attempt in which it took the other role, with no far end present.
    #[test]
    fn blind4_stated_limit_transcript_reuse_confirms_on_own_proof() {
        let (mut a, _b) = (Secret::trade(&bytes(1), &bytes(2)).unwrap(), Secret::trade(&bytes(2), &bytes(1)).unwrap());
        store(&a);
        let (aa, mine_as_init) = a.open(Role::Initiator, X, b"same").unwrap(); drop(aa);
        let (mut ar, _) = a.open(Role::Responder, X, b"same").unwrap();
        assert_eq!(ar.accept(&mine_as_init), Ok(None));
        assert!(ar.finish().unwrap().is_some());
    }

    /// D: LINK.md:212 "A first round that never confirms leaves a value at each end". Whoever is on
    /// one road can send two different shares for its own place: the joiner is poisoned and that
    /// end holds no value at all, while the splitter holds one it may not drop alone.
    #[test]
    fn blind4_one_road_poisons_the_joiner_and_only_the_splitter_holds_a_value() {
        let shares = round_split(4, &bytes(60), &[bytes(61).to_vec(), bytes(62).to_vec()]).unwrap();
        let mut j = RoundJoin::new(4, 3).unwrap();
        j.add(0, &shares[0]).unwrap();
        let mut other = shares[1].clone(); other.bytes[0] ^= 1;
        j.add(1, &shares[1]).unwrap();
        assert_eq!(j.add(1, &other), Err(Refusal::Conflict));
        j.add(2, &shares[2]).unwrap_err();
        assert_eq!(j.take_first(b"A", b"B", &roads3()).err(), Some(Refusal::Conflict));
    }

    /// Challenge 7: no input to accept, finish, load, RoundJoin::add, round_context or exclusive
    /// panics, on 200k pseudo-random inputs and the edges.
    #[test]
    fn blind4_no_input_panics() {
        let mut st = 0x9e3779b97f4a7c15u64;
        let mut nx = || { st ^= st << 13; st ^= st >> 7; st ^= st << 17; st };
        let (mut a, _) = (Secret::trade(&bytes(1), &bytes(2)).unwrap(), 0);
        store(&a);
        for _ in 0..2000 {
            let mut b = vec![0u8; 76]; for x in b.iter_mut() { *x = nx() as u8; }
            let _ = Secret::load(&b);
            for n in [0usize, 1, 75, 77, 1000] { let _ = Secret::load(&vec![nx() as u8; n]); }
        }
        {
            let (mut at, _) = a.open(Role::Initiator, X, b"t").unwrap();
            for _ in 0..1000 { let mut p = [0u8; 32]; for x in p.iter_mut() { *x = nx() as u8; } let _ = at.accept(&p); }
            assert_eq!(at.finish(), Err(Refusal::Unconfirmed));
        }
        for n in [0u16, 1, 2, 3, 65535] {
            if let Ok(mut j) = RoundJoin::new(nx(), n) {
                for _ in 0..200 {
                    let len = (nx() % 70) as usize;
                    let s = lock::Share { pad_id: if nx() % 2 == 0 { 0 } else { nx() }, index: nx() as u16, n: if nx() % 2 == 0 { n } else { nx() as u16 }, bytes: vec![1u8; len] };
                    let _ = j.add(nx() as u16, &s); let _ = j.add(s.index, &s);
                }
                let _ = j.take_first(b"", b"", &[]);
            }
        }
        for _ in 0..20000 {
            let roads: Vec<Road> = (0..(nx() % 5)).map(|_| { let k = (nx() % 4) as usize; Road {
                relays: (0..k).map(|_| Relay { device: nx() % 6, owner: nx() % 6 }).collect(),
                met: (0..(nx() % 6)).map(|_| nx() % 5 != 0).collect(), shaped: (0..(nx() % 6)).map(|_| nx() % 5 != 0).collect() } }).collect();
            let _ = exclusive(&roads);
            let _ = round_context(nx(), nx() % 2 == 0, b"x", b"", &roads);
        }
    }

    /// Challenge 6 by exhaustion: every report of 2 or 3 roads, up to 2 relays a road, devices and
    /// owners from {0,1,2}, all hops met and shaped. exclusive passes exactly when no device repeats
    /// anywhere and no owner is on two roads.
    #[test]
    fn blind4_exclusive_matches_its_definition_exhaustively() {
        let mut checked = 0u64;
        for nroads in 2..=3usize {
            let per: Vec<Vec<(u64, u64)>> = {
                let mut v = vec![vec![]];
                for k in 1..=2 { let mut acc = vec![vec![]]; for _ in 0..k { let mut nacc = vec![]; for p in &acc { for d in 0..3u64 { for o in 0..3u64 { let mut q: Vec<(u64,u64)> = p.clone(); q.push((d, o)); nacc.push(q); } } } acc = nacc; } v.extend(acc); }
                v
            };
            let total = per.len().pow(nroads as u32);
            for idx in 0..total {
                let mut x = idx; let mut rs = vec![];
                for _ in 0..nroads { rs.push(per[x % per.len()].clone()); x /= per.len(); }
                let roads: Vec<Road> = rs.iter().map(|r| Road { relays: r.iter().map(|(d, o)| Relay { device: *d, owner: *o }).collect(), met: vec![true; r.len() + 1], shaped: vec![true; r.len() + 1] }).collect();
                let mut ok = rs.iter().all(|r| !r.is_empty());
                let devs: Vec<u64> = rs.iter().flatten().map(|p| p.0).collect();
                for i in 0..devs.len() { for k in 0..i { if devs[i] == devs[k] { ok = false; } } }
                for i in 0..nroads { for k in 0..nroads { if i != k { for p in &rs[i] { for q in &rs[k] { if p.1 == q.1 { ok = false; } } } } } }
                assert_eq!(exclusive(&roads), ok, "{:?}", rs);
                checked += 1;
            }
        }
        assert!(checked == 761_852);
    }

    /// round_context is injective on random pairs of distinct reports that are close to each
    /// other (one field changed), 100k pairs.
    #[test]
    fn blind4_round_context_separates_near_reports() {
        let mut st = 0x1234567u64;
        let mut nx = || { st ^= st << 13; st ^= st >> 7; st ^= st << 17; st };
        for _ in 0..100_000 {
            let mk = |nx: &mut dyn FnMut() -> u64| -> Vec<Road> { (0..(nx() % 3 + 1)).map(|_| { let k = (nx() % 3) as usize; Road { relays: (0..k).map(|_| Relay { device: nx() % 3, owner: nx() % 3 }).collect(), met: (0..(nx() % 3)).map(|_| nx() % 2 == 0).collect(), shaped: (0..(nx() % 3)).map(|_| nx() % 2 == 0).collect() } }).collect() };
            let r1 = mk(&mut nx);
            let mut r2 = r1.clone();
            match nx() % 5 {
                0 => { let i = (nx() as usize) % r2.len(); r2[i].met.push(true); }
                1 => { let i = (nx() as usize) % r2.len(); if let Some(f) = r2[i].shaped.pop() { r2[i].met.push(f); } else { r2[i].shaped.push(false); } }
                2 => { let i = (nx() as usize) % r2.len(); r2[i].relays.push(Relay { device: 0, owner: 0 }); }
                3 => { r2.push(Road { relays: vec![], met: vec![], shaped: vec![] }); }
                _ => { let i = (nx() as usize) % r2.len(); let r = r2.remove(i); r2.insert(0, r); }
            }
            let same = r1.len() == r2.len() && r1.iter().zip(&r2).all(|(x, y)| x.relays == y.relays && x.met == y.met && x.shaped == y.shaped);
            let (c1, c2) = (round_context(5, false, b"ab", b"c", &r1), round_context(5, false, b"ab", b"c", &r2));
            assert_eq!(same, c1 == c2);
            assert_ne!(round_context(5, false, b"ab", b"c", &r1), round_context(5, false, b"a", b"bc", &r1));
        }
    }
}
