// Probes of single claims. Included into a copy of cirislink.rs as `mod probes`.
use super::*;

fn b(seed: u8) -> [u8; 32] { let mut x = [0u8; 32]; for (i, v) in x.iter_mut().enumerate() { *v = seed.wrapping_mul(29).wrapping_add(i as u8) ^ 0x5a; } x }
fn keep(s: &Secret) { let _ = s.save(); }
fn pair() -> (Secret, Secret) { let a = Secret::trade(&b(1), &b(2)).unwrap(); let c = Secret::trade(&b(2), &b(1)).unwrap(); keep(&a); keep(&c); (a, c) }
const X: [u8; 32] = [0x58; 32];

/// One clean handshake; returns every proof that crossed the wire.
fn clean(i: &mut Secret, r: &mut Secret, t: &[u8]) -> Vec<[u8; 32]> {
    keep(i); keep(r);
    let mut sent = vec![];
    {
        let (mut ar, mut pr) = r.open(Role::Responder, &X, t).unwrap(); sent.push(pr);
        let (mut ai, mut pi) = i.open(Role::Initiator, &X, t).unwrap();
        if let Ok(Some(p)) = ai.accept(&pr) { pi = p; }
        sent.push(pi);
        let mut again = false;
        if let Ok(Some(p)) = ar.accept(&pi) { pr = p; again = true; sent.push(pr); }
        if again || !ai.confirmed() { let _ = ai.accept(&pr); }
        assert!(ai.confirmed() && ar.confirmed());
        ai.finish().unwrap(); ar.finish().unwrap();
    }
    keep(i); keep(r);
    sent
}

/// LINK.md:193-194 "A network that only repeats what the two ends sent closes nothing."
/// Four proofs the two ends honestly sent in earlier attempts, repeated into a new attempt,
/// close it; the far end's matching proof is then refused.
#[test]
fn replayed_honest_proofs_from_earlier_attempts_close_an_attempt() {
    let (mut a, mut c) = pair();
    let mut old = vec![];
    for n in 0..2u8 { old.extend(clean(&mut a, &mut c, &[b't', n])); }
    // proofs c sent (as responder) in the two earlier attempts
    let from_c: Vec<[u8; 32]> = old.iter().step_by(2).cloned().collect();
    assert!(from_c.len() >= 2);
    let (mut ac, pc) = c.open(Role::Responder, &X, b"t-now").unwrap();
    let (mut aa, pa) = a.open(Role::Initiator, &X, b"t-now").unwrap();
    // a's own proof reflected back to it, and the proofs c and a sent before: all honest bytes
    let mut replay = vec![pa];
    replay.extend(old.iter().cloned());
    let mut n = 0;
    for p in &replay { if aa.accept(p) == Err(Refusal::Closed) { break; } n += 1; if n == MAX_TRIES as usize { break; } }
    assert_eq!(aa.accept(&pc), Err(Refusal::Closed), "the honest proof is refused after replays of what the two ends sent");
    let _ = ac.accept(&pa);
}

/// `load` accepts a state that no history makes: a round held while not settled. `hold_round`
/// refuses that state (Unsettled), so the bytes bypass the guard.
#[test]
fn load_accepts_a_round_held_while_unsettled() {
    let mut bytes = vec![3u8, 1, 1, 0];
    bytes.extend_from_slice(&b(7)); bytes.extend_from_slice(&b(8));
    let s = Secret::load(&bytes).expect("load took it");
    assert!(s.holds_round() && !s.settled);
    // the same state cannot be reached through the API: an unsettled secret refuses a round
    let mut m = Secret::from_round(b(7)).unwrap(); m.settled = false;
    assert_eq!(m.hold_round(b(8)), Err(Refusal::Unsettled));
}

/// A round can be held with the same bytes as the value itself; load and save accept it.
#[test]
fn load_and_save_accept_a_round_equal_to_the_value() {
    let mut a = Secret::from_round(b(9)).unwrap();
    a.hold_round(b(9)).unwrap();
    let s = a.save();
    assert!(Secret::load(&s).is_ok());
}

/// Fuzz `load` and attempts on what it gives: no panic.
#[test]
fn fuzz_load_and_attempts_after_load() {
    let mut x = 0x1234_5678_9abc_def1u64;
    let mut next = || { x ^= x >> 12; x ^= x << 25; x ^= x >> 27; x.wrapping_mul(0x2545F4914F6CDD1D) };
    let mut ok = 0u64;
    for i in 0..400_000u64 {
        let len = if i % 7 == 0 { (next() % 80) as usize } else { STATE };
        let mut v: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        if len == STATE && i % 2 == 0 { v[0] = 3; v[1] = (next() % 2) as u8; v[2] = (next() % 2) as u8; v[3] = (next() % 2) as u8; if v[2] == 0 { for y in v[36..].iter_mut() { *y = 0; } } }
        if let Ok(mut s) = Secret::load(&v) {
            ok += 1;
            let again = s.save(); assert_eq!(again, v, "save(load(b)) != b");
            if i % 50 == 0 {
                let t = next().to_le_bytes();
                let k = next() % 3;
                { let r = if k == 0 { s.open(Role::Initiator, &X, &t) } else if k == 1 { s.open_round(Role::Responder, &t) } else { s.open(Role::Responder, &[0u8; 31], &t) };
                if let Ok((mut at, _)) = r { for _ in 0..6 { let mut p = [0u8; 32]; for c in p.chunks_mut(8) { c.copy_from_slice(&next().to_le_bytes()); } let _ = at.accept(&p); } let _ = at.finish(); } }
                let _ = s.void_round(); let _ = s.hold_round([1u8; 32]);
            }
        }
    }
    println!("loaded {ok}");
    assert!(ok > 1000);
}

/// Fuzz RoundJoin, round_context and exclusive: no panic, and exclusive matches its own words.
#[test]
fn fuzz_roundjoin_context_exclusive() {
    let mut x = 0x0bad_cafe_f00d_1234u64;
    let mut next = || { x ^= x >> 12; x ^= x << 25; x ^= x >> 27; x.wrapping_mul(0x2545F4914F6CDD1D) };
    for _ in 0..200_000 {
        let n = (next() % 6) as u16;
        if let Ok(mut j) = RoundJoin::new(next() % 3, n) {
            for _ in 0..(next() % 10) {
                let s = lock::Share { pad_id: next() % 3, index: (next() % 8) as u16, n: (next() % 7) as u16, bytes: (0..(if next() % 5 == 0 { next() % 40 } else { 32 })).map(|_| next() as u8).collect() };
                let road = if next() % 4 == 0 { (next() % 8) as u16 } else { s.index };
                let _ = j.add(road, &s);
                if next() % 5 == 0 { let _ = j.take(b"ctx"); }
            }
        }
        // reports
        let nr = (next() % 4) as usize;
        let roads: Vec<Road> = (0..nr).map(|_| { let k = (next() % 3) as usize; Road { relays: (0..k).map(|_| Relay { device: next() % 5, owner: next() % 5 }).collect(), met: (0..(k + 1 - (next() % 4 == 0) as usize)).map(|_| next() % 6 != 0).collect(), shaped: (0..k + 1).map(|_| next() % 6 != 0).collect() } }).collect();
        let got = exclusive(&roads);
        let spec = roads.len() >= 2 && roads.iter().all(|r| !r.relays.is_empty() && r.met.len() == r.relays.len() + 1 && r.shaped.len() == r.relays.len() + 1 && r.met.iter().all(|m| *m) && r.shaped.iter().all(|s| *s)) && {
            let mut okk = true;
            for (i, ri) in roads.iter().enumerate() { for (jx, rj) in roads.iter().enumerate() { if i == jx { continue; } for a in &ri.relays { for c in &rj.relays { if a.device == c.device || a.owner == c.owner { okk = false; } } } } }
            // one device twice on one road is also refused by the code
            for r in &roads { for (p, a) in r.relays.iter().enumerate() { for c in &r.relays[p + 1..] { if a.device == c.device { okk = false; } } } }
            okk
        };
        assert_eq!(got, spec);
        let _ = round_context(next(), b"A", b"B", &roads);
    }
}

/// `take` a second time: the joiner says Conflict, the refusal that means "two different shares
/// for one place".
#[test]
fn second_take_says_conflict() {
    let shares = round_split(7, &b(40), &[b(41).to_vec()]).unwrap();
    let mut j = RoundJoin::new(7, 2).unwrap();
    for (i, s) in shares.iter().enumerate() { j.add(i as u16, s).unwrap(); }
    assert!(j.take(b"c").is_ok());
    assert_eq!(j.take(b"c").err(), Some(Refusal::Conflict));
    assert_eq!(j.add(0, &shares[0]), Err(Refusal::Conflict));
}

/// Different rounds at the two ends after one end dropped its round alone: both rounds are dead
/// until both drop and retake one; nothing in the page or the API says which round the pair is on.
#[test]
fn one_end_drops_alone_and_takes_another_round() {
    let (mut a, mut c) = pair();
    clean(&mut a, &mut c, b"p");
    a.hold_round(b(5)).unwrap(); c.hold_round(b(5)).unwrap(); keep(&a); keep(&c);
    // a session that a finishes and c does not: a's proof is lost
    {
        let (_, pc) = c.open(Role::Responder, &X, b"s1").unwrap();
        let (mut aa, _) = a.open(Role::Initiator, &X, b"s1").unwrap();
        assert_eq!(aa.accept(&pc), Ok(None));
        aa.finish().unwrap();
    }
    keep(&a);
    a.void_round().unwrap(); keep(&a);
    a.hold_round(b(6)).unwrap(); keep(&a);
    assert_eq!(c.hold_round(b(6)), Err(Refusal::RoundHeld));
    // the round's confirmation between them never confirms
    {
        let (mut ac, pc) = c.open_round(Role::Responder, b"r").unwrap();
        let (mut aa, pa) = a.open_round(Role::Initiator, b"r").unwrap();
        assert_eq!(aa.accept(&pc), Err(Refusal::Unconfirmed));
        assert!(ac.accept(&pa).is_err());
    }
    // a session still confirms both (one is one behind); afterwards both may drop
    clean(&mut a, &mut c, b"s2");
    assert_eq!(a.value, c.value);
    assert!(a.round_clear && c.round_clear);
    assert_ne!(a.round, c.round);
}

/// LINK.md:160-161 "A proof sent before its state was stored, with the state then lost, leaves
/// the two ends at most two steps apart, inside the margin of 4. It parts nothing." Repeated, it
/// parts them for good: the end that loses its state stays where it was, the far end steps each
/// time.
#[test]
fn repeated_send_before_store_parts_for_good() {
    let (mut a, mut c) = pair();
    // c falls one behind: a's proof is lost once
    {
        let (_, pc) = c.open(Role::Responder, &X, b"s0").unwrap();
        let (mut aa, _) = a.open(Role::Initiator, &X, b"s0").unwrap();
        assert_eq!(aa.accept(&pc), Ok(None)); aa.finish().unwrap();
    }
    keep(&a);
    let stored_c = c.save(); // c's stored state, which it never manages to replace
    for n in 0..SEARCH as u8 {
        let (mut ac, _) = c.open(Role::Responder, &X, &[b'v', n]).unwrap();
        let (mut aa, pa) = a.open(Role::Initiator, &X, &[b'v', n]).unwrap();
        let p = ac.accept(&pa).unwrap().expect("c is behind and moves");
        // c sends its new proof BEFORE storing, then stops: the moved state is lost
        drop(ac);
        assert_eq!(aa.accept(&p), Ok(None)); aa.finish().unwrap(); keep(&a);
        c = Secret::load(&stored_c).unwrap();
    }
    // a clean session no longer confirms
    let (mut ac, pc) = c.open(Role::Responder, &X, b"late").unwrap();
    let (mut aa, pa) = a.open(Role::Initiator, &X, b"late").unwrap();
    assert_eq!(aa.accept(&pc), Err(Refusal::Unconfirmed));
    assert_eq!(ac.accept(&pa), Err(Refusal::Unconfirmed));
}

/// LINK.md:120 "Without the first, a recorded proof for the round can be played again after one
/// end has dropped it." Without fresh bytes of its own in each transcript, an end confirms on ITS
/// OWN proof from an earlier attempt in which it took the other role, with no far end at all, and
/// mixes alone a round the far end never held: parted for good.
#[test]
fn a_reused_transcript_lets_an_end_confirm_on_its_own_earlier_proof() {
    let (mut a, mut c) = pair();
    clean(&mut a, &mut c, b"p");
    a.hold_round(b(5)).unwrap(); keep(&a); // c never takes it
    let t = b"same-bytes-twice";
    let (_, mine_as_responder) = a.open_round(Role::Responder, t).unwrap();
    {
        let (mut aa, _) = a.open_round(Role::Initiator, t).unwrap();
        assert_eq!(aa.accept(&mine_as_responder), Ok(None));
        assert_eq!(aa.finish(), Ok(None));
    }
    keep(&a);
    assert!(!a.holds_round() && !c.holds_round());
    let (mut ac, pc) = c.open(Role::Responder, &X, b"late").unwrap();
    let (mut aa, pa) = a.open(Role::Initiator, &X, b"late").unwrap();
    assert_eq!(aa.accept(&pc), Err(Refusal::Unconfirmed));
    assert_eq!(ac.accept(&pa), Err(Refusal::Unconfirmed));
}
