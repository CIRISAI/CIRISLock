
// ======================================================================= blind round 2: claims reviewer
#[cfg(test)]
mod scan {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    pub struct Scan;
    pub static ON: AtomicBool = AtomicBool::new(false);
    pub static HITS: AtomicUsize = AtomicUsize::new(0);
    pub static mut MARK: [u8; 16] = [0u8; 16];
    unsafe impl GlobalAlloc for Scan {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 { System.alloc(l) }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            if ON.load(Ordering::SeqCst) && l.size() >= 16 {
                let b = std::slice::from_raw_parts(p, l.size());
                let m = *std::ptr::addr_of!(MARK);
                if b.windows(16).any(|w| w == m) { HITS.fetch_add(1, Ordering::SeqCst); }
            }
            System.dealloc(p, l)
        }
    }
    #[global_allocator]
    static A: Scan = Scan;
    pub fn arm(m: &[u8]) { unsafe { (*std::ptr::addr_of_mut!(MARK)).copy_from_slice(&m[..16]); } HITS.store(0, Ordering::SeqCst); ON.store(true, Ordering::SeqCst); }
    pub fn disarm() -> usize { ON.store(false, Ordering::SeqCst); HITS.load(Ordering::SeqCst) }
}

#[cfg(test)]
mod claims {
    use super::*;
    fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }
    fn bytes(seed: u8) -> [u8; 32] { let mut b = [0u8; 32]; for (i, x) in b.iter_mut().enumerate() { *x = seed.wrapping_mul(31).wrapping_add(i as u8).wrapping_mul(17) ^ seed; } b }
    fn pair() -> (Secret, Secret) { (Secret::trade(&bytes(1), &bytes(2)).unwrap(), Secret::trade(&bytes(2), &bytes(1)).unwrap()) }
    const X: &[u8] = &[0x58; 32];
    type Out = Option<Option<[u8; 32]>>;
    fn run(i: &mut Secret, r: &mut Secret, round: bool, x: &[u8], t: &[u8], lost: [bool; 3]) -> (Out, Out) {
        let (mut ar, mut pr) = if round { r.open_round(Role::Responder, t).unwrap() } else { r.open(Role::Responder, x, t).unwrap() };
        let (mut ai, mut pi) = if round { i.open_round(Role::Initiator, t).unwrap() } else { i.open(Role::Initiator, x, t).unwrap() };
        if !lost[0] { if let Ok(Some(p)) = ai.accept(&pr) { pi = p; } }
        let mut again = false;
        if !lost[1] { if let Ok(Some(p)) = ar.accept(&pi) { pr = p; again = true; } }
        if (again || !ai.confirmed()) && !lost[2] { let _ = ai.accept(&pr); }
        let ki = if ai.confirmed() { Some(ai.finish().unwrap()) } else { None };
        let kr = if ar.confirmed() { Some(ar.finish().unwrap()) } else { None };
        (ki, kr)
    }
    const NONE: [bool; 3] = [false, false, false];
    fn proven_pair() -> (Secret, Secret) { let (mut a, mut b) = pair(); run(&mut a, &mut b, false, X, b"first", NONE); (a, b) }

    /// Prints SHA-256 and HMAC outputs for many lengths; compared against Python hashlib by vectors.py.
    #[test]
    fn c01_dump_vectors() {
        let mut out = String::new();
        for n in 0..300usize {
            let d: Vec<u8> = (0..n).map(|i| (i * 7 + 3) as u8).collect();
            out += &format!("S {} {}\n", n, hex(&sha256(&d)));
            let k = bytes(n as u8);
            out += &format!("H {} {} {}\n", n, hex(&k), hex(&hmac(&k, &d)));
        }
        std::fs::write("vectors_rust.txt", out).unwrap();
    }

    #[test]
    fn c02_rfc4231_cases_3_and_4() {
        // case 3: key 20 x 0xaa, data 50 x 0xdd
        let mut k = [0u8; 32]; for x in k.iter_mut().take(20) { *x = 0xaa; }
        assert_eq!(hex(&hmac(&k, &[0xdd; 50])), "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");
        // case 4: key 01..19, data 50 x 0xcd
        let mut k = [0u8; 32]; for i in 0..25 { k[i] = (i + 1) as u8; }
        assert_eq!(hex(&hmac(&k, &[0xcd; 50])), "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b");
    }

    /// FAULT: save() grows its Vec and frees a heap buffer that still holds the secret's value.
    #[test]
    fn c03_save_frees_a_buffer_holding_the_value_unwiped() {
        let (a, _) = pair();
        let v = a.value;
        scan::arm(&v);
        let s = a.save();
        std::mem::forget(s); // the returned buffer is the caller's; count only frees inside save()
        let hits = scan::disarm();
        println!("freed buffers holding the value during save(): {hits}");
        assert!(hits >= 1);
    }

    /// The rest of the session path frees nothing that holds the value or x.
    #[test]
    fn c04_session_path_heap_frees_are_clean() {
        let (mut a, mut b) = pair();
        let v = a.value;
        let x: Vec<u8> = (0..32u8).map(|i| i ^ 0xa5).collect();
        scan::arm(&v);
        run(&mut a, &mut b, false, &x, b"t", NONE);
        let hv = scan::disarm();
        let (mut a, mut b) = pair();
        scan::arm(&x);
        run(&mut a, &mut b, false, &x, b"t", NONE);
        let hx = scan::disarm();
        // long x: does mid's Vec grow and leave x behind?
        let xl: Vec<u8> = (0..1200u32).map(|i| (i * 13 + 1) as u8).collect();
        let (mut a, mut b) = pair();
        scan::arm(&xl[..16]);
        run(&mut a, &mut b, false, &xl, b"t", NONE);
        let hxl = scan::disarm();
        println!("value hits {hv}, x hits {hx}, long-x hits {hxl}");
        assert_eq!((hv, hx, hxl), (0, 0, 0));
    }

    /// OVERSTATED: two reports that differ in `met` or `shaped` give one context, so one value.
    #[test]
    fn c05_reports_that_differ_in_met_or_shaped_give_one_value() {
        let r = |met: bool, shaped: bool| vec![
            Road { relays: vec![Relay { device: 1, owner: 10 }], met: vec![true, met], shaped: vec![shaped, true] },
            Road { relays: vec![Relay { device: 2, owner: 20 }], met: vec![true; 2], shaped: vec![true; 2] }];
        let good = r(true, true); let bad = r(false, false);
        assert!(exclusive(&good) && !exclusive(&bad));
        assert_eq!(round_context(7, b"A", b"B", &good), round_context(7, b"A", b"B", &bad));
        assert_eq!(round_value(&bytes(40), &round_context(7, b"A", b"B", &good)), round_value(&bytes(40), &round_context(7, b"A", b"B", &bad)));
    }

    /// FAULT: hold_round is not a save point. Hold, open the round's confirmation, the proof leaves,
    /// the far end mixes; this end stops and loads its last save (made when finish returned, as
    /// condition 6 asks). The two ends never confirm again.
    #[test]
    fn c06_an_unsaved_hold_parts_two_ends_for_good() {
        let (mut a, mut b) = proven_pair();
        let a_saved = a.save(); // the last save condition 6 asks for: when finish returned
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        // b saves whenever it likes; a sends its round proof, b confirms and mixes, a's copy of b's proof is lost
        let (ka, kb) = run(&mut a, &mut b, true, b"", b"r1", [true, false, true]);
        assert!(ka.is_none() && kb == Some(None));
        let mut a = Secret::load(&a_saved).unwrap();
        assert!(!a.holds_round());
        for n in 0..6u8 {
            let (ka, kb) = run(&mut a, &mut b, false, X, &[n, 9], NONE);
            assert!(ka.is_none() && kb.is_none(), "confirmed at {n}");
        }
    }

    /// The same for a first round's value never saved before its first proof left.
    /// (Trivial: the loaded state does not exist; the end has no secret, the far end is proven.)

    /// GAP: constraint 9 lists only constraint 5's condition, but a round confirmation whose
    /// transcript carries no fresh bytes from the receiving end lets a replayed round proof part the
    /// ends for good.
    #[test]
    fn c07_a_replayed_round_proof_parts_two_ends_when_the_round_transcript_is_not_fresh() {
        let (mut a, mut b) = proven_pair();
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        // round attempt 1, transcript T: a's proof is recorded and both proofs are lost
        let pa_recorded;
        {
            let (_ab, _pb) = b.open_round(Role::Responder, b"T").unwrap();
            let (_aa, pa) = a.open_round(Role::Initiator, b"T").unwrap();
            pa_recorded = pa;
        }
        // a session at the unmixed value: a confirms, b loses a's proof (b stays behind)
        let (ka, kb) = run(&mut a, &mut b, false, X, b"s1", [false, true, true]);
        assert!(ka.is_some() && kb.is_none());
        // a may now drop the round, and does
        assert_eq!(a.void_round(), Ok(()));
        // b opens the round's confirmation again with the same transcript; the recorded proof is replayed
        {
            let (mut ab, _) = b.open_round(Role::Responder, b"T").unwrap();
            assert_eq!(ab.accept(&pa_recorded), Ok(None));
            assert_eq!(ab.finish(), Ok(None)); // b mixed
        }
        assert!(!a.holds_round() && !b.holds_round());
        for n in 0..6u8 {
            let (ka, kb) = run(&mut a, &mut b, false, X, &[n, 7], NONE);
            assert!(ka.is_none() && kb.is_none());
        }
    }

    /// A second round taken by an end that mixed alone (outside the Lean model) still repairs.
    #[test]
    fn c08_second_round_before_the_first_settles_still_repairs() {
        for pattern in 0..(1u32 << 9) {
            let (mut a, mut b) = proven_pair();
            a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
            run(&mut a, &mut b, true, b"", b"r1", [true, false, true]); // b mixed alone
            assert!(b.hold_round(bytes(6)).is_ok()); // allowed: b holds no round now
            let l = |h: u32| { let bits = (pattern >> (3 * h)) & 7; [bits & 1 != 0, bits & 2 != 0, bits & 4 != 0] };
            let _ = run(&mut b, &mut a, true, b"", b"r2", l(0)); // a can't open r2 confirmation of r6; b's round attempt vs a's: a uses r5
            for h in 1..3u32 { run(&mut a, &mut b, false, X, &[h as u8, 3], l(h)); }
            let (ka, kb) = run(&mut a, &mut b, false, X, b"last", NONE);
            assert!(ka.is_some() && ka == kb, "pattern {pattern}");
        }
    }

    /// The copier statement: sessions with one end, five, and the real pair never confirms.
    #[test]
    fn c09_copier_five_ahead_parts_the_pair() {
        let (mut a, mut b) = proven_pair();
        let mut c = Secret::load(&b.save()).unwrap();
        for n in 0..5u8 { run(&mut a, &mut c, false, X, &[n], NONE); }
        let (ka, kb) = run(&mut a, &mut b, false, X, b"real", NONE);
        assert!(ka.is_none() && kb.is_none());
        // four is still repaired
        let (mut a, mut b) = proven_pair();
        let mut c = Secret::load(&b.save()).unwrap();
        for n in 0..4u8 { run(&mut a, &mut c, false, X, &[n], NONE); }
        let (ka, kb) = run(&mut a, &mut b, false, X, b"real", NONE);
        assert!(ka.is_some() && ka == kb);
    }

    /// Reflection and cross-kind replay with the same x and transcript: refused.
    #[test]
    fn c10_cross_kind_and_cross_role() {
        let (mut a, mut b) = proven_pair();
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        // a round proof offered to a session whose x is the round value
        let (_, pb) = b.open_round(Role::Responder, b"t").unwrap();
        let (mut aa, _) = a.open(Role::Initiator, &bytes(5), b"t").unwrap();
        assert_eq!(aa.accept(&pb), Err(Refusal::Unconfirmed)); drop(aa);
        // a's own round proof reflected
        let (mut aa, pa) = a.open_round(Role::Initiator, b"t").unwrap();
        assert_eq!(aa.accept(&pa), Err(Refusal::Unconfirmed));
    }

    /// A closed attempt still costs work: count HMAC-equivalents via time for a long transcript.
    #[test]
    fn c11_cost_of_a_bad_proof() {
        let (mut a, _) = pair();
        let t = vec![0u8; 1 << 20];
        let (mut aa, _) = a.open(Role::Initiator, X, &t).unwrap();
        let st = std::time::Instant::now();
        for i in 0..4u8 { let _ = aa.accept(&bytes(i)); }
        let el = st.elapsed();
        let st2 = std::time::Instant::now(); let _ = sha256(&t); let one = st2.elapsed();
        println!("4 bad proofs over a 1 MiB transcript: {:?}; one SHA-256 of it: {:?}; ratio {:.1}", el, one, el.as_secs_f64() / one.as_secs_f64());
    }

    /// Challenge 7: inputs that might panic.
    #[test]
    fn c12_no_panics_on_odd_inputs() {
        assert!(RoundJoin::new(1, 0).is_err());
        assert!(RoundJoin::new(1, 1).is_err());
        let mut j = RoundJoin::new(1, 2).unwrap();
        assert!(j.add(5, &lock::Share { pad_id: 1, index: 5, n: 2, bytes: vec![0; 32] }).is_err());
        assert!(j.add(0, &lock::Share { pad_id: 1, index: 0, n: 2, bytes: vec![0; 31] }).is_err());
        assert!(j.add(0, &lock::Share { pad_id: 2, index: 0, n: 2, bytes: vec![0; 32] }).is_err());
        assert!(!exclusive(&[]));
        let r = Road { relays: vec![Relay { device: 1, owner: 1 }], met: vec![], shaped: vec![] };
        assert!(!exclusive(&[r.clone(), r]));
        for n in 0..70 { let _ = Secret::load(&vec![2u8; n]); }
        assert!(round_split(1, &[0; 32], &[]).is_err());
        assert!(round_split(1, &[0; 32], &[vec![0; 31]]).is_err());
    }

    /// A first round: a relay on one road that replaces its share. The two values differ, nothing
    /// confirms, and neither end may drop: a permanent stall caused by one relay.
    #[test]
    fn c13_one_relay_stalls_a_first_round_for_good() {
        let shares = round_split(7, &bytes(40), &[bytes(41).to_vec()]).unwrap();
        let ctx = b"ctx";
        let mut j = RoundJoin::new(7, 2).unwrap();
        j.add(0, &shares[0]).unwrap();
        let mut s1 = shares[1].clone(); s1.bytes[0] ^= 0x80; j.add(1, &s1).unwrap();
        let (mut a, mut b) = (Secret::from_round(round_value(&bytes(40), ctx)).unwrap(), Secret::from_round(j.take(ctx).unwrap()).unwrap());
        for n in 0..5u8 { let (ka, kb) = run(&mut a, &mut b, false, X, &[n], NONE); assert!(ka.is_none() && kb.is_none()); }
    }

    /// trade accepts a secret of one bit of entropy (only all-zero is refused).
    #[test]
    fn c14_trade_accepts_a_near_copy() {
        let mut t = bytes(1); t[31] ^= 1;
        assert!(Secret::trade(&bytes(1), &t).is_ok());
    }
}
