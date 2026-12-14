
// ======================================================================= blind round 2 tests
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
pub static WATCH: AtomicBool = AtomicBool::new(false);
pub static HITS: AtomicUsize = AtomicUsize::new(0);
pub static MARK_BYTE: AtomicUsize = AtomicUsize::new(0xA5);
struct Spy;
fn has_run(p: *const u8, n: usize) -> bool {
    // a run of 32 bytes of the marker, past the first 16 bytes (the allocator may reuse those)
    let m = MARK_BYTE.load(Ordering::Relaxed) as u8; let mut run = 0usize;
    for i in 16..n { if unsafe { *p.add(i) } == m { run += 1; if run >= 32 { return true; } } else { run = 0; } }
    false
}
unsafe impl GlobalAlloc for Spy {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 { System.alloc(l) }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if WATCH.load(Ordering::Relaxed) && has_run(p, l.size()) { HITS.fetch_add(1, Ordering::Relaxed); }
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let had = WATCH.load(Ordering::Relaxed) && has_run(p, l.size());
        let q = System.realloc(p, l, n);
        if had && q != p { HITS.fetch_add(1, Ordering::Relaxed); } // the old block was freed with its bytes in it
        q
    }
}
#[global_allocator] static SPY: Spy = Spy;

#[cfg(test)]
mod xtests {
    use super::*;
    fn stream(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed; (0..n).map(|_| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (x >> 33) as u8 }).collect()
    }
    fn pair(seed: u64, bytes: usize) -> ((SendPad, RecvPad), (SendPad, RecvPad)) {
        let (mut a, mut b) = (pads(77, Role::A, stream(seed, bytes)).unwrap(), pads(77, Role::B, stream(seed, bytes)).unwrap());
        let (ca, cb) = (a.0.confirm().unwrap(), b.0.confirm().unwrap());
        assert_eq!(b.1.open(&ca), Ok(vec![])); assert_eq!(a.1.open(&cb), Ok(vec![]));
        (a, b)
    }

    // ---------------------------------------------------------------- arithmetic, independently
    /// Carry-less product to 255 bits, then reduction by long division by x^128+x^7+x^2+x+1.
    fn gf_ref(a: u128, b: u128) -> u128 {
        let (mut lo, mut hi) = (0u128, 0u128);
        for i in 0..128 { if (b >> i) & 1 == 1 { lo ^= a << i; if i > 0 { hi ^= a >> (128 - i); } } }
        for i in (0..127).rev() { // bit 128+i of the product
            if (hi >> i) & 1 == 1 {
                hi ^= 1u128 << i;
                // x^(128+i) = x^i * (x^7+x^2+x+1)
                for t in [7u32, 2, 1, 0] { let e = i + t; if e >= 128 { hi ^= 1u128 << (e - 128); } else { lo ^= 1u128 << e; } }
            }
        }
        assert_eq!(hi, 0); lo
    }
    fn gf_pow(a: u128, mut e: u64) -> u128 { let (mut r, mut b) = (1u128, a); while e > 0 { if e & 1 == 1 { r = gf_ref(r, b); } b = gf_ref(b, b); e >>= 1; } r }
    #[test]
    fn x_gf_mul_agrees_with_long_division_and_fixed_vectors() {
        let mut s = 0x0123_4567_89ab_cdefu64;
        let mut v = || { let a = stream(s, 16); s = s.wrapping_add(1); le(&a) };
        for _ in 0..20000 { let (a, b) = (v(), v()); assert_eq!(gf_mul(a, b), gf_ref(a, b)); }
        // the multiplicative group has order 2^128 - 1: a^(2^128-1) = 1 for a != 0 (field check)
        for _ in 0..50 { let a = v(); if a == 0 { continue; }
            let mut r = a; for _ in 0..127 { r = gf_ref(r, r); } // a^(2^127)... a^(2^128) = a
            r = gf_ref(r, r); assert_eq!(r, a, "a^(2^128) = a");
            assert_eq!(gf_mul(a, gf_pow(a, u64::MAX)), gf_ref(a, gf_pow(a, u64::MAX)));
        }
        // printed so an outside implementation can check them
        for (a, b) in [(1u128 << 127, 1u128 << 127), (0x87, 1u128 << 127), (u128::MAX, u128::MAX), (0x0123456789abcdef_fedcba9876543210, 0xdeadbeef_00000000_cafebabe_12345678)] {
            println!("GF {a:032x} * {b:032x} = {:032x}", gf_mul(a, b));
        }
    }
    /// The print the code computes equals the polynomial the head states, at every length near
    /// the minimum, odd ones included, by direct evaluation with powers.
    #[test]
    fn x_print_is_the_stated_polynomial() {
        for n in (KEY + 4 * SLOT_EVERY)..(KEY + 4 * SLOT_EVERY + 40) {
            let pad = stream(n as u64, n);
            let (k, w) = (le(&pad[..16]), le(&pad[16..32]));
            let data = &pad[32..];
            let short = data.len() % 16;
            let mut blocks: Vec<u128> = Vec::new();
            if short > 0 { blocks.push(le(&data[..short])); }
            for c in data[short..].chunks(16) { blocks.push(le(c)); }
            let b = blocks.len() as u64;
            let mut want = gf_ref(w, k);
            for (i, d) in blocks.iter().enumerate() { want ^= gf_ref(*d, gf_pow(k, b + 1 - i as u64)); }
            assert_eq!(le(&print_of(&pad[..32], data)), want, "n {n}");
            assert_eq!(pads(1, Role::A, pad.clone()).unwrap().0.print, want.to_le_bytes());
        }
    }
    /// The tag is the stated polynomial, computed with % and powers.
    #[test]
    fn x_tag_is_the_stated_polynomial() {
        fn pw(a: u128, e: usize) -> u128 { let mut r = 1u128; for _ in 0..e { r = r * a % P; } r }
        for len in [0usize, 1, 6, 7, 8, 13, 14, 100] {
            let key = stream(len as u64 + 5, 32); let data = stream(len as u64 + 9, HEAD + len);
            let t = tag(&key, &data);
            for h in 0..2 {
                let r = (le(&key[16 * h..16 * h + 8]) & P) % P; let s = (le(&key[16 * h + 8..16 * h + 16]) & P) % P;
                let blocks: Vec<u128> = data.chunks(7).map(le).collect(); let b = blocks.len();
                let mut want = (data.len() as u128) * pw(r, b + 1) % P;
                for (i, d) in blocks.iter().enumerate() { want = (want + d * pw(r, b - i)) % P; }
                want = (want + s) % P;
                assert_eq!(le(&t[8 * h..8 * h + 8]), want);
            }
        }
        // red agrees with % on the whole range its callers can reach and well past it
        let mut x = 0x9e37u128;
        for _ in 0..200000 { x = x.wrapping_mul(0x2545F4914F6CDD1D_9E3779B97F4A7C15).wrapping_add(7); let y = x >> 4; assert_eq!(red(y), y % P); }
    }

    // ---------------------------------------------------------------- layout
    /// Every length from the minimum to 8 KiB, and many to the cap by arithmetic: the four parts
    /// never overlap, never touch the print key, and with the unused byte cover [32, N) exactly.
    #[test]
    fn x_layout_at_every_length() {
        fn parts(n: usize) -> Vec<(usize, usize)> { // the code's own arithmetic from `pads`
            let half = (n - KEY) / 2; let k = (half / SLOT_EVERY) * KEY;
            vec![(KEY, KEY + k), (KEY + k, KEY + half), (KEY + half, KEY + half + k), (KEY + half + k, KEY + 2 * half)]
        }
        for n in (KEY + 4 * SLOT_EVERY)..=8192 {
            // the real thing: position-coded pads, four bytes of position, one pad per byte
            let mut pos: Vec<Vec<u32>> = vec![vec![0; 0]; 4];
            let mut got: Vec<[Vec<u8>; 4]> = Vec::new();
            for q in 0..2 {
                let pad: Vec<u8> = (0..n).map(|j| ((j >> (8 * q)) as u8) | 0).collect();
                let (s, r) = pads(1, Role::A, pad.clone()).unwrap();
                let (s2, r2) = pads(1, Role::B, pad).unwrap();
                got.push([s.keys.clone(), s.mask.clone(), s2.keys.clone(), s2.mask.clone()]);
                assert_eq!((&r.keys, &r.mask), (&s2.keys, &s2.mask)); assert_eq!((&r2.keys, &r2.mask), (&s.keys, &s.mask));
            }
            let mut seen = vec![false; n];
            for p in 0..4 {
                let (lo, hi) = parts(n)[p];
                assert_eq!(got[0][p].len(), hi - lo);
                for (t, _) in got[0][p].iter().enumerate() {
                    let j = got[0][p][t] as usize | (got[1][p][t] as usize) << 8;
                    assert_eq!(j, lo + t, "n {n} part {p}"); assert!(j >= KEY && !seen[j]); seen[j] = true;
                }
                let _ = &mut pos;
            }
            let unseen: Vec<usize> = (0..n).filter(|j| !seen[*j]).collect();
            let want: Vec<usize> = if (n - KEY) % 2 == 1 { (0..KEY).chain([n - 1]).collect() } else { (0..KEY).collect() };
            assert_eq!(unseen, want, "n {n}");
        }
        let mut n = KEY + 4 * SLOT_EVERY;
        while n <= MAX_PAD { // arithmetic only, to the cap
            let p = parts(n);
            assert!(p[0].1 - p[0].0 >= 2 * KEY && p[1].1 - p[1].0 >= 16 + 1, "n {n}");
            assert!(p.windows(2).all(|w| w[0].1 <= w[1].0) && p[3].1 <= n);
            n = n * 3 / 2 + 1;
        }
    }

    // ---------------------------------------------------------------- state
    /// A save written in two parts, the header and key slots from the state before a seal and
    /// the mask from the state after it (a torn write that lands the later sectors only, or an
    /// outsider who zeroes the next mask range). Every check in `load` passes, the next key slot
    /// is real, and the next message leaves in the clear.
    #[test]
    fn x_torn_write_with_new_mask_and_old_keys_seals_in_the_clear() {
        let ((mut a_s, _), _) = pair(71, 8192);
        let before = a_s.save();                 // next_i 1, next_mask 16
        let _ = a_s.seal(&[0x41u8; 64]).unwrap();
        let after = a_s.save();                  // next_i 2, next_mask 80
        assert_eq!(before.len(), after.len());
        let keys_end = 26 + TAG + 8 + a_s.keys.len();      // where the mask's length field starts
        let cut = 512;                                    // a sector boundary: slots 14.. and the mask lie past it
        assert!(cut > 26 + TAG + 8 + 2 * KEY && cut < keys_end + 8 + 16); // slots 0 and 1 before it, mask [16, 80) after
        let mut torn = before[..cut].to_vec(); torn.extend_from_slice(&after[cut..]);
        let mut w = SendPad::load(&torn).expect("the torn state loads");
        let secret = b"the bank PIN is 4071, the vault code is 99-31-07 ......";
        let sealed = w.seal(secret).unwrap();
        let leaked = &sealed[HEAD..HEAD + secret.len()];
        let same = leaked.iter().zip(secret.iter()).filter(|(x, y)| x == y).count();
        println!("torn write: cut at {cut}, {same} of {} plaintext bytes leave in the clear", secret.len());
        assert!(same >= 48);
    }
    /// The other direction of tear: the key slot is spent but the counters are old. It loads,
    /// and the direction is stranded for good: no seal, no stamp, no confirm, ever.
    #[test]
    fn x_torn_write_the_other_way_strands_the_writer() {
        let ((mut a_s, _), _) = pair(72, 8192);
        let before = a_s.save(); let _ = a_s.seal(b"x").unwrap(); let after = a_s.save();
        let mut torn = before[..26 + TAG].to_vec(); torn.extend_from_slice(&after[26 + TAG..]);
        let mut w = SendPad::load(&torn).expect("loads");
        assert_eq!(w.seal(b"y"), Err(Refusal::PadSpent));
        assert_eq!(w.stamp(b"y"), Err(Refusal::PadSpent));
        assert_eq!(w.confirm(), Err(Refusal::PadSpent));
        assert!(w.messages_left() > 10 && w.mask_left() > 1000); // plenty of pad, none usable
    }
    /// A stored reader state that claims confirmation loads, against the comment in
    /// `attack_one_tampered_road_is_refused`: wipe slot 0 with record 16 and the first 16 mask
    /// bytes, set next_i 1, next_mask 16, confirmed. Built here for a pad that differs from the
    /// far end's, so the print check is switched off.
    #[test]
    fn x_a_stored_state_that_claims_confirmation_loads() {
        let mut bad = stream(41, 8192); bad[5000] ^= 1;
        let r = pads(77, Role::B, bad).unwrap().1;
        let mut st = r.save();
        st[9] = 1; st[10..18].copy_from_slice(&1u64.to_le_bytes()); st[18..26].copy_from_slice(&16u64.to_le_bytes());
        let k0 = 30 + TAG + 8; for b in &mut st[k0..k0 + KEY] { *b = 0; } st[k0 + MARK..k0 + KEY].copy_from_slice(&16u64.to_le_bytes());
        let m0 = k0 + r.keys.len() + 8; for b in &mut st[m0..m0 + 16] { *b = 0; }
        let r2 = RecvPad::load(&st).expect("loads, confirmed");
        assert!(r2.confirmed());
    }

    // ---------------------------------------------------------------- roles
    /// Both ends take Role::A. Both send their print, both seal, under the SAME key slots and
    /// mask bytes. Neither receiver counts, closes or reports a conflict: each refuses the
    /// other's messages as NotForThisPad, free. An outsider gets m1 XOR m2 and two tags under one key.
    #[test]
    fn x_two_ends_with_one_role_use_every_byte_twice() {
        let (mut x, mut y) = (pads(77, Role::A, stream(81, 4096)).unwrap(), pads(77, Role::A, stream(81, 4096)).unwrap());
        let (cx, cy) = (x.0.confirm().unwrap(), y.0.confirm().unwrap());
        assert_eq!(x.1.open(&cy), Err(Refusal::NotForThisPad)); assert_eq!(y.1.open(&cx), Err(Refusal::NotForThisPad));
        let (m1, m2) = (b"attack at dawn, bring the keys".to_vec(), b"we are being watched, go home!".to_vec());
        let (s1, s2) = (x.0.seal(&m1).unwrap(), y.0.seal(&m2).unwrap());
        let xor_c: Vec<u8> = s1[HEAD..HEAD + 30].iter().zip(&s2[HEAD..HEAD + 30]).map(|(a, b)| a ^ b).collect();
        let xor_m: Vec<u8> = m1.iter().zip(&m2).map(|(a, b)| a ^ b).collect();
        assert_eq!(xor_c, xor_m);
        assert_eq!(&s1[..18], &s2[..18]); // same pad, direction, kind and counter: the same key slot
        assert_eq!((x.1.fails(), y.1.fails(), x.1.confirmed(), y.1.confirmed()), (0, 0, false, false));
    }

    // ---------------------------------------------------------------- first pad by injection
    /// An outsider who sees no road but can deliver one share on each road before the true ones
    /// gives B a pad of its own. B takes it, sends its print and seals at once, as the README
    /// allows. The outsider reads what B sealed. A's true confirmation is refused as Forged, not
    /// Conflict, so B does not close; and the outsider can confirm itself to B.
    #[test]
    fn x_a_first_pad_filled_by_an_injector_exposes_what_b_seals() {
        let (secret, r1) = (stream(90, 4096), stream(91, 4096));
        let true_sh = split(5, &secret, &[r1]).unwrap();
        let evil_pad = stream(92, 4096);
        let evil_sh = split(5, &evil_pad, &[stream(93, 4096)]).unwrap();
        let mut jb = Joiner::new(5, 2, 4096).unwrap();
        for s in &evil_sh { jb.add(s).unwrap(); }       // the injector's shares come first
        let b_pad = jb.take().unwrap();                  // B takes when ready
        for s in &true_sh { assert_eq!(jb.add(s), Err(Refusal::Conflict)); } // too late: voids nothing
        let mut b = pads(5, Role::B, b_pad).unwrap();
        let mut a = pads(5, Role::A, secret).unwrap();
        let mut eve = pads(5, Role::A, evil_pad).unwrap();
        let _cb = b.0.confirm().unwrap();
        let sealed = b.0.seal(b"meet at the north gate at nine").unwrap();
        assert_eq!(eve.1.open(&_cb), Ok(vec![]));
        assert_eq!(eve.1.open(&sealed).unwrap(), b"meet at the north gate at nine"); // exposed
        assert_eq!(b.1.open(&a.0.confirm().unwrap()), Err(Refusal::Forged)); // not Conflict: B stays open
        assert!(!b.1.confirmed());
        assert_eq!(b.1.open(&eve.0.confirm().unwrap()), Ok(vec![]));         // the injector confirms itself
        assert!(b.1.confirmed());
    }

    /// A pad whose difference covers the key slot of every confirmation never poisons the far
    /// receiver: each confirmation is Forged, counted, and the receiver stays open and unconfirmed.
    #[test]
    fn x_a_difference_in_the_key_slots_is_forged_not_conflict() {
        let good = stream(95, 4096); let mut bad = good.clone();
        let half = (4096 - KEY) / 2; let k = (half / SLOT_EVERY) * KEY;
        for i in 0..k / KEY { bad[KEY + i * KEY + 3] ^= 0x10; } // one bit in r1 of every A-to-B slot
        let (mut a, mut b) = (pads(77, Role::A, good).unwrap(), pads(77, Role::B, bad).unwrap());
        for _ in 0..5 { assert_eq!(b.1.open(&a.0.confirm().unwrap()), Err(Refusal::Forged)); }
        assert_eq!(b.1.fails(), 5); assert!(!b.1.confirmed());
        assert!(!all_zero(&b.1.keys)); // not closed, pad kept
    }

    // ---------------------------------------------------------------- growth
    /// "A round is at most 1 MiB of shares": a round of exactly 1 MiB of shares cannot be stamped.
    #[test]
    fn x_a_round_of_one_mib_of_shares_cannot_be_stamped() {
        let ((mut a_s, _), _) = pair(97, 8192);
        let half = 1usize << 19;
        let sh = split(600, &vec![1u8; half], &[vec![2u8; half]]).unwrap();
        let mut j = Joiner::new(600, 2, half).unwrap(); for s in &sh { j.add(s).unwrap(); }
        let rb = j.round_bytes().unwrap();
        assert_eq!(rb.len(), (1 << 20) + 18);
        assert_eq!(a_s.stamp(&rb), Err(Refusal::Malformed));
        let most = (MAX_LEN - 18) / 2; // the largest two-share round that can be stamped
        let sh = split(601, &vec![1u8; most], &[vec![2u8; most]]).unwrap();
        let mut j = Joiner::new(601, 2, most).unwrap(); for s in &sh { j.add(s).unwrap(); }
        assert!(a_s.stamp(&j.round_bytes().unwrap()).is_ok());
    }

    // ---------------------------------------------------------------- wiping
    /// Freed heap blocks that still hold pad bytes: the reallocations inside `save` and
    /// `round_bytes`, the key copy on `load`'s early error path, and the partial last share on
    /// `split`'s error path. None of these is on the stack, and none is handed to the caller.
    #[test]
    fn x_pad_bytes_left_in_freed_heap() {
        let pad = vec![0xA5u8; 8192];
        let (s, r) = pads(3, Role::A, pad).unwrap();
        let count = |f: &dyn Fn()| { HITS.store(0, Ordering::SeqCst); WATCH.store(true, Ordering::SeqCst); f(); WATCH.store(false, Ordering::SeqCst); HITS.load(Ordering::SeqCst) };
        // a heap with holes, as a running program has: blocks of every size, every other one freed
        let mut keep: Vec<Vec<u8>> = (0..4000).map(|i| vec![1u8; 64 + (i * 37) % 6000]).collect();
        for i in (0..keep.len()).step_by(2) { keep[i] = Vec::new(); }
        let hs = count(&|| { for _ in 0..20 { let mut v = s.save(); wipe(&mut v); let _g = vec![0u8; 100]; std::mem::forget(_g); } });       // caller wipes what it got
        let hr = count(&|| { for _ in 0..20 { let mut v = r.save(); wipe(&mut v); let _g = vec![0u8; 100]; std::mem::forget(_g); } });
        let sh = split(4, &vec![0xA5u8; 4096], &[vec![0u8; 4096], vec![0u8; 4096]]).unwrap();
        let hj = count(&|| { let mut j = Joiner::new(4, 3, 4096).unwrap(); for x in &sh { j.add(x).unwrap(); }
                             for _ in 0..20 { let mut v = j.round_bytes().unwrap(); wipe(&mut v); let _g = vec![0u8; 100]; std::mem::forget(_g); } });
        let mut st = s.save(); let n = st.len(); st.truncate(n - 1);  // mask length field now too long
        let hl = count(&|| { assert!(SendPad::load(&st).is_err()); });
        let hp = count(&|| { assert!(split(4, &vec![0xA5u8; 64], &[vec![0u8; 64], vec![0u8; 63]]).is_err()); });
        println!("freed blocks holding pad bytes: SendPad::save {hs}, RecvPad::save {hr}, round_bytes {hj}, load error {hl}, split error {hp}");
        let mut st = st; wipe(&mut st); drop(keep);
        assert!(hs + hr + hj + hl + hp > 0);
    }

    // ---------------------------------------------------------------- the test's leak detector
    fn leaks(f: &dyn Fn(u8, u8, u8) -> [u8; 3]) -> bool { // copied from the reference's tests
        for hide in 0..3 {
            let (a, b) = match hide { 0 => (1, 2), 1 => (0, 2), _ => (0, 1) };
            let mut first: Option<Vec<u8>> = None;
            for s in 0..=255u8 {
                let mut counts = vec![0u8; 65536];
                for r1 in 0..=255u8 { for r2 in 0..=255u8 {
                    let sh = f(s, r1, r2);
                    let v = ((sh[a] as usize) << 8) | sh[b] as usize;
                    counts[v] = counts[v].saturating_add(1);
                } }
                match &first { None => first = Some(counts), Some(c0) => if *c0 != counts { return true; } }
            }
        }
        false
    }
    /// The detector counts in u8 and saturates at 255. A split whose shares are a function of a
    /// biased random string and the secret, where every view that occurs occurs at least 255
    /// times, is not caught, though its view's distribution plainly depends on the secret.
    #[test]
    fn x_the_leak_detector_misses_leaks_above_255() {
        let f = |s: u8, r1: u8, r2: u8| {
            // shares 0 and 1 carry 6 bits of r1 and one bit that is biased toward bit 0 of s
            let biased = if r2 < 192 { s & 1 } else { (s & 1) ^ 1 };
            let a = (r1 & 0x3f) | (biased << 7);
            [a, a, s ^ a]
        };
        // the view of shares 0 and 1 is (a, a): under s even, top bit 1 a quarter of the time; under s odd, three quarters
        let mut c = [[0u32; 2]; 2];
        for s in 0..2u8 { for r1 in 0..=255u8 { for r2 in 0..=255u8 { c[s as usize][(f(s, r1, r2)[0] >> 7) as usize] += 1; } } }
        assert_ne!(c[0], c[1]);
        // hiding share 2, every view (a, a) occurs 4*64... times: the detector saturates and sees nothing
        // (it still flags the pair with share 2, so check the one pair alone)
        let only = |g: &dyn Fn(u8, u8, u8) -> [u8; 3]| -> bool {
            let mut first: Option<Vec<u8>> = None;
            for s in 0..=255u8 { let mut counts = vec![0u8; 65536];
                for r1 in 0..=255u8 { for r2 in 0..=255u8 { let sh = g(s, r1, r2); let v = ((sh[0] as usize) << 8) | sh[1] as usize; counts[v] = counts[v].saturating_add(1); } }
                match &first { None => first = Some(counts), Some(c0) => if *c0 != counts { return true; } } }
            false };
        assert!(!only(&f), "the saturating count misses a leak of bit 0 of the secret");
        let _ = leaks;
    }

    // ---------------------------------------------------------------- fuzz
    /// Structured fuzz: headers that pass the free checks (right pad and direction), counters and
    /// offsets near the live ones, all kinds, lengths; states with edited length fields; random
    /// joiner traffic; pads of every small length. No panic, every refusal after tag work is
    /// counted, and a refusal changes nothing but the failure count.
    #[test]
    fn x_structured_fuzz() {
        fn xs(seed: &mut u64) -> u64 { *seed ^= *seed << 13; *seed ^= *seed >> 7; *seed ^= *seed << 17; *seed }
        let ((mut a_s, _), (_, b_r0)) = pair(99, 4096);
        let gen = a_s.seal(b"some text here").unwrap();
        let st0 = b_r0.save();
        let mut seed = 0xfeed_beef_1234_5678u64;
        let mut r = RecvPad::load(&st0).unwrap();
        for it in 0..60_000u64 {
            if it % 1000 == 0 { r = RecvPad::load(&st0).unwrap(); }
            let kind = (xs(&mut seed) % 4) as u8;
            let i = r.next_i + (xs(&mut seed) % 4) - 1;
            let mo = (r.next_mask as u64 + (xs(&mut seed) % 64)).wrapping_sub(8);
            let len = (xs(&mut seed) % 40) as usize;
            let mut f = header(77, 0, kind, i, mo, len as u32).to_vec();
            f.extend(stream(xs(&mut seed), len + TAG));
            if it % 7 == 0 { f.truncate((xs(&mut seed) as usize) % (f.len() + 1)); }
            let before = r.save(); let fails = r.fails();
            let res = if it % 2 == 0 { r.open(&f).map(|_| ()) } else { let n = f.len().min(HEAD + TAG); let fl = len; r.check(&stream(it, fl), &f[..n]) };
            assert!(res.is_err(), "it {it}");
            let after = r.save();
            // everything but the failure count is unchanged by a refusal
            assert_eq!(&before[..26], &after[..26]); assert_eq!(&before[30..], &after[30..]);
            assert!(r.fails() == fails || r.fails() == fails + 1);
        }
        let mut r = RecvPad::load(&st0).unwrap(); assert_eq!(r.open(&gen).unwrap(), b"some text here");
        // states with every length field edited
        let sst = a_s.save();
        for st in [&st0, &sst] {
            for at in [26 + TAG, 30 + TAG] { for v in [0u64, 1, 31, 32, 33, 4000, u64::MAX, u64::MAX - 7, 1 << 63] {
                if at + 8 > st.len() { continue; }
                let mut s2 = st.clone(); s2[at..at + 8].copy_from_slice(&v.to_le_bytes());
                let _ = RecvPad::load(&s2); let _ = SendPad::load(&s2);
            } }
            for cut in 0..st.len() { let _ = RecvPad::load(&st[..cut]); let _ = SendPad::load(&st[..cut]); }
        }
        for n in 0..1200usize { let _ = pads(1, Role::A, vec![1u8; n]); }
        for it in 0..20000u64 {
            let n = (xs(&mut seed) % 5) as u16; let len = (xs(&mut seed) % 4) as usize;
            if let Ok(mut j) = Joiner::new(9, n, len) {
                for _ in 0..(xs(&mut seed) % 8) {
                    let s = Share { pad_id: 9 + (xs(&mut seed) % 2), index: (xs(&mut seed) % 6) as u16, n: (xs(&mut seed) % 6) as u16, bytes: stream(it, (xs(&mut seed) % 5) as usize) };
                    let _ = j.add(&s); let _ = j.round_bytes(); if xs(&mut seed) % 4 == 0 { let _ = j.take(); }
                }
            }
        }
    }
}
