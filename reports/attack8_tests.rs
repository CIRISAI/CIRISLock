
#[cfg(test)]
mod blind5 {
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
    fn reseal(st: &mut Vec<u8>, fixed: usize) {
        let n = st.len() - TAG;
        let c = state_check(&st[fixed - TAG..fixed].to_vec(), &st[..n]);
        st[n..].copy_from_slice(&c);
    }
    const R_FIXED: usize = 30 + TAG;

    fn gf16() -> [[u8; 16]; 16] {
        let mut m = [[0u8; 16]; 16];
        for a in 0..16u8 { for b in 0..16u8 {
            let (mut x, mut y, mut r) = (a, b, 0u8);
            for _ in 0..4 { if y & 1 == 1 { r ^= x; } y >>= 1; x <<= 1; if x & 16 != 0 { x ^= 0b10011; } }
            m[a as usize][b as usize] = r;
        } }
        m
    }

    /// O1. The file's own small-field game, with one change: the changer has TWO ends to try,
    /// each decides on the same unknown d (shifted by a value the changer knows), and each
    /// try may be a different value. A k = 0 difference whose print difference is
    /// d(K) = K^4 + K (a linearised polynomial: each value it takes, it takes 4 times) gives
    /// the best single guess 4/16, the bound the file asserts, and two guesses 8/16.
    #[test]
    fn b5_two_ends_give_the_changer_two_guesses() {
        let m = gf16();
        let mul = |a: u8, b: u8| m[a as usize][b as usize];
        let print = |k: u8, w: u8, d: [u8; 3]| { let k2 = mul(k, k); let k3 = mul(k2, k); mul(d[0], mul(k3, k)) ^ mul(d[1], k3) ^ mul(d[2], k2) ^ mul(w, k) };
        const PADS: u32 = 1 << 20;
        let diff = [0u8, 1, 1, 0, 0]; // k = 0, w = 1, E1 = 1: d(K) = K^4 + K
        let mut counts = vec![0u32; 256 * 16];
        for pad in 0..PADS {
            let v = |i: u32| ((pad >> (4 * i)) & 15) as u8;
            let (k, w, d) = (v(0), v(1), [v(2), v(3), v(4)]);
            let near = print(k, w, d);
            let far = print(k ^ diff[0], w ^ diff[1], [d[0] ^ diff[2], d[1] ^ diff[3], d[2] ^ diff[4]]);
            let view = (near ^ d[0]) as usize | ((far ^ d[1] ^ diff[3]) as usize) << 4;
            counts[view * 16 + (near ^ far) as usize] += 1;
        }
        let (mut top1, mut top2) = (0u32, 0u32);
        for c in counts.chunks(16) {
            let mut s: Vec<u32> = c.to_vec(); s.sort_unstable_by(|a, b| b.cmp(a));
            top1 += s[0]; top2 += s[0] + s[1];
        }
        assert_eq!(top1 * 16, 4 * PADS);           // one guess: (b + 1)/16, what the file asserts
        assert_eq!(top2 * 16, 8 * PADS);           // two guesses, one per end: 2 (b + 1)/16
        // The README's formula is (b + 7)/2^128 per end. In GF(2^8) with b = 15 blocks the same
        // play (d = K^16 + K, kernel GF(16)) wins 32/256 > (b + 7)/256 = 22/256.
        let mul8 = |mut a: u8, mut b: u8| { let mut r = 0u8; while b != 0 { if b & 1 == 1 { r ^= a; } let h = a & 0x80; a <<= 1; if h != 0 { a ^= 0x1b; } b >>= 1; } r };
        let pow = |k: u8, e: u32| { let mut r = 1u8; for _ in 0..e { r = mul8(r, k); } r };
        let mut fib = [0u32; 256];
        for k in 0..=255u8 { fib[(pow(k, 16) ^ k) as usize] += 1; }
        let mut f: Vec<u32> = fib.to_vec(); f.sort_unstable_by(|a, b| b.cmp(a));
        let b = 15u32;
        assert_eq!(f[0], 16); assert_eq!(f[0] + f[1], 32);
        assert!(f[0] + f[1] > b + 7);
        eprintln!("two-end play: GF(16) one guess {top1}/{PADS}, two guesses {top2}/{PADS}; GF(256) b=15: two guesses 32/256 vs (b+7)=22/256");
    }

    /// Sanity (WHAT HELD): the file's game over many more differences than it samples.
    #[test]
    fn b5_small_field_game_over_more_differences() {
        let m = gf16();
        let mul = |a: u8, b: u8| m[a as usize][b as usize];
        let print = |k: u8, w: u8, d: [u8; 3]| { let k2 = mul(k, k); let k3 = mul(k2, k); mul(d[0], mul(k3, k)) ^ mul(d[1], k3) ^ mul(d[2], k2) ^ mul(w, k) };
        const PADS: u32 = 1 << 20;
        let mut worst = [0u32; 2]; let mut n = 0;
        let mut x = 0x9e3779b97f4a7c15u64;
        let mut counts = vec![0u32; 256 * 16];
        for _ in 0..3000 {
            x ^= x << 13; x ^= x >> 7; x ^= x << 17;
            let code = (x as u32) & (PADS - 1); if code == 0 { continue; }
            let v = |i: u32| ((code >> (4 * i)) & 15) as u8;
            let diff = [v(0), v(1), v(2), v(3), v(4)];
            for c in counts.iter_mut() { *c = 0; }
            for pad in 0..PADS {
                let v = |i: u32| ((pad >> (4 * i)) & 15) as u8;
                let (k, w, d) = (v(0), v(1), [v(2), v(3), v(4)]);
                let near = print(k, w, d);
                let far = print(k ^ diff[0], w ^ diff[1], [d[0] ^ diff[2], d[1] ^ diff[3], d[2] ^ diff[4]]);
                let view = (near ^ d[0]) as usize | ((far ^ d[1] ^ diff[3]) as usize) << 4;
                counts[view * 16 + (near ^ far) as usize] += 1;
            }
            let wins: u32 = counts.chunks(16).map(|c| *c.iter().max().unwrap()).sum();
            let i = (diff[0] != 0) as usize; worst[i] = worst[i].max(wins); n += 1;
        }
        assert!(worst[0] * 16 <= 4 * PADS && worst[1] * 16 <= 3 * PADS);
        eprintln!("small-field game over {n} random differences: worst k=0 {}/{PADS}, worst k!=0 {}/{PADS}", worst[0], worst[1]);
    }

    /// G2. `take_stamped` copies every share into the round bytes before it reads a byte of
    /// the stamp; a 46-byte stamp for another pad is refused uncounted after a 1 MiB copy and
    /// wipe. A growth joiner whose terms no round can have (n * len above MAX_LEN - 18) is
    /// built, fills, and does the same copy at any size.
    #[test]
    fn b5_take_stamped_copies_before_it_reads_the_stamp() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(301, 8192);
        let len = (MAX_LEN - ROUND_HEAD) / 2;
        let mine = stream(302, len);
        let (sh, st) = a_s.split_round(&a_r, 900, &mine, &[stream(303, len)]).unwrap();
        let mut jb = Joiner::growth(900, 2, len).unwrap(); for x in &sh { jb.add(x).unwrap(); }
        let mut bogus = st.clone(); bogus[0] ^= 1; // another pad's name
        let t0 = std::time::Instant::now();
        for _ in 0..500 { assert_eq!(jb.take_stamped(&mut b_r, &bogus), Err(Refusal::NotForThisPad)); }
        let spent = t0.elapsed();
        let t1 = std::time::Instant::now();
        for _ in 0..500 { assert_eq!(b_r.check(&[], &bogus), Err(Refusal::NotForThisPad)); }
        let base = t1.elapsed();
        assert_eq!(b_r.fails(), 0);                     // none of it was counted
        assert_eq!(jb.take_stamped(&mut b_r, &st), Ok(mine));
        eprintln!("500 bogus 46-byte stamps: take_stamped {:?}, check {:?}", spent, base);
        // terms no round can have are accepted by Joiner::growth and filled
        assert!(Joiner::growth(901, 2, 1).is_ok());     // below MIN_PAD
        let big = 64usize; let blen = 1 << 20;
        let mut jz = Joiner::growth(902, big as u16, blen).unwrap(); // 64 MiB, above MAX_LEN
        for i in 0..big { jz.add(&Share { pad_id: 902, index: i as u16, n: big as u16, bytes: vec![i as u8; blen] }).unwrap(); }
        assert!(jz.ready());
        let t2 = std::time::Instant::now();
        assert_eq!(jz.take_stamped(&mut b_r, &st), Err(Refusal::Malformed)); // after a 64 MiB copy
        eprintln!("oversize growth joiner (64 x 1 MiB): refused Malformed after {:?}, uncounted (fails {})", t2.elapsed(), b_r.fails());
        assert_eq!(b_r.fails(), 0);
    }

    /// D-skip. A reader that skips a message wipes the skipped slot whole, so that slot's
    /// "record" is 0, not the mask counter as it stood. A state rolled to just after a skipped
    /// slot, with its mask counter 0, satisfies the load rule (only a writer can make it).
    #[test]
    fn b5_a_skipped_slot_records_zero_not_the_mask_counter() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(311, 8192);
        let _lost = a_s.seal(&a_r, b"lost on the road").unwrap(); // counter 1
        let kept = a_s.seal(&a_r, b"kept").unwrap();             // counter 2
        assert_eq!(b_r.open(&kept), Ok(b"kept".to_vec()));
        assert!(all_zero(&b_r.keys[KEY..2 * KEY]));               // slot 1: record 0
        let mut st = b_r.save();
        st[10..18].copy_from_slice(&2u64.to_le_bytes());          // last "spent" slot is slot 1
        st[18..26].copy_from_slice(&0u64.to_le_bytes());          // mask counter 0, behind the wipe
        reseal(&mut st, R_FIXED);
        let r = RecvPad::load(&st).expect("loads: the skipped slot recorded 0");
        assert_eq!(r.next_mask, 0);
    }

    /// WHAT HELD: a structure-aware fuzz of open / check / take_stamped / load / add.
    #[test]
    fn b5_structured_fuzz() {
        fn xs(s: &mut u64) -> u64 { *s ^= *s << 13; *s ^= *s >> 7; *s ^= *s << 17; *s }
        let ((mut a_s, a_r), (_, b_r0)) = pair(321, 4096);
        let gen = a_s.seal(&a_r, b"some text here").unwrap();
        let stp = a_s.stamp(&a_r, b"pub").unwrap();
        let (sh, rst) = a_s.split_round(&a_r, 950, &stream(322, 1056), &[stream(323, 1056)]).unwrap();
        let st = b_r0.save();
        let mut seed = 0xdead_beef_1234_5678u64;
        let interesting: [u64; 10] = [0, 1, 2, 3, 6, 7, u64::MAX, 1 << 32, (1 << 63) + 1, 16];
        for it in 0..60_000u64 {
            let mut r = RecvPad::load(&st).unwrap();
            let base = match it % 3 { 0 => gen.clone(), 1 => stp.clone(), _ => rst.clone() };
            let mut m = base.clone();
            let field = (xs(&mut seed) % 5) as usize;
            let val = interesting[(xs(&mut seed) % 10) as usize];
            match field {
                0 => m[9] = (xs(&mut seed) % 6) as u8,
                1 => m[10..18].copy_from_slice(&val.to_le_bytes()),
                2 => m[18..26].copy_from_slice(&val.to_le_bytes()),
                3 => m[26..30].copy_from_slice(&(val as u32).to_le_bytes()),
                _ => { let p = (xs(&mut seed) as usize) % m.len(); m[p] ^= 1 << (xs(&mut seed) % 8); }
            }
            let ro = r.open(&m);
            assert!(ro.is_err() || m == gen, "{it}");
            let rc = r.check(b"pub", &m[..m.len().min(HEAD + TAG)]);
            assert!(rc.is_err() || m[..HEAD + TAG] == stp[..], "{it}");
            let mut j = Joiner::growth(950, 2, 1056).unwrap(); for x in &sh { j.add(x).unwrap(); }
            let mut r2 = RecvPad::load(&st).unwrap();
            let rt = j.take_stamped(&mut r2, &m[..m.len().min(HEAD + TAG)]);
            assert!(rt.is_err() || m[..HEAD + TAG] == rst[..], "{it}");
            // a stored state with a length field set to an edge value, check made again
            let mut s2 = st.clone();
            let at = [R_FIXED, R_FIXED + 8 + b_r0.keys.len()][(it % 2) as usize];
            s2[at..at + 8].copy_from_slice(&val.to_le_bytes());
            if s2.len() >= R_FIXED + TAG { reseal(&mut s2, R_FIXED); }
            let _ = RecvPad::load(&s2); let _ = SendPad::load(&s2);
        }
    }
}
