
#[cfg(test)]
mod blind3_fuzz {
    use super::*;
    fn stream(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed; (0..n).map(|_| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (x >> 33) as u8 }).collect()
    }
    fn xs(s: &mut u64) -> u64 { *s ^= *s << 13; *s ^= *s >> 7; *s ^= *s << 17; *s }
    fn reseal(st: &mut Vec<u8>, fixed: usize) { if st.len() < fixed + TAG { return; } let n = st.len() - TAG; let c = state_check(&st[fixed - TAG..fixed].to_vec(), &st[..n]); st[n..].copy_from_slice(&c); }
    /// Structured: rewrite the counters, flags, and the two length prefixes, move bytes between
    /// keys and mask, then reseal (the worst case) and use whatever loads.
    #[test]
    fn structured_load_fuzz() {
        let (mut a, mut b) = (pads(77, Role::A, stream(1, 4096)).unwrap(), pads(77, Role::B, stream(1, 4096)).unwrap());
        b.1.open(&a.0.confirm().unwrap()).unwrap(); a.1.open(&b.0.confirm().unwrap()).unwrap();
        let g = a.0.seal(&a.1, b"msg").unwrap();
        let (ss, rs) = (a.0.save(), b.1.save());
        let mut seed = 0xdead_beef_1234u64; let mut loaded = 0u32;
        for it in 0..300_000u64 {
            let recv = it % 2 == 0; let fixed = if recv { 30 + TAG } else { 26 + TAG };
            let mut st = if recv { rs.clone() } else { ss.clone() };
            match xs(&mut seed) % 6 {
                0 => { let v = xs(&mut seed) % 64; st[10..18].copy_from_slice(&v.to_le_bytes()); }
                1 => { let v = xs(&mut seed) % 4096; st[18..26].copy_from_slice(&v.to_le_bytes()); }
                2 => { st[9] = (xs(&mut seed) % 4) as u8; st[8] = (xs(&mut seed) % 2) as u8; }
                3 => { let v = xs(&mut seed); st[fixed..fixed + 8].copy_from_slice(&(v % 5000).to_le_bytes()); }
                4 => { let kl = (st.len() - fixed - 16 - TAG) as u64; let v = xs(&mut seed) % (kl + 1); st[fixed..fixed + 8].copy_from_slice(&v.to_le_bytes());
                        let ml = kl - v; let at = fixed + 8 + v as usize; st[at..at + 8].copy_from_slice(&ml.to_le_bytes()); }
                _ => { if recv { let v = (xs(&mut seed) % (MAX_FAILS as u64 + 2)) as u32; st[26..30].copy_from_slice(&v.to_le_bytes()); } }
            }
            if it % 3 != 0 { reseal(&mut st, fixed); }
            if recv { if let Ok(mut r) = RecvPad::load(&st) { loaded += 1; let _ = r.open(&g); let _ = r.check(b"x", &g[..HEAD + TAG]); let _ = r.save(); } }
            else if let Ok(mut s) = SendPad::load(&st) { loaded += 1; let _ = s.confirm(); let _ = s.seal(&a.1, b"x"); let _ = s.stamp(&a.1, b"y"); let _ = s.save(); }
        }
        println!("loaded {loaded}");
        // joiner hostile shares
        for it in 0..200_000u64 {
            let mut j = Joiner::new(it % 3, (xs(&mut seed) % 5) as u16 + 2, (xs(&mut seed) % 6) as usize).unwrap();
            for _ in 0..8 { let sh = Share { pad_id: xs(&mut seed) % 3, index: (xs(&mut seed) % 8) as u16, n: (xs(&mut seed) % 8) as u16, bytes: stream(xs(&mut seed) % 3, (xs(&mut seed) % 7) as usize) }; let _ = j.add(&sh); }
            let _ = j.round_bytes(); let _ = j.take_stamped(&mut b.1, &g[..HEAD + TAG]); let _ = j.take();
        }
    }
}
