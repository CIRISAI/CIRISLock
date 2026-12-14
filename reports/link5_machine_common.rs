#[cfg(test)]
pub mod advc {
    pub use super::*;
    pub const X: &[u8] = &[0x58; 32];
    pub fn bytes(seed: u8) -> [u8; 32] { let mut b = [0u8; 32]; for (i, x) in b.iter_mut().enumerate() { *x = seed.wrapping_mul(31).wrapping_add(i as u8).wrapping_mul(17) ^ seed; } b }
    pub fn fr(tag: &str, n: u64) -> Vec<u8> { let mut v = tag.as_bytes().to_vec(); v.extend_from_slice(&n.to_be_bytes()); while v.len() < 16 { v.push(b'.'); } v }
    pub fn store(s: &Secret) -> Vec<u8> { s.save() }
    pub fn pair() -> (Secret, Secret) { let (a, b) = (Secret::trade(&bytes(1), &bytes(2)).unwrap(), Secret::trade(&bytes(2), &bytes(1)).unwrap()); store(&a); store(&b); (a, b) }
    pub type Out = Option<Option<[u8; 32]>>;
    pub static CTR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    pub fn uniq(t: &str) -> Vec<u8> { fr(t, CTR.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) }
    /// clean handshake, i initiator, unique fresh bytes, store before and after
    pub fn run(i: &mut Secret, r: &mut Secret, round: bool, lost: [bool; 3]) -> (Out, Out) {
        store(i); store(r);
        let (fi, frr) = (uniq("I"), uniq("R"));
        let t = b"t";
        let out = {
        let (mut ar, mut pr) = if round { r.answer_round(&fi, &frr, t).unwrap() } else { r.answer(&fi, &frr, X, t).unwrap() };
        let (mut ai, mut pi) = if round { i.offer_round(&fi).and_then(|o| o.open_round(&frr, t)).unwrap() } else { i.offer(&fi).and_then(|o| o.open(&frr, X, t)).unwrap() };
        if !lost[0] { if let Ok(Some(p)) = ai.accept(&pr) { ai.save(); pi = p; } }
        let mut again = false;
        if !lost[1] { if let Ok(Some(p)) = ar.accept(&pi) { ar.save(); pr = p; again = true; } }
        if (again || !ai.confirmed()) && !lost[2] { let _ = ai.accept(&pr); }
        let ki = if ai.confirmed() { Some(ai.finish().unwrap()) } else { None };
        let kr = if ar.confirmed() { Some(ar.finish().unwrap()) } else { None };
        (ki, kr) };
        store(i); store(r);
        out
    }
    pub const NONE: [bool; 3] = [false; 3];
    pub fn clean_both(a: &Secret, b: &Secret) -> bool {
        for swap in [false, true] {
            let (mut ca, mut cb) = (Secret::load(&a.save()).unwrap(), Secret::load(&b.save()).unwrap());
            let (ka, kb) = if swap { let (kb, ka) = run(&mut cb, &mut ca, false, NONE); (ka, kb) } else { run(&mut ca, &mut cb, false, NONE) };
            if !(matches!(ka, Some(Some(_))) && ka == kb && ca.value == cb.value) { return false; }
        }
        true
    }
    /// parted for good: no clean session over many tries confirms either order
    pub fn parted(a: &Secret, b: &Secret) -> bool {
        let (mut ca, mut cb) = (Secret::load(&a.save()).unwrap(), Secret::load(&b.save()).unwrap());
        for n in 0..8 { let o = if n % 2 == 0 { run(&mut ca, &mut cb, false, NONE) } else { run(&mut cb, &mut ca, false, NONE) }; if o != (None, None) { return false; } }
        true
    }
    pub fn proven_pair() -> (Secret, Secret) { let (mut a, mut b) = pair(); run(&mut a, &mut b, false, NONE); (a, b) }
}
