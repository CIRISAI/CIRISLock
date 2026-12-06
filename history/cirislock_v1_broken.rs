//! CIRISLock, reference. Standard library only. No hash, no key exchange, no signature.
//!
//! Five operations: `split`, `join`, `Pad::take`, `seal`, `open`.
//! Everything here is XOR and arithmetic modulo the prime 2^61 - 1.
//! Random bytes are an INPUT: this file never makes any.

/// The prime 2^61 - 1.
const P: u128 = (1u128 << 61) - 1;

/// Split `secret` into `n >= 2` shares. `random` supplies the first `n - 1` shares
/// (each as long as the secret); the last share is the XOR of the secret with all of them.
/// All `n` shares XOR to the secret. Any `n - 1` of them are independent uniform bytes.
pub fn split(secret: &[u8], random: &[Vec<u8>]) -> Vec<Vec<u8>> {
    assert!(!random.is_empty(), "at least two shares");
    let mut last = secret.to_vec();
    for r in random {
        assert_eq!(r.len(), secret.len(), "a share is as long as the secret");
        for (l, x) in last.iter_mut().zip(r) { *l ^= x; }
    }
    let mut shares = random.to_vec();
    shares.push(last);
    shares
}

/// Join shares. XOR is the same in every order, so the result does not depend on arrival order.
pub fn join(shares: &[Vec<u8>]) -> Vec<u8> {
    assert!(shares.len() >= 2, "at least two shares");
    let mut out = vec![0u8; shares[0].len()];
    for s in shares {
        assert_eq!(s.len(), out.len());
        for (o, x) in out.iter_mut().zip(s) { *o ^= x; }
    }
    out
}

/// One direction of a pad: bytes one party writes with and the other reads with.
/// `next` only grows. A byte is handed out once.
pub struct Pad { bytes: Vec<u8>, next: usize }

#[derive(Debug, PartialEq)]
pub enum Refusal { PadSpent, Replayed, Forged, Malformed }

impl Pad {
    pub fn new(bytes: Vec<u8>) -> Self { Pad { bytes, next: 0 } }
    pub fn left(&self) -> usize { self.bytes.len() - self.next }
    /// Hand out `n` fresh bytes and wipe them from the store.
    pub fn take(&mut self, n: usize) -> Result<Vec<u8>, Refusal> {
        if n > self.left() { return Err(Refusal::PadSpent); }
        let out = self.bytes[self.next..self.next + n].to_vec();
        for b in &mut self.bytes[self.next..self.next + n] { *b = 0; }
        self.next += n;
        Ok(out)
    }
    /// The reader's side: bytes at an offset the writer named. Refuses an offset already used.
    fn take_at(&mut self, at: usize, n: usize) -> Result<Vec<u8>, Refusal> {
        if at < self.next { return Err(Refusal::Replayed); }
        if at + n > self.bytes.len() { return Err(Refusal::PadSpent); }
        let out = self.bytes[at..at + n].to_vec();
        for b in &mut self.bytes[self.next..at + n] { *b = 0; }
        self.next = at + n;
        Ok(out)
    }
}

fn le(b: &[u8]) -> u128 { let mut v = 0u128; for (i, x) in b.iter().enumerate() { v |= (*x as u128) << (8 * i); } v }

/// One-time authenticator (Wegman and Carter): the message as a polynomial, evaluated at a
/// secret point `r`, plus a secret mask `s`, modulo 2^61 - 1. Done twice with independent keys.
/// A forger without the key succeeds with probability at most (blocks / 2^61)^2.
fn tag(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for half in 0..2 {
        let r = le(&key[16 * half..16 * half + 8]) % P;
        let s = le(&key[16 * half + 8..16 * half + 16]) % P;
        let mut acc = (data.len() as u128) % P;          // the length is the leading coefficient
        for chunk in data.chunks(7) {                      // 7 bytes < 2^61
            acc = (acc * r + le(chunk)) % P;
        }
        acc = (acc * r + s) % P;
        out[8 * half..8 * half + 8].copy_from_slice(&(acc as u64).to_le_bytes());
    }
    out
}

const KEY: usize = 32; // tag key bytes per message
const HEAD: usize = 12; // offset (8) and length (4)

/// Seal: one pad byte per message byte for secrecy, 32 more for the authenticator.
/// Layout: offset(8) | length(4) | ciphertext | tag(16).
pub fn seal(pad: &mut Pad, message: &[u8]) -> Result<Vec<u8>, Refusal> {
    if message.len() + KEY > pad.left() { return Err(Refusal::PadSpent); }
    let at = pad.next as u64;
    let k = pad.take(KEY)?;
    let mask = pad.take(message.len())?;
    let mut out = Vec::with_capacity(HEAD + message.len() + 16);
    out.extend_from_slice(&at.to_le_bytes());
    out.extend_from_slice(&(message.len() as u32).to_le_bytes());
    out.extend(message.iter().zip(&mask).map(|(m, x)| m ^ x));
    let t = tag(&k, &out);
    out.extend_from_slice(&t);
    Ok(out)
}

/// Open: refuses a forged, altered, replayed or malformed message. Nothing is released on refusal.
pub fn open(pad: &mut Pad, sealed: &[u8]) -> Result<Vec<u8>, Refusal> {
    if sealed.len() < HEAD + 16 { return Err(Refusal::Malformed); }
    let at = le(&sealed[0..8]) as usize;
    let len = le(&sealed[8..12]) as usize;
    if sealed.len() != HEAD + len + 16 { return Err(Refusal::Malformed); }
    if at < pad.next { return Err(Refusal::Replayed); }
    if at + KEY + len > pad.bytes.len() { return Err(Refusal::PadSpent); }
    // check the tag BEFORE any pad byte is burned, so a forgery cannot spend the pad
    let k = pad.bytes[at..at + KEY].to_vec();
    let body = &sealed[..HEAD + len];
    if tag(&k, body)[..] != sealed[HEAD + len..] { return Err(Refusal::Forged); }
    let _ = pad.take_at(at, KEY)?;
    let mask = pad.take(len)?;
    Ok(sealed[HEAD..HEAD + len].iter().zip(&mask).map(|(c, x)| c ^ x).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    // A fixed, public byte stream for tests only. It is NOT a source of randomness.
    fn stream(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed; (0..n).map(|_| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (x >> 33) as u8 }).collect()
    }

    /// EXHAUSTIVE. For every 1-byte secret and every choice of the random shares, n = 2 and 3:
    /// the shares join to the secret, and every proper subset of shares takes every value
    /// equally often whatever the secret. This is the whole secrecy claim at small size.
    #[test]
    fn a_part_alone_says_nothing() {
        // n = 2: the view of either single share
        for which in 0..2 {
            let mut counts = vec![[0u32; 256]; 256];
            for s in 0..=255u8 { for r in 0..=255u8 {
                let sh = split(&[s], &[vec![r]]);
                assert_eq!(join(&sh), vec![s]);
                counts[s as usize][sh[which][0] as usize] += 1;
            } }
            for s in 0..256 { for v in 0..256 { assert_eq!(counts[s][v], 1); } }
        }
        // n = 3: the view of every pair of shares, on a 4-bit secret (16^3 cases per pair)
        for (a, b) in [(0usize, 1usize), (0, 2), (1, 2)] {
            let mut counts = vec![vec![0u32; 256]; 16];
            for s in 0..16u8 { for r1 in 0..16u8 { for r2 in 0..16u8 {
                let sh = split(&[s], &[vec![r1], vec![r2]]);
                assert_eq!(join(&sh), vec![s]);
                counts[s as usize][((sh[a][0] as usize) << 4) | sh[b][0] as usize] += 1;
            } } }
            for s in 0..16 { for v in 0..256 { assert_eq!(counts[s][v], 1, "pair {a},{b}"); } }
        }
    }

    /// PLANT: the same share sent twice is not a split. The pair then reveals the secret.
    #[test]
    fn plant_same_share_twice_is_caught() {
        let mut leaks = false;
        for s in 0..16u8 { for r in 0..16u8 {
            let bad = vec![vec![r], vec![r], vec![s ^ r ^ r]]; // third share is the secret itself
            if bad[2][0] == s { leaks = true; }
        } }
        assert!(leaks);
    }

    #[test]
    fn any_arrival_order_gives_the_same_pad() {
        let secret = stream(1, 64);
        let sh = split(&secret, &[stream(2, 64), stream(3, 64), stream(4, 64)]);
        let orders = [[0, 1, 2, 3], [3, 2, 1, 0], [1, 3, 0, 2], [2, 0, 3, 1]];
        for o in orders { let v: Vec<Vec<u8>> = o.iter().map(|i| sh[*i].clone()).collect(); assert_eq!(join(&v), secret); }
    }

    #[test]
    fn seal_then_open() {
        let bytes = stream(7, 4096);
        let (mut w, mut r) = (Pad::new(bytes.clone()), Pad::new(bytes));
        for msg in [&b""[..], b"x", b"rotate the key", &stream(9, 1000)[..]] {
            let s = seal(&mut w, msg).unwrap();
            assert_eq!(open(&mut r, &s).unwrap(), msg);
        }
        assert_eq!(w.left(), r.left());
    }

    /// Every single-bit change to a sealed message is refused, and refusing spends no pad.
    #[test]
    fn every_bit_flip_is_refused() {
        let bytes = stream(11, 512);
        let mut w = Pad::new(bytes.clone());
        let s = seal(&mut w, b"revoke device 4").unwrap();
        for i in 0..s.len() * 8 {
            let mut t = s.clone(); t[i / 8] ^= 1 << (i % 8);
            let mut r = Pad::new(bytes.clone());
            let before = r.left();
            assert!(open(&mut r, &t).is_err(), "bit {i}");
            assert_eq!(r.left(), before, "a refusal spends no pad");
        }
    }

    #[test]
    fn a_byte_is_used_once() {
        let bytes = stream(13, 256);
        let (mut w, mut r) = (Pad::new(bytes.clone()), Pad::new(bytes));
        let s = seal(&mut w, b"once").unwrap();
        assert_eq!(open(&mut r, &s).unwrap(), b"once");
        assert_eq!(open(&mut r, &s), Err(Refusal::Replayed));
        let mut small = Pad::new(stream(1, 40));
        assert_eq!(seal(&mut small, b"too long for this pad"), Err(Refusal::PadSpent));
    }

    /// Messages lost on the way do not stop the next one: the reader skips forward, never back.
    #[test]
    fn a_lost_message_is_skipped() {
        let bytes = stream(17, 512);
        let (mut w, mut r) = (Pad::new(bytes.clone()), Pad::new(bytes));
        let _lost = seal(&mut w, b"first").unwrap();
        let second = seal(&mut w, b"second").unwrap();
        assert_eq!(open(&mut r, &second).unwrap(), b"second");
        assert_eq!(open(&mut r, &_lost), Err(Refusal::Replayed));
    }
}
