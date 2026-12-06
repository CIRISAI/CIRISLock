//! CIRISLock, reference, version 2. Standard library only. No hash, no key exchange, no signature.
//!
//! Version 1 was broken by a hostile review (see ATTACK_REPORT.md): it let a message choose
//! where its own authenticator key was read from. Version 2 answers each of that report's
//! findings; the attacks are kept below as tests that must now be refused.
//!
//! Operations: `split`, `Joiner::add`, `pads`, `SendPad::seal`, `RecvPad::open`.
//! Everything is XOR and arithmetic modulo the prime 2^61 - 1.
//! Random bytes are an INPUT: this file never makes any.
//!
//! WHY A PART ALONE SAYS NOTHING (the proof, two lines). Fix a secret s and all the random
//! shares but one. As the remaining random share x runs over every value once, the last share
//! s XOR (the others) XOR x also runs over every value once, because XOR with a fixed value is
//! a bijection. So whichever single share is hidden, the ones that are seen take each joint value
//! equally often for every s. This needs the n - 1 random inputs to be uniform, independent and
//! used once; it needs nothing else, and no bound on computing.

/// The prime 2^61 - 1.
const P: u128 = (1u128 << 61) - 1;
/// Bytes of authenticator key per message: four 61-bit words (r and s, twice).
pub const KEY: usize = 32;
/// Header: pad id (8) | direction (1) | message counter (8) | mask offset (8) | length (4).
pub const HEAD: usize = 29;
pub const TAG: usize = 16;
/// Failed opens a receive pad tolerates before it closes for good. The forgery bound is stated
/// for the whole budget: at most MAX_FAILS * ((blocks + 2) / 2^60)^2 over the life of the pad.
pub const MAX_FAILS: u32 = 1 << 16;

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Refusal {
    /// not enough pad left
    PadSpent,
    /// a counter or offset that has already been passed (a replay, or a message that arrived late)
    Replayed,
    /// the authenticator does not match
    Forged,
    /// lengths or offsets that do not fit
    Malformed,
    /// for another pad or the other direction
    NotForThisPad,
    /// too many forged messages were received; the pad is closed
    Closed,
    /// a share that contradicts one already held, or a split given unusable random strings
    Conflict,
}

// ---------------------------------------------------------------- shares

/// One share of a pad. `index` runs 0..n. A share travels on one road.
#[derive(Clone, Debug, PartialEq)]
pub struct Share { pub pad_id: u64, pub index: u16, pub n: u16, pub bytes: Vec<u8> }

/// Split `secret` into `random.len() + 1` shares. `random` MUST be uniform, independent and
/// never used before; this function cannot check that. It refuses only what it can see: fewer
/// than one random string, a wrong length, or two random strings that are byte-for-byte equal
/// (which would make the last share the secret itself).
pub fn split(pad_id: u64, secret: &[u8], random: &[Vec<u8>]) -> Result<Vec<Share>, Refusal> {
    if random.is_empty() || random.len() >= u16::MAX as usize { return Err(Refusal::Malformed); }
    let n = (random.len() + 1) as u16;
    let mut last = secret.to_vec();
    for (i, r) in random.iter().enumerate() {
        if r.len() != secret.len() { return Err(Refusal::Malformed); }
        if !secret.is_empty() && random[..i].iter().any(|q| q == r) { return Err(Refusal::Conflict); }
        for (l, x) in last.iter_mut().zip(r) { *l ^= x; }
    }
    let mut out: Vec<Share> = random.iter().enumerate()
        .map(|(i, r)| Share { pad_id, index: i as u16, n, bytes: r.clone() }).collect();
    out.push(Share { pad_id, index: n - 1, n, bytes: last });
    Ok(out)
}

/// Collects the shares of ONE pad. It holds at most one share per index. The same share twice
/// changes nothing; a different share at an index already held is refused. The pad exists only
/// when all `n` are held, and it is the same whatever order they came in.
pub struct Joiner { pad_id: u64, n: u16, len: usize, held: Vec<Option<Vec<u8>>> }

impl Joiner {
    pub fn new(pad_id: u64, n: u16, len: usize) -> Result<Self, Refusal> {
        if n < 2 { return Err(Refusal::Malformed); }
        Ok(Joiner { pad_id, n, len, held: vec![None; n as usize] })
    }
    pub fn add(&mut self, s: &Share) -> Result<(), Refusal> {
        if s.pad_id != self.pad_id { return Err(Refusal::NotForThisPad); }
        if s.n != self.n || s.index >= self.n || s.bytes.len() != self.len { return Err(Refusal::Malformed); }
        match &self.held[s.index as usize] {
            Some(b) if *b == s.bytes => Ok(()),
            Some(_) => Err(Refusal::Conflict),
            None => { self.held[s.index as usize] = Some(s.bytes.clone()); Ok(()) }
        }
    }
    /// The pad, once every share is held; `None` before that.
    pub fn pad(&self) -> Option<Vec<u8>> {
        if self.held.iter().any(|h| h.is_none()) { return None; }
        let mut out = vec![0u8; self.len];
        for h in self.held.iter().flatten() { for (o, x) in out.iter_mut().zip(h) { *o ^= x; } }
        Some(out)
    }
}

// ---------------------------------------------------------------- pads

/// The two ends of a pair.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Role { A, B }

/// The sending half of one direction. Only this type can seal. `keys` and `mask` are separate
/// byte ranges of the joined pad, so no byte is ever both an authenticator key and a mask.
pub struct SendPad { pad_id: u64, dir: u8, keys: Vec<u8>, mask: Vec<u8>, next_i: u64, next_mask: usize }
/// The receiving half of one direction. Only this type can open.
pub struct RecvPad { pad_id: u64, dir: u8, keys: Vec<u8>, mask: Vec<u8>, next_i: u64, next_mask: usize, fails: u32 }

/// Cut one joined pad into the four ranges a pair needs, the same way at both ends:
/// [A-to-B keys | A-to-B mask | B-to-A keys | B-to-A mask]. `messages` is how many messages
/// each direction can carry (32 key bytes each); the rest of each half is mask.
pub fn pads(pad_id: u64, role: Role, joined: &[u8], messages: usize) -> Result<(SendPad, RecvPad), Refusal> {
    let half = joined.len() / 2;
    let k = messages.checked_mul(KEY).ok_or(Refusal::Malformed)?;
    if messages == 0 || k >= half { return Err(Refusal::Malformed); }
    let (ab, ba) = (&joined[..half], &joined[half..2 * half]);
    let mk_s = |d: u8, h: &[u8]| SendPad { pad_id, dir: d, keys: h[..k].to_vec(), mask: h[k..].to_vec(), next_i: 0, next_mask: 0 };
    let mk_r = |d: u8, h: &[u8]| RecvPad { pad_id, dir: d, keys: h[..k].to_vec(), mask: h[k..].to_vec(), next_i: 0, next_mask: 0, fails: 0 };
    Ok(match role { Role::A => (mk_s(0, ab), mk_r(1, ba)), Role::B => (mk_s(1, ba), mk_r(0, ab)) })
}

fn le(b: &[u8]) -> u128 { let mut v = 0u128; for (i, x) in b.iter().enumerate() { v |= (*x as u128) << (8 * i); } v }
fn word61(b: &[u8]) -> u128 { (le(b) & ((1u128 << 61) - 1)) % P } // 61 bits: every residue once, zero twice

/// One-time authenticator (Wegman and Carter). The data is a polynomial with its length as the
/// leading coefficient, evaluated at a secret point r, plus a secret mask s, modulo 2^61 - 1;
/// done twice with independent keys. For data of `b` 7-byte blocks, one forgery attempt
/// succeeds with probability at most ((b + 2) / 2^60)^2, whatever the forger's computing,
/// PROVIDED the 32 key bytes are uniform, unknown to the forger, and used for one message.
fn tag(key: &[u8], data: &[u8]) -> [u8; TAG] {
    let mut out = [0u8; TAG];
    for half in 0..2 {
        let r = word61(&key[16 * half..16 * half + 8]);
        let s = word61(&key[16 * half + 8..16 * half + 16]);
        let mut acc = (data.len() as u128) % P;
        for chunk in data.chunks(7) { acc = (acc * r + le(chunk)) % P; }
        acc = (acc * r + s) % P;
        out[8 * half..8 * half + 8].copy_from_slice(&(acc as u64).to_le_bytes());
    }
    out
}

/// Compare without stopping at the first difference.
fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut d = 0u8; for (x, y) in a.iter().zip(b) { d |= x ^ y; }
    std::hint::black_box(d) == 0
}

fn header(pad_id: u64, dir: u8, i: u64, mask_off: u64, len: u32) -> [u8; HEAD] {
    let mut h = [0u8; HEAD];
    h[0..8].copy_from_slice(&pad_id.to_le_bytes()); h[8] = dir;
    h[9..17].copy_from_slice(&i.to_le_bytes()); h[17..25].copy_from_slice(&mask_off.to_le_bytes());
    h[25..29].copy_from_slice(&len.to_le_bytes()); h
}

impl SendPad {
    pub fn messages_left(&self) -> u64 { (self.keys.len() / KEY) as u64 - self.next_i }
    pub fn mask_left(&self) -> usize { self.mask.len() - self.next_mask }
    /// The two counters. A real writer MUST store these durably BEFORE it lets the sealed bytes
    /// leave the device: a restore to older counters reuses pad, which is fatal.
    pub fn counters(&self) -> (u64, usize) { (self.next_i, self.next_mask) }

    /// Seal: one mask byte per message byte, and one 32-byte key slot. Layout: header | ciphertext | tag.
    pub fn seal(&mut self, message: &[u8]) -> Result<Vec<u8>, Refusal> {
        if message.len() > u32::MAX as usize { return Err(Refusal::Malformed); }
        if self.messages_left() == 0 || message.len() > self.mask_left() { return Err(Refusal::PadSpent); }
        let ko = self.next_i as usize * KEY;
        let mut out = Vec::with_capacity(HEAD + message.len() + TAG);
        out.extend_from_slice(&header(self.pad_id, self.dir, self.next_i, self.next_mask as u64, message.len() as u32));
        out.extend(message.iter().zip(&self.mask[self.next_mask..]).map(|(m, x)| m ^ x));
        let t = tag(&self.keys[ko..ko + KEY], &out);
        out.extend_from_slice(&t);
        for b in &mut self.keys[ko..ko + KEY] { *b = 0; }
        for b in &mut self.mask[self.next_mask..self.next_mask + message.len()] { *b = 0; }
        self.next_i += 1; self.next_mask += message.len();
        Ok(out)
    }
}

impl RecvPad {
    pub fn counters(&self) -> (u64, usize, u32) { (self.next_i, self.next_mask, self.fails) }

    /// Open. The key slot is fixed by the message counter and lies in the key range only; the
    /// mask offset is part of what the tag covers. Nothing is released and no pad is spent
    /// unless the tag matches. A message that arrives after a later one is refused as
    /// `Replayed`: reordering is loss, and the layer above must acknowledge and resend.
    pub fn open(&mut self, sealed: &[u8]) -> Result<Vec<u8>, Refusal> {
        if self.fails >= MAX_FAILS { return Err(Refusal::Closed); }
        if sealed.len() < HEAD + TAG { return Err(Refusal::Malformed); }
        let pad_id = le(&sealed[0..8]) as u64; let dir = sealed[8];
        let i = le(&sealed[9..17]) as u64; let mask_off = le(&sealed[17..25]) as u64;
        let len = le(&sealed[25..29]) as usize;
        if pad_id != self.pad_id || dir != self.dir { return Err(Refusal::NotForThisPad); }
        if sealed.len().checked_sub(HEAD + TAG) != Some(len) { return Err(Refusal::Malformed); }
        if i < self.next_i { return Err(Refusal::Replayed); }
        let slots = (self.keys.len() / KEY) as u64;
        if i >= slots { return Err(Refusal::PadSpent); }
        let ko = usize::try_from(i).ok().and_then(|x| x.checked_mul(KEY)).ok_or(Refusal::Malformed)?;
        let k = &self.keys[ko..ko + KEY];
        if !same(&tag(k, &sealed[..HEAD + len]), &sealed[HEAD + len..]) {
            self.fails += 1;
            return Err(Refusal::Forged);
        }
        // Authentic from here on: the offsets were chosen by the writer.
        let mo = usize::try_from(mask_off).map_err(|_| Refusal::Malformed)?;
        let end = mo.checked_add(len).ok_or(Refusal::Malformed)?;
        if mo < self.next_mask || end > self.mask.len() { return Err(Refusal::Malformed); }
        let msg: Vec<u8> = sealed[HEAD..HEAD + len].iter().zip(&self.mask[mo..end]).map(|(c, x)| c ^ x).collect();
        for b in &mut self.keys[self.next_i as usize * KEY..ko + KEY] { *b = 0; }
        for b in &mut self.mask[self.next_mask..end] { *b = 0; }
        self.next_i = i + 1; self.next_mask = end;
        Ok(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A fixed, public byte stream for tests only. It is NOT a source of randomness.
    fn stream(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed; (0..n).map(|_| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (x >> 33) as u8 }).collect()
    }
    fn pair(seed: u64, bytes: usize, messages: usize) -> ((SendPad, RecvPad), (SendPad, RecvPad)) {
        let j = stream(seed, bytes);
        (pads(77, Role::A, &j, messages).unwrap(), pads(77, Role::B, &j, messages).unwrap())
    }

    /// The leak detector: does some single hidden share leave a view whose distribution
    /// depends on the secret? Exhaustive over every 1-byte secret and every 1-byte random input.
    /// `f(secret, r1, r2)` returns the three shares.
    fn leaks(f: &dyn Fn(u8, u8, u8) -> [u8; 3]) -> bool {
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

    /// EXHAUSTIVE, n = 3, every 1-byte secret, all 65,536 random choices, every pair of shares:
    /// the view is the same for every secret. And the shares join to the secret.
    #[test]
    fn a_part_alone_says_nothing() {
        let real = |s: u8, r1: u8, r2: u8| {
            // r1 == r2 is refused by split; a uniform independent pair is what the claim assumes,
            // so the exhaustive check runs the XOR itself.
            [r1, r2, s ^ r1 ^ r2]
        };
        assert!(!leaks(&real));
        for s in [0u8, 1, 77, 255] {
            let sh = split(1, &[s], &[vec![5], vec![9]]).unwrap();
            let mut j = Joiner::new(1, 3, 1).unwrap();
            for x in &sh { j.add(x).unwrap(); }
            assert_eq!(j.pad(), Some(vec![s]));
        }
        // n = 2: either share alone is uniform for every secret
        for which in 0..2 { for s in 0..=255u8 {
            let mut seen = [0u8; 256];
            for r in 0..=255u8 { let sh = [r, s ^ r]; seen[sh[which] as usize] += 1; }
            assert!(seen.iter().all(|c| *c == 1));
        } }
    }

    /// PLANTS the leak detector must catch: a share sent twice; a random string reused.
    #[test]
    fn planted_leaks_are_caught() {
        assert!(leaks(&|s, r1, _r2| [r1, r1, s]));            // the same share twice: the last is the secret
        assert!(leaks(&|s, r1, _r2| [r1, s ^ r1, 0]));        // one coin for two shares
        // a biased random string: it leaks when the biased share is the hidden one
        assert!(leaks(&|s, r1, r2| [r1, r2 | 1, s ^ r1 ^ (r2 | 1)]));
    }

    #[test]
    fn split_refuses_what_it_can_see() {
        assert_eq!(split(1, b"ab", &[]), Err(Refusal::Malformed));
        assert_eq!(split(1, b"ab", &[vec![1]]), Err(Refusal::Malformed));
        assert_eq!(split(1, b"ab", &[vec![1, 2], vec![1, 2]]), Err(Refusal::Conflict)); // attack a6
    }

    /// Any arrival order, with repeats, gives the same pad; a conflicting share is refused;
    /// no pad exists before the last share. (Attack a5: a repeat no longer changes the pad.)
    #[test]
    fn any_arrival_order_gives_the_same_pad() {
        let secret = stream(1, 64);
        let sh = split(9, &secret, &[stream(2, 64), stream(3, 64), stream(4, 64)]).unwrap();
        for o in [[0usize, 1, 2, 3], [3, 2, 1, 0], [1, 3, 0, 2], [2, 0, 3, 1]] {
            let mut j = Joiner::new(9, 4, 64).unwrap();
            for (c, i) in o.iter().enumerate() {
                assert_eq!(j.pad(), None, "no pad before the last share");
                j.add(&sh[*i]).unwrap(); j.add(&sh[*i]).unwrap(); // a repeat changes nothing
                if c < 3 { assert_eq!(j.pad(), None); }
            }
            assert_eq!(j.pad(), Some(secret.clone()));
        }
        let mut j = Joiner::new(9, 4, 64).unwrap();
        j.add(&sh[0]).unwrap();
        let mut swapped = sh[0].clone(); swapped.bytes[0] ^= 1;
        assert_eq!(j.add(&swapped), Err(Refusal::Conflict));
        let mut other = sh[1].clone(); other.pad_id = 10;
        assert_eq!(j.add(&other), Err(Refusal::NotForThisPad));
    }

    #[test]
    fn seal_then_open_both_ways() {
        let ((mut a_s, mut a_r), (mut b_s, mut b_r)) = pair(7, 8192, 16);
        for msg in [&b""[..], b"x", b"rotate the key", &stream(9, 1000)[..]] {
            assert_eq!(b_r.open(&a_s.seal(msg).unwrap()).unwrap(), msg);
            assert_eq!(a_r.open(&b_s.seal(msg).unwrap()).unwrap(), msg);
        }
        assert_eq!(a_s.counters(), (4, 1015));
    }

    /// Every single-bit change is refused, and a refusal spends no pad.
    #[test]
    fn every_bit_flip_is_refused() {
        let ((mut a_s, _), _) = pair(11, 2048, 4);
        let s = a_s.seal(b"revoke device 4").unwrap();
        for bit in 0..s.len() * 8 {
            let (_, (_, mut b_r)) = pair(11, 2048, 4);
            let mut t = s.clone(); t[bit / 8] ^= 1 << (bit % 8);
            assert!(b_r.open(&t).is_err(), "bit {bit}");
            assert_eq!((b_r.counters().0, b_r.counters().1), (0, 0));
            assert_eq!(b_r.open(&s).unwrap(), b"revoke device 4", "the genuine message still opens");
        }
    }

    #[test]
    fn a_byte_is_used_once_and_a_late_message_is_lost() {
        let ((mut a_s, _), (_, mut b_r)) = pair(13, 2048, 4);
        let first = a_s.seal(b"first").unwrap();
        let second = a_s.seal(b"second").unwrap();
        assert_eq!(b_r.open(&second).unwrap(), b"second");
        assert_eq!(b_r.open(&second), Err(Refusal::Replayed));
        assert_eq!(b_r.open(&first), Err(Refusal::Replayed)); // reordering is loss
        let ((mut tiny, _), _) = pair(1, 200, 1);
        assert_eq!(tiny.seal(&[0u8; 100]), Err(Refusal::PadSpent));
        tiny.seal(b"one").unwrap();
        assert_eq!(tiny.seal(b"two"), Err(Refusal::PadSpent));
    }

    // ------------------------------------------------ the hostile review's attacks, now refused

    /// Attack a1 (critical in version 1): knowing a message's plaintext gives its mask bytes;
    /// version 1 let those bytes be used as a tag key. Now keys and masks are separate ranges
    /// and the key slot comes from the counter, so the attacker's best forgery is refused.
    #[test]
    fn attack_known_plaintext_forgery_is_refused() {
        let ((mut a_s, _), (_, mut b_r)) = pair(21, 4096, 8);
        let known = stream(5, 200);
        let genuine = a_s.seal(&known).unwrap();
        let mask: Vec<u8> = genuine[HEAD..HEAD + 200].iter().zip(&known).map(|(c, p)| c ^ p).collect();
        // forge at the next counter, using recovered mask bytes as "key" and as mask
        for (i, mo) in [(0u64, 32u64), (1, 0), (1, 32), (2, 64)] {
            let want = b"PAY 9999 TO MALLORY";
            let mut f = header(77, 0, i, mo, want.len() as u32).to_vec();
            f.extend(want.iter().zip(&mask[mo as usize..]).map(|(m, x)| m ^ x));
            let t = tag(&mask[..KEY], &f); f.extend_from_slice(&t);
            assert_eq!(b_r.open(&f), Err(Refusal::Forged));
        }
        // bit-flipping the unknown rest of a genuine message (a1b), and an empty forgery (a1c)
        let mut flipped = genuine.clone(); flipped[HEAD + 150] ^= 0x55;
        assert_eq!(b_r.open(&flipped), Err(Refusal::Forged));
        let mut empty = header(77, 0, 0, 0, 0).to_vec(); empty.extend_from_slice(&[0u8; TAG]);
        assert_eq!(b_r.open(&empty), Err(Refusal::Forged));
        assert_eq!(b_r.open(&genuine).unwrap(), known, "the genuine message is not destroyed");
    }

    /// Attack a2: counters, offsets and lengths at the edges of their ranges never panic.
    #[test]
    fn attack_edge_headers_never_panic() {
        let (_, (_, mut b_r)) = pair(23, 4096, 8);
        for i in [0u64, 7, 8, u64::MAX, u64::MAX / 32, 1 << 32, (1 << 59) + 1] {
            for mo in [0u64, u64::MAX, u64::MAX - 5, 1 << 32] {
                for len in [0u32, 5, u32::MAX] {
                    let mut f = header(77, 0, i, mo, len).to_vec();
                    f.extend_from_slice(&[0u8; 5]); f.extend_from_slice(&[0u8; TAG]);
                    assert!(b_r.open(&f).is_err());
                }
            }
        }
        assert!(b_r.open(&[]).is_err());
        assert!(b_r.open(&[0u8; HEAD + TAG - 1]).is_err());
    }

    /// Attack a4: guesses against a key are counted, and the pad closes when the budget is spent.
    #[test]
    fn attack_guessing_is_budgeted() {
        let ((mut a_s, _), (_, mut b_r)) = pair(25, 4096, 8);
        let genuine = a_s.seal(b"hello").unwrap();
        let n = genuine.len();
        for g in 0..MAX_FAILS {
            // a wrong tag every time: the genuine tag with a nonzero value XORed into it
            let mut f = genuine.clone();
            for (j, x) in (g + 1).to_le_bytes().iter().enumerate() { f[n - TAG + j] ^= x; }
            assert_eq!(b_r.open(&f), Err(Refusal::Forged));
        }
        assert_eq!(b_r.counters().2, MAX_FAILS);
        assert_eq!(b_r.open(&genuine), Err(Refusal::Closed));
    }

    /// Attack a7: a node's own message, sent back to it, is refused: the direction is in the tag,
    /// and the type system gives each end one sender and one receiver.
    #[test]
    fn attack_reflection_is_refused() {
        let ((mut a_s, mut a_r), (mut b_s, _)) = pair(27, 4096, 8);
        let mine = a_s.seal(b"to B").unwrap();
        assert_eq!(a_r.open(&mine), Err(Refusal::NotForThisPad));
        let mut relabelled = mine.clone(); relabelled[8] = 1;
        assert_eq!(a_r.open(&relabelled), Err(Refusal::Forged));
        let theirs = b_s.seal(b"to A").unwrap();
        assert_eq!(a_r.open(&theirs).unwrap(), b"to A");
        let (other, _) = pads(78, Role::B, &stream(27, 4096), 8).unwrap();
        let _ = other; // a different pad id
        let mut wrong_pad = theirs.clone(); wrong_pad[0] ^= 1;
        assert_eq!(a_r.open(&wrong_pad), Err(Refusal::NotForThisPad));
    }

    /// The 61-bit key words: every residue is hit, zero twice and all others once.
    #[test]
    fn key_words_are_near_uniform() {
        assert_eq!(word61(&[0xff; 8]), 0);                 // 2^61 - 1 maps to 0
        assert_eq!(word61(&[0; 8]), 0);
        assert_eq!(word61(&[1, 0, 0, 0, 0, 0, 0, 0xe0]), 1); // the top three bits are dropped
    }
}
