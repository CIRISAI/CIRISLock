//! CIRISLock, reference, version 5. Standard library only. No hash, no key exchange, no signature.
//!
//! Version 1 let a message choose where its authenticator key was read from (reports/ATTACK_REPORT_1.md).
//! Version 2 fixed that and was broken again (reports/ATTACK_REPORT_2.md): its tag covered the ciphertext,
//! so two ends whose pads differed (one road tampered while the pad was made) accepted altered
//! plaintext; it could not resume after a restart; its layout was a free parameter; its joiner
//! kept whichever share came first. Version 3 answered those; a third review (reports/ATTACK_REPORT_3.md)
//! found no break of the core and four faults: a counter rolled back over wiped bytes met an
//! all-zero key; stamped growth depended on arrival order; one sentence about confirmation
//! promised more than the code; and a half-loaded state was accepted. Version 4 answered them.
//! A fourth review (reports/ATTACK_REPORT_4.md) found no break of the core and three faults: a
//! writer whose MASK counter was rolled back over wiped bytes sealed with a mask of zeros, so
//! the message left in the clear; a reader that reached its failure limit kept its pad until
//! the next message came; and three copies of pad bytes were left unwiped. Version 5 answers
//! them: a spent key slot now records the mask counter, and a state whose two counters do not
//! agree with it is refused when loaded.
//! Every attack the reference CAN refuse is a test below. Three cannot be refused by any code
//! here and are conditions instead: random strings that are not random, a state loaded from an
//! older save, and storage that keeps what was wiped.
//!
//! Operations: `split`, `Joiner`, `pads`, `SendPad::{confirm, seal, stamp, save, load}`,
//! `RecvPad::{open, check, save, load}`.
//! Everything is XOR, arithmetic modulo the prime 2^61 - 1, and, for the print alone,
//! multiplication in the field of 2^128 elements.
//! Random bytes are an INPUT: this file never makes any.
//!
//! WHY A PART ALONE SAYS NOTHING. Fix a secret s and all the random shares but one. As the
//! remaining random share x runs over every value once, the last share s XOR (the others) XOR x
//! also runs over every value once, because XOR with a fixed value is a bijection. So whichever
//! single share is hidden, the ones that are seen take each joint value equally often for every
//! s. This needs the n - 1 random inputs to be uniform, independent and used once, and nothing
//! else. (Machine-checked for any finite commutative group in lean/Lock.lean.)
//!
//! WHY A FORGERY IS REFUSED. The tag of data d under a key slot (r1, s1, r2, s2) is, twice over
//! with independent keys, t = len * r^(b+1) + d_1 * r^b + ... + d_b * r + s (mod p), where d_1..d_b
//! are the 7-byte blocks of d and len its length. Distinct d give distinct polynomials (the
//! header has fixed length, blocks are below p, and the length is the leading coefficient).
//! Each of r and s is 61 bits of pad reduced mod p, so every residue has weight 2^-61 and zero
//! has twice that. Someone who has seen NO tag under the slot must hit t = f(r) + s with s
//! unknown: at most 2 / 2^61 per half. Someone who has seen ONE genuine (d, t) and offers
//! (d', t') succeeds exactly when f_d(r) - f_d'(r) = t - t', a nonzero polynomial of degree at
//! most b + 1 with b the larger block count, so for each t at most b + 1 values of r. Having seen
//! t, the forger knows r is likelier where s would be zero, so the count is taken over every
//! pair (r, s), grouped by the t it shows: the pairs on which a forgery succeeds weigh at most
//! p * (b + 2) / 2^122 where s is not zero, and at most 2^-61 more where it is. That is below
//! (b + 3) / (2^61 - 1) per half. The halves have independent keys, so one attempt succeeds with
//! probability at most ((b + 3) / (2^61 - 1))^2. MAX_LEN caps b at 149,801, so one attempt is
//! below 2^-87, and the MAX_FAILS attempts a receiver tolerates are together below 2^-71, for
//! each direction of each pad, PROVIDED the counters and the failure count are never rolled
//! back. This holds whatever the forger's computing.
//!
//! WHY TWO PADS THAT DIFFER HAVE DIFFERENT PRINTS. Whoever changes a share on its road adds a
//! difference of its own choosing to the far end's pad, by XOR, without seeing the pad. The
//! print is made so that XOR is its arithmetic: in the field of 2^128 elements addition IS XOR.
//! The pad's first 32 bytes are two field elements K and W, used for the print and for nothing
//! else. All the rest of the pad, used or not, is cut into 16-byte blocks D_1..D_b (a short
//! block, if any, first). The print is
//!     D_1 * K^(b+1) + D_2 * K^b + ... + D_b * K^2 + W * K.
//! Write Q for the part without W, so the print is p = Q(K) + W * K. It travels sealed. Let
//! the far pad be the near pad plus a difference (k, w, E) that is not all zero, and let c be
//! any value the changer names: by adding c to the sealed print on its way it can make the far
//! end compare its own print with p + c. The far end confirms only if the two prints differ by
//! exactly c. Give the changer more than it has: every byte of the pad but K and W, and p too.
//! For each K that is not zero exactly one W gives p, so what it sees leaves K uniform over
//! the nonzero values (p = 0 or K = 0 has probability below 2^-126 and is counted as a loss).
//!   - k = 0: with K fixed the print is linear in (W, D), so the difference of the prints is
//!     the print of (w, E) alone: a polynomial in K, not zero, with no constant term and degree
//!     at most b + 1. It equals c for at most b + 1 values of K.
//!   - k not 0: put W = (p + Q(K)) / K into the difference and multiply by K. The result is a
//!     polynomial in K of degree at most b + 2 whose constant term is p * k, which is not zero.
//!     The difference equals c for at most b + 2 values of K.
//! So two ends whose pads have one length (the joiner fixes it before it takes a share) and
//! differ in ANY bit confirm each other with probability at most (b + 7) / 2^128: below 2^-111
//! for a pad of 1 MiB and below 2^-101 at the cap, whatever the changer's computing. This needs
//! K and W to be uniform, unseen by whoever chose the difference and by whoever names c, and
//! used for nothing else. It does not rest on the tag or the mask of the message that carries
//! the print.

/// The prime 2^61 - 1.
const P: u128 = (1u128 << 61) - 1;
/// Bytes of authenticator key per message.
pub const KEY: usize = 32;
/// Header: pad id (8) | direction (1) | kind (1) | counter (8) | mask offset (8) | length (4).
pub const HEAD: usize = 30;
pub const TAG: usize = 16;
/// Failed opens a receive pad tolerates before it closes for good.
pub const MAX_FAILS: u32 = 1 << 16;
/// Longest message or stamped data, in bytes.
pub const MAX_LEN: usize = 1 << 20;
/// The layout is a function of the pad's length alone: one key slot for every 256 bytes of each
/// direction's half. Neither end chooses it, so the ends cannot disagree.
pub const SLOT_EVERY: usize = 256;
/// Longest joined pad, in bytes. The print's bound grows with the pad: at this cap two pads that
/// differ in any bit confirm each other with probability below 2^-101.
pub const MAX_PAD: usize = 1 << 30;

const SEALED: u8 = 0;
const STAMP: u8 = 1;
const CONFIRM: u8 = 2;

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Refusal {
    /// not enough pad left
    PadSpent,
    /// a counter already passed: a replay, or a message that arrived after a later one
    Replayed,
    /// the authenticator does not match (also returned for a counter or offset out of range)
    Forged,
    /// the bytes do not have the shape of a message, or a saved state is not well formed
    Malformed,
    /// for another pad or the other direction
    NotForThisPad,
    /// too many forged messages were received; the pad is closed
    Closed,
    /// two different shares for one place, or two ends whose pads are not the same
    Conflict,
    /// the pad has not been confirmed yet
    Unconfirmed,
    /// not every share has arrived yet
    NotReady,
}

fn wipe(b: &mut [u8]) { for x in b.iter_mut() { *x = 0; } std::hint::black_box(&b); }
/// True when every byte is zero, without stopping at the first that is not.
fn all_zero(b: &[u8]) -> bool { let mut d = 0u8; for x in b { d |= x; } std::hint::black_box(d) == 0 }
/// A key slot's first MARK bytes are all zero only if it was wiped (a real slot's are, with
/// probability 2^-192), so such a slot is a spent slot. Its last 8 bytes then hold the mask
/// counter as it stood when the slot was spent, which is public: it travels in every header.
const MARK: usize = KEY - 8;
fn spent(slot: &[u8]) -> bool { all_zero(&slot[..MARK]) }
fn spend(slot: &mut [u8], mask_counter: usize) { wipe(slot); slot[MARK..].copy_from_slice(&(mask_counter as u64).to_le_bytes()); }

// ---------------------------------------------------------------- shares

/// One share of a pad. `index` runs 0..n. A share travels on one road.
#[derive(Clone, Debug, PartialEq)]
pub struct Share { pub pad_id: u64, pub index: u16, pub n: u16, pub bytes: Vec<u8> }

/// Split `secret` into `random.len() + 1` shares. `random` MUST be uniform, independent and
/// never used before. This function cannot check that and does not try: a check that redraws
/// would itself bias the shares.
pub fn split(pad_id: u64, secret: &[u8], random: &[Vec<u8>]) -> Result<Vec<Share>, Refusal> {
    if random.is_empty() || random.len() >= u16::MAX as usize { return Err(Refusal::Malformed); }
    let n = (random.len() + 1) as u16;
    let mut last = secret.to_vec();
    for r in random {
        if r.len() != secret.len() { return Err(Refusal::Malformed); }
        for (l, x) in last.iter_mut().zip(r) { *l ^= x; }
    }
    let mut out: Vec<Share> = random.iter().enumerate()
        .map(|(i, r)| Share { pad_id, index: i as u16, n, bytes: r.clone() }).collect();
    out.push(Share { pad_id, index: n - 1, n, bytes: last });
    Ok(out)
}

/// Collects the shares of ONE pad: at most one share per index. The same share twice changes
/// nothing. Two DIFFERENT shares for one index poison the joiner for good, whichever came first,
/// so the outcome does not depend on the order in which shares arrive BEFORE `take`: the round
/// is void and must be run again. A second share that arrives after `take` is too late to void
/// it: if the first was the false one, the pad taken differs from the far end's, and it is the
/// print that shows it (`pads`).
pub struct Joiner { pad_id: u64, n: u16, len: usize, held: Vec<Option<Vec<u8>>>, poisoned: bool }

impl Joiner {
    pub fn new(pad_id: u64, n: u16, len: usize) -> Result<Self, Refusal> {
        if n < 2 { return Err(Refusal::Malformed); }
        Ok(Joiner { pad_id, n, len, held: vec![None; n as usize], poisoned: false })
    }
    pub fn add(&mut self, s: &Share) -> Result<(), Refusal> {
        if self.poisoned { return Err(Refusal::Conflict); }
        if s.pad_id != self.pad_id { return Err(Refusal::NotForThisPad); }
        if s.n != self.n || s.index >= self.n || s.bytes.len() != self.len { return Err(Refusal::Malformed); }
        let slot = &mut self.held[s.index as usize];
        match slot {
            Some(b) if same(b, &s.bytes) => Ok(()),
            Some(_) => { self.poisoned = true; Err(Refusal::Conflict) }
            None => { *slot = Some(s.bytes.clone()); Ok(()) }
        }
    }
    pub fn ready(&self) -> bool { !self.poisoned && self.held.iter().all(|h| h.is_some()) }
    /// Every share in place order, with the pad's name and count: what a growth round stamps.
    /// It holds every share, and so the whole pad: the caller MUST wipe it after use.
    pub fn round_bytes(&self) -> Result<Vec<u8>, Refusal> {
        if self.poisoned { return Err(Refusal::Conflict); }
        if !self.ready() { return Err(Refusal::NotReady); }
        let mut v = Vec::new();
        v.extend_from_slice(&self.pad_id.to_le_bytes()); v.extend_from_slice(&self.n.to_le_bytes());
        v.extend_from_slice(&(self.len as u64).to_le_bytes());
        for h in self.held.iter().flatten() { v.extend_from_slice(h); }
        Ok(v)
    }
    /// The pad, once every share is held; the shares are then wiped. Before that it refuses
    /// with `NotReady` and keeps what it holds.
    pub fn take(&mut self) -> Result<Vec<u8>, Refusal> {
        if self.poisoned { return Err(Refusal::Conflict); }
        if !self.ready() { return Err(Refusal::NotReady); }
        let mut out = vec![0u8; self.len];
        for h in self.held.iter().flatten() { for (o, x) in out.iter_mut().zip(h) { *o ^= x; } }
        self.clear(); self.poisoned = true; // one pad per joiner
        Ok(out)
    }
    fn clear(&mut self) { for h in self.held.iter_mut().flatten() { wipe(h); } }
}
impl Drop for Joiner { fn drop(&mut self) { self.clear(); } }

// ---------------------------------------------------------------- arithmetic

fn le(b: &[u8]) -> u128 { let mut v = 0u128; for (i, x) in b.iter().enumerate() { v |= (*x as u128) << (8 * i); } v }

/// Reduce modulo 2^61 - 1 without a division: fold the high bits down, then one masked subtract.
fn red(x: u128) -> u128 {
    let y = (x & P) + (x >> 61);
    let y = (y & P) + (y >> 61);
    let y = (y & P) + (y >> 61);
    let ge = ((y >= P) as u128).wrapping_neg();
    y - (P & ge)
}
fn word61(b: &[u8]) -> u128 { red(le(b) & P) } // 61 bits: every residue once, zero twice

fn tag(key: &[u8], data: &[u8]) -> [u8; TAG] {
    let mut out = [0u8; TAG];
    for half in 0..2 {
        let r = word61(&key[16 * half..16 * half + 8]);
        let s = word61(&key[16 * half + 8..16 * half + 16]);
        let mut acc = red(data.len() as u128);
        for chunk in data.chunks(7) { acc = red(acc * r + le(chunk)); }
        acc = red(acc * r + s);
        out[8 * half..8 * half + 8].copy_from_slice(&(acc as u64).to_le_bytes());
    }
    out
}

/// Multiply in the field of 2^128 elements: polynomials over bits, modulo
/// x^128 + x^7 + x^2 + x + 1. Bit i of the number is the coefficient of x^i. No branch and no
/// table depends on the operands.
fn gf_mul(mut a: u128, mut b: u128) -> u128 {
    let mut r = 0u128;
    for _ in 0..128 {
        r ^= a & 0u128.wrapping_sub(b & 1);
        let carry = 0u128.wrapping_sub(a >> 127);
        a = (a << 1) ^ (0x87 & carry);
        b >>= 1;
    }
    r
}

/// The print of a pad, as the head of this file sets out. `key` is the pad's first 32 bytes
/// (K, then W); `data` is every other byte of the pad, used or not. A short block goes FIRST and
/// W goes last.
fn print_of(key: &[u8], data: &[u8]) -> [u8; TAG] {
    let k = le(&key[..16]);
    let short = data.len() % 16;
    let mut acc = if short == 0 { 0 } else { gf_mul(le(&data[..short]), k) };
    for block in data[short..].chunks(16) { acc = gf_mul(acc ^ le(block), k); }
    gf_mul(acc ^ le(&key[16..32]), k).to_le_bytes()
}

/// Compare without stopping at the first difference.
fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut d = 0u8; for (x, y) in a.iter().zip(b) { d |= x ^ y; }
    std::hint::black_box(d) == 0
}

fn header(pad_id: u64, dir: u8, kind: u8, i: u64, mask_off: u64, len: u32) -> [u8; HEAD] {
    let mut h = [0u8; HEAD];
    h[0..8].copy_from_slice(&pad_id.to_le_bytes()); h[8] = dir; h[9] = kind;
    h[10..18].copy_from_slice(&i.to_le_bytes()); h[18..26].copy_from_slice(&mask_off.to_le_bytes());
    h[26..30].copy_from_slice(&len.to_le_bytes()); h
}

// ---------------------------------------------------------------- pads

/// The two ends of a pair.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Role { A, B }

/// The sending half of one direction. Only this type can seal or stamp.
pub struct SendPad { pad_id: u64, dir: u8, print: [u8; TAG], keys: Vec<u8>, mask: Vec<u8>, next_i: u64, next_mask: usize, confirm_sent: bool }
/// The receiving half of one direction. Only this type can open or check.
pub struct RecvPad { pad_id: u64, dir: u8, print: [u8; TAG], keys: Vec<u8>, mask: Vec<u8>, next_i: u64, next_mask: usize, fails: u32, confirmed: bool, poisoned: bool }

impl Drop for SendPad { fn drop(&mut self) { wipe(&mut self.keys); wipe(&mut self.mask); } }
impl Drop for RecvPad { fn drop(&mut self) { wipe(&mut self.keys); wipe(&mut self.mask); } }

/// Cut one joined pad into its parts, the same way at both ends, as a function of its length
/// alone: [print key: 32 | A-to-B keys | A-to-B mask | B-to-A keys | B-to-A mask].
/// The PRINT of a pad is 16 bytes made from EVERY bit of it (`print_of`).
/// Each end sends its print, sealed, before anything else; an end that receives a print
/// different from its own knows the two pads differ and closes. Consumes and wipes `joined`.
pub fn pads(pad_id: u64, role: Role, mut joined: Vec<u8>) -> Result<(SendPad, RecvPad), Refusal> {
    if joined.len() < KEY + 4 * SLOT_EVERY || joined.len() > MAX_PAD { wipe(&mut joined); return Err(Refusal::Malformed); }
    let half = (joined.len() - KEY) / 2;
    let slots = half / SLOT_EVERY;                 // at least 2
    let k = slots * KEY;
    let print = print_of(&joined[..KEY], &joined[KEY..]);
    let (ab, ba) = (joined[KEY..KEY + half].to_vec(), joined[KEY + half..KEY + 2 * half].to_vec());
    wipe(&mut joined);
    let mk_s = |d: u8, h: &[u8]| SendPad { pad_id, dir: d, print, keys: h[..k].to_vec(), mask: h[k..].to_vec(), next_i: 0, next_mask: 0, confirm_sent: false };
    let mk_r = |d: u8, h: &[u8]| RecvPad { pad_id, dir: d, print, keys: h[..k].to_vec(), mask: h[k..].to_vec(), next_i: 0, next_mask: 0, fails: 0, confirmed: false, poisoned: false };
    let out = match role { Role::A => (mk_s(0, &ab), mk_r(1, &ba)), Role::B => (mk_s(1, &ba), mk_r(0, &ab)) };
    let (mut ab, mut ba) = (ab, ba); wipe(&mut ab); wipe(&mut ba);
    Ok(out)
}

/// A stored state must have the shape `pads` gives; every key slot below its key counter must
/// be spent; every mask byte below its mask counter must be wiped; and the last spent slot must
/// record that same mask counter. So a state whose key counter lags meets a spent slot when
/// used, and a state whose mask counter lags or leads is refused here. A `dead` state (closed
/// or poisoned) holds no pad at all.
fn state_ok(keys: &[u8], mask: &[u8], next_i: u64, next_mask: usize, dead: bool) -> bool {
    let half = keys.len() + mask.len();
    if !(keys.len() % KEY == 0 && half / SLOT_EVERY >= 2 && keys.len() / KEY == half / SLOT_EVERY
        && next_i <= (keys.len() / KEY) as u64 && next_mask <= mask.len()) { return false; }
    if dead { return all_zero(keys) && all_zero(mask); }
    let n = next_i as usize;
    let mut ok = all_zero(&mask[..next_mask]);
    for i in 0..n { ok &= spent(&keys[i * KEY..(i + 1) * KEY]); }
    let recorded = if n == 0 { 0 } else { le(&keys[n * KEY - 8..n * KEY]) };
    ok && recorded == next_mask as u128
}

fn put(v: &mut Vec<u8>, b: &[u8]) { v.extend_from_slice(&(b.len() as u64).to_le_bytes()); v.extend_from_slice(b); }
fn get<'a>(b: &'a [u8], at: &mut usize) -> Result<&'a [u8], Refusal> {
    let n = usize::try_from(le(b.get(*at..*at + 8).ok_or(Refusal::Malformed)?)).map_err(|_| Refusal::Malformed)?;
    let end = (*at + 8).checked_add(n).ok_or(Refusal::Malformed)?;
    let out = b.get(*at + 8..end).ok_or(Refusal::Malformed)?; *at = end; Ok(out)
}

impl SendPad {
    pub fn messages_left(&self) -> u64 { (self.keys.len() / KEY) as u64 - self.next_i }
    pub fn mask_left(&self) -> usize { self.mask.len() - self.next_mask }

    /// The whole state, to be stored durably. A writer MUST store this BEFORE it lets sealed
    /// bytes leave the device, and must never load a state older than the newest it stored:
    /// that reuses pad, which is fatal, and this file cannot detect it.
    pub fn save(&self) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&self.pad_id.to_le_bytes()); v.push(self.dir); v.push(self.confirm_sent as u8);
        v.extend_from_slice(&self.next_i.to_le_bytes()); v.extend_from_slice(&(self.next_mask as u64).to_le_bytes());
        v.extend_from_slice(&self.print); put(&mut v, &self.keys); put(&mut v, &self.mask); v
    }
    pub fn load(b: &[u8]) -> Result<Self, Refusal> {
        if b.len() < 26 + TAG { return Err(Refusal::Malformed); }
        let mut at = 26 + TAG;
        let keys = get(b, &mut at)?.to_vec(); let mask = get(b, &mut at)?.to_vec();
        let next_i = le(&b[10..18]) as u64; let next_mask = usize::try_from(le(&b[18..26])).map_err(|_| Refusal::Malformed)?;
        if at != b.len() || b[8] > 1 || b[9] > 1 || (keys.len() / KEY) as u64 > u32::MAX as u64 || next_i > (keys.len() / KEY) as u64 || !state_ok(&keys, &mask, next_i, next_mask, false) || ((b[9] == 1) && next_i == 0) {
            let (mut keys, mut mask) = (keys, mask); wipe(&mut keys); wipe(&mut mask);
            return Err(Refusal::Malformed);
        }
        let mut print = [0u8; TAG]; print.copy_from_slice(&b[26..26 + TAG]);
        Ok(SendPad { pad_id: le(&b[0..8]) as u64, dir: b[8], confirm_sent: b[9] == 1, next_i, next_mask, print, keys, mask })
    }

    fn emit(&mut self, kind: u8, body: &[u8], masked: bool) -> Result<Vec<u8>, Refusal> {
        if body.len() > MAX_LEN { return Err(Refusal::Malformed); }
        if self.messages_left() == 0 || (masked && body.len() > self.mask_left()) { return Err(Refusal::PadSpent); }
        let ko = self.next_i as usize * KEY;
        if spent(&self.keys[ko..ko + KEY]) { return Err(Refusal::PadSpent); } // a spent slot is never used again
        let head = header(self.pad_id, self.dir, kind, self.next_i, self.next_mask as u64, body.len() as u32);
        // the tag covers the header and the PLAINTEXT (or the public data of a stamp)
        let mut tagged = head.to_vec(); tagged.extend_from_slice(body);
        let t = tag(&self.keys[ko..ko + KEY], &tagged);
        wipe(&mut tagged);
        let mut out = head.to_vec();
        if masked {
            out.extend(body.iter().zip(&self.mask[self.next_mask..]).map(|(m, x)| m ^ x));
            wipe(&mut self.mask[self.next_mask..self.next_mask + body.len()]);
            self.next_mask += body.len();
        }
        out.extend_from_slice(&t);
        spend(&mut self.keys[ko..ko + KEY], self.next_mask);
        self.next_i += 1;
        Ok(out)
    }

    /// The pad's print, sealed. Send it before anything else; it may be sent again at any time.
    pub fn confirm(&mut self) -> Result<Vec<u8>, Refusal> {
        let p = self.print; let out = self.emit(CONFIRM, &p, true)?; self.confirm_sent = true; Ok(out)
    }
    /// Seal: one mask byte per message byte, and one key slot. Layout: header | ciphertext | tag.
    pub fn seal(&mut self, message: &[u8]) -> Result<Vec<u8>, Refusal> {
        if !self.confirm_sent { return Err(Refusal::Unconfirmed); }
        self.emit(SEALED, message, true)
    }
    /// Stamp: prove the origin of data that is NOT hidden (it travels beside the stamp). Costs one
    /// key slot and no mask. A growth round is admitted with ONE stamp over `Joiner::round_bytes`,
    /// checked after every share has arrived, so the shares may arrive in any order.
    pub fn stamp(&mut self, public: &[u8]) -> Result<Vec<u8>, Refusal> {
        if !self.confirm_sent { return Err(Refusal::Unconfirmed); }
        self.emit(STAMP, public, false)
    }
}

impl RecvPad {
    pub fn confirmed(&self) -> bool { self.confirmed }
    pub fn fails(&self) -> u32 { self.fails }

    /// The whole state, to be stored durably after every accepted message AND every failure.
    /// Loading an older state lets old messages open again and resets the failure budget.
    pub fn save(&self) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&self.pad_id.to_le_bytes()); v.push(self.dir);
        v.push(self.confirmed as u8 | (self.poisoned as u8) << 1);
        v.extend_from_slice(&self.next_i.to_le_bytes()); v.extend_from_slice(&(self.next_mask as u64).to_le_bytes());
        v.extend_from_slice(&self.fails.to_le_bytes());
        v.extend_from_slice(&self.print); put(&mut v, &self.keys); put(&mut v, &self.mask); v
    }
    pub fn load(b: &[u8]) -> Result<Self, Refusal> {
        if b.len() < 30 + TAG { return Err(Refusal::Malformed); }
        let mut at = 30 + TAG;
        let keys = get(b, &mut at)?.to_vec(); let mask = get(b, &mut at)?.to_vec();
        let next_i = le(&b[10..18]) as u64; let next_mask = usize::try_from(le(&b[18..26])).map_err(|_| Refusal::Malformed)?;
        let fails = le(&b[26..30]) as u32;
        let dead = b[9] & 2 == 2 || fails >= MAX_FAILS;
        if at != b.len() || b[8] > 1 || b[9] > 3 || next_i > (keys.len() / KEY) as u64 || fails > MAX_FAILS || !state_ok(&keys, &mask, next_i, next_mask, dead) || ((b[9] & 1 == 1) && next_i == 0) {
            let (mut keys, mut mask) = (keys, mask); wipe(&mut keys); wipe(&mut mask);
            return Err(Refusal::Malformed);
        }
        let mut print = [0u8; TAG]; print.copy_from_slice(&b[30..30 + TAG]);
        Ok(RecvPad { pad_id: le(&b[0..8]) as u64, dir: b[8], confirmed: b[9] & 1 == 1, poisoned: b[9] & 2 == 2,
            next_i, next_mask, fails, print, keys, mask })
    }

    /// Count one forgery. At the limit the pad is wiped at once, so a state saved after the last
    /// failure holds no pad.
    fn fail(&mut self) -> Refusal {
        self.fails += 1;
        if self.fails >= MAX_FAILS { wipe(&mut self.keys); wipe(&mut self.mask); }
        Refusal::Forged
    }

    /// Everything a message says about itself is checked before any pad byte is trusted to it.
    /// Returns the kind, the counter, the key offset, the mask range and the body length.
    fn admit(&mut self, head: &[u8], body_len: usize) -> Result<(u8, u64, usize, usize, usize), Refusal> {
        if self.poisoned { return Err(Refusal::Conflict); }
        if self.fails >= MAX_FAILS { wipe(&mut self.keys); wipe(&mut self.mask); return Err(Refusal::Closed); }
        let (pad_id, dir, kind) = (le(&head[0..8]) as u64, head[8], head[9]);
        let (i, mask_off, len) = (le(&head[10..18]) as u64, le(&head[18..26]) as u64, le(&head[26..30]) as usize);
        if pad_id != self.pad_id || dir != self.dir { return Err(Refusal::NotForThisPad); }
        if kind > CONFIRM || len != body_len || len > MAX_LEN { return Err(Refusal::Malformed); }
        if i < self.next_i { return Err(Refusal::Replayed); }
        // from here on, anything that does not fit is counted as a forgery, so that probing
        // counters and offsets tells an outsider nothing it does not pay for
        let slots = (self.keys.len() / KEY) as u64;
        let ko = match usize::try_from(i).ok().filter(|_| i < slots).and_then(|x| x.checked_mul(KEY)) {
            Some(k) => k, None => return Err(self.fail()) };
        let mo = match usize::try_from(mask_off).ok().filter(|m| *m >= self.next_mask && *m <= self.mask.len()) {
            Some(m) => m, None => return Err(self.fail()) };
        let used = if kind == STAMP { 0 } else { len };
        if used > self.mask.len() - mo { return Err(self.fail()); }
        if spent(&self.keys[ko..ko + KEY]) { return Err(Refusal::Replayed); } // a spent slot opens nothing
        Ok((kind, i, ko, mo, used))
    }

    fn accept(&mut self, i: u64, ko: usize, mask_end: usize) {
        wipe(&mut self.keys[self.next_i as usize * KEY..ko + KEY]);
        wipe(&mut self.mask[self.next_mask..mask_end]);
        self.next_i = i + 1; self.next_mask = mask_end;
        spend(&mut self.keys[ko..ko + KEY], mask_end);
    }

    /// Open a sealed message or a confirmation. A confirmation returns an empty message.
    /// The plaintext is recovered into a scratch buffer and released only if the tag over the
    /// header and that plaintext matches. Nothing is spent on a refusal.
    pub fn open(&mut self, sealed: &[u8]) -> Result<Vec<u8>, Refusal> {
        if sealed.len() < HEAD + TAG { return Err(Refusal::Malformed); }
        let body_len = sealed.len() - HEAD - TAG;
        let (kind, i, ko, mo, used) = self.admit(&sealed[..HEAD], body_len)?;
        if kind == STAMP { return Err(Refusal::Malformed); }
        if kind == SEALED && !self.confirmed { return Err(Refusal::Unconfirmed); }
        let mut tagged = sealed[..HEAD].to_vec();
        tagged.extend(sealed[HEAD..HEAD + used].iter().zip(&self.mask[mo..mo + used]).map(|(c, x)| c ^ x));
        if !same(&tag(&self.keys[ko..ko + KEY], &tagged), &sealed[HEAD + used..]) {
            wipe(&mut tagged); return Err(self.fail());
        }
        let msg = tagged[HEAD..].to_vec(); wipe(&mut tagged);
        self.accept(i, ko, mo + used);
        if kind == CONFIRM {
            // authentic, so it is the sender's own print of its pad
            if same(&msg, &self.print) { self.confirmed = true; return Ok(Vec::new()); }
            self.poisoned = true; wipe(&mut self.keys); wipe(&mut self.mask); return Err(Refusal::Conflict);
        }
        Ok(msg)
    }

    /// Check a stamp on public data. Costs the sender one key slot and no mask.
    pub fn check(&mut self, public: &[u8], stamp: &[u8]) -> Result<(), Refusal> {
        if stamp.len() != HEAD + TAG { return Err(Refusal::Malformed); }
        let (kind, i, ko, mo, _) = self.admit(&stamp[..HEAD], public.len())?;
        if kind != STAMP { return Err(Refusal::Malformed); }
        if !self.confirmed { return Err(Refusal::Unconfirmed); }
        let mut tagged = stamp[..HEAD].to_vec(); tagged.extend_from_slice(public);
        let good = same(&tag(&self.keys[ko..ko + KEY], &tagged), &stamp[HEAD..]);
        wipe(&mut tagged); // in a growth round the public data is every share of the new pad
        if !good { return Err(self.fail()); }
        self.accept(i, ko, mo.max(self.next_mask));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A fixed, public byte stream for tests only. It is NOT a source of randomness.
    fn stream(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed; (0..n).map(|_| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (x >> 33) as u8 }).collect()
    }
    /// A confirmed pair made from the same joined bytes.
    fn pair(seed: u64, bytes: usize) -> ((SendPad, RecvPad), (SendPad, RecvPad)) {
        let (mut a, mut b) = (pads(77, Role::A, stream(seed, bytes)).unwrap(), pads(77, Role::B, stream(seed, bytes)).unwrap());
        let (ca, cb) = (a.0.confirm().unwrap(), b.0.confirm().unwrap());
        assert_eq!(b.1.open(&ca), Ok(vec![])); assert_eq!(a.1.open(&cb), Ok(vec![]));
        (a, b)
    }

    /// The leak detector: with one share hidden, does the view's distribution depend on the
    /// secret? Exhaustive over every 1-byte secret and every pair of 1-byte random inputs.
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

    /// EXHAUSTIVE, THROUGH `split` ITSELF: n = 3, every 1-byte secret, all 65,536 random choices,
    /// every pair of shares: the view is the same for every secret. n = 2: either share alone.
    #[test]
    fn a_part_alone_says_nothing() {
        let real = |s: u8, r1: u8, r2: u8| {
            let sh = split(1, &[s], &[vec![r1], vec![r2]]).unwrap();
            [sh[0].bytes[0], sh[1].bytes[0], sh[2].bytes[0]]
        };
        assert!(!leaks(&real));
        for which in 0..2 { for s in 0..=255u8 {
            let mut seen = [0u8; 256];
            for r in 0..=255u8 { let sh = split(1, &[s], &[vec![r]]).unwrap(); seen[sh[which].bytes[0] as usize] += 1; }
            assert!(seen.iter().all(|c| *c == 1));
        } }
    }

    /// PLANTS the leak detector must catch.
    #[test]
    fn planted_leaks_are_caught() {
        assert!(leaks(&|s, r1, _r2| [r1, r1, s]));                       // the same share twice
        assert!(leaks(&|s, r1, _r2| [r1, s ^ r1, 0]));                   // one coin for two shares
        assert!(leaks(&|s, r1, r2| [r1, r2 | 1, s ^ r1 ^ (r2 | 1)]));    // a biased random string
        // a split that redraws when two random strings are equal (what version 2 did): it leaks
        assert!(leaks(&|s, r1, r2| { let r2 = if r1 == r2 { r2.wrapping_add(1) } else { r2 }; [r1, r2, s ^ r1 ^ r2] }));
    }

    /// Any arrival order, with repeats, gives the same pad. Two different shares for one place
    /// void the round in EVERY order (attack b2). The joiner is consumed and wiped by `take`.
    #[test]
    fn any_arrival_order_gives_the_same_pad() {
        let secret = stream(1, 64);
        let sh = split(9, &secret, &[stream(2, 64), stream(3, 64), stream(4, 64)]).unwrap();
        for o in [[0usize, 1, 2, 3], [3, 2, 1, 0], [1, 3, 0, 2], [2, 0, 3, 1]] {
            let mut j = Joiner::new(9, 4, 64).unwrap();
            for i in o { assert!(!j.ready()); j.add(&sh[i]).unwrap(); j.add(&sh[i]).unwrap(); }
            assert_eq!(j.take(), Ok(secret.clone()));
            assert_eq!(j.take(), Err(Refusal::Conflict)); // one pad per joiner
        }
        let mut swapped = sh[0].clone(); swapped.bytes[0] ^= 1;
        for order in [[&sh[0], &swapped, &sh[1]], [&swapped, &sh[0], &sh[1]], [&sh[1], &swapped, &sh[0]]] {
            let mut j = Joiner::new(9, 4, 64).unwrap();
            for s in order { let _ = j.add(s); }
            let _ = j.add(&sh[2]); let _ = j.add(&sh[3]);
            assert_eq!(j.take(), Err(Refusal::Conflict));
        }
        let mut j = Joiner::new(9, 4, 64).unwrap();
        let mut other = sh[1].clone(); other.pad_id = 10;
        assert_eq!(j.add(&other), Err(Refusal::NotForThisPad));
        j.add(&sh[0]).unwrap();
        assert_eq!(j.take(), Err(Refusal::NotReady)); // not all shares yet, and nothing is lost
        for x in &sh[1..] { j.add(x).unwrap(); }
        assert_eq!(j.take(), Ok(secret.clone()));
    }

    #[test]
    fn seal_then_open_both_ways() {
        let ((mut a_s, mut a_r), (mut b_s, mut b_r)) = pair(7, 16384);
        for msg in [&b""[..], b"x", b"rotate the key", &stream(9, 1000)[..]] {
            assert_eq!(b_r.open(&a_s.seal(msg).unwrap()).unwrap(), msg);
            assert_eq!(a_r.open(&b_s.seal(msg).unwrap()).unwrap(), msg);
        }
    }

    /// Every single-bit change is refused, nothing is spent, and the genuine message still opens.
    #[test]
    fn every_bit_flip_is_refused() {
        let ((mut a_s, _), _) = pair(11, 4096);
        let s = a_s.seal(b"revoke device 4").unwrap();
        for bit in 0..s.len() * 8 {
            let (_, (_, mut b_r)) = pair(11, 4096);
            let mut t = s.clone(); t[bit / 8] ^= 1 << (bit % 8);
            assert!(b_r.open(&t).is_err(), "bit {bit}");
            assert_eq!(b_r.open(&s).unwrap(), b"revoke device 4");
        }
    }

    #[test]
    fn a_byte_is_used_once_and_a_late_message_is_lost() {
        let ((mut a_s, _), (_, mut b_r)) = pair(13, 4096);
        let first = a_s.seal(b"first").unwrap();
        let second = a_s.seal(b"second").unwrap();
        assert_eq!(b_r.open(&second).unwrap(), b"second");
        assert_eq!(b_r.open(&second), Err(Refusal::Replayed));
        assert_eq!(b_r.open(&first), Err(Refusal::Replayed)); // reordering is loss
        assert_eq!(a_s.seal(&vec![0u8; MAX_LEN + 1]), Err(Refusal::Malformed));
        let ((mut tiny, _), _) = pair(1, KEY + 4 * SLOT_EVERY); // two slots a side; one went on the confirmation
        tiny.seal(b"one").unwrap();
        assert_eq!(tiny.seal(b"two"), Err(Refusal::PadSpent));
    }

    /// A stamp proves the origin of public data for one key slot and no mask: growth at a gain.
    #[test]
    fn a_stamp_costs_no_mask() {
        let ((mut a_s, _), (_, mut b_r)) = pair(31, 8192);
        let before = a_s.mask_left();
        let share = stream(99, 5000);
        let st = a_s.stamp(&share).unwrap();
        assert_eq!(a_s.mask_left(), before);
        let mut altered = share.clone(); altered[4999] ^= 1;
        assert_eq!(b_r.check(&altered, &st), Err(Refusal::Forged));
        assert_eq!(b_r.check(&share, &st), Ok(()));
        assert_eq!(b_r.check(&share, &st), Err(Refusal::Replayed));
        assert_eq!(b_r.open(&a_s.seal(b"after").unwrap()).unwrap(), b"after");
    }

    /// Saved and loaded, both ends carry on exactly where they were (attacks b5, b6).
    #[test]
    fn save_and_load_carry_on() {
        let ((mut a_s, _), (_, mut b_r)) = pair(33, 8192);
        let m1 = a_s.seal(b"one").unwrap();
        assert_eq!(b_r.open(&m1).unwrap(), b"one");
        let mut bad = m1.clone(); bad[10] = 5; let n = bad.len(); bad[n - 1] ^= 1;
        assert_eq!(b_r.open(&bad), Err(Refusal::Forged));
        let (mut a2, mut b2) = (SendPad::load(&a_s.save()).unwrap(), RecvPad::load(&b_r.save()).unwrap());
        assert_eq!(b2.fails(), 1);
        assert_eq!(b2.open(&m1), Err(Refusal::Replayed));
        let m2 = a2.seal(b"two").unwrap();
        assert_ne!(&m1[HEAD..HEAD + 3], &m2[HEAD..HEAD + 3]);
        assert_eq!(le(&m2[10..18]), 2); // counter 0 was the confirmation, 1 was "one"
        assert_eq!(b2.open(&m2).unwrap(), b"two");
        assert_eq!(SendPad::load(&[1, 2, 3]).err(), Some(Refusal::Malformed));
        assert_eq!(RecvPad::load(&a_s.save()[..40]).err(), Some(Refusal::Malformed));
    }

    // ------------------------------------------------ the first review's attacks, refused

    /// a1: known plaintext gives mask bytes; they can never be a tag key now.
    #[test]
    fn attack_known_plaintext_forgery_is_refused() {
        let ((mut a_s, _), (_, mut b_r)) = pair(21, 8192);
        let known = stream(5, 200);
        let genuine = a_s.seal(&known).unwrap();
        let mask: Vec<u8> = genuine[HEAD..HEAD + 200].iter().zip(&known).map(|(c, p)| c ^ p).collect();
        for (i, mo) in [(1u64, 16u64), (2, 16), (2, 48), (3, 80)] {
            let want = b"PAY 9999 TO MALLORY";
            let head = header(77, 0, SEALED, i, mo, want.len() as u32);
            let mut tagged = head.to_vec(); tagged.extend_from_slice(want);
            let t = tag(&mask[..KEY], &tagged);
            let mut f = head.to_vec(); f.extend(want.iter().zip(&mask[32..]).map(|(m, x)| m ^ x)); f.extend_from_slice(&t);
            assert_eq!(b_r.open(&f), Err(Refusal::Forged));
        }
        let mut flipped = genuine.clone(); flipped[HEAD + 150] ^= 0x55;
        assert_eq!(b_r.open(&flipped), Err(Refusal::Forged));
        assert_eq!(b_r.open(&genuine).unwrap(), known);
    }

    /// a2: counters, offsets and lengths at the edges of their ranges never panic.
    #[test]
    fn attack_edge_headers_never_panic() {
        let (_, (_, mut b_r)) = pair(23, 4096);
        for kind in [SEALED, STAMP, CONFIRM, 3, 255] {
            for i in [0u64, 1, 7, 8, u64::MAX, u64::MAX / 32, 1 << 32, (1 << 59) + 1] {
                for mo in [0u64, 16, u64::MAX, u64::MAX - 5, 1 << 32] {
                    for len in [0u32, 5, u32::MAX, (MAX_LEN + 1) as u32] {
                        let mut f = header(77, 0, kind, i, mo, len).to_vec();
                        f.extend_from_slice(&[0u8; 5]); f.extend_from_slice(&[0u8; TAG]);
                        assert!(b_r.open(&f).is_err());
                        assert!(b_r.check(&[0u8; 5], &f[..HEAD + TAG]).is_err());
                    }
                }
            }
        }
        assert!(b_r.open(&[]).is_err());
        assert!(b_r.open(&[0u8; HEAD + TAG - 1]).is_err());
        assert!(pads(1, Role::A, vec![0u8; 100]).is_err());
    }

    /// a4, b9: guesses are counted, including probes of counters and offsets, and the pad closes.
    #[test]
    fn attack_guessing_is_budgeted() {
        let ((mut a_s, _), (_, mut b_r)) = pair(25, 4096);
        let genuine = a_s.seal(b"hello").unwrap();
        let n = genuine.len();
        let probe = { let mut f = header(77, 0, SEALED, 1 << 40, 0, 5).to_vec(); f.extend_from_slice(&[0u8; 5 + TAG]); f };
        assert_eq!(b_r.open(&probe), Err(Refusal::Forged)); // a counter past the pad's end: counted
        for g in 1..MAX_FAILS {
            let mut f = genuine.clone();
            for (j, x) in g.to_le_bytes().iter().enumerate() { f[n - TAG + j] ^= x; }
            assert_eq!(b_r.open(&f), Err(Refusal::Forged));
        }
        assert_eq!(b_r.fails(), MAX_FAILS);
        assert_eq!(b_r.open(&genuine), Err(Refusal::Closed));
    }

    /// a7: a node's own message sent back to it is refused.
    #[test]
    fn attack_reflection_is_refused() {
        let ((mut a_s, mut a_r), (mut b_s, _)) = pair(27, 4096);
        let mine = a_s.seal(b"to B").unwrap();
        assert_eq!(a_r.open(&mine), Err(Refusal::NotForThisPad));
        let mut relabelled = mine.clone(); relabelled[8] = 1;
        assert_eq!(a_r.open(&relabelled), Err(Refusal::Forged));
        assert_eq!(a_r.open(&b_s.seal(b"to A").unwrap()).unwrap(), b"to A");
    }

    // ------------------------------------------------ the second review's attacks, refused

    /// b1: one road tampered while the pad is made. The two ends then hold pads that differ by a
    /// chosen D in the mask range. Version 2 accepted "PAY 9100 TO BOB" for "PAY 0100 TO BOB".
    /// Now the print does not match and the receiver closes; and even without the print, the tag
    /// covers the plaintext, so the altered message is refused.
    #[test]
    fn attack_one_tampered_road_is_refused() {
        let good = stream(41, 8192);
        let mut bad = good.clone();
        let half = (bad.len() - KEY) / 2; let k = (half / SLOT_EVERY) * KEY;
        bad[KEY + k + 16 + 4] ^= b'0' ^ b'9'; // the mask byte under the fifth letter of A's first message
        let (mut a, mut b) = (pads(77, Role::A, good).unwrap(), pads(77, Role::B, bad).unwrap());
        let ca = a.0.confirm().unwrap();
        assert_eq!(b.1.open(&ca), Err(Refusal::Conflict));        // the prints differ
        assert_eq!(b.1.open(&a.0.seal(b"PAY 0100 TO BOB").unwrap()), Err(Refusal::Conflict)); // closed for good
        // without the print check, as a worst case: set the receiver's flag by hand (only a test
        // inside this file can; a stored state that claims it is refused by `load`)
        let mut forced = pads(77, Role::B, { let mut x = stream(41, 8192); x[KEY + k + 16 + 4] ^= b'0' ^ b'9'; x }).unwrap().1;
        forced.confirmed = true;
        let mut st = forced.save(); st[9] = 1;
        assert_eq!(RecvPad::load(&st).err(), Some(Refusal::Malformed));
        let mut a = pads(77, Role::A, stream(41, 8192)).unwrap();
        let _ = a.0.confirm().unwrap();
        assert_eq!(forced.open(&a.0.seal(b"PAY 0100 TO BOB").unwrap()), Err(Refusal::Forged));
    }

    /// b8: the layout is a function of the pad's length alone; no end can choose another.
    #[test]
    fn the_layout_is_not_a_choice() {
        let ((a_s, _), (_, b_r)) = pair(43, 8192);
        assert_eq!(a_s.keys.len(), b_r.keys.len());
        assert_eq!(a_s.mask.len(), b_r.mask.len());
        assert_eq!(a_s.keys.len() / KEY, ((8192 - KEY) / 2) / SLOT_EVERY);
    }

    /// Nothing is sealed or opened before the prints have been exchanged.
    #[test]
    fn nothing_before_confirmation() {
        let (mut a, mut b) = (pads(77, Role::A, stream(45, 4096)).unwrap(), pads(77, Role::B, stream(45, 4096)).unwrap());
        assert_eq!(a.0.seal(b"early"), Err(Refusal::Unconfirmed));
        assert_eq!(a.0.stamp(b"early"), Err(Refusal::Unconfirmed));
        let lost = a.0.confirm().unwrap();
        let m = a.0.seal(b"hello").unwrap();
        assert_eq!(b.1.open(&m), Err(Refusal::Unconfirmed)); // the confirmation was lost on the way
        let again = a.0.confirm().unwrap();                  // it may be sent again
        assert_eq!(b.1.open(&again), Ok(vec![]));
        assert_eq!(b.1.open(&lost), Err(Refusal::Replayed));
        assert_eq!(b.1.open(&a.0.seal(b"now").unwrap()).unwrap(), b"now");
    }

    // ------------------------------------------------ the third review's faults, answered

    /// c2: counters rolled back over wiped bytes. Version 3 then met an all-zero key, opened any
    /// message with a zero tag, and sealed in the clear. A wiped slot now opens and seals nothing,
    /// and a state whose counters lag its bytes does not load.
    #[test]
    fn attack_rollback_over_wiped_bytes_is_refused() {
        let ((mut a_s, _), (_, mut b_r)) = pair(51, 8192);
        for m in [&b"one"[..], b"two", b"three"] { let x = a_s.seal(m).unwrap(); b_r.open(&x).unwrap(); }
        // reader: counters set back by hand inside the saved state
        let mut st = b_r.save(); st[10..18].copy_from_slice(&1u64.to_le_bytes()); st[18..26].copy_from_slice(&16u64.to_le_bytes());
        let mut rolled = RecvPad::load(&st).expect("counters behind wiped bytes still satisfy the wipe rule");
        let want = b"PAY 9999 TO";
        let mut f = header(77, 0, SEALED, 1, 16, want.len() as u32).to_vec();
        f.extend_from_slice(want); f.extend_from_slice(&[0u8; TAG]); // zero mask, zero tag
        assert_eq!(rolled.open(&f), Err(Refusal::Replayed));
        // writer: the same roll-back seals nothing
        let mut st = a_s.save(); st[10..18].copy_from_slice(&1u64.to_le_bytes()); st[18..26].copy_from_slice(&16u64.to_le_bytes());
        let mut rolled = SendPad::load(&st).unwrap();
        assert_eq!(rolled.seal(b"secret"), Err(Refusal::PadSpent));
        // counters AHEAD of the wiped bytes (a torn write the other way) do not load at all
        let mut st = a_s.save(); st[10..18].copy_from_slice(&6u64.to_le_bytes());
        assert_eq!(SendPad::load(&st).err(), Some(Refusal::Malformed));
        let mut st = b_r.save(); st[18..26].copy_from_slice(&500u64.to_le_bytes());
        assert_eq!(RecvPad::load(&st).err(), Some(Refusal::Malformed));
        // nor a state that says it confirmed before it sent anything, nor one with a spent budget and more
        let fresh = pads(77, Role::A, stream(51, 8192)).unwrap();
        let mut st = fresh.0.save(); st[9] = 1;
        assert_eq!(SendPad::load(&st).err(), Some(Refusal::Malformed));
        let mut st = fresh.1.save(); st[26..30].copy_from_slice(&(MAX_FAILS + 1).to_le_bytes());
        assert_eq!(RecvPad::load(&st).err(), Some(Refusal::Malformed));
    }

    /// c1: a growth round is one stamp over all its shares, checked when all have arrived, so the
    /// shares may come by their roads in any order; a share altered or relabelled on the way
    /// voids the round.
    #[test]
    fn a_growth_round_is_order_free_and_bound_to_its_places() {
        let ((mut a_s, _), (_, mut b_r)) = pair(53, 8192);
        let fresh = stream(60, 300);
        let sh = split(500, &fresh, &[stream(61, 300), stream(62, 300)]).unwrap();
        let mut ja = Joiner::new(500, 3, 300).unwrap(); for x in &sh { ja.add(x).unwrap(); }
        let st = a_s.stamp(&ja.round_bytes().unwrap()).unwrap();
        for order in [[2usize, 0, 1], [1, 2, 0]] {
            let mut jb = Joiner::new(500, 3, 300).unwrap();
            assert_eq!(jb.round_bytes(), Err(Refusal::NotReady));
            for i in order { jb.add(&sh[i]).unwrap(); }
            let mut r = RecvPad::load(&b_r.save()).unwrap();
            assert_eq!(r.check(&jb.round_bytes().unwrap(), &st), Ok(()));
            assert_eq!(jb.take(), Ok(fresh.clone()));
        }
        // a share swapped between two places (c1b), or altered
        let mut jb = Joiner::new(500, 3, 300).unwrap();
        let (mut x0, mut x1) = (sh[0].clone(), sh[1].clone()); x0.index = 1; x1.index = 0;
        jb.add(&x0).unwrap(); jb.add(&x1).unwrap(); jb.add(&sh[2]).unwrap();
        assert_eq!(b_r.check(&jb.round_bytes().unwrap(), &st), Err(Refusal::Forged));
        let mut jc = Joiner::new(501, 3, 300).unwrap();
        for x in &sh { let mut y = x.clone(); y.pad_id = 501; jc.add(&y).unwrap(); }
        assert_eq!(b_r.check(&jc.round_bytes().unwrap(), &st), Err(Refusal::Forged));
        let mut jd = Joiner::new(500, 3, 300).unwrap();
        for x in &sh { jd.add(x).unwrap(); }
        assert_eq!(b_r.check(&jd.round_bytes().unwrap(), &st), Ok(()));
    }

    /// c8: a receiver that is closed or poisoned keeps no pad.
    #[test]
    fn a_closed_or_poisoned_receiver_keeps_no_pad() {
        let (mut a, mut b) = (pads(77, Role::A, stream(55, 4096)).unwrap(), pads(78, Role::B, stream(55, 4096)).unwrap());
        let _ = (&mut a, &mut b);
        let mut good = stream(56, 4096); let bad = { let mut x = good.clone(); x[2000] ^= 1; x };
        let mut a = pads(77, Role::A, std::mem::take(&mut good)).unwrap();
        let mut b = pads(77, Role::B, bad).unwrap();
        assert_eq!(b.1.open(&a.0.confirm().unwrap()), Err(Refusal::Conflict));
        assert!(all_zero(&b.1.keys) && all_zero(&b.1.mask));
        assert!(pads(1, Role::A, vec![0u8; MAX_PAD + 1]).is_err());
    }

    /// The reduction without a division agrees with `%` on the values the tag can produce.
    #[test]
    fn reduction_is_exact() {
        let xs = [0u128, 1, P - 1, P, P + 1, 2 * P, (P - 1) * (P - 1) + (1 << 56), u64::MAX as u128, (1u128 << 122) + 12345];
        for x in xs { assert_eq!(red(x), x % P, "{x}"); }
        let mut x = 0x9e3779b97f4a7c15u128;
        for _ in 0..100000 { x = (x * 6364136223846793005 + 1442695040888963407) % (1u128 << 122); assert_eq!(red(x), x % P); }
        assert_eq!(word61(&[0xff; 8]), 0);
        assert_eq!(word61(&[1, 0, 0, 0, 0, 0, 0, 0xe0]), 1);
    }

    // ---- the fourth review (reports/ATTACK_REPORT_4.md)

    #[test]
    fn review4_a_mask_counter_that_lags_or_leads_is_refused_when_loaded() {
        // Version 4 loaded a writer whose mask counter had been rolled back over wiped bytes. It
        // then sealed with a mask of zeros, and the message left in the clear.
        let ((mut a_s, _), (_, mut b_r)) = pair(51, 8192);
        let x = a_s.seal(b"first message, 32 bytes long....").unwrap(); b_r.open(&x).unwrap();
        let good = a_s.save();
        assert!(SendPad::load(&good).is_ok());
        for off in [0u64, 16, 47, 49, 4000] { // the counter stands at 16 + 32 = 48
            let mut st = good.clone(); st[18..26].copy_from_slice(&off.to_le_bytes());
            assert!(SendPad::load(&st).is_err(), "writer, mask counter {off}");
        }
        let good = b_r.save();
        assert!(RecvPad::load(&good).is_ok());
        for off in [0u64, 16, 47, 49, 4000] {
            let mut st = good.clone(); st[18..26].copy_from_slice(&off.to_le_bytes());
            assert!(RecvPad::load(&st).is_err(), "reader, mask counter {off}");
        }
        // a stamp spends a key slot and no mask, and the record still agrees
        let st = a_s.stamp(b"public").unwrap(); assert_eq!(b_r.check(b"public", &st), Ok(()));
        let (mut a2, mut b2) = (SendPad::load(&a_s.save()).unwrap(), RecvPad::load(&b_r.save()).unwrap());
        assert_eq!(b2.open(&a2.seal(b"next").unwrap()), Ok(b"next".to_vec()));
        // a reader that skipped messages records the counter of the one it opened
        let _lost = a2.seal(b"lost").unwrap();
        let kept = a2.seal(b"kept").unwrap();
        assert_eq!(b2.open(&kept), Ok(b"kept".to_vec()));
        assert!(RecvPad::load(&b2.save()).is_ok());
    }

    #[test]
    fn review4_a_reader_that_reaches_its_limit_holds_no_pad_at_once() {
        // Version 4 wiped a closed reader's pad only when the NEXT message came, so a state saved
        // after the last failure held the whole pad.
        let ((mut a_s, _), (_, mut b_r)) = pair(25, 4096);
        let fresh = b_r.save();
        let genuine = a_s.seal(b"hello").unwrap();
        let n = genuine.len();
        for g in 0..MAX_FAILS {
            let mut f = genuine.clone();
            for (j, x) in (g + 1).to_le_bytes().iter().enumerate() { f[n - TAG + j] ^= x; }
            assert_eq!(b_r.open(&f), Err(Refusal::Forged));
        }
        assert_eq!(b_r.fails(), MAX_FAILS);
        assert!(all_zero(&b_r.keys) && all_zero(&b_r.mask));
        let mut reloaded = RecvPad::load(&b_r.save()).unwrap();
        assert!(all_zero(&reloaded.keys) && all_zero(&reloaded.mask));
        assert_eq!(reloaded.open(&genuine), Err(Refusal::Closed));
        // a stored state that says it is closed, or poisoned, and still holds pad is refused
        let mut st = fresh.clone(); st[26..30].copy_from_slice(&MAX_FAILS.to_le_bytes());
        assert!(RecvPad::load(&st).is_err());
        let mut st = fresh.clone(); st[9] |= 2;
        assert!(RecvPad::load(&st).is_err());
    }

    #[test]
    fn review4_pads_that_differ_in_any_bit_have_different_prints() {
        // Version 4's print ignored 12 bits of its own key and the last byte of an odd-length
        // pad, and its bound was stated for more than was proved.
        let good = stream(41, 8193); // odd: a short first block
        let p0 = pads(77, Role::A, good.clone()).unwrap().0.print;
        let mut v4 = good.clone(); v4[7] ^= 0xe0; v4[8192] ^= 0xff; // what version 4 could not see
        assert_ne!(pads(77, Role::A, v4.clone()).unwrap().0.print, p0);
        let (mut a, mut b) = (pads(77, Role::A, good).unwrap(), pads(77, Role::B, v4).unwrap());
        assert_eq!(b.1.open(&a.0.confirm().unwrap()), Err(Refusal::Conflict));
        // every single bit of a smaller pad, the print key and the unused tail included
        let small = stream(42, 1057);
        let p0 = pads(77, Role::A, small.clone()).unwrap().0.print;
        for bit in 0..1057 * 8 {
            let mut x = small.clone(); x[bit / 8] ^= 1 << (bit % 8);
            assert_ne!(pads(77, Role::A, x).unwrap().0.print, p0, "bit {bit}");
        }
    }

    #[test]
    fn review4_the_print_is_linear_in_the_pad_and_the_field_is_a_field() {
        let x = 1u128 << 127;
        assert_eq!(gf_mul(x, 2), 0x87); // x^127 * x = x^7 + x^2 + x + 1
        let v = |seed: u64| le(&stream(seed, 16));
        for i in 0..200u64 {
            let (a, b, c) = (v(3 * i), v(3 * i + 1), v(3 * i + 2));
            assert_eq!(gf_mul(a, 1), a);
            assert_eq!(gf_mul(a, 0), 0);
            assert_eq!(gf_mul(a, b), gf_mul(b, a));
            assert_eq!(gf_mul(a, b ^ c), gf_mul(a, b) ^ gf_mul(a, c));
            assert_eq!(gf_mul(gf_mul(a, b), c), gf_mul(a, gf_mul(b, c)));
        }
        // with K fixed the print is linear in the rest: a difference in the pad moves the print
        // by the print of the difference alone, which is what the argument at the head uses
        let (key, other) = (stream(9, 32), stream(12, 32));
        let mix = |x: &[u8], y: &[u8]| -> Vec<u8> { x.iter().zip(y).map(|(p, q)| p ^ q).collect() };
        let key_w = [&key[..16], &other[16..]].concat();        // the same K, another W
        let key_sum = [&key[..16], &mix(&key[16..], &other[16..])[..]].concat();
        for len in [16usize, 17, 31, 32, 1000, 1025] {
            let (d, e) = (stream(10, len), stream(11, len));
            let (pd, pe, ps) = (le(&print_of(&key, &d)), le(&print_of(&key_w, &e)), le(&print_of(&key_sum, &mix(&d, &e))));
            assert_eq!(pd ^ pe, ps, "len {len}");
        }
    }

    #[test]
    fn review4_a_share_that_comes_after_the_pad_was_taken_voids_nothing_and_the_print_shows_it() {
        let secret = stream(1, 2048);
        let sh = split(9, &secret, &[stream(2, 2048)]).unwrap();
        let mut evil = sh[0].clone(); evil.bytes[100] ^= 1;
        // the false share first, the true one too late
        let mut j = Joiner::new(9, 2, 2048).unwrap();
        j.add(&evil).unwrap(); j.add(&sh[1]).unwrap();
        let taken = j.take().unwrap();
        assert_eq!(j.add(&sh[0]), Err(Refusal::Conflict));
        assert_ne!(taken, secret);
        let (mut a, mut b) = (pads(9, Role::A, secret).unwrap(), pads(9, Role::B, taken).unwrap());
        let r = b.1.open(&a.0.confirm().unwrap());
        assert!(r == Err(Refusal::Conflict) || r == Err(Refusal::Forged));
        assert!(!b.1.confirmed());
    }

    #[test]
    fn review4_no_input_makes_the_reference_panic() {
        fn xs(seed: &mut u64) -> u64 { *seed ^= *seed << 13; *seed ^= *seed >> 7; *seed ^= *seed << 17; *seed }
        let ((mut a_s, _), (_, b_r0)) = pair(61, 4096);
        let gen = a_s.seal(b"some text here").unwrap();
        let (st, sst) = (b_r0.save(), a_s.save());
        let mut seed = 0x1234_5678_9abc_def1u64;
        for it in 0..40_000u64 {
            let mut r = RecvPad::load(&st).unwrap();
            let mut m = if it % 2 == 0 { gen.clone() } else { stream(xs(&mut seed), (xs(&mut seed) % 120) as usize) };
            let k = (xs(&mut seed) % 6) as usize;
            for _ in 0..k { if !m.is_empty() { let p = (xs(&mut seed) as usize) % m.len(); m[p] = xs(&mut seed) as u8; } }
            if m.len() >= 10 && it % 3 == 0 { m[8] = 0; m[0..8].copy_from_slice(&77u64.to_le_bytes()); }
            let _ = r.open(&m);
            let _ = r.check(&m[..m.len().min(20)], &m);
            let mut s2 = if it % 2 == 0 { st.clone() } else { sst.clone() };
            for _ in 0..k { let p = (xs(&mut seed) as usize) % s2.len(); s2[p] = xs(&mut seed) as u8; }
            if it % 5 == 0 { let l = (xs(&mut seed) as usize) % s2.len(); s2.truncate(l); }
            if let Ok(mut r2) = RecvPad::load(&s2) { let _ = r2.open(&gen); }
            if let Ok(mut s3) = SendPad::load(&s2) { let _ = s3.seal(b"x"); let _ = s3.stamp(b"y"); let _ = s3.confirm(); }
            let mut j = Joiner::new(9, (xs(&mut seed) % 4) as u16 + 2, 8).unwrap();
            let sh = Share { pad_id: 9, index: xs(&mut seed) as u16 % 7, n: xs(&mut seed) as u16 % 7, bytes: stream(it, (xs(&mut seed) % 10) as usize) };
            let _ = j.add(&sh); let _ = j.round_bytes(); let _ = j.take();
        }
    }
}
