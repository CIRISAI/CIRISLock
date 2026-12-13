//! CIRISLink, reference, version 1. Standard library only. The second part of the reference.
//!
//! `cirislock.rs` rests on no hard problem. THIS FILE DOES. Everything here rests on one
//! assumption: that HMAC-SHA256 under a key nobody else holds cannot be told from a random
//! function, in either of its two inputs. Nothing here is information-theoretic.
//!
//! What it states:
//!   1. A SECRET. Two devices that meet each give 32 bytes; the XOR is their secret.
//!   2. A SESSION. Whatever exchange two devices run, the session's keys are made from that
//!      exchange AND the secret. Each end proves to the other that it holds the secret. After a
//!      session the secret is replaced by a one-way function of itself.
//!   3. OUT OF STEP. If one end moved on and the other did not, the end that is behind finds the
//!      value by trying the few that follow its own. Nothing is sent that says which.
//!   4. A ROUND. Two devices that have not met split 32 bytes over several roads (`split` and
//!      `Joiner` of cirislock.rs, and nothing else of it). The joined value is their secret once
//!      one attempt has confirmed under it. A later round is mixed into the secret they hold.
//!   5. EXCLUSIVE. A function of a road report that says whether any one owner is on every road.
//!
//! Random bytes are an INPUT: this file never makes any. The exchange (a key encapsulation, in
//! the network this is written for) and the cipher that uses a session key are outside it.
//!
//! THE DERIVATIONS. `H(k, m)` is HMAC-SHA256 with key `k`. `v` is the secret's current value.
//!   step      v' = H(v, 01)
//!   mixed     v' = H(v, 02 || r)                      r: the joined value of a round
//!   prk          = H(v, 03 || kind || th || len || x) x: what the exchange gave; th: SHA-256 of the transcript
//!   session key  = H(prk, 10)
//!   proof        = H(prk, 11 || role)
//! Every message under `v` begins with a different byte, and so does every message under `prk`.
//! No output of one line can be the input key of another unless it was derived to be.
//!
//! WHAT THE CALLER MUST DO, and this file cannot check:
//!   - the transcript of an attempt contains bytes each end chose fresh for that attempt;
//!   - the transcript names both devices, and the caller picks the secret by the peer it names;
//!   - one attempt at a time for one secret;
//!   - a secret's saved state is kept as the secret is, is never copied to a backup, and an
//!     older one is never loaded;
//!   - two devices that hold a secret for each other use no session that did not confirm here.
//!
//!   rustc --edition 2021 -O --test cirislink.rs -o cirislink_tests && ./cirislink_tests

#[allow(dead_code)]
#[path = "cirislock.rs"]
mod lock;

// ---------------------------------------------------------------- SHA-256 (FIPS 180-4)

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let mut m = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    m.push(0x80);
    while m.len() % 64 != 56 { m.push(0); }
    m.extend_from_slice(&bits.to_be_bytes());
    for block in m.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes([block[4 * i], block[4 * i + 1], block[4 * i + 2], block[4 * i + 3]]); }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut v = h;
        for i in 0..64 {
            let s1 = v[4].rotate_right(6) ^ v[4].rotate_right(11) ^ v[4].rotate_right(25);
            let ch = (v[4] & v[5]) ^ (!v[4] & v[6]);
            let t1 = v[7].wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = v[0].rotate_right(2) ^ v[0].rotate_right(13) ^ v[0].rotate_right(22);
            let maj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            let t2 = s0.wrapping_add(maj);
            v = [t1.wrapping_add(t2), v[0], v[1], v[2], v[3].wrapping_add(t1), v[4], v[5], v[6]];
        }
        for i in 0..8 { h[i] = h[i].wrapping_add(v[i]); }
    }
    let mut out = [0u8; 32];
    for i in 0..8 { out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes()); }
    out
}

/// HMAC-SHA256 (RFC 2104). Every key in this file is 32 bytes, so no key is hashed down.
pub fn hmac(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let mut inner = Vec::with_capacity(64 + msg.len());
    let mut outer = Vec::with_capacity(96);
    for i in 0..64 { let k = if i < 32 { key[i] } else { 0 }; inner.push(k ^ 0x36); outer.push(k ^ 0x5c); }
    inner.extend_from_slice(msg);
    let ih = sha256(&inner);
    outer.extend_from_slice(&ih);
    let out = sha256(&outer);
    wipe(&mut inner); wipe(&mut outer);
    out
}

fn wipe(b: &mut [u8]) { for x in b.iter_mut() { *x = 0; } std::hint::black_box(&b); }
fn all_zero(b: &[u8; 32]) -> bool { let mut d = 0u8; for x in b { d |= x; } std::hint::black_box(d) == 0 }
/// Equal, without stopping at the first byte that differs.
fn same(a: &[u8; 32], b: &[u8; 32]) -> bool { let mut d = 0u8; for i in 0..32 { d |= a[i] ^ b[i]; } std::hint::black_box(d) == 0 }

// ---------------------------------------------------------------- the derivations

const T_STEP: u8 = 0x01;
const T_MIXED: u8 = 0x02;
const T_PRK: u8 = 0x03;
const T_KEY: u8 = 0x10;
const T_PROOF: u8 = 0x11;

/// An ordinary session.
const KIND_SESSION: u8 = 0;
/// The confirmation of a round that is being mixed into a secret already held.
const KIND_ROUND: u8 = 1;

/// How many values after its own an end tries. Lost messages put two ends at most one apart
/// (tested exhaustively below); the rest is margin for a state saved one step late.
pub const SEARCH: usize = 4;
/// Proofs an attempt will look at before it closes. Each costs at most `2 * (SEARCH + 1)` trials.
pub const MAX_TRIES: u8 = 4;

fn step(v: &[u8; 32]) -> [u8; 32] { hmac(v, &[T_STEP]) }
fn mixed(v: &[u8; 32], r: &[u8; 32]) -> [u8; 32] { let mut m = vec![T_MIXED]; m.extend_from_slice(r); let o = hmac(v, &m); wipe(&mut m); o }
fn prk(v: &[u8; 32], kind: u8, th: &[u8; 32], x: &[u8]) -> [u8; 32] {
    let mut m = vec![T_PRK, kind];
    m.extend_from_slice(th);
    m.extend_from_slice(&(x.len() as u32).to_be_bytes());
    m.extend_from_slice(x);
    let o = hmac(v, &m); wipe(&mut m); o
}
fn proof_of(p: &[u8; 32], role: Role) -> [u8; 32] { hmac(p, &[T_PROOF, role as u8]) }

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Role { Initiator = 1, Responder = 2 }
impl Role { fn other(self) -> Role { if self == Role::Initiator { Role::Responder } else { Role::Initiator } } }

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Refusal {
    /// the proof matches no value this end can reach; nothing has changed
    Unconfirmed,
    /// this attempt has looked at too many proofs that did not match
    Closed,
    /// another attempt is open for this secret
    Busy,
    /// the bytes do not have the shape asked for
    Malformed,
    /// there is no round held
    NoRound,
    /// a round is already held; it is mixed or dropped before another is taken
    RoundHeld,
    /// a round's confirmation has been sent since the last confirmed session, so the far end may
    /// have mixed it; it cannot be dropped yet
    Pending,
    /// two different shares for one place
    Conflict,
    /// not every share has arrived
    NotReady,
}

// ---------------------------------------------------------------- the secret

/// What two devices hold for each other. ONE value, never a table: nothing a message carries
/// picks key material from it. The peer a handshake names picks WHICH secret; that is all.
pub struct Secret {
    value: [u8; 32],
    /// the joined value of a round both ends have, waiting to be mixed in
    round: Option<[u8; 32]>,
    /// this end has sent a proof for that round since its last confirmed session
    round_sent: bool,
    /// one attempt has confirmed under this secret
    proven: bool,
    busy: bool,
}

/// One try at a session. It holds this end's keys for the try and nothing that outlives it.
pub struct Attempt {
    role: Role,
    kind: u8,
    th: [u8; 32],
    x: Vec<u8>,
    prk: [u8; 32],
    confirmed: bool,
    tries: u8,
}
impl Drop for Attempt { fn drop(&mut self) { wipe(&mut self.prk); wipe(&mut self.x); } }
impl Drop for Secret { fn drop(&mut self) { wipe(&mut self.value); if let Some(r) = self.round.as_mut() { wipe(r); } } }

impl Secret {
    /// Two devices in one room. Each gives 32 bytes; the secret is their XOR, so it is as random
    /// as the better of the two. The bytes MUST be random and MUST reach nobody else.
    pub fn trade(mine: &[u8; 32], theirs: &[u8; 32]) -> Secret {
        let mut v = [0u8; 32];
        for i in 0..32 { v[i] = mine[i] ^ theirs[i]; }
        Secret { value: v, round: None, round_sent: false, proven: false, busy: false }
    }
    /// The joined value of a FIRST round between two devices that hold nothing for each other.
    /// It is a secret only once `proven()`: until one attempt has confirmed under it, the two
    /// ends may hold different values, and the caller uses it for nothing.
    pub fn from_round(joined: [u8; 32]) -> Secret {
        Secret { value: joined, round: None, round_sent: false, proven: false, busy: false }
    }
    pub fn proven(&self) -> bool { self.proven }

    /// Start a session. `x` is what the exchange gave both ends; `transcript` is everything both
    /// ends saw, and MUST contain bytes each end chose fresh. Returns this end's proof, made under
    /// its current value. The proof is sent whether or not the far end's proof has been seen or
    /// has matched: it is what lets an end that is behind catch up.
    pub fn open(&mut self, role: Role, x: &[u8], transcript: &[u8]) -> Result<(Attempt, [u8; 32]), Refusal> {
        self.start(role, KIND_SESSION, x.to_vec(), transcript)
    }
    /// Start the confirmation of the round held by `hold_round`. The round's value takes the
    /// place of the exchange, so the proofs are under the old secret and the new value together.
    pub fn open_round(&mut self, role: Role, transcript: &[u8]) -> Result<(Attempt, [u8; 32]), Refusal> {
        let r = self.round.ok_or(Refusal::NoRound)?;
        let out = self.start(role, KIND_ROUND, r.to_vec(), transcript)?;
        self.round_sent = true;
        Ok(out)
    }
    fn start(&mut self, role: Role, kind: u8, x: Vec<u8>, transcript: &[u8]) -> Result<(Attempt, [u8; 32]), Refusal> {
        if self.busy { return Err(Refusal::Busy); }
        if x.len() > u32::MAX as usize { return Err(Refusal::Malformed); }
        let th = sha256(transcript);
        let p = prk(&self.value, kind, &th, &x);
        let proof = proof_of(&p, role);
        self.busy = true;
        Ok((Attempt { role, kind, th, x, prk: p, confirmed: false, tries: 0 }, proof))
    }

    /// Look at the far end's proof. It is tried under this end's own value, then under the
    /// `SEARCH` values that follow it, then, if a round is held, under the values the far end
    /// would hold had it mixed that round. Every candidate is computed and compared; the loop
    /// does not stop at a match.
    ///
    /// `Ok(None)`: the far end holds this end's value. The attempt is confirmed.
    /// `Ok(Some(proof))`: the far end was ahead. This end has moved to its value, the attempt is
    ///   confirmed, and `proof` is this end's proof under the new value; send it.
    /// `Err(Unconfirmed)`: no match. NOTHING HAS CHANGED. The far end may be behind: it will
    ///   catch up from this end's proof and send a new one.
    pub fn accept(&mut self, a: &mut Attempt, theirs: &[u8; 32]) -> Result<Option<[u8; 32]>, Refusal> {
        if a.confirmed { return Ok(None); }
        if a.tries >= MAX_TRIES { return Err(Refusal::Closed); }
        let want = a.role.other();
        // (value, prk, came by mixing the held round)
        let mut hit: Option<([u8; 32], [u8; 32], bool)> = None;
        let mut own = false;
        if same(&proof_of(&a.prk, want), theirs) { own = true; }
        let mut v = self.value;
        for _ in 0..SEARCH {
            v = step(&v);
            let p = prk(&v, a.kind, &a.th, &a.x);
            if same(&proof_of(&p, want), theirs) && hit.is_none() { hit = Some((v, p, false)); }
        }
        if let Some(r) = self.round {
            if a.kind == KIND_SESSION {
                let mut base = self.value;
                for _ in 0..=SEARCH {
                    let m = mixed(&base, &r);
                    let p = prk(&m, a.kind, &a.th, &a.x);
                    if same(&proof_of(&p, want), theirs) && hit.is_none() { hit = Some((m, p, true)); }
                    base = step(&base);
                }
            }
        }
        if own { a.confirmed = true; return Ok(None); }
        match hit {
            Some((value, p, by_round)) => {
                wipe(&mut self.value);
                self.value = value;
                a.prk = p;
                a.confirmed = true;
                if by_round { if let Some(r) = self.round.as_mut() { wipe(r); } self.round = None; self.round_sent = false; }
                Ok(Some(proof_of(&a.prk, a.role)))
            }
            None => { a.tries += 1; Err(Refusal::Unconfirmed) }
        }
    }

    /// End a confirmed attempt. Returns the session's key and moves the secret on: by one step
    /// after a session, to the mixed value after a round. The old value is overwritten.
    /// An attempt that is not confirmed gives no key and moves nothing.
    pub fn finish(&mut self, a: Attempt) -> Result<[u8; 32], Refusal> {
        self.busy = false;
        if !a.confirmed { return Err(Refusal::Unconfirmed); }
        let key = hmac(&a.prk, &[T_KEY]);
        let next = if a.kind == KIND_ROUND {
            let r = self.round.ok_or(Refusal::NoRound)?;
            mixed(&self.value, &r)
        } else { step(&self.value) };
        wipe(&mut self.value);
        self.value = next;
        self.proven = true;
        if a.kind == KIND_ROUND { if let Some(r) = self.round.as_mut() { wipe(r); } self.round = None; }
        self.round_sent = false;
        Ok(key)
    }
    /// Give up an attempt. Nothing moves.
    pub fn abandon(&mut self, a: Attempt) { self.busy = false; drop(a); }

    /// Hold the joined value of a later round until both ends have confirmed it.
    pub fn hold_round(&mut self, joined: [u8; 32]) -> Result<(), Refusal> {
        if self.round.is_some() { return Err(Refusal::RoundHeld); }
        self.round = Some(joined); self.round_sent = false; Ok(())
    }
    /// Drop a held round. Refused while the far end may have mixed it: that is, when this end has
    /// sent a proof for it since its last confirmed session. After a confirmed session every
    /// earlier proof is dead, because the secret has moved.
    pub fn void_round(&mut self) -> Result<(), Refusal> {
        if self.round.is_none() { return Err(Refusal::NoRound); }
        if self.round_sent { return Err(Refusal::Pending); }
        if let Some(r) = self.round.as_mut() { wipe(r); }
        self.round = None; Ok(())
    }
    pub fn holds_round(&self) -> bool { self.round.is_some() }

    /// The whole state. It IS the secret: keep it as the secret is kept, and never in a backup.
    pub fn save(&self) -> Vec<u8> {
        let mut out = vec![1u8, self.proven as u8, self.round_sent as u8, self.round.is_some() as u8];
        out.extend_from_slice(&self.value);
        out.extend_from_slice(&self.round.unwrap_or([0u8; 32]));
        out
    }
    pub fn load(b: &[u8]) -> Result<Secret, Refusal> {
        if b.len() != 68 || b[0] != 1 || b[1] > 1 || b[2] > 1 || b[3] > 1 { return Err(Refusal::Malformed); }
        let mut value = [0u8; 32]; value.copy_from_slice(&b[4..36]);
        let mut r = [0u8; 32]; r.copy_from_slice(&b[36..68]);
        let round = if b[3] == 1 { Some(r) } else { if r != [0u8; 32] { return Err(Refusal::Malformed); } None };
        if round.is_none() && b[2] == 1 { return Err(Refusal::Malformed); }
        // an all-zero value is a wiped one, not a secret
        if all_zero(&value) || (round.is_some() && all_zero(&r)) { return Err(Refusal::Malformed); }
        Ok(Secret { value, round, round_sent: b[2] == 1, proven: b[1] == 1, busy: false })
    }
}

// ---------------------------------------------------------------- a round over roads

/// Bytes of a round's value.
pub const ROUND: usize = 32;

/// Split a round's value into one share for each road. `random` MUST be uniform, independent and
/// never used before: one string of 32 bytes for every road but the last.
pub fn round_split(round_id: u64, value: &[u8; 32], random: &[Vec<u8>]) -> Result<Vec<lock::Share>, Refusal> {
    lock::split(round_id, value, random).map_err(|_| Refusal::Malformed)
}

/// Collects the shares of one round. One share for each road; a second, different share for a
/// road voids the round whichever came first. A share that was altered on its road is NOT seen
/// here: the two ends then join different values, and the confirmation fails.
pub struct RoundJoin { j: lock::Joiner }
impl RoundJoin {
    pub fn new(round_id: u64, roads: u16) -> Result<Self, Refusal> {
        lock::Joiner::new(round_id, roads, ROUND).map(|j| RoundJoin { j }).map_err(|_| Refusal::Malformed)
    }
    pub fn add(&mut self, s: &lock::Share) -> Result<(), Refusal> {
        self.j.add(s).map_err(|e| if e == lock::Refusal::Conflict { Refusal::Conflict } else { Refusal::Malformed })
    }
    pub fn take(&mut self) -> Result<[u8; 32], Refusal> {
        let mut v = self.j.take().map_err(|e| match e { lock::Refusal::Conflict => Refusal::Conflict, _ => Refusal::NotReady })?;
        let mut out = [0u8; 32]; out.copy_from_slice(&v); wipe(&mut v); Ok(out)
    }
}

/// What the confirmation of a round must be bound to: the round's name, how many roads, and the
/// two devices. The caller adds to it the bytes each end chose fresh.
pub fn round_transcript(round_id: u64, roads: u16, from: &[u8], to: &[u8], fresh_from: &[u8], fresh_to: &[u8]) -> Vec<u8> {
    let mut t = b"ciris-link/1/round".to_vec();
    t.extend_from_slice(&round_id.to_be_bytes());
    t.extend_from_slice(&roads.to_be_bytes());
    for part in [from, to, fresh_from, fresh_to] { t.extend_from_slice(&(part.len() as u32).to_be_bytes()); t.extend_from_slice(part); }
    t
}

// ---------------------------------------------------------------- exclusive

/// One relay on a road, as the report names it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Relay { pub device: u64, pub owner: u64 }
/// One road: its relays in order, and for each hop (one more than the relays) whether its two
/// devices have met and hold a secret, and whether the link is shaped. The hops between two
/// relays are those relays' own word.
#[derive(Clone, Debug)]
pub struct Road { pub relays: Vec<Relay>, pub met: Vec<bool>, pub shaped: Vec<bool> }

/// True when the report shows no one owner on two roads. It asks for at least two roads, at
/// least one relay on each, every hop between devices that have met, every hop shaped, no device
/// on two roads and no owner on two roads. A device that belongs to one of the two ends' own
/// owners is counted like any other. The report is trusted input: this is a function of what
/// it says, and of nothing else.
pub fn exclusive(roads: &[Road]) -> bool {
    if roads.len() < 2 { return false; }
    let mut seen: Vec<(u64, u64, usize)> = Vec::new();
    for (i, road) in roads.iter().enumerate() {
        if road.relays.is_empty() { return false; }
        if road.met.len() != road.relays.len() + 1 || road.shaped.len() != road.relays.len() + 1 { return false; }
        if !road.met.iter().all(|m| *m) || !road.shaped.iter().all(|s| *s) { return false; }
        for r in &road.relays {
            for (device, owner, at) in &seen {
                if *device == r.device { return false; }
                if *owner == r.owner && *at != i { return false; }
            }
            seen.push((r.device, r.owner, i));
        }
    }
    true
}

// ---------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }
    fn bytes(seed: u8) -> [u8; 32] { let mut b = [0u8; 32]; for (i, x) in b.iter_mut().enumerate() { *x = seed.wrapping_mul(31).wrapping_add(i as u8).wrapping_mul(17) ^ seed; } b }
    fn pair() -> (Secret, Secret) { (Secret::trade(&bytes(1), &bytes(2)), Secret::trade(&bytes(2), &bytes(1))) }

    #[test]
    fn sha256_and_hmac_give_the_published_answers() {
        assert_eq!(hex(&sha256(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(hex(&sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(hex(&sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
        let million = vec![b'a'; 1_000_000];
        assert_eq!(hex(&sha256(&million)), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
        // RFC 4231 has no case with a 32-byte key. These are RFC 4231 case 1 and 2 keys padded
        // with zeros to 32 bytes, which HMAC treats as the same key.
        let mut k1 = [0u8; 32]; for x in k1.iter_mut().take(20) { *x = 0x0b; }
        assert_eq!(hex(&hmac(&k1, b"Hi There")), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
        let mut k2 = [0u8; 32]; k2[..4].copy_from_slice(b"Jefe");
        assert_eq!(hex(&hmac(&k2, b"what do ya want for nothing?")), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    /// One handshake in the order of the wire: the responder's proof, then the initiator's, then
    /// the responder's again if it had to catch up or the initiator has not confirmed.
    /// `lost[i]` drops message i. Returns the key each end got, if it confirmed.
    fn run(i: &mut Secret, r: &mut Secret, round: bool, x: &[u8], t: &[u8], lost: [bool; 3]) -> (Option<[u8; 32]>, Option<[u8; 32]>) {
        let (mut ar, mut pr) = if round { r.open_round(Role::Responder, t).unwrap() } else { r.open(Role::Responder, x, t).unwrap() };
        let (mut ai, mut pi) = if round { i.open_round(Role::Initiator, t).unwrap() } else { i.open(Role::Initiator, x, t).unwrap() };
        if !lost[0] { if let Ok(Some(p)) = i.accept(&mut ai, &pr) { pi = p; } }
        let mut again = false;
        if !lost[1] { if let Ok(Some(p)) = r.accept(&mut ar, &pi) { pr = p; again = true; } }
        if (again || !ai.confirmed) && !lost[2] { let _ = i.accept(&mut ai, &pr); }
        let ki = if ai.confirmed { Some(i.finish(ai).unwrap()) } else { i.abandon(ai); None };
        let kr = if ar.confirmed { Some(r.finish(ar).unwrap()) } else { r.abandon(ar); None };
        (ki, kr)
    }
    const NONE: [bool; 3] = [false, false, false];

    #[test]
    fn two_ends_in_step_get_one_key_and_move_on() {
        let (mut a, mut b) = pair();
        let v0 = a.value;
        let (ka, kb) = run(&mut a, &mut b, false, b"exchange", b"t1", NONE);
        assert!(ka.is_some() && ka == kb);
        assert_eq!(a.value, b.value);
        assert_ne!(a.value, v0);
        assert!(a.proven() && b.proven());
        // the same exchange and transcript later give another key, because the secret moved
        let (ka2, _) = run(&mut a, &mut b, false, b"exchange", b"t1", NONE);
        assert_ne!(ka, ka2);
    }

    #[test]
    fn the_key_depends_on_the_secret_the_exchange_and_the_transcript() {
        let key = |s: u8, x: &[u8], t: &[u8]| { let mut a = Secret::trade(&bytes(s), &bytes(9)); let mut b = Secret::trade(&bytes(9), &bytes(s)); run(&mut a, &mut b, false, x, t, NONE).0.unwrap() };
        let k = key(1, b"x", b"t");
        assert_ne!(k, key(2, b"x", b"t"));
        assert_ne!(k, key(1, b"y", b"t"));
        assert_ne!(k, key(1, b"x", b"u"));
    }

    #[test]
    fn without_the_secret_no_proof_is_accepted_and_nothing_moves() {
        let (mut a, _) = pair();
        let mut stranger = Secret::trade(&bytes(7), &bytes(8)); // knows the exchange and the transcript, not the secret
        let v0 = a.value;
        let (mut aa, _) = a.open(Role::Initiator, b"x", b"t").unwrap();
        let (_, ps) = stranger.open(Role::Responder, b"x", b"t").unwrap();
        assert_eq!(a.accept(&mut aa, &ps), Err(Refusal::Unconfirmed));
        assert_eq!(a.value, v0);
        assert_eq!(a.finish(aa), Err(Refusal::Unconfirmed));
        assert_eq!(a.value, v0);
    }

    #[test]
    fn an_attempt_closes_after_too_many_bad_proofs_and_the_secret_stays() {
        let (mut a, mut b) = pair();
        let v0 = a.value;
        let (mut aa, _) = a.open(Role::Initiator, b"x", b"t").unwrap();
        for i in 0..MAX_TRIES { assert_eq!(a.accept(&mut aa, &bytes(100 + i)), Err(Refusal::Unconfirmed)); }
        assert_eq!(a.accept(&mut aa, &bytes(3)), Err(Refusal::Closed));
        a.abandon(aa);
        assert_eq!(a.value, v0);
        assert!(run(&mut a, &mut b, false, b"x", b"t2", NONE).0.is_some());
    }

    #[test]
    fn a_proof_cannot_be_sent_back_replayed_or_moved_to_another_attempt() {
        let (mut a, mut b) = pair();
        // sent back to its maker
        let (mut aa, pa) = a.open(Role::Initiator, b"x", b"t").unwrap();
        assert_eq!(a.accept(&mut aa, &pa), Err(Refusal::Unconfirmed));
        a.abandon(aa);
        // b's proof for one transcript, offered in another
        let (ab, pb) = b.open(Role::Responder, b"x", b"t-old").unwrap(); b.abandon(ab);
        let (mut aa, _) = a.open(Role::Initiator, b"x", b"t-new").unwrap();
        assert_eq!(a.accept(&mut aa, &pb), Err(Refusal::Unconfirmed));
        a.abandon(aa);
        // b's proof for a session, offered as the proof of a round
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        let (ab, pb) = b.open(Role::Responder, &bytes(5), b"t").unwrap(); b.abandon(ab);
        let (mut aa, _) = a.open_round(Role::Initiator, b"t").unwrap();
        assert_eq!(a.accept(&mut aa, &pb), Err(Refusal::Unconfirmed));
        a.abandon(aa);
    }

    #[test]
    fn one_attempt_at_a_time() {
        let (mut a, _) = pair();
        let (aa, _) = a.open(Role::Initiator, b"x", b"t").unwrap();
        assert!(matches!(a.open(Role::Initiator, b"x", b"t2"), Err(Refusal::Busy)));
        a.abandon(aa);
        assert!(a.open(Role::Initiator, b"x", b"t2").is_ok());
    }

    #[test]
    fn the_end_that_is_behind_catches_up_even_when_it_always_answers() {
        // The initiator's proof is lost: the initiator moved on, the responder did not.
        let (mut a, mut b) = pair();
        let (ka, kb) = run(&mut a, &mut b, false, b"x", b"t1", [false, true, true]);
        assert!(ka.is_some() && kb.is_none());
        assert_ne!(a.value, b.value);
        // Same roles again. The responder speaks first, under a value the initiator has left.
        let (ka, kb) = run(&mut a, &mut b, false, b"x", b"t2", NONE);
        assert!(ka.is_some() && ka == kb);
        assert_eq!(a.value, b.value);
    }

    #[test]
    fn an_end_too_far_behind_is_refused_and_nothing_moves() {
        let (mut a, mut b) = pair();
        let old = b.save();
        for n in 0..(SEARCH as u8 + 2) { run(&mut a, &mut b, false, b"x", &[n], NONE); }
        let mut restored = Secret::load(&old).unwrap();
        let (va, vr) = (a.value, restored.value);
        let (ka, kr) = run(&mut a, &mut restored, false, b"x", b"late", NONE);
        assert!(ka.is_none() && kr.is_none());
        assert_eq!((a.value, restored.value), (va, vr));
    }

    /// Every pattern of lost messages over a run of handshakes, with the roles fixed and with the
    /// roles swapped at each one. After any of them, one handshake with nothing lost confirms at
    /// both ends with one key, and the two ends hold one value. Two ends that both confirmed
    /// always hold the same key.
    #[test]
    fn lost_messages_never_part_two_ends_for_good() {
        for swap in [false, true] {
            for pattern in 0..(1u32 << 12) {
                let (mut a, mut b) = pair();
                for h in 0..4 {
                    let bits = (pattern >> (3 * h)) & 7;
                    let lost = [bits & 1 != 0, bits & 2 != 0, bits & 4 != 0];
                    let t = [h as u8, 1];
                    let (ka, kb) = if swap && h % 2 == 1 { let (kb, ka) = run(&mut b, &mut a, false, b"x", &t, lost); (ka, kb) } else { run(&mut a, &mut b, false, b"x", &t, lost) };
                    if ka.is_some() && kb.is_some() { assert_eq!(ka, kb, "pattern {pattern} swap {swap}"); }
                }
                let (ka, kb) = run(&mut a, &mut b, false, b"x", b"last", NONE);
                assert!(ka.is_some() && ka == kb, "pattern {pattern} swap {swap}");
                assert_eq!(a.value, b.value, "pattern {pattern} swap {swap}");
            }
        }
    }

    #[test]
    fn the_derivations_cannot_be_crossed() {
        // An exchange value chosen to look like another derivation's input gives nothing usable:
        // every message under the secret begins with its own byte.
        let v = bytes(1);
        let th = sha256(b"t");
        for x in [vec![T_STEP], vec![T_MIXED], vec![]] {
            let p = prk(&v, KIND_SESSION, &th, &x);
            assert_ne!(p, step(&v));
            assert_ne!(p, mixed(&v, &bytes(2)));
        }
        let p = prk(&v, KIND_SESSION, &th, b"x");
        assert_ne!(hmac(&p, &[T_KEY]), proof_of(&p, Role::Initiator));
        assert_ne!(proof_of(&p, Role::Initiator), proof_of(&p, Role::Responder));
        assert_ne!(prk(&v, KIND_SESSION, &th, b"x"), prk(&v, KIND_ROUND, &th, b"x"));
        // the length of the exchange is part of the input, so bytes cannot slide between fields
        assert_ne!(prk(&v, KIND_SESSION, &th, b"ab"), prk(&v, KIND_SESSION, &th, b"a"));
    }

    #[test]
    fn a_later_round_is_mixed_in_by_both_or_by_neither() {
        let (mut a, mut b) = pair();
        run(&mut a, &mut b, false, b"x", b"t0", NONE);
        let before = a.value;
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        let (ka, kb) = run(&mut a, &mut b, true, b"", b"r1", NONE);
        assert!(ka.is_some() && ka == kb);
        assert_eq!(a.value, b.value);
        assert_eq!(a.value, mixed(&before, &bytes(5)));
        assert_ne!(a.value, step(&before));
        assert!(!a.holds_round() && !b.holds_round());
    }

    #[test]
    fn a_round_that_differs_at_the_two_ends_is_void_and_parts_nothing() {
        let (mut a, mut b) = pair();
        run(&mut a, &mut b, false, b"x", b"t0", NONE);
        let before = (a.value, b.value);
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(6)).unwrap(); // someone on every road gave each end a different value
        let (ka, kb) = run(&mut a, &mut b, true, b"", b"r1", NONE);
        assert!(ka.is_none() && kb.is_none());
        assert_eq!((a.value, b.value), before);
        // it cannot be dropped yet: a proof for it has been sent
        assert_eq!(a.void_round(), Err(Refusal::Pending));
        // an ordinary session still confirms, and after it the round can be dropped
        let (ka, kb) = run(&mut a, &mut b, false, b"x", b"t1", NONE);
        assert!(ka.is_some() && ka == kb);
        assert_eq!(a.void_round(), Ok(())); assert_eq!(b.void_round(), Ok(()));
    }

    /// A round's confirmation with every pattern of lost messages, then ordinary sessions with
    /// every pattern, with roles fixed and swapped. One end may have mixed and the other not. A
    /// last handshake with nothing lost always brings them to one value and one key.
    #[test]
    fn a_round_half_mixed_is_repaired_by_the_next_session() {
        for swap in [false, true] {
            for pattern in 0..(1u32 << 9) {
                let (mut a, mut b) = pair();
                run(&mut a, &mut b, false, b"x", b"t0", NONE);
                a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
                let l = |h: u32| { let bits = (pattern >> (3 * h)) & 7; [bits & 1 != 0, bits & 2 != 0, bits & 4 != 0] };
                run(&mut a, &mut b, true, b"", b"r1", l(0));
                for h in 1..3u32 {
                    let t = [h as u8, 2];
                    let (ka, kb) = if swap { let (kb, ka) = run(&mut b, &mut a, false, b"x", &t, l(h)); (ka, kb) } else { run(&mut a, &mut b, false, b"x", &t, l(h)) };
                    if ka.is_some() && kb.is_some() { assert_eq!(ka, kb, "pattern {pattern} swap {swap}"); }
                }
                let (ka, kb) = run(&mut a, &mut b, false, b"x", b"last", NONE);
                assert!(ka.is_some() && ka == kb, "pattern {pattern} swap {swap}");
                assert_eq!(a.value, b.value, "pattern {pattern} swap {swap}");
                assert_eq!(a.holds_round(), b.holds_round(), "pattern {pattern} swap {swap}");
            }
        }
    }

    #[test]
    fn a_first_round_over_three_roads_makes_a_secret_only_when_both_hold_one_value() {
        let value = bytes(40);
        let shares = round_split(7, &value, &[bytes(41).to_vec(), bytes(42).to_vec()]).unwrap();
        assert_eq!(shares.len(), 3);
        let join = |altered: bool| {
            let mut j = RoundJoin::new(7, 3).unwrap();
            assert_eq!(j.take().err(), Some(Refusal::NotReady));
            for (i, s) in shares.iter().enumerate().rev() {
                let mut s = s.clone();
                if altered && i == 1 { s.bytes[0] ^= 1; }
                j.add(&s).unwrap(); j.add(&s).unwrap();
            }
            j.take().unwrap()
        };
        let t = round_transcript(7, 3, b"A", b"B", b"fresh-a", b"fresh-b");
        // all three shares as sent
        let (mut a, mut b) = (Secret::from_round(value), Secret::from_round(join(false)));
        assert!(!a.proven());
        let (ka, kb) = run(&mut a, &mut b, false, b"", &t, NONE);
        assert!(ka.is_some() && ka == kb && a.proven() && b.proven());
        // one share altered on its road: the ends hold different values and nothing confirms
        let (mut a, mut b) = (Secret::from_round(value), Secret::from_round(join(true)));
        let (ka, kb) = run(&mut a, &mut b, false, b"", &t, NONE);
        assert!(ka.is_none() && kb.is_none() && !a.proven() && !b.proven());
        // a second, different share for one road voids the round
        let mut j = RoundJoin::new(7, 3).unwrap();
        j.add(&shares[0]).unwrap();
        let mut other = shares[0].clone(); other.bytes[3] ^= 9;
        assert_eq!(j.add(&other), Err(Refusal::Conflict));
        assert_eq!(j.take().err(), Some(Refusal::Conflict));
    }

    #[test]
    fn any_two_of_three_shares_say_nothing_of_the_value() {
        // For a one-byte value, with one share hidden, the shares seen take every pair of values
        // equally often whatever the value is. (The general statement is lean/Lock.lean.)
        for hide in 0..3 {
            let mut counts = vec![[0u32; 2]; 256 * 256];
            for (vi, value) in [0x00u8, 0xa7].iter().enumerate() {
                for r0 in 0..=255u8 { for r1 in 0..=255u8 {
                    let all = [r0, r1, value ^ r0 ^ r1];
                    let seen: Vec<u8> = (0..3).filter(|i| *i != hide).map(|i| all[i]).collect();
                    counts[(seen[0] as usize) << 8 | seen[1] as usize][vi] += 1;
                } }
            }
            assert!(counts.iter().all(|c| c[0] == 1 && c[1] == 1));
        }
    }

    #[test]
    fn exclusive_is_a_function_of_the_report() {
        let road = |relays: &[(u64, u64)]| Road { relays: relays.iter().map(|(d, o)| Relay { device: *d, owner: *o }).collect(), met: vec![true; relays.len() + 1], shaped: vec![true; relays.len() + 1] };
        assert!(exclusive(&[road(&[(1, 10), (2, 20)]), road(&[(3, 30), (4, 40)])]));
        assert!(exclusive(&[road(&[(1, 10)]), road(&[(2, 20)])])); // two shared contacts
        assert!(!exclusive(&[road(&[(1, 10)])])); // one road
        assert!(!exclusive(&[road(&[(1, 10)]), road(&[(1, 10)])])); // one device on both
        assert!(!exclusive(&[road(&[(1, 10)]), road(&[(2, 10)])])); // one owner on both
        assert!(!exclusive(&[road(&[(1, 10), (2, 20)]), road(&[(3, 30), (4, 10)])])); // one owner, far ends
        assert!(!exclusive(&[road(&[]), road(&[(2, 20)])])); // a road with no relay
        let mut r = road(&[(1, 10)]); r.met[1] = false;
        assert!(!exclusive(&[r, road(&[(2, 20)])])); // a hop between devices that have not met
        let mut r = road(&[(1, 10)]); r.shaped[0] = false;
        assert!(!exclusive(&[r, road(&[(2, 20)])])); // a hop that is not shaped
        assert!(exclusive(&[road(&[(1, 10), (5, 10)]), road(&[(2, 20)])])); // one owner twice on ONE road watches one road
    }

    #[test]
    fn save_and_load_carry_on_and_refuse_what_is_not_a_state() {
        let (mut a, mut b) = pair();
        run(&mut a, &mut b, false, b"x", b"t0", NONE);
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        let mut a2 = Secret::load(&a.save()).unwrap();
        assert!(a2.proven() && a2.holds_round());
        let (ka, kb) = run(&mut a2, &mut b, true, b"", b"r", NONE);
        assert!(ka.is_some() && ka == kb);
        let good = a2.save();
        assert!(Secret::load(&good[..67]).is_err());
        let mut bad = good.clone(); bad[0] = 2; assert!(Secret::load(&bad).is_err());
        let mut bad = good.clone(); bad[3] = 0; bad[40] = 1; assert!(Secret::load(&bad).is_err());
        let mut bad = good.clone(); bad[2] = 1; assert!(Secret::load(&bad).is_err());
        let mut bad = good.clone(); for x in bad[4..36].iter_mut() { *x = 0; } assert!(Secret::load(&bad).is_err());
        assert_eq!(b.hold_round(bytes(6)), Ok(())); assert_eq!(b.hold_round(bytes(7)), Err(Refusal::RoundHeld));
    }
}
