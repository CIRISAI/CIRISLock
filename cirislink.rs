//! CIRISLink, reference, version 13. Standard library only. The second part of the reference.
//!
//! Version 1 was read blind and broken: its joiner took a share for any road from whoever
//! handed it over, so one relay with the other roads cut off chose the value an end joined.
//! Version 2 answered that. A second blind read found no break and two faults: a round held and
//! not saved before its proof left could be lost at one end and mixed at the other; and `save`
//! left a copy of the value in a freed buffer. It also found the second assumption stated for
//! less than the derivation used. Version 3 answers those: an attempt is opened only on a state
//! that `save` has handed out; no new round is taken until a session has confirmed after the
//! last; what the exchange gave is the whole message of the call it enters; and a round's value
//! is bound to the whole road report. A third blind read found no break and two faults, both
//! of liveness: a network that replayed proofs from earlier attempts closed an attempt the page
//! said it could not; and a stored state carried no check, so damage looked like a copy.
//! Version 4 answers those and what else that read found: a stored state ends with a check
//! against accidents; a round's joiner makes the context itself, from the report it is given,
//! and says whether the round is a first or a later one. A fourth blind read broke one thing,
//! in the order of the messages and not in any derivation. It also found sentences that said
//! more than was so, and things an implementer needs that were not written down; for those,
//! version 5 changes no derivation but the label of a round's context, which no longer carries
//! a version. What it broke: an initiator opened its half of an attempt when the reply came, however late. By then the end
//! that made the reply's proof could have given the attempt up and finished another, and a
//! proof for a round made before that was still accepted: one end mixed the round at a value
//! the other had stepped past, and the two never confirmed again. Version 5: each end's fresh
//! bytes are an input of their own, an initiator's half exists from the moment its fresh bytes
//! do (`Secret::offer`), and it holds the secret until it is opened or given up. A proof is
//! then accepted only in a half that was already there when the proof was made.
//! A fifth blind read found no break and one fault: `finish` marks a first round's value proven
//! after a round's confirmation as after a session, and the page said only a session did. It
//! found the argument for the rule above worded for more than is so, two caller rules a network
//! that repeats an offer needs, and things an implementer needs that were not written. Version 6
//! answers those, and its stored state says whether the secret was traded at contact.
//! Version 7 adds the clear: two ends end a first round's value that neither proved, by three
//! messages, and never one a far end has proven (`Secret::freeze`). A sixth blind read broke
//! version 7: a "kept" said from a proven state not yet stored, then a stop and a late
//! "frozen", dropped a value the far end had proven; and a round's name used twice let a
//! replayed "dropped" do the same. Version 8 says "kept" only from a stored state
//! (`Clear::Unsaved`), and knows a round by its name and the device that split it. A seventh
//! blind read found no break and no fault, and that a proven end was let forget the name of
//! the round that made its secret, so that it answered a "frozen" with "dropped". Version 9
//! keeps the name beside every secret a first round made, and a round's name ends in its
//! splitter's bit (`RoundJoin` refuses any other). An eighth blind read found no break and no
//! fault. It found that the page did not say that an end which opens a round's confirmation
//! may not drop the round (the code refused it; `open_round` clears the mark), nor when a
//! round's name is stored beside its state. Version 10 states both, and that a secret traded
//! at contact allows no session without it from the trade on. A ninth blind read found one break: a
//! round's confirmation ran no exchange, so a copier of one device's secret on every road of a
//! later round could confirm it at one end in that device's name and part the two. Version 11
//! runs a round's confirmation inside a session, with that session's exchange transcript in its
//! own; no derivation and no code changed. A tenth blind read found no break and no fault, and
//! that version 11 credited the transcript with what the session's keys do: a copier that
//! reads the wire computes the transcript. Version 12 says a round's frames travel sealed and
//! authenticated under the session's keys, and that against a copier constraint 9 rests on that
//! session's cipher too. An eleventh blind read found no break and no fault, and that the page
//! did not say an end gives up its half when it freezes, nor what a meeting does to a first
//! round still pending. Version 13 says both. Every read so far was blind and
//! made for this page; none has come from outside. Every attack the reference CAN refuse is a
//! test below.
//!
//! `cirislock.rs` rests on no hard problem. THIS FILE DOES. Everything it derives rests on
//! HMAC-SHA256 and on nothing else, under four assumptions: two about HMAC-SHA256 as a whole
//! and two about SHA-256 beneath it. One claim rests on more: against a copier of one device's
//! secret, a round's confirmation is kept from it by the session it runs inside, by that
//! session's exchange and by its cipher.
//!   PRF: under a 32-byte key nobody else holds, its output cannot be told from a random
//!     function's.
//!   DUAL: under 32-byte keys the attacker knows or chooses as it goes, any number of them, its outputs on ONE message
//!     that is uniform, secret and of a length the attacker knows cannot be told from random.
//!     This is HMAC as a dual PRF with keys of one length, the case analysed by Backendal,
//!     Bellare, Guenther and Scarlata (2023). The secret message stands alone in its call: no
//!     other byte is in it.
//!   COLLISIONS: no two different inputs with one SHA-256 output are found. Two ends whose
//!     values are not within each other's search then never confirm each other's proofs.
//!   RELATED INPUTS: for a secret uniform `j`, the values H(C, j XOR D), for distinct differences D an
//!     attacker picks one after another, each after seeing whatever was made from the ones
//!     before, cannot be told from independent random values. A share altered on its road
//!     leaves the two ends of a round with `j` and `j XOR D`. Neither PRF nor DUAL gives this.
//! Nothing this file derives is information-theoretic. Only the split of a round is.
//!
//! What it states:
//!   1. A SECRET. Two devices that meet each give 32 bytes; the XOR is their secret.
//!   2. A SESSION. Whatever exchange two devices run, the session's key is made from that
//!      exchange AND the secret. Each end proves to the other that it holds the secret. After a
//!      session the secret is replaced by a one-way function of itself.
//!   3. OUT OF STEP. If one end moved on and the other did not, the end that is behind finds the
//!      value by trying the few that follow its own. Nothing is sent that says which.
//!   4. A ROUND. Two devices that have not met split 32 bytes over several roads (`split` and
//!      `Joiner` of cirislock.rs, and nothing else of it). Each end takes one share from each
//!      road. What they join, bound to the round's name, the road report and their two names,
//!      is their secret once one session has confirmed under it. A later round is confirmed
//!      under the secret they hold and then mixed into it.
//!   5. EXCLUSIVE. A function of a road report that says whether any one owner is on two roads.
//!   6. THE CLEAR. An end that holds a first round's value it never proved may FREEZE: it makes
//!      no proof under the value from then on, and says so. The far end keeps the value if it
//!      is proven, and says so, and the frozen end thaws; otherwise it drops the value and says
//!      so, and the frozen end drops it too. No end drops a value the far end has proven.
//!
//! Random bytes are an INPUT: this file never makes any. The exchange (a key encapsulation, in
//! the network this is written for) and the cipher that uses a session key are outside it.
//!
//! THE DERIVATIONS. `H(k, m)` is HMAC-SHA256 with key `k`. `v` is the secret's current value.
//!   step      v' = H(v, 01)
//!   kx           = H(v, 03 || kind)               kind: a session, or a round's confirmation
//!   mid          = H(kx, x)                       x: what the exchange gave, or a round's value
//!   prk          = H(mid, 04 || transcript)       transcript: the initiator's fresh bytes,
//!                                                 the responder's, each after its length in
//!                                                 8 bytes, then what the caller gave
//!   mixed     v' = H(H(H(v, 03 || 01), r), 05)    r: a round's value; `mid` of a round's
//!                                                 confirmation, in a session's search too
//!   session key  = H(prk, 10)
//!   proof        = H(prk, 11 || role)
//!   a round's value = H(H(C, joined), 07 || context)   C: thirty-two bytes of 06
//!   a state's check = first 8 bytes of H(S, state)     S: thirty-two bytes of 08
//! Under `v`, `mid` and `prk` the messages begin with different bytes, and two that share one
//! differ in the next: 03 is followed by the kind, 11 by the role. Under `kx` and under
//! `C` every message is a secret input alone, with no other byte in the call. No output of one line is the key
//! of another unless it was derived to be. The transcript and the context, which an attacker
//! may choose, enter under keys that an attacker without the secret does not hold. What an
//! attacker on one road chooses is a change to a share: that enters as a change to the message
//! under `C`, which everyone holds, and is what the related-inputs assumption is for.
//!
//! WHAT THE CALLER MUST DO, and this file cannot check:
//!   - `x` is the output of an exchange the two devices ran for this attempt, uniform to
//!     whoever did not run it (a key encapsulation's shared secret is; a raw Diffie-Hellman
//!     value is not, and goes through the exchange's own derivation first), and the exchange
//!     tells each device which device is at the other end;
//!   - each end gives EVERY attempt, a round's confirmation included, fresh bytes of its own:
//!     at least 16, drawn at random when the offer or the answer is made, and known to nobody
//!     before they are sent. Bytes that are only unique, such as a counter, are not enough. An
//!     end whose fresh bytes are used twice, or can be guessed, can be made to accept a proof
//!     whose maker has since moved, and that can part the two ends;
//!   - an end answers a given offer's fresh bytes once, and an initiator looks only at proofs
//!     made for the attempt its half was opened on (the reply's, and a moved responder's next
//!     frame). Otherwise a network that repeats an
//!     offer can close the attempt. An end remembers the fresh bytes it has answered for as
//!     long as an attempt may last, and need not store them: after that, or after a stop, a
//!     repeated offer is answered again, at that cost and no other. A frame that carries a
//!     proof carries the two fresh strings of its attempt, or travels in the one handshake
//!     that carried them;
//!   - the rest of the transcript names both devices; the caller picks the secret by the peer
//!     it names. A round's confirmation runs inside a session the two devices hold: its offer,
//!     reply and proofs travel sealed and authenticated under that session's keys, an end takes
//!     them only from that session, and the rest of its transcript is that session's exchange
//!     transcript. The transcript alone keeps no copier out, since it is made from the wire:
//!     with the frames outside the session's keys, a copier of one device's secret on every road
//!     of the round confirms it at the other end in that device's name, and parts the two;
//!   - the two ends of an attempt agree what kind it is (a session, or the confirmation of a
//!     round); an end that is offered a session answers a session, whether or not it holds a
//!     round. The roles are fixed by the calls: the end that offers, the end that answers;
//!   - an end answers an offer, or does anything else with a secret, only when it has no offer
//!     of its own out for it. The borrow enforces that for one `Secret` in memory;
//!   - an attempt is not left open: the caller drops it after a time it sets;
//!   - whenever a secret's state changes, what `save` returns is stored durably before
//!     anything made under the new state is sent or used: after `trade`, `from_round`,
//!     `hold_round`, `void_round`, `freeze` and `heard_kept`; when `accept` has moved it, before the new proof is sent;
//!     and when `finish` returns, before the key is used. `offer` and `answer`, and the same
//!     for a round, refuse a state `save` has not handed out since it changed. Whether it was stored, this file cannot see;
//!   - a saved state is kept as the secret is, is never copied to a backup, is loaded into one
//!     live `Secret` at a time, and one older than the newest stored is never loaded: an end
//!     that loads a state from before it took a round the far end went on to mix in never
//!     confirms with it again;
//!   - each share of a round is taken only from the road it was sent on: `RoundJoin::add` is
//!     told which road a share came by, and the caller knows that from the device that handed
//!     it over;
//!   - an end that is `proven()` holds no session with that device that did not confirm here,
//!     and an end whose secret was traded at contact (`strong()`) holds none from the trade on,
//!     proven or not: the two devices run one session before they part;
//!   - a round's name ends in its splitter's bit: 0 when the device whose name sorts first,
//!     byte by byte, split it, and 1 otherwise (`RoundJoin` refuses any other). One name sorts
//!     before another by its bytes, compared from the first, and a name that is the start of
//!     a longer one sorts first; a device never
//!     gives two of its own rounds one name with a peer, so no two rounds of a pair share one:
//!     it names them from one count for the peer that only grows, stored before any share of a
//!     round leaves;
//!   - the three messages of a clear ("frozen", "kept", "dropped") are signed by the device that
//!     sends them and name the round. Beside every secret a first round made, for as long as it
//!     holds it, proven or not, the caller keeps that round's name, and believes a message only
//!     from the far device. A "frozen" is answered by `answer_clear` on the secret that round
//!     made, whatever its state; an end that holds no secret of the round gives its joiner
//!     up, if it has one, and then answers "dropped". The caller stores a round's name in one
//!     write with the state `from_round` made, before anything made under it is sent, and a
//!     dropped round's name in the write that deletes the state, before "dropped" leaves (and
//!     before "dropped" leaves where it held no state of the round). A device takes no first
//!     round from a peer while it holds a secret for it. Every end that drops a round's value or
//!     answers "dropped" records, for that peer and splitter, the highest such name, and joins
//!     no first round under it or a lower one. An end freezes when the caller's time has passed
//!     with nothing confirmed and finished under the value, measured from the later of its
//!     making and the last thaw; that time is longer than an attempt may last. An end
//!     whose stored state is proven may say "kept" at once, keeping its half. An end that
//!     freezes gives up any half it has open, and a half kept as bytes is carried across no
//!     freeze. Two devices that hold a first round's secret for each other and then meet drop
//!     it at both ends and trade, each recording the round's name as dropped;
//!   - two devices that split first rounds for each other at once go on with the round split by
//!     the device whose name sorts first: the other ends its own by the clear, then joins that
//!     one. The same holds for later rounds, the other dropping its own when `void_round`
//!     allows;
//!   - "frozen" is sent only once the frozen state is stored, and "dropped" only once the stored
//!     state is deleted. A frozen end says "frozen" again until it hears an answer.
//!
//! WHAT THE REFERENCE DOES NOT DO. It wipes the buffers it allocates that held secret material
//! (not the transcript or the context, which are not secret), the fields of a secret and of an
//! attempt when they are replaced or dropped, and some values it holds in local variables. It
//! does not wipe every local variable that held a secret, nor the copies a compiler leaves on
//! the stack. A saved state it hands out is the caller's to wipe. It is not constant-time
//! beyond its comparisons.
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
    let mut m = Vec::with_capacity(data.len() + 72);
    m.extend_from_slice(data);
    let bits = (data.len() as u64).wrapping_mul(8);
    m.push(0x80);
    while m.len() % 64 != 56 { m.push(0); }
    m.extend_from_slice(&bits.to_be_bytes());
    let mut w = [0u32; 64];
    for block in m.chunks(64) {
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
    wipe(&mut m);
    for x in w.iter_mut() { *x = 0; }
    std::hint::black_box(&w);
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
const T_KX: u8 = 0x03;
const T_PRK: u8 = 0x04;
const T_MIXED: u8 = 0x05;
/// The public key of the first call of a round's value: thirty-two bytes of 06.
const K_JOINED: [u8; 32] = [0x06; 32];
const T_CONTEXT: u8 = 0x07;
const T_KEY: u8 = 0x10;
const T_PROOF: u8 = 0x11;

/// An ordinary session.
const KIND_SESSION: u8 = 0;
/// The confirmation of a round that is being mixed into a secret already held.
const KIND_ROUND: u8 = 1;

/// How many values after its own an end tries. Lost messages put two ends at most one apart
/// (lean/Link.lean, and tested exhaustively below). The rest is margin and licenses nothing.
pub const SEARCH: usize = 4;
/// Different proofs an attempt will refuse before it closes. Each costs 20 trial values. A
/// proof it has already refused, and its own proof sent back to it, are refused at no cost and
/// are not counted. A network that repeats THIS attempt's frames closes nothing, so long as an
/// end answers one offer's fresh bytes once and an initiator looks only at the proofs of the
/// reply it opened on: in one attempt an honest far end then makes at most one proof that does
/// not match. An offer repeated and answered each time gives proofs of other attempts. Proofs
/// replayed from earlier attempts are different proofs and are counted like any other.
pub const MAX_TRIES: u8 = 4;
/// Bytes of a saved state.
pub const STATE: usize = 78;
/// Bytes of a saved state before its check.
const STATE_BODY: usize = 70;
/// The number of the stored layout, its first byte.
const LAYOUT: u8 = 6;
/// The key of a stored state's check: public, and used for nothing else.
const K_STATE: [u8; 32] = [8u8; 32];
/// Fewest bytes an exchange may give.
pub const MIN_X: usize = 32;
/// Fewest fresh bytes an end gives an attempt.
pub const MIN_FRESH: usize = 16;

fn step(v: &[u8; 32]) -> [u8; 32] { hmac(v, &[T_STEP]) }
/// The key under which what the exchange gave is taken in. The secret keys it; `x` is not in it.
fn kx(v: &[u8; 32], kind: u8) -> [u8; 32] { hmac(v, &[T_KX, kind]) }
/// The one call where the secret meets `x`. Its message is `x` and nothing else.
fn mid(v: &[u8; 32], kind: u8, x: &[u8]) -> [u8; 32] { let mut k = kx(v, kind); let o = hmac(&k, x); wipe(&mut k); o }
fn prk(mid: &[u8; 32], transcript: &[u8]) -> [u8; 32] {
    let mut m = vec![T_PRK];
    m.extend_from_slice(transcript);
    hmac(mid, &m)
}
/// The transcript an attempt's proofs are over: the initiator's fresh bytes, the responder's,
/// then what the caller gave. Each length is written in 8 bytes.
fn whole_transcript(initiator: &[u8], responder: &[u8], rest: &[u8]) -> Vec<u8> {
    let mut t = Vec::with_capacity(16 + initiator.len() + responder.len() + rest.len());
    for part in [initiator, responder] { t.extend_from_slice(&(part.len() as u64).to_be_bytes()); t.extend_from_slice(part); }
    t.extend_from_slice(rest);
    t
}
fn prk_under(v: &[u8; 32], kind: u8, x: &[u8], transcript: &[u8]) -> [u8; 32] {
    let mut k = mid(v, kind, x); let p = prk(&k, transcript); wipe(&mut k); p
}
/// The value a secret takes when a round's value `r` is mixed into it.
fn mixed(v: &[u8; 32], r: &[u8; 32]) -> [u8; 32] { let mut k = mid(v, KIND_ROUND, r); let o = hmac(&k, &[T_MIXED]); wipe(&mut k); o }
fn proof_of(p: &[u8; 32], role: Role) -> [u8; 32] { hmac(p, &[T_PROOF, role as u8]) }

/// A round's value: what was joined, bound to the round's context. Two ends that joined the
/// same bytes for different rounds, roads or devices hold different values, and nothing
/// confirms. `joined` is the whole message of the first call, never its key.
pub fn round_value(joined: &[u8; 32], context: &[u8]) -> [u8; 32] {
    let mut k = hmac(&K_JOINED, joined);
    let mut c = vec![T_CONTEXT]; c.extend_from_slice(context);
    let o = hmac(&k, &c); wipe(&mut k); o
}

/// The end that offered is the initiator and the end that answered is the responder: the calls
/// fix the roles, and no caller chooses one.
#[derive(Debug, PartialEq, Clone, Copy)]
enum Role { Initiator = 1, Responder = 2 }
impl Role { fn other(self) -> Role { if self == Role::Initiator { Role::Responder } else { Role::Initiator } } }

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Refusal {
    /// the proof matches no value this end can reach; nothing has changed
    Unconfirmed,
    /// this attempt has looked at too many proofs that did not match
    Closed,
    /// the bytes do not have the shape asked for
    Malformed,
    /// a stored state whose check fails, or of another length: storage damaged it or wrote it in part
    Damaged,
    /// there is no round held
    NoRound,
    /// a round is already held; it is mixed or dropped before another is taken
    RoundHeld,
    /// the far end may have mixed the held round; it cannot be dropped before a session has
    /// confirmed on the unmixed value and been finished
    Pending,
    /// the state has changed since it was last handed out by `save`; save it, store it, then open
    Unsaved,
    /// a round was mixed in and no session has confirmed and been finished since: the far end
    /// may not have followed yet, and no new round is taken until one has. This is the guard the proof of
    /// the round rule is made under (lean/Link.lean, `settled_means_followed`).
    Unsettled,
    /// two different shares for one place, or a joiner whose value was already taken
    Conflict,
    /// a share that arrived by one road and names another road's place
    WrongRoad,
    /// not every share has arrived
    NotReady,
    /// this end has frozen its first round's value: it makes no proof under it, and takes no
    /// round, until the far end has answered
    Frozen,
    /// a secret that is proven, or was traded at contact, is kept: it is never cleared
    Kept,
}

/// The far end's answer to a clear (`Secret::answer_clear`).
pub enum Clear {
    /// this end keeps the secret, because it is proven or was traded at contact, and its state
    /// as it stands has been handed out by `save`: send "kept"
    Kept(Secret),
    /// this end keeps the secret, but its state has changed since `save` last handed it out:
    /// store what `save` gives, then answer again. Nothing is said yet
    Unsaved(Secret),
    /// this end has dropped the value: delete its stored state, then send "dropped"
    Dropped,
}

// ---------------------------------------------------------------- the secret

/// What two devices hold for each other. ONE value, never a table: nothing a message carries
/// picks key material from it. The peer a handshake names picks WHICH secret; that is all.
pub struct Secret {
    value: [u8; 32],
    /// the value of a round both ends have, waiting to be mixed in
    round: Option<[u8; 32]>,
    /// the far end cannot have mixed that round: this end has confirmed a session on the
    /// unmixed value since it last could have sent a proof for the round
    round_clear: bool,
    /// an attempt has confirmed and finished under this secret: some device holds the same value
    proven: bool,
    /// no round was mixed in at this end since the last session that confirmed. The far end is
    /// on this end's chain, or has mixed in, at this end's value, the round this end holds
    /// (`settled_means_followed`)
    settled: bool,
    /// the secret was traded at contact (`trade`), not made by a first round (`from_round`).
    /// Nothing changes it: not a step, not a round mixed in, not holding or dropping one
    strong: bool,
    /// this end is clearing a first round's value it never proved (`freeze`): it makes no proof
    /// under it until the far end has answered
    frozen: bool,
    /// the state as it stands was handed out by `save`, or came from `load`
    saved: std::cell::Cell<bool>,
}
impl Drop for Secret { fn drop(&mut self) { wipe(&mut self.value); if let Some(r) = self.round.as_mut() { wipe(r); } } }

/// The initiator's half of an attempt before the far end has answered: its fresh bytes, and
/// the secret it borrows. The half exists from here on. THE RULE IT KEEPS: a proof is accepted
/// only in a half that was already there when the proof was made. The responder makes its proof
/// after it was shown the offer's fresh bytes; the initiator makes its own after it was shown
/// the responder's; and each proof is over both. Fresh bytes nobody knew before they were sent
/// make "after it was shown them" mean "after the half existed". So while either end waits in a
/// half, the far end has no proof of its making that any other half accepts. Since it made the
/// proof this half is waiting for, the far end has moved only inside this same attempt: on a
/// proof this end made for it, and by finishing it. Dropping an offer gives the attempt up for good:
/// its fresh bytes are never used again. (lean/Link.lean, third part: with halves opened at
/// different times, two ends with no half open are a pair its simpler model reaches.)
pub struct Offer<'a> { s: &'a mut Secret, kind: u8, fresh: Vec<u8> }

/// One try at a session, with both ends' fresh bytes in it. It borrows its secret, so one secret
/// has one attempt at a time and an attempt can be finished on no other secret. Dropping it
/// gives the attempt up.
pub struct Attempt<'a> {
    s: &'a mut Secret,
    role: Role,
    kind: u8,
    transcript: Vec<u8>,
    x: Vec<u8>,
    prk: [u8; 32],
    confirmed: bool,
    tries: u8,
    /// the proofs this attempt has refused: the first `tries` are set
    refused: [[u8; 32]; MAX_TRIES as usize],
}
impl Drop for Attempt<'_> { fn drop(&mut self) { wipe(&mut self.prk); wipe(&mut self.x); } }

impl Secret {
    /// Two devices in one room. Each gives 32 bytes; the secret is their XOR. If the two strings
    /// were made apart it is as random as the better of them. The bytes MUST be random and MUST
    /// reach nobody else. Two strings that are the same give no secret.
    pub fn trade(mine: &[u8; 32], theirs: &[u8; 32]) -> Result<Secret, Refusal> {
        let mut v = [0u8; 32];
        for i in 0..32 { v[i] = mine[i] ^ theirs[i]; }
        if all_zero(&v) { return Err(Refusal::Malformed); }
        Ok(Secret { value: v, round: None, round_clear: false, proven: false, settled: true, strong: true, frozen: false, saved: std::cell::Cell::new(false) })
    }
    /// The value of a FIRST round (`round_value`) between two devices that hold nothing for each
    /// other. It is a secret only once `proven()`: once an attempt under it has confirmed and been
    /// finished: a session, or a round's confirmation run inside a session the two hold, with or
    /// without the secret. Until then nothing says the far end holds the
    /// same value. It is TRIED first in every session with that device, because one lost proof
    /// leaves the far end proven and this end not, and the next session repairs that. It is
    /// never dropped or replaced by this end alone: the far end may have proven it. An end that
    /// is not yet proven guards nothing with it and may still hold a session without it, as it
    /// did before the round. A value that never confirms is ended at both ends by the clear
    /// (`freeze`), or by the two people.
    pub fn from_round(value: [u8; 32]) -> Result<Secret, Refusal> {
        if all_zero(&value) { return Err(Refusal::Malformed); }
        Ok(Secret { value, round: None, round_clear: false, proven: false, settled: true, strong: false, frozen: false, saved: std::cell::Cell::new(false) })
    }
    /// One attempt has confirmed under this secret and been finished. That says some device holds the same value.
    /// It does not say which: after a first round, whoever was on every road can be that device.
    pub fn proven(&self) -> bool { self.proven }
    /// The secret was traded at contact: its two devices have met. A secret a first round made
    /// is not strong, and no later round makes it so.
    pub fn strong(&self) -> bool { self.strong }

    /// The INITIATOR's half of a session, from the moment its fresh bytes exist. `fresh` MUST be
    /// drawn at random now and known to nobody before it is sent, at least `MIN_FRESH` bytes; it is what this end sends to
    /// ask for the session. No proof is made yet. The offer borrows the secret until it is
    /// opened or dropped, so an end with an offer out does nothing else with this secret: to
    /// answer the far end's offer it gives its own up, and a reply to an offer that was given
    /// up finds nothing to open.
    pub fn offer(&mut self, fresh: &[u8]) -> Result<Offer<'_>, Refusal> {
        if fresh.len() < MIN_FRESH { return Err(Refusal::Malformed); }
        if self.frozen { return Err(Refusal::Frozen); }
        if !self.saved.get() { return Err(Refusal::Unsaved); }
        Ok(Offer { s: self, kind: KIND_SESSION, fresh: fresh.to_vec() })
    }
    /// The initiator's half of the confirmation of the round held by `hold_round`.
    pub fn offer_round(&mut self, fresh: &[u8]) -> Result<Offer<'_>, Refusal> {
        if fresh.len() < MIN_FRESH { return Err(Refusal::Malformed); }
        if self.round.is_none() { return Err(Refusal::NoRound); }
        if self.frozen { return Err(Refusal::Frozen); }
        if !self.saved.get() { return Err(Refusal::Unsaved); }
        Ok(Offer { s: self, kind: KIND_ROUND, fresh: fresh.to_vec() })
    }
    /// The RESPONDER's half of a session: answer an offer. `theirs` is the fresh bytes of the
    /// offer; `mine` MUST be drawn at random now and known to nobody before it is sent, at least
    /// `MIN_FRESH` bytes; an end answers one offer's fresh bytes once; `x` is
    /// what the exchange gave both ends, at least `MIN_X` bytes; `transcript` is everything else
    /// both ends saw. Returns this end's proof, made under its current value, to send with
    /// `mine`. The proof is sent whether or not the far end's has been seen: it is what lets an
    /// end that is behind catch up.
    pub fn answer(&mut self, theirs: &[u8], mine: &[u8], x: &[u8], transcript: &[u8]) -> Result<(Attempt<'_>, [u8; 32]), Refusal> {
        if theirs.len() < MIN_FRESH || mine.len() < MIN_FRESH || x.len() < MIN_X { return Err(Refusal::Malformed); }
        if self.frozen { return Err(Refusal::Frozen); }
        if !self.saved.get() { return Err(Refusal::Unsaved); }
        Ok(self.start(Role::Responder, KIND_SESSION, x.to_vec(), &whole_transcript(theirs, mine, transcript)))
    }
    /// The responder's half of the confirmation of the round held by `hold_round`. The round's
    /// value takes the place of the exchange, so the proofs are under the old secret and the new
    /// value together. It gives no session key.
    pub fn answer_round(&mut self, theirs: &[u8], mine: &[u8], transcript: &[u8]) -> Result<(Attempt<'_>, [u8; 32]), Refusal> {
        if theirs.len() < MIN_FRESH || mine.len() < MIN_FRESH { return Err(Refusal::Malformed); }
        let r = self.round.ok_or(Refusal::NoRound)?;
        if self.frozen { return Err(Refusal::Frozen); }
        if !self.saved.get() { return Err(Refusal::Unsaved); }
        self.round_clear = false;
        Ok(self.start(Role::Responder, KIND_ROUND, r.to_vec(), &whole_transcript(theirs, mine, transcript)))
    }
    fn start<'a>(&'a mut self, role: Role, kind: u8, x: Vec<u8>, transcript: &[u8]) -> (Attempt<'a>, [u8; 32]) {
        let p = prk_under(&self.value, kind, &x, transcript);
        let proof = proof_of(&p, role);
        (Attempt { s: self, role, kind, transcript: transcript.to_vec(), x, prk: p, confirmed: false, tries: 0, refused: [[0u8; 32]; MAX_TRIES as usize] }, proof)
    }

    /// Hold the value of a later round (`round_value`) until both ends have confirmed it. A
    /// secret that is not yet proven takes one too: the far end may have proven it.
    pub fn hold_round(&mut self, value: [u8; 32]) -> Result<(), Refusal> {
        if all_zero(&value) { return Err(Refusal::Malformed); }
        if self.round.is_some() { return Err(Refusal::RoundHeld); }
        if !self.settled { return Err(Refusal::Unsettled); }
        if self.frozen { return Err(Refusal::Frozen); }
        self.round = Some(value); self.round_clear = false; self.saved.set(false); Ok(())
    }
    /// Drop a held round. Refused while the far end may have mixed it: that is, until this end
    /// has confirmed a session on the unmixed value, finished it, and made no proof for the
    /// round since. Why that is enough: the session's proof from the far end was made in a half
    /// that was shown fresh bytes this end drew for that session, so it was made after every
    /// proof this end had made for the round. The far end has one half at a time, so its half
    /// that could have accepted one of those is over, and its fresh bytes are never used again;
    /// and it had not mixed the round, or its proof would not have matched the unmixed value.
    /// A state that was loaded is never clear: whether a proof for the round left after the
    /// stored state was written is unknown, because making a proof changes nothing stored.
    pub fn void_round(&mut self) -> Result<(), Refusal> {
        if self.round.is_none() { return Err(Refusal::NoRound); }
        if !self.round_clear { return Err(Refusal::Pending); }
        if let Some(r) = self.round.as_mut() { wipe(r); }
        self.round = None; self.round_clear = false; self.saved.set(false); Ok(())
    }
    pub fn holds_round(&self) -> bool { self.round.is_some() }

    /// Begin to CLEAR a first round's value that this end never proved: from now on this end
    /// makes no proof under it, opens nothing and takes no round, until the far end answers.
    /// Store the state, then send "frozen", named for the round and signed as the layer above
    /// signs its rows. A secret that is proven, or was traded at contact, is never cleared
    /// (`Kept`). The far end answers with `answer_clear`; this end hears it with `heard_kept` or
    /// `heard_dropped`. Why it never drops a value the far end has proven, or could still
    /// prove (lean/Link.lean, fourth part): an end is proven only by taking a proof in a half
    /// of its own, and neither a frozen end nor one that has dropped has a half. An end answers
    /// "dropped" only when it is not proven; a frozen end, which is not proven, thaws only on
    /// "kept"; and only a frozen end drops on "dropped".
    pub fn freeze(&mut self) -> Result<(), Refusal> {
        if self.proven || self.strong { return Err(Refusal::Kept); }
        if !self.frozen { self.frozen = true; self.saved.set(false); }
        Ok(())
    }
    pub fn frozen(&self) -> bool { self.frozen }
    /// The far end has frozen this round's value (its "frozen", checked by the layer above).
    /// A secret that is proven, or was traded at contact, is kept: send "kept", but only once
    /// the state as it stands is stored (`Unsaved` until `save` has handed it out). A "kept"
    /// said from a proven state that a stop then loses would let a late "frozen" drop a value
    /// the far end went on to prove. Otherwise this end drops it, a frozen one included: delete
    /// the stored state, then send "dropped". The borrow means no attempt is open when this is
    /// called.
    pub fn answer_clear(self) -> Clear {
        if self.proven || self.strong {
            if self.saved.get() { Clear::Kept(self) } else { Clear::Unsaved(self) }
        } else { Clear::Dropped }
    }
    /// The far end said "kept": a frozen end thaws, and the next session repairs the pair.
    pub fn heard_kept(&mut self) {
        if self.frozen { self.frozen = false; self.saved.set(false); }
    }
    /// The far end said "dropped". A frozen end drops the value too (`None`): delete the stored
    /// state. An end that is not frozen never asked, and keeps it (`Some`).
    pub fn heard_dropped(self) -> Option<Secret> {
        if self.frozen { None } else { Some(self) }
    }

    /// The whole durable state, `STATE` bytes. It IS the secret: keep it as the secret is kept,
    /// never in a backup, and wipe this copy once it is stored. `offer` and `answer` refuse a
    /// state that has changed since `save` last handed it out. Storing what `save` returns,
    /// durably, before anything made under the new state is sent, is the caller's. Its last 8
    /// bytes are a check against ACCIDENTS: storage that damaged the state. The check's key is
    /// public, so it is no defence against anyone who can write the store.
    pub fn save(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(STATE);
        out.extend_from_slice(&[LAYOUT, self.proven as u8, self.round.is_some() as u8, self.settled as u8, self.strong as u8, self.frozen as u8]);
        out.extend_from_slice(&self.value);
        let mut r = self.round.unwrap_or([0u8; 32]);
        out.extend_from_slice(&r); wipe(&mut r);
        let mut c = hmac(&K_STATE, &out);
        out.extend_from_slice(&c[..STATE - STATE_BODY]); wipe(&mut c);
        self.saved.set(true);
        out
    }
    pub fn load(b: &[u8]) -> Result<Secret, Refusal> {
        // a state of another length is one that storage wrote in part, or damaged
        if b.len() != STATE { return Err(Refusal::Damaged); }
        let mut c = hmac(&K_STATE, &b[..STATE_BODY]);
        // the check guards against accidents only: this comparison need hide nothing
        let good = c[..STATE - STATE_BODY] == b[STATE_BODY..]; wipe(&mut c);
        if !good { return Err(Refusal::Damaged); }
        // a round is held only by an end that is settled: every step that unsettles drops it
        if b[0] != LAYOUT || b[1..6].iter().any(|f| *f > 1) || (b[2] == 1 && b[3] == 0) { return Err(Refusal::Malformed); }
        // only a first round's value that is not proven is frozen
        if b[5] == 1 && (b[1] == 1 || b[4] == 1) { return Err(Refusal::Malformed); }
        let mut value = [0u8; 32]; value.copy_from_slice(&b[6..38]);
        let mut r = [0u8; 32]; r.copy_from_slice(&b[38..70]);
        // an all-zero value is a wiped one, not a secret; a round is held exactly when flagged
        if all_zero(&value) || (b[2] == 1) == all_zero(&r) { return Err(Refusal::Malformed); }
        let round = if b[2] == 1 { Some(r) } else { None };
        Ok(Secret { value, round, round_clear: false, proven: b[1] == 1, settled: b[3] == 1, strong: b[4] == 1, frozen: b[5] == 1, saved: std::cell::Cell::new(true) })
    }
}

impl<'a> Offer<'a> {
    /// The far end answered this offer with `theirs`, its fresh bytes. Opens the session and
    /// returns this end's proof, made under its current value. `x` and `transcript` are as for
    /// `Secret::answer`. An offer is opened once. A refusal here ends the offer.
    pub fn open(self, theirs: &[u8], x: &[u8], transcript: &[u8]) -> Result<(Attempt<'a>, [u8; 32]), Refusal> {
        if self.kind != KIND_SESSION || theirs.len() < MIN_FRESH || x.len() < MIN_X { return Err(Refusal::Malformed); }
        let t = whole_transcript(&self.fresh, theirs, transcript);
        Ok(self.s.start(Role::Initiator, KIND_SESSION, x.to_vec(), &t))
    }
    /// The same for the confirmation of a round: the offer was made by `offer_round`.
    pub fn open_round(self, theirs: &[u8], transcript: &[u8]) -> Result<(Attempt<'a>, [u8; 32]), Refusal> {
        if self.kind != KIND_ROUND || theirs.len() < MIN_FRESH { return Err(Refusal::Malformed); }
        let r = self.s.round.ok_or(Refusal::NoRound)?;
        let t = whole_transcript(&self.fresh, theirs, transcript);
        self.s.round_clear = false;
        Ok(self.s.start(Role::Initiator, KIND_ROUND, r.to_vec(), &t))
    }
}

impl Attempt<'_> {
    pub fn confirmed(&self) -> bool { self.confirmed }
    /// The secret's state as it stands now, for saving after `accept` has moved it.
    pub fn save(&self) -> Vec<u8> { self.s.save() }

    /// Look at the far end's proof. It is tried under this end's own value, then under the
    /// `SEARCH` values that follow it, then under the values the far end would hold had it mixed
    /// the held round and stepped: the mix, and up to `SEARCH` steps before and after it together. Every candidate is computed and
    /// compared whether or not a round is held and whether or not an earlier one matched.
    ///
    /// `Ok(None)`: the far end holds this end's value. The attempt is confirmed.
    /// `Ok(Some(proof))`: the far end was ahead. This end HAS MOVED to its value, the attempt is
    ///   confirmed, and `proof` is this end's proof under the new value. Save, then send it.
    /// `Err(Unconfirmed)`: no match. NOTHING IN THE SECRET HAS CHANGED. The attempt has counted
    ///   the proof, unless it had refused the same one before or it is this end's own proof sent
    ///   back. The far end may be behind: it
    ///   will catch up from this end's proof and send a new one.
    /// On a confirmed attempt every later call is `Ok(None)` and looks at nothing.
    pub fn accept(&mut self, theirs: &[u8; 32]) -> Result<Option<[u8; 32]>, Refusal> {
        if self.confirmed { return Ok(None); }
        if self.tries >= MAX_TRIES { return Err(Refusal::Closed); }
        // Nothing this attempt holds changes until a proof matches, so a proof it refused once
        // it refuses again. Its own proof sent back to it matches nothing either, and is not
        // counted. Proofs are public; these comparisons hide nothing.
        if self.refused[..self.tries as usize].iter().any(|r| r == theirs) { return Err(Refusal::Unconfirmed); }
        if proof_of(&self.prk, self.role) == *theirs { return Err(Refusal::Unconfirmed); }
        let want = self.role.other();
        let own = same(&proof_of(&self.prk, want), theirs);
        // (value, prk, came by mixing the held round)
        let mut hit: Option<([u8; 32], [u8; 32], bool)> = None;
        let mut v = self.s.value;
        for _ in 0..SEARCH {
            v = step(&v);
            let p = prk_under(&v, self.kind, &self.x, &self.transcript);
            if same(&proof_of(&p, want), theirs) && hit.is_none() { hit = Some((v, p, false)); }
        }
        // The far end mixed the round at this end's value or a later one, and may have stepped
        // since. With no round held the same work is done against a round of zeros, and in a
        // round's own confirmation against the held round; in both, nothing it finds counts.
        let held = self.s.round.is_some() && self.kind == KIND_SESSION;
        let mut r = self.s.round.unwrap_or([0u8; 32]);
        let mut base = self.s.value;
        for before in 0..=SEARCH {
            let mut m = mixed(&base, &r);
            for _ in before..=SEARCH {
                let p = prk_under(&m, self.kind, &self.x, &self.transcript);
                if same(&proof_of(&p, want), theirs) && held && hit.is_none() { hit = Some((m, p, true)); }
                m = step(&m);
            }
            wipe(&mut m);
            base = step(&base);
        }
        wipe(&mut v); wipe(&mut base); wipe(&mut r);
        if own { self.confirmed = true; return Ok(None); }
        match hit {
            Some((value, p, by_round)) => {
                wipe(&mut self.s.value);
                self.s.value = value;
                self.prk = p;
                self.confirmed = true;
                self.s.saved.set(false);
                if by_round { if let Some(r) = self.s.round.as_mut() { wipe(r); } self.s.round = None; self.s.round_clear = false; self.s.settled = false; }
                Ok(Some(proof_of(&self.prk, self.role)))
            }
            None => { self.refused[self.tries as usize] = *theirs; self.tries += 1; Err(Refusal::Unconfirmed) }
        }
    }

    /// End a confirmed attempt and move the secret on: by one step after a session, to the mixed
    /// value after a round. The old value is overwritten. A session gives `Some(key)`; a round's
    /// confirmation gives `None`, because no exchange is in it. An attempt that is not confirmed
    /// gives `Err(Unconfirmed)` and moves nothing further than `accept` already has.
    /// SAVE THE SECRET BEFORE USING THE KEY.
    pub fn finish(self) -> Result<Option<[u8; 32]>, Refusal> {
        if !self.confirmed { return Err(Refusal::Unconfirmed); }
        let (key, next) = if self.kind == KIND_ROUND {
            let r = self.s.round.ok_or(Refusal::NoRound)?;
            (None, mixed(&self.s.value, &r))
        } else {
            (Some(hmac(&self.prk, &[T_KEY])), step(&self.s.value))
        };
        wipe(&mut self.s.value);
        self.s.value = next;
        self.s.proven = true;
        self.s.saved.set(false);
        // A round mixed in leaves this end unsettled until a session confirms on the new chain:
        // that session's proof from the far end shows it has followed.
        self.s.settled = self.kind == KIND_SESSION;
        if self.kind == KIND_ROUND { if let Some(r) = self.s.round.as_mut() { wipe(r); } self.s.round = None; }
        // A session confirmed on the unmixed value while a round is held: the far end had not
        // mixed it when it made this session's proof, and that proof was made after every proof
        // this end has made for the round (`void_round` says why). It cannot mix it now without
        // a new proof from this end.
        self.s.round_clear = self.s.round.is_some();
        Ok(key)
    }
}

// ---------------------------------------------------------------- a round over roads

/// Bytes of what a round joins.
pub const ROUND: usize = 32;

/// Split 32 random bytes into one share for each road. `joined` MUST be uniform, made fresh for
/// this round, and given to no one but by this split: the round's value is only as secret as
/// it is. `random` MUST be uniform, independent and never used before: one string of 32 bytes
/// for every road but the last. Share `i` goes by road `i` and by no other.
pub fn round_split(round_id: u64, joined: &[u8; 32], random: &[Vec<u8>]) -> Result<Vec<lock::Share>, Refusal> {
    lock::split(round_id, joined, random).map_err(|_| Refusal::Malformed)
}

/// Collects the shares of one round. One share for each road, and each only from its own road:
/// `road` is the road a share ARRIVED by, which the caller knows from the device that handed
/// it over, and a share that names another place is refused. So whoever is on one road can
/// fill one place and no other. A second, different share for a road voids the round whichever
/// came first, when both come before the value is taken; one that comes after is refused and
/// changes nothing. A share that was altered on its road is NOT seen here: the two ends then hold
/// different values, and the confirmation fails.
pub struct RoundJoin { j: lock::Joiner, round_id: u64, roads: u16 }
impl RoundJoin {
    pub fn new(round_id: u64, roads: u16) -> Result<Self, Refusal> {
        lock::Joiner::new(round_id, roads, ROUND).map(|j| RoundJoin { j, round_id, roads }).map_err(|_| Refusal::Malformed)
    }
    /// A share, and the road it arrived by. Place `i` is road `i` of the report, in the
    /// report's order.
    pub fn add(&mut self, road: u16, s: &lock::Share) -> Result<(), Refusal> {
        if s.index != road { return Err(Refusal::WrongRoad); }
        self.j.add(road, s).map_err(|e| match e { lock::Refusal::Conflict => Refusal::Conflict, lock::Refusal::WrongRoad => Refusal::WrongRoad, _ => Refusal::Malformed })
    }
    /// The round's value, once every road has given its share. The context is made here, from
    /// this joiner's round and the report: a report with another number of roads is refused.
    /// A round's name ends in its splitter's bit: 0 when `from`, the device that split it, sorts
    /// first byte by byte, and 1 otherwise. Any other is refused, so no two rounds of a pair
    /// share a name.
    fn value(&mut self, later: bool, from: &[u8], to: &[u8], roads: &[Road]) -> Result<[u8; 32], Refusal> {
        if roads.len() != self.roads as usize { return Err(Refusal::Malformed); }
        if from == to || ((self.round_id & 1) == 0) != (from < to) { return Err(Refusal::Malformed); }
        let context = round_context(self.round_id, later, from, to, roads);
        let mut v = self.j.take().map_err(|e| match e { lock::Refusal::Conflict => Refusal::Conflict, _ => Refusal::NotReady })?;
        let mut joined = [0u8; 32]; joined.copy_from_slice(&v); wipe(&mut v);
        let out = round_value(&joined, &context); wipe(&mut joined); Ok(out)
    }
    /// A FIRST round: the secret it makes (`Secret::from_round`).
    pub fn take_first(&mut self, from: &[u8], to: &[u8], roads: &[Road]) -> Result<Secret, Refusal> {
        let v = self.value(false, from, to, roads)?;
        Secret::from_round(v)
    }
    /// A LATER round: its value is held in `secret` (`Secret::hold_round`). Nothing is taken
    /// from the joiner if the secret would refuse it.
    pub fn take_later(&mut self, secret: &mut Secret, from: &[u8], to: &[u8], roads: &[Road]) -> Result<(), Refusal> {
        if secret.round.is_some() { return Err(Refusal::RoundHeld); }
        if !secret.settled { return Err(Refusal::Unsettled); }
        if secret.frozen { return Err(Refusal::Frozen); }
        let v = self.value(true, from, to, roads)?;
        secret.hold_round(v)
    }
}

/// What a round's value is bound to: the round's name, whether it is a first round or a later
/// one, the two devices, and the whole report: every relay of every road in the report's order,
/// and what it says of every hop. Two ends that were shown reports that differ in anything hold
/// different values. `from` is the device that split the round and `to` the device it was
/// split for; both ends pass them in that order. The device that split the round makes its own
/// value with this and `round_value`, and hands it to `Secret::from_round` if `later` is false
/// and to `Secret::hold_round` if it is true. Every length is written in 8 bytes, so no two
/// reports are written alike.
pub fn round_context(round_id: u64, later: bool, from: &[u8], to: &[u8], roads: &[Road]) -> Vec<u8> {
    let mut t = b"ciris-link/round".to_vec();
    t.extend_from_slice(&round_id.to_be_bytes());
    t.push(later as u8);
    for part in [from, to] { t.extend_from_slice(&(part.len() as u64).to_be_bytes()); t.extend_from_slice(part); }
    t.extend_from_slice(&(roads.len() as u64).to_be_bytes());
    for road in roads {
        t.extend_from_slice(&(road.relays.len() as u64).to_be_bytes());
        for r in &road.relays { t.extend_from_slice(&r.device.to_be_bytes()); t.extend_from_slice(&r.owner.to_be_bytes()); }
        for flags in [&road.met, &road.shaped] {
            t.extend_from_slice(&(flags.len() as u64).to_be_bytes());
            t.extend(flags.iter().map(|f| *f as u8));
        }
    }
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
/// twice in the report, on two roads or on one, and no owner on two roads. Two devices have met
/// when they hold a secret traded at contact (`Secret::strong`); a secret a first round made
/// does not make them met. A device that belongs to one of the two ends' own
/// owners is counted like any other. The report is trusted input: this is a function of what
/// it says, and of nothing else. Two owner names that are one party are two owners to it.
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

    /// Fresh bytes for tests that run one attempt at a time and tell attempts apart by the rest
    /// of the transcript. They are NOT fresh: a real end draws them anew for every attempt.
    const FI: &[u8] = b"initiator fresh.";
    const FR: &[u8] = b"responder fresh.";

    fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }
    fn bytes(seed: u8) -> [u8; 32] { let mut b = [0u8; 32]; for (i, x) in b.iter_mut().enumerate() { *x = seed.wrapping_mul(31).wrapping_add(i as u8).wrapping_mul(17) ^ seed; } b }
    /// A caller that stores a state: it takes what `save` gives. (These tests keep it nowhere.)
    fn store(s: &Secret) { let mut st = s.save(); wipe(&mut st); }
    fn pair() -> (Secret, Secret) { let (a, b) = (Secret::trade(&bytes(1), &bytes(2)).unwrap(), Secret::trade(&bytes(2), &bytes(1)).unwrap()); store(&a); store(&b); (a, b) }
    /// A pair that has confirmed one session.
    fn proven_pair() -> (Secret, Secret) { let (mut a, mut b) = pair(); run(&mut a, &mut b, false, X, b"first", NONE); (a, b) }
    /// What an exchange gave.
    const X: &[u8] = &[0x58; 32];
    const Y: &[u8] = &[0x59; 32];
    type Out = Option<Option<[u8; 32]>>;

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
    /// `lost[i]` drops message i. For each end: `None` if it did not confirm, else what `finish` gave.
    /// Both ends store their state before they open and when `finish` has returned.
    fn run(i: &mut Secret, r: &mut Secret, round: bool, x: &[u8], t: &[u8], lost: [bool; 3]) -> (Out, Out) {
        store(i); store(r);
        let out = run_unstored(i, r, round, x, t, lost);
        store(i); store(r);
        out
    }
    fn run_unstored(i: &mut Secret, r: &mut Secret, round: bool, x: &[u8], t: &[u8], lost: [bool; 3]) -> (Out, Out) {
        let (mut ar, mut pr) = if round { r.answer_round(FI, FR, t).unwrap() } else { r.answer(FI, FR, x, t).unwrap() };
        let (mut ai, mut pi) = if round { i.offer_round(FI).and_then(|o| o.open_round(FR, t)).unwrap() } else { i.offer(FI).and_then(|o| o.open(FR, x, t)).unwrap() };
        if !lost[0] { if let Ok(Some(p)) = ai.accept(&pr) { pi = p; } }
        let mut again = false;
        if !lost[1] { if let Ok(Some(p)) = ar.accept(&pi) { pr = p; again = true; } }
        if (again || !ai.confirmed()) && !lost[2] { let _ = ai.accept(&pr); }
        let ki = if ai.confirmed() { Some(ai.finish().unwrap()) } else { None };
        let kr = if ar.confirmed() { Some(ar.finish().unwrap()) } else { None };
        (ki, kr)
    }
    const NONE: [bool; 3] = [false, false, false];

    #[test]
    fn review5_strong_is_set_by_a_trade_alone_and_nothing_changes_it() {
        let (mut a, mut b) = pair();
        assert!(a.strong() && b.strong());
        run(&mut a, &mut b, false, X, b"s1", NONE);
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        run(&mut a, &mut b, true, b"", b"r1", NONE);
        run(&mut a, &mut b, false, X, b"s2", NONE);
        assert!(a.strong() && Secret::load(&a.save()).unwrap().strong());
        let (mut c, mut d) = (Secret::from_round(bytes(7)).unwrap(), Secret::from_round(bytes(7)).unwrap());
        store(&c); store(&d);
        assert!(!c.strong());
        run(&mut c, &mut d, false, X, b"s1", NONE);
        c.hold_round(bytes(8)).unwrap(); d.hold_round(bytes(8)).unwrap();
        run(&mut c, &mut d, true, b"", b"r1", NONE);
        run(&mut c, &mut d, false, X, b"s2", NONE);
        assert!(c.proven() && !c.strong() && !Secret::load(&c.save()).unwrap().strong());
    }

    #[test]
    fn review5_a_first_rounds_value_is_proven_by_a_rounds_confirmation_too() {
        // Its proofs are under the value, so a confirmed and finished round's confirmation proves
        // it as a session does. It gives no key.
        let (mut c, mut d) = (Secret::from_round(bytes(7)).unwrap(), Secret::from_round(bytes(7)).unwrap());
        c.hold_round(bytes(8)).unwrap(); d.hold_round(bytes(8)).unwrap();
        let (kc, kd) = run(&mut c, &mut d, true, b"", b"r1", NONE);
        assert_eq!((kc, kd), (Some(None), Some(None)));
        assert!(c.proven() && d.proven());
    }

    /// The network delivers one offer five times, and the responder answers each copy with new
    /// fresh bytes, giving its last half up each time. Four of the five proofs are honest and
    /// refused, so they are counted, and the attempt closes. The two caller rules of condition 5
    /// keep that from happening: answer an offer's fresh bytes once, and look only at proofs
    /// made for the attempt the half was opened on.
    #[test]
    fn review5_a_repeated_offer_closes_an_attempt_unless_the_caller_rules_are_kept() {
        let fresh = |k: u8| -> Vec<u8> { let mut f = FR.to_vec(); f[0] = k; f };
        let (mut a, mut b) = pair();
        let mut proofs = Vec::new();
        for k in 0..5u8 { let (half, p) = b.answer(FI, &fresh(k), X, b"t").unwrap(); proofs.push(p); drop(half); }
        {
            let (mut ai, _) = a.offer(FI).and_then(|o| o.open(&fresh(0), X, b"t")).unwrap();
            for p in &proofs[1..] { assert_eq!(ai.accept(p), Err(Refusal::Unconfirmed)); }
            assert_eq!(ai.accept(&proofs[0]), Err(Refusal::Closed));
        }
        // kept: the half looks only at the proof of the reply it was opened on
        let (mut ai, _) = a.offer(FI).and_then(|o| o.open(&fresh(0), X, b"t")).unwrap();
        assert_eq!(ai.accept(&proofs[0]), Ok(None));
    }

    // ---- the clear of a first round that never confirmed (versions 7 and 8)

    /// Two ends whose first round left them two values (a share was altered on its road). One
    /// freezes, the other answers, and both drop it.
    #[test]
    fn a_first_round_that_never_confirmed_is_cleared_at_both_ends() {
        let (mut a, mut b) = (Secret::from_round(round_value(&bytes(40), b"ctx")).unwrap(), Secret::from_round(round_value(&bytes(41), b"ctx")).unwrap());
        let (ka, kb) = run(&mut a, &mut b, false, X, b"t1", NONE);
        assert!(ka.is_none() && kb.is_none() && !a.proven() && !b.proven());
        a.freeze().unwrap();
        assert!(a.frozen());
        // a frozen end makes no proof and takes no round
        assert_eq!(a.offer(FI).err(), Some(Refusal::Frozen));
        assert_eq!(a.answer(FI, FR, X, b"t").err(), Some(Refusal::Frozen));
        assert_eq!(a.hold_round(bytes(5)).err(), Some(Refusal::Frozen));
        // its state is stored before "frozen" is sent, and a loaded one is still frozen
        let mut a = Secret::load(&a.save()).unwrap();
        assert!(a.frozen());
        assert_eq!(a.answer(FI, FR, X, b"t").err(), Some(Refusal::Frozen));
        a.freeze().unwrap(); // "frozen" may be said again
        assert!(matches!(b.answer_clear(), Clear::Dropped));
        assert!(a.heard_dropped().is_none());
    }

    /// One lost proof leaves one end proven and the other not. The end that is not proven asks
    /// for a clear; the proven end keeps the value, the frozen end thaws, and the next session
    /// repairs the pair.
    #[test]
    fn a_clear_keeps_a_value_the_far_end_has_proven() {
        let v = round_value(&bytes(40), b"ctx");
        let (mut a, mut b) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
        let (ka, kb) = run(&mut a, &mut b, false, X, b"t1", [false, true, true]);
        assert!(ka.is_some() && kb.is_none() && a.proven() && !b.proven());
        b.freeze().unwrap();
        let mut a = match a.answer_clear() { Clear::Kept(a) => a, _ => panic!("a proven and stored value was not kept") };
        b.heard_kept();
        assert!(!b.frozen());
        let (ka, kb) = run(&mut a, &mut b, false, X, b"t2", NONE);
        assert!(matches!(ka, Some(Some(_))) && ka == kb && b.proven());
    }

    /// What the sixth read showed (reports/LINK_REPORT_6.md): with one round's name used twice
    /// between two devices, a "dropped" said for the first round, replayed, is taken for the
    /// second, and a frozen end drops a value the far end has proven. Since version 9 a round's
    /// name ends in its splitter's bit, so A's rounds with B have even names and B's odd: these
    /// two rounds, both named 7, are what a caller that broke that rule makes (`RoundJoin`
    /// refuses the first of them, `review7_a_rounds_name_ends_in_its_splitters_bit`).
    #[test]
    fn review6_a_round_name_used_twice_lets_a_replayed_dropped_part_a_proven_end() {
        let roads = vec![Road { relays: vec![Relay { device: 1, owner: 10 }], met: vec![true; 2], shaped: vec![true; 2] },
                         Road { relays: vec![Relay { device: 2, owner: 20 }], met: vec![true; 2], shaped: vec![true; 2] }];
        let j1 = [0x31u8; 32]; let mut j1b = j1; j1b[0] ^= 4;
        let ctx1 = round_context(7, false, b"A", b"B", &roads);
        let (a1, mut b1) = (Secret::from_round(round_value(&j1, &ctx1)).unwrap(), Secret::from_round(round_value(&j1b, &ctx1)).unwrap());
        b1.freeze().unwrap();
        assert!(matches!(a1.answer_clear(), Clear::Dropped));
        assert!(b1.heard_dropped().is_none());
        let v2 = round_value(&[0x52u8; 32], &round_context(7, false, b"B", b"A", &roads));
        let (mut a, mut b) = (Secret::from_round(v2).unwrap(), Secret::from_round(v2).unwrap());
        let (ka, kb) = run(&mut a, &mut b, false, X, b"t1", [false, true, true]);
        assert!(ka.is_some() && kb.is_none() && a.proven() && !b.proven());
        b.freeze().unwrap();
        // the caller who takes A's round 7's "dropped" for B's round 7 parts the pair
        assert!(b.heard_dropped().is_none());
        assert!(a.proven());
    }

    /// What the seventh read showed (reports/LINK_REPORT_7.md, G1): a layer that kept a round's
    /// name only beside a secret not yet proven let a proven end answer a "frozen" with
    /// "dropped", and the clear dropped a value that end had proven. The name is kept beside
    /// every secret a first round made, proven or not, and a "frozen" is answered on that secret.
    #[test]
    fn review7_a_proven_end_keeps_its_rounds_name_and_answers_kept() {
        struct Layer { s: Option<Secret>, round: Option<u64> }
        impl Layer {
            fn hear_frozen(&mut self, r: u64) -> Said {
                if self.round != Some(r) { return Said::Dropped; }       // holds nothing of that round
                let s = self.s.take().unwrap();
                match s.answer_clear() {
                    Clear::Kept(k) => { self.s = Some(k); Said::Kept }
                    Clear::Unsaved(k) => { store(&k); self.s = Some(k); self.hear_frozen(r) }
                    Clear::Dropped => { self.round = None; Said::Dropped }
                }
            }
        }
        let roads = vec![Road { relays: vec![Relay { device: 1, owner: 10 }], met: vec![true; 2], shaped: vec![true; 2] },
                         Road { relays: vec![Relay { device: 2, owner: 20 }], met: vec![true; 2], shaped: vec![true; 2] }];
        let v = round_value(&[0x44u8; 32], &round_context(8, false, b"A", b"B", &roads));
        let mut a = Layer { s: Some(Secret::from_round(v).unwrap()), round: Some(8) };
        let mut b = Layer { s: Some(Secret::from_round(v).unwrap()), round: Some(8) };
        let (kb, ka) = run(b.s.as_mut().unwrap(), a.s.as_mut().unwrap(), false, X, b"s1", [false, true, true]);
        assert!(kb.is_some() && ka.is_none());
        // B is proven and keeps the round's name all the same
        assert!(b.s.as_ref().unwrap().proven() && !a.s.as_ref().unwrap().proven() && b.round == Some(8));
        a.s.as_mut().unwrap().freeze().unwrap(); store(a.s.as_ref().unwrap());
        assert_eq!(b.hear_frozen(8), Said::Kept);
        let a_s = a.s.as_mut().unwrap(); a_s.heard_kept();
        assert!(!a_s.frozen());
        // the next session repairs the pair
        let (ka, kb) = run(a.s.as_mut().unwrap(), b.s.as_mut().unwrap(), false, X, b"s2", NONE);
        assert!(matches!(ka, Some(Some(_))) && ka == kb && a.s.as_ref().unwrap().proven());
    }

    /// The same read (G2): a share names its round but not its splitter. A round's name ends in
    /// its splitter's bit, so a pair's rounds never share a name, and `RoundJoin` refuses a name
    /// whose bit is not its splitter's.
    #[test]
    fn review7_a_rounds_name_ends_in_its_splitters_bit() {
        let shares = round_split(7, &bytes(40), &[bytes(41).to_vec(), bytes(42).to_vec()]).unwrap();
        let mut j = RoundJoin::new(7, 3).unwrap();
        for (i, s) in shares.iter().enumerate() { j.add(i as u16, s).unwrap(); }
        // A sorts first: A's round 7 is refused, B's round 7 is taken
        assert_eq!(j.take_first(b"A", b"B", &three_roads()).err(), Some(Refusal::Malformed));
        assert_eq!(j.take_first(b"A", b"A", &three_roads()).err(), Some(Refusal::Malformed));
        assert!(j.take_first(b"B", b"A", &three_roads()).is_ok());
        let shares = round_split(8, &bytes(40), &[bytes(41).to_vec(), bytes(42).to_vec()]).unwrap();
        let mut j = RoundJoin::new(8, 3).unwrap();
        for (i, s) in shares.iter().enumerate() { j.add(i as u16, s).unwrap(); }
        assert_eq!(j.take_first(b"B", b"A", &three_roads()).err(), Some(Refusal::Malformed));
        assert!(j.take_first(b"A", b"B", &three_roads()).is_ok());
    }

    /// Two devices that split first rounds for each other at once: A's round 8 goes on, because A
    /// sorts first. B ends its own round 7 by the clear, A answers "dropped" because it holds
    /// neither a secret nor a joiner of round 7, and B then joins round 8. A's round is untouched.
    #[test]
    fn review7_two_first_rounds_split_at_once_end_in_the_one_whose_splitter_sorts_first() {
        let roads = three_roads();
        let (j8, j7) = (bytes(50), bytes(60));
        let s8 = round_split(8, &j8, &[bytes(51).to_vec(), bytes(52).to_vec()]).unwrap();
        let s7 = round_split(7, &j7, &[bytes(61).to_vec(), bytes(62).to_vec()]).unwrap();
        // each splitter holds its own round's value at once
        let mut a8 = Secret::from_round(round_value(&j8, &round_context(8, false, b"A", b"B", &roads))).unwrap();
        let mut b7 = Secret::from_round(round_value(&j7, &round_context(7, false, b"B", b"A", &roads))).unwrap();
        store(&a8); store(&b7);
        // A's layer: the secrets it holds and the joiners it keeps, each by its round's name.
        // A never joins round 7, so it keeps no joiner for it.
        drop(s7);
        let a_secrets: Vec<(u64, &Secret)> = vec![(8, &a8)];
        let a_joiners: Vec<u64> = vec![];
        let a_answers = |r: u64| -> Said {
            match a_secrets.iter().find(|(n, _)| *n == r) {
                Some((_, s)) => if s.proven() || s.strong() { Said::Kept } else { Said::Dropped },
                None => { assert!(!a_joiners.contains(&r)); Said::Dropped }
            }
        };
        // B freezes its round 7 and says "frozen" for it; A answers on round 7, not on its own 8
        b7.freeze().unwrap(); store(&b7);
        assert_eq!(a_answers(7), Said::Dropped);
        assert!(b7.heard_dropped().is_none());        // B drops round 7
        assert!(!a8.frozen() && !a8.proven());        // A's round 8 is untouched
        // B joins round 8 and the first session confirms both
        let mut j = RoundJoin::new(8, 3).unwrap();
        for (i, s) in s8.iter().enumerate() { j.add(i as u16, s).unwrap(); }
        let mut b8 = j.take_first(b"A", b"B", &roads).unwrap();
        let (ka, kb) = run(&mut a8, &mut b8, false, X, b"t", NONE);
        assert!(matches!(ka, Some(Some(_))) && ka == kb && a8.proven() && b8.proven());
    }

    #[test]
    fn a_proven_or_traded_secret_is_never_frozen_and_always_kept() {
        let (mut a, b) = pair();
        assert_eq!(a.freeze(), Err(Refusal::Kept));
        assert!(!a.frozen());
        assert!(matches!(b.answer_clear(), Clear::Kept(_)));
        let v = round_value(&bytes(40), b"ctx");
        let (mut c, mut d) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
        run(&mut c, &mut d, false, X, b"t1", NONE);
        assert_eq!(c.freeze(), Err(Refusal::Kept));
        assert!(matches!(d.answer_clear(), Clear::Kept(_)));
        // a stored state that says frozen with proven, or frozen with strong, is none `save` gives
        let reseal = |b: &mut Vec<u8>| { let c = hmac(&K_STATE, &b[..STATE_BODY]); b[STATE_BODY..].copy_from_slice(&c[..STATE - STATE_BODY]); };
        let mut e = Secret::from_round(v).unwrap();
        e.freeze().unwrap();
        let good = e.save();
        assert_eq!(good[5], 1);
        assert!(Secret::load(&good).unwrap().frozen());
        let mut bad = good.clone(); bad[1] = 1; reseal(&mut bad); assert_eq!(Secret::load(&bad).err(), Some(Refusal::Malformed));
        let mut bad = good.clone(); bad[4] = 1; reseal(&mut bad); assert_eq!(Secret::load(&bad).err(), Some(Refusal::Malformed));
        let mut bad = good.clone(); bad[5] = 2; reseal(&mut bad); assert_eq!(Secret::load(&bad).err(), Some(Refusal::Malformed));
    }

    #[test]
    fn two_ends_that_freeze_at_once_both_drop() {
        let v = round_value(&bytes(40), b"ctx");
        let (mut a, mut b) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
        a.freeze().unwrap(); b.freeze().unwrap();
        // each hears the other's "frozen" before any answer
        assert!(matches!(a.answer_clear(), Clear::Dropped));
        assert!(matches!(b.answer_clear(), Clear::Dropped));
    }

    #[test]
    fn an_answer_to_a_clear_this_end_never_asked_for_changes_nothing() {
        let v = round_value(&bytes(40), b"ctx");
        let (mut a, b) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
        store(&a);
        a.heard_kept();
        assert!(!a.frozen() && a.saved.get());
        let a = a.heard_dropped().expect("an end that is not frozen keeps its value");
        assert_eq!(a.value, b.value);
    }

    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Said { Frozen, Kept, Dropped }
    struct Clearing { s: Option<Secret>, half: Half, stored: Option<Vec<u8>>, next_round: u8 }

    /// End `e` hears `said`. It gives up its half first; the layer above has checked that the
    /// far end said it. An end that holds nothing of the round answers "frozen" with "dropped".
    fn hear(d: &mut [Clearing; 2], told: &mut [Vec<Said>; 2], e: usize, said: Said) {
        let f = 1 - e;
        let dv = &mut d[e];
        dv.half = Half::Idle;
        match (said, dv.s.take()) {
            (Said::Frozen, None) => told[f].push(Said::Dropped),
            (Said::Frozen, Some(mut s)) => loop {
                match s.answer_clear() {
                    Clear::Kept(k) => { dv.s = Some(k); told[f].push(Said::Kept); break; }
                    // a proven state not yet stored is stored, and then the answer is given
                    Clear::Unsaved(k) => { dv.stored = Some(k.save()); s = k; }
                    // the stored state is deleted before "dropped" is sent
                    Clear::Dropped => { dv.stored = None; told[f].push(Said::Dropped); break; }
                }
            },
            (Said::Kept, Some(mut s)) => { s.heard_kept(); dv.stored = Some(s.save()); dv.s = Some(s); }
            (Said::Dropped, Some(s)) => match s.heard_dropped() { Some(s) => dv.s = Some(s), None => dv.stored = None },
            (_, None) => {}
        }
    }

    /// One history of the two ends of a first round, driven as `staggered_history` drives two
    /// ends, with the clear added. An end that is not proven may freeze whenever it has no half
    /// open, and may say "frozen" again at any time. Every message of a clear ever sent stays
    /// deliverable, any number of times and in any order, as every offer, reply and proof does.
    /// An end that is told something gives up its half first. With `same` the two ends joined
    /// one value; without it a share was altered and they hold two. After every step: an end
    /// that has dropped the value leaves the far end not proven. At the end every message is
    /// heard and no end stays frozen; two ends that both still hold the value then confirm a
    /// session. With `forged`, the network also delivers messages of a clear that nobody sent,
    /// as the forging attacker can: then the one thing that still holds is that a proven end
    /// never loses its value (constraint 3). Returns whether the two ends dropped it.
    fn cleared_history(seed: u64, steps: usize, same: bool, forged: bool) -> bool {
        let mut state = seed.wrapping_mul(0x9e3779b97f4a7c15) ^ 0x2545f4914f6cdd1d;
        let mut next = move |n: u64| -> u64 { state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (state >> 33) % n };
        let va = round_value(&bytes(60), b"ctx");
        let vb = if same { va } else { round_value(&bytes(61), b"ctx") };
        let dev = |v: [u8; 32]| { let s = Secret::from_round(v).unwrap(); let stored = s.save(); Clearing { s: Some(s), half: Half::Idle, stored: Some(stored), next_round: 0 } };
        let mut d = [dev(va), dev(vb)];
        let mut offers: [Vec<(bool, [u8; 16])>; 2] = [Vec::new(), Vec::new()];
        let mut replies: [Vec<([u8; 16], [u8; 16])>; 2] = [Vec::new(), Vec::new()];
        let mut proofs: [Vec<[u8; 32]>; 2] = [Vec::new(), Vec::new()];
        let mut told: [Vec<Said>; 2] = [Vec::new(), Vec::new()];
        let mut drawn = 0u64;
        let mut fresh = move || { drawn += 1; let mut f = *b"fresh.. ........"; f[8..].copy_from_slice(&drawn.to_be_bytes()); f };
        let check = |d: &[Clearing; 2]| {
            if forged { return; }
            for e in 0..2 { if d[e].s.is_none() { assert!(d[1 - e].s.as_ref().map_or(true, |s| !s.proven()), "seed {seed}: an end dropped a value the far end has proven"); } }
        };
        // a proven end never loses its value, whatever it is told
        let hear_kept = |d: &mut [Clearing; 2], told: &mut [Vec<Said>; 2], e: usize, said: Said| {
            let was = d[e].s.as_ref().map_or(false, |s| s.proven());
            hear(d, told, e, said);
            assert!(!was || d[e].s.as_ref().map_or(false, |s| s.proven()), "seed {seed}: a proven end lost its value on {said:?}");
        };
        for _ in 0..steps {
            let e = next(2) as usize;
            let f = 1 - e;
            let pick = next(100);
            if pick < 8 {
                if forged && next(3) == 0 { let said = [Said::Frozen, Said::Kept, Said::Dropped][next(3) as usize]; hear_kept(&mut d, &mut told, e, said); }
                else if !told[e].is_empty() { let said = told[e][next(told[e].len() as u64) as usize]; hear_kept(&mut d, &mut told, e, said); }
                check(&d);
                continue;
            }
            let dv = &mut d[e];
            let s = match dv.s.as_mut() { Some(s) => s, None => continue };
            match std::mem::replace(&mut dv.half, Half::Idle) {
                // freeze, or say "frozen" again
                Half::Idle if pick < 14 => match s.freeze() {
                    Ok(()) => { dv.stored = Some(s.save()); told[f].push(Said::Frozen); }
                    Err(r) => { assert_eq!(r, Refusal::Kept); assert!(s.proven() || s.strong()); }
                },
                // a frozen end makes no proof and takes no round; it may stop and load
                Half::Idle if s.frozen() => {
                    if next(2) == 0 { *s = Secret::load(dv.stored.as_ref().unwrap()).unwrap(); assert!(s.frozen()); continue; }
                    let fr = fresh();
                    assert_eq!(s.offer(&fr).err(), Some(Refusal::Frozen));
                    if let Some(&(_, theirs)) = offers[f].last() { assert_eq!(s.answer(&theirs, &fr, X, b"t").err(), Some(Refusal::Frozen)); }
                    assert!(s.hold_round(bytes(100 + dv.next_round)).is_err());
                }
                Half::Idle if pick < 40 => {
                    let round = s.holds_round() && next(2) == 0;
                    let fr = fresh();
                    assert!(if round { s.offer_round(&fr).is_ok() } else { s.offer(&fr).is_ok() });
                    offers[e].push((round, fr));
                    dv.half = Half::Offered { round, fresh: fr };
                }
                Half::Idle if pick < 72 && !offers[f].is_empty() => {
                    let n = offers[f].len() as u64;
                    let (round, theirs) = offers[f][if next(4) != 0 { n - 1 } else { next(n) } as usize];
                    if round && !s.holds_round() { continue; }
                    let mine = fresh();
                    let (att, proof) = if round { s.answer_round(&theirs, &mine, b"t").unwrap() } else { s.answer(&theirs, &mine, X, b"t").unwrap() };
                    let k = keep(&att); drop(att);
                    replies[e].push((theirs, mine)); proofs[e].push(proof);
                    dv.half = Half::Open(k);
                }
                Half::Idle if pick < 85 => {
                    if next(3) != 0 { if s.hold_round(bytes(100 + dv.next_round)).is_ok() { dv.next_round += 1; dv.stored = Some(s.save()); } }
                    else if s.void_round().is_ok() { dv.stored = Some(s.save()); }
                }
                Half::Idle if pick < 92 => *s = Secret::load(dv.stored.as_ref().unwrap()).unwrap(),
                Half::Idle => {}
                Half::Offered { round, fresh: mine } if pick < 72 => {
                    let fits: Vec<[u8; 16]> = replies[f].iter().filter(|r| r.0 == mine).map(|r| r.1).collect();
                    let theirs = if !fits.is_empty() && next(8) != 0 { fits[next(fits.len() as u64) as usize] }
                        else if !replies[f].is_empty() && next(4) == 0 { replies[f][next(replies[f].len() as u64) as usize].1 }
                        else { dv.half = Half::Offered { round, fresh: mine }; continue };
                    let (att, proof) = if round { s.offer_round(&mine).unwrap().open_round(&theirs, b"t").unwrap() } else { s.offer(&mine).unwrap().open(&theirs, X, b"t").unwrap() };
                    let k = keep(&att); drop(att);
                    proofs[e].push(proof);
                    dv.half = Half::Open(k);
                }
                Half::Offered { .. } if pick >= 90 => {}
                kept @ Half::Offered { .. } => dv.half = kept,
                Half::Open(k) if k.confirmed && pick < 72 => {
                    again(s, &k).finish().unwrap();
                    dv.stored = Some(s.save());
                }
                Half::Open(k) if pick < 85 => {
                    let p = match next(10) {
                        0 => { let mut junk = [0u8; 32]; for x in junk.iter_mut() { *x = next(256) as u8; } junk }
                        1 if !proofs[e].is_empty() => proofs[e][next(proofs[e].len() as u64) as usize],
                        _ if !proofs[f].is_empty() => { let n = proofs[f].len() as u64; proofs[f][if next(4) != 0 { n - 1 - next(n.min(3)) } else { next(n) } as usize] }
                        _ => { dv.half = Half::Open(k); continue }
                    };
                    let mut att = again(s, &k);
                    let out = att.accept(&p);
                    let k = keep(&att); drop(att);
                    if let Ok(Some(moved)) = out { dv.stored = Some(s.save()); proofs[e].push(moved); }
                    dv.half = Half::Open(k);
                }
                Half::Open(_) if pick >= 92 => { if next(2) == 0 { *s = Secret::load(dv.stored.as_ref().unwrap()).unwrap(); } }
                kept => dv.half = kept,
            }
            check(&d);
        }
        // The end: both give up their halves, an end that is not proven asks for a clear, and
        // every message is heard in the order it was sent, an end still frozen saying "frozen"
        // again each time round, until nothing is left to hear.
        for dv in d.iter_mut() { dv.half = Half::Idle; }
        let mut heard = [0usize; 2];
        for _ in 0..6 {
            for e in 0..2 {
                if let Some(s) = d[e].s.as_mut() { if s.freeze().is_ok() { d[e].stored = Some(s.save()); told[1 - e].push(Said::Frozen); } }
            }
            for e in 0..2 {
                while heard[e] < told[e].len() { let said = told[e][heard[e]]; heard[e] += 1; hear_kept(&mut d, &mut told, e, said); check(&d); }
            }
            if d.iter().all(|dv| dv.s.as_ref().map_or(true, |s| !s.frozen())) && heard[0] == told[0].len() && heard[1] == told[1].len() { break; }
        }
        assert!(d.iter().all(|dv| dv.s.as_ref().map_or(true, |s| !s.frozen())), "seed {seed}: an end is still frozen after every message was heard");
        if forged { return d.iter().all(|dv| dv.s.is_none()); }
        match (d[0].s.take(), d[1].s.take()) {
            (None, None) => true,
            (Some(mut a), Some(mut b)) => {
                assert!(same, "seed {seed}: two ends that never shared a value both kept it");
                assert!(a.proven() || b.proven(), "seed {seed}: a value neither end proved was kept");
                let (ka, kb) = run(&mut a, &mut b, false, X, b"clean", NONE);
                assert!(matches!(ka, Some(Some(_))) && ka == kb && a.value == b.value, "seed {seed}: two ends that kept the value did not confirm");
                false
            }
            _ => panic!("seed {seed}: one end kept the value and the other dropped it"),
        }
    }

    /// What the sixth read broke (reports/LINK_REPORT_6.md, B1): a "kept" said from a proven
    /// state that was not yet stored. The end then stops, loads its older state, is not proven,
    /// and a late "frozen" makes it drop a value the far end went on to prove. Version 8 says
    /// "kept" only from a stored state: until then `answer_clear` gives `Unsaved`.
    #[test]
    fn review6_kept_is_said_only_from_a_stored_state() {
        let v = round_value(&bytes(40), b"ctx");
        let (mut x, mut y) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
        store(&x);
        let y_stored = y.save();
        {   // y takes x's proof and finishes; y's proof is lost; no key is used
            let (mut ay, _lost) = y.answer(FI, FR, X, b"s1").unwrap();
            let (_ax, px) = x.offer(FI).and_then(|o| o.open(FR, X, b"s1")).unwrap();
            assert_eq!(ay.accept(&px), Ok(None));
            assert!(ay.finish().unwrap().is_some());
        }
        assert!(y.proven() && !x.proven() && !y.saved.get());
        x.freeze().unwrap(); store(&x);
        // "frozen" reaches y: nothing is said until the proven state is stored
        let y_mem = match y.answer_clear() { Clear::Unsaved(s) => s, _ => panic!("an answer from an unstored state") };
        // y stops before storing: its newest stored state is not proven, and x is still frozen
        drop(y_mem);
        let y = Secret::load(&y_stored).unwrap();
        assert!(!y.proven() && x.frozen());
        // x says "frozen" again; y, not proven, drops; x follows. Neither was proven.
        assert!(matches!(y.answer_clear(), Clear::Dropped));
        assert!(x.heard_dropped().is_none());
        // and an end that stores first says "kept"
        let (mut a, mut b) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
        store(&a); store(&b);
        {   let (mut ab, _lost) = b.answer(FI, FR, X, b"s1").unwrap();
            let (_aa, pa) = a.offer(FI).and_then(|o| o.open(FR, X, b"s1")).unwrap();
            assert_eq!(ab.accept(&pa), Ok(None)); ab.finish().unwrap(); }
        a.freeze().unwrap();
        let b = match b.answer_clear() { Clear::Unsaved(s) => s, _ => panic!() };
        store(&b);
        assert!(matches!(b.answer_clear(), Clear::Kept(_)));
    }

    /// The same read (G1): a "frozen" that comes back to the end that said it, believed, drops
    /// a frozen end whose far end is proven. An end believes a message of the clear only when
    /// the far device signed it.
    #[test]
    fn review6_a_reflected_frozen_is_believed_only_by_a_caller_that_breaks_the_signer_rule() {
        let v = round_value(&bytes(40), b"ctx");
        let (mut x, mut y) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
        store(&x); store(&y);
        { let (mut ay, _l) = y.answer(FI, FR, X, b"s1").unwrap();
          let (_ax, px) = x.offer(FI).and_then(|o| o.open(FR, X, b"s1")).unwrap();
          assert_eq!(ay.accept(&px), Ok(None)); ay.finish().unwrap(); }
        store(&y); x.freeze().unwrap(); store(&x);
        assert!(matches!(x.answer_clear(), Clear::Dropped)); // x took its own "frozen"
        assert!(y.proven());
    }

    /// The sixth read's driver (LINK_REPORT_6.md, B1), on the reference's own clear driver: a
    /// caller that stores a finished session late, as condition 6 allows while no key is used,
    /// and hears any message ever sent, any number of times. Returns whether an end dropped a
    /// value the far end holds proven and stored. Version 7 did in 4 of 20,000 histories.
    fn lazy_store_history(seed: u64, steps: usize) -> bool {
        let mut state = seed.wrapping_mul(0x9e3779b97f4a7c15) ^ 0x0b11d6;
        let mut next = move |n: u64| -> u64 { state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (state >> 33) % n };
        let v = round_value(&bytes(60), b"ctx");
        let dev = |v: [u8; 32]| { let s = Secret::from_round(v).unwrap(); let stored = s.save(); Clearing { s: Some(s), half: Half::Idle, stored: Some(stored), next_round: 0 } };
        let mut d = [dev(v), dev(v)];
        let mut told: [Vec<Said>; 2] = [Vec::new(), Vec::new()];
        let mut pending = [false; 2];
        for step in 0..steps {
            let e = next(2) as usize; let f = 1 - e;
            let pick = next(12);
            match if pick < 2 { 0 } else if pick < 4 { 1 } else if pick < 8 { 2 } else if pick < 10 { 3 } else { 4 } {
                0 => {
                    if !d.iter().all(|x| x.s.as_ref().map_or(false, |s| !s.frozen())) { continue; }
                    for k in 0..2 { if pending[k] { d[k].stored = Some(d[k].s.as_ref().unwrap().save()); pending[k] = false; } }
                    let lost = [next(2) == 0, next(2) == 0, next(2) == 0];
                    let t = [step as u8, (step >> 8) as u8, 7];
                    let (lo, hi) = d.split_at_mut(1);
                    let (a, b) = (lo[0].s.as_mut().unwrap(), hi[0].s.as_mut().unwrap());
                    let (ka, kb) = if e == 0 { run_unstored(a, b, false, X, &t, lost) } else { let (kb, ka) = run_unstored(b, a, false, X, &t, lost); (ka, kb) };
                    for (k, out) in [(0usize, ka), (1usize, kb)] {
                        if out.is_some() { if next(2) == 0 { d[k].stored = Some(d[k].s.as_ref().unwrap().save()); } else { pending[k] = true; } }
                    }
                }
                1 => { if pending[e] { continue; }
                       if let Some(s) = d[e].s.as_mut() { if s.freeze().is_ok() { d[e].stored = Some(s.save()); told[f].push(Said::Frozen); } } }
                2 => { if told[e].is_empty() { continue; }
                       let said = told[e][next(told[e].len() as u64) as usize];
                       hear(&mut d, &mut told, e, said);
                       if d[e].s.as_ref().map_or(true, |s| s.saved.get()) { pending[e] = false; } }
                3 => { if let Some(st) = d[e].stored.as_ref() { if d[e].s.is_some() { d[e].s = Some(Secret::load(st).unwrap()); pending[e] = false; } } }
                _ => { if pending[e] { d[e].stored = Some(d[e].s.as_ref().unwrap().save()); pending[e] = false; } }
            }
            for k in 0..2 { if d[k].s.is_none() && !pending[1 - k] && d[1 - k].s.as_ref().map_or(false, |s| s.proven()) { return true; } }
        }
        false
    }

    #[test]
    fn review6_a_late_store_and_a_late_frozen_drop_nothing_the_far_end_proved() {
        let n: u64 = std::env::var("LINK_LATE_STORE").ok().and_then(|v| v.parse().ok()).unwrap_or(2000);
        for seed in [2504u64, 17100, 18668, 19373].into_iter().chain(0..n) {
            assert!(!lazy_store_history(seed, 120), "seed {seed}: an end dropped a value the far end proved");
        }
    }

    #[test]
    fn a_clear_never_drops_a_value_the_far_end_has_proven_and_always_ends() {
        let histories: u64 = std::env::var("LINK_CLEAR_HISTORIES").ok().and_then(|v| v.parse().ok()).unwrap_or(1000);
        let mut dropped = [0u64; 2];
        for seed in 0..histories {
            for (i, same) in [true, false].into_iter().enumerate() { if cleared_history(seed, 200, same, false) { dropped[i] += 1; } }
            cleared_history(seed, 200, true, true);
        }
        // two ends that hold two values always drop them; two that hold one keep it in some histories and drop it in others
        assert_eq!(dropped[1], histories);
        assert!(histories < 20 || (dropped[0] > 0 && dropped[0] < histories), "{dropped:?}");
        if std::env::var("LINK_CLEAR_HISTORIES").is_ok() { eprintln!("one value: dropped in {} of {histories}; two values: dropped in {}", dropped[0], dropped[1]); }
    }

    #[test]
    fn two_ends_in_step_get_one_key_and_move_on() {
        let (mut a, mut b) = pair();
        let v0 = a.value;
        assert!(!a.proven());
        let (ka, kb) = run(&mut a, &mut b, false, X, b"t1", NONE);
        assert!(matches!(ka, Some(Some(_))) && ka == kb);
        assert_eq!(a.value, b.value);
        assert_ne!(a.value, v0);
        assert!(a.proven() && b.proven());
        // the same exchange and transcript later give another key, because the secret moved
        let (ka2, _) = run(&mut a, &mut b, false, X, b"t1", NONE);
        assert_ne!(ka, ka2);
    }

    #[test]
    fn the_key_depends_on_the_secret_the_exchange_and_the_transcript() {
        let key = |s: u8, x: &[u8], t: &[u8]| { let mut a = Secret::trade(&bytes(s), &bytes(9)).unwrap(); let mut b = Secret::trade(&bytes(9), &bytes(s)).unwrap(); run(&mut a, &mut b, false, x, t, NONE).0.unwrap() };
        let k = key(1, X, b"t");
        assert_ne!(k, key(2, X, b"t"));
        assert_ne!(k, key(1, Y, b"t"));
        assert_ne!(k, key(1, X, b"u"));
    }

    #[test]
    fn an_exchange_that_gave_too_little_is_refused() {
        let (mut a, _) = pair();
        assert!(matches!(a.offer(FI).and_then(|o| o.open(FR, b"", b"t")), Err(Refusal::Malformed)));
        assert!(matches!(a.offer(FI).and_then(|o| o.open(FR, &[7u8; 31], b"t")), Err(Refusal::Malformed)));
        assert!(a.offer(FI).and_then(|o| o.open(FR, &[7u8; 32], b"t")).is_ok());
        assert_eq!(Secret::trade(&bytes(3), &bytes(3)).err(), Some(Refusal::Malformed));
    }

    #[test]
    fn without_the_secret_no_proof_is_accepted_and_nothing_moves() {
        let (mut a, _) = pair();
        let mut stranger = Secret::trade(&bytes(7), &bytes(8)).unwrap(); // knows the exchange and the transcript, not the secret
        store(&stranger);
        let v0 = a.value;
        let (_, ps) = stranger.answer(FI, FR, X, b"t").unwrap();
        let (mut aa, _) = a.offer(FI).and_then(|o| o.open(FR, X, b"t")).unwrap();
        assert_eq!(aa.accept(&ps), Err(Refusal::Unconfirmed));
        assert_eq!(aa.finish(), Err(Refusal::Unconfirmed));
        assert_eq!(a.value, v0);
        assert!(!a.proven());
    }

    #[test]
    fn an_attempt_closes_after_too_many_bad_proofs_and_the_secret_stays() {
        let (mut a, mut b) = pair();
        let v0 = a.value;
        let (mut aa, _) = a.offer(FI).and_then(|o| o.open(FR, X, b"t")).unwrap();
        for i in 0..MAX_TRIES { assert_eq!(aa.accept(&bytes(100 + i)), Err(Refusal::Unconfirmed)); }
        assert_eq!(aa.accept(&bytes(3)), Err(Refusal::Closed));
        drop(aa);
        assert_eq!(a.value, v0);
        assert!(run(&mut a, &mut b, false, X, b"t2", NONE).0.is_some());
    }

    /// A network that repeats an honest proof closes nothing. The end that is ahead is given
    /// the first proof of the end that is behind, which does not match, many times over; the
    /// proof that matches then confirms. Only DIFFERENT refused proofs are counted.
    #[test]
    fn a_repeated_proof_is_refused_once_and_counted_once() {
        let (mut a, mut b) = pair();
        run(&mut a, &mut b, false, X, b"t1", [true, false, true]); // b moved on; a did not
        store(&a); store(&b);
        let (mut ab, pb) = b.answer(FI, FR, X, b"t2").unwrap();
        let (mut aa, pa) = a.offer(FI).and_then(|o| o.open(FR, X, b"t2")).unwrap();
        for _ in 0..50 { assert_eq!(ab.accept(&pa), Err(Refusal::Unconfirmed)); } // a is behind
        let pa2 = aa.accept(&pb).unwrap().expect("a catches up and makes a new proof");
        for _ in 0..50 { assert_eq!(ab.accept(&pa), Err(Refusal::Unconfirmed)); }
        assert_eq!(ab.accept(&pa2), Ok(None));
        let (ka, kb) = (aa.finish().unwrap(), ab.finish().unwrap());
        assert!(ka.is_some() && ka == kb);
        // different bad proofs are still counted, repeats among them or not
        store(&a); store(&b);
        let (mut aa, _) = a.offer(FI).and_then(|o| o.open(FR, X, b"t3")).unwrap();
        for i in 0..MAX_TRIES - 1 { for _ in 0..3 { assert_eq!(aa.accept(&bytes(100 + i)), Err(Refusal::Unconfirmed)); } }
        assert_eq!(aa.accept(&bytes(200)), Err(Refusal::Unconfirmed));
        assert_eq!(aa.accept(&bytes(100)), Err(Refusal::Closed));
        drop(aa);
        // an end's own proof sent back to it is not counted either
        let (mut aa, mine) = a.offer(FI).and_then(|o| o.open(FR, X, b"t4")).unwrap();
        for _ in 0..50 { assert_eq!(aa.accept(&mine), Err(Refusal::Unconfirmed)); }
        let (_, pb) = b.answer(FI, FR, X, b"t4").unwrap();
        assert_eq!(aa.accept(&pb), Ok(None));
        drop(aa);
        // What IS counted, and the page says so: the far end's honest proofs from EARLIER
        // attempts are different proofs. A network that kept four of them closes an attempt
        // with them, and the proof that matches then finds it closed. No secret moves.
        let old: Vec<[u8; 32]> = (0..MAX_TRIES).map(|i| b.answer(FI, FR, X, &[b'o', i]).unwrap().1).collect();
        let va = a.value;
        let (mut aa, _) = a.offer(FI).and_then(|o| o.open(FR, X, b"t5")).unwrap();
        for p in &old { assert_eq!(aa.accept(p), Err(Refusal::Unconfirmed)); }
        let (_, pb) = b.answer(FI, FR, X, b"t5").unwrap();
        assert_eq!(aa.accept(&pb), Err(Refusal::Closed));
        drop(aa);
        assert_eq!(a.value, va);
        assert!(run(&mut a, &mut b, false, X, b"t6", NONE).0.is_some());
    }

    #[test]
    fn a_proof_cannot_be_sent_back_replayed_or_moved_to_another_attempt() {
        let (mut a, mut b) = proven_pair();
        // sent back to its maker
        let (mut aa, pa) = a.offer(FI).and_then(|o| o.open(FR, X, b"t")).unwrap();
        assert_eq!(aa.accept(&pa), Err(Refusal::Unconfirmed));
        drop(aa);
        // b's proof for one transcript, offered in another
        let (_, pb) = b.answer(FI, FR, X, b"t-old").unwrap();
        let (mut aa, _) = a.offer(FI).and_then(|o| o.open(FR, X, b"t-new")).unwrap();
        assert_eq!(aa.accept(&pb), Err(Refusal::Unconfirmed));
        drop(aa);
        // b's proof for one exchange, offered with another
        let (_, pb) = b.answer(FI, FR, Y, b"t").unwrap();
        let (mut aa, _) = a.offer(FI).and_then(|o| o.open(FR, X, b"t")).unwrap();
        assert_eq!(aa.accept(&pb), Err(Refusal::Unconfirmed));
        drop(aa);
        // b's proof for a session whose exchange gave the round's value, offered as the round's proof
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        store(&a); store(&b);
        let (_, pb) = b.answer(FI, FR, &bytes(5), b"t").unwrap();
        let (mut aa, _) = a.offer_round(FI).and_then(|o| o.open_round(FR, b"t")).unwrap();
        assert_eq!(aa.accept(&pb), Err(Refusal::Unconfirmed));
        drop(aa);
        // two ends that both call themselves the initiator confirm nothing
        let (_, pb) = b.offer(FI).and_then(|o| o.open(FR, X, b"t")).unwrap();
        let (mut aa, _) = a.offer(FI).and_then(|o| o.open(FR, X, b"t")).unwrap();
        assert_eq!(aa.accept(&pb), Err(Refusal::Unconfirmed));
    }

    #[test]
    fn a_confirmed_attempt_looks_at_nothing_more() {
        let (mut a, mut b) = pair();
        let (_, pb) = b.answer(FI, FR, X, b"t").unwrap();
        let (mut aa, _) = a.offer(FI).and_then(|o| o.open(FR, X, b"t")).unwrap();
        assert_eq!(aa.accept(&pb), Ok(None));
        assert_eq!(aa.accept(&bytes(77)), Ok(None));
        assert!(aa.confirmed());
    }

    #[test]
    fn the_end_that_is_behind_catches_up_even_when_it_always_answers() {
        // The initiator's proof is lost: the initiator moved on, the responder did not.
        let (mut a, mut b) = pair();
        let (ka, kb) = run(&mut a, &mut b, false, X, b"t1", [false, true, true]);
        assert!(ka.is_some() && kb.is_none());
        assert_ne!(a.value, b.value);
        // Same roles again. The responder speaks first, under a value the initiator has left.
        let (ka, kb) = run(&mut a, &mut b, false, X, b"t2", NONE);
        assert!(ka.is_some() && ka == kb);
        assert_eq!(a.value, b.value);
    }

    #[test]
    fn an_end_that_moved_and_gave_up_stays_where_the_far_end_is() {
        let (mut a, mut b) = pair();
        run(&mut a, &mut b, false, X, b"t1", [false, true, true]); // a is one ahead
        let (_, pa) = a.offer(FI).and_then(|o| o.open(FR, X, b"t2")).unwrap();
        let (mut ab, _) = b.answer(FI, FR, X, b"t2").unwrap();
        assert!(matches!(ab.accept(&pa), Ok(Some(_))));
        let saved = ab.save();
        drop(ab); // gives up after moving
        assert_eq!(b.value, a.value);
        assert_eq!(saved, b.save());
    }

    #[test]
    fn an_end_too_far_behind_is_refused_and_nothing_moves() {
        let (mut a, mut b) = pair();
        let old = b.save();
        for n in 0..(SEARCH as u8 + 2) { run(&mut a, &mut b, false, X, &[n], NONE); }
        let mut restored = Secret::load(&old).unwrap();
        let (va, vr) = (a.value, restored.value);
        let (ka, kr) = run(&mut a, &mut restored, false, X, b"late", NONE);
        assert!(ka.is_none() && kr.is_none());
        assert_eq!((a.value, restored.value), (va, vr));
    }

    /// Every pattern of lost messages over a run of handshakes, with the roles fixed and with the
    /// roles swapped at every other one. After any of them, one handshake with nothing lost confirms at
    /// both ends with one key, and the two ends hold one value. Two ends that both confirmed
    /// always hold the same key. (For any number of handshakes: lean/Link.lean.)
    #[test]
    fn lost_messages_never_part_two_ends_for_good() {
        for swap in [false, true] {
            for pattern in 0..(1u32 << 12) {
                let (mut a, mut b) = pair();
                for h in 0..4 {
                    let bits = (pattern >> (3 * h)) & 7;
                    let lost = [bits & 1 != 0, bits & 2 != 0, bits & 4 != 0];
                    let t = [h as u8, 1];
                    let (ka, kb) = if swap && h % 2 == 1 { let (kb, ka) = run(&mut b, &mut a, false, X, &t, lost); (ka, kb) } else { run(&mut a, &mut b, false, X, &t, lost) };
                    if ka.is_some() && kb.is_some() { assert_eq!(ka, kb, "pattern {pattern} swap {swap}"); }
                }
                let (ka, kb) = run(&mut a, &mut b, false, X, b"last", NONE);
                assert!(ka.is_some() && ka == kb, "pattern {pattern} swap {swap}");
                assert_eq!(a.value, b.value, "pattern {pattern} swap {swap}");
            }
        }
    }

    #[test]
    fn the_derivations_cannot_be_crossed() {
        // An exchange value chosen to look like another derivation's input gives nothing usable:
        // every message under one key begins with its own byte.
        let v = bytes(1);
        for x in [vec![T_STEP], vec![T_MIXED], vec![T_PRK], vec![]] {
            let k = mid(&v, KIND_SESSION, &x);
            assert_ne!(k, step(&v));
            assert_ne!(k, mixed(&v, &bytes(2)));
        }
        let k = mid(&v, KIND_SESSION, b"x");
        let p = prk(&k, b"t");
        assert_ne!(p, hmac(&k, &[T_MIXED]));
        assert_ne!(hmac(&p, &[T_KEY]), proof_of(&p, Role::Initiator));
        assert_ne!(proof_of(&p, Role::Initiator), proof_of(&p, Role::Responder));
        // a session whose exchange value equals a round's value is not that round's confirmation
        assert_ne!(mid(&v, KIND_SESSION, &bytes(2)), mid(&v, KIND_ROUND, &bytes(2)));
        // what the exchange gave is the whole message of its call, so nothing stands beside it
        assert_ne!(mid(&v, KIND_SESSION, b"ab"), mid(&v, KIND_SESSION, b"a"));
        assert_ne!(kx(&v, KIND_SESSION), step(&v));
        assert_ne!(kx(&v, KIND_SESSION), kx(&v, KIND_ROUND));
        // and the transcript is under another key, so nothing slides between it and the exchange
        assert_ne!(prk(&mid(&v, KIND_SESSION, b"ab"), b"c"), prk(&mid(&v, KIND_SESSION, b"a"), b"bc"));
        // a round's value depends on what was joined and on its context
        assert_ne!(round_value(&bytes(1), b"c"), round_value(&bytes(2), b"c"));
        assert_ne!(round_value(&bytes(1), b"c"), round_value(&bytes(1), b"d"));
    }

    #[test]
    fn a_later_round_is_mixed_in_by_both_or_by_neither() {
        let (mut a, mut b) = proven_pair();
        let before = a.value;
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        let (ka, kb) = run(&mut a, &mut b, true, b"", b"r1", NONE);
        assert_eq!((ka, kb), (Some(None), Some(None))); // confirmed, and no key: no exchange was in it
        assert_eq!(a.value, b.value);
        assert_eq!(a.value, mixed(&before, &bytes(5)));
        assert_ne!(a.value, step(&before));
        assert!(!a.holds_round() && !b.holds_round());
    }

    #[test]
    fn one_lost_proof_in_a_first_round_is_repaired_by_the_next_session() {
        // a sees b's proof and is proven; a's proof is lost and b is not. b cannot tell this
        // from an altered share. It keeps the value and opens the next session under it.
        let v = round_value(&bytes(40), b"ctx");
        let (mut a, mut b) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
        let (ka, kb) = run(&mut a, &mut b, false, X, b"t1", [false, true, true]);
        assert!(ka.is_some() && kb.is_none() && a.proven() && !b.proven());
        // a later round can be taken and mixed while b is still unproven
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        let (ka, kb) = run(&mut a, &mut b, true, b"", b"r", NONE);
        assert_eq!((ka, kb), (Some(None), Some(None)));
        assert!(b.proven());
        assert_eq!(a.value, b.value);
        let (ka, kb) = run(&mut a, &mut b, false, X, b"t2", NONE);
        assert!(matches!(ka, Some(Some(_))) && ka == kb);
    }

    #[test]
    fn there_is_no_round_to_confirm_until_one_is_held() {
        let (mut a, _) = pair();
        assert!(matches!(a.offer_round(FI).and_then(|o| o.open_round(FR, b"t")), Err(Refusal::NoRound)));
        assert_eq!(a.void_round(), Err(Refusal::NoRound));
    }

    #[test]
    fn a_round_that_differs_at_the_two_ends_is_void_and_parts_nothing() {
        let (mut a, mut b) = proven_pair();
        let before = (a.value, b.value);
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(6)).unwrap(); // a share was altered on its road
        let (ka, kb) = run(&mut a, &mut b, true, b"", b"r1", NONE);
        assert!(ka.is_none() && kb.is_none());
        assert_eq!((a.value, b.value), before);
        // it cannot be dropped yet: the far end may have mixed it
        assert_eq!(a.void_round(), Err(Refusal::Pending));
        // an ordinary session still confirms, and after it the round can be dropped
        let (ka, kb) = run(&mut a, &mut b, false, X, b"t1", NONE);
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
                let (mut a, mut b) = proven_pair();
                a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
                let l = |h: u32| { let bits = (pattern >> (3 * h)) & 7; [bits & 1 != 0, bits & 2 != 0, bits & 4 != 0] };
                run(&mut a, &mut b, true, b"", b"r1", l(0));
                for h in 1..3u32 {
                    let t = [h as u8, 2];
                    let (ka, kb) = if swap { let (kb, ka) = run(&mut b, &mut a, false, X, &t, l(h)); (ka, kb) } else { run(&mut a, &mut b, false, X, &t, l(h)) };
                    if ka.is_some() && kb.is_some() { assert_eq!(ka, kb, "pattern {pattern} swap {swap}"); }
                }
                let (ka, kb) = run(&mut a, &mut b, false, X, b"last", NONE);
                assert!(ka.is_some() && ka == kb, "pattern {pattern} swap {swap}");
                assert_eq!(a.value, b.value, "pattern {pattern} swap {swap}");
                assert_eq!(a.holds_round(), b.holds_round(), "pattern {pattern} swap {swap}");
            }
        }
    }

    #[test]
    fn an_end_that_stopped_before_saving_a_mixed_round_still_catches_up() {
        let (mut a, mut b) = proven_pair();
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        // the round confirms at a only: a mixed, b did not
        run(&mut a, &mut b, true, b"", b"r1", [false, true, true]);
        let saved = b.save();
        // a session: b moves to the mixed value and proves it, a finishes, b stops before saving.
        // b's new proof left before its state was stored, AGAINST condition 6: this shows a
        // broken rule that happens to be harmless, because one step is inside the margin of 4
        let (ka, _) = run(&mut a, &mut b, false, X, b"t1", NONE);
        assert!(ka.is_some());
        let mut b = Secret::load(&saved).unwrap();
        assert_ne!(a.value, b.value);
        let (ka, kb) = run(&mut a, &mut b, false, X, b"t2", NONE);
        assert!(ka.is_some() && ka == kb);
        assert_eq!(a.value, b.value);
        assert!(!b.holds_round());
    }

    fn three_roads() -> Vec<Road> {
        [(1u64, 10u64), (2, 20), (3, 30)].iter().map(|(d, o)| Road { relays: vec![Relay { device: *d, owner: *o }], met: vec![true; 2], shaped: vec![true; 2] }).collect()
    }

    #[test]
    fn a_first_round_over_three_roads_makes_a_secret_only_when_both_hold_one_value() {
        let joined = bytes(40);
        let shares = round_split(8, &joined, &[bytes(41).to_vec(), bytes(42).to_vec()]).unwrap();
        assert_eq!(shares.len(), 3);
        let ctx = round_context(8, false, b"A", b"B", &three_roads());
        // the far end's joiner: its shares, the names it was given and the report it was shown
        let join = |altered: bool, from: &[u8], to: &[u8], roads: &[Road]| {
            let mut j = RoundJoin::new(8, 3).unwrap();
            assert_eq!(j.take_first(from, to, roads).err(), Some(Refusal::NotReady));
            for (i, s) in shares.iter().enumerate().rev() {
                let mut s = s.clone();
                if altered && i == 1 { s.bytes[0] ^= 1; }
                j.add(i as u16, &s).unwrap(); j.add(i as u16, &s).unwrap();
            }
            j.take_first(from, to, roads).unwrap()
        };
        // all three shares as sent: the first session confirms, with an exchange in it
        let (mut a, mut b) = (Secret::from_round(round_value(&joined, &ctx)).unwrap(), join(false, b"A", b"B", &three_roads()));
        assert!(!a.proven());
        let (ka, kb) = run(&mut a, &mut b, false, X, b"t", NONE);
        assert!(matches!(ka, Some(Some(_))) && ka == kb && a.proven() && b.proven());
        // one share altered on its road: the ends hold different values and nothing confirms
        let (mut a, mut b) = (Secret::from_round(round_value(&joined, &ctx)).unwrap(), join(true, b"A", b"B", &three_roads()));
        let (ka, kb) = run(&mut a, &mut b, false, X, b"t", NONE);
        assert!(ka.is_none() && kb.is_none() && !a.proven() && !b.proven());
        // the far end was shown another report, or another name: nothing confirms
        let mut other = three_roads(); other[2].relays[0].owner = 31;
        for (to_b, roads_b) in [(&b"B"[..], other), (&b"C"[..], three_roads())] {
            let (mut a, mut b) = (Secret::from_round(round_value(&joined, &ctx)).unwrap(), join(false, b"A", to_b, &roads_b));
            let (ka, kb) = run(&mut a, &mut b, false, X, b"t", NONE);
            assert!(ka.is_none() && kb.is_none());
        }
        // a report that differs in anything gives another value: one hop not met, one not shaped,
        // the two devices in the other order, another round, a later round and not a first
        let mut unmet = three_roads(); unmet[0].met[1] = false;
        let mut unshaped = three_roads(); unshaped[1].shaped[0] = false;
        for ctx_b in [round_context(8, false, b"A", b"B", &unmet), round_context(8, false, b"A", b"B", &unshaped), round_context(8, false, b"B", b"A", &three_roads()),
                      round_context(10, false, b"A", b"B", &three_roads()), round_context(8, true, b"A", b"B", &three_roads())] {
            assert_ne!(round_value(&joined, &ctx), round_value(&joined, &ctx_b));
        }
        // the joiner makes the context from its own round and the report it is given: a joiner
        // for another round takes none of these shares, and a report with another number of
        // roads is refused before anything is taken
        let mut j10 = RoundJoin::new(10, 3).unwrap();
        assert_eq!(j10.add(0, &shares[0]), Err(Refusal::Malformed));
        let mut j = RoundJoin::new(8, 3).unwrap();
        for (i, s) in shares.iter().enumerate() { j.add(i as u16, s).unwrap(); }
        assert_eq!(j.take_first(b"A", b"B", &three_roads()[..2]).err(), Some(Refusal::Malformed));
        // a later round is held in a secret, and only one that would take it
        let (mut held, _) = proven_pair();
        held.hold_round(bytes(9)).unwrap();
        assert_eq!(j.take_later(&mut held, b"A", b"B", &three_roads()), Err(Refusal::RoundHeld));
        let (mut free, _) = proven_pair();
        assert_eq!(j.take_later(&mut free, b"A", b"B", &three_roads()), Ok(()));
        assert!(free.holds_round());
        assert_eq!(free.round, Some(round_value(&joined, &round_context(8, true, b"A", b"B", &three_roads()))));
        // a second, different share for one road voids the round
        let mut j = RoundJoin::new(8, 3).unwrap();
        j.add(0, &shares[0]).unwrap();
        let mut other = shares[0].clone(); other.bytes[3] ^= 9;
        assert_eq!(j.add(0, &other), Err(Refusal::Conflict));
        assert_eq!(j.take_first(b"A", b"B", &three_roads()).err(), Some(Refusal::Conflict));
    }

    #[test]
    fn whoever_is_on_one_road_fills_one_place_and_no_other() {
        // Version 1 fell here: the relay on road 0 sent shares for every place down its own road
        // while the other roads were cut, and the end joined a value the relay had chosen.
        let shares = round_split(8, &bytes(40), &[bytes(41).to_vec(), bytes(42).to_vec()]).unwrap();
        let mut j = RoundJoin::new(8, 3).unwrap();
        j.add(0, &shares[0]).unwrap();
        for place in 1..3u16 {
            let forged = lock::Share { pad_id: 8, index: place, n: 3, bytes: vec![0u8; 32] };
            assert_eq!(j.add(0, &forged), Err(Refusal::WrongRoad));
        }
        assert_eq!(j.take_first(b"A", b"B", &three_roads()).err(), Some(Refusal::NotReady));
    }

    #[test]
    fn any_two_of_three_shares_say_nothing_of_the_value() {
        // Through `round_split` itself, for a value whose first byte varies: with one share
        // hidden, the first bytes of the shares seen take every pair of values equally often
        // whatever the value is. (The general statement is lean/Lock.lean.)
        let mut counts = vec![[[0u32; 2]; 3]; 256 * 256];
        for (vi, value) in [0x00u8, 0xa7].iter().enumerate() {
            let mut joined = [0u8; 32]; joined[0] = *value;
            for r0 in 0..=255u8 { for r1 in 0..=255u8 {
                let (mut a, mut b) = (vec![0u8; 32], vec![0u8; 32]); a[0] = r0; b[0] = r1;
                let sh = round_split(9, &joined, &[a, b]).unwrap();
                assert_eq!(sh.len(), 3);
                for hide in 0..3 {
                    let seen: Vec<u8> = (0..3).filter(|i| *i != hide).map(|i| sh[i].bytes[0]).collect();
                    counts[(seen[0] as usize) << 8 | seen[1] as usize][hide][vi] += 1;
                }
            } }
        }
        assert!(counts.iter().all(|c| c.iter().all(|h| h[0] == 1 && h[1] == 1)));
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
        let (mut a, mut b) = proven_pair();
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        let mut a2 = Secret::load(&a.save()).unwrap();
        assert!(a2.proven() && a2.holds_round());
        let (ka, kb) = run(&mut a2, &mut b, true, b"", b"r", NONE);
        assert!(ka.is_some() && ka == kb);
        let good = a2.save();
        assert_eq!(good.len(), STATE);
        assert_eq!(Secret::load(&good[..STATE - 1]).err(), Some(Refusal::Damaged)); // a state written in part
        // damage: every single bit of a stored state
        for bit in 0..STATE * 8 {
            let mut bad = good.clone(); bad[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(Secret::load(&bad).err(), Some(Refusal::Damaged), "bit {bit}");
        }
        // The check's key is public: it is no defence against a writer. With the check made
        // again, what is not a state `save` gives is still refused by its shape.
        let reseal = |b: &mut Vec<u8>| { let c = hmac(&K_STATE, &b[..STATE_BODY]); b[STATE_BODY..].copy_from_slice(&c[..STATE - STATE_BODY]); };
        let mut ok = good.clone(); reseal(&mut ok); assert_eq!(ok, good);
        let mut bad = good.clone(); bad[0] = 3; reseal(&mut bad); assert_eq!(Secret::load(&bad).err(), Some(Refusal::Malformed));
        let mut bad = good.clone(); bad[42] = 1; reseal(&mut bad); assert_eq!(Secret::load(&bad).err(), Some(Refusal::Malformed)); // a round with no flag
        let mut bad = good.clone(); bad[2] = 1; reseal(&mut bad); assert_eq!(Secret::load(&bad).err(), Some(Refusal::Malformed)); // a flag with no round
        let mut bad = good.clone(); bad[3] = 2; reseal(&mut bad); assert_eq!(Secret::load(&bad).err(), Some(Refusal::Malformed));
        let mut bad = good.clone(); bad[4] = 2; reseal(&mut bad); assert_eq!(Secret::load(&bad).err(), Some(Refusal::Malformed));
        let mut bad = good.clone(); bad[5] = 1; reseal(&mut bad); assert_eq!(Secret::load(&bad).err(), Some(Refusal::Malformed)); // frozen and proven
        let mut bad = good.clone(); bad[0] = 5; reseal(&mut bad); assert_eq!(Secret::load(&bad).err(), Some(Refusal::Malformed)); // an earlier layout
        let mut bad = good.clone(); for x in bad[6..38].iter_mut() { *x = 0; } reseal(&mut bad); assert_eq!(Secret::load(&bad).err(), Some(Refusal::Malformed));
        // a round held by an end that is not settled: no secret reaches that state
        assert_eq!(good[3], 0);
        let mut bad = good.clone(); bad[2] = 1; bad[38] = 9; reseal(&mut bad); assert_eq!(Secret::load(&bad).err(), Some(Refusal::Malformed));
        // and a writer who makes the check again can leave any state that has the shape of one
        let mut theirs = good.clone(); theirs[6] ^= 1; reseal(&mut theirs); assert!(Secret::load(&theirs).is_ok());
        // the round was mixed and no session has confirmed since: no new round yet, and a loaded
        // state remembers that
        assert_eq!(b.hold_round(bytes(6)), Err(Refusal::Unsettled));
        assert_eq!(Secret::load(&good).unwrap().hold_round(bytes(6)), Err(Refusal::Unsettled));
        run(&mut a2, &mut b, false, X, b"t", NONE);
        assert_eq!(b.hold_round(bytes(6)), Ok(())); assert_eq!(b.hold_round(bytes(7)), Err(Refusal::RoundHeld));
    }

    #[test]
    fn a_loaded_state_never_drops_a_round_the_far_end_may_have_mixed() {
        let (mut a, mut b) = proven_pair();
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        // b saves, then its proof for the round leaves and a mixes; b stops and loads the save
        let saved = b.save();
        let (ka, kb) = run(&mut a, &mut b, true, b"", b"r1", [false, true, true]);
        assert!(ka.is_some() && kb.is_none());
        let mut b = Secret::load(&saved).unwrap();
        assert_eq!(b.void_round(), Err(Refusal::Pending));
        let (ka, kb) = run(&mut a, &mut b, false, X, b"t1", NONE);
        assert!(ka.is_some() && ka == kb);
        assert_eq!(a.value, b.value);
        assert!(!b.holds_round());
    }

    #[test]
    fn a_round_is_dropped_only_after_a_session_on_the_unmixed_value() {
        let (mut a, mut b) = proven_pair();
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        assert_eq!(a.void_round(), Err(Refusal::Pending));
        run(&mut a, &mut b, false, X, b"t0", NONE);
        assert!(a.holds_round() && b.holds_round());
        // opening the round's confirmation again makes it pending again
        let _ = a.offer_round(FI).and_then(|o| o.open_round(FR, b"r")).unwrap();
        assert_eq!(a.void_round(), Err(Refusal::Pending));
        run(&mut a, &mut b, false, X, b"t1", NONE);
        assert_eq!(a.void_round(), Ok(())); assert_eq!(b.void_round(), Ok(()));
        let (ka, kb) = run(&mut a, &mut b, false, X, b"t2", NONE);
        assert!(ka.is_some() && ka == kb);
    }

    // ---- the second blind review

    #[test]
    fn a_state_that_changed_is_saved_before_anything_opens_on_it() {
        // Version 2 named two moments to save. A round held and not saved, a proof sent, a stop
        // and a load: the far end had mixed a round this end no longer held.
        let (mut a, mut b) = (Secret::trade(&bytes(1), &bytes(2)).unwrap(), Secret::trade(&bytes(2), &bytes(1)).unwrap());
        assert!(matches!(a.offer(FI).and_then(|o| o.open(FR, X, b"t")), Err(Refusal::Unsaved)));
        store(&a); store(&b);
        run_unstored(&mut a, &mut b, false, X, b"t0", NONE);
        assert!(matches!(a.offer(FI).and_then(|o| o.open(FR, X, b"t")), Err(Refusal::Unsaved))); // `finish` moved it
        store(&a); store(&b);
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        assert!(matches!(a.offer_round(FI).and_then(|o| o.open_round(FR, b"r")), Err(Refusal::Unsaved)));
        assert!(matches!(a.offer(FI).and_then(|o| o.open(FR, X, b"t")), Err(Refusal::Unsaved)));
        let kept = a.save(); store(&b);
        // a's proof for the round arrives, b mixes; b's is lost; a stops and loads what it kept
        let (ka, kb) = run_unstored(&mut b, &mut a, true, b"", b"r1", [false, true, true]);
        assert!(ka.is_some() && kb.is_none());
        let mut a = Secret::load(&kept).unwrap();
        assert!(a.holds_round());
        let (ka, kb) = run(&mut a, &mut b, false, X, b"t1", NONE);
        assert!(ka.is_some() && ka == kb);
        assert_eq!(a.value, b.value);
        // an end that `accept` moved hands its state out before it goes on
        let (mut a, mut b) = pair();
        run(&mut a, &mut b, false, X, b"t1", [false, true, true]); // a is one ahead
        let (_, pa) = a.offer(FI).and_then(|o| o.open(FR, X, b"t2")).unwrap();
        let (mut ab, _) = b.answer(FI, FR, X, b"t2").unwrap();
        assert!(matches!(ab.accept(&pa), Ok(Some(_))));
        drop(ab);
        assert!(matches!(b.answer(FI, FR, X, b"t3"), Err(Refusal::Unsaved)));
        store(&b);
        assert!(b.answer(FI, FR, X, b"t3").is_ok());
        // dropping a round changes the state too
        let (mut a, mut b) = proven_pair();
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        run(&mut a, &mut b, false, X, b"t", NONE);
        a.void_round().unwrap();
        assert!(matches!(a.offer(FI).and_then(|o| o.open(FR, X, b"t")), Err(Refusal::Unsaved)));
    }

    /// Two rounds, one after the other, with every pattern of lost messages over the first
    /// round's confirmation, a session, the second round's confirmation and another session.
    /// Each end takes the second round as soon as it may. A last run with nothing lost always
    /// brings the two ends to one value and one key, and neither holds a round the other lacks.
    #[test]
    fn no_new_round_is_taken_until_a_session_has_confirmed_after_the_last() {
        let (mut a, mut b) = proven_pair();
        a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
        run(&mut a, &mut b, true, b"", b"r1", [false, true, true]); // a mixed alone
        assert_eq!(a.hold_round(bytes(6)), Err(Refusal::Unsettled));
        assert_eq!(b.hold_round(bytes(6)), Err(Refusal::RoundHeld));
        run(&mut a, &mut b, false, X, b"t", NONE);
        assert_eq!(a.hold_round(bytes(6)), Ok(())); assert_eq!(b.hold_round(bytes(6)), Ok(()));

        for swap in [false, true] {
            for pattern in 0..(1u32 << 12) {
                let (mut a, mut b) = proven_pair();
                a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
                let l = |h: u32| { let bits = (pattern >> (3 * h)) & 7; [bits & 1 != 0, bits & 2 != 0, bits & 4 != 0] };
                // the second round's value has reached both ends; each takes it once, when it may
                let (mut ta, mut tb) = (false, false);
                run(&mut a, &mut b, true, b"", b"r1", l(0));
                for (h, round, t) in [(1u32, false, b"t1"), (2, true, b"r2"), (3, false, b"t2")] {
                    if !ta { ta = a.hold_round(bytes(6)).is_ok(); }
                    if !tb { tb = b.hold_round(bytes(6)).is_ok(); }
                    if round && !(a.holds_round() && b.holds_round()) { continue; }
                    if swap { run(&mut b, &mut a, round, X, t, l(h)); } else { run(&mut a, &mut b, round, X, t, l(h)); }
                }
                let (ka, kb) = run(&mut a, &mut b, false, X, b"last", NONE);
                assert!(ka.is_some() && ka == kb, "pattern {pattern} swap {swap}");
                assert_eq!(a.value, b.value, "pattern {pattern} swap {swap}");
                // after a session with nothing lost the two ends stand alike: each may take the
                // second round or neither may, and what they hold confirms and goes in at both
                if !ta { ta = a.hold_round(bytes(6)).is_ok(); }
                if !tb { tb = b.hold_round(bytes(6)).is_ok(); }
                assert_eq!(ta, tb, "pattern {pattern} swap {swap}");
                assert_eq!(a.holds_round(), b.holds_round(), "pattern {pattern} swap {swap}");
                if a.holds_round() {
                    assert_eq!(run(&mut a, &mut b, true, b"", b"r-last", NONE), (Some(None), Some(None)), "pattern {pattern} swap {swap}");
                }
                let (ka, kb) = run(&mut a, &mut b, false, X, b"last2", NONE);
                assert!(ka.is_some() && ka == kb, "pattern {pattern} swap {swap}");
                assert_eq!(a.value, b.value, "pattern {pattern} swap {swap}");
                assert!(!a.holds_round() && !b.holds_round(), "pattern {pattern} swap {swap}");
            }
        }
    }
    // ---------------------------------------------------------------- halves at different times

    #[test]
    fn review4_a_reply_that_comes_late_finds_no_half() {
        // The fourth read's break, first form. Version 4's initiator opened its half when the
        // reply came, however late, so a proof made before its maker moved was accepted after.
        let (mut a, mut b) = proven_pair();
        let r = bytes(60);
        a.hold_round(r).unwrap(); b.hold_round(r).unwrap(); store(&a); store(&b);
        let v = a.value;
        // A offers the round's confirmation. B answers with proof Q. The reply is slow, and B
        // gives its half up.
        let offer = a.offer_round(b"A fresh, round 1").unwrap();
        let q = b.answer_round(b"A fresh, round 1", b"B fresh, round 1", b"t").unwrap().1;
        // A session runs meanwhile. For that A must give its offer up: the offer holds the
        // secret, and nothing else compiles while it lives.
        drop(offer);
        let offer = a.offer(b"A fresh, sess. 1").unwrap();
        let (mut hb, _lost) = b.answer(b"A fresh, sess. 1", b"B fresh, sess. 1", X, b"t").unwrap();
        let (ha, pa) = offer.open(b"B fresh, sess. 1", X, b"t").unwrap();
        assert_eq!(hb.accept(&pa), Ok(None));
        hb.finish().unwrap(); store(&b);
        drop(ha);                                   // B's proof never reached A
        assert_eq!(b.value, step(&v));
        assert_eq!(b.void_round(), Ok(()));         // B may drop the round now, and does
        store(&b);
        // The slow reply arrives. Nothing at A has those fresh bytes any more. A new offer has
        // new ones, and Q matches nothing under them.
        let (mut late, _) = a.offer_round(b"A fresh, round 2").unwrap().open_round(b"B fresh, round 1", b"t").unwrap();
        assert_eq!(late.accept(&q), Err(Refusal::Unconfirmed));
        drop(late);
        assert_eq!(a.value, v);
        assert!(a.holds_round());

        // WHAT THE CONDITION ON FRESH BYTES IS FOR. An end that offers again with the bytes it
        // used before is version 4's late initiator: Q is accepted, A mixes the round at a
        // value B has stepped past, and no session confirms again.
        let (mut a4, mut b4) = (Secret::load(&a.save()).unwrap(), Secret::load(&b.save()).unwrap());
        let (mut old, _) = a4.offer_round(b"A fresh, round 1").unwrap().open_round(b"B fresh, round 1", b"t").unwrap();
        assert_eq!(old.accept(&q), Ok(None));
        old.finish().unwrap(); store(&a4);
        assert_eq!(a4.value, mixed(&v, &r));
        for n in 0..6u8 {
            let out = if n % 2 == 0 { run(&mut a4, &mut b4, false, X, &[b'p', n], NONE) } else { run(&mut b4, &mut a4, false, X, &[b'p', n], NONE) };
            assert_eq!(out, (None, None));
        }

        // With fresh bytes used once, the pair is whole: the next session confirms at one value.
        let (ka, kb) = run(&mut a, &mut b, false, X, b"after", NONE);
        assert!(matches!(ka, Some(Some(_))) && ka == kb);
        assert_eq!(a.value, b.value);
    }

    #[test]
    fn review4_two_slow_replies_part_nothing() {
        // The break's second form: nothing lost, two replies slow. Each end has an offer out
        // when the other's arrives.
        let (mut x, mut y) = proven_pair();
        let r = bytes(61);
        x.hold_round(r).unwrap(); y.hold_round(r).unwrap(); store(&x); store(&y);
        let v = x.value;
        let oy = y.offer(b"y fresh, sess. 1").unwrap();
        let ox = x.offer_round(b"x fresh, round 0").unwrap();
        // An end answers only by giving its own offer up.
        drop(oy);
        let q = y.answer_round(b"x fresh, round 0", b"y fresh, round 0", b"t0").unwrap().1;
        drop(ox);
        let p = x.answer(b"y fresh, sess. 1", b"x fresh, sess. 1", X, b"t1").unwrap().1;
        // Both replies arrive late. Neither offer exists; new ones have new fresh bytes.
        let (mut hx, _) = x.offer_round(b"x fresh, round 2").unwrap().open_round(b"y fresh, round 0", b"t0").unwrap();
        assert_eq!(hx.accept(&q), Err(Refusal::Unconfirmed));
        drop(hx);
        let (mut hy, _) = y.offer(b"y fresh, sess. 2").unwrap().open(b"x fresh, sess. 1", X, b"t1").unwrap();
        assert_eq!(hy.accept(&p), Err(Refusal::Unconfirmed));
        drop(hy);
        assert_eq!((x.value, y.value), (v, v));
        assert!(x.holds_round() && y.holds_round());
        // the round then goes in at both, and a session follows on the new chain
        assert_eq!(run(&mut x, &mut y, true, X, b"round", NONE), (Some(None), Some(None)));
        let (kx, ky) = run(&mut y, &mut x, false, X, b"then", NONE);
        assert!(matches!(kx, Some(Some(_))) && kx == ky);
        assert_eq!(x.value, y.value);
        assert_ne!(x.value, step(&v));
    }

    /// A half between two calls. `Attempt` borrows its secret; a test that holds both ends in
    /// one place keeps the attempt's fields instead and builds it again for each call. The
    /// driver below keeps the borrow's rule by hand: one half at a time, and nothing else done
    /// with the secret while there is one.
    struct Kept { role: Role, kind: u8, transcript: Vec<u8>, x: Vec<u8>, prk: [u8; 32], confirmed: bool, tries: u8, refused: [[u8; 32]; MAX_TRIES as usize] }
    fn keep(a: &Attempt) -> Kept { Kept { role: a.role, kind: a.kind, transcript: a.transcript.clone(), x: a.x.clone(), prk: a.prk, confirmed: a.confirmed, tries: a.tries, refused: a.refused } }
    fn again<'a>(s: &'a mut Secret, k: &Kept) -> Attempt<'a> { Attempt { s, role: k.role, kind: k.kind, transcript: k.transcript.clone(), x: k.x.clone(), prk: k.prk, confirmed: k.confirmed, tries: k.tries, refused: k.refused } }
    enum Half { Idle, Offered { round: bool, fresh: [u8; 16] }, Open(Kept) }
    struct Device { s: Secret, half: Half, stored: Vec<u8>, next_round: u8 }

    /// One history of two devices whose halves open at different times, driven by a network
    /// that delays, reorders, repeats and reflects, and by callers that give attempts up, stop
    /// and reload at any point. Every offer, reply and proof ever sent stays deliverable. Each
    /// end keeps the page's conditions: fresh bytes used once, state stored when it changes,
    /// one half at a time. With `reuse`, the callers break one of them: an end now and then
    /// takes up again an offer it gave up, with the fresh bytes it used before. Returns whether
    /// a clean session then confirms both at one value, from both orders of the roles.
    fn staggered_history(seed: u64, steps: usize, reuse: bool) -> bool {
        let mut state = seed.wrapping_mul(0x9e3779b97f4a7c15) ^ 0x5851f42d4c957f2d;
        let mut next = move |n: u64| -> u64 { state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (state >> 33) % n };
        let (a, b) = proven_pair();
        let dev = |s: Secret| { let stored = s.save(); Device { s, half: Half::Idle, stored, next_round: 0 } };
        let mut d = [dev(a), dev(b)];
        let mut offers: [Vec<(bool, [u8; 16])>; 2] = [Vec::new(), Vec::new()];
        let mut replies: [Vec<([u8; 16], [u8; 16])>; 2] = [Vec::new(), Vec::new()];
        let mut proofs: [Vec<[u8; 32]>; 2] = [Vec::new(), Vec::new()];
        let mut keys: Vec<(Vec<u8>, [u8; 32])> = Vec::new();
        let mut drawn = 0u64;
        let mut fresh = move || { drawn += 1; let mut f = *b"fresh.. ........"; f[8..].copy_from_slice(&drawn.to_be_bytes()); f };
        for _ in 0..steps {
            let e = next(2) as usize;
            let f = 1 - e;
            let pick = next(100);
            let dv = &mut d[e];
            match std::mem::replace(&mut dv.half, Half::Idle) {
                // offer
                Half::Idle if pick < 35 => {
                    let round = dv.s.holds_round() && next(2) == 0;
                    let fr = fresh();
                    assert!(if round { dv.s.offer_round(&fr).is_ok() } else { dv.s.offer(&fr).is_ok() });
                    offers[e].push((round, fr));
                    dv.half = Half::Offered { round, fresh: fr };
                }
                // answer an offer the far end sent: the newest more often, any of them otherwise
                Half::Idle if pick < 70 && !offers[f].is_empty() => {
                    let n = offers[f].len() as u64;
                    let (mut round, theirs) = offers[f][if next(4) != 0 { n - 1 } else { next(n) } as usize];
                    if next(20) == 0 { round = !round; }
                    if round && !dv.s.holds_round() { continue; }
                    let mine = fresh();
                    let (att, proof) = if round { dv.s.answer_round(&theirs, &mine, b"t").unwrap() } else { dv.s.answer(&theirs, &mine, X, b"t").unwrap() };
                    let k = keep(&att); drop(att);
                    replies[e].push((theirs, mine)); proofs[e].push(proof);
                    dv.half = Half::Open(k);
                }
                // take the next round, or drop the held one
                Half::Idle if pick < 85 => {
                    if next(3) != 0 { if dv.s.hold_round(bytes(100 + dv.next_round)).is_ok() { dv.next_round += 1; dv.stored = dv.s.save(); } }
                    else if dv.s.void_round().is_ok() { dv.stored = dv.s.save(); }
                }
                // stop, and load what was stored
                Half::Idle if pick < 92 => dv.s = Secret::load(&dv.stored).unwrap(),
                Half::Idle if reuse => {
                    let answered: Vec<(bool, [u8; 16])> = offers[e].iter().filter(|o| replies[f].iter().any(|r| r.0 == o.1)).cloned().collect();
                    if answered.is_empty() { continue; }
                    let (round, mine) = answered[next(answered.len() as u64) as usize];
                    if !round || dv.s.holds_round() { dv.half = Half::Offered { round, fresh: mine }; }
                }
                Half::Idle => {}
                // open the offer on a reply the far end sent: one for this offer if there is one
                Half::Offered { round, fresh: mine } if pick < 70 => {
                    let fits: Vec<[u8; 16]> = replies[f].iter().filter(|r| r.0 == mine).map(|r| r.1).collect();
                    let theirs = if !fits.is_empty() && next(8) != 0 { fits[next(fits.len() as u64) as usize] }
                        else if !replies[f].is_empty() && next(4) == 0 { replies[f][next(replies[f].len() as u64) as usize].1 }
                        else { dv.half = Half::Offered { round, fresh: mine }; continue };
                    let (att, proof) = if round { dv.s.offer_round(&mine).unwrap().open_round(&theirs, b"t").unwrap() } else { dv.s.offer(&mine).unwrap().open(&theirs, X, b"t").unwrap() };
                    let k = keep(&att); drop(att);
                    proofs[e].push(proof);
                    dv.half = Half::Open(k);
                }
                // finish
                Half::Open(k) if k.confirmed && pick < 70 => {
                    let t = k.transcript.clone();
                    let key = again(&mut dv.s, &k).finish().unwrap();
                    dv.stored = dv.s.save();
                    if let Some(key) = key {
                        // (with fresh bytes used twice, one end can finish one transcript twice)
                        if let Some((_, other)) = keys.iter().find(|(kt, _)| *kt == t) { assert!(reuse || *other == key, "seed {seed}: two ends finished one session with two keys"); }
                        keys.push((t, key));
                    }
                }
                // look at a proof: the far end's (a recent one more often), this end's own, or noise
                Half::Open(k) if pick < 85 => {
                    let p = match next(10) {
                        0 => { let mut junk = [0u8; 32]; for x in junk.iter_mut() { *x = next(256) as u8; } junk }
                        1 if !proofs[e].is_empty() => proofs[e][next(proofs[e].len() as u64) as usize],
                        _ if !proofs[f].is_empty() => { let n = proofs[f].len() as u64; proofs[f][if next(4) != 0 { n - 1 - next(n.min(3)) } else { next(n) } as usize] }
                        _ => { dv.half = Half::Open(k); continue }
                    };
                    let before = (dv.s.value, dv.s.round, dv.s.proven, dv.s.settled);
                    let mut att = again(&mut dv.s, &k);
                    let out = att.accept(&p);
                    let k = keep(&att); drop(att);
                    match out {
                        Ok(Some(moved)) => { dv.stored = dv.s.save(); proofs[e].push(moved); }
                        _ => assert!(before == (dv.s.value, dv.s.round, dv.s.proven, dv.s.settled), "seed {seed}: a proof that moved nothing changed the secret"),
                    }
                    dv.half = Half::Open(k);
                }
                // give the half up; half the time the device stops as well and loads what it stored
                _ if pick >= 90 => { if next(2) == 0 { dv.s = Secret::load(&dv.stored).unwrap(); } }
                // wait
                kept => dv.half = kept,
            }
        }
        // both give up what they have open; then one clean session, from each order of the roles
        for swap in [false, true] {
            let (mut ca, mut cb) = (Secret::load(&d[0].stored).unwrap(), Secret::load(&d[1].stored).unwrap());
            let (ka, kb) = if swap { run(&mut cb, &mut ca, false, X, b"clean", NONE) } else { run(&mut ca, &mut cb, false, X, b"clean", NONE) };
            if !(matches!(ka, Some(Some(_))) && ka == kb && ca.value == cb.value) { return false; }
        }
        true
    }

    #[test]
    fn halves_that_open_at_different_times_part_nothing() {
        let histories: u64 = std::env::var("LINK_HISTORIES").ok().and_then(|v| v.parse().ok()).unwrap_or(1000);
        for seed in 0..histories {
            assert!(staggered_history(seed, 200, false), "seed {seed}: two ends that kept every condition were parted");
        }
    }

    #[test]
    fn the_same_network_parts_an_end_that_uses_its_fresh_bytes_twice() {
        // The same driver, with callers that take up an old offer again. It finds what the
        // fourth read found, in about one history in 370 (54 of 20,000): these are the first three seeds of
        // 20,000 on which the two ends were parted.
        for seed in PARTED_WITH_REUSE { assert!(!staggered_history(seed, 200, true), "seed {seed}"); }
        if let Some(n) = std::env::var("LINK_REUSE_SEARCH").ok().and_then(|v| v.parse::<u64>().ok()) {
            for seed in 0..n { if !staggered_history(seed, 200, true) { eprintln!("parted with reuse: seed {seed}"); } }
        }
    }
    const PARTED_WITH_REUSE: [u64; 3] = [122, 434, 1140];

    /// The eighth read (reports/LINK_REPORT_8.md), the claims' G1: an end that opened its own
    /// offer for a round's confirmation has sent a proof for the round, and may not drop the
    /// round until a session has confirmed again. `open_round` clears the mark as
    /// `answer_round` does. The reader ran the reference without that line and parted a pair.
    #[test]
    fn review8_an_end_that_opened_a_rounds_confirmation_may_not_drop_the_round() {
        let (mut a, mut b) = pair();
        a.hold_round([5; 32]).unwrap(); b.hold_round([5; 32]).unwrap();
        let (ka, kb) = run(&mut a, &mut b, false, X, b"t", NONE);          // a clean session: either may drop now
        assert!(ka.is_some() && ka == kb);
        // A offers the round's confirmation, B answers, A opens and its proof leaves; A gives up
        let pa;
        let (mut ab, _pb) = b.answer_round(b"fresh-a-2.......", b"fresh-b-2.......", b"t").unwrap();
        { let (_aa, p) = a.offer_round(b"fresh-a-2.......").unwrap().open_round(b"fresh-b-2.......", b"t").unwrap(); pa = p; }
        assert_eq!(a.void_round(), Err(Refusal::Pending));                 // its proof for the round is out
        assert_eq!(ab.accept(&pa), Ok(None)); assert_eq!(ab.finish(), Ok(None)); store(&b);   // B mixes the round in
        // the next clean session finds the mixed value and confirms both at one key
        let (ka, kb) = run(&mut a, &mut b, false, X, b"t2", NONE);
        assert!(matches!(ka, Some(Some(_))) && ka == kb);
    }

    /// The same read, the claims' G2: one name sorts before another by its bytes, compared from
    /// the first, and a name that is the start of a longer one sorts first.
    #[test]
    fn review8_a_name_that_starts_another_sorts_first() {
        let take = |name: u64, from: &[u8], to: &[u8]| {
            let shares = round_split(name, &bytes(40), &[bytes(41).to_vec(), bytes(42).to_vec()]).unwrap();
            let mut j = RoundJoin::new(name, 3).unwrap();
            for (i, s) in shares.iter().enumerate() { j.add(i as u16, s).unwrap(); }
            j.take_first(from, to, &three_roads()).map(|_| ())
        };
        // "ab" starts "abc" and sorts first: its rounds take even names, the other's odd ones
        assert_eq!(take(8, b"ab", b"abc"), Ok(()));
        assert_eq!(take(7, b"ab", b"abc"), Err(Refusal::Malformed));
        assert_eq!(take(7, b"abc", b"ab"), Ok(()));
        assert_eq!(take(8, b"abc", b"ab"), Err(Refusal::Malformed));
        // a shorter name that is not the start of the other sorts by its first byte that differs
        assert_eq!(take(8, b"ab", b"b"), Ok(()));
        assert_eq!(take(8, b"b", b"ab"), Err(Refusal::Malformed));
    }

    /// The same read, the machine's G1: the layer above stores a round's name in ONE write with
    /// the state `from_round` made. A stop then leaves both or neither, and an end that holds a
    /// secret can always name the round that made it. (The reader's history, a state stored and
    /// then a stop before its name, had a proven end answer "dropped":
    /// reports/link8_machine_tests.rs.)
    #[test]
    fn review8_a_rounds_name_is_stored_in_one_write_with_its_state() {
        type Stored = Option<(Vec<u8>, u64)>;                               // the one record: state and name
        fn hear_frozen(store_: &mut Stored, r: u64) -> Said {
            let Some((state, name)) = store_.clone() else { return Said::Dropped };   // no secret of any round
            if name != r { return Said::Dropped; }
            match Secret::load(&state).unwrap().answer_clear() {
                Clear::Kept(_) => Said::Kept,
                Clear::Unsaved(_) => unreachable!("a loaded state is a stored one"),
                Clear::Dropped => { *store_ = None; Said::Dropped }
            }
        }
        let v = round_value(&[0x44u8; 32], b"ctx-of-round-8");
        // a stop before the one write: nothing is stored, and nothing was sent under the value
        let mut y_store: Stored = None;
        assert_eq!(hear_frozen(&mut y_store, 8), Said::Dropped);
        // the one write, then a session in which Y is proven and X's last proof is lost
        let mut y = Secret::from_round(v).unwrap(); y_store = Some((y.save(), 8));
        assert_eq!(y_store.as_ref().map(|rec| rec.1), Some(8));             // from its first write the record names the round
        let mut x = Secret::from_round(v).unwrap(); store(&x);
        let (ky, kx) = run(&mut y, &mut x, false, X, b"s1", [false, true, true]);
        assert!(ky.is_some() && kx.is_none() && y.proven() && !x.proven());
        y_store = Some((y.save(), 8));                                      // every later write keeps the name
        drop(y);                                                            // Y stops; its record is whole
        x.freeze().unwrap(); store(&x);
        assert_eq!(hear_frozen(&mut y_store, 8), Said::Kept);               // Y names the round and keeps the value
        x.heard_kept(); assert!(!x.frozen());
        assert_eq!(hear_frozen(&mut y_store, 6), Said::Dropped);            // another round: Y holds nothing of it
        assert!(y_store.is_some());                                         // and that changes nothing Y holds
    }

    /// Condition 5, first bullet, for a caller that runs a round's confirmation outside a
    /// session: fresh bytes that are unique but can be guessed, such as a counter, part the two
    /// ends for good. An attacker asks B for a round's confirmation in A's name with the bytes A
    /// will use next, keeps B's proof, and gives it to A's later half. Inside a session the same
    /// danger takes another route (`review10_guessable_session_bytes_part_the_pair_with_rounds_inside_a_session`).
    /// (The fifth read's test, reports/link5_claims_tests.rs, brought into the reference.)
    #[test]
    fn review8_fresh_bytes_that_can_be_guessed_part_the_pair() {
        let (mut a, mut b) = pair();
        let (ka, kb) = run(&mut a, &mut b, false, X, b"t0", NONE);
        assert!(ka.is_some() && ka == kb);
        let r = bytes(10); a.hold_round(r).unwrap(); b.hold_round(r).unwrap(); store(&a); store(&b);
        let next_a: &[u8] = b"a counter 000007";                            // A has never used it, and anyone can guess it
        // the attacker, in A's name, asks B for the round's confirmation with those bytes
        let q = { let (_h, q) = b.answer_round(next_a, b"b round fresh 77", b"t").unwrap(); q };
        // a session: B confirms and finishes, A's confirmation is lost; B may then drop the round
        { let o = a.offer(b"a counter 000006").unwrap();
          let (mut hb, _pb) = b.answer(b"a counter 000006", b"b sess fresh 066", X, b"t").unwrap();
          let (_ha, pa) = o.open(b"b sess fresh 066", X, b"t").unwrap();
          assert_eq!(hb.accept(&pa), Ok(None)); hb.finish().unwrap(); }
        store(&b); assert_eq!(b.void_round(), Ok(())); store(&b);
        // A offers the round with its next bytes; the attacker answers with B's old proof
        store(&a);
        { let (mut ha, _) = a.offer_round(next_a).unwrap().open_round(b"b round fresh 77", b"t").unwrap();
          assert_eq!(ha.accept(&q), Ok(None)); assert_eq!(ha.finish(), Ok(None)); }
        store(&a);
        // A mixed the round at a value B has stepped past and dropped it from: no session confirms again
        for i in 0..6u8 {
            let t = [b't', i];
            assert_eq!(run(&mut a, &mut b, false, X, &t, NONE), (None, None));
            assert_eq!(run(&mut b, &mut a, false, X, &t, NONE), (None, None));
        }
    }

    /// The ninth read (reports/LINK_REPORT_9.md), its break: a round's confirmation run outside a
    /// session has nothing but the secret to say who is at the far end. A copier of B's secret
    /// on every road of a later round gives A a round "split by B" whose value it knows, and
    /// confirms it with A in B's name; A mixes, B never can, and the two never confirm again.
    #[test]
    fn review9_a_round_confirmed_outside_a_session_lets_a_copier_part_the_pair() {
        let (mut a, mut b) = proven_pair();
        let b_copy = b.save();                                     // the copier's copy of B's secret
        let roads = three_roads();
        let joined = [0x77u8; 32];
        let shares = round_split(9, &joined, &[[0x11u8; 32].to_vec(), [0x22u8; 32].to_vec()]).unwrap();
        let mut j = RoundJoin::new(9, 3).unwrap();
        for (i, sh) in shares.iter().enumerate() { j.add(i as u16, sh).unwrap(); }
        j.take_later(&mut a, b"B", b"A", &roads).unwrap(); store(&a);   // A takes a round "split by B"
        let r = round_value(&joined, &round_context(9, true, b"B", b"A", &roads));
        let mut c = Secret::load(&b_copy).unwrap();
        c.hold_round(r).unwrap(); store(&c);
        // outside a session the transcript names the two devices and nothing else, and the
        // copier gives the same names
        let (ka, kc) = run(&mut a, &mut c, true, b"", b"A,B", NONE);
        assert_eq!((ka, kc), (Some(None), Some(None)));
        assert!(!a.holds_round() && !b.holds_round());
        for i in 0..6u8 {                                           // A and B never confirm again
            assert_eq!(run(&mut a, &mut b, false, X, &[b's', i], NONE), (None, None));
            assert_eq!(run(&mut b, &mut a, false, X, &[b'u', i], NONE), (None, None));
        }
    }

    /// What the session's transcript adds: a round's proofs made for one session's transcript
    /// match nothing made for another's, so a round confirmed inside the session A holds with B
    /// takes no proof made for any other session. It does not keep a copier out: a copier that
    /// reads the wire computes the transcript of A's session with B
    /// (`review10_a_copier_that_reads_the_transcript_parts_the_pair_unless_the_session_keys_keep_it_out`).
    /// What keeps it out is that the round's frames travel under that session's keys.
    #[test]
    fn review9_a_round_confirmed_inside_a_session_parts_nothing() {
        let (mut a, mut b) = proven_pair();
        let b_copy = b.save();
        let roads = three_roads();
        let joined = [0x77u8; 32];
        let shares = round_split(9, &joined, &[[0x11u8; 32].to_vec(), [0x22u8; 32].to_vec()]).unwrap();
        let mut j = RoundJoin::new(9, 3).unwrap();
        for (i, sh) in shares.iter().enumerate() { j.add(i as u16, sh).unwrap(); }
        j.take_later(&mut a, b"B", b"A", &roads).unwrap(); store(&a);
        let r = round_value(&joined, &round_context(9, true, b"B", b"A", &roads));
        let mut c = Secret::load(&b_copy).unwrap();
        c.hold_round(r).unwrap(); store(&c);
        // A's round transcript is the exchange transcript of its session with B; the copier's is
        // the transcript of whatever exchange it could run, which is not that one
        let t_a = b"exchange transcript of A's session with the device that is B";
        let t_c = b"exchange transcript of a session the copier ran itself......";
        store(&a); store(&c);
        let (mut hc, pc) = c.answer_round(FI, FR, t_c).unwrap();
        let (mut ha, pa) = a.offer_round(FI).unwrap().open_round(FR, t_a).unwrap();
        assert_eq!(ha.accept(&pc), Err(Refusal::Unconfirmed));     // the copier's proof matches nothing
        assert_eq!(hc.accept(&pa), Err(Refusal::Unconfirmed));
        drop(ha); drop(hc);
        assert!(a.holds_round());                                    // A mixed nothing
        // A and B confirm a session on the unmixed value; A may then drop the round
        let (ka, kb) = run(&mut a, &mut b, false, X, b"s1", NONE);
        assert!(matches!(ka, Some(Some(_))) && ka == kb);
        assert_eq!(a.void_round(), Ok(()));
        let (ka, kb) = run(&mut b, &mut a, false, X, b"s2", NONE);
        assert!(matches!(ka, Some(Some(_))) && ka == kb);
    }

    /// The same read, the machine's O1: an end may hold two rounds at one value, one dropped and
    /// the next taken, but makes proofs for one. Once it has made a proof for a round, it holds
    /// that round until it leaves the value.
    #[test]
    fn review9_at_one_value_an_end_makes_proofs_for_one_round() {
        let (mut a, mut b) = pair();
        let (r1, r2) = (bytes(51), bytes(52));
        a.hold_round(r1).unwrap(); b.hold_round(r1).unwrap();
        let (ka, kb) = run(&mut a, &mut b, false, X, b"t", NONE);
        assert!(ka.is_some() && ka == kb);
        let v = a.value;
        assert_eq!(a.round, Some(r1));
        a.void_round().unwrap(); store(&a);                          // the mark the finish set lets it go, at v
        a.hold_round(r2).unwrap(); store(&a);                        // and a takes r2, still at v
        assert_eq!((a.value, a.round), (v, Some(r2)));
        { let _ = a.answer_round(b"some offer bytes", b"a's fresh bytes!", b"t").unwrap(); }
        assert_eq!(a.void_round(), Err(Refusal::Pending));          // a proof for r2 is out: r2 stays
        assert_eq!(a.round, Some(r2));
    }

    /// The same read, the machine's D1: `settled` does not mean one chain. A settled end's far
    /// end may have mixed, at this end's value, the round this end holds.
    #[test]
    fn review9_settled_does_not_mean_one_chain() {
        let (mut a, mut b) = proven_pair();
        let r = bytes(53);
        a.hold_round(r).unwrap(); b.hold_round(r).unwrap(); store(&a); store(&b);
        let (mut hb, _pb) = b.answer_round(b"a round offer...", b"b round reply...", b"t").unwrap();
        let pa = { let (_ha, pa) = a.offer_round(b"a round offer...").unwrap().open_round(b"b round reply...", b"t").unwrap(); pa };
        assert_eq!(hb.accept(&pa), Ok(None)); assert_eq!(hb.finish(), Ok(None));   // b mixes; b's proof is lost
        assert!(a.settled && !b.settled);
        assert_eq!(b.value, mixed(&a.value, &r));
        // and the next session repairs it
        let (ka, kb) = run(&mut a, &mut b, false, X, b"s", NONE);
        assert!(matches!(ka, Some(Some(_))) && ka == kb);
    }

    /// The same read, the machine's O2: a lost "kept" blocks every attempt at the frozen end
    /// until it has said "frozen" again and heard the answer.
    #[test]
    fn review9_a_lost_kept_blocks_every_attempt_until_the_clear_is_heard_again() {
        let v = round_value(&bytes(60), b"ctx");
        let (mut x, mut y) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
        store(&x); store(&y);
        let (ky, kx) = run(&mut y, &mut x, false, X, b"s1", [false, true, true]);
        assert!(ky.is_some() && kx.is_none() && y.proven() && !x.proven());
        x.freeze().unwrap(); store(&x);                              // x says "frozen"
        let y = match y.answer_clear() { Clear::Kept(y) => y, _ => panic!("y keeps") };   // "kept" is lost
        assert_eq!(x.offer(b"x offers again...").err(), Some(Refusal::Frozen));
        assert_eq!(x.answer(b"y offers.........", b"x answers.......", X, b"t").err(), Some(Refusal::Frozen));
        // "frozen" again, and the answer heard: x thaws and the next session repairs the pair
        let mut y = match y.answer_clear() { Clear::Kept(y) => y, _ => panic!("y keeps") };
        x.heard_kept(); store(&x);
        let (kx, ky) = run(&mut x, &mut y, false, X, b"s2", NONE);
        assert!(matches!(kx, Some(Some(_))) && kx == ky && x.proven());
    }

    /// The tenth read (reports/LINK_REPORT_10.md): the session's transcript is made from the
    /// wire, and a copier of B's secret that reads it computes it. With the round's frames taken
    /// by A from outside the session's keys, the copier, on every road of the round, confirms it
    /// with A under that very transcript, and the two never confirm again. Under the caller's
    /// rule the copier's frames never reach A's attempt: they are not under the session's keys.
    #[test]
    fn review10_a_copier_that_reads_the_transcript_parts_the_pair_unless_the_session_keys_keep_it_out() {
        let (mut a, mut b) = pair();
        let b_copy = b.save();                                       // the copier's copy of B, before S
        let t_s: &[u8] = b"running hash of S's handshake on the wire, with the names A and B";
        let (ka, kb) = run(&mut a, &mut b, false, X, t_s, NONE);     // session S, both finish
        assert!(matches!(ka, Some(Some(_))) && ka == kb);
        let mut c = Secret::load(&b_copy).unwrap();
        c.value = step(&c.value);                                    // step is public
        assert_eq!(c.value, a.value);
        let r = [0x77u8; 32];                                        // the copier is on every road
        a.hold_round(r).unwrap(); store(&a); c.hold_round(r).unwrap(); store(&c);
        let (fa, fc): (&[u8], &[u8]) = (b"A round fresh 01", b"C round fresh 01");
        let (mut hc, pc) = c.answer_round(fa, fc, t_s).unwrap();     // S's transcript, read off the wire
        let (mut ha, pa) = a.offer_round(fa).unwrap().open_round(fc, t_s).unwrap();
        assert_eq!(ha.accept(&pc), Ok(None));                        // A takes a frame from outside S's keys
        assert_eq!(ha.finish(), Ok(None)); store(&a);
        assert_eq!(hc.accept(&pa), Ok(None)); drop(hc);
        for i in 0..6u8 {
            assert_eq!(run(&mut a, &mut b, false, X, &[b's', i], NONE), (None, None));
            assert_eq!(run(&mut b, &mut a, false, X, &[b'u', i], NONE), (None, None));
        }
    }

    /// The same read: bytes that can be guessed part the pair with rounds run inside sessions,
    /// where the exchange adds nothing fresh of the initiator's own (here B encapsulates to A's
    /// static key, so its `x` and transcript are known before A opens). The attacker gets B's
    /// session proof for A's next counter bytes; B mixes a round inside S, A's confirmation is
    /// lost; A's later half takes the old proof, finishes on the unmixed value and drops the
    /// round; the two never confirm again.
    #[test]
    fn review10_guessable_session_bytes_part_the_pair_with_rounds_inside_a_session() {
        let (mut a, mut b) = pair();
        let r = [0x66u8; 32]; a.hold_round(r).unwrap(); b.hold_round(r).unwrap(); store(&a); store(&b);
        let (x_s, t_s): (&[u8], &[u8]) = (&[0x51; 32], b"S: names A,B; offer 0001; reply");
        let (ka, kb) = { let o = a.offer(b"A counter 0000001").unwrap();
            let (mut hb, pb) = b.answer(b"A counter 0000001", b"B random fresh 1", x_s, t_s).unwrap();
            let (mut ha, pa) = o.open(b"B random fresh 1", x_s, t_s).unwrap();
            assert_eq!(ha.accept(&pb), Ok(None)); assert_eq!(hb.accept(&pa), Ok(None));
            (ha.finish().unwrap(), hb.finish().unwrap()) };
        assert!(ka.is_some() && ka == kb); store(&a); store(&b);
        let (x_static, t_2): (&[u8], &[u8]) = (&[0x52; 32], b"S2: names A,B; offer 0002; reply ct");
        let p_old = { let (_h, p) = b.answer(b"A counter 0000002", b"B random fresh 2", x_static, t_2).unwrap(); p };
        let (mut hb, _pb) = b.answer_round(b"A round fresh 01", b"B round fresh 01", t_s).unwrap();
        let pa = { let (_ha, pa) = a.offer_round(b"A round fresh 01").unwrap().open_round(b"B round fresh 01", t_s).unwrap(); pa };
        assert_eq!(hb.accept(&pa), Ok(None)); assert_eq!(hb.finish(), Ok(None)); store(&b);
        assert_eq!(a.void_round(), Err(Refusal::Pending));
        { let (mut ha, _) = a.offer(b"A counter 0000002").unwrap().open(b"B random fresh 2", x_static, t_2).unwrap();
          assert_eq!(ha.accept(&p_old), Ok(None)); assert!(ha.finish().unwrap().is_some()); }
        store(&a);
        assert_eq!(a.void_round(), Ok(())); store(&a);
        for i in 0..6u8 {
            assert_eq!(run(&mut a, &mut b, false, X, &[b's', i], NONE), (None, None));
            assert_eq!(run(&mut b, &mut a, false, X, &[b'u', i], NONE), (None, None));
        }
    }

    /// The eleventh read (reports/LINK_REPORT_11.md), the machine's G1: an end that freezes gives
    /// up any half it has open. In memory the borrow makes that so. A caller that keeps a half as
    /// bytes and carries it across a freeze can finish it afterwards, into a state that is proven
    /// and frozen, which `load` refuses: the next stop loses the secret.
    #[test]
    fn review11_a_half_kept_across_a_freeze_finishes_into_a_state_load_refuses() {
        let v = round_value(&bytes(70), b"ctx");
        let (mut x, mut y) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
        store(&x); store(&y);
        let fy: &[u8] = b"y offers, fresh."; let fx: &[u8] = b"x answers fresh.";
        let (kx, _px) = { let (a, p) = x.answer(fy, fx, X, b"t").unwrap(); (keep(&a), p) };
        let py = { let (_a, p) = y.offer(fy).unwrap().open(fx, X, b"t").unwrap(); p };
        x.freeze().unwrap();
        let frozen_state = x.save();
        assert!(Secret::load(&frozen_state).unwrap().frozen());
        let mut ax = again(&mut x, &kx);                              // the half, carried across the freeze
        assert_eq!(ax.accept(&py), Ok(None));
        assert!(ax.finish().unwrap().is_some());
        assert!(x.proven() && x.frozen());
        assert_eq!(Secret::load(&x.save()).err(), Some(Refusal::Malformed));
    }
}
