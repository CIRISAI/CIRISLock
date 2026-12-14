# CIRISLink version 10: ninth blind read

Two readers, each given `LINK.md`, `cirislink.rs` (version 10, kept as `history/cirislink_v10.rs`),
`lean/Link.lean` and the lock's files (version 12), and nothing else. One read the claims and
derivations. The other read the state machine and the Lean model against the reference. Each
report below is the reader's own text, with the paths of its working directory replaced by the
names of the files kept here. Line numbers refer to version 10.

- Claims and derivations: **BREAK 1, FAULT 0, OVERSTATED 0, GAP 2, DOC 5.** The break: a round's
  confirmation ran no exchange, so a copier of one device's secret on every road of a later
  round could confirm it at one end in that device's name, and the two were parted for good.
  It costs liveness, not secrecy. Its implementation of every derivation, written from the page
  alone, matched the reference on 13,500 vectors (`reports/link9_claims/`).
- State machine and model: **BREAK 0, FAULT 0, OVERSTATED 2, GAP 4, DOC 3.** No failure in about
  105,000 driven histories. Its first finding: a fact the Lean results rest on, written by
  version 10, was false as stated, though what it supports holds; the reader stated the right
  one and ran the model's shapes on the reference at 537,456 points. Its driver and tests are
  `reports/link9_machine_tests.rs`, and its Lean corollary is now `never_proven_later`.

To run the claims reader's tests as it did: put `history/cirislink_v10.rs` with the lines of
`reports/link9_claims/tests.rs` from its fifth on inserted before its last line, as
`cirislink.rs`, beside `history/cirislock_v12.rs` as `cirislock.rs`, and run the filter `blind9`.
For the other reader, put `reports/link9_machine_tests.rs` beside the reference as `review9.rs`
and append `#[cfg(test)] #[path = "review9.rs"] mod review9m;`. Build with `rustc --edition 2021
-O --test cirislink.rs`. Both readers' tests pass on version 10, each showing what it names; the
second reader's driver and tests pass on version 11 too.

Version 11 answers every item. No derivation and no code outside the tests changed. What it did
with each is at the end.

---

# Part 1. Claims and derivations

COUNTS: break 1, fault 0, overstated 0, gap 2, doc 5

**What I demonstrated:**
- **The derivations match.** I wrote my Python version from LINK.md alone. It matches the reference on all 13,500 vectors: every derivation, the context, `save`, `load` on every refusal path, and `accept`/`finish` with the far end at its own value, ahead, mixed and random.
- **The counted claims hold.** 30,000 random-network histories parted nothing. With reused fresh bytes, 54 of 20,000 histories parted, and the first such seeds are 122, 434 and 1140, as the page says.
- **The suite and the Lean pass.** All 108 reference tests pass. `lean Link.lean` checks with exit 0 and contains no `sorry`.
- **Every name resolves.** Every theorem and test the page names exists.
- **No panics.** A fuzz of 200,000 random inputs over `RoundJoin`, `round_context` and `exclusive` found none.
- **One break,** shown by a test.

---

### B1 — BREAK (narrow): a copier on every road of a later round can part the pair through that round's confirmation, without any exchange

**Where:**
- LINK.md:323, constraint 9: "Whoever is on every road of a later round can void it and cannot part the two ends", resting on "none can be made for it".
- LINK.md:476: "One that is on a road can void every round."
- LINK.md:513–514, challenge 5: "a round's value that enters a secret at one end while the other can never follow".
- The cause is LINK.md:193: "A round's confirmation has no exchange in it". In cirislink.rs:504–511 and 629–635, a round's transcript holds only the fresh bytes and the caller's part.

**What is wrong:** the attacker here is one the page states (LINK.md:82): a bounded attacker that holds a copy of B's stored state and controls every road of a later round.
- Constraint 3 (LINK.md:317) protects against a copier only through the exchange: "the exchange must itself tell each device which device is at the other end".
- A round's confirmation has no exchange, so nothing but the secret says who is at the far end.
- The copier hands A a later round "split by B", of a value it knows, while B gets nothing (or a different value). It then answers A's request for the round's confirmation in B's name.
- A mixes the round in. B can never follow, because the search it makes in a session uses only a round it holds. A and B keep every caller rule.

This adds to what the page already concedes. Condition 2 (LINK.md:333) says a copier "can run sessions with one end" and part the pair. But by LINK.md:316–317, a copier that holds only the secret cannot run a session in B's name. Through a round it needs no exchange at all. A variant needs only every road but one: the copier reads those roads and puts its own share first on the last (the lock's condition 5). What breaks is liveness (a permanent parting), not secrecy: constraint 10 makes no claim once both inputs are known to the attacker.

**Evidence:** this test passes on the reference. It is in my copy of cirislink.rs, inside `mod tests`.
```rust
#[test]
fn blind9_a_copier_on_every_road_of_a_later_round_parts_the_pair() {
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
    let (ka, kc) = run(&mut a, &mut c, true, b"", b"A,B", NONE);   // the copier, as B, confirms the round
    assert_eq!((ka, kc), (Some(None), Some(None)));
    assert!(!a.holds_round() && !b.holds_round());
    for i in 0..6u8 {                                               // A and B never confirm again
        assert_eq!(run(&mut a, &mut b, false, X, &[b's', i], NONE), (None, None));
        assert_eq!(run(&mut b, &mut a, false, X, &[b'u', i], NONE), (None, None));
    }
    assert_eq!(a.value, c.value);                                   // and the copier holds A's new value
}
```

**Smallest fix:**
- **Wording only:** limit constraint 9's second sentence, and LINK.md:476, to an attacker that does not hold the old secret. Then state that a copier on every road (or on every road but one, putting its share first) can confirm a round at one end in the other's name and part the pair.
- **To close it instead:** bind a round's confirmation to an exchange that names the far device. For example, put that handshake's transcript hash into the round's transcript. Constraint 3's condition against a copier would then cover rounds as it covers sessions. `x` stays `r` alone, so the DUAL argument does not change.

### G1 — GAP: how a relay and an owner become 8 bytes is not written
LINK.md:178–179 says "a device's name, here and in a round's context, is the bytes the layer above knows the device by". The `from`/`to` names in the context carry a length to match. But the bytes table (LINK.md:302) writes each relay as "its device, 8 bytes, and its owner, 8 bytes", and the code has `Relay { device: u64, owner: u64 }` (cirislink.rs:824). An implementer must guess how a name becomes those 8 bytes.
- If two ends map names differently, they compute different contexts and never confirm.
- If the map is not one-to-one, `exclusive`'s "no device twice" and "no owner on two roads" checks compare the wrong things.

**Fix:** say that relays and owners are 8-byte identifiers the layer above assigns one-to-one, from signed rows, and that both ends read them from the report.

### G2 — GAP: when two kinds of round-name record must be durable (argued, not demonstrated)
1. LINK.md:219–220 says a device "never gives two of its own rounds one name". That needs a stored name counter. But the one-write rule (LINK.md:224–226) covers only the state `from_round` made, and a splitter can send its shares before writing that state.
2. For an end that holds nothing of a round and answers "dropped", LINK.md:226–227 ties the name's storage to "the write that deletes the state". In that case no such write exists. Condition 6 lists neither case.

In my analysis, neither case lets a proven end drop its value: the far end's recorded names make a reused name inert. Case 1, combined with an attacker on every road of the first instance, can leave a splitter holding an unproven value it can never clear (its "frozen" gets "kept" for the other instance). That is liveness only.

**Fix:** store the splitter's name counter before any share leaves, and store the name of a round answered "dropped" before that "dropped" leaves.

### D1 — DOC: the PRF assumption leaves out uniformity
LINK.md:86 says "Under a 32-byte key nobody else holds". HMAC is not a PRF under a low-entropy key, even a secret one. Every key the design actually uses is uniform or pseudo-uniform, given condition 1, so nothing changes. **Fix:** "a uniform 32-byte key nobody else holds".

### D2 — DOC: "Under `kx` … there is one message" is not literally what the code computes
LINK.md:145 (also cirislink.rs:103) says there is one message under `kx`. In every session with no round held, `accept` also computes HMAC under the round-kind `kx` over 32 zero bytes (cirislink.rs:677–683). In a round's own confirmation, it computes HMAC over `r` under keys derived from `r` itself. Both outputs are discarded, so in my analysis nothing is released and DUAL is unaffected. **Fix:** "…one message whose output is used".

### D3 — DOC: `answer_clear`'s gate is "handed out", not "stored"
LINK.md:170 and 240–241 say "once its state is stored (`Unsaved` until then)". The code returns `Kept` as soon as `save` has been called, whether or not the bytes were stored (cirislink.rs:567–570). The open gate is described precisely at LINK.md:173; this one should be worded the same way.

### D4 — DOC: challenge 3 counts behaviour the page itself states
LINK.md:509 counts as a challenge any "message from someone without the secret that changes … the round it holds". But a relay altering one share already changes the round an end holds (LINK.md:107–108), and anyone on every road chooses it. **Fix:** exclude shares of a round from challenge 3.

### D5 — DOC: not every claim names an attacker
LINK.md:71 says "Every claim below names one of these". Constraints 5, 8 and 9 name none of the four. That ambiguity is why B1 can be read as either a break or an overstatement.

---

**Assumptions vs claims, checked one by one (argued):**
- **No derivations cross.** Messages under `v`, `mid` and `prk` are separated by their first byte or by the kind and role bytes.
- **No collisions in the encodings.** The transcript and context encodings are injective; the transcript's last part runs to the end of the message.
- **Nothing an attacker chooses can be steered.** Every input it picks (`x`, the transcript, the fresh bytes, the context) enters under a key it lacks, and share differences fall under the related-inputs assumption.
- **The assumptions are used for no more than they state.** DUAL is used only in its three named places, with keys that are known and do not depend on the message, apart from the discarded outputs in D2. The Collisions argument holds because 32-byte keys padded to the HMAC block stay distinct. The constraint-10 hybrid is sound.
- **The clear's argument, the Lean models and the code agree.** This covers the round mark, `settled`, the frozen refusals, `load`'s refusal of shapes that `save` never gives, and the async `Act` steps.

**My Python implementation** (from LINK.md alone; matched on all 13,500 vectors):
```python
import hmac, hashlib
def H(k, m): assert len(k) == 32; return hmac.new(bytes(k), bytes(m), hashlib.sha256).digest()
def be8(n): return n.to_bytes(8, 'big')
T_STEP, T_KX, T_PRK, T_MIXED, T_CTX, T_KEY, T_PROOF = 0x01, 0x03, 0x04, 0x05, 0x07, 0x10, 0x11
KIND_SESSION, KIND_ROUND = 0x00, 0x01
INITIATOR, RESPONDER = 0x01, 0x02
C = b'\x06' * 32; S = b'\x08' * 32; SEARCH = 4
def step(v):            return H(v, bytes([T_STEP]))
def kx(v, kind):        return H(v, bytes([T_KX, kind]))
def mid(v, kind, x):    return H(kx(v, kind), x)
def prk(m, transcript): return H(m, bytes([T_PRK]) + transcript)
def mixed(v, r):        return H(mid(v, KIND_ROUND, r), bytes([T_MIXED]))
def session_key(p):     return H(p, bytes([T_KEY]))
def proof(p, role):     return H(p, bytes([T_PROOF, role]))
def round_value(joined, context): return H(H(C, joined), bytes([T_CTX]) + context)
def check(body70):      return H(S, body70)[:8]
def transcript(fi, fr, rest): return be8(len(fi)) + fi + be8(len(fr)) + fr + rest
def context(name, later, frm, to, roads):   # roads: [(relays[(dev,owner)], met[bool], shaped[bool])]
    t = b'ciris-link/round' + be8(name) + bytes([1 if later else 0])
    t += be8(len(frm)) + frm + be8(len(to)) + to + be8(len(roads))
    for relays, met, shaped in roads:
        t += be8(len(relays))
        for d, o in relays: t += be8(d) + be8(o)
        t += be8(len(met)) + bytes(1 if m else 0 for m in met)
        t += be8(len(shaped)) + bytes(1 if s else 0 for s in shaped)
    return t
def save(proven, held, settled, strong, frozen, value, rnd):
    body = bytes([0x06, proven, held, settled, strong, frozen]) + value + (rnd if rnd is not None else b'\0' * 32)
    return body + check(body)
def load(b):
    if len(b) != 78 or check(b[:70]) != b[70:]: return ('Err', 'Damaged')
    layout, proven, held, settled, strong, frozen = b[0:6]; value, rnd = b[6:38], b[38:70]
    if layout != 6 or any(f > 1 for f in b[1:6]) or (held == 1 and settled == 0) \
       or (frozen == 1 and (proven == 1 or strong == 1)) or value == b'\0' * 32 \
       or (held == 1) == (rnd == b'\0' * 32): return ('Err', 'Malformed')
    return ('Ok', (proven, held, settled, strong, frozen, value, rnd if held else None))
def candidates(v, kind, rnd):               # own, 4 ahead, then (session with a round) 15 mixed
    out = [(v, 'own')]; w = v
    for _ in range(SEARCH): w = step(w); out.append((w, 'ahead'))
    if kind == KIND_SESSION and rnd is not None:
        base = v
        for b in range(SEARCH + 1):
            m = mixed(base, rnd)
            for a in range(SEARCH + 1 - b): out.append((m, 'mixed')); m = step(m)
            base = step(base)
    return out
def accept(v, kind, x, T, role, rnd, theirs):
    want = INITIATOR if role == RESPONDER else RESPONDER
    for val, how in candidates(v, kind, rnd):
        p = prk(mid(val, kind, x), T)
        if proof(p, want) == theirs:
            return (True, v, False, None) if how == 'own' else (True, val, how == 'mixed', proof(p, role))
    return (False, v, False, None)
def finish(v_now, kind, x, T, rnd):
    if kind == KIND_ROUND: return (None, mixed(v_now, rnd))
    return (session_key(prk(mid(v_now, kind, x), T)), step(v_now))
```

The only thing I had to guess was the order of the 15 mixed candidates. It would matter only on a hash collision.

The files kept here, in `reports/link9_claims/`: `link_py.py` is the implementation; `compare.py` the comparison against the reference; `tests.rs` the lines added to the reader's copy of the reference (`zz_blind9_dump`, `blind9_a_copier_on_every_road_of_a_later_round_parts_the_pair` and `blind9_fuzz_join_context_exclusive`). The vectors were made by the dump and are not kept.

To reproduce the comparison, beside the rebuilt copy: `BLIND9_DUMP=$PWD/dump.txt BLIND9_N=1500 ./t zz_blind9_dump && python3 -I compare.py dump.txt <the folder of link_py.py>`.

---

# Part 2. State machine and Lean model

COUNTS: break 0, fault 0, overstated 2, gap 4, doc 3

I found no break and no fault. Across about 105,000 driven histories, no two honest ends were parted, no session finished with two keys, no end dropped a value the far end had proven, and no end stayed frozen. The findings below are about wording, plus one justification the page relies on that is wrong. The conclusion it supports still holds, for a different reason.

## Findings, ranked

**O1. OVERSTATED. The "one fact" behind reading the Lean results onto the reference is false as written.**
- **Where:** `LINK.md:543-547` and `lean/Link.lean:60-64`: "at one value an end holds at most one round. `void_round` needs the mark that only a finished session sets, a finished session steps the value, and no older state is loaded."
- **What is wrong:** The session finish that sets the mark leaves the held round in place at the new value. That round can be voided there and a second one taken there, so one end holds two rounds at one value.
- **Evidence:** test `review9_one_value_two_rounds` (source below). Hold r1, run a clean session to reach v, void r1 at v, hold r2 at v. It passes.
- **What still holds (argued, then run):** the page uses the fact to conclude that "where one end is behind by a round, the round it holds is the one the other mixed". That conclusion stands on a different fact:
  - A proof made for a round clears the mark (`answer_round`, `open_round`).
  - Only a session's `finish` sets the mark again, and that finish steps the value. `load` clears it.
  - So once an end has made a proof for a round at value v, it holds that round for as long as it stays at v.
  - If the far end mixed round r at b, it did so on a proof this end made for r under b, so this end holds r at b.
- **Run evidence for the conclusion:** I checked the shapes of the Lean `J` directly on reference values at every quiet point of my driver: one value, or one step apart, or one end exactly at `mixed(far.value, far.round)` with the far end's mark clear. It held at 537,456 quiet points.
- **Smallest fix:** replace the sentence with: "at one value an end makes proofs for at most one round, and once it has made one it holds that round until it leaves that value: the proof clears the mark, only a finished session sets it, that finish steps the value, and `load` clears it."

**O2. OVERSTATED, minor. Constraint 5 ignores an end that is frozen.**
- **Where:** `LINK.md:319`: "After any losses, in any order, one attempt with nothing lost and nothing added gives both ends one key and one value, unless the two have cleared it."
- **What is wrong:** If the "kept" message is lost, the frozen end refuses both `offer` and `answer`, so no attempt can run until "frozen" is said again and "kept" is heard. The Lean models have no frozen state.
- **Evidence:** test `review9_a_lost_kept_blocks_every_attempt_until_the_clear_is_heard_again`.
- **Fix:** add "…or an end is frozen: then once the far end's answer to its next 'frozen' is heard".

**D1. DOC. The `settled` field comment says more than is true.**
- **Where:** `cirislink.rs:395`: "settled … both ends are on one chain".
- **What is wrong:** A settled end's far end may have mixed in the round this end holds, so the two are on different chains. `settled_means_followed` states exactly that.
- **Evidence:** test `review9_settled_does_not_mean_one_chain`. After that round, a is settled, b is not, and `b.value == mixed(a.value, r)`.
- **Fix:** "…the far end is on this chain, or has mixed in, at this end's value, the round this end holds."

**D2. DOC. Step 3 of the clear reads as covering "frozen" too.**
- **Where:** `LINK.md:247-248`: "An end that is not frozen keeps its value whatever it hears."
- **What is wrong:** An end that is neither frozen nor proven drops its value when it hears "frozen" (step 2).
- **Fix:** write "whatever answer it hears".

**D3. DOC. The clear model does not cover every message the page tells an end to send.**
- **Where:** `LINK.md:271-273`: the Lean fourth part "proves this for any history of the three messages".
- **What is wrong:** An end that has already dropped by `heard_dropped` answers a later "frozen" with "dropped" (`LINK.md:230-231`, `:242-243`). The model's `Step.drop` requires `s.dropped y = false`, so this message is not in the model.
- **Why it is harmless (argued):** such an end dropped only after the far end said "dropped", so the far end holds nothing.
- **Related check:** `never_proven_after` covers one step, while the page reads it as "never after". I proved the corollary for any number of steps, and it holds (source below). The page's claim stands.
- **Fix:** add that message as a step of the model, or name it among what the model leaves out.

**G1. GAP. When to freeze is under-specified.**
- **Where:** `LINK.md:250-251`, `cirislink.rs:163-164`.
- **What is missing:** No lower bound ties the freeze time to how long an attempt may last (condition 7). A short time makes an unproven end give up attempts that would have confirmed, and drop a value both ends share.
- **Also:** "no attempt under the value confirmed" is ambiguous. Read literally, an end whose attempt confirmed but was given up before `finish` stays unproven and never freezes. The rule should say "confirmed and finished".

**G2. GAP. The splitter's name write is not ordered against sending its shares.**
- **Where:** `LINK.md:219-226`.
- **What is missing:** "A device never gives two of its own rounds one name" needs the name, or a name counter, stored before the shares leave. The page orders the name write only before "anything made under that state is sent", and shares are not made under that state.
- **Consequence (argued):** a splitter that stops after sending shares can reuse the name. That costs liveness only, because the joiner refuses the second round or the clear ends it.

**G3. GAP. The list of dropped round names has no stated lifetime.**
- **Where:** `LINK.md:221-224`.
- **What is missing:** The list is kept durably with no end or bound. An attacker who alters one share per round forces a clear per round, and the list grows by one name each time.

**G4. GAP. How a proof frame is tied to its attempt is not written.**
- **Where:** `LINK.md:372-374`, `cirislink.rs:119-121`.
- **What is missing:** The initiator is told to look "only at proofs made for the attempt its half was opened on… a moved responder's next frame". Nothing says frames carry the pair's fresh bytes, or anything else, that would let it do so.

## What was run, and what was only argued

**Run (demonstrated):**
- **Baseline:** the reference's 108 tests pass. `Link.lean` checks with core Lean, and `#print axioms` shows only `propext`, `Classical.choice` and `Quot.sound` for every main theorem.
- **The page's figure checks out:** "54 of 20,000" for fresh bytes used twice reproduces exactly, with the first parted seeds being 122, 434 and 1140.
- **The reference's own drivers, at larger counts, all pass:**

| Driver | Histories | Result |
|---|---|---|
| halves at different times | 30,000 | none parted |
| the clear | 20,000 | one value dropped in 9,814; two values dropped in 20,000 |
| late store | 20,000 | nothing proven was dropped |

- **My driver (source below), 75,000 histories in total:** every offer, reply, proof and clear message stays deliverable for ever. It also does the following:
  - reflects offers, replies and proofs;
  - stops and reloads at any point;
  - stores lazily, only where the rules require it;
  - stops between a move and its save;
  - holds later rounds whose values differ at the two ends 20–30% of the time, and voids them;
  - runs the clear alongside sessions, including "may say kept at once";
  - starts from a trade, a shared first round, or an altered first round.
- **Totals across those runs:** about 171,000 session finishes, 39,600 round finishes, 7,900 crossings onto a mixed value, 850,000 stops and 66,600 freezes. No property failed.
- **Directed tests** for O1, O2 and D1 (below).

**Argued, not run:**
- The corrected fact in O1.
- D2, D3 and G1–G4.
- That the async Lean model matches the reference step for step. I checked `offer`, `answer`, `complete`, `accept`, `finish`, `drop`, `hold`, `void`, the mark, `crosses` and the 15 mixed candidates: the model is a superset. Storage, freeze and load only remove steps.

## Lean corollary (checks; appended to a copy of `Link.lean`)

```lean
namespace Clear
theorem never_proven_later {s t : S} {n : Nat} (r : Reach s) (w : Within n s t) (x : Bool)
    (hd : s.dropped x = true) : Reach t ∧ t.dropped x = true ∧ t.proven (!x) = false := by
  induction w with
  | refl _ _ => exact ⟨r, hd, never_drops_a_proven_value r x hd⟩
  | tail _ st ih =>
    obtain ⟨r', d', _⟩ := ih r hd
    have r'' := Reach.step r' st
    have d'' := dropped_stays st x d'
    exact ⟨r'', d'', never_drops_a_proven_value r'' x d''⟩
end Clear
```

## Test and driver source

The file is `review9.rs`, kept as `reports/link9_machine_tests.rs`. It goes beside a copy of `cirislink.rs` with `#[cfg(test)] #[path = "review9.rs"] mod review9;` appended, then `rustc --edition 2021 -O --test cirislink.rs -o t && ./t review9`.

Environment variables:
- `R9_N` sets the seeds and `R9_STEPS` the steps per history.
- `R9_ROUNDY=1` favours rounds.

```rust
// Ninth blind read, the machine. Included by the work copy of cirislink.rs:
//   #[cfg(test)] #[path = "review9.rs"] mod review9;
use super::*;

const X: &[u8] = &[0x58; 32];

#[derive(Clone)]
pub(crate) struct KeptA { role: Role, kind: u8, transcript: Vec<u8>, x: Vec<u8>, prk: [u8; 32], confirmed: bool, tries: u8, refused: [[u8; 32]; MAX_TRIES as usize] }
pub(crate) fn keep(a: &Attempt) -> KeptA { KeptA { role: a.role, kind: a.kind, transcript: a.transcript.clone(), x: a.x.clone(), prk: a.prk, confirmed: a.confirmed, tries: a.tries, refused: a.refused } }
pub(crate) fn again<'a>(s: &'a mut Secret, k: &KeptA) -> Attempt<'a> { Attempt { s, role: k.role, kind: k.kind, transcript: k.transcript.clone(), x: k.x.clone(), prk: k.prk, confirmed: k.confirmed, tries: k.tries, refused: k.refused } }

type F = [u8; 16];
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
pub(crate) static ST: [AtomicU64; 12] = [const { AtomicU64::new(0) }; 12];
fn bump(i: usize) { ST[i].fetch_add(1, Relaxed); }
// 0 finishes of a session, 1 finishes of a round, 2 moves by accept, 3 moves by mixed (cross), 4 stops,
// 5 freezes, 6 drops by clear, 7 kept answers, 8 histories both dropped, 9 histories both kept, 10 voids, 11 holds

#[derive(Clone)]
enum Half { Idle, Offered { round: bool, fresh: F }, Open { k: KeptA, n: F, m: F, init: bool } }

#[derive(Clone, Copy, PartialEq, Debug)]
enum Said { Frozen, Kept, Dropped }

struct Dev {
    s: Option<Secret>,
    /// newest stored state; None once deleted
    stored: Option<Vec<u8>>,
    half: Half,
    /// offers this life has answered (forgotten at a stop)
    answered: Vec<F>,
    /// index of the next later round this end may take
    next_round: usize,
    /// this end recorded the first round's name as dropped
    dropped_name: bool,
    /// the secret was made by a first round (the clear applies)
    first_round: bool,
}

struct Net {
    offers: [Vec<(bool, F)>; 2],
    replies: [Vec<(F, F)>; 2],
    proofs: [Vec<(F, F, bool, bool, [u8; 32])>; 2], // (n, m, from_init, round, proof)
    told: [Vec<Said>; 2],
}

fn rng(seed: u64) -> impl FnMut(u64) -> u64 {
    let mut state = seed.wrapping_mul(0x9e3779b97f4a7c15) ^ 0x1234_5678_9abc_def1;
    move |n: u64| -> u64 { state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); if n == 0 { 0 } else { (state >> 33) % n } }
}

fn store(d: &mut Dev) { if let Some(s) = d.s.as_ref() { d.stored = Some(s.save()); } }

fn bytes32(seed: u64) -> [u8; 32] { let mut b = [0u8; 32]; for i in 0..32 { b[i] = (seed.wrapping_mul(0x9e37_79b9).wrapping_add(i as u64 * 131) >> 3) as u8 ^ (i as u8); } b[0] |= 1; b }

/// How the history starts.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Start { Traded, FirstSame, FirstDiff }

/// One history. Returns Err(message) on any property that fails.
pub(crate) fn history(seed: u64, steps: usize, start: Start, alt_rounds: u64, lazy: bool) -> Result<(), String> {
    let mut next = rng(seed);
    let mut drawn = 0u64;
    let mut fresh = move || -> F { drawn += 1; let mut f = *b"r9fresh.........";  f[8..].copy_from_slice(&drawn.to_be_bytes()); f };
    // later rounds: value at end 0 and at end 1; one share altered in some
    let rounds: Vec<[[u8; 32]; 2]> = (0..40u64).map(|k| {
        let a = bytes32(seed * 1000 + k + 1);
        let b = if next(100) < alt_rounds { let mut b = a; b[5] ^= 0x40; b } else { a };
        [a, b]
    }).collect();
    let (s0, s1) = match start {
        Start::Traded => (Secret::trade(&bytes32(seed + 7), &bytes32(seed + 9)).unwrap(), Secret::trade(&bytes32(seed + 9), &bytes32(seed + 7)).unwrap()),
        Start::FirstSame => { let v = bytes32(seed + 11); (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap()) }
        Start::FirstDiff => { let v = bytes32(seed + 11); let mut w = v; w[3] ^= 1; (Secret::from_round(v).unwrap(), Secret::from_round(w).unwrap()) }
    };
    let first = !matches!(start, Start::Traded);
    let mk = |s: Secret| { let st = s.save(); Dev { s: Some(s), stored: Some(st), half: Half::Idle, answered: vec![], next_round: 0, dropped_name: false, first_round: first } };
    let mut d = [mk(s0), mk(s1)];
    let mut net = Net { offers: [vec![], vec![]], replies: [vec![], vec![]], proofs: [vec![], vec![]], told: [vec![], vec![]] };
    // keys by pair (n, m): every key any end finished for it
    let mut keys: Vec<(F, F, usize, [u8; 32])> = Vec::new();

    let check_drop = |d: &[Dev; 2], when: &str| -> Result<(), String> {
        for e in 0..2 {
            if d[e].dropped_name {
                let f = 1 - e;
                let mem = d[f].s.as_ref().map_or(false, |s| s.proven());
                let st = d[f].stored.as_ref().map_or(false, |b| Secret::load(b).unwrap().proven());
                if mem || st { return Err(format!("seed {seed}: end {e} dropped a value end {f} has proven (mem {mem}, stored {st}) at {when}")); }
            }
        }
        Ok(())
    };

    for step in 0..steps {
        let e = next(2) as usize; let f = 1 - e;
        let pick = next(1000);
        // the clear: hear a message
        if pick < 40 {
            if net.told[e].is_empty() { continue; }
            let said = net.told[e][next(net.told[e].len() as u64) as usize];
            hear(&mut d, &mut net, e, said, &mut next)?;
            check_drop(&d, &format!("step {step} hear {said:?}"))?;
            continue;
        }
        // a stop: reload the newest stored state
        if pick < 52 {
            bump(4);
            let dv = &mut d[e];
            dv.half = Half::Idle; dv.answered.clear();
            dv.s = dv.stored.as_ref().map(|b| Secret::load(b).unwrap());
            continue;
        }
        // store now
        if pick < 70 { let dv = &mut d[e]; dv.half = std::mem::replace(&mut dv.half, Half::Idle); store(dv); continue; }
        let dv = &mut d[e];
        let Some(s) = dv.s.as_mut() else { continue };
        let half = std::mem::replace(&mut dv.half, Half::Idle);
        match half {
            Half::Idle => {
                let q = next(100);
                if q < 2 && dv.first_round {
                    // freeze, store, say "frozen"
                    if s.freeze().is_ok() { bump(5); dv.stored = Some(s.save()); net.told[f].push(Said::Frozen); }
                } else if q < 35 {
                    if s.frozen() { continue; }
                    let roundy = std::env::var("R9_ROUNDY").is_ok();
                    let round = s.holds_round() && (if roundy { next(5) != 0 } else { next(2) == 0 });
                    let fr = fresh();
                    let _ = s.save(); dv.stored = Some(s.save());
                    let ok = if round { s.offer_round(&fr).is_ok() } else { s.offer(&fr).is_ok() };
                    if !ok { return Err(format!("seed {seed}: an offer was refused")); }
                    net.offers[e].push((round, fr));
                    dv.half = Half::Offered { round, fresh: fr };
                } else if q < 65 {
                    if s.frozen() || net.offers[f].is_empty() { continue; }
                    let n = net.offers[f].len() as u64;
                    let (mut round, mut theirs) = net.offers[f][if next(3) != 0 { n - 1 } else { next(n) } as usize];
                    // the network reflects: an end's own offer, or any fresh bytes ever sent, shown as an offer
                    match next(20) {
                        0 if !net.offers[e].is_empty() => { let o = net.offers[e][next(net.offers[e].len() as u64) as usize]; round = o.0; theirs = o.1; }
                        1 if !net.replies[f].is_empty() => { theirs = net.replies[f][next(net.replies[f].len() as u64) as usize].1; round = next(2) == 0; }
                        2 if !net.replies[e].is_empty() => { theirs = net.replies[e][next(net.replies[e].len() as u64) as usize].1; round = next(2) == 0; }
                        _ => {}
                    }
                    if dv.answered.contains(&theirs) { continue; }
                    if round && !s.holds_round() { continue; }
                    let mine = fresh();
                    dv.stored = Some(s.save());
                    let (att, proof) = if round { s.answer_round(&theirs, &mine, b"t").map_err(|r| format!("seed {seed}: answer_round {r:?}"))? } else { s.answer(&theirs, &mine, X, b"t").map_err(|r| format!("seed {seed}: answer {r:?}"))? };
                    let k = keep(&att); drop(att);
                    dv.answered.push(theirs);
                    net.replies[e].push((theirs, mine)); net.proofs[e].push((theirs, mine, false, round, proof));
                    dv.half = Half::Open { k, n: theirs, m: mine, init: false };
                } else if q < 80 {
                    // take the next later round, when this end may
                    if dv.next_round < rounds.len() && !s.holds_round() && !s.frozen() && (std::env::var("R9_ROUNDY").is_ok() || next(2) == 0) {
                        if s.hold_round(rounds[dv.next_round][e]).is_ok() { bump(11); dv.next_round += 1; if !lazy { store(dv); } }
                    } else if s.void_round().is_ok() { bump(10); if !lazy { store(dv); } }
                } else {}
            }
            Half::Offered { round, fresh: mine } => {
                let q = next(100);
                if q < 60 {
                    let mut fits: Vec<F> = net.replies[f].iter().filter(|r| r.0 == mine).map(|r| r.1).collect();
                    // the network reflects: this end's own replies' bytes, or any bytes ever sent
                    if next(15) == 0 { fits = net.replies[e].iter().map(|r| r.1).chain(net.offers[f].iter().map(|o| o.1)).collect(); }
                    if fits.is_empty() { if next(3) != 0 { dv.half = Half::Offered { round, fresh: mine }; } continue; }
                    let theirs = fits[next(fits.len() as u64) as usize];
                    let o = if round { s.offer_round(&mine) } else { s.offer(&mine) }.map_err(|r| format!("seed {seed}: reopen offer {r:?}"))?;
                    let (att, proof) = if round { o.open_round(&theirs, b"t") } else { o.open(&theirs, X, b"t") }.map_err(|r| format!("seed {seed}: open {r:?}"))?;
                    let k = keep(&att); drop(att);
                    net.proofs[e].push((mine, theirs, true, round, proof));
                    dv.half = Half::Open { k, n: mine, m: theirs, init: true };
                } else if q < 90 { dv.half = Half::Offered { round, fresh: mine }; }
                // else: give the offer up
            }
            Half::Open { k, n, m, init } => {
                let q = next(100);
                if k.confirmed && q < 40 {
                    let key = again(s, &k).finish().map_err(|r| format!("seed {seed}: finish {r:?}"))?;
                    if let Some(key) = key { keys.push((n, m, e, key)); bump(0); } else { bump(1); }
                    if !lazy || next(2) == 0 { store(dv); }
                } else if q < 85 {
                    // a proof from the network: of this pair more often, else any, own, or junk
                    let pick = next(10);
                    let p = if pick == 0 { let mut j = [0u8; 32]; for x in j.iter_mut() { *x = next(256) as u8; } j }
                        else if pick == 1 && !net.proofs[e].is_empty() { net.proofs[e][next(net.proofs[e].len() as u64) as usize].4 }
                        else {
                            let fit: Vec<[u8; 32]> = net.proofs[f].iter().filter(|p| p.0 == n && p.1 == m && p.2 != init).map(|p| p.4).collect();
                            if !fit.is_empty() && pick < 8 { fit[next(fit.len() as u64) as usize] }
                            else if !net.proofs[f].is_empty() { net.proofs[f][next(net.proofs[f].len() as u64) as usize].4 }
                            else { dv.half = Half::Open { k, n, m, init }; continue }
                        };
                    let before = (s.value, s.round, s.proven, s.settled);
                    let mut att = again(s, &k);
                    let out = att.accept(&p);
                    let k2 = keep(&att); drop(att);
                    match out {
                        Ok(Some(moved)) => {
                            if s.round.is_none() && before.1.is_some() && k2.kind == KIND_SESSION { bump(3); } else { bump(2); }
                            // store before the new proof leaves; or stop before storing (nothing left)
                            if lazy && next(5) == 0 {
                                dv.half = Half::Idle; dv.answered.clear();
                                dv.s = dv.stored.as_ref().map(|b| Secret::load(b).unwrap());
                                continue;
                            }
                            store(dv);
                            let round = k2.kind == KIND_ROUND;
                            net.proofs[e].push((n, m, init, round, moved));
                        }
                        _ => if before != (s.value, s.round, s.proven, s.settled) { return Err(format!("seed {seed}: a refused proof changed the secret")); }
                    }
                    dv.half = Half::Open { k: k2, n, m, init };
                } else if q < 95 { dv.half = Half::Open { k, n, m, init }; }
                // else give the half up
            }
        }
        check_drop(&d, &format!("step {step}"))?;
        // the shapes of lean/Link.lean's J, read on the reference's values, whenever no end has a half
        if !matches!(start, Start::FirstDiff) && matches!(d[0].half, Half::Idle) && matches!(d[1].half, Half::Idle) {
            if let (Some(a), Some(b)) = (d[0].s.as_ref(), d[1].s.as_ref()) {
                if !j_holds(a, b) { return Err(format!("seed {seed}: at step {step} the two ends are in none of J's shapes")); }
                bump_j();
            }
        }
    }
    // two keys for one pair?
    for (i, a) in keys.iter().enumerate() { for b in &keys[i + 1..] { if a.0 == b.0 && a.1 == b.1 && a.3 != b.3 { return Err(format!("seed {seed}: one session finished with two keys (ends {} {})", a.2, b.2)); } } }
    // the end: give up halves, store, finish the clear
    for dv in d.iter_mut() { dv.half = Half::Idle; store(dv); }
    if first {
        let mut heard = [0usize; 2];
        for _round in 0..8 {
            for e in 0..2 { if let Some(s) = d[e].s.as_mut() { if !s.proven() && s.freeze().is_ok() { d[e].stored = Some(s.save()); net.told[1 - e].push(Said::Frozen); } } }
            for e in 0..2 { while heard[e] < net.told[e].len() { let said = net.told[e][heard[e]]; heard[e] += 1; hear(&mut d, &mut net, e, said, &mut |_| 1)?; check_drop(&d, "end")?; } }
            for dv in d.iter_mut() { store(dv); }
            if d.iter().all(|dv| dv.s.as_ref().map_or(true, |s| !s.frozen())) && heard[0] == net.told[0].len() && heard[1] == net.told[1].len() { break; }
        }
        if d.iter().any(|dv| dv.s.as_ref().map_or(false, |s| s.frozen())) { return Err(format!("seed {seed}: an end stayed frozen")); }
    }
    match (d[0].s.as_ref().is_some(), d[1].s.as_ref().is_some()) {
        (false, false) => { bump(8); return Ok(()) },
        (true, true) => {}
        _ => return Err(format!("seed {seed}: one end holds the value and the other dropped it")),
    }
    if matches!(start, Start::FirstDiff) { return Err(format!("seed {seed}: two ends that never shared a value both kept it")); }
    bump(9);
    for swap in [false, true] {
        let mut a = Secret::load(d[0].stored.as_ref().unwrap()).unwrap();
        let mut b = Secret::load(d[1].stored.as_ref().unwrap()).unwrap();
        let (ka, kb) = if swap { let (kb, ka) = clean(&mut b, &mut a); (ka, kb) } else { clean(&mut a, &mut b) };
        if !(ka.is_some() && ka == kb && a.value == b.value) { return Err(format!("seed {seed}: parted (swap {swap})")); }
    }
    Ok(())
}

/// One clean session, in the wire's order: `i` the initiator.
pub(crate) fn clean(i: &mut Secret, r: &mut Secret) -> (Option<Option<[u8; 32]>>, Option<Option<[u8; 32]>>) {
    let _ = i.save(); let _ = r.save();
    let fi = *b"clean initiator.";
    let fr = *b"clean responder.";
    let (mut ar, mut pr) = r.answer(&fi, &fr, X, b"c").unwrap();
    let (mut ai, mut pi) = i.offer(&fi).unwrap().open(&fr, X, b"c").unwrap();
    if let Ok(Some(p)) = ai.accept(&pr) { pi = p; }
    let mut again_ = false;
    if let Ok(Some(p)) = ar.accept(&pi) { pr = p; again_ = true; }
    if again_ || !ai.confirmed() { let _ = ai.accept(&pr); }
    let ki = if ai.confirmed() { Some(ai.finish().unwrap()) } else { None };
    let kr = if ar.confirmed() { Some(ar.finish().unwrap()) } else { None };
    (ki, kr)
}

/// End `e` hears `said` from the far end (signed: it is the far end's).
fn hear(d: &mut [Dev; 2], net: &mut Net, e: usize, said: Said, next: &mut dyn FnMut(u64) -> u64) -> Result<(), String> {
    let f = 1 - e;
    let dv = &mut d[e];
    match said {
        Said::Frozen => {
            if dv.s.is_none() { net.told[f].push(Said::Dropped); return Ok(()); }
            // an end whose STORED state is proven may say "kept" at once, keeping its half
            let stored_proven = dv.stored.as_ref().map_or(false, |b| { let l = Secret::load(b).unwrap(); l.proven() || l.strong() });
            if stored_proven && next(2) == 0 { net.told[f].push(Said::Kept); return Ok(()); }
            dv.half = Half::Idle;
            let mut s = dv.s.take().unwrap();
            loop {
                match s.answer_clear() {
                    Clear::Kept(k) => { bump(7); dv.s = Some(k); net.told[f].push(Said::Kept); break; }
                    Clear::Unsaved(k) => { dv.stored = Some(k.save()); s = k; }
                    Clear::Dropped => { bump(6); dv.stored = None; dv.dropped_name = true; net.told[f].push(Said::Dropped); break; }
                }
            }
        }
        Said::Kept => { if let Some(s) = dv.s.as_mut() { if s.frozen() { s.heard_kept(); dv.stored = Some(s.save()); } } }
        Said::Dropped => {
            if let Some(s) = dv.s.take() {
                let frozen = s.frozen();
                match s.heard_dropped() { Some(s) => dv.s = Some(s), None => { assert!(frozen); dv.stored = None; dv.dropped_name = true; dv.half = Half::Idle; } }
            }
        }
    }
    Ok(())
}

#[test]
fn review9_random_histories() {
    let n: u64 = std::env::var("R9_N").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
    let steps: usize = std::env::var("R9_STEPS").ok().and_then(|v| v.parse().ok()).unwrap_or(300);
    let mut fails = Vec::new();
    for seed in 0..n {
        for (start, alt, lazy) in [(Start::Traded, 0, false), (Start::Traded, 30, true), (Start::FirstSame, 0, true), (Start::FirstSame, 30, true), (Start::FirstDiff, 20, true)] {
            if let Err(m) = history(seed, steps, start, alt, lazy) { fails.push(format!("{start:?} alt {alt} lazy {lazy}: {m}")); }
        }
    }
    for m in fails.iter().take(20) { eprintln!("{m}"); }
    eprintln!("stats: {:?} J checks {}", ST.iter().map(|a| a.load(Relaxed)).collect::<Vec<_>>(), JCHECKS.load(Relaxed));
    assert!(fails.is_empty(), "{} failures", fails.len());
}

fn pair() -> (Secret, Secret) {
    let (a, b) = (Secret::trade(&bytes32(1), &bytes32(2)).unwrap(), Secret::trade(&bytes32(2), &bytes32(1)).unwrap());
    let _ = a.save(); let _ = b.save(); (a, b)
}

/// O1: one end, one value, two rounds.
#[test]
fn review9_one_value_two_rounds() {
    let (mut a, mut b) = pair();
    let (r1, r2) = (bytes32(501), bytes32(502));
    a.hold_round(r1).unwrap(); b.hold_round(r1).unwrap();
    let (ka, kb) = clean(&mut a, &mut b);
    assert!(ka.is_some() && ka == kb);
    let v = a.value;
    assert_eq!(a.round, Some(r1));                  // at v, a holds r1
    a.void_round().unwrap();                        // the mark the finish set lets it go, at v
    a.hold_round(r2).unwrap();                      // and a takes r2, still at v
    assert_eq!((a.value, a.round), (v, Some(r2)));  // at v, a has held r1 and then r2
    // what the conclusion needs still holds: after a PROOF for a round at a value, the end
    // holds that round for as long as it stays at that value
    let _ = a.save();
    { let _ = a.answer_round(b"some offer bytes", b"a's fresh bytes!", b"t").unwrap(); }
    assert_eq!(a.void_round(), Err(Refusal::Pending));
}

/// D1: settled, yet the two ends are on two chains.
#[test]
fn review9_settled_does_not_mean_one_chain() {
    let (mut a, mut b) = pair();
    let (ka, kb) = clean(&mut a, &mut b); assert!(ka.is_some() && ka == kb);
    let r = bytes32(503);
    a.hold_round(r).unwrap(); b.hold_round(r).unwrap();
    let _ = a.save(); let _ = b.save();
    // the round's confirmation: b takes a's proof and mixes; b's proof to a is lost
    let (mut hb, _pb) = b.answer_round(b"a round offer...", b"b round reply...", b"t").unwrap();
    let pa = { let (_ha, pa) = a.offer_round(b"a round offer...").unwrap().open_round(b"b round reply...", b"t").unwrap(); pa };
    assert_eq!(hb.accept(&pa), Ok(None)); assert_eq!(hb.finish(), Ok(None));
    assert!(a.settled && !b.settled);
    assert_ne!(a.value, b.value);
    assert_eq!(b.value, mixed(&a.value, &r));        // b is on the chain the round began; a is not
}

/// O2: a lost "kept" blocks every attempt until the clear is heard again.
#[test]
fn review9_a_lost_kept_blocks_every_attempt_until_the_clear_is_heard_again() {
    let v = bytes32(601);
    let (mut x, mut y) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
    let _ = x.save(); let _ = y.save();
    // y takes x's proof and finishes; y's proof is lost: y proven, x not
    { let (mut hy, _lost) = y.answer(b"x offers.........", b"y answers.......", X, b"t").unwrap();
      let px = { let (_hx, px) = x.offer(b"x offers.........").unwrap().open(b"y answers.......", X, b"t").unwrap(); px };
      assert_eq!(hy.accept(&px), Ok(None)); assert!(hy.finish().unwrap().is_some()); }
    let _ = y.save();
    x.freeze().unwrap(); let _ = x.save();                  // x says "frozen"
    let y = match y.answer_clear() { Clear::Kept(y) => y, _ => panic!() };   // y says "kept": lost
    let _ = y;
    // nothing lost from here on, but x opens nothing and answers nothing
    assert_eq!(x.offer(b"x offers again...").err(), Some(Refusal::Frozen));
    assert_eq!(x.answer(b"y offers.........", b"x answers.......", X, b"t").err(), Some(Refusal::Frozen));
}

static JCHECKS: AtomicU64 = AtomicU64::new(0);
fn bump_j() { JCHECKS.fetch_add(1, Relaxed); }
/// J of lean/Link.lean on values: one value, or one step apart on one chain; or one end at the
/// start of the chain the far end's HELD round makes at the far end's value, holding no round and
/// not settled, the far end unable to drop its round.
fn j_holds(a: &Secret, b: &Secret) -> bool {
    let near = |x: &[u8; 32], y: &[u8; 32]| x == y || step(x) == *y || step(y) == *x;
    let one = |x: &Secret, y: &Secret| y.round.map_or(false, |r| !y.round_clear && x.value == mixed(&y.value, &r) && x.round.is_none() && !x.settled);
    near(&a.value, &b.value) || one(a, b) || one(b, a)
}

#[test]
fn review9_j_counted() { let _ = JCHECKS.load(Relaxed); }
```

The driver and the directed tests are `reports/link9_machine_tests.rs`; the corollary is now `never_proven_later` in `lean/Link.lean`. The run logs were made once and are not kept.

---

# What version 11 did

Claims and derivations:

| # | Finding | Version 11 |
|---|---|---|
| B1 | A copier on every road of a later round parts the pair through that round's confirmation | A round's confirmation runs inside a session the two devices hold: its messages travel under that session's keys, and its transcript is both ends' fresh bytes, then that session's exchange transcript, which names both devices. So the exchange tells each device which device is at the other end, for a round as for a session (constraint 3). Constraint 9 names the attacker, a copier too, and the page says what a confirmation run outside a session allows. `review9_a_round_confirmed_outside_a_session_lets_a_copier_part_the_pair` keeps the reader's history; `review9_a_round_confirmed_inside_a_session_parts_nothing` runs the same history with the rule kept. No derivation changes: `x` is still the round's value. |
| G1 | How a relay and an owner become 8 bytes | A relay's device and its owner are 8-byte identifiers that the answer for the round's roads assigns one-to-one from signed rows, the same at both ends, read by both from the report. |
| G2 | When the splitter's name count and a name answered "dropped" are made durable | A splitter names its rounds with a peer from one count that only grows, stored before any share of a round leaves. An end that held no state of a round stores the name before "dropped" leaves all the same. |
| D1 | PRF under a key that is not uniform | "Under a uniform 32-byte key nobody else holds". |
| D2 | "One message under `kx`" | "One message whose output is used"; `accept`'s computations over a round of zeros, thrown away so its timing does not show whether a round is held, are named. |
| D3 | `answer_clear`'s gate | "Once `save` has handed out its state as it stands (`Unsaved` until then; whether the bytes were stored the reference cannot see)". |
| D4 | Challenge 3 counted what a round's shares do by design | A share of a round is excluded, with the reason. |
| D5 | Constraints 5, 8 and 9 named no attacker | Each names one: the bounded attacker, which loses, delays, repeats and reorders; the bounded attacker on any road; the bounded attacker, a copier too. |

State machine and model:

| # | Finding | Version 11 |
|---|---|---|
| O1 | "At one value an end holds at most one round" is false | Replaced, on the page and in the Lean file, by the fact the reader ran: at one value an end makes proofs for at most one round, and once it has made one it holds that round until it leaves that value. `review9_at_one_value_an_end_makes_proofs_for_one_round`. |
| O2 | Constraint 5 left out a frozen end | An end that is frozen makes no attempt until it has heard the far end's answer to its "frozen", and a lost answer is repaired by saying "frozen" again (`review9_a_lost_kept_blocks_every_attempt_until_the_clear_is_heard_again`). |
| D1 | The `settled` field's comment | "The far end is on this end's chain, or has mixed in, at this end's value, the round this end holds" (`review9_settled_does_not_mean_one_chain`). |
| D2 | "Keeps its value whatever it hears" | "Whatever answer it hears". |
| D3 | A "dropped" said after dropping is not in the clear's model | Named among what the model leaves out, with why it changes nothing. The reader's corollary is in the Lean file as `never_proven_later`, and the page cites it. |
| G1 | When to freeze | The time is longer than an attempt may last (condition 7), and it runs while nothing has confirmed and finished under the value. |
| G2 | The splitter's name write against its shares | As G2 of the other part. |
| G3 | The list of dropped names had no bound | An end keeps, for each peer and each splitter, the highest name of a round whose value it has dropped or for which it answered "dropped", and joins no first round from that splitter under that name or a lower one: two names for each peer. |
| G4 | How a proof frame is tied to its attempt | A frame that carries a proof carries the two fresh strings of its attempt, or travels in the one handshake that carried them. |

Version 11 has not been read. Every read so far was blind and made for this page; none has come
from outside.
