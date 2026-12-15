# CIRISLink version 12: eleventh blind read

Two readers, each given `LINK.md`, `cirislink.rs` (version 12, kept as `history/cirislink_v12.rs`),
`lean/Link.lean` and the lock's files (version 14), and nothing else. One read the claims and
derivations. The other read the state machine and the Lean model against the reference. Each
report below is the reader's own text, with the paths of its working directory replaced by the
names of the files kept here. Line numbers refer to version 12.

- Claims and derivations: **BREAK 0, FAULT 0, OVERSTATED 2, GAP 0, DOC 2.** Its implementation of
  every derivation, written from the page alone, matched the reference on 6,400 outputs, and
  predicted every outcome of 400 sessions through the public calls (`reports/link11_claims/`).
- State machine and model: **BREAK 0, FAULT 0, OVERSTATED 0, GAP 2, DOC 1.** No violation in
  240,000 histories with lazy stores, the hardest schedule the storage rule allows. Its driver
  and test are `reports/link11_machine_tests.rs`.

To run either reader's tests: put the lines of its file, from the fifth on, before the last
line of `history/cirislink_v12.rs`, as `cirislink.rs`, beside `history/cirislock_v14.rs` as
`cirislock.rs`, and build with `rustc --edition 2021 -O --test cirislink.rs`. The filters are
`blind11` and `m11`. Both pass on version 12.

Version 13 answers every item. No derivation and no code outside the tests changed. What it did
with each is at the end.

---

# Part 1. Claims and derivations

COUNTS: break 0, fault 0, overstated 2, gap 0, doc 2

I found no break and no fault. The derivations, byte layouts and stored state on LINK.md match the code exactly: my Python implementation, written from the page alone, agreed on every one of 6,400 outputs. The four findings are all low severity. Two are sentences that claim more than they deliver, and two are wording errors that change nothing in the design.

## What I demonstrated

- **The independent implementation matches.** I wrote it in Python's standard library from LINK.md only: its derivation lines and its bytes table. It covers step, kx (both kinds), mid, prk, mixed, the session key, both proofs, the round context, the round value and the 78-byte stored state with its check. I compared it with a dump test added to my copy of `cirislink.rs` over 400 random cases. Inputs vary in length: x from 32 to 81 bytes, fresh bytes 16 to 45, the caller's part 0 to 59, names 0 to 11, and 0 to 3 roads each with 0 to 3 relays and random hop lists. Result: `compared 6400 mismatches 0`.
- **`accept` behaves as the page says, end to end.** Each case also ran a session through the public calls between an end that holds round r and a far end at either `step^a(mixed(step^b v, r))` with a+b ≤ 4, or at `step^c v` with c ≤ 5. The page's 20-candidate search, applied by my Python, predicted every outcome:
  - whether the end stayed, moved or refused (18 stayed, 356 moved, 26 refused — the 26 are the far ends 5 steps ahead);
  - the new proof after a move, the saved state, the session key, and the state after `finish`.
  
  Nothing in the page made me guess, except which candidate wins if two match, which is negligible.
- **Stated numbers I re-ran:**
  - 60 link tests, 123 in all: correct.
  - "54 of 20,000" histories parted when fresh bytes are reused: `LINK_REUSE_SEARCH=20000` gives exactly 54.
  - `lean lean/Link.lean` exits 0 with no output, and the file contains no `sorry` or axiom.
- **Every Lean theorem the page names says what the page says**, within the stated model limits. I checked never_parted, confirmed_agree, stay_near, never_parted_with_rounds, drop_is_safe, settled_means_followed, confirmed_agree_with_rounds, async_quiet_reach, async_quiet_J, async_never_parted, async_confirmed_agree, never_drops_a_proven_value, never_proven_after, never_proven_later and clear_ends. For example, `crosses` encodes exactly the a+b ≤ 4 window.

## What I argued (no break found)

- **No two derivations cross.** Under each key the messages are separated by their first byte (or the next one): under v, 01 versus 03‖kind; under mid, 04‖t versus 05; under prk, 10 versus 11‖role. The values that serve as keys never coincide with one another. The 32-byte minimum on x keeps it from looking like a tag message.
- **No transcript or context collisions.** Both encodings carry a length before every field except the last, so each can be read back one way only.
- **Each assumption is used for no more than it states.** DUAL covers the 20 keys over one x in a search, and the many keys over r in the session search. Constraint 10's hybrid holds. The related-inputs assumption's description of the primitive is accurate: j fills 32 bytes of the second inner block, and the chaining value is fixed and known.
- **Things an attacker chooses are covered.** An attacker on one road can learn the splitter's proofs under r(j) before choosing its difference D, by answering the splitter's offer itself. The related-inputs assumption is stated for exactly that adaptive case.

## Findings, by severity

### C1 — OVERSTATED (low): the copier part of constraint 9 also rests on the exchange, not only on the cipher
- **Where:** LINK.md:213-216, LINK.md:360 (constraint 9, its second sentence and status).
- **What's wrong:** The page says that against a copier on every road, "what holds is the integrity of the session's cipher, which is outside the four assumptions." But the session's keys are hidden from the copier only if the exchange keeps x secret from it and authenticates both devices. Constraint 2 holds only against the bounded attacker. Constraint 3's own condition says "a copier that can stand in for one device in the exchange is that device." A forging copier on every road can sit in the middle of the enclosing session's exchange, hold its keys, and confirm the round at one end alone. (Condition 2 shows a forging copier can part the pair even without a round, so nothing new is exposed. Still, the claim names one dependency where there are two, and it does not say which copier it means.)
- **Evidence:** argued from the quoted text; it follows from constraints 2 and 3 as stated.
- **Smallest fix:** "…against a copier that cannot break the exchange, this rests also on the exchange's secrecy and authentication and on the integrity of that session's cipher, all outside the four assumptions."

### C2 — OVERSTATED (low): "Under the caller's rules that attempt is a session"
- **Where:** LINK.md:184 (`Secret::from_round` row); cirislink.rs:472-473.
- **What's wrong:** Condition 3 lets an end that is not proven and was not traded at contact "still hold a session without it." `hold_round` takes a round on such a secret. A round's confirmation runs "inside a session the two devices hold", and that can be one keyed by the exchange alone. So the attempt that first proves a first round's value can be a round's confirmation. Nothing unsafe follows: the proofs are still made under the value.
- **Evidence (passes on the reference):**
```rust
#[test]
fn blind11_a_first_rounds_value_first_proven_by_a_rounds_confirmation() {
    let v = round_value(&bytes(40), b"ctx");
    let (mut a, mut b) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
    store(&a); store(&b);
    let (ka, kb) = run(&mut a, &mut b, false, X, b"session S (exchange only)", [true, true, true]);
    assert!(ka.is_none() && kb.is_none() && !a.proven() && !b.proven());
    a.hold_round(bytes(5)).unwrap(); b.hold_round(bytes(5)).unwrap();
    let (ka, kb) = run(&mut a, &mut b, true, b"", b"session S (exchange only)", NONE);
    assert_eq!((ka, kb), (Some(None), Some(None)));
    assert!(a.proven() && b.proven());
}
```
- **Smallest fix:** "That attempt is a session, or a round's confirmation run inside a session the two hold, with or without the secret."

### C3 — DOC: the identifier hazard is stated backwards
- **Where:** LINK.md:342-344: "Two names mapped to one identifier would let `exclusive` count one device or owner as two."
- **What's wrong:** If two names map to one identifier, `exclusive` sees a repeated device or owner and refuses — it counts two as one, which is the safe direction. Counting one as two comes from one device or owner given two identifiers. "Assigns one-to-one" already rules out both, so only the reason given is wrong.
- **Evidence:** the `exclusive` code, cirislink.rs:869-874.
- **Smallest fix:** "One device or owner given two identifiers would let `exclusive` count it as two."

### C4 — DOC: "Under `kx` … there is one message whose output is used"
- **Where:** LINK.md:157-158; cirislink.rs:111-112.
- **What's wrong:** Read literally, this is false.
  - At one value, `kx(v,00)` takes a different x in every session attempt, and the page itself says proofs are sent whether or not they match.
  - `kx(v,01)` can take two round values. Hold r1, finish a session (the value moves to v1 and the round stays held). Run attempts at v1, whose search computes `H(kx(v1,01), r1)`. Then `void_round`, `hold_round(r2)`, and confirm r2 at v1. The Lean-section note at LINK.md:593-594 admits "an end may hold two rounds at one value".
  
  What the security argument needs is that each call's message is the secret input alone, with no other byte beside it. That holds, and PRF and DUAL cover several independent messages by a hybrid argument.
- **Evidence:** the reachable sequence above, argued from the code; no test written.
- **Smallest fix:** "Under `kx` and under `C` every message is a secret input alone, with no other byte in the call."

## The independent implementation
`link.py`, written from LINK.md only:
```python
import hmac as _h, hashlib, struct
def H(k, m): assert len(k) == 32; return _h.new(k, m, hashlib.sha256).digest()
def be8(n): return struct.pack('>Q', n)
C = b'\x06' * 32; S = b'\x08' * 32
SESSION, ROUND = 0, 1; INITIATOR, RESPONDER = 1, 2; SEARCH = 4
def step(v): return H(v, b'\x01')
def kx(v, kind): return H(v, bytes([0x03, kind]))
def mid(v, kind, x): return H(kx(v, kind), x)
def transcript(fi, fr, rest): return be8(len(fi)) + fi + be8(len(fr)) + fr + rest
def prk(m, t): return H(m, b'\x04' + t)
def mixed(v, r): return H(mid(v, ROUND, r), b'\x05')
def session_key(p): return H(p, b'\x10')
def proof(p, role): return H(p, bytes([0x11, role]))
def context(rid, later, frm, to, roads):
    t = b'ciris-link/round' + be8(rid) + bytes([1 if later else 0])
    for part in (frm, to): t += be8(len(part)) + part
    t += be8(len(roads))
    for relays, met, shaped in roads:
        t += be8(len(relays))
        for dev, own in relays: t += be8(dev) + be8(own)
        for fl in (met, shaped): t += be8(len(fl)) + bytes(1 if f else 0 for f in fl)
    return t
def round_value(joined, ctx): return H(H(C, joined), b'\x07' + ctx)
def state(flags, v, r):   # flags: proven, held, settled, strong, frozen
    body = bytes([6]) + bytes(flags) + v + (r if r is not None else b'\x00' * 32)
    return body + H(S, body)[:8]
def candidates(v, r, kind, held):   # own, 4 following, then step^a(mixed(step^b v, r)), a+b<=4
    out = [(v, False)]; w = v
    for _ in range(SEARCH): w = step(w); out.append((w, False))
    if kind == SESSION and held:
        for b in range(SEARCH + 1):
            base = v
            for _ in range(b): base = step(base)
            m = mixed(base, r)
            for a in range(SEARCH + 1 - b): out.append((m, True)); m = step(m)
    return out
```
The comparison driver parses each case and checks every field listed above. For the end-to-end part it predicts the result with `candidates()`. A match by mixing clears "held" and "settled"; after `finish`, the value is `step(val)`, settled is 1, and the round is kept unless it was mixed. It prints `compared 6400 mismatches 0 e2e same/moved/unconfirmed 18 356 26`.

The dump test I added to my copy of `cirislink.rs`, `blind11_dump`, uses a xorshift generator. Per case it writes the inputs, the outputs of step, `kx(v,0)`, `kx(v,1)`, mid, prk, mixed, the key, both proofs, the context, the round value and `save()` of a struct-built `Secret` with random flags. It then runs one session through the public calls (`answer`, `offer` then `open`, `accept`, `save`, `finish`) against a far end at a drawn offset, and writes the result, the new proof, both states and the key.

The files kept here, in `reports/link11_claims/`: `link.py`, `compare.py`, and `tests.rs`, the lines the reader added to its copy of the reference (`blind11_dump` and the C2 test). The dump and the 20,000-seed run were made once and are not kept.

---

# Part 2. State machine and Lean model

COUNTS: break 0, fault 0, overstated 0, gap 2, doc 1

**Summary.** I found no break and no fault in the link's state machine. Everything below is a gap or a documentation error, and all of it is low severity.

## What I demonstrated
- The reference's 123 tests pass on my copy.
- `lean/Link.lean` checks cleanly with core Lean: about 6 s, no `sorry`, no axiom.
- **My own random driver found no violation in 240,000 histories.** It is `m11_history`, run as test `m11_random` with `M11=20000`, in 625 s. Each seed runs 3 start modes (traded secret; first round with one value; first round with two values), each with and without "kept at once, keeping its half". The tally of how histories ended:
  - traded: 40,000 kept, at one value
  - first round, one value: 10,620 kept, 29,380 cleared at both ends
  - first round, two values: 40,000 cleared at both ends
- **How my driver differs from the reference's drivers.** Those store every change as it is made. Mine stores lazily, which is the hardest schedule condition 6 allows:
  - a change is stored only when the caller chooses;
  - a stop at any point loses everything not yet stored: the half, the moved-proof outbox and any finished-but-unused key;
  - nothing made under an unstored state leaves: a moved proof waits until stored, a key counts as used only after its store, "frozen" and "kept" go out only from a stored state, and "dropped" only after the delete.
- **What else the driver does.**
  - Offers and replies: answers any offer ever made, sometimes with the wrong kind, and opens on any reply.
  - Proofs: delivers any proof, its own, or junk.
  - Rounds and the clear: about 10% of rounds are held with different values at the two ends, `void_round` and `freeze` run at any time, and every clear message ever sent stays deliverable, repeated and reordered.
- **What it checks.**
  - After every step: an end that dropped leaves the far end unproven, both in memory and in its stored state.
  - Throughout: two ends never use different keys for one transcript.
  - At the end: no end stays frozen; both ends dropped, or both kept and a clean session confirms them at one value in both role orders.
- I reproduced the page's "54 of 20,000" for fresh bytes used twice (`LINK_REUSE_SEARCH=20000`): exactly 54.

## What I only argue (read, not run)
- **Lean against the reference, step by step.** `raccept`/`crosses` match `accept`'s 20 candidates (`a+b ≤ 4`, own value first, then plain steps, then mixed). `rsettle` matches `finish` (`settled`, and `round_clear = round.is_some()`). Clearing the mark on `answer`/`complete` matches `answer_round`/`open_round`, and `Act.offer` correctly does not clear it.
- **Where the reference is stricter, the model already covers it.** A load forcing `round_clear` false is covered by the `openA`/`openB` steps. A stop before a store is equivalent to `Act.drop`. A round confirmation that fails because the two values differ is equivalent to losses.
- **The theorem statements say what the page claims.** That covers `async_quiet_reach`, `async_never_parted`, `async_confirmed_agree` (which requires both halves open and of session kind, as the page says), `drop_is_safe`, `settled_means_followed`, `never_drops_a_proven_value`, `never_proven_after` and `clear_ends`.
- **The unstated fact the proofs rely on holds.** That fact is "proofs for at most one round at one value, held until the end leaves it". A round proof clears `round_clear`. Only a session `finish` sets it again, and that steps the value. The save gate means the state at the time of the proof was handed out, so no newer stored state at that value holds another round.
- **I could not build the timing that would break `void_round`.** I worked through the ordering in which a session completes after a round proof while the far end's round half stays open. It forces a contradiction: the far end's half for the session must begin after the near end's half has already ended.

## Findings

**G1 — GAP (low). Freezing while holding a half as bytes.**
- **Where:** LINK.md:265-267, LINK.md:296, LINK.md:430-432; code at cirislink.rs:577-581 and :734-756.
- **What is missing:** Step 1 says that from the freeze on, the end "opens no half". Nothing says it gives up a half it already holds. In memory the borrow forces this. But the page lets a caller keep a half as bytes, and its rule for that case (":430-432", "one half for a secret at a time, and none carried across a stop") does not cover freezing.
- **What follows:** Such a caller can `finish` that half after freezing. The result is a proven and frozen state, which `save` writes and `load` refuses as `Malformed`, so the next stop loses the secret. The pair's safety does not fail: the far end made the proof before hearing "frozen", and then either drops (so it was not proven) or keeps, and "kept" thaws this end.
- **Evidence:** test `m11_a_half_kept_across_freeze_finishes_into_a_state_load_refuses`, below. It uses the test-only `keep`/`again` helpers to stand in for a caller that holds a half as bytes.
- **Smallest fix:** add "and gives up any half it has open" to step 1. Optionally, have `accept` and `finish` refuse `Frozen`.

**G2 — GAP (low). Step 2's "traded at contact" case, and a trade during a first round.**
- **Where:** LINK.md:269-272, against LINK.md:261-263 and LINK.md:286-289.
- **What is wrong:** Step 2 says an end whose secret "was traded at contact ... keeps the value and says 'kept'". But a "frozen" is "answered by `answer_clear` on the secret that round made", and a traded secret was made by no round. Under that rule the end holds no secret of the round and says "dropped". So step 2's traded-secret branch is reachable only by a caller that breaks line 261.
- **What is not written:** what happens to a pending first round (its secret, its joiner or its freeze) when the two devices then meet and trade.
- **Smallest fix:** say that a trade replaces any first-round secret or joiner for that peer and records its name as dropped. Then drop "or traded at contact" from step 2, or state when it applies.

**D1 — DOC (low). A test that breaks condition 6 without saying so.**
- **Where:** cirislink.rs:1797-1813, `an_end_that_stopped_before_saving_a_mixed_round_still_catches_up`.
- **What is wrong:** `b` moves to the mixed value and sends its new proof inside `run`, then stops before storing. Condition 6 (LINK.md:448-449) asks for the store before that proof is sent. The test shows a harmless case of a violated condition, but its name and comment read as an allowed stop.
- **Smallest fix:** say in the comment that it sends before storing, against condition 6, and is safe only because the step falls within the margin.

## Test source

The G1 test, appended inside `mod tests` of my copy:
```rust
#[test]
fn m11_a_half_kept_across_freeze_finishes_into_a_state_load_refuses() {
    let v = round_value(&bytes(70), b"ctx");
    let (mut x, mut y) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
    store(&x); store(&y);
    let fy: &[u8] = b"y offers, fresh."; let fx: &[u8] = b"x answers fresh.";
    let (kx, _px) = { let (a, p) = x.answer(fy, fx, X, b"t").unwrap(); (keep(&a), p) };
    let py = { let (_a, p) = y.offer(fy).unwrap().open(fx, X, b"t").unwrap(); p };
    x.freeze().unwrap();
    let frozen_state = x.save();
    assert!(Secret::load(&frozen_state).unwrap().frozen());
    let mut ax = again(&mut x, &kx);
    assert_eq!(ax.accept(&py), Ok(None));
    assert!(ax.finish().unwrap().is_some());
    assert!(x.proven() && x.frozen());
    assert_eq!(Secret::load(&x.save()).err(), Some(Refusal::Malformed));
}
```

The full driver (`m11_history`, `m11_store`, `m11_random`, about 200 lines) found nothing. It and the G1 test are `reports/link11_machine_tests.rs`. Run with `M11=<n>`, filter `m11`, `--nocapture`.

---

# What version 13 did

| # | Finding | Version 13 |
|---|---|---|
| C1 | Against a copier, constraint 9 named the cipher alone | What holds is the session: the secrecy and authentication of its exchange, which the copier cannot break, and the integrity of its cipher, all outside the four assumptions. A copier that can also stand in the exchange is that device, and parts the pair with or without a round. Constraint 9 and the reference's head say the same. |
| C2 | "Under the caller's rules that attempt is a session" | "That attempt is a session, or a round's confirmation run inside a session the two hold, with or without the secret." |
| C3 | The identifier hazard, stated backwards | "One device or owner given two identifiers would let `exclusive` count it as two." |
| C4 | "One message whose output is used" | "Under `kx` and under `C` every message is a secret input alone, with no other byte in the call." |
| G1 | Freezing while holding a half as bytes | An end that freezes gives up any half it has open, and a half kept as bytes is carried across no freeze (`review11_a_half_kept_across_a_freeze_finishes_into_a_state_load_refuses`). No code changed: in memory the borrow already makes it so. |
| G2 | Step 2's "traded at contact", and a trade during a first round | Step 2 speaks of a proven end only: no round's "frozen" is answered on a traded secret, which no round made. Two devices that hold a first round's secret or joiner for each other and then meet drop it at both ends, as the two people's act, and trade; each records the round's name as dropped. |
| D1 | A test that broke condition 6 without saying so | Its comment says so, and why it is harmless there. |

Version 13 has not been read. Every read so far was blind and made for this page; none has come
from outside.
