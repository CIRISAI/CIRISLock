# CIRISLink version 9: eighth blind read

Two readers, each given `LINK.md`, `cirislink.rs` (version 9, kept as `history/cirislink_v9.rs`),
`lean/Link.lean` and the lock's files (version 11), and nothing else. One read the claims and
derivations. The other read the state machine and the Lean model against the reference. Each
report below is the reader's own text, with the paths of its working directory replaced by the
names of the files kept here. Line numbers refer to version 9.

- Claims and derivations: **BREAK 0, FAULT 0, OVERSTATED 1, GAP 3, DOC 3.** Its files are in
  `reports/link8_claims/`: every derivation written from the page alone (`link.py`), which
  matched the reference on 4,000 values, and a model of the secret written from the page
  (`machine.py`), which replayed 400 traces of the reference with no difference.
- State machine and model: **BREAK 0, FAULT 0, OVERSTATED 2, GAP 3, DOC 2.** Its random driver
  is `reports/link8_machine_driver.rs`, which found no failure in 160,000 histories, and its
  directed test `reports/link8_machine_tests.rs`.

Each reader found one gap with safety weight, both in what the page leaves to the layer above.
The page did not say that an end which opens a round's confirmation may not drop the round; the
reference refused it, and a copy of the reference without that one line parted a pair. And the
page did not say when a round's name is stored beside its state.

To run the claims reader's tests as it did: append the lines of `reports/link8_claims/tests.rs`
from its fourth on to `history/cirislink_v9.rs`, as `cirislink.rs`, beside
`history/cirislock_v11.rs` as `cirislock.rs`; build with `rustc --edition 2021 -O --test
cirislink.rs`; run the modules `dump`, `machine_dump` and `claims_findings`, which write
`dump.txt` and `machine.txt`; then `python3 compare.py <the folder of link.py> dump.txt` and
`python3 machine.py <the same folder> machine.txt`. For the other reader, put the lines of the
driver and of the test before the last line of the reference, build the same way, and run the
filter `blind8`. Both readers' tests pass on version 9, each showing what it names; the driver
and the directed test also pass on version 10.

Version 10 answers every item. What it did with each is at the end.

---

# Part 1. Claims and derivations

COUNTS: break 0, fault 0, overstated 1, gap 3, doc 3

I found no break and no fault. LINK.md, the reference and the Lean files agree everywhere I checked. The one finding with safety weight is G1: a rule that keeps two ends from parting is written on the page only by implication. I showed that a one-line change to the reference, which a careful reader of the page could make, parts a pair.

## What I demonstrated

- **Derivations.** I wrote a Python implementation of every derivation from LINK.md alone (below). It agrees with the reference on 4,000 values and 0 differ. The inputs were random: 300 cases each of step, kx, mid, prk, mixed, session key, both proofs, context bytes, round value, the 78 stored bytes and `load`'s verdict. Another 400 cases went through the public API for the 20-value search, covering own, moved and refused results in both kinds, and the flags after a move. The page leaves nothing to guess here except G2.
- **State machine.** I also built a model of the secret from the page's text, with flags, the drop mark, the saved rule and the clear calls. It replayed 400 random traces from the reference, about 21,900 operations, with 0 differences. Those traces mix trade and first-round starts, offers, answers, opens, accepts, finishes, hold, void, freeze, `answer_clear`, `heard_*`, save and load.
- **Crossing and collisions.** No derivation's output can stand in for another's input, and no transcript or context can be read two ways. Every message under `v`, `mid` and `prk` starts with its own tag. The kind byte separates a session's `mid` from a round's. Both the transcript and the context put an 8-byte length before every field except the last, so each can be read only one way. Every HMAC key is 32 bytes, so the zero-padding equivalence of HMAC keys never comes up.
- **Assumptions.** Each use stays within what the page states:
  - DUAL is used in the three places listed, and the 20-value search is covered by "any number of keys".
  - The related-inputs assumption describes the HMAC(C, j) block layout correctly: j lies in the second block, and the chaining value is fixed by C.
  - Collisions does give "not in each other's search means no confirmation", working down the chain.
- **Lean.** `lean/Link.lean` checks; the named theorems rest only on `propext`, `Classical.choice` and `Quot.sound`. Each theorem says what the page says of it, and `Act` matches the reference's halves.
- **Numbers.** All 102 tests pass. "54 of 20,000" is exact: `LINK_REUSE_SEARCH=20000` printed 54 parted seeds, the first three being 122, 434 and 1140.

## Findings, ranked

**G1 — GAP (medium, the only one with safety weight). LINK.md:308 and LINK.md:468.**
- **What is missing:** opening a round's confirmation must forbid dropping the round, just as answering one does. Line 468 names only answering ("An end that answers has sent a proof for the round, so it may not drop the round"). Line 164 states no drop rule. The flags table (line 289) leaves the mark out. The rule is implied only by constraint 9's "after every proof this end had made for the round". The reference does it at `cirislink.rs:620` (`self.s.round_clear = false;` in `open_round`).
- **Evidence:** I ran a variant of the reference with only that line removed, on this history:
  1. Both ends hold round R and finish a clean session.
  2. A offers R's confirmation, B answers, A opens and its proof leaves, then A gives up.
  3. A calls `void_round`.
  4. B accepts A's proof and mixes R in.

  In the variant, `void_round` succeeds and the next clean session never confirms, so the pair is parted. In the unchanged reference, `void_round` returns `Pending` and the session confirms. Test, run against both builds (both assertions pass):

```rust
pub fn history() -> (bool, Result<(), Refusal>) {
    let (mut a, mut b) = (Secret::trade(&[1; 32], &[2; 32]).unwrap(), Secret::trade(&[2; 32], &[1; 32]).unwrap());
    st(&a); st(&b);
    a.hold_round([5; 32]).unwrap(); b.hold_round([5; 32]).unwrap(); st(&a); st(&b);
    { let (mut ab, pb) = b.answer(b"fresh-a-1.......", b"fresh-b-1.......", &[0x58; 32], b"t").unwrap();
      let (mut aa, pa) = a.offer(b"fresh-a-1.......").unwrap().open(b"fresh-b-1.......", &[0x58; 32], b"t").unwrap();
      assert_eq!(aa.accept(&pb), Ok(None)); assert_eq!(ab.accept(&pa), Ok(None));
      aa.finish().unwrap(); ab.finish().unwrap(); }
    st(&a); st(&b);
    let pa;
    let (mut ab, _pb) = b.answer_round(b"fresh-a-2.......", b"fresh-b-2.......", b"t").unwrap();
    { let (_aa, p) = a.offer_round(b"fresh-a-2.......").unwrap().open_round(b"fresh-b-2.......", b"t").unwrap(); pa = p; }
    let voided = a.void_round();
    if voided.is_ok() { st(&a); }
    assert_eq!(ab.accept(&pa), Ok(None)); ab.finish().unwrap(); st(&b);
    let (mut ab, pb) = b.answer(b"fresh-a-3.......", b"fresh-b-3.......", &[0x58; 32], b"t").unwrap();
    let (mut aa, mut pa) = a.offer(b"fresh-a-3.......").unwrap().open(b"fresh-b-3.......", &[0x58; 32], b"t").unwrap();
    if let Ok(Some(p)) = aa.accept(&pb) { pa = p; }
    let mut pb2 = None; if let Ok(Some(p)) = ab.accept(&pa) { pb2 = Some(p); }
    if let Some(p) = pb2 { let _ = aa.accept(&p); }
    (aa.confirmed() && ab.confirmed(), voided)
}
// variant (open keeps the mark): voided.is_ok() && !confirmed.  reference: voided == Err(Pending) && confirmed.
```

- **Smallest fix:** in row 164 (or the flags row), state the mark's full rule. It is set when a session finishes while a round is held. It is cleared by `answer_round`, by `open_round`, by `hold_round` and by `load`.

**O1 — OVERSTATED (low). Constraint 5, LINK.md:304, and challenge 2.**
- **What it overstates:** constraint 5 says "one attempt with nothing lost gives both ends one key and one value". The bounded attacker can lose nothing and still add four different junk proofs, which closes the attempt. The reference does exactly that (`an_attempt_closes_after_too_many_bad_proofs_and_the_secret_stays`), and LINK.md:456 says so; the Lean model counts it as a loss. So the claim, as worded, is stronger than the page itself allows.
- **Smallest fix:** "with nothing lost and nothing added".

**G2 — GAP (low). LINK.md:210 "sorts first, byte by byte"; `cirislink.rs:760` uses Rust slice `<`.**
- **What is missing:** the page does not say where a name that is a proper prefix of the other sorts. In the reference it sorts first. My test `a_prefix_name_sorts_first_in_the_reference` checks this: from `"ab"`, to `"abc"` takes even names only, and `"b"` sorts after `"ab"`. An implementer who orders by length first would disagree with the reference.
- **Consequence:** `Malformed` refusals, and two devices that both think they sort first. That costs liveness only.
- **Smallest fix:** "lexicographic on bytes, a proper prefix first".

**G3 — GAP (low). LINK.md:156 and LINK.md:353, "an end answers a given offer's fresh bytes once".**
- **What is missing:** the page does not say how long an end must remember the offers it answered. Taken literally, it means remembering forever.
- **Why it matters little:** the Lean `Act.answer` (`Link.lean:917`) lets an end answer any id any number of times, and the async theorems still hold. So the rule matters only for the four-proof close, and only while the initiator's half could still be open.
- **Smallest fix:** keep the bytes for the caller's attempt time (condition 7), and say that forgetting them costs liveness, not safety.

**D1 — DOC.** Constraint 6 (LINK.md:305) lists "ASSUMED: PRF, one-way", but the page rests on four named assumptions and "one-way" is not one of them. It follows from PRF. Fix: "PRF (step is one-way under it)".

**D2 — DOC.** LINK.md:219 says "dropped" comes only from an end holding neither a secret nor a joiner. LINK.md:230–231 says an end "answers dropped and gives up its joiner if it has one". Fix: "gives up its joiner, then answers dropped".

**D3 — DOC.** Several claims cite evidence outside the reference and the given set:
- `reports/link5_claims_tests.rs::r5_unique_but_predictable_fresh_bytes_part_the_pair`, which is not in `cirislink.rs`;
- `reports/LINK_REPORT_*`;
- the Lean package file.

So condition 5's first bullet cannot be checked from the reference. Fix: bring the r5 test into `cirislink.rs`.

## Independent implementation (Python, from LINK.md alone)

```python
import hmac as _h, hashlib, struct
def H(k, m): assert len(k) == 32; return _h.new(k, m, hashlib.sha256).digest()
C = bytes([6]) * 32; S = bytes([8]) * 32; SESSION, ROUND = 0, 1; INIT, RESP = 1, 2; SEARCH = 4
def step(v): return H(v, b'\x01')
def kx(v, kind): return H(v, bytes([0x03, kind]))
def mid(v, kind, x): return H(kx(v, kind), x)
def u64(n): return struct.pack('>Q', n)
def transcript(fi, fr, rest): return u64(len(fi)) + fi + u64(len(fr)) + fr + rest
def prk(m, t): return H(m, b'\x04' + t)
def mixed(v, r): return H(mid(v, ROUND, r), b'\x05')
def session_key(p): return H(p, b'\x10')
def proof(p, role): return H(p, bytes([0x11, role]))
def context(rid, later, frm, to, roads):
    c = b'ciris-link/round' + u64(rid) + bytes([1 if later else 0])
    c += u64(len(frm)) + frm + u64(len(to)) + to + u64(len(roads))
    for relays, met, shaped in roads:
        c += u64(len(relays))
        for d, o in relays: c += u64(d) + u64(o)
        c += u64(len(met)) + bytes(1 if m else 0 for m in met)
        c += u64(len(shaped)) + bytes(1 if s else 0 for s in shaped)
    return c
def round_value(joined, ctx): return H(H(C, joined), b'\x07' + ctx)
def state(proven, held, settled, strong, frozen, value, rnd):
    body = bytes([6, proven, held, settled, strong, frozen]) + value + (rnd if held else bytes(32))
    return body + H(S, body)[:8]
def load(b):
    if len(b) != 78 or H(S, b[:70])[:8] != b[70:]: return 'Damaged'
    if b[0] != 6 or any(f > 1 for f in b[1:6]) or (b[2] == 1 and b[3] == 0): return 'Malformed'
    if b[5] == 1 and (b[1] == 1 or b[4] == 1): return 'Malformed'
    if b[6:38] == bytes(32) or (b[2] == 1) == (b[38:70] == bytes(32)): return 'Malformed'
    return 'ok'
def search(v, r_held, kind, x, t, theirs, role_far):
    cands = [(v, False)]; w = v
    for _ in range(SEARCH): w = step(w); cands.append((w, False))
    if kind == SESSION and r_held is not None:
        for b in range(SEARCH + 1):
            base = v
            for _ in range(b): base = step(base)
            m = mixed(base, r_held)
            for a in range(SEARCH + 1 - b): cands.append((m, True)); m = step(m)
    for i, (c, by) in enumerate(cands):
        if proof(prk(mid(c, kind, x), t), role_far) == theirs:
            return ('own',) if i == 0 else ('moved', c, by)
    return ('no',)
```

The files kept here, in `reports/link8_claims/`: `link.py` is the implementation above; `compare.py` is the derivation comparison; `machine.py` is the state-machine replay; `tests.rs` is the three test modules added to the reader's copy of the reference (`dump`, `machine_dump` and `claims_findings`). The two traces the reference produced and the G1 pair, a copy of the reference with one line removed beside one unchanged, were made once and are not kept.

The given directory was not modified.

---

# Part 2. State machine and Lean model

COUNTS: break 0, fault 0, overstated 2, gap 3, doc 2

I found no break and no fault. Directed reasoning over every part of the machine, and a new random driver that combines things the reference's own drivers run separately, turned up no history that parts two honest ends, leaves two keys for one transcript, drops a value the far end proved, or leaves an end frozen. What I found is wording and missing implementer rules.

## What I demonstrated

- **Baseline.** `rustc --edition 2021 -O --test cirislink.rs` passes all 102 tests (49 of the link's). `lean lean/Link.lean` checks clean in about 8 s.
- **New driver, `m_history`** (`reports/link8_machine_driver.rs`, built into a copy of the reference). It combines in one history:
  - the staggered network: delayed, reordered, repeated and reflected offers, replies and proofs;
  - first-round values from `from_round`, the same at both ends or altered;
  - later rounds, sometimes altered at one end, held, voided and confirmed;
  - the whole clear: freeze and repeated "frozen", `answer_clear` with `Unsaved` (store, or stop instead), `heard_kept`, `heard_dropped`, late and repeated messages, and the "MAY say kept, keeping its half" rule from a stored state that is proven;
  - lazy stores, within what condition 6 allows: a moved proof is held back until stored, a finish is stored late (its key is recorded only once stored), and hold, void and thaw are stored late;
  - stops that lose whatever was not stored.

  After every step it checks that no end has dropped while the far end is proven, in memory or in storage. At the end, both ends stop, the clear runs to completion, and a clean session must then confirm both at one value from both role orders.
- **Result.** 160,000 histories (40,000 seeds × {same, altered first value} × {eager, lazy}, 300 steps each). They contained 290,268 finished sessions, 13,035 rounds mixed in, and 76,261 moves by `accept` (50,323 of them in sessions after which no round was held, which includes crossing to a mixed value). There were 0 failures; 83,134 histories ended with both ends dropping the value. A second run with frequent freezes (8,000 histories): 0 failures.

## What I argued (not demonstrated)

- **Comparing the Lean model with the reference:**
  - `raccept`/`crosses` match `accept`'s 4 forward values plus 15 mixed values (`a + b ≤ 4`).
  - `rsettle` matches `finish`, including how `round_clear` is set.
  - `Act.answer` and `Act.complete` clearing `clear` match `answer_round` and `open_round`.
  - `drop` keeps a moved position, as the reference does.

  I found no step the reference takes that the model lacks.
- **The clear model** (`Step.take` only while not frozen and not dropped) is a superset of the reference, because `freeze` takes `&mut self`, so no half can be open. The invariant's clause `dropped x → frozen(!x) ∨ dropped(!x)`, together with "thaw only on kept", is what carries the proof.

## Findings, ranked

**G1 — GAP, medium.**
- **Where:** LINK.md:213-216 ("The layer above keeps durably, beside every secret a first round made … the name of that round") and LINK.md:217-219; cirislink.rs:143-147.
- **What is wrong:** The round's name is outside the 78 stored bytes (LINK.md:166). Nothing says when it must be made durable relative to the state. Condition 6 (LINK.md:377-384) lists when the state is stored and never mentions the name. A layer that stores the state, then the name, and stops in between holds a secret it cannot name. The page's own rule then has it answer "frozen" with "dropped" (LINK.md:230-231: "An end that holds nothing of the round answers dropped"). That rebuilds exactly the review-7 parting: a proven end, and a far end that dropped.
- **Evidence:** this test, which passes against the reference (the layer logic is mine, following the page):
  ```rust
  #[test]
  fn blind8_a_name_stored_after_the_state_lets_the_clear_drop_a_proven_value() {
      let v = round_value(&[0x44u8; 32], b"ctx-of-round-8");
      let mut y = Secret::from_round(v).unwrap(); store(&y);
      let y_names: Vec<u64> = vec![]; // stop came after the state, before the name
      let mut x = Secret::from_round(v).unwrap(); store(&x);
      let (ky, kx) = run(&mut y, &mut x, false, X, b"s1", [false, true, true]);
      assert!(ky.is_some() && kx.is_none() && y.proven() && !x.proven());
      x.freeze().unwrap(); store(&x);
      assert!(!y_names.contains(&8));
      let said = Said::Dropped; // page rule: holds nothing of the round
      assert_eq!(said, Said::Dropped);
      assert!(x.heard_dropped().is_none());
      assert!(y.proven());
  }
  ```
- **Smallest fix:** Say that the name is stored in the same atomic write as the state made by `from_round`, and before anything made under it leaves. Better, put the name into the stored state.

**O1 — OVERSTATED, low-medium.**
- **Where:** LINK.md:517-519 and lean/Link.lean:57-60 ("So the model has every history the reference has, and more").
- **What is wrong:** Having more histories is not what carries `never_parted_with_rounds` over to the reference. The model names a value only by where rounds were mixed in, never by which round. So the carry-over also needs two things:
  - two ends at one model position hold one value in the reference;
  - in shape 2 of `J`, the round the behind end holds is the one the other end mixed, or else `crosses` succeeds where the reference's mixed search finds nothing.

  Both hold, but only by a lemma that is not stated anywhere: an end cannot change the round it holds at one value. `void_round` needs `round_clear`, `round_clear` is set only by a session's `finish`, and that steps the value. Older states are never loaded. I checked this by hand and found no counterexample, and the driver found none.
- **Smallest fix:** State that lemma and the mapping from reference values to `Pos`, or say that the carry-over rests on it.

**O2 — OVERSTATED, low.**
- **Where:** LINK.md:308 ("with halves that open at different times (`async_quiet_reach`, which carries those three over)").
- **What is wrong:** `async_quiet_reach` gives `RReach` only when both halves are `none`. So `drop_is_safe` and `settled_means_followed` are carried over only to quiet states. `Act.void` and `Act.hold` need only the acting end's half to be `none`, so a void can happen while the far end has a round half open. That case is safe (the invariant gives `J` at the next quiet state), but no theorem covers the moment of the void.
- **Smallest fix:** Write "at every state where neither end has a half open", or state an async `drop_is_safe` from `AInv`.

**G2 — GAP, low.**
- **Where:** LINK.md:239-244.
- **What is wrong:** The page forbids making a first round while holding a secret for the peer. It never forbids taking (joining) one; only the simultaneous-split paragraph implies it. An end that joins while holding a proven secret would hold two secrets for one peer, or replace a proven one by itself alone. Condition 3 forbids the latter, but nothing tells the implementer.
- **Smallest fix:** "A device takes no first round's value from a peer while it holds a secret for it."

**G3 — GAP, low (liveness only).**
- **Where:** cirislink.rs:115-118 and LINK.md:353-358 ("an end answers a given offer's fresh bytes once").
- **What is wrong:** Nothing says this record must survive a stop. After a reload, a repeated offer is answered again. I argued this is only the liveness cost already described (proofs from other attempts close an attempt): the initiator opens once, so no second confirming pair exists.
- **Smallest fix:** Say whether the record is durable, or say that a stop reopens this cost.

**D1 — DOC.**
- **Where:** lean/Link.lean:2109-2113.
- **What is wrong:** The docstring says the far end "is never proven in any state reachable from there". The statement is for one `Step`. The stronger form follows from `never_drops_a_proven_value` with `dropped_stays`, but it is not what is stated. LINK.md:526-527 words it correctly.

**D2 — DOC.**
- **Where:** LINK.md:230-231 ("An end that holds nothing of the round answers dropped and gives up its joiner if it has one") against LINK.md:219 ("dropped is said only by an end that holds neither a secret nor a joiner").
- **What is wrong:** An end with a joiner does not hold nothing of the round. The intended order is: give up the joiner, then say "dropped".
- **Smallest fix:** Write "an end that holds no secret of the round gives up its joiner, if it has one, and answers dropped".

## Files

- Driver: `reports/link8_machine_driver.rs` (run with `M_N=<seeds> M_FRZ=<k>`, filter `blind8`, `--nocapture`).
- G1 test: `reports/link8_machine_tests.rs`.
- The given directory was not modified.

---

# What version 10 did

Claims and derivations:

| # | Finding | Version 10 |
|---|---|---|
| G1 | The page did not say that opening a round's confirmation forbids dropping the round | The mark that lets a round be dropped is stated in full where `void_round` is described: set when a session finishes while a round is held, and cleared by `hold_round`, by `answer_round`, by `offer.open_round` and by `load`. "An end that answers, or that opens its own offer on a reply, has sent a proof for the round." The reader's history is `review8_an_end_that_opened_a_rounds_confirmation_may_not_drop_the_round`; a copy of the reference without the line fails it. |
| O1 | "One attempt with nothing lost gives both ends one key" | "With nothing lost and nothing added", in constraint 5 and in the second challenge. |
| G2 | Where a name that starts another sorts | One name sorts before another by its bytes, compared from the first, and a name that is the start of a longer one sorts first (`review8_a_name_that_starts_another_sorts_first`). |
| G3 | How long an end remembers the offers it answered | For as long as an attempt may last (condition 7), and it need not store them. After that time, or after a stop, a repeated offer is answered again, at the cost the same bullet names and no other. |
| D1 | "ASSUMED: PRF, one-way" | "PRF (under it `step` is one-way)". |
| D2 | "Holds nothing of the round" against "gives up its joiner" | An end that holds no secret of the round gives up its joiner, if it has one, and then answers "dropped". |
| D3 | Condition 5 cited a test outside the reference | The test is in the reference: `review8_fresh_bytes_that_can_be_guessed_part_the_pair`. |

State machine and model:

| # | Finding | Version 10 |
|---|---|---|
| G1 | Nothing said when a round's name is stored beside its state | The layer above stores a round's name in one write with the state `from_round` made, before anything made under that state is sent: no secret a first round made is stored without its round's name. A dropped round's name is stored in the write that deletes the state, before "dropped" leaves. Condition 6 names it. `review8_a_rounds_name_is_stored_in_one_write_with_its_state`. The stored state stays 78 bytes: the name is the layer's, beside it. |
| O1 | "The model has every history the reference has" is not what carries the proofs over | The page and the Lean file state the fact the carry-over rests on: at one value an end holds at most one round, because `void_round` needs the mark that only a finished session sets, a finished session steps the value, and no older state is loaded. |
| O2 | `async_quiet_reach` carries the three theorems over only to states with no half open | "At every state where neither end has a half open"; a round dropped while the far end has a half open is covered from the next such state, and by no theorem at the moment of the drop. |
| G2 | Nothing forbade taking a first round while holding a secret | A device makes no new first round with a peer while it holds a secret for it, and takes none from that peer. A secret that is proven, or was traded at contact, is not cleared, so such an end joins no first round from that peer. |
| G3 | Whether the record of answered offers survives a stop | As G3 of the other part. |
| D1 | The Lean docstring of `never_proven_after` said more than the statement | "Not proven after the next step"; with `dropped_stays` and `never_drops_a_proven_value` the same holds in every state reachable from there, which is not stated as a theorem. |
| D2 | The order of giving up a joiner and saying "dropped" | As D2 of the other part. |

Version 10 also says what a secret traded at contact asks from the trade on (condition 3): no
session with that device without it, proven or not, and one session run before the two devices
part.

Version 10 has not been read. Every read so far was blind and made for this page; none has come
from outside.
