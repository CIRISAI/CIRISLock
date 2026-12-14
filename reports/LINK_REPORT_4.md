# CIRISLink version 4: fourth blind read

Two readers, each given `LINK.md`, `cirislink.rs` (version 4, kept as `history/cirislink_v4.rs`),
`lean/Link.lean` and the lock's files, and nothing else. One read the claims and derivations.
The other read the state machine and the Lean model against the reference. Each report below
is the reader's own text. Line numbers refer to version 4.

- Claims and derivations: **BREAK 0, FAULT 0, OVERSTATED 3, GAP 3, DOC 6.** Its tests are
  `reports/link4_claims_tests.rs` (a module appended to the reference; all passed, each showing
  the weakness it names). `reports/link4_claims_check.py` rebuilds 17 outputs of a real history
  from the page's derivations with an independent implementation, from values written out by
  `reports/link4_claims_vectors.py`.
- State machine and model: **BREAK 1, FAULT 0, OVERSTATED 2, GAP 1, DOC 1.** Two honest ends
  that kept every condition on the page were parted for good, with nothing lost and two
  replies delayed. Its two reproductions are `reports/link4_machine_break1.rs` and
  `reports/link4_machine_break2.rs`; its random adversary is `reports/link4_machine_fuzz.rs`,
  with `reports/link4_machine_fuzz_fix.rs` and `reports/link4_machine_fuzz_fix2.rs` for the
  staggered runs with and without the rule it proposed, `reports/link4_machine_fuzz2.rs` for
  repeated frames, and `reports/link4_machine_panics.rs` for hostile inputs.

To run a reader's Rust file as the reader did: put `history/cirislink_v4.rs` with the file
appended in one directory as `cirislink.rs`, beside `history/cirislock_v7.rs` as `cirislock.rs`,
and build it with `rustc --edition 2021 -O --test cirislink.rs`. The two reproductions pass on
version 4: a passing test there is two honest ends parted.

Version 5 answers every item. What it did with each is at the end.

---

# Part 1. Claims and derivations

## OVERSTATED

**O1. "Two assumptions" at the head of both files, while the page itself names four.**
- LINK.md:5–6: "Everything it derives rests on HMAC-SHA256, under two stated assumptions."
- cirislink.rs:19–20: "rests on HMAC-SHA256 and on nothing else, under two assumptions."
- But constraints 8, 9 (second sentence) and 10 also rest on "Collisions" and "Related inputs" (LINK.md:59–72, 135–137).
- Related inputs is a new related-key assumption on SHACAL-2 with XOR differences. It is not implied by PRF or DUAL, and the page says so itself (LINK.md:66).
- The .rs header never mentions the third or fourth assumption.
- The cited paper (Theorem 11, Table 1) proves DUAL's case from three assumptions on the compression function: it is a PRF, it is collision resistant, and it is a related-key PRF for a padding-overwrite derivation. So DUAL is itself reduced to a related-key assumption, just a different one.
- Fix: "under four stated assumptions: two on HMAC, two on SHA-256's compression function". Say the same in the .rs header.

**O2. The state's check is said to separate damage from a copy, but the most common storage failure passes it.**
- LINK.md:147: "A state that storage damaged is refused when loaded and is a lost state, not that sign."
- LINK.md:96: "no claim rests on it". Yet condition 2 rests a diagnosis on it: a pair that cannot confirm and "lost no state" should conclude there is a copy.
- A lost last write, where storage keeps the previous intact file, passes the check. The state holds no counter, so there is nothing for it to fail on.
- If the lost write was the `hold_round` save (or anything after it) and the far end then mixed the round, the pair is parted for good. Both devices then see exactly "the sign of a copy" with no damage reported.
- Test `blind4_a_rolled_back_state_passes_the_check_and_parts_the_pair`: the old state loads with no `Damaged`, and six clean sessions afterwards confirm nothing.
- Fix: say the check catches bit damage and torn writes only, not rollback; drop "no claim rests on it" or weaken condition 2's diagnosis. Better: add a change counter to the state that each end reports in its frames. That would let a rolled-back end be told apart from a copy.

**O3. "A round heals against a copier that only holds the one secret" (LINK.md:222).**
- Such a copier holds `v` and nothing else. If it is also on any one road, it can alter that road's share every round. LINK.md:216 says such a party "can void a later round", so every round is void and nothing heals.
- So healing needs that copier to be on no road, or on a road but leaving the share alone.
- Fix: "...that only holds the one secret and is on none of the round's roads".

## GAP

**G1. Nothing requires the 32 bytes a round joins to be uniform and fresh.**
- DUAL needs the message under `C` to be "uniform, secret" (LINK.md:50). Constraint 7's condition covers only the random strings, not the joined value.
- `round_split` accepts any `joined` (cirislink.rs:508), and the shipped tests use the fixed `bytes(40)`.
- With a predictable `joined`, someone holding no share at all computes the first-round secret. Test `blind4_joined_is_never_required_random_and_a_predictable_one_is_open`.
- Fix: add to "What must be true": "the 32 bytes a round joins are uniform, made fresh for that round, and reach no one but by the split." Say the same in the `round_split` doc.

**G2. The page cannot be implemented to interoperate.** The derivation block leaves out:
- the byte values of `kind` (0 for a session, 1 for a round) and `role` (1, 2);
- that "10" and "11" are 0x10 and 0x11;
- the whole layout of `round_context`: the label `ciris-link/4/round`, big-endian u64 lengths, device then owner as big-endian u64, flags as 0/1 bytes;
- the stored-state layout (version byte 4, the order of the three flags, then `v`, then `r`);
- that "H(S, state)" covers only the first 68 bytes.

I recomputed everything from the code's encoding (see what held). The page alone would not get there. Fix: give a byte-layout table.

**G3. "a D the attacker chose before it saw anything" (LINK.md:63–64) is not enforced.**
- The splitter holds its value at once, and nothing stops it from opening a round's confirmation, or a first session, before the joiner has every share.
- An attacker on one road can then see proofs under `j` before it alters its share. With a copier for a later round, that is a 256-bit function of `j` it can compute against.
- So the related-inputs assumption is used adaptively, which the page does not state.
- Fix: either state the assumption for a difference chosen after seeing proofs under `j`, or add the condition "no end confirms a round before both have joined" (the joiner reports that it has joined).

## DOC

**D1. Wrong description of ratcheting messengers.** LINK.md:293–295 says "finding the peer's key by trial and sending nothing that names it is how a skipped-message window is handled in ratcheting messengers". The Double Ratchet sends the message number and the previous chain length in every header; only header keys are found by trial. The real precedent for a look-ahead window with no counter sent is HOTP's look-ahead resynchronisation (RFC 4226 §7.4).

**D2. Closest prior art missing.** The paragraph omits Boyd, Davies, de Kock, Gellert, Jager and Millerjord, "Symmetric Key Exchange with Full Forward Security and Robust Synchronization" (ASIACRYPT 2021, ePrint 2021/702). It is a symmetric-key exchange that steps its key forward and formally defines resynchronisation of out-of-step ends ("synchronization robustness"), which is constraint 5.

**D3. Two "value at each end" / "voids" claims that the code does not always meet.**
- LINK.md:212 says a first round that never confirms "leaves a value at each end".
- Whoever is on one road can send two different shares for its own place. The joiner is then poisoned, the joining end holds nothing, and only the splitter holds a value it may not drop. Test `blind4_one_road_poisons_the_joiner_and_only_the_splitter_holds_a_value`.
- In the same way, cirislink.rs:515 ("A second, different share for a road voids the round whichever came first") holds only before `take`. After `take`, `add` returns `Conflict`, but the value has already been taken.

**D4. "Confirmed" where the code requires "finished confirmed".**
- LINK.md:110 and LINK.md:136, and `Refusal::Pending` / `Refusal::Unsettled` (cirislink.rs:247–255), say "a session has confirmed".
- The code sets `round_clear` and `settled` only in `finish`. An attempt that confirms and is then dropped clears nothing.
- Constraint 9 (LINK.md:136) already says "finished confirmed"; the other places should match.

**D5. Wiping in the .rs header (cirislink.rs:90).** "It wipes every buffer of its own that held secret material" is broader than LINK.md:133 ("the buffers it allocates"), which holds. Named stack locals holding secrets are never wiped, while others nearby are:
- the candidate `p` in both loops of `accept` (lines 437, 449);
- the `hit` tuple;
- `r` in `open_round` (line 340) and `finish` (line 480);
- `key` and `next` in `finish`.

Fix: match the page's wording.

**D6. Minor packaging.**
- The lakefile requires Mathlib, while Link.lean "needs only Lean's core". It does compile alone with `lean Link.lean`; only Lock.lean needs Mathlib.
- The test cited for the split (`any_two_of_three_shares_say_nothing_of_the_value`) re-implements XOR inline rather than going through `round_split`. Constraint 7 does not claim it, so this is informational.

## WHAT HELD

**SHA-256 and HMAC.** The file's implementations agree with Python hashlib/hmac on:
- 1,106 message lengths (0–1099, 4095–4097, 65535–65536, 100003);
- 402 HMAC cases with random 32-byte keys and messages of 0–399, 1000 and 5000 bytes.

Test `blind4_sha256_and_hmac_agree_with_python_on_many_lengths`.

**The derivation block, byte for byte.** reports/link4_claims_check.py recomputes 17 outputs of a real history from LINK.md's block alone, and all match. The history, made through the public calls only, covers:
- the state after `trade`;
- proofs and key of a session;
- a later round's context and value;
- the held states at both ends;
- the round's confirmation proofs and the mixed state;
- a session on the new chain;
- a first round taken through `RoundJoin`, including the state check.

In every call, key versus message is as stated. The secret input stands alone under `kx` and under `C`, and messages under `v`, `mid` and `prk` begin with distinct bytes. I found no crossing of two derivations (challenge 4).

**Counts and sizes.**
- 20 candidates per proof: 1 + 4 + 15, and the 15 are the pairs (before, after) with before + after ≤ 4, matching the Lean `crosses`.
- Attempts close after the fourth refused proof.
- STATE 76 = 4 + 32 + 32 + 8, built with no reallocation.
- 29 tests, and every test named on the page exists and tests what is said.

**Lean.** `lean Link.lean` succeeds in 1.9 s with no sorry. Every theorem named exists with the statement the page gives.

**Citations.**
- BBGS 2023: I read the full version. DUAL as stated is their feasible case with HMAC keys of one length, 256 ≤ 512 bits (Theorem 11). It is standard-model, with assumptions only on the compression function. The paper covers no XOR related messages, as the page says.
- The SHA-256 description is accurate: the inner block is `j` plus padding, used as the SHACAL-2 key on the known chaining value from `C` XOR ipad, with the feed-forward.
- Lu, Kim, Keller and Dunkelman (ISC 2006, 42 rounds, about 2^488 time) and Lu and Kim (IEICE 2008, 44 rounds) exist as cited.
- RFC 9867 exists (November 2025, PPKs in IKE_INTERMEDIATE and CREATE_CHILD_SA). RFC 8784, HKDF-Extract (RFC 5869), Bellare–Yee 2003 and Dolev–Dwork–Waarts–Yung 1993 are accurate.

**`round_context` and `exclusive`.**
- `round_context` separated 100,000 pairs of reports one edit apart, plus a test that the from/to split cannot shift.
- `exclusive` agrees with its definition on all 761,852 reports of 2–3 roads, up to 2 relays each, ids from {0,1,2}. Challenge 6 holds.

**No panic (challenge 7)** on 200k-scale random inputs to `load` (all lengths), `accept` and `finish`, `RoundJoin::add` (n up to 65535, wrong road, wrong length or count), `round_context` and `exclusive`.

**Stated limits I confirmed true.**
- Transcript reuse confirms an end on its own proof from the other role (`blind4_stated_limit_transcript_reuse_confirms_on_own_proof`).
- Every single-bit flip and every torn mix is refused as `Damaged`.

**Assumptions that are enough for what the code does.** One case falls outside the DUAL game: in a round's own confirmation, `r` is a message under keys that depend on `r`. Those outputs are only compared and never counted (`held` is false), so nothing is revealed.

## UNSURE

- Whether newer work on SHA-256's compression function (semi-free-start collisions to 39 steps, 2024) bears on the related-inputs search. Those results let the attacker choose the chaining value, which here is fixed, so I think it does not. The page's literature search could still say it was looked at.
- TLS 1.3 resumption "steps": RFC 8446 derives the new PSK from the handshake, including the key exchange, not by a one-way step of the old PSK alone, and does not require old tickets to be erased. It is loosely true; I did not count it.
- Lock.lean was not compiled here (it needs Mathlib). The lock reviewer covers it.

Sources:
- [BBGS ePrint 2023/861](https://eprint.iacr.org/2023/861) (full version read via [par.nsf.gov copy](https://par.nsf.gov/servlets/purl/10493803))
- [RFC 9867](https://www.rfc-editor.org/rfc/rfc9867.html), [RFC 8784](https://rfc-editor.org/rfc/rfc8784)
- [Lu, Kim, Keller, Dunkelman, ISC 2006](https://u.math.biu.ac.il/~nkeller/article-795.pdf), [SHACAL overview](https://en.wikipedia.org/wiki/SHACAL)
- [Boyd et al., ePrint 2021/702](https://eprint.iacr.org/2021/702)

---

# Part 2. State machine and Lean model

B1. BREAK: two honest ends that meet every stated condition are parted for good. Two delayed replies are enough; no message has to be lost.

Claims broken:
- LINK.md:136, constraint 9: "A later round is mixed in by both ends or, in the end, by neither."
- LINK.md:132, constraint 5: "Lost messages never part two ends for good."
- LINK.md:248–256, challenges 2 and 5: "a round's value that enters a secret at one end while the other can never follow".

Mechanism. On the page's wire (LINK.md:117–120), a responder's proof is made when it opens, before the initiator has opened. The initiator opens its own half whenever the reply arrives. Meanwhile the responder may have dropped its half and finished another attempt. So a proof made under value v can be accepted, and mixed in, after its maker has stepped past v. The end that did not mix only crosses forward: `accept` tries `mixed(step^k(own value), r)` for k from 0 to 4, never a mix at a value behind its own. The two ends are then on different chains for good.

Form 1 (`blind4_break::stale_round_proof_parts_two_ends`, reports/link4_machine_break1.rs), one lost proof:
1. A and B are proven, both at v, both hold r, all saved.
2. A sends nA for a round's confirmation. B runs `open_round(Responder, "nA|nB")` and replies with proof Q. The reply is delayed and B's attempt times out.
3. A session runs. B's proof is lost, A's reaches B. B confirms, finishes at v1 and saves; `round_clear` is now true.
4. The delayed reply reaches A. A runs `open_round(Initiator, "nA|nB")` with its own fresh nA, then `accept(Q)` gives `Ok(None)` and `finish` mixes at v.
5. Result: A is at `mixed(v,r)` and holds no round. B is at v1 and holds r. Six clean sessions with roles alternating all fail at both ends. `open_round` at A gives `NoRound`. B may `void_round` (Ok); still parted.

Form 2 (`blind4_break2::two_delayed_replies_part_two_ends`, reports/link4_machine_break2.rs), nothing lost:
1. Session T1: y sends nY1, x replies (nX1, P) and the reply is delayed; x times out.
2. Round T0: x sends nX0, y replies (nY0, Q) and the reply is delayed; y times out.
3. x gets Q, opens T0 and mixes at v.
4. y gets P, opens T1, confirms on its own value, finishes and steps to v1 still holding r.
5. Parted, as in form 1.

The random asynchronous adversary finds the same class unprompted: 2/4000 and 8/30000 histories (seed 213813 shows form 2).

Consequence: by condition 2 (LINK.md:146), two honest devices that lost no state would read this as "the sign of a copy".

Smallest fix: on the wire, no end sends its proof for an attempt until it has received a message the far end sent after opening its half, and only while its own half is still open. Concretely, the responder's reply carries its fresh bytes and no proof; the initiator opens and sends its proof first; the responder then sends its proof (and a new one if it moved). Every proof that reaches an attempt is then made while both halves are open. Neither end can move in that window (borrow), so no stale proof is ever usable. Checked: the same staggered adversary with this rule gave 0/30000 failing histories; without it, 8/30000. Sessions alone are not hurt by stale halves: 0/8000 staggered, sessions only. My argument: a stale proof under p is accepted only if the receiver is at or below p, which keeps the two ends Near. Rounds are hurt because crossing is forward-only.

O1. OVERSTATED: the proof of the round rule is read as covering the reference's histories.
- LINK.md:136 says the first sentence is "PROVED for any history of any number of rounds". LINK.md:132 says "PROVED for any number of sessions … and with rounds".
- Link.lean:17–19 says "`Run` lets the network give either end any of the far end's proofs, any number of times, in any order".
- In the model, both halves of every attempt start from one joint `RReach` state (`RRun s a0 b0` with a0 and b0 taken together). In the reference, each end's half opens at its own time, and the far end may have finished other attempts in between. B1 lives in exactly that difference.
- Neither "WHAT IS NOT MODELLED" (Link.lean:30–43) nor "What the Lean model leaves out" (LINK.md:265–281) names it.
- `drop_is_safe`'s doc, "dropped only when the far end cannot have mixed it", is proved only as "is on the same chain now". In B1, B is clear and on A's chain, yet A can still mix later.
- Fix: list it. Then either model each half's start state separately, or prove the theorems under the B1 wire rule.

O2. OVERSTATED: the reasoning behind `round_clear` is false.
- cirislink.rs:360–361 (`void_round`): "After such a session every earlier proof is dead, because the secret has moved." It moved at this end only.
- cirislink.rs:493–494 (`finish`): "the far end had not mixed it, and cannot now without a new proof from this end." It can, with an old proof, while it still sits at the old value.
- The same premise is at LINK.md:136 ("How it is met"), cirislink.rs:247–249 and LINK.md:233–235 ("may not drop the round until a session has confirmed again").
- Fix: B1's wire rule, then restate these lines.

G1. GAP: an end's half of an attempt has no stated lifetime before it opens.
- Condition 7 (LINK.md:184) covers only attempts that are open.
- Nothing bounds how long a sent nonce (a round request, or a session request) stays usable, or orders opening a half against the end's other attempts. A caller following the page can open a half arbitrarily late.
- Fix: B1's rule, or state that a nonce is void once its sender opens any other attempt with that device.

D1. DOC: `proven` and confirmation.
- LINK.md:109 says it "is a secret only after one session has confirmed under it".
- The reference sets `proven` only in `finish`. An end that matched, and so moved, in `accept` and then dropped the attempt stays unproven. Shown by `blind4_panics::unproven_unsettled_is_reachable`, which saves (proven 0, held 0, settled 0).
- This is harmless, but the page should say "confirmed and finished".

WHAT HELD
- The reference's own tests: 62 pass (29 link + 33 lock; "29 tests" is right).
- Random adversary, reports/link4_machine_fuzz.rs, 300 steps per history. Moves: open, round open, accept, finish, drop, hold (rounds taken independently, so the ends may hold different rounds), void, crash with reload of the last stored state, replay of every earlier proof including the end's own, random bytes. Checks after every step: a refused proof leaves value and round unchanged; two ends that confirmed one attempt hold one value; finished keys match. At random points, one clean session from copies of both stored states, each end as initiator.
  - Atomic attempts (both halves opened together), compliant: 0/4000 with void, 0/2000 without.
  - Condition 6 broken by sending a moved proof before storing, with crashes: 0/2000. Consistent with the stated two-step cost.
- Only this attempt's frames, repeated and reflected (reports/link4_machine_fuzz2.rs): 0 attempts closed in 3000 histories. LINK.md:226–227 holds.
- Each rule removed in turn, atomic mode, 4000 histories:
  - no `Pending` check: 127 failed;
  - load treats the round flag as clear: 134 failed;
  - `open_round` leaves `round_clear` set: 1 failed;
  - no `Unsettled` guard (load's shape check relaxed to match): 0 failed atomic, and staggered the same 2/4000 as the base. This matches the page's own remark (LINK.md:110).
- `load`: 200k random states (16062 passed the check). Load then save gives the same bytes. Every accepted flag shape (6 of 8) is one `save` produces. No panics in open, accept, finish, hold or void afterwards.
- RoundJoin, round_context and exclusive: 100k random runs (random n, indices, lengths, rounds, reports, double takes), no panic or loop. `RoundJoin::new(_, 65535)` works.
- Lean: `lean Link.lean` (v4.14.0) checks in 2 s. `#print axioms` on all seven theorems gives only propext, Quot.sound and Classical.choice (confirmed_agree has no Classical.choice), so no `sorry`. None is vacuous; the file's two `example`s reach two-round histories.

LEAN CORRESPONDENCE (reference lines in cirislink.rs)

| Lean | Reference | Note |
|---|---|---|
| `accept` | 428–457, 463 | own, then the 4 forward steps; confirmed is fixed (423) |
| `raccept` same chain | 434–439 | |
| `raccept` cross | 443–450, 465 | drops the round, unsettled, `round_clear` false |
| `crosses` | 446–455 | (b − ix) + q.ix ≤ 4 is exactly the 15 candidates. The model crosses for any round, the reference only for the held r (over-approximation, listed) |
| `settle` / `rsettle true` | 483–495 | step; settled; clear := held |
| `rsettle false` | 479–481, 492 | mix; unsettled; round gone |
| Run / RRun `start` | `open`, `open_round` (331–349) | but both halves at one joint state; the reference opens them at different times (B1, O1) |
| `toX_first` / `toX_later` | the opening proof, or the moved proof (466) | |
| RReach `round` | `open_round` at both ends (round_clear false at both) | |
| `holdA` / `holdB` | 353–357 | |
| `openA` / `openB` | 342 | |
| `voidA` / `voidB` | 363–368 | |
| `J` | | true of every reference history with atomic attempts (fuzz); false after B1, where the mixer is behind on the follower's old chain |

In the reference, not the model: one half opened after the far end finished other attempts; `proven`; `saved` / `Unsaved`; the refused-proof cache and MAX_TRIES (listed as a loss); kinds that differ (acts as a loss). In the model, not the reference: confirming rounds whose values differ (listed).

UNSURE
- Whether the upper layer is meant to stop an initiator opening a half on a late reply. Nothing on the page says so; if some unstated rule does, B1 drops to a GAP.
- Even with that, form 2 needs only reordering and the timeouts the page itself prescribes.

---

# What version 5 did

State machine and model:

| # | Finding | Version 5 |
|---|---|---|
| B1 | A proof was accepted after its maker had given the attempt up and moved; a round was mixed at a value the other end had stepped past | Each end's fresh bytes are inputs of their own. The initiator's half exists from the moment its fresh bytes do (`Secret::offer`, `offer_round`) and borrows the secret until it is opened or given up, so a reply to an offer that was given up finds nothing to open. A proof is then accepted only in a half that was already there when the proof was made. The reviewer proposed another order of messages, with the responder's proof last; this keeps the two flights and gets the same property from the offer. Tests `review4_a_reply_that_comes_late_finds_no_half` and `review4_two_slow_replies_part_nothing` are the two reproductions on the new calls. `halves_that_open_at_different_times_part_nothing` is a random network over halves that open at different times; `the_same_network_parts_an_end_that_uses_its_fresh_bytes_twice` shows the same network finds the break again when a caller breaks the new condition. |
| O1 | The proof of the round rule read as covering the reference's histories | The page says the model's two halves start together, lists it under what the model leaves out, and says what joins the reference to the model and on what evidence. |
| O2 | The reason given for dropping a round was false | Restated at `void_round`, at `finish` and in constraint 9, for what the offer now gives. |
| G1 | A half had no stated lifetime before it opened | An offer is a half. Condition 5 says fresh bytes are used once, what it costs to use them twice, and what two ends do that offer at once; condition 7 covers an offer that was not answered. |
| D1 | `proven` and confirmation | "confirmed and been finished", wherever the page or a comment said less. |

Claims and derivations:

| # | Finding | Version 5 |
|---|---|---|
| O1 | "Two assumptions" | Four, named at the head of both files: two about HMAC-SHA256, two about SHA-256. |
| O2 | The state's check and a lost write | The page says what the check catches and what it does not, and condition 2 no longer reads a lost write as the sign of a copy. |
| O3 | A copier on a road | "and is on none of the round's roads". |
| G1 | The 32 bytes a round joins | Condition 1 and `round_split` say they are uniform, fresh and given to no one but by the split. |
| G2 | The page could not be implemented from | A table of the bytes: tags, kinds, roles, the transcript, the context, the stored state. The context's label no longer carries a version. |
| G3 | A difference chosen after proofs are seen | Related inputs is stated for differences chosen one after another, each after seeing what was made from the ones before. |
| D1, D2 | Prior art | HOTP's look-ahead window in place of ratcheting messengers; Boyd, Davies, de Kock, Gellert, Jager and Millerjord (2021) added as the closest published work. |
| D3 | "A value at each end" | Says which end holds a value in each case, and when a second share voids a round. |
| D4 | "Confirmed" for "finished confirmed" | As D1 of the other part. |
| D5 | Wiping | The reference's head says what it wipes and what it does not. |
| D6 | Packaging; a test that did not go through `round_split` | The page says which Lean file needs Mathlib; the test now calls `round_split`. |
| Unsure | Newer work on SHA-256; TLS 1.3 | The semi-free-start result is named with why it is another setting; the sentence on TLS 1.3 says what it shares and what it does not. |
