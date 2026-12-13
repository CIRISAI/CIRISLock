# CIRISLink version 3: third blind read

Two readers, each given `LINK.md`, `cirislink.rs` (version 3, kept as `history/cirislink_v3.rs`),
`lean/Link.lean` and the lock's files, and nothing else. One read the claims and derivations.
The other read the state machine and the Lean model against the reference. Each report below
is the reader's own text. Line numbers refer to version 3.

- Claims and derivations: **BREAK 0, FAULT 1, OVERSTATED 3, GAP 6, DOC 6.** Its tests are
  `reports/link3_claims_tests.rs` (a module appended to the reference; all passed, each showing
  the weakness it names), and `reports/link3_claims_check.py` rebuilds every derivation with an
  independent implementation.
- State machine and model: **BREAK 0, FAULT 1, OVERSTATED 3, GAP 3, DOC 3.** Its random
  adversary is `reports/link3_machine_adversary.rs`, its single-claim reproductions are
  `reports/link3_machine_probes.rs`, and `reports/link3_machine_variants.py` writes the copies
  of the reference with one rule removed each. Under the page's conditions: 80,000 random
  histories, no failure.

Version 4 answers every item. What it did with each is at the end.

---

# Part 1. Claims and derivations

F1 (FAULT; you could also file it as OVERSTATED). LINK.md:193, "A network that only repeats what the two ends sent closes nothing." The same claim is at cirislink.rs:179-181 and :675.
- The dedupe works only inside one attempt. Each end's honest proofs from earlier attempts are different proofs. So is an end's own proof reflected back to it.
- Steps: the network delays the far end's frames until the caller drops three attempts, and records the three proofs. In a fresh attempt it reflects this end's own proof, then replays the three recorded ones. That is four different refused proofs, so the attempt closes. The far end's real, matching proof then gets `Closed`.
- Every frame in that sequence is one the two ends sent.
- Test: `review::replaying_old_honest_proofs_closes_an_attempt`.
- Liveness only: no secret moves.
- Smallest fix: change the sentence to "a network that repeats one proof within an attempt closes nothing; replayed proofs from earlier attempts, or an end's own proof reflected, count like any bad proof." Optionally, do not count a proof equal to this attempt's own outgoing proof.

O1 (OVERSTATED). LINK.md:121, constraint 10, status "ASSUMED: PRF … DUAL where only the round's value was."
- Case: a copier holds the old `v` and is on one road of a later round, not all. It alters that road's share by Δ.
- Each end's round value is then uniform to the copier, so "the round's value was safe" holds at each end.
- A then sends round proofs under `H(kx(v,1), r_A)`, with r_A = RV(j). For B to mix, the copier must forge a proof under r_B = RV(j⊕Δ).
- Ruling that out is exactly the "related inputs" assumption, on H(C, j) against H(C, j⊕Δ). DUAL is stated for one message, so it does not give it. If the forgery were possible, B would mix to a value the copier knows, and a round whose value was "safe" would not heal B.
- The same gap holds for constraint 9's "cannot part" against a copier.
- Fix: add "related inputs" to the status of 9 and 10, and widen that bullet from "a first round" to "any round".

O2 (OVERSTATED). LINK.md:80, "Everything an attacker may choose, the transcript and the context, enters under a key it does not hold."
- What an attacker on one road chooses is Δ. That enters as the message under C, a public key every attacker holds. This is why LINK.md:58 needs "related inputs".
- The sentence is also false for a copier: it holds `v`, hence `kx`, and `mid` too when it ran the exchange.
- Fix: "the transcript and the context enter under keys the attacker does not hold; a share's alteration enters under the public C (related inputs)."

O3 (OVERSTATED). LINK.md:120, constraint 9, status "PROVED for any history … (`never_parted_with_rounds`, `drop_is_safe`, `settled_means_followed`)".
- The second sentence ("Whoever is on every road … can void it and cannot part") is about ends whose round values differ.
- LINK.md's "What the Lean model leaves out" excludes that case ("two ends that hold different values for one round").
- None of the three RUN tests named in that cell has differing values. The test that does exercise it is not named: `a_round_that_differs_at_the_two_ends_is_void_and_parts_nothing`.
- That sentence also rests on the Collisions assumption (and related inputs, per O1), which the cell does not name.
- Fix: split the status. Mark the first sentence PROVED for agreed values. Mark the second ASSUMED (collisions, related inputs) and RUN, naming that test.

G1 (GAP). A saved state carries no integrity check. Compare cirislink.rs:366-374 with the lock part, which has `Damaged`.
- One flipped bit in storage loads cleanly, and the pair never confirms again.
- Condition 2 (LINK.md) tells the owners to read "can no longer confirm, and lost no state" as the sign of a copy. Storage damage looks exactly like that.
- Test: `review::a_damaged_state_loads_and_looks_like_a_copy`.
- Fix: add a check value (for example `H(C', state)`, or the CRC/MAC the lock uses) and refuse `Damaged`. Or state the limit in condition 2.

G2 (GAP). LINK.md:103 says the initiator's proof travels "under the exchange's own handshake key". So the exchange also derives keys from its secret.
- DUAL covers only HMAC outputs on a message that "stands alone". It says nothing about the same `x` also being used, or its source, by another key derivation the attacker sees outputs of.
- If the exchange's derivation is not itself HMAC-SHA256 with a 32-byte key and `x` alone as the message, nothing stated covers the joint use.
- Fix: condition 4 should say that `x` is a dedicated output of the exchange's own key derivation, under its own label, and is not the KEM secret that the handshake keys are also made from. Constraint 2 then rests on that derivation's PRF security plus DUAL.

G3 (GAP). The "related inputs" assumption (LINK.md:58) is not named in terms of the primitive.
- SHA-256 compression is Davies-Meyer over SHACAL-2, with the message block as the cipher key. In H(C, j), j fills 32 bytes of the inner message block.
- So the assumption is: SHACAL-2 resists related keys under an XOR difference the attacker chooses, confined to 256 key bits, with a fixed known plaintext (the chaining value after C⊕ipad) and the Davies-Meyer feed-forward.
- Reduced-round related-key attacks on SHACAL-2 have been published (from memory, around 40-odd of 64 rounds; see UNSURE).
- The property actually needed is weaker than "unrelated outputs": one relation, fixed before anything is seen, with outputs seen only through PRF'd proofs.
- Fix: state it in those terms, and point to the SHACAL-2 related-key literature in place of "No attack is known".

G4 (GAP). `open_round` sets `round_clear = false` (cirislink.rs:324).
- If an end answers a stranger's request for a round confirmation, a round it could already drop becomes `Pending` again. The stranger needs no secret.
- An injector who answers every settling session with such a request keeps a void round from ever being dropped. `RoundHeld` then blocks new rounds.
- This is also a state change caused by a message from someone without the secret (challenge 3), though only a liveness one.
- Test: `review::a_request_for_the_rounds_confirmation_makes_it_pending_again`.
- Fix: say an end drops a round it may drop before answering any round request. Or say an end opens a round's confirmation only on its own initiative, or only after a session.

G5 (GAP). Nothing ties the report to the joiner.
- `round_context(roads)` and `RoundJoin::new(id, n)` are independent. Nothing makes `n == roads.len()`, nothing makes share `i` travel road `i` of the report, and road order is not canonicalised.
- A report of two roads binds a value joined from three.
- Test: `review::report_and_joiner_are_not_tied`.
- Fix: state that n = roads.len(), share i ↔ report road i, and that both ends list roads in one order. Or have `RoundJoin::take` take the `roads` and check the count.

G6 (GAP). The round's context does not say whether it is a first or a later round.
- One value can be taken by `from_round` at one end (used as a PRF key) and by `hold_round` at the other (used as a DUAL message).
- That joint use is covered by neither assumption, and the pair never confirms.
- Fix: put a first/later byte into `round_context`.

D1 (DOC). `load` (cirislink.rs:367-373) accepts flags `[_, _, 1, 0]`, a round held while unsettled.
- No state reaches that: `hold_round` needs `settled`, and every path that unsettles also clears the round.
- The test name `save_and_load_..._refuse_what_is_not_a_state` promises more than this.
- Test: `review::load_takes_a_state_no_secret_reaches`.
- Fix: refuse `b[2]==1 && b[3]==0`.

D2 (DOC). cirislink.rs:384 says "up to `SEARCH` moves in all".
- The furthest candidate on the round path is a mix plus SEARCH steps, which is SEARCH+1 moves.
- Test: `review::accept_reaches_a_mix_and_four_steps`.
- The count of 20 values on the page is correct (1 + 4 + 15).

D3 (DOC). In `round_context`, `as u32` on `part.len()`, `roads.len()`, `relays.len()` and `flags.len()` truncates at 2^32.
- Above that size, two different reports can encode alike. That is unreachable in practice (gigabyte-scale inputs).
- Below it the encoding is injective: `review::round_context_decodes_back` decodes 20 000 random small reports back exactly, including empty names and roads, and flag vectors of mismatched lengths.
- Fix: refuse lengths above u32::MAX, or encode as u64.

D4 (DOC). cirislink.rs:81 says "wipes the buffers it allocates".
- The transcript buffers (`Attempt.transcript`, the message buffer in `prk()`) and the context buffer in `round_value` are not wiped. Every secret-bearing buffer is.
- Fix: "wipes every buffer that holds secret material".

D5 (DOC). LINK.md:245, prior art.
- It omits the closest precedent: ZRTP's retained secrets (RFC 6189). These are a cached secret mixed into every later session's key and replaced after each session, with two of them kept so that one side failing to update does not part the pair. That is this design's step plus margin.
- TLS 1.3 resumption with psk_dhe_ke and a new ticket each session also "steps".
- The citations given check out: RFC 8784, RFC 9867 (Smyslov, Nov 2025, PPKs in IKE_INTERMEDIATE/CREATE_CHILD_SA), Bellare–Yee 2003, Dolev–Dwork–Waarts–Yung 1993, RFC 5869.
- "None of those steps the key" is true of the ones listed.

D6 (DOC). Constraint 4 (LINK.md:115) has status RUN only.
- Against someone forging a proof, "nothing moves a secret but a proof that matched" depends on proofs not being forgeable without the secret, which is PRF. The tests only feed random junk.
- Fix: add "ASSUMED: PRF".

---

WHAT HELD
- **Derivations, byte for byte.** reports/link3_claims_check.py rebuilds the derivation from the formulas in LINK.md with Python's hmac/hashlib. It matches the reference on 12 values: step, kx for both kinds, prk, session key, both proofs, mixed, a round-confirmation proof, round_value, the responder proof `open` returns, and an exact `round_context` encoding.
- **Labels and roles.** 01/03‖kind/04‖T/05/10/11‖role and C = 06×32 are all as the page says, key and message in the right slot everywhere. Role bytes are 1 and 2, kinds 0 and 1. The first byte under each key is distinct: v gets 01 and 03, mid gets 04 and 05, prk gets 10 and 11. Under kx and C the secret is the whole message. Every HMAC key is 32 bytes, so the BBGS key-length attack does not apply.
- **SHA-256 and HMAC.** Both match Python on every length from 0 to 300 (301 each, crossing the 55/56/64 boundaries), on top of the file's own FIPS/RFC 4231 vectors and the million-'a' case.
- **Cited results.** DUAL as stated (known, not chosen, 32-byte keys; one uniform message alone) is within what BBGS (CRYPTO 2023, ePrint 2023/861) prove about HMAC as a swap-PRF, under their assumptions on the compression function. The two places the page names are the only DUAL uses, apart from O1.
- **Collisions.** Any proof match between values on different chains does imply a SHA-256 collision somewhere in the chain, because keys of equal length differ in the first block.
- **Wiping and sizes.** `save` allocates exactly 68 bytes with no reallocation (the v2 fault is fixed). `hmac` and `sha256` buffers are sized so they never reallocate, and are wiped. The state is 68 bytes as stated.
- **Refusals.** `Unsaved` and `Unsettled` behave as described. `settled` can only be true once a session has confirmed on the post-mix chain at that end.
- **exclusive.** It matches its description: device equal anywhere, owner equal across roads. It is quadratic (20 000 relays take 0.2 s), which is not a loop.
- **Panics.** `load`, `RoundJoin::add`/`take`, `accept` and `round_split` reject before indexing on every shape I tried.
- **Existing suite.** All 29 link tests pass (58 counting lock's), and the test names the page cites exist and test what it says, except as noted in O3. `lean Link.lean` checks with no sorry (not my lane).

UNSURE
- The exact round counts of the published related-key attacks on SHACAL-2 (G3), which I recalled from memory and did not look up.
- Whether a real deployment answers round-confirmation requests from the network (G4), which decides whether G4 is reachable.

Sources: [ePrint 2023/861](https://eprint.iacr.org/2023/861), [Springer CRYPTO 2023 chapter](https://link.springer.com/chapter/10.1007/978-3-031-38548-3_22), [RFC 9867](https://www.rfc-editor.org/info/rfc9867)

---

# Part 2. State machine and Lean model

## FAULT

**F1. `load` accepts a state that `save` never produces: a round held while not settled.**
- Claim: the test `save_and_load_carry_on_and_refuse_what_is_not_a_state`, and challenge 7's intent; cirislink.rs:366-374.
- `hold_round` refuses with Unsettled when the secret is not settled (cirislink.rs:338). Every path that clears `settled` also drops the round (the cross at :435, the round's `finish` at :461-462). So no history saves header byte 2 = 1 with byte 3 = 0.
- `load` still takes the bytes `[3,1,1,0, v, r]` and returns a Secret that holds a round while unsettled. That bypasses the rule the Lean theorem `settled_means_followed` relies on.
- Observed: `probes::load_accepts_a_round_held_while_unsettled`. The fuzzer asserts that every one of its 80,000 compliant histories never saves this pair of flags, and the assertion never fired.
- Smallest fix: in `load`, `if b[2] == 1 && b[3] == 0 { return Err(Malformed) }`.

## OVERSTATED

**O1. "It parts nothing" (LINK.md:160-161), said of a proof sent before its state was stored.**
- The page: "A proof sent before its state was stored, with the state then lost, leaves the two ends at most two steps apart, inside the margin of 4. It parts nothing; it is still not allowed."
- Each repetition adds one step. The end that loses its state stays where it is, and the far end confirms and steps each time.
- Steps: c is one behind a. Four times: c accepts a's proof, moves, sends its new proof, stops before storing, and reloads; a confirms and finishes. The ends are now five apart, and a clean session refuses at both ends for good.
- Observed: `probes::repeated_send_before_store_parts_for_good`. In random histories under this one broken condition (campaign `send_before_store`), the gap reached 3. With the margin cut to `SEARCH=2`, that campaign failed liveness in 4 of 1,500 histories (`v_search2`).
- Smallest fix (wording): "...at most two steps apart once; each repetition adds a step, and enough of them part the two ends for good."

**O2. "A network that only repeats what the two ends sent closes nothing" (LINK.md:193-194).** The same claim is in the doc comment of `MAX_TRIES` (cirislink.rs:178-181).
- Four distinct honest proofs from earlier attempts close an attempt. The end's own proof, reflected back to it, also counts. After that the far end's matching proof is refused with Closed.
- Observed: `probes::replayed_honest_proofs_from_earlier_attempts_close_an_attempt`.
- Within one attempt the claim does hold: at most 2 different refused proofs can come from that attempt's own traffic (the end's own proof reflected, and the far end's proof from behind).
- Smallest fix: "A network that repeats the proofs of this attempt closes nothing. Proofs from earlier attempts are bad proofs like any other."

**O3. LINK.md row 5 says "Two ends that both confirmed hold one key" is PROVED.**
- `confirmed_agree` is proved only for `Run`/`Reach`, the model without rounds. No theorem states it for `RRun`/`RReach`. Neither row 9's theorems nor Link.lean's round section say that two confirmed ends agree in a history with rounds, for example when one end has mixed alone.
- It is true of the model. I proved it as `rconfirmed_agree` in a copy of the Lean file with the examples added, in about 15 lines from `J_of_reach`, `run_of_rrun` and `session_one_mixed`. Its axioms are propext, Classical.choice and Quot.sound.
- Fix: add that theorem and cite it in rows 5 and 9.

## GAP

**G1. The real cost of broken transcript freshness is understated.**
- Row 9 (LINK.md:120) names the cost as: "a recorded proof for the round can be played again after one end has dropped it."
- What actually happens: with a reused transcript, an end confirms on **its own** proof from an earlier attempt in which it took the other role. No far end is involved at all. In a round's confirmation it then mixes alone a round the far end never held, and the two are parted for good at once.
- Observed: `probes::a_reused_transcript_lets_an_end_confirm_on_its_own_earlier_proof`. Campaign `stale_transcript` (half the transcripts reused) failed liveness in 7 of 2,000 histories; the traces are exactly this mechanism.
- Row 3's "its own maker is refused" rests on the role byte only within one attempt; across attempts it rests on this end's own fresh bytes. Say so.

**G2. Nothing says which round the two ends are on.**
- One end can drop its round once its own session finished, while the far end still holds that round. The first end may then take a different round while the far end still holds the old one (`RoundHeld`).
- Every confirmation between them then fails, until both have dropped and taken the same round again.
- It parts nothing. But the page gives no rule for when an end drops a held round, or for how the two ends agree which round is current.
- Observed: `probes::one_end_drops_alone_and_takes_another_round`.

**G3. The Unsettled rule is stated but not explained, and I found nothing that needs it.**
- I removed the guard (`v_unsettled`): 0 failures in 6,000 histories across the compliant, quiet, send-before-store and lazy-hold campaigns. `RoundHeld` together with the `Pending` rule seems to make it redundant: the end that did not mix keeps its round until it crosses.
- The Lean proof as written does use it: `J` case 2 needs `settled = false` at the end that mixed alone, and `holdA` needs `settled`.
- The page should state what the guard protects against, or say that it is kept for the proof.

## DOC

- **D1.** Link.lean:36-37 and LINK.md:236 say the model leaves out "two ends that hold different values for one round (their proofs never match)". In fact the model reaches that state and lets such a round confirm.
  - `voidA` followed by `holdA` leaves A on a new round while B holds the old one, and `RReach.round` then mixes both onto one chain. Example 2 in that copy shows it.
  - This is safe, because the model over-approximates, but the description is wrong. It should say: "rounds have no identity in the model; such a round is taken to confirm, which only adds histories".
- **D2.** cirislink.rs:411-412 says that in a round's own confirmation the mixed-candidate work is done "against a round of zeros". The code uses the held round (:414) and discards what it finds.
- **D3.** The second `RoundJoin::take`, and an `add` after `take`, return `Conflict`, whose documented meaning is "two different shares for one place". This is the joiner being spent (`probes::second_take_says_conflict`). Also, LINK.md:82's "makes kx and mid under 20 values" counts the end's own value, whose keys were made at `open`; `accept` makes 19 more plus 5 mixing calls.

---

## WHAT HELD

**Adversary.** It drives both ends through `trade`, `from_round`, `open`, `open_round`, `accept`, `finish`, `hold_round`, `void_round`, `save` and `load`. It adds:
- loss, reordering and duplication on the wire;
- reflection of an end's own proofs back to it;
- replay from every earlier attempt, and random bytes;
- crashes at every point: after `hold_round`, after `void_round`, between a move and its store, and between `finish` and its store, each followed by a reload of the last stored state;
- rounds held at one end only, or with different values (three values per history);
- one end taking no part in an attempt, and attempts abandoned by either end.

**Checks after every delivery:**
- A refused proof leaves value, round, `round_clear`, `proven` and `settled` unchanged.
- Random bytes never confirm or move anything.
- Two ends confirmed in one attempt derive one key.
- Two ends that both finished hold one key.

**Checks between attempts:**
- Lean's `J`, read on the real values.
- `round_clear` implies the far end is within one step.
- From both role orders, a clean session confirms both at one key and one value, and leaves both settled with every held round droppable.
- If both hold the same round, a clean round's confirmation and then a clean session bring both to one value with no round held.
- The same checks after every drop the API allows.

**Results under the page's conditions:**

| Campaign | Histories | Episodes | Failures |
|---|---|---|---|
| compliant | 20,000 | 280,000 | 0 |
| quiet (only this attempt's traffic, rounds taken often) | 20,000 | 400,000 | 0 |
| mismatch (roles, kind and x mismatched at random) | 20,000 | 280,000 | 0 |
| first round with differing values | 20,000 | 280,000 | 0 |

Across these: 14,145 crosses, 46,736 states where one end had mixed alone, 7,108 histories with two or more rounds mixed, and about 400,000 crashes. The largest gap on one chain was 1 and the largest crossing gap was 0, matching "never more than one apart".

**Variants that break exactly one condition or mechanism:**

| Variant | Effect | Reading |
|---|---|---|
| no `round_clear` check in `void_round` | fails | needed |
| `round_clear` restored by `load` | fails | not saving it is needed |
| `open_round` not clearing `round_clear` | fails | needed |
| no cross search | fails | needed |
| no Unsaved check, with a caller who does not store after `hold_round` | fails 71/1500 | the v2 fault returns; the check is needed |
| `SEARCH=1` | compliant passes, send-before-store fails | margin is only needed when condition 6 is broken |
| `SEARCH=2` | send-before-store fails 4/1500 | see O1 |
| cross search allowed inside a round's confirmation | 0 failures | harmless |
| Unsettled guard removed | 0 failures | see G3 |

- Loading the state one change older: fails, as the page says.
- Reused transcripts: fail; see G1.

**Repeated-proof rule.** Sound. Nothing an attempt holds changes before a match, so no proof refused early could have matched later in that attempt. A repeat costs at most a scan of 4 entries. Each different proof costs about 24 HMAC derivations, and an attempt takes at most four.

**Unsaved rule.** A caller who follows the page loses nothing that matters; crash fuzzing covered every store point. It can be satisfied by a state that is not the newest (`save` called without storing, or `load` of an older state), but the page says so.

**Fuzzing for panics.** About 400,000 `load` inputs, roughly 172,000 of them accepted; `save(load(b)) == b` held on every accepted one, and attempts on loaded states ran without trouble. 200,000 random `RoundJoin`, `round_context` and `exclusive` runs. No panic and no loop. `exclusive` matched a spec implementation everywhere, including refusing one device twice on one road.

**Lean.** `lean Link.lean` builds clean. The six cited theorems depend only on propext, Classical.choice and Quot.sound. In that copy, example 1 shows several rounds are reachable, including each end mixing alone in turn, so "any number of rounds" is not vacuous. `holdA` requires `settled ∧ ¬held`, the same guard as `hold_round`.

## Lean correspondence table

| Lean | Reference | Note |
|---|---|---|
| `accept` | `accept`, cirislink.rs:395-427 on one chain: own value first, then steps 1..4 | exact |
| `settle` | `finish` of a session: step if confirmed | exact |
| `Run.start`, `toA_first`/`toB_first`, `toA_later`/`toB_later` | `open`'s proof; delivery of the far end's opening proof; delivery of its proof after it moved (:436) | exact; replays, other roles and other attempts are left to the hash |
| `crosses` | the mixed-candidate loop :413-425: mix at the own value plus `before` steps, then `before..=SEARCH` more | exact |
| `raccept` | `accept`: same chain behaves like `accept`; a cross needs a session kind and a held round, then round dropped, clear and settled false (:413, :435) | exact |
| `rsettle true` | `finish` of a session: step, settled true, `round_clear := round held` (:453-465) | exact |
| `rsettle false` | `finish` of a round's confirmation: mixed, round dropped, unsettled (:449-462) | exact |
| `rsettle` with finished false | dropped attempt; a crash is a reload that undoes unstored moves | exact under condition 6, checked by crash fuzzing |
| `RReach.round` (both held, clear reset) | `open_round` at both ends (:324) | the model also lets different rounds confirm (D1) |
| `holdA`/`holdB` | `hold_round` (:335-340) | same guard; the reference also refuses a zero value |
| `openA`/`openB` | `open_round` with a mismatched or absent far end; also `load` (clear reset) | `load` maps here only when a round is held, which is the only case where the flag matters |
| `voidA`/`voidB` | `void_round` (:345-350) | exact |
| `J` | checked on real values in every compliant history | held everywhere |
| `traded` | `trade`, `from_round` (settled, no round) | `proven` is not modelled (listed) |
| not in the model | `Closed` (listed), `Unsaved`/storage (listed), roles/kind/x (hash), `proven`, `MIN_X`, `load` validation (F1) | — |

## UNSURE

- G3: whether the Unsettled guard protects anything in the reference that my adversary did not reach. It may exist only for the shape of the proof.
- Whether O2's sentence was meant only for repeats within one attempt. If so, it is a DOC item.

---

# What version 4 did

Claims and derivations:

| # | Finding | Version 4 |
|---|---|---|
| F1 | Replayed proofs from earlier attempts close an attempt | The sentence is corrected: only this attempt's own frames, repeated, close nothing. An end's own proof sent back to it is no longer counted. Test `a_repeated_proof_is_refused_once_and_counted_once`, which also shows what is still counted. |
| O1 | Constraint 10 and a copier on one road | Related inputs is named in constraints 9 and 10 and stated for any round. |
| O2 | "Everything an attacker may choose" | Reworded: what enters under keys an attacker lacks, and what enters under the public constant. |
| O3 | Constraint 9's second sentence | Its status is split: proved for agreed values; assumed and run for values that differ, with the test named. |
| G1 | A stored state had no check | A state ends with 8 bytes of check against damage; `load` refuses `Damaged`. The page says the check is no defence against a writer. |
| G2 | `x` and the exchange's own keys | Condition 4: `x` is an output the exchange derives for this use alone. |
| G3 | Related inputs in terms of the primitive | Stated so, with the published reduced-round results named. |
| G4 | A round request makes a round pending again | Stated under "makes plain", with the order in which an end drops a round. |
| G5 | The report and the joiner | The joiner makes the context itself and refuses a report with another number of roads; place `i` is road `i`. |
| G6 | First or later | The context says which, and `take_first` and `take_later` put the value where it belongs. |
| D1 | A state no secret reaches | `load` refuses it. |
| D2 to D6 | Wording, lengths, prior art, a status | Corrected; lengths are written in 8 bytes; ZRTP's retained secrets and TLS 1.3 resumption are named. |

State machine and model:

| # | Finding | Version 4 |
|---|---|---|
| F1 | `load` took a round held while not settled | Refused. |
| O1 | "It parts nothing" | Corrected: each repetition adds a step, and past the margin the ends are parted. |
| O2 | Repeated proofs | As F1 of part 1. |
| O3 | Confirmed ends agree, with rounds | Proved: `confirmed_agree_with_rounds`, the reviewer's own proof, is in `lean/Link.lean` and cited in constraint 5. |
| G1 | The cost of a reused transcript | Stated in constraints 3 and 9 as the reviewer found it. |
| G2 | Which round | Condition 10. |
| G3 | The guard on taking a round | The page says it is the guard the proof is made under, that a run without it found no failure, and why it is kept. |
| D1 | Rounds have no name in the model | Both lists of what the model leaves out say so. |
| D2, D3 | A comment, a refusal's meaning, a count | Corrected. |
