# CIRISLink version 2: second blind read

Two readers, each given `LINK.md`, `cirislink.rs` (version 2, kept as `history/cirislink_v2.rs`),
`lean/Link.lean` and the lock's files, and nothing else. One read the claims and derivations.
The other read the state machine and the Lean model against the reference. Each report below
is the reader's own text. Line numbers refer to version 2.

- Claims and derivations: **BREAK 0, FAULT 2, OVERSTATED 4, GAP 3, DOC 4.** Its 14 tests are
  `reports/link2_claims_tests.rs` (appended to the reference; all passed, each asserting that
  the weakness is present). It also compared 600 hash outputs with an independent
  implementation.
- State machine and model: **BREAK 0, FAULT 1, OVERSTATED 3, GAP 2, DOC 4.** Its random
  adversary and directed tests are `reports/link2_machine_tests.rs` (two modules appended to
  the reference).

Both readers found, separately, that a round held and not stored could be lost at one end and
mixed at the other. Each noted it is a break of constraint 9 if the list of save points was
meant to be complete.

Version 3 answers every item. What it did with each is at the end.

---

# Part 1. Claims and derivations

## FAULT

### F1. An unsaved `hold_round` parts two ends for good, with every listed save rule met

**Claims:**
- LINK.md:96, constraint 9: "A later round is mixed in by both ends or, in the end, by neither." Its status is "PROVED for any history … *Condition:* as constraint 5."
- LINK.md:92, constraint 5's condition: "the state is saved before a new proof is sent and before a key is used".
- LINK.md:118-119, condition 6: "The state is saved when `accept` moves it, before the new proof is sent, and when `finish` returns, before the key is used."
- cirislink.rs:58-59: "No condition allows a later save".

**Steps** (test `c06_an_unsaved_hold_parts_two_ends_for_good`):
1. A and B are proven. A's last save is the one condition 6 asks for, made when `finish` returned.
2. Both call `hold_round(r)`. No listed rule asks for a save at this point, or after `open_round`.
3. A round confirmation runs. A's proof reaches B, and B confirms, mixes and saves. B's proof to A is lost.
4. A stops and loads its newest save. A is now at v_i holding no round, and B is on mixed(v_i, r).
5. A holds no round, so its `accept` never counts a mixed candidate. B is on the mixed chain, so it ignores first-chain proofs.

**Observed:** after the load, six clean sessions in a row confirm nothing.

**Also affected:** an unsaved `Secret::from_round` value fails the same way. A crash drops it at one end while the far end may already be proven. LINK.md:110 says that must never happen: "no end drops it alone".

**Why the proofs and tests miss it:**
- In Link.lean, `holdA`/`openA` assume the hold is durable, and the header lists "a state restored from an older save" as not modelled.
- The reference's test `a_loaded_state_never_drops_a_round_the_far_end_may_have_mixed` saves after `hold_round` (cirislink.rs:944-946). So the save is assumed, but never stated.

**Class:** if condition 6's list of save points is complete, this is a BREAK of constraint 9. I filed it as FAULT because "An older state is never loaded" (LINK.md:120) can be read as forbidding this crash.

**Fix:** add to condition 6 and to cirislink.rs:58: "and when `hold_round` or `from_round` returns, before any proof under it is sent". Better, have `open_round` require evidence that the state was saved.

### F2. `save()` frees an unwiped heap buffer that holds the secret's value

**Claims:**
- LINK.md:93, constraint 6: "The reference wipes the buffers it allocates and not the copies a compiler leaves on the stack." cirislink.rs:65 says the same.
- Constraint 6 itself: "A device taken later opens no session whose value it has stepped past." Its condition is "storage and memory forget what was overwritten".

**Steps** (test `c03_save_frees_a_buffer_holding_the_value_unwiped`, using a global allocator that scans every freed block):
1. `save()` starts with `vec![2u8, p, r]`, capacity 3.
2. Adding the 32-byte value reallocates it to capacity 35.
3. Adding the 32-byte round reallocates it to capacity 70, and the 35-byte buffer holding the value is freed unwiped.
4. `Attempt::save` does the same. A save is required after every move, so every past value is left behind in freed heap.

**Observed:**
- `save()` produced 1 freed buffer still holding the value.
- In contrast, a whole session (test `c04_session_path_heap_frees_are_clean`) frees nothing that holds v or x, even with an x of 1200 bytes. So the wiping claim holds everywhere except `save`.

**Impact:** memory read from a taken device can give a value it has stepped past. With a recording attacker, that opens past sessions, which is what constraint 6 rules out.

**Fix:** use `Vec::with_capacity(67)` in `save()`, and document that the returned `Vec` is secret and the caller must wipe it.

## OVERSTATED

### O1. DUAL is attributed to a paper that does not cover this use

**Claims:**
- LINK.md:38-41: "DUAL. The same holds when the key is known and it is the message that is random and secret, the other bytes of that message being fixed. This is the dual-PRF assumption (Backendal, Bellare, Günther and Scarlata, 'When Messages are Keys', 2023)."
- cirislink.rs:12-14 says the same.
- LINK.md:190-191: "its analysis is the paper named under DUAL."

**Argument** (I read the paper through the NSF-PAR text conversion at par.nsf.gov/biblio/10493803, which drops the equations):
- **The prefix.** In the paper the secret message is uniform over strings of one length. §2 says: "in dual-PRF security, keys are assumed to be uniformly distributed". Here the messages are `03||kind||len||x` and `06||joined`, so public fixed bytes precede the secret and the message is not uniform over its length.
  - The paper never treats a public prefix.
  - Its Theorem 11 rests on an rka-PRF assumption on the compression function, keyed through its message block for particular padding-overwrite maps. A fixed 6-byte prefix in that block is another restriction the paper does not analyse. It is plausible, but it is not the paper's assumption.
- **Single key versus many.** DUAL as worded has one known key. In use, `accept` computes `mid` under 20 related HMAC keys against one secret x, and a copier knows all of them:
  - v and step^k v,
  - mixed(step^b v, r), stepped onward.

  That is the paper's multi-query game. It is covered there, and its "feasibility" condition holds because every HMAC key here is exactly 32 bytes. But the page's statement of DUAL does not cover it.

**Fix:** restate DUAL as "for a fixed public prefix c, X ↦ HMAC(K, c‖X) with X uniform is a multi-query swap-PRF over 32-byte K". Cite the paper only for the case without a prefix, or move kind and length out of the call where the secret is the message.

### O2. Reports that differ in `met` or `shaped` give the same value

**Claims:**
- LINK.md:95, constraint 8: "A share altered on its road, or a report that differs, gives two values, and nothing confirms."
- cirislink.rs:455-456: "Two ends that were shown different reports hold different values."

**Test:** `c05_reports_that_differ_in_met_or_shaped_give_one_value`. Two reports have the same relays. In one every hop is met and shaped; in the other one hop is neither. `exclusive()` returns true for the first and false for the second.

**Observed:** `round_context`, and therefore `round_value`, are equal for both. One end can judge the round exclusive while the other does not, and they still confirm. The table at LINK.md:72 ("every relay of every road") is accurate; the constraint's sentence is not.

**Fix:** bind `met` and `shaped` into `round_context`, or reword to "a report that names other relays, owners or road order".

### O3. "Whoever is on fewer can void the round and no more" understates what one relay does to a first round

**Claim:** LINK.md:141-143: "Whoever is on fewer can void the round and no more." Constraint 9 also says "can void it".

**Steps** (test `c13_one_relay_stalls_a_first_round_for_good`):
1. One relay flips one bit of its share.
2. The two ends hold different values. By LINK.md:73 and condition 3 (LINK.md:107-112) they keep the values, never drop them alone, and run no session that did not confirm here.
3. Result: the two devices can hold no session at all until both people act. Before the round they at least had sessions without a secret.

LINK.md:139-140 states the stall ("only the people can clear … each time"), but the bullet two lines later contradicts it.

**Fix:** "For a later round, it can void the round and no more. For a first round, it can leave the two ends unable to confirm any session until the people clear it."

### O4. "PROVED for any history" covers only histories of the one-round model

**Claim:** LINK.md:96: "PROVED for any history (`lean/Link.lean`: `never_parted_with_rounds`, `drop_is_safe`), for a model of one round whose value both ends hold."

**Argument:**
- The reference lets an end that mixed alone take a second round while the far end still holds the first. `hold_round` refuses only while a round is held, and mixing clears it.
- Link.lean's `holdA` requires `pos.mixed = false`, and its header lists "a second round begun before the first is settled" as not modelled.
- The reference does reach this state (test `c08_second_round_before_the_first_settles_still_repairs`). Over 512 sampled loss patterns it still repairs, so I found no break.
- F1's unsaved hold is another history the model leaves out.

**Fix:** say "PROVED for any history of the one-round model". Then either refuse such a second round or extend the model.

## GAP

### G1. A raw Diffie-Hellman output as x is not covered

**Claims:** LINK.md:89, constraint 2's condition: "`x` is random and at least 32 bytes". LINK.md:79-80: "`x` is its shared secrets".

**Argument:** in a hybrid exchange, "shared secrets" may include a raw X25519 or ECDH output, which is not uniform. The paper (§2) excludes non-uniform Diffie-Hellman inputs explicitly. Covering them needs an extractor, PRF-ODH or random-oracle assumption, and MIN_X checks length only.

**Fix:** require x to be pseudorandom KEM outputs (for example DHKEM or ML-KEM shared secrets, not raw DH), or name the extractor assumption.

### G2. Constraint 9 needs fresh bytes in a round confirmation's transcript, and never says so

**Claims:**
- LINK.md:96: "*Condition:* as constraint 5."
- The freshness requirement appears only in constraint 3 and condition 4 (LINK.md:113-115), both worded around "the exchange". A round confirmation has no exchange.
- LINK.md:79-81 describes the transcript only for sessions.

**Steps** (test `c07_a_replayed_round_proof_parts_two_ends_when_the_round_transcript_is_not_fresh`):
1. Both ends hold r. A's round proof under transcript T is recorded, and both proofs are lost.
2. A session confirms at A only. A steps forward, may now drop the round, and does. B stays behind.
3. B opens the round's confirmation again with the same T, and the recorded proof is replayed. B confirms and mixes.
4. A is at v_{i+1} with no round, and B is on mixed(v_i, r).

**Observed:** nothing ever confirms again. `drop_is_safe` assumes this case away: its `Run` delivers only this attempt's proofs, as the Lean header says.

**Fix:** add constraint 3's freshness condition to constraint 9, and say where the fresh bytes come from (for example a nonce from each end in the confirmation's frames).

### G3. Link.lean's "not modelled" list is incomplete for what LINK.md cites it for

**Claims:** LINK.md:12: "`lean/Link.lean` proves its step rule and its round rule for any number of sessions." Link.lean:27-29 lists what is not modelled.

**What matches:**
- never_parted, confirmed_agree and stay_near exist and say what LINK.md says.
- confirmed_agree is stated per attempt under Near, and always_near carries it to any history.
- never_parted_with_rounds and drop_is_safe match the page.

**Missing from the list:**
- Which state changes are durable. `holdA`, `openA` and `from_round` are assumed saved (F1).
- `round_clear` is never saved, and `load` sets it to false.
- MAX_TRIES and `Closed`. These act like a loss, so this is harmless.
- The first round as such (`from_round` and `proven`).
- Keys. LINK.md:92 says "two ends that both confirmed hold one key", but the model proves only one index. One key also needs the same x and transcript, which is a caller condition.

**Fix:** extend Link.lean:27-29 and the rows at LINK.md:92 and 96.

## DOC

- **D1. The related-input assumption is not needed.** LINK.md:43-45 says constraint 8 "also assumes that the outputs of HMAC-SHA256 on two secret messages that differ by a known XOR are unrelated". "Nothing confirms" already follows from SHA-256 collision resistance:
  - A reduction that plays the sender knows J and J⊕Δ, which differ.
  - Each link of the chain (`round_value`, `mid`, `prk`, `proof`) is HMAC with 32-byte keys, and equal outputs from distinct inputs give a SHA-256 collision, in either the inner or the outer call.
  - The unconfirmed values are never used for a key.

  The paper says nothing about related messages. Fix: drop the assumption, or say what it is for.
- **D2. "The initiator's proof is its first sealed frame" (LINK.md:81-82).** If "sealed" means under the session key, the responder cannot open it, because `finish()` gives no key before confirmation (cirislink.rs:401). Say which key seals it, presumably the handshake key.
- **D3. "`save`, `load` | the whole state: 67 bytes" (LINK.md:76).** `round_clear` is deliberately not saved (cirislink.rs:308). Say "the whole durable state".
- **D4. Order in `round_context`.** `round_context(round_id, from, to, roads)` depends on the order of `from` and `to`, but LINK.md:72 says only "the two devices". If each end puts itself first, nothing ever confirms, which leads to the O3 stall. Say "sender first".

## What held

- **SHA-256 and HMAC:**
  - The reference's own vectors pass.
  - RFC 4231 cases 3 and 4 pass (test `c02_rfc4231_cases_3_and_4`).
  - 300 SHA-256 and 300 HMAC outputs over lengths 0 to 299, covering every block boundary, match Python hashlib: 600 of 600.
- **Domain separation:**
  - The messages under each key are prefix-free by their first byte:

    | Key | Messages |
    |---|---|
    | v | `01` vs `03…` |
    | `mid` | `04‖t` vs `05` |
    | `prk` | `10` vs `11‖role` |
    | 0^32 | `06‖joined` |
    | k1 | `07‖ctx` |

  - Kind and a 4-byte length come before x, and the transcript is the only variable part under `mid`.
  - I found no collision between derivations. A round value used as a key (`from_round`) and as a message (`hold_round`) in different rounds only gives values that never confirm.
- **Proof misuse refused:** reflection, wrong role, cross-kind in both directions (a round proof against a session whose x is the round value, and the reverse), cross-transcript and cross-exchange (test `c10_cross_kind_and_cross_role`, plus the reference's tests).
- **Copier window:** 4 sessions by a copier are repaired, 5 part the pair (test `c09_copier_five_ahead_parts_the_pair`). This matches LINK.md:104-106.
- **One relay on one road:** a share for another place is refused as WrongRoad; a second, different share for its own place poisons the round and only voids it. It cannot choose or learn the joined value.
- **`exclusive()`:** I found no passing report with one device or one owner on two roads.
- **No panics:** `RoundJoin::new`/`add`, `load`, `round_split` and `exclusive` survive odd inputs (test `c12_no_panics_on_odd_inputs`).
- **Constant time:**
  - `same` and `all_zero` have no branches.
  - `accept` computes every candidate, using a zero round when none is held, before it branches.
  - SHA-256 has no secret-indexed lookups.
  - The only timing differences are between `Ok(None)`, `Ok(Some)` and `Err`, which the wire shows anyway (LINK.md:155-156).
- **Heap wiping on the session path:** clean, as in F2.
- **Constraint 7 and Lock.lean:** `view_all_count_eq` hides any one share, which is the same as "any shares but one". It is stated over a finite group, as its header says.
- **"26 tests":** true. The binary runs 51 with the lock's tests included.
- **Cost of bad proofs:** 4 bad proofs over a 1 MiB transcript cost about 109 hashes of the transcript (test `c11_cost_of_a_bad_proof`). That is harmless if the transcript is the running hash, as LINK.md:80 says, but the reference does not enforce it.
- **`Secret::trade`:** it accepts a secret with one bit of entropy from a near-copy (test `c14_trade_accepts_a_near_copy`). With no commitment order, the second device to show its bytes chooses the secret. The "MUST be random … made apart" condition covers both.

## Unsure

- **O1:** I read the paper through a conversion without equations. I could not check whether Theorem 11 tolerates a fixed message prefix, or which input its feasibility set restricts. Every HMAC key here is 32 bytes, so feasibility holds either way. The uniformity point is quoted directly.
- **F1:** FAULT or BREAK depends on how "never an older state" is read; I filed it as FAULT.
- **SHACAL-2:** I did not attempt a related-key attack on its message input. D1 argues that assumption is not needed anyway.
- **c08:** this test samples 512 loss patterns. It is not a proof.

---

# Part 2. State machine and Lean model

```
COUNTS: BREAK 0, FAULT 1, OVERSTATED 3, GAP 2, DOC 4.

======================================================================== BREAK
none. I could not part two honest ends, make two confirmed ends disagree, move a secret on an
outsider's bytes, or panic the reference with every stated condition met. See "What held".

======================================================================== GAP

G1. The save points omit hold_round. Losing an unsaved hold parts two ends for good.
  Claim: LINK.md:118-119 "The state is saved when `accept` moves it, before the new proof is
    sent, and when `finish` returns, before the key is used." cirislink.rs:58-59, the same
    words, and "No condition allows a later save". LINK.md:96 constraint 9: "mixed in by both
    ends or, in the end, by neither ... Condition: as constraint 5."
  Steps (test directed::hold_round_not_saved_parts_two_ends_for_good):
    A and B are proven and B saves after finish, as told. Both call hold_round(R). B opens
    the round's confirmation and sends its proof. A confirms, finishes, and mixes. A's proof
    is lost. B crashes before any key is used and loads its last prescribed save, which holds
    no round. A is at mixed(v,R). B is at v with no round, and its cross search only runs
    against a held round. Six sessions in each role order never confirm.
    RoundJoin::take wiped the shares, so R existed only in B's unsaved Secret. Only the same
    R handed to B again brings it back (the test's last line shows this).
  Random adversary: `adv_hold_not_saved` (honest in every other way, 2000 runs) parted 112
    of 2000 histories. With the hold saved (`adv_honest`), 0 of 8000.
  Reading: the page's list of save points is complete for accept and finish but not for
    hold_round. You can also read "an older state is never loaded" as forbidding this, since
    the pre-hold save is older than memory. But the page states a precise list and says no
    other save is allowed or needed, so a careful implementer would not save at hold_round.
    The far end gives no sign of it: this looks like a copy (LINK.md:106 "should take it as
    the sign of a copy").
  Smallest fix: add to condition 6 (LINK.md:118, cirislink.rs:58) "and when `hold_round`
    returns, before `open_round` is called". Or make open_round return the state to save
    and require that save before its proof is sent. void_round needs no save: an unsaved
    void reloads as a held round that is not clear, which is safe (checked by the
    adversary, which saves after a void only half the time).

G2. One live instance per secret is assumed and not stated.
  Claim: LINK.md:91 "an attempt borrows its secret ... The borrow is checked by the compiler";
    cirislink.rs:237 "one secret has one attempt at a time".
  What happens: the borrow covers one in-memory Secret. Nothing says the saved state may be
    loaded into only one live Secret at a time (two threads, two processes, an app and its
    background service). The round_clear rule rests on this end having no round attempt
    open while it confirms a session (cirislink.rs:229-231). With two instances at both ends
    the reasoning in void_round's comment no longer holds. I did not build a parting from two
    instances at one end only. It needs both ends doubled, which is close to the copier the
    page already names.
  Smallest fix: one line in condition 2 or 6: "a saved state is loaded into at most one live
    Secret".

======================================================================== FAULT

F1. A stale round proof can close an honest attempt early. Low severity.
  Claim: LINK.md:151 "Anyone who can drop messages, or send four bad proofs, can make an
    attempt fail." cirislink.rs:161 MAX_TRIES = 4.
  Observed (directed::a_refused_proof_changes_the_attempt and the adversary's duplicate
    deliveries): every honest proof that does not match also spends a look. An end that is
    ahead always gets one such proof (the behind end's first proof), and the network may
    duplicate it. Four copies of an honest message close the attempt before the matching
    proof arrives. This is within "drop messages" in effect (a closed attempt equals a lost
    message, and the Lean Run allows non-delivery). So it parts nothing. The page frames it
    as needing an attacker who sends bad proofs, but plain duplication by the network does it.
  Smallest fix: do not count a proof equal to one already refused in this attempt, or state
    that duplicates count.

======================================================================== OVERSTATED

O1. "A second begins the same model again" is not proved, and a reachable reference state
    falls outside the model.
  Claim: lean/Link.lean:255 "One round is modelled; a second begins the same model again."
    LINK.md:96 "PROVED for any history (`never_parted_with_rounds`, `drop_is_safe`)".
  Model: RReach.holdA/holdB require `pos.mixed = false` (Link.lean:313-316). So no
    history in the model takes a second round. RReach starts only from `traded` (equal
    indices, nothing held). No theorem restarts the induction from the states J allows
    (J case 4 is near, not equal).
  Reference: hold_round only refuses when a round is already held (cirislink.rs:302). After
    A mixes round 1 alone (J case 2), A may hold round 2 while B still holds round 1. The
    model has no state for that pair. J case 2 requires A.held = false. Test
    directed::second_round_held_while_the_first_is_half_mixed reaches it. The reference
    recovers: both round attempts refuse, and the next session confirms. The random
    adversary takes up to ~15 rounds in a 30-attempt history and up to ~100 in a 200-attempt
    one, with no failure. So the theorem statements are not false for the reference. They
    are silent on every history with more than one round, which is every real link.
  Smallest fix: drop the `mixed = false` guard from holdA/holdB and give J a case for
    "mixed alone, and the mixer holds the next round". Or make the round chain a list of
    bases and prove J over it. Otherwise say on LINK.md:96 "for histories with at most one
    round" and remove Link.lean:255's last clause.

O2. Constraint 5's "Condition: the state is saved ..." and constraint 9's "Condition: as
    constraint 5" are not conditions the proofs carry. The real save condition that matters is
    missing (G1).
  Claim: LINK.md:92 "PROVED for any number of sessions ... Condition: the state is saved
    before a new proof is sent and before a key is used."
  Model: Link.lean has no save, crash or load transition (it says so at :27). Its one hook is
    `finished : Bool` in settle/rsettle. I checked that an honest crash maps onto it. A crash
    between accept's move and its save is the same as that accept never happening. A crash
    between finish and its save is the same as finished = false. Under the stated save points
    both are exact. The one crash with no counterpart in the model is losing an unsaved
    hold_round: an "unhold" transition RReach lacks, and the one that parts (G1). So the
    proof is sound for what it models. The page, though, attaches a save condition to it as
    if the proof had shown that condition to be enough, and it is not enough.
  Smallest fix: on LINK.md:92/96 say which crashes the model covers (as finished = false),
    and add the hold_round save point (G1).

O3. "Two ends that were shown different reports hold different values", and nothing in the
    machine says which end is `from`.
  Claim: cirislink.rs:454-456, LINK.md:72 "bound to ... the two devices".
  round_context(from, to) is order-sensitive. Nothing says which end is `from`. Two ends that
    each put themselves first get different values, and nothing confirms (the code's own
    test passes the same b"A", b"B" at both ends). That is safe and only a liveness fault.
    But the caller conditions (cirislink.rs:47-63, LINK.md:99-128) do not list it, and only
    the people can clear the first round it leaves (LINK.md:139).
  Smallest fix: sort the two names inside round_context, or add "`from` is the device that
    split the round" to condition 4 or 8.

======================================================================== DOC

D1. LINK.md:69 "No match changes nothing"; cirislink.rs:348 "NOTHING HAS CHANGED". A refused
    proof increments `tries`, and the fourth closes the attempt (F1). The Secret does not
    change. The adversary checked that over 240k attempts, every refusal included. Say
    "changes nothing in the secret".
D2. LINK.md:76 "`save`, `load` | the whole state". round_clear is not saved, by design: load
    sets it false (cirislink.rs:331). Say "the whole state but the clear flag, which a load
    resets".
D3. cirislink.rs:687 "with the roles swapped at each one". The test swaps on odd handshakes
    only (line 699, `swap && h % 2 == 1`), so roles alternate. LINK.md:92 "roles fixed and
    swapped" is fine.
D4. cirislink.rs:232 says `proven` means "one session has confirmed under this secret". A
    round's confirmation also sets it (finish, line 410). An end that confirmed by moving and
    then gave up before finish does not set it. Say "an attempt has confirmed and finished".

======================================================================== LEAN, LINE BY LINE

Ran: lean v4.14.0 (lean-toolchain), on a copy with #print axioms appended (lean/LinkAx.lean).
  Checks clean in ~4 s. never_parted, never_parted_with_rounds, drop_is_safe, stay_near:
  [propext, Classical.choice, Quot.sound]. confirmed_agree: [propext, Quot.sound].
  grep: no sorry, admit, axiom declaration, native_decide, unsafe, implemented_by or extern.
  The only "axiom" in the file is the comment at line 5.
Correspondence (model, reference):
  - accept same-chain window: `e.ix < p <= e.ix + search` = steps 1..SEARCH (rs:359-363),
    own value first (rs:355, 381). Same.
  - cross window: `e.ix <= q.base`, `(q.base - e.ix) + q.ix <= search`, mixed chain index 0 =
    mixed(v) (Link:282-284, 292) = rs:370-379 (before 0..=4, k 0..=4-before; mixed at the
    base, then stepped). Same bound: 15 candidates.
  - cross only in sessions (`session = true`) = rs:367 `kind == KIND_SESSION`. Same.
  - cross drops the round and clear (`<q, false, false, true>`) = rs:388. Same.
  - rsettle true: ix+1, clear := held = rs:406-414. rsettle false: mixed chain at own ix,
    held false = rs:402-411. Same.
  - open_round sets clear false: model `round` (both ends) and openA/B (one end) = rs:289.
  - void requires held and clear = rs:310-311. Same.
  - hold sets clear false = rs:303. Guard differs: model also needs `pos.mixed = false` (O1).
  - load resets clear: no model step. It is equivalent to openA's effect, and safe.
  - MAX_TRIES / Closed: absent. A closed attempt equals non-delivery, which Run allows.
  - proven: absent. It drives no transition in the reference, so nothing is lost.
  - kind and role: absent. They are assumed by condition 5. The adversary's kind-mismatch run
    (2000 histories, 20% mismatched attempts) confirms nothing across kinds and parts nothing.
  - crashes: absent except through `finished`. Mapping as in O2. Unmodelled: losing a hold (G1).
Statements against LINK.md: never_parted / never_parted_with_rounds say "one attempt with
  nothing lost, in the wire's order, confirms both and settles at one position". This matches
  LINK.md:92's "one key and one value" under the abstraction that a proof is its index (stated).
  confirmed_agree = "two ends that both confirmed hold one key". stay_near = "never more than
  one apart". None is vacuous: Run and RReach have a base case (`start`, `traded`), every
  constructor is reachable, and J's four cases are all inhabited by reachable histories (case 2
  by the directed test's path). drop_is_safe is a real constraint: J cases 2 and 3 are what
  force clear = false. It speaks of "now", but the model's `round` step needs both ends to
  hold the round, so a dropped round cannot be mixed later in the model either. In the
  reference that rests on the transcript freshness of condition 4
  (directed::a_late_round_proof_after_a_drop_moves_nothing).

======================================================================== RELAXING CONDITIONS
(adversary variants, 2000 histories x 30 attempts each unless stated)
  - hold_round not saved: parts for good, 112/2000 (G1). Not a stated condition.
  - an older state loaded: a state one change old (before hold_round) parts for good
    (directed::a_state_one_change_old_parts_for_good). LINK.md:120-121 names only "more than 4
    steps behind" as the outcome. The real outcome of an older state is worse when a hold
    falls between it and now. The page also understates this: "An end more than 4 steps behind
    is refused; nothing is exposed by it" reads as the only consequence.
  - late save (proof sent, then saved at a random later point or lost in a crash): 0/3000
    partings at SEARCH 4, 3 and 2; 72/1000 at SEARCH 1. So the worst drift is 2, inside the
    margin. The real cost is constraint 6: a key is used and a crash then restores the value
    that made it. The page says only "No condition allows a later save". Stating the cost
    would help.
  - round finish not saved: harmless (0/2000). A reload holds the round and catches up.
  - kind mismatch (condition 5): harmless (0/2000). Nothing confirms across kinds.
  - transcript not fresh, same x (conditions 3, 4): a replayed far-end proof can confirm and
    finish an attempt at the replayed value. By reasoning: the replayer does not get the key
    (it is the old session's), and the end moves at most to a value the far end has held, so
    it stays within one. I did not simulate it.
  - attempts left open (condition 7): the secret stays borrowed (liveness only).
  - roles equal: nothing confirms (existing test).
  - copies (condition 2): as stated on the page. Not retested.

======================================================================== WHAT HELD
Random adversary (`mod adv` in work.rs). It drives both ends with open, open_round, accept,
finish, hold_round (same value, different values at the two ends, or one end only),
void_round, save and load, crashes at any point inside and between attempts (load the last
prescribed save), giving up, random roles, a third of attempts as round confirmations, and
delivery of any proof either end emitted in any order with duplicates, reflections of an end's
own proofs, replays from earlier attempts, and random bytes. After every attempt it checks:
both-confirmed implies equal prk and key; a refused proof changes nothing in the Secret; save
round-trips through load; a clean session on copies confirms at both ends with one key, in both
role orders.
  - adv_honest: 8000 histories, 240,000 attempts, 105,814 crashes, 5,820 mixes, 2,700
    catch-ups across a half-mixed round, 30,383 voids: 0 failures.
  - adv_no_crash: 8000 histories, 240,000 attempts: 0 failures.
  - adv_long (200 attempts per history): LONGRUN
  - The same honest run with SEARCH = 1 (work_s1.rs): 1000 histories, 0 failures. Honest ends
    (crashes included) are never more than one move apart, so LINK.md:92 "never more than one
    apart" holds for the reference, not only for the model.
  - Existing 26 link tests pass. So do the 25 lock tests compiled with them.
  - fuzz_no_panic: 200,000 mutated save states: every one load accepts round-trips to the same
    bytes (load accepts exactly save's image). 20,000 random RoundJoin sequences (bad n, index,
    pad, length, double take), random exclusive and round_context reports, and 2,000 attempts
    of random proofs after load: no panic, no loop.
  - Directed: the late round proof after a drop (refused); a round half mixed with a second
    round held (recovers).

======================================================================== UNSURE
  - G1 could be read as excluded by "an older state is never loaded". I classed it GAP, not
    BREAK, for that reason. If the authors meant the list of save points to be complete, it is
    a BREAK of constraint 9.
  - The adversary's crash model reloads the last prescribed save. It does not model a torn
    write or a save that lands after the proof by a few microseconds on another thread.
  - I did not check the cryptographic claims (DUAL, related inputs) or exclusive's semantics
    beyond no-panic. Those belong to other parts.
```

---

# What version 3 did

Claims and derivations:

| # | Finding | Version 3 |
|---|---|---|
| F1 | An unsaved `hold_round` or `from_round` parts two ends | `open` and `open_round` refuse a state that has changed since `save` last handed it out (`Refusal::Unsaved`). Condition 6 lists every change. Test `a_state_that_changed_is_saved_before_anything_opens_on_it`. |
| F2 | `save` freed an unwiped buffer | `save` allocates once. What it returns is the caller's to wipe, and the page says so. |
| O1 | The second assumption and its source | The exchange output is now the whole message of its own call, under a key that is the secret's value with the kind mixed in first. The assumption is restated for exactly that use. |
| O2 | Reports that differ in `met` or `shaped` | `round_context` binds the whole report. |
| O3 | A first round and one relay | Reworded, with the rule for an end that is not yet proven. |
| O4 | "Any history" | See O1 of part 2. |
| G1 | A raw Diffie-Hellman value as `x` | Condition 4 and the reference's caller list say what `x` must be. |
| G2 | Fresh bytes in a round's confirmation | Stated in condition 4 and constraint 9, with what follows without them. |
| G3 | What the model leaves out | Listed on the page and in the Lean file. |
| D1 to D4 | Wording | Corrected. |

State machine and model:

| # | Finding | Version 3 |
|---|---|---|
| G1 | The save points omit `hold_round` | As F1 above. The page also says what an older state costs when a round falls between it and now. |
| G2 | One live instance | Condition 2: a stored state is loaded into one live `Secret` at a time. |
| F1 | A repeated honest proof closes an attempt | A proof an attempt has refused is refused again and not counted. Test `a_repeated_proof_is_refused_once_and_counted_once`. |
| O1 | The model covers one round | The model now covers any number of rounds taken one after another. A chain is named by the places at which each round was mixed in, and the step that takes a round has the reference's own guard. `never_parted_with_rounds` and `drop_is_safe` are proved of it, with a new theorem, `settled_means_followed`: an end that may take a round is on the far end's chain, or the far end is ahead by exactly the next round. |
| O2 | The save condition and the proofs | Constraint 5 says which stops the model has, and that the proof takes condition 6 as kept. |
| O3 | Which end is `from` | The device that split the round; the operation table and the reference say so. |
| D1 to D4 | Wording | Corrected. |
