# CIRISLink version 1: first blind review

Two reviewers, each blind: each was given `README.md`, `LINK.md` and `cirislink.rs` as they stood
in version 1 (kept as `history/cirislink_v1_broken.rs`), `cirislock.rs` and `lean/Lock.lean`, and
nothing else. One attacked the claims and the derivations. The other attacked the state machine
with directed tests and a random adversary. Both reports are the reviewers' own text. Line numbers
refer to version 1.

Verdict: **broken**. One relay, with the other roads cut off, chose the value an end joined
(B1). Six claims said more than the reference gave, and the state machine had four faults.

Version 2 answers every item. What it did with each is at the end.

## Part 1: the claims and the derivations

```
HOSTILE REVIEW OF LINK.md AND cirislink.rs: CRYPTOGRAPHY AND CLAIMS
Blind: read only README.md, LINK.md, cirislock.rs, cirislink.rs, lean/Lock.lean.
Attack tests: work2/cirislink.rs, module `attacks`; `./t attacks` -> 6 passed.
Counts: break 1, overstated 6, gap 7.

=== BREAKS ===

B1. One relay on one road, plus drops near B, chooses B's first-round value.
  Test: one_relay_plus_drops_chooses_bs_first_round_value.
  Claim: LINK.md:103 "Whoever is on fewer can void the round and no more."
  Code: cirislink.rs:353 RoundJoin::add(&mut self, s) and cirislock.rs:123-132 Joiner::add accept
    a share for ANY index from whoever delivers it. They check only pad_id, n, index<n and length.
    Nothing ties a share's index to the road it came in on.
  Attack: The relay on road 0 sees round_id, n and its own share. It forges shares for indices
    1..n-1 and sends them down road 0. A wire attacker near B drops B's hops on the other roads
    (it reads nothing, which is within the bounded attacker's powers). B holds one share per index
    with no conflict, so the joiner does not poison, and B joins a value the attacker knows.
    A and B differ, so constraint 8 is literally kept. But the attacker confirms B's first session
    in A's name with a forged exchange: the forging attacker always can, and the bounded attacker
    can if the exchange does not authenticate the initiator. B becomes proven() with the attacker.
    This is the attacker that first rounds exist to resist (LINK.md:99-103).
  Fix: add(road: u16, s) refuses s.index != road. The road index comes from the hop peer the share
    arrived from, mapped through the report exclusive passed. In LINK, say a first round's value
    is the XOR of what arrived ON EACH ROAD.

=== OVERSTATED ===

O1. "Rests on one assumption" is false: the transcript binding also needs SHA-256 collision resistance.
  Quote: LINK.md:5 and cirislink.rs:4 "It rests on one assumption: that HMAC-SHA256 ... cannot be
    told from a random function."
  Code: cirislink.rs:224 `let th = sha256(transcript);` is unkeyed.
  Problem: Constraint 3 ("a proof from another attempt ... is refused") and condition 4 ("names both
    devices") hold only if two transcripts cannot share a th. That needs plain SHA-256 to be
    collision resistant (second preimage, given the honest fresh bytes), which does not follow from
    HMAC being a PRF. Constraint 1 does not need it, because it is keyed by v.
  Fix: State the second assumption, or put the transcript itself, length-prefixed, into the prk
    message instead of its hash. Hashing first is the only reason the extra assumption is needed.

O2. Constraint 2's assumption is the wrong one, and "copied device" needs an authenticated exchange.
  Quote: LINK.md:65 "HMAC-SHA256 with a known key and a secret, high-entropy message ... (the
    assumption HKDF-Extract makes)."
  (a) Wrong assumption. v as the key (salt) and x as the message (IKM) is HKDF's orientation, but:
    - The message is 03||kind||th||len||x, and th is chosen by the copier. The copier knows v and
      picks its own fresh bytes after seeing it.
    - The first 26 bytes of x share one SHA-256 compression block with those chosen bytes
      (x starts at offset 38 of 64).
    - HKDF's extractor setting needs the source independent of the salt, so it does not apply.
    - What is actually needed is a dual-PRF assumption on HMAC-SHA256 (a PRF when keyed through its
      message), with an attacker-chosen prefix in the same block. That is stronger than, and
      different from, the HKDF-Extract statement.
  (b) Missing condition. "Whoever holds v (a copied device) and cannot break the exchange" holds only
    if the exchange authenticates the far end against someone who holds v. With a one-way KEM (the
    initiator encapsulates to the responder's key), a copier holding only v opens a session to B in
    A's name, makes x itself, and gets the key without breaking anything.
  Fix: Name the dual-PRF assumption and the attacker-chosen prefix. Add to constraint 2:
    "Condition: the exchange authenticates both devices; this file cannot check that."

O3. Constraint 6 "By construction" is false for the reference: every HMAC leaves key^ipad and key^opad in freed heap.
  Quote: LINK.md:69 "By construction, on constraint 1."
  Code: cirislink.rs:60 `let mut m = data.to_vec();` inside sha256 is never wiped.
    hmac (91-101) wipes inner and outer, but sha256(&inner) has already copied them, with
    v^0x36.. and v^0x5c.., into m, which is freed unwiped.
  Effect: After finish "overwrites the old one", the old v is still in freed memory as
    m[0..32]^0x36, once per HMAC made under it. The file's own wipes show it means to meet the
    storage condition, and sha256 defeats them.
  Smaller leaks: candidate values in accept (`let mut v = self.value`, `hit`, `base`, lines
    249-263) and every [u8;32] returned by value.
  Fix: sha256 wipes m and w before it returns. Or say in constraint 6 that the reference does not
    meet the storage condition in memory.

O4. abandon "Nothing moves" is false after an accept that moved.
  Test: abandon_after_a_move_has_moved.
  Quote: cirislink.rs:298 "Give up an attempt. Nothing moves." LINK.md:46 "A match under a later
    value moves this end there."
  Code: accept overwrites self.value in place (lines 269-270), before finish.
  Effect: Abandoning afterwards leaves the end at the later value, unstepped. That does no harm to
    liveness (it is the far end's value), but it contradicts the doc and how constraint 4 reads.
  Fix: Doc "Nothing moves beyond what accept already moved." Or, cleaner, hold the moved-to value in
    the Attempt and commit it only in finish. That also closes G4.

O5. The SEARCH margin contradicts condition 6, and a late save with a held round parts two ends for good.
  Test: a_state_saved_one_step_late_with_a_round_parts_two_ends.
  Quote: cirislink.rs:120-121 "the rest is margin for a state saved one step late", against LINK.md:87
    "An older state is never loaded."
  Problem: The code invites late saves, which is exactly an older state loaded.
  Attack:
    1. A holds a round and saves (round_sent = false).
    2. A opens the round. B accepts A's proof and mixes. B's proof is lost.
    3. A crashes and reloads the saved state.
    4. A's void_round() succeeds, because round_sent is false.
    5. A is at v with no round, B is at mixed(v,r). Six later handshakes all fail, for good.
  Nothing says open_round must be saved before its proof leaves.
  Fix: State the persistence rule: "save after open_round and after any accept that returns Some,
    before sending." Drop the margin wording, or say the margin covers step only, never round_sent.

O6. "Nothing in it is information-theoretic" contradicts constraint 7.
  Quote: LINK.md:6, against LINK.md:70 (PROVED, "whatever the computing").
  Problem: Only the split of a round is information-theoretic. Everything derived from the round's
    value is under HMAC. The page understates rather than overstates, but it says both.
  Fix: "Nothing it derives is information-theoretic; only the split of a round is."

=== GAPS ===

G1. proven() means "confirmed with whoever holds this value", not "with the named device".
  Code: LINK.md:49, cirislink.rs:198-204. With B1, or with anyone on every road, proven is set by the
    attacker's session. The page admits the every-road case (LINK.md:102-103) but presents proven as
    the point where it "is a secret".
  Binding: from_round records no round id, roads or peer, and open takes any transcript.
    round_transcript (cirislink.rs:364) binds the COUNT of roads, not which roads, so nothing binds
    the confirmation to the report exclusive passed.
  Fix: from_round(round_id, roads, peer, joined) stores those values, and its first open builds the
    transcript itself (or refuses one without them).

G2. exclusive compares owner keys, not parties.
  Code: LINK.md:51, 89-91, challenge 6; cirislink.rs:17 "says whether any one owner is on every road".
  Counter-example: exclusive(&[road(&[(1,10)]), road(&[(2,11)])]) passes when owner ids 10 and 11
    are one person (or one device under two device keys).
  Problem: Signed rows show that a row is signed, not that two signers are different parties. The
    inner hops' met flag is the relays' own word (admitted). The page treats "no owner on two roads"
    as "no one party on every road".
  Fix: Add to "What must be true": "two different owner ids are two different parties; nothing here
    or in signed rows checks that."

G3. Anyone who can start a handshake naming A, not only a dropper, holds B's secret for A Busy.
  Quote: LINK.md:108 "Anyone who can drop messages can make a session fail."
  Code: start sets busy on open (cirislink.rs:227), and a responder opens on any handshake that
    names A, before any proof.
  Effect: One handshake per timeout, sent from anywhere off-path, blocks the real A. The responder
    also hands its proof to every such caller.
  Fix: Say so in "What this part makes plain", and state the timeout or abandon rule the caller must
    apply.

G4. API misuse breaks constraint 4.
  Tests: finish_takes_any_confirmed_attempt, a_dropped_attempt_wedges_the_secret.
  Code: finish(&mut self, a: Attempt) (cirislink.rs:283) accepts an Attempt opened on another Secret.
  Effect: The other secret then steps with no proof under it, and accept searches the other secret's
    values with this attempt's prk. Separately, an Attempt dropped without finish or abandon leaves
    busy = true for good, because Drop for Attempt (line 187) cannot reach the Secret.
  Fix: Make Attempt borrow its secret (Attempt<'a> { s: &'a mut Secret, .. }), with finish, abandon
    and Drop as methods on it.

G5. A copied device parts the real pair for good.
  Test: a_copier_parts_the_real_pair_for_good.
  Attack: Five sessions by the copier with B move B more than SEARCH steps out of A's reach. One
    mixed round that only the copier and B hold does the same.
  Problem: Condition 2 (LINK.md:79-80, "a copied secret, from then on") covers confidentiality, not
    this. It is also the one signal a real end gets of a copy: the far end is unreachable for good.
  Fix: One line under condition 2.

G6. A round's confirmation gives a session key with no exchange in it.
  Code: open_round uses r as x (cirislink.rs:217), and finish returns H(prk(v,ROUND,th,r),10)
    (line 286).
  Effect: Constraint 2 does not hold for that key. Whoever holds v and r has it, and both are in the
    saved state while a round is held (save, line 321). The first-round test also runs with x = b""
    (line 667), and nothing refuses an empty or low-entropy x.
  Fix: finish on a KIND_ROUND attempt returns no key. LINK says x must be non-empty output of an
    exchange, and open refuses x.len() == 0.

G7. Related keys from an altered round, and a timing tell.
  Related keys: An altered share gives A v and B v^d, with d known to the relay, and both then publish
    proofs. Outputs under keys related by a chosen XOR fall outside the stated PRF assumption. No
    attack on HMAC-SHA256 is known, but the claim leans on related-key security without saying so.
  Timing: accept runs 5 more candidates only when a round is held (cirislink.rs:255-265), so its
    timing tells an observer a round is held.
  Fix: Name the related-key setting under constraint 8. Run the mixed candidates always, against a
    dummy round when none is held.

=== TRIED AND DID NOT BREAK ===
- Derivation layout: every message under v starts with 01, 02 or 03, and every message under prk
  with 10 or 11. Fixed widths (kind 1, th 32, len 4) make the prk message unambiguous. No output is
  fed back as a key except by design. Role and kind stop reflection. Length extension does not apply
  to HMAC. All keys are 32 bytes, so none is hashed down and no two keys of different lengths
  collide.
- Different keys: two ends that both confirm one attempt cannot hold different keys. Each end moves
  only forward to the far end's value, and the existing exhaustive tests agree.
- Losses, reordering, replay: none of them pushes the gap past 1. Old proofs are bound to th, and
  the end ahead never searches back.
- Forging attacker: constraints 1, 3 and 4 hold against it, given O1. A man in the middle can move
  proofs only by forwarding the transcript unchanged; it then learns x but not v.
- Recording attacker: nothing claimed against it fails beyond what the page admits (who holds a
  secret with whom, the roads of earlier rounds).
- Constraint 10, both directions: with v unknown it is a PRF over 02||r. With v known it is the clean
  dual-PRF case: r is uniform, 32 bytes, at offset 1, with no attacker-chosen prefix.
- Constraint 9: a differing r voids the round, round_sent stops it being dropped early, and a
  half-mix is found by the next session's search.
- Offline guessing: with one share unseen, 256 bits are unknown, so first-round proofs give nothing
  to guess.
- Panics and loops: none in accept, finish, load, RoundJoin::add or exclusive. Lengths are checked
  before indexing, x.len() is bounded, and exclusive is quadratic but finite.
- exclusive as a pure function of a true report: correct. Same-road owner repeats are allowed by
  design, and device repeats are refused everywhere.

=== UNSURE ===
- Does the network's exchange authenticate the initiator? That decides whether B1 and O2(b) also
  work against the BOUNDED attacker.
- A copied end holds its own hop secrets but still needs each hop's x. A passive copier fails; an
  active one needs the relays' keys. Constraint 10's "safe if the round's value was" may not be
  reachable for a copied END, unless condition 2's "from then on" already covers it.
- The extra sealed frame (LINK.md:58) shows on the wire that an end fell behind or a message was
  lost. It is not on the "makes plain" list.
```

## Part 2: the state machine

No break: with every listed caller condition met and saves made before anything is sent, nothing
parted two honest ends. Counts are break 0, fault 4, doc 3.

**Top three**
1. **M1 (fault).** If `open_round`'s proof is sent before `round_sent` is saved and that end crashes, it restarts with `round_sent = false` and `void_round` succeeds while the far end has already mixed. The two are then parted for good; the random adversary also found this by itself (seed 12383).
2. **M2 (fault).** If `accept` moves an end by the held round and its new proof is sent before the save, the far end confirms and steps to `step(mixed(v,r))`. The restarted end, back at `v`, can never search there, so they are parted for good with no `void_round` call. The "margin for a state saved one step late" at `cirislink.rs:120-121` covers steps only, not a mix.
3. **M3 (fault, design gap).** In a first round, one lost proof leaves `a` proven and `b` unproven. `b` gets the same `Err(Unconfirmed)` as when a share was altered, so it cannot tell the two cases apart. The docs ("the caller uses it for nothing") invite dropping an unproven secret, which then parts the ends for good under condition 3.

**Faults**
- **M1** steps:
  1. Both ends hold r and `b` saves.
  2. Both call `open_round`, and `b`'s proof leaves.
  3. `b` crashes before saving.
  4. `a` accepts that proof and finishes, so `a` is at `mixed(v,r)`.
  5. `b` loads the state saved in step 1 and calls `void_round`, which returns `Ok`.
  6. Eight clean handshakes in either role order never confirm.

  Test: `m1_round_sent_saved_after_the_proof_left`. Fix: add a caller condition to LINK.md and the file head: "save after `open`, `open_round` and `accept`, and before sending any proof they return." LINK.md's "an older state is never loaded" does not say this.
- **M2** test: `m2_round_move_saved_after_the_proof_left`. The control, `m2_control_step_move_late_is_repaired`, shows the same late save after a plain step is repaired within `SEARCH`. Fix: the save-before-send condition from M1. If the late-save margin is meant to be real, `accept` must also try `step^j(mixed(step^k(v), r))`, and the comment must say which changes the margin covers.
- **M3** test: `m3_unproven_first_round_cannot_be_judged`. If `b` keeps the value, one more handshake repairs it; but then a value that really was altered is kept forever, and nothing says when `b` may give up. Fix: state "never drop an unproven secret alone; the far end may have proven it; dropping it is an act of the person at both ends".
- **M4 (hardening)** test: `m5_attempt_used_on_another_secret_moves_it`. An `Attempt` is not bound to the `Secret` that opened it. `c.finish(attempt_from_a)` returns `a`'s key, steps `c`, and clears `c`'s busy flag while `a` stays `Busy`. Fix: store a per-`Secret` id in the `Attempt` and refuse a mismatch, or make the `Attempt` borrow the `Secret`.

**Doc**
- **D1:** `accept` on an attempt that is already confirmed returns `Ok(None)` for any bytes and spends no try (`cirislink.rs:242`). The doc says `Ok(None)` means "the far end holds this end's value". Test: `m4_confirmed_attempt_accepts_garbage_as_ok_none`.
- **D2:** Constraint 9 says an end that mixed alone "is found by the other's next `accept`". That holds only for an `accept` in a session, because round candidates are searched only for `KIND_SESSION` (`cirislink.rs:256`). In a round attempt between ends that are a mix apart, nothing confirms; an ordinary session then repairs it. Test: `m7_round_attempt_does_not_find_a_mixed_far_end`.
- **D3:** An `Attempt` dropped without `abandon` or `finish` leaves the `Secret` `Busy` until it is reloaded. Test: `m6_dropped_attempt_leaves_busy`.

**Tried, did not break**
- **Random adversary, exact saves.** `fuzz_exact_saves`: 600k runs of 12, 30 or 60 operations, with 0 failures. Each operation was one of:
  - `open` or `open_round` in either role, including both ends as initiator;
  - transcripts paired as the attacker chooses;
  - any proof ever produced, delivered to any open attempt at either end: replayed, duplicated, reordered, sent to a later attempt, sent back to its maker, or arriving after `finish`;
  - `finish` or `abandon` at any point;
  - `hold_round` with two different values;
  - `void_round` at any point;
  - a crash and restart from the last save.

  Invariants checked: two ends that finished one transcript hold one key, and one clean handshake afterwards gives one key and one value. This is evidence for the owed part of constraint 5 at longer runs, not a proof.
- **Random adversary, late saves.** `fuzz_late_saves`, 50k runs, found only the M1 pattern.
- **Late saves that are repaired:** a plain step, and a round `finish`.
- **Round cases that hold:**
  - a second round after a half-mixed first (`hold_round` is refused at the end still holding the first);
  - rounds held with different values;
  - `void_round` after a session reset `round_sent` (one attempt at a time kills the earlier proof).
- **Other checks:**
  - garbage proofs never move the secret (`MAX_TRIES` closing an attempt is denial of service only, which LINK.md admits);
  - two ends that both confirmed never held different keys;
  - no panics found;
  - `load` accepts no state that `save` cannot produce.

**Unsure**
- The candidate copies in `accept` and the old value's copies on the stack are never wiped, which constraint 6's "storage forgets" does not cover. Not measured.
- The time `accept` takes shows whether a round is held.

## What version 2 did

| # | Finding | Version 2 |
|---|---|---|
| B1 | One relay chose the value an end joined | `RoundJoin::add(road, share)` takes a share only from its own road. Test `whoever_is_on_one_road_fills_one_place_and_no_other`. |
| O1 | The transcript went through an unkeyed hash | The transcript goes under a keyed step directly. No unkeyed hash is left in a derivation. |
| O2 | Chosen bytes shared a block with the exchange output; the wrong assumption was named | Two steps: the exchange output first, then the transcript. The second assumption is named and cited. Constraint 2 is stated for sessions the two devices ran, and the exchange must tell each device who the far end is. |
| O3 | Key material left in freed buffers | The hash wipes its buffers. The page says stack copies are not wiped. |
| O4 | "Abandon moves nothing" | Corrected: a move made by `accept` stands. |
| O5, M1 | A state saved before a round's proof could drop a round the far end had mixed | A round is dropped only after a session confirmed on the unmixed value since the round was last touched. A loaded state never meets that. Tests `a_loaded_state_never_drops_a_round_the_far_end_may_have_mixed`, `a_round_is_dropped_only_after_a_session_on_the_unmixed_value`. |
| O6 | "Information-theoretic" said of more than the split | Corrected. |
| G1 | A round's value was bound to nothing | It is bound to the round's name, both devices and every relay of every road. |
| G2, G3, G5 | Unstated conditions | Stated as conditions and under "makes plain". |
| G4, M4 | An attempt could be finished on another secret | An attempt borrows its secret. |
| G6 | A round's confirmation gave a key; short exchange output | It gives none. `open` refuses an exchange output under 32 bytes. |
| G7 | A related-input assumption was not named | Named. Round candidates are always computed. |
| M2 | A mixed move saved late stranded an end | The search covers steps taken after the mix. Test `an_end_that_stopped_before_saving_a_mixed_round_still_catches_up`. |
| M3 | A first round left one end proven and the other unable to tell | A value no session has confirmed is used like any other and is never dropped by one end alone. One lost proof is repaired by the next session. Test `one_lost_proof_in_a_first_round_is_repaired_by_the_next_session`. |
| D1, D2, D3 | Documentation | Corrected; D3 cannot arise once an attempt borrows its secret. |
