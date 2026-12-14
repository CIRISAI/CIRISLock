# CIRISLink version 5: fifth blind read

Two readers, each given `LINK.md`, `cirislink.rs` (version 5, kept as `history/cirislink_v5.rs`),
`lean/Link.lean` and the lock's files, and nothing else. One read the claims and derivations.
The other read the state machine and the Lean model against the reference. Each report below
is the reader's own text. Line numbers refer to version 5.

- Claims and derivations: **BREAK 0, FAULT 0, OVERSTATED 1, GAP 5, DOC 7.** Its tests are
  `reports/link5_claims_tests.rs` (a module appended to the reference; all passed, each showing
  the weakness it names). `reports/link5_claims_impl.py` rebuilds 645 values of real histories
  from the page alone, from values written out by `reports/link5_claims_dump.rs`.
- State machine and model: **BREAK 0, FAULT 1, OVERSTATED 2, GAP 2, DOC 6.** Its helpers are
  `reports/link5_machine_common.rs`; its directed histories are
  `reports/link5_machine_directed.rs`, its random adversary `reports/link5_machine_random.rs`,
  and its fuzzing `reports/link5_machine_fuzz.rs`.

To run a reader's Rust file as the reader did: put `history/cirislink_v5.rs` with the file
appended (for the second reader, `reports/link5_machine_common.rs` first) in one directory as
`cirislink.rs`, beside `history/cirislock_v8.rs` as `cirislock.rs`, and build it with
`rustc --edition 2021 -O --test cirislink.rs`. The tests pass on version 5: each passing test
shows the weakness it names.

Version 6 answers every item. What it did with each is at the end.

---

# Part 1. Claims and derivations

COUNTS: BREAK 0, FAULT 0, OVERSTATED 1, GAP 5, DOC 7

I found no break. With every stated condition met, I could not make any numbered constraint fail. The reference matched an implementation I wrote from LINK.md alone, byte for byte, on every value I compared (645). The findings are about the page's argument, what it leaves unwritten, and wording.

The demonstration tests are in `reports/link5_claims_tests.rs`; build them with `cat cirislink.rs link5_claims_tests.rs > link_claims.rs && rustc --edition 2021 -O --test link_claims.rs -o tc && ./tc r5_claims` (7 of 7 pass). Each of those tests asserts that the weakness it names is present.

**OVERSTATED**

**O1. The argument for the central sentence is invalid as written.**
- Claim, LINK.md:153-156 (repeated in the `Offer` doc, cirislink.rs:324-328): "it cannot have moved since it made the proof this half is waiting for, because it moves only on a proof, and the only proofs it could accept are ones this half's end made after that."
- In the responder's half all three parts are false:
  - The responder A makes its proof first, at `answer`.
  - The initiator B makes its own proof at `open`, then accepts A's proof, which is older. B moves on it if A was ahead.
  - B then moves again at `finish`, which takes no proof at all. The sentence leaves `finish` out.
  - A's half then accepts a proof whose maker has moved since making it.
- Test `r5_the_far_end_moves_after_making_the_proof_this_half_accepts` shows both forms: B moves through `accept` and then `finish`, and A then confirms on B's proof. In the second form B finishes first and A then accepts the proof B made before that.
- The conclusion that matters still holds. Since making its proof, the far end has moved only inside the attempt this half belongs to: on proofs from this half, and by finishing that attempt. That is exactly the model's "both halves start together".
- Fix: state that, in place of "cannot have moved".
- `void_round`'s argument (cirislink.rs:430-437) is valid given condition 5 and one half at a time.

**GAP**

**G1. The half rule needs fresh bytes that nobody can predict, and the page never says so.**
- Places: LINK.md:151-156, condition 5 (226-229), and the `offer` row ("never used before").
- The argument's premise is that "the responder made its proof after it was shown the offer's fresh bytes". That gives "after the half existed" only if nobody knew those bytes before the offer was sent.
- Bytes that are unique but predictable (a counter) keep "never used before", and the pair is then parted for good. Test `r5_unique_but_predictable_fresh_bytes_part_the_pair`:
  1. Both ends hold round r at value v.
  2. The attacker asks B, in A's name, to confirm the round using A's next counter value. B answers with proof Q.
  3. A session runs. B finishes, A's confirmation is lost, and B drops the round.
  4. A offers the round with that never-used counter value, and the attacker replays B's reply.
  5. A accepts Q and mixes at v. After that the two ends never confirm again.
- The same works against a responder whose bytes can be predicted.
- Fix: say "drawn at random when the offer or answer is made, unknown to anyone before it is sent; a counter or a nonce that is merely unique is not enough", and say that the argument uses it.

**G2. The page does not say which kind byte `mixed` uses.**
- LINK.md:100 gives `mixed v' = H(mid, 05)` with `mid` as defined for some kind. The code always uses `mid(v, 0x01, r)`, including when it searches for the far end's mixed value inside a session attempt (kind 0x00).
- An implementer who reuses the attempt's own `mid` cannot find a far end that mixed.
- Fix: `mixed v' = H(H(H(v, 03||01), r), 05)`.

**G3. The page does not fix which 15 mixed values `accept` tries** (LINK.md:116-117, 125).
- The code tries `step^a(mixed(step^b v, r))` for every a+b ≤ 4. Only the rs doc ("before and after it together") pins that down.
- Other readings also give 15 values and change the margin.
- Fix: write the set on the page.

**G4. "settled" is a byte of the stored state, but the page never defines it** (LINK.md:173).
- Rules needed to reproduce it:
  - A match under a mixed value in `accept` clears it, and drops the round.
  - Finishing a session sets it.
  - Finishing a round's confirmation clears it.
- I had to guess these to reproduce the reference's state bytes. The guess matched, but it was a guess.
- Fix: add those three rules to the layout row.

**G5. The page does not say where in the handshake hash the "transcript" is taken** (LINK.md:136-137).
- The responder makes its proof before the initiator has seen the reply. So the caller's part of the transcript cannot cover the reply frame, or any frame that carries a proof, yet both ends must give identical bytes.
- Fix: name the point: the hash after the offer and the exchange's reply data, before any frame that carries a proof.

**DOC**

- **D1.** LINK.md:9 says "*Version 4, 13 December 2026." The page is version 5.
- **D2.** cirislink.rs:16-17 says "A fourth blind read found no break and no fault". That contradicts cirislink.rs:20 ("The same read broke one thing") and LINK.md:21-23 ("broke it").
- **D3.** "about one history in 270" (LINK.md:187, cirislink.rs:1599) does not match a measurement. With `LINK_REUSE_SEARCH=20000` I got 54 parted histories out of 20,000, about one in 370. The first three are 122, 434 and 1140, as the test says.
- **D4.** LINK.md:129 and cirislink.rs:360-361 say a first round's value "is a secret only after one session has confirmed under it". But `finish` of a round's confirmation, which has no exchange in it, also sets `proven` (cirislink.rs:581). Test `r5_a_first_rounds_value_is_proven_by_a_rounds_confirmation_alone` shows this; the reference's own test `one_lost_proof...` relies on it at line 1028.
- **D5.** LINK.md:132 and 204-205 say a state that storage "wrote in part" is refused like damage (`Damaged`). A short write is refused as `Malformed`, the same refusal a writer's bad shape gets (test `r5_a_short_write_is_malformed_not_damaged`). Fix: return `Damaged` for a wrong length, or say so.
- **D6.** LINK.md:185 ("with both ends' fresh bytes used twice, an end confirms on its own proof from the attempt in which it took the other role", echoed at :191) states the wrong mechanism. Each end reusing its own bytes does not give this. The end must use as its own bytes the far end's earlier bytes from the other slot, as the tests' fixed FI/FR constants do (test `r5_own_proof_in_the_other_role_needs_the_other_ends_bytes`).
- **D7.** The related-key search (LINK.md:86-89) quotes 42 and 44 rounds of SHACAL-2 key recovery. As far as I remember, higher-order differential distinguishers on the SHA-256 compression function reach 46 and 47 steps (Biryukov, Lamberger, Mendel and Nikolić 2011; Lamberger and Mendel 2011). Those are nearer to this setting, where the differences are in the message words. This is from memory; I could not reach the papers (see UNSURE). "None reaches the full 64" still holds.

**WHAT HELD**

- **Independent implementation.** `reports/link5_claims_impl.py`, written from LINK.md alone, against `reports/link5_claims_dump.rs` (written into `dump.txt`): 645 of 645 values equal.
  - SHA-256 and HMAC-SHA256 with 32-byte keys on 308 lengths: 0 to 299, 511, 512, 513, 1000, 4095, 4096, 4097 and 65537, checked against hashlib.
  - The values of a history: a trade; a clean session; a lost proof; the end that is behind catching up as initiator; a later round over three roads through `RoundJoin::take_later`, with mixed met and shaped flags and a 64-bit device; the first-round and later-round context and value; a round's confirmation in which one end mixed alone; a session that finds the mix; the stored states at four points, check included.
- **What the page leaves undetermined.** Only G2, G3 and G4, plus the bare rules that `trade` and `from_round` refuse all-zero values.
- **Labels and domains.** Every HMAC call checked for which input is the key and which the message. Under v, mid and prk every message starts with its own byte; under kx and under C the secret stands alone.
- **Encodings.** The context and transcript are injective (every variable field carries a length, and the caller's part is the tail). The state is 4+32+32+8 = 76 bytes, and `save` does not reallocate its buffer.
- **The four assumptions.** Each is enough for what its claim uses:
  - PRF: constraints 1, 3, 4 and 6.
  - DUAL, with many known keys on one x: constraint 2. `accept` uses one x under 20 keys, which "any number of them" covers.
  - Related inputs then DUAL by hybrid: constraint 10.
  - Collisions, for the "differ, never confirm" direction.
  - In a round attempt, `accept` uses r under a key derived from r itself. That output is never released, so no assumption is needed for it.
- **Cost of fresh bytes used twice.** Reuse by the initiator is in the reference's tests. Reuse by the responder is as costly, but the page's random network only reuses offers, so I wrote the test: `r5_a_responder_that_answers_twice_with_the_same_bytes_is_parted`. With sessions alone, reuse led to no parting I could find; with rounds it parts the pair.
- **Reference tests.** All 33 tests the page names exist and do what it says, and all pass (70 including the lock's). `halves_that_open_at_different_times_part_nothing` passed with `LINK_HISTORIES=30000`.
  - That random network keeps the one-half rule itself, rebuilding attempts by hand. So it tests the rule as its callers keep it; the reference cannot enforce it across messages, which condition 5 already says.
- **Lean.** `lean Link.lean` exits 0. The seven named theorems exist, use only the axioms propext, Quot.sound and Classical.choice, and state what the page says of them.
- **`exclusive`.** It catches an owner or a device on two roads. It also refuses one device twice on one road (`r5_exclusive_refuses_one_device_twice_on_one_road`), which is stricter than the page and harmless.
- **Panics and loops.** I found no input to `load`, `add`, `accept`, `finish`, `round_context` or `exclusive` that panics or loops. `exclusive` is quadratic in the number of relays.
- **Citations checked.** RFC 9867 is about mixing preshared keys into IKEv2 (published November 2025, lets them change, does not step them). RFC 8784's preshared key is fixed. RFC 4226 section 7.4 is "Resynchronization of the Counter", with a look-ahead window. RFC 6189 keeps rs1 and rs2 to recover lost cache sync. Two notes on ZRTP: it sends IDs of its retained secrets on the wire, and it derives the new rs1 from the whole session rather than by a step. The page's sentences on all four hold.

**UNSURE**

- I could not fetch the papers: eprint.iacr.org refused, and Semantic Scholar, Springer and dblp blocked or rate-limited me. Unverified:
  - Backendal, Bellare, Günther and Scarlata 2023: "feasible" or one-length key sets, the assumptions on the compression function, and whether the secret message may be of any length. x has no upper bound on its length.
  - The SHACAL-2 round counts (Lu, Kim, Keller and Dunkelman 2006; Lu and Kim 2008).
  - Li, Liu and Wang 2024: 39-step semi-free-start collision.
  - Boyd et al. 2021/702, Bellare and Yee 2003, Dolev, Dwork, Waarts and Yung 1993.

  From memory these citations are accurate, apart from D7.
- LINK.md:365 says "So the model has every history the reference has, and more". A model with more histories carries over safety, not the liveness theorems. Constraint 9 limits its PROVED sentence to rounds whose value both ends hold, so I left this to the reviewer of the Lean model.
- In `sha256`, the local arrays `h` and `v` are never wiped. From them `h − v` gives the midstate of the call's first block. I did not settle whether stack reuse keeps both HMAC midstates. This is within the rs header's stated limit.

---

# Part 2. State machine and Lean model

COUNTS: BREAK 0, FAULT 1, OVERSTATED 2, GAP 2, DOC 6

- Test sources: `reports/link5_machine_common.rs` (helpers), `reports/link5_machine_directed.rs` (directed histories d1–d12, x1), `reports/link5_machine_random.rs` (my own random adversary, seven modes), `reports/link5_machine_fuzz.rs` (f1–f4).
- Each is built by joining the helpers and it onto a copy of `cirislink.rs`. Run `./td adv_`, `./tr adv_random`, `./tf adv_fuzz`.
- Knobs for the random adversary: `ADV_N`, `ADV_BASE`, `ADV_EVERY`, `ADV_ROUNDY`.

No break found. With every stated condition kept, nothing parted two ends, no two confirmed ends disagreed, and no refused proof moved a secret.

---

**F1. `proven()` is set by a round's confirmation; the page says only a session sets it.**
- Claim: LINK.md:129 says of `from_round`: "It is a secret only after one session has confirmed under it and been finished." `cirislink.rs:359-361` says the same ("once a session has confirmed under it"). LINK.md:323-324 separates the two: "A round's confirmation gives no key. The first session under a first round's value does."
- Steps: two ends each call `from_round(v)`, `hold_round(r)`, then run a clean round confirmation.
- Observed (`d6_proven_by_a_round_confirmation_alone`): both are `proven()` without any session. `finish` sets `proven = true` for both kinds (`cirislink.rs:581`).
- Effect: condition 3 ties caller behaviour to `proven()`, and the flag flips earlier than the page says. The code's behaviour can be defended, since that confirmation's proofs are under `v`.
- Smallest fix: say "one attempt, a session or a round's confirmation", or set `proven` only when `kind == KIND_SESSION`.

**O1. "A network that repeats the frames of one attempt within that attempt closes nothing" (LINK.md:305-306; `MAX_TRIES` doc, cirislink.rs:214-218).**
- Steps: the initiator offers once. The network delivers that offer frame five times. The honest responder answers each copy, giving up its previous half each time as condition 5 requires, so five replies go out with five proofs. The initiator opens on the first reply.
- Observed (`d2_a_repeated_offer_frame_closes_the_initiators_attempt`):
  - The four later proofs are honest, different and refused, so they are counted. The matching proof then gets `Closed`.
  - The responder's live half refuses the initiator's proof, because it was made for the first reply.
  - Nothing confirms with nothing lost. This is liveness only: the next clean session confirms.
- Nothing on the page tells a responder to answer one offer once, or tells an initiator to look only at proofs that came with the reply it opened on.
- Smallest fix: state both caller rules (answer a given offer's fresh bytes at most once; ignore proofs from replies other than the one opened on). Then the sentence holds.

**O2. The argument that joins the reference to the model is not true as worded (LINK.md:151-157; `Offer` doc, cirislink.rs:322-329).**
- Claim: "it cannot have moved since it made the proof this half is waiting for, because it moves only on a proof, and the only proofs it could accept are ones this half's end made after that."
- Counterexample (`d9_the_far_end_moves_before_this_half_accepts_its_proof`):
  1. The responder makes `pb`.
  2. The initiator opens, which makes `pa`.
  3. The initiator accepts `pb`, a proof made before `pa`, finishes, and mixes the round.
  4. Only then does the responder's half accept `pa`.
- So the far end can move after making the proof this half waits for, by finishing this same attempt. The sentence also leaves out local acts (`hold_round`, `void_round`, load) between a half's end and the far half's acceptance.
- The conclusion does hold; I worked out the missing argument and the runs agree with it:
  1. Per end, halves are disjoint intervals.
  2. A pair of halves that exchanges any proof overlaps in time. Two such pairs cannot cross, because a crossing pair exchanges nothing.
  3. Each local act between halves commutes to a place where the model's precondition holds. `hold` needs settled. `void` needs clear, which a round proof resets. A load is the model's `openA` when a round is held, otherwise identity.
- Smallest fix: replace the sentence with "it has not moved since, except by finishing this same attempt", and add the serialisation argument in about the three points above.

**G1. Condition 6 states the cost of a lost store for steps only. For a held round, one occurrence parts the two ends for good.**
- Claim: LINK.md:256-258, "leaves the two ends two steps apart where one was the most."
- Steps (`d3b_an_unstored_hold_parts_at_once`):
  1. `hold_round`, then `save()`, but the bytes are not stored.
  2. The end answers the round's confirmation and the far end mixes.
  3. The end stops and loads its last stored state, which holds no round.
- Observed: parted for good after a single lost store. For steps the page's numbers hold exactly (`d3_unstored_catch_up_adds_a_step_each_time`): two apart after the first unstored catch-up, parted after the fourth.
- Fix: add the round case to the bullet.

**G2. Keeping two halves at once is a stated condition with no stated cost; breaking it parts the pair.**
- Claim: LINK.md:235-237 asks a caller that "keeps a half as bytes" to keep one half at a time, but does not say what breaking it costs.
- Steps (`d4_two_halves_at_once_parts`):
  1. A round half is kept open as bytes.
  2. A session runs in parallel and finishes at both ends.
  3. The far end voids the round.
  4. The kept half accepts the slow round proof, and `finish` mixes at the current value.
- Observed: parted for good. In the random adversary (`r3_two_halves`), 83 of 1,000 histories failed. Some of those are the driver hitting `NoRound` when opening a round half kept alongside another; the rest did not confirm cleanly.
- Related unstated cost: with initiator reuse, two ends can finish one transcript under two keys (`r1_initiator_reuse`, seed 82). The page names only parting as the cost of reuse.

**D1.** LINK.md:9 is headed "*Version 4, 13 December 2026*" on a page about version 5; the reference says version 5.

**D2.** cirislink.rs:16-20 says "A fourth blind read found no break and no fault", then "The same read broke one thing". LINK.md:21-27 says the fourth read broke it and found five overstated claims.

**D3.** The reason given at cirislink.rs:436-437 ("whether a proof left before it was saved is unknown") is wrong. What is unknown is whether a round proof left after the stored state was written: making a proof changes nothing stored, and `round_clear` is not stored.

**D4.** "about one history in 270" (LINK.md:187). I measured 54 parted in 20,000 seeds with `LINK_REUSE_SEARCH=20000`, which is 1 in 370.

**D5.** The Lean file:
- Its own "WHAT IS NOT MODELLED" (Link.lean:30-43) omits "halves that open at different times", which LINK.md:356-358 lists.
- `never_parted` gives the clean session in one role order only. `never_parted_with_rounds` gives both.

**D6.** `exclusive`: the page says "no device and no owner on two roads" (LINK.md:131, cirislink.rs:688-689). The code also refuses one device twice on the same road (cirislink.rs:700-701; test `x1_one_device_twice_on_one_road`).

---

**WHAT HELD**

- **Baseline:** all 70 reference tests pass. `lean Link.lean` (v4.14.0) checks. Every named theorem rests only on `propext`, `Quot.sound`, and `Classical.choice` where tactics pull it in; no `sorry`, no axiom of its own.

- **My random adversary** (`adv_random.rs`, independent of `staggered_history`):
  - It rebuilds real `Offer` and `Attempt` structs. The network keeps every offer, reply and proof ever sent.
  - What it throws at the ends:
    - deliveries of any of those messages, plus junk bytes;
    - reflection of an end's own offers, replies and proofs;
    - answering any offer, and the same offer several times;
    - opening on any reply or on junk;
    - kind flips;
    - rounds announced with altered values at one end;
    - starts from a proven pair, an unproven pair, and a first round (`from_round`);
    - lazy but conformant storing: crash after `finish`, `hold_round` or `void_round` before the store;
    - crashes at every point.
  - Checks:
    - one key per transcript at both ends;
    - a refused proof changes nothing (value, round, proven, settled);
    - every 10 steps, a clean session from both stored and live states, both role orders.
  - **Conformant mode:** 21,000 histories × 1,000 steps, 0 failures. That is about 140k finishes, about 7k mixes, about 1.6k crossings and about 4.9M loads.
  - **The model's invariant `J`, read off real values at every step:** 2,700 histories (300 normal, 2,400 rounds-heavy), 0 failures. J here means: equal, or one step apart, or one end has mixed exactly at the other's value while the other holds that round, is not clear, and the mixed end holds none and is not settled.
  - **One condition broken at a time** (1,000 histories each):

    | condition broken | histories failed |
    |---|---|
    | initiator reuses fresh bytes | 10 |
    | responder reuses fresh bytes | 2 |
    | two halves at once | 83 |
    | moved proof sent before its store | 1 |
    | a state one store old loaded | 22 |
    | an offer carried across a stop | 0 |

    The last is harmless because the state loaded is the one the offer was made on; the page's ban on it is conservative.

- **Responder reuse alone parts for good** (`d1_responder_reuse_alone_parts`), as LINK.md:233-234 says. The reference has no test for it.

- **"A proof is accepted only in a half that was already there"** is true in the code for both roles and both kinds. Every proof is over both ends' fresh bytes. The borrow prevents any change between `offer` and `open`. `finish` mixes at the current value.

- **Rounds:**
  - `void_round` / `round_clear`: set only at a session `finish` with a round held. Cleared by `answer_round`, `open_round`, `void_round`, and on load. I argued its doc reasoning through every interleaving of who offered when, and it holds.
  - The `Unsettled` guard holds.
  - Kind flips part nothing (`d5`).
  - Both ends giving way parts nothing (`d11`).
  - Reflections change nothing (`d12`).
  - A state loaded from before the round was taken, after the far end mixed it, is refused. A state loaded from after the hold is fine (`d7`).
  - A round `finish` that was not stored, then a crash, is repaired (`d10`).

- **Counts on the page:** `SEARCH` margins (20 trials, 15 by crossing) and the limit of four refused proofs match the page. Repeated proofs and an end's own proof are not counted.

- **Fuzz:**
  - `load`: 400k inputs, never panics. Every state it accepts round-trips, `save(load(b)) == b`. It accepts every flag pattern except held-and-not-settled, and all of those are reachable; (0,0,0) is reached by an unproven end that crosses (`f2`).
  - 20k calls each to `offer`, `answer`, `open`, `open_round` with kind mismatches, and to `RoundJoin`, `round_context`, `exclusive`, `round_split`: no panic, no loop.

**LEAN CORRESPONDENCE**

| Lean item | reference |
|---|---|
| `accept` | `Attempt::accept` own/forward 525-533, refuse 562; the 4-proof limit and own-proof rule missing (listed / the hash) |
| `settle` | `finish` 571-593 (step 577); not finished = attempt dropped |
| `Run.start` | `answer` 400-404, `offer`+`open` 382-386, 484-488, proofs at 415-419 |
| `toX_first` / `toX_later` | accepting the far end's opening proof / its moved proof (560) |
| `Reach.traded` | `trade` 353, `from_round` 368 |
| `crosses` | 537-549 (before + after ≤ SEARCH), exact |
| `raccept` | accept; the crossing branch is 559 |
| `rsettle` | session: 577 / 585 / 591 (clear := held, settled); round: 575, 585-586 |
| `RRun` | as `Run` |
| `RReach.round` | `offer_round` 390 / `answer_round` 410; clear reset 412, 494 |
| `holdX` | `hold_round` 423-428, `take_later` 643-648 |
| `openX` | `answer_round` / `open_round` alone, and `load` (476) with a round held |
| `voidX` | `void_round` 438-443 |
| `J` | no code; checked on real states as above |

- In the reference with no counterpart in the model: `load` (representable as above), the 4-proof limit (acts as a loss), kind/x/junk/reflection (match nothing), `proven` (affects nothing in the machine), round identity.
- In the model beyond the reference: rounds confirm or cross whatever the value. That makes the model a superset. It transfers to the reference because, in J's one-mixed case, the end that did not mix must still hold that same round: its clear is false and it cannot void.
- None of the seven theorems is vacuous; the shipped examples reach two rounds.
- `drop_is_safe` is a snapshot: the far end is on the same chain now. That it cannot mix later comes from `J_of_reach`, not from this theorem.
- I found no reference history without a model counterpart.

**UNSURE**

- Whether a duplicated offer frame (O1) counts as "repeated frames of one attempt" in the authors' sense.
- In the `OldLoad` mode, I did not sort the 22 failures into round cases and step cases; the page covers both only partly (LINK.md:250-253).

---

# What version 6 did

Claims and derivations:

| # | Finding | Version 6 |
|---|---|---|
| O1 | "It cannot have moved since it made the proof" was false | Replaced on the page and in the `Offer` doc: since it made the proof this half waits for, the far end has moved only inside this same attempt, on a proof this half's end made for it and by finishing it. The page says what the Lean model's third part takes and proves. |
| G1 | Fresh bytes must be unknown to anyone before they are sent | Said wherever fresh bytes are named, with the cost of bytes that are only unique: the two ends parted for good. |
| G2 | Which kind byte `mixed` uses | `H(H(H(v, 03 \|\| 01), r), 05)`, also inside a session's search. |
| G3 | Which 15 mixed values `accept` tries | `step^a(mixed(step^b v, r))` for every `a + b` at most 4. |
| G4 | The flag bytes had no rules | A row of the bytes table gives, for each flag, what sets it and what clears it. |
| G5 | Where the transcript is taken | After the offer and the exchange's reply data, before any frame that carries a proof. |
| D1, D2 | Version heading; the reference's head contradicted itself | Version 6 throughout; the head says once what the fourth read broke. |
| D3 | "One history in 270" | Measured again: 54 of 20,000, about one in 370. |
| D4 | A round's confirmation proves a first round's value | As the machine reader's F1. |
| D5 | A short write was `Malformed` | `load` refuses a state of another length as `Damaged`. |
| D6 | The mechanism for an end confirming on its own proof | Stated: it must use the far end's earlier bytes as its own, to an offer that carries its own; random bytes never are. |
| D7 | Nearer results on SHA-256 | The page names the second-order differential results on the compression function, 46 and 47 steps, beside the related-key ones. |

State machine and model:

| # | Finding | Version 6 |
|---|---|---|
| F1 | `proven()` is set by a round's confirmation | The code is kept: that confirmation's proofs are under the value. The page and the reference say "one attempt, a session or the confirmation of a later round", and a test shows it. |
| O1 | A repeated offer closes an attempt | Two caller rules in condition 5 and in the doc of `MAX_TRIES`: answer one offer's fresh bytes once, and look only at the proofs of the reply a half was opened on. A test shows the cost when they are broken and none when they are kept. |
| O2 | The argument joining the reference to the model | As O1 of the other part. |
| G1 | A held round not stored | Condition 6 says one such loss parts the two ends for good. |
| G2 | Two halves at once; two keys from initiator reuse | Condition 5 states both costs. |
| D1, D2 | Version heading; head contradiction | As D1, D2 of the other part. |
| D3 | The reason in `void_round` | Restated: whether a proof for the round left after the stored state was written is unknown. |
| D4 | "One history in 270" | As D3 of the other part. |
| D5 | The Lean file's own list | Now names the flag added in version 6 and the role order of `never_parted`; the third part, halves at different times, is in it. |
| D6 | `exclusive` refuses one device twice on one road | Said on the page and in its doc. |

Version 6 also adds a fourth flag to the stored state, strong, set by `trade` and by nothing else, so that a secret a first round made never counts as two devices having met. The layout is 0x05 and 77 bytes.
