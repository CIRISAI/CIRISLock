# CIRISLock version 8: eighth hostile review

Blind: the reviewer was given `README.md`, `cirislock.rs` (version 8, kept as
`history/cirislock_v8.rs`) and `lean/Lock.lean`, and nothing else. Its 5 tests are
`reports/attack8_tests.rs` (appended to the reference; all passed, each asserting that the
weakness it names is present). Line numbers refer to version 8. The report is the reviewer's
own text.

Verdict: **no break and no fault. Counts: BREAK 0, FAULT 0, OVERSTATED 2, GAP 3, DOC 2.**

Version 9 answers every item. What it did with each is at the end.

---

COUNTS: BREAK 0, FAULT 0, OVERSTATED 2, GAP 3, DOC 2

My test module is `reports/attack8_tests.rs`, and `cirislock_b5.rs` is `cirislock.rs` with that module appended. Build with `rustc --edition 2021 -O --test cirislock_b5.rs -o tb5 && ./tb5 blind5 --nocapture`. All 5 of my tests and the reference's 37 pass. My tests assert that each weakness is present. Peak memory was 137 MB and the run took 42 s. The Lean check copy is `LockCheck.lean`.

---

**O1. The print bound covers one guess. There are two ends, so the changer gets two.**
- **Claim.** README.md:128: "an end confirms the far pad with probability at most `(N/16 + 8) / 2^128`". cirislock.rs:121-125 gives the same as `(b + 7) / 2^128`, and adds: "The first print that opens at an end decides for good, so later tries add nothing."
- **Argument.** In both cases (k = 0 and k ≠ 0), each end confirms exactly when the changer names one and the same unknown d. Only a known term differs between the ends:
  - A, opening B's print, needs c = d + E_BA[o].
  - B, opening A's print, needs c' = d + E_AB[o'].
  - The argument bounds a single naming. A changer can try g1 at B first. Whether B then confirmed shows on the wire: per README:258-259 the kind of each message is visible, and a confirmed B sends SEALED kinds. If B confirmed, d is now known and A falls at once. If not, the changer tries g2 at A.
  - So P[A confirms] is the mass of the top two values of d given the view. That is up to 2(b+1)(1+ε)/2^128, not (b+7)/2^128. "Either end confirms" has the same bound. "Later tries add nothing" holds per end, not across ends.
- **Test.** `b5_two_ends_give_the_changer_two_guesses`. It uses the file's own GF(16) game, exhaustive over 2^20 pads, with difference (k=0, w=1, E1=1), so d(K) = K^4 + K, a linearised polynomial with kernel GF(4):
  - one guess wins 262144/2^20 = 4/16, the file's asserted limit;
  - two guesses win 524288/2^20 = 8/16;
  - in GF(2^8) with b = 15, d = K^16 + K gives two guesses 32/256, more than the analogue (b+7)/256 = 22/256.
- **What survives.** I recomputed 2(b+1)(1 + 2^-30)/2^128 with `python3 -I`:
  - 1 MiB: 2^-111.00002;
  - 1 GiB: 2^-101.00000002.
  So both headline exponents ("below 2^-111", "below 2^-101") still hold, by a hair. The formula does not.
- **Fix.** State the bound as about `2(b+1)/2^128 ≈ N/(8 · 2^128)`. Either for "either end", or per end with the cross-end play named.

**O2. The headline names three conditions; proof of origin needs more.**
- **Claim.** README.md:3-6: "Secrecy and proof of origin ... Its safety rests instead on three things anyone can name: that no outsider saw every road, ... random ..., never used twice."
- **Argument.** Proof of origin for a first pad also needs that nobody *filled* every road (condition 5, README:236-243): an injector who reads nothing breaks it. It also needs the store to be unwritable by anyone else (condition 3, README:207-216). The page lists five conditions two paragraphs later (README:53-56). The lead promises three.
- **Fix.** "rests on five things", or restrict the lead to secrecy.

**G1. The print argument models a narrower game than the protocol allows.**
- **Claim.** cirislock.rs:89-95: "the changer adds any value c it likes to a sealed print on its way, and the end that opens it confirms exactly when p' = p + c", and "It chose the difference before it saw anything made from the pad." Also README:128 ("It takes a changed sealed print at its worst, as if it always opened"). Three gaps:
  - **(a) Header rewrites are not covered.** The header's counter, mask offset and direction are the changer's to rewrite, because the tag is "counted as opened". The receiver then XORs the body with its mask at the header's offset, not at the sender's. So the opened value is p' + E + c only when the offset is unchanged. The argument does not cover a print read under another offset, a reflected near print, or a fabricated body. I worked these cases: each reduces to naming d, or to naming a sum that holds an unseen mask block. I believe the bound survives, but the text does not say so, and the small-field test models only same-offset addition.
  - **(b) The premise is not enforced by the code.** Nothing stops the drawer of a first pad from calling `confirm()` before its shares reach the far end. The same goes for the maker of a growth round, before sending shares. The changer then sees a sealed print before choosing the difference. Conditioning on that body keeps the argument's bijection, so I believe it is harmless, but the premise is false as a protocol fact.
  - **(c) The listed view omits the round stamp.** "What the changer has" lists only sealed prints. In a growth round, the round stamp is a tag over every share, so over the whole new pad. It travels before the new prints. Its weight drifts per half by up to (b'+2)/2^61 ≈ 2^-43.8 (b' = 149,801), not the 9/2^61 the argument uses. That is negligible, but it is not counted.
- **Fix.** Restate the game: the opened value is body ⊕ (receiver mask at the named offset). The changer may choose the difference after seeing bodies. Include the round stamp's weight. Or require that prints are sent only after the far end reports holding every share.

**G2. Growth-joiner hygiene: work before parsing, and impossible terms.**
- **Claims.** README:287-288 (challenge 5: "An input to ... `take_stamped` ... that makes the reference ... loop or spend pad"), README:153-159 (terms are learned from the shares; one joiner per name), cirislock.rs:293-300.
  - **(a) `take_stamped` copies before it reads the stamp.** It builds and wipes the full round bytes (up to 1 MiB) before it reads any byte of the stamp's header. A 46-byte stamp naming another pad is then refused `NotForThisPad`, and the refusal is not counted. Measured: 500 such stamps took 30.8 ms in `take_stamped` against 2.9 µs in `check`, about 10^4 times the work per byte the attacker sends.
  - **(b) `Joiner::growth` accepts terms no round can have.** It takes n·len above MAX_LEN − 18 and len below MIN_PAD. Such a joiner fills: I built 64 × 1 MiB. `take_stamped` then copies all 64 MiB before refusing `Malformed`, uncounted.
  - **(c) One share can pre-empt a round.** Terms are learned from shares and joiners are kept one per name. A single injected share carrying the true name and other terms therefore makes every true share `Malformed`. The round is never admitted, rather than "voided". The denial of service is already stated, but this mechanism is not.
- **Test.** `b5_take_stamped_copies_before_it_reads_the_stamp` asserts `fails() == 0` throughout, the oversize joiner refused `Malformed`, and that the genuine stamp still takes.
- **Fix.** In `take_stamped`, parse and admit the header (pad, direction, kind, counter range, `len == ROUND_HEAD + n·len`) before building the round bytes. `Joiner::growth` should refuse len < MIN_PAD and n·len > MAX_LEN − ROUND_HEAD. The layer should key joiners by (name, n, len).

**G3. Nothing keeps round names unique.**
- **Claim.** README:155-157: "A round's name is new: never used for a pad between these two ends ... If both ends make a round at once, those are two rounds with two names."
- **Argument.** Nothing provides or checks this. `split_round` refuses only the name of the pad it stamps under. The joiner end cannot tell a name the far end reused, or a name it chose itself in a simultaneous round. With a naive rule such as old_id + 1, simultaneous rounds collide. Each end then takes the other's round under the same name it gave its own (both are admitted by valid stamps). The result is two different pads under one name at each end. There is no byte reuse, but layers that key by name end in Conflict, or count failures against the wrong pad.
- **Fix.** Partition the name space by the maker's role. Have `Joiner::growth` (or the page) refuse a name this end made or holds.

**D1. A skipped slot does not record the mask counter.**
- **Claim.** README:221: "a spent key slot records the mask counter as it stood when the slot was spent". cirislock.rs:422-425 says the same.
- **What happens.** A reader that skips a message wipes the skipped slot whole (`accept`, cirislock.rs:655), so that slot records 0. A state rolled to just past a skipped slot with mask counter 0 passes `state_ok`. Only a writer can make that state, and the page already disowns writers, so this is a wording finding.
- **Test.** `b5_a_skipped_slot_records_zero_not_the_mask_counter`.
- **Fix.** "a slot spent by use records ...; a skipped slot is wiped and records 0", or spend skipped slots with the current mask counter.

**D2. The `Closed` doc names a case that returns `Conflict` first.**
- **Claim.** cirislock.rs:175-177: `Closed` covers "this end's own receiver ... met a different print".
- **What happens.** `may_send` (cirislock.rs:543) returns `Conflict` on that event, and `Closed` only on later calls. Separately, `confirm()` keeps working on such a sender. That agrees with README:227-228's "next seal or stamp", but the README does not mention `split_round`, which also closes.
- **Fix.** Name `Conflict` for the first refusal, and list `split_round`.

---

**WHAT HELD**
- **Reference tests.** All 37 pass; the count of 37 is correct.
- **Lean.** `Lock.lean` builds on a local Mathlib (Lean v4.14.0). `#print axioms` on `view_count_eq` and `view_all_count_eq` shows only propext, Classical.choice and Quot.sound. It proves what README:124 says: equal counts with any one share hidden, the last included, in any finite commutative group, and nothing more. n = 0 is trivially covered.
- **Forgery argument.** I checked it step by step:
  - the degree count;
  - the double weight of s = 0, giving the bound (b+3)/(2^61−1);
  - the product over the two halves (it factorises because the halves are independent);
  - b = 149,801, one attempt 2^-87.6, lifetime 2^-71.6.
  - `red` is exact for every reachable input (I bounded it by hand), and the GCM polynomial is irreducible.
- **Print algebra.**
  - Short block first: the coefficient of D_b after substitution is k(K+k).
  - No confirmation can reach the last block, because confirmations use at most 16·slots mask bytes out of at least 224·slots.
  - For k = 0, K is independent of the bodies (a triangular bijection on W and the masks).
  - For k ≠ 0, d is uniform given the bodies and tags (a bijection on masks and D_b, then a sum over key slots using the tag weights).
  - The weight bounds [2^-122, 2^-122(1+9/2^61)^2] hold for 46-byte data.
  - The drift (1+9/2^61)^(2^24) − 1 ≈ 2^-33.8 is below the stated one part in 2^30, and slots at the cap are 2^21 − 1.
- **Small-field game.** `b5_small_field_game_over_more_differences` runs the file's game over 3,000 more random differences:
  - k = 0: worst 4/16, at the asserted limit;
  - k ≠ 0: worst 1/16, against an asserted limit of 3/16.
- **Numbers.** These are all correct: 3 MB to close (65,536 × 46 bytes), 512 MiB per save and 32 TiB to close at the cap, 2^-59 for `Unfit`, (bytes/7/2^61)^2 for the state check, (2^20 − 18)/n per round, and MIN_PAD 1,056.
- **Tag leak.** A tag's statistical leak is at most 2^-61 per half, whatever the degree, so README:262-263's "about 2^-60" holds for round stamps too.
- **Code paths, read in full:**
  - kind confusion: a round stamp is refused by `check` and `open`, a relabelled kind fails the tag, a stamp fed to `open` is refused `Malformed` uncounted;
  - reflection, including a growth round reflected to its maker;
  - same-role ends: identical confirmations leak nothing, and nothing is ever sealed;
  - counter and offset edges;
  - `may_send` gating for `seal`, `stamp` and `split_round`;
  - the closed and poisoned rules for both halves in `load`;
  - wiping on every path, including the Vec growth in `tagged`, `save` (exact capacity) and `split`;
  - no-spend on every refusal inside `split_round`.
- **Fuzz.** `b5_structured_fuzz`: 60,000 iterations with header fields set to edge values, over sealed messages, stamps and round stamps, through `open`, `check`, `take_stamped` and `load` (length fields set to edges, check made again). No panic, and nothing but the genuine input was ever accepted.

**UNSURE**
- **O1 in the true field.** I could not construct a degree-(b+1) difference in GF(2^128) that actually exceeds (b+7) with two guesses. Linearised polynomials need degree 2^j ≤ b+1, which gives 2^(j+1): 65,536 against 65,541 at 1 MiB. So O1 is a gap in the proof, shown concretely only in small fields.
- **G1 (a) and (b).** I believe both are harmless by my own reductions, but they are not machine-checked.
- **Tag-failed tries.** Whether the receiver's observable reaction to tries that fail the tag gives the changer anything beyond O1. My estimate is under 2^-120 a try.

---

# What version 9 did

| # | Finding | Version 9 |
|---|---|---|
| O1 | The print's bound counted one try where the changer has one at each end | The argument is written for a try at each end, the second made knowing how the first went. The bound is twice what it was, and the small-field game counts two tries. |
| O2 | The first lines named three conditions where proof of origin needs five | The first lines name five. |
| G1 | The print's game let the changer add to a sealed print and no more | The argument is written for any header and any body the changer gives an end, and for a changer that sees bodies before it chooses. |
| G2 (a) | A round's stamp was read after every share had been copied | `take_stamped` reads and checks the stamp's header before it looks at the shares. |
| G2 (b) | A growth joiner took terms no round can have | `Joiner::growth` refuses a length below the least pad and a round longer than the largest. |
| G2 (c) | One injected share could set a round's terms | A joiner is told the road a share arrived by, and takes a share only from the road of its place. |
| G3 | Nothing kept two rounds from one name | A round's name ends in its maker's role, so two ends that make rounds at once never give them one name. |
| D1 | A skipped key slot recorded zero, not the mask counter | A key slot passed over records the mask counter as a slot used does. |
| D2 | `Closed` named a case that returns `Conflict` | The call that finds this end's own receiver holding a different pad returns `Conflict` and closes; later calls return `Closed`. The page says so. |
