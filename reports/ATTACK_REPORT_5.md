# CIRISLock version 5: fifth hostile review

Blind: the reviewer was given `README.md`, `cirislock.rs` (version 5, kept as
`history/cirislock_v5.rs`) and `lean/Lock.lean`, and nothing else. Its 14 tests are
`reports/attack5_tests.rs` (appended to the reference; 39 of 39 passed, each new test asserting
that the weakness is present). `reports/attack5_checks.py` is its independent field arithmetic,
its recomputation of every number in the README, and an exact best-possible forger in a small
version. `reports/attack5_print_small.py` checks the print argument exhaustively in small fields.
Line numbers refer to version 5. The report is the reviewer's own text.

Verdict: **no break. Counts: BREAK 0, FAULT 4, OVERSTATED 5, GAP 6, DOC 6.** The reviewer notes
that O1 could be argued a break.

Version 6 answers every item. What it did with each is at the end.

## FAULT

**F1. A torn save, with new mask bytes and old key slots, loads and seals the next message in the clear.**
- **Claim:** `cirislock.rs:14-16` "Version 5 answers them: a spent key slot now records the mask counter, and a state whose two counters do not agree with it is refused when loaded". See also `README.md:21-23` (the version 4 fault, "sealed with a mask of zeros, so the message left in the clear") and `README.md:139-140`.
- **Test:** `x_torn_write_with_new_mask_and_old_keys_seals_in_the_clear`.
- **Steps:**
  1. Writer state S1 after the confirmation: next_i 1, next_mask 16.
  2. Seal 64 bytes, giving S2: next_i 2, next_mask 80, slot 1 spent, mask [16,80) zeroed.
  3. Store S2 over S1 so the first 512-byte sector stays old and the later sectors land. The header and slots 0 to 13 then come from S1, and the mask comes from S2. An outsider who can blindly zero the mask range at its known offset gets the same state, because the layout is a public function of the length.
  4. `load` passes every check: the shape is right, slot 0 is spent with record 16 = next_mask, and mask[..16] is zero.
  5. `seal` 55 bytes: slot 1 is a real key, and mask [16,71) is zero.
- **Observed:** all 55 of 55 plaintext bytes leave in the clear, with a valid tag.
- **Why:** the version 5 check compares the counters with the last spent slot. It never looks at the mask at and after next_mask, which is where this tear leaves the zeros. The result is the same as the version 4 fault, by a different route.
- **README:** "Counters and pad bytes must be stored together and atomically" (`README.md:136`) forbids this state, but no consequence is stated. The consequences listed for state faults are reuse and replay, not plaintext in the clear.
- **Smallest fix:**
  - In `emit`, refuse when `mask[next_mask..next_mask+min(len,16)]` is all zero, for len >= 8. A real mask does that with probability at most 2^-64.
  - State that short messages can still leave in the clear after a tear.
  - In README condition 3, state that a non-atomic save can send plaintext in the clear, and require write-new-then-rename or equivalent.

**F2. Copies of pad bytes are freed unwiped on error paths.**
- **Claim:** `README.md:142` "The reference overwrites ... the shares a joiner held, the joined pad it was given ... It does not overwrite copies on the stack, and what round_bytes returns is the caller's to wipe."
- **Test:** `x_pad_bytes_left_in_freed_heap`. It installs a global allocator that scans each freed block for a run of pad bytes.
- **Observed:**
  - `SendPad::load` and `RecvPad::load` (`cirislock.rs:346`, `cirislock.rs:413`) run `let keys = get(b,..)?.to_vec(); let mask = get(b,..)?`. When the mask field is malformed, `?` returns early and the keys copy, holding every unspent key slot, is freed unwiped. Seen: 1 block.
  - `split` (`cirislock.rs:145-147`): when a random string has the wrong length, `last` (the secret XORed with the randoms so far) is freed unwiped. Seen: 2 blocks.
  - `save()` and `round_bytes()` grow their Vec by repeated extends. If the allocator moves the block, the old one, holding keys or shares, is freed unwiped. Not seen under glibc in this run (it grew in place); it depends on the allocator.
- **Smallest fix:** read both lengths before copying, or hold the copies in a type that wipes on drop; wipe `last` before the early return; use `Vec::with_capacity(total)` in `save` and `round_bytes`.

**F3. The planted-leak detector saturates and misses leaks whose counts exceed 254.**
- **Claim:** `README.md:93` "Four planted leaks must be caught by the same detector". The detector at `cirislock.rs:519-536` counts views in u8 with `saturating_add`.
- **Test:** `x_the_leak_detector_misses_leaks_above_255`. Shares 0 and 1 carry a bit that equals bit 0 of the secret with probability 3/4.
- **Observed:** an exact count shows that the view of shares 0 and 1 is distributed differently for even and odd secrets. The detector's comparison of that pair sees nothing, because every view that occurs occurs at least 255 times.
- **Effect:** none on the result for the real split (every count there is 1), and the four planted leaks are still caught. The detector is weaker than it reads.
- **Fix:** count in u32.

**F4. A writer stranded by a tear in the other direction is lost for good, though its true state can be recovered.**
- **Claim:** `README.md:137-138` "A state whose key counter lags its spent slots is refused when used".
- **Test:** `x_torn_write_the_other_way_strands_the_writer`. An old header with new key slots loads.
- **Observed:** `seal`, `stamp` and `confirm` all return PadSpent forever, with 14 slots and about 3.5 KB of mask unused. This is true and safe, but the direction is dead, and neither the code nor the README says so. The newer state can be rebuilt from the bytes alone, because the last spent slot records the mask counter.
- **Fix:** in `load`, when slot next_i is spent, advance next_i to one past the last spent slot, take that slot's record as next_mask, and run `state_ok` again. Otherwise, state the consequence.

## OVERSTATED

**O1. "Never exposed": what a sender seals before its own end has confirmed can be read by an outsider who saw no road.**
- **Claim:** `README.md:97` "A sender may seal at once; what it seals is refused at the far end until that end has confirmed, and is never exposed." The first-meeting caveat at `README.md:150-151` covers only "Someone who controls every road".
- **Test:** `x_a_first_pad_filled_by_an_injector_exposes_what_b_seals`.
- **Steps:**
  1. The outsider reads no road but can deliver one packet on each road; `README.md:170` already grants "Anyone who can deliver one packet". Before the true shares arrive, it sends a share of a pad of its own for every place.
  2. B's joiner is ready, and B takes the outsider's pad. The true shares then arrive too late and void nothing, as designed (`cirislock.rs:158-161`).
  3. B sends its print and seals at once, as allowed. The outsider opens what B sealed.
  4. A's real confirmation reaches B and is refused as Forged, because its key slot differs, not as Conflict. So B does not close, is not told, and keeps sealing. The outsider then confirms itself to B.
- **Observed:** every step above happens as described.
- **Why:** "no outsider saw every road" holds throughout. The README's caveat says "controls", but write access alone is enough. What exposes the messages is that a sender may seal before its own receiver has confirmed. In a growth round the stamp stops this, but only if the caller checks it before calling `pads` (see G2).
- **Fix:**
  - `seal` and `stamp` refuse until the same end's RecvPad has confirmed. Pass the RecvPad, or a token it returns, to `seal`.
  - State that a first pad over roads is open to anyone who can deliver on every road, even reading none.

**O2. "The prints differ, the receivers close."**
- **Claim:** `README.md:168-169` "Tampering with one road while a pad is made voids that pad. The prints differ, the receivers close, nothing is accepted"; `README.md:97` "A receiver that gets a different print closes for good and wipes its pad."
- **Test:** `x_a_difference_in_the_key_slots_is_forged_not_conflict`. The difference puts one bit into every A-to-B key slot.
- **Observed:** every confirmation is refused as Forged and counted. B's receiver never sees the print, never closes and keeps its pad, while A keeps sealing. It closes only after 65,536 failures. "Nothing is accepted" does hold. The reference's own test `review4_a_share_that_comes_after...` already accepts Forged as an outcome.
- **Fix:** "the receivers close, or never confirm".

**O3. Code comment: "a stored state that claims [confirmation] is refused by `load`".**
- **Claim:** `cirislock.rs:749-750` "(only a test inside this file can; a stored state that claims it is refused by `load`)".
- **Test:** `x_a_stored_state_that_claims_confirmation_loads`. For a pad that differs from the far end's, set confirmed, next_i 1 and next_mask 16, and zero slot 0 (with record 16) and mask[..16].
- **Observed:** the state loads with `confirmed()` true. `load` refuses only the case next_i == 0. This agrees with `README.md:141` (whoever can write the state can switch off the print check) and contradicts the comment.
- **Fix:** reword the comment.

**O4. The list of what is not wiped is incomplete.**
- **Claim:** `README.md:142` "It does not overwrite copies on the stack, and what round_bytes returns is the caller's to wipe."
- **Why:** the sentence reads as the full list of exceptions. Also not wiped:
  - What `save()` returns: the whole remaining pad. It is the caller's to wipe, and nothing says so.
  - The heap copies in F2.
  - The `print` field of SendPad and RecvPad, which survives Drop and a close. By the print argument it is uniform and says nothing without W, so the risk is low.
  - The plaintext `open()` returns.
- **Fix:** list them.

**O5. "Nothing is spent on a refusal."**
- **Claim:** `cirislock.rs:466` "Nothing is spent on a refusal."
- **Why:** at the 65,536th refusal, `fail()` wipes that direction's whole pad (`cirislock.rs:430`), and every counted refusal uses up budget. The README says this elsewhere (`README.md:165`); the comment does not.
- **Fix:** "no key slot or mask byte is spent on a refusal before the last".

## GAP

**G1. Nothing requires or checks that the two ends take different roles. If both take the same role, every pad byte is used twice and no one is told.**
- **Claims:** `README.md:95` "One writer per direction"; `README.md:85` "Each end has one sender and one receiver"; `README.md:135` "Two devices must never share a pad".
- **Test:** `x_two_ends_with_one_role_use_every_byte_twice`. Both ends call `pads(.., Role::A, ..)`.
- **Observed:** both confirm, and both seal under the same key slot and the same mask bytes. c1 XOR c2 = m1 XOR m2, and two tags under one key allow forgery at will. Each receiver refuses the other's messages as NotForThisPad, which costs nothing and is not counted. Neither confirms, and neither closes.
- **Gap:** how roles are chosen is not stated anywhere.
- **Fix:** the same as O1: seal only after the same end's receiver has confirmed, which never happens under a role collision. Also state that roles must differ and are agreed out of band.

**G2. Nothing ties a growth round's stamp check to the use of its pad, and the README tells the caller that stamped data travels in the clear.**
- **Claims:**
  - `README.md:113-115` "The receiver checks the stamp when every share has arrived. A share that was altered ... voids the round".
  - `README.md:159-160` "Stamped data travels in the clear by design".
  - `cirislock.rs:387-389` "prove the origin of data that is NOT hidden (it travels beside the stamp). ... A growth round is admitted with ONE stamp over Joiner::round_bytes".
- **(a)** When `check()` returns Forged, the code voids nothing. The joiner can still be taken, `pads()` accepts any bytes, and the sender may seal at once (O1).
- **(b)** In a growth round the stamped data is `round_bytes`, which is the whole new pad. A caller who follows "travels beside the stamp" sends the pad in the clear.
- **Fix:** state that round bytes never travel. Give the joiner a `take_checked(&mut RecvPad, stamp)` that takes only after the check passes.

**G3. Saving "after" an open or a refusal leaves a crash window that replays a message or returns a failure to the budget.**
- **Claims:** `README.md:134-135` "Each end must save its whole state (save) before a sealed message leaves or after one is opened or refused"; constraint 4's condition "the failure count is never rolled back".
- **Replay:** a reader that opens a message, passes the plaintext on and crashes before saving comes back from its newest stored state and opens the same message again.
- **Lost count:** a reader that crashes between a refusal and its save loses that count. An attacker who can make the device restart gets one uncounted attempt per restart.
- **Why:** the writer side has the right order (save before release); the reader side does not.
- **Fix:** the reader saves the advanced state before releasing the plaintext, and saves the incremented failure count before computing the tag.

**G4. The whole state is saved after every message and every refusal, so a 46-byte forgery forces a durable write of half the pad.**
- **Claim:** `cirislock.rs:400` "to be stored durably after every accepted message AND every failure"; also `README.md:134`.
- **Cost:** at the 1 GiB cap a receiver's state is about 512 MiB. The 65,536 bad messages of `README.md:165` (3 MB) then force about 32 TiB of durable writes, enough to wear out flash. This is not stated.
- **Fix:** keep the counters and the failure count in a small record that is saved alone, and state what a save of the pad bytes costs.

**G5. A stored state can be changed blindly to send plaintext, and the README names a smaller harm.**
- **Claim:** `README.md:140-141` "whoever can write it can switch off the print check."
- **What a writer of the state can also do:**
  - zero the next mask range, so messages go out in the clear (F1);
  - replace the pad with one it knows, then read everything sealed and forge anything to the reader;
  - reset the failure count;
  - set confirmed (O3).
- **Note:** the first needs only the ability to change the state, not to read it.
- **Fix:** state the full consequence.

**G6. The minimum pad size is not stated.**
- `pads()` refuses anything below KEY + 4·SLOT_EVERY = 1,056 bytes (`cirislock.rs:292`); `README.md:77` gives only the cap. A growth round of 2 shares needs at least 1,056 bytes each.
- **Fix:** state it.

## DOC

- **D1.** `README.md:118` "A round is at most 1 MiB of shares." `round_bytes` adds 18 bytes (name, count, length), and `stamp` refuses data over MAX_LEN, so a round of exactly 1 MiB of shares cannot be stamped (`x_a_round_of_one_mib_of_shares_cannot_be_stamped`). The most is 1 MiB − 18 bytes, which is at most (2^20 − 18)/n bytes of new pad per round of n shares.
- **D2.** `cirislock.rs:44-45` "the pairs on which a forgery succeeds weigh at most p·(b+2)/2^122 where s is not zero, and at most 2^-61 more where it is."
  - Read strictly, this is wrong: the pairs with s = 0 can weigh up to Pr[s = 0] = 2^-60.
  - The true decomposition, which gives the same final number: count every pair at base weight w(r)·2^-61. Then the successful pairs weigh at most p(b+2)/2^122, since each seen t has at most b+1 roots and r = 0 counts twice. The extra weight that s = 0 carries adds at most 2^-61. The total is still below (b+3)/p.
  - Reword.
- **D3.** `README.md:97` "confirm each other with probability at most (N/16 + 8) / 2^128". The event that matters is one receiver confirming a far pad that differs, because it then opens messages. The bound is proved for that event, per receiver. "Confirm each other" (both at once) is a smaller event. Reword.
- **D4.** `README.md:97` "A sender may seal at once". `seal` refuses until the sender has sent its own confirmation (`cirislock.rs:384`). "At once" means without waiting for the far print.
- **D5.** `README.md:96` "both reviews' forgery, crash, guessing, reflection and tampered-road attacks". Four reviews are named above it.
- **D6.** `cirislock.rs:126-128` "a real slot's are, with probability 2^-192" is correct (24 bytes). The README never says that a real slot is taken for spent with that probability, in which case it would refuse, which is safe. Optional.

## What held

**Forgery bound (constraint 4, `cirislock.rs:34-50`).**
- **The code computes the stated polynomial** (`x_tag_is_the_stated_polynomial`): checked against % and powers at 8 lengths. `red()` agrees with % on 200,000 values up to 2^124.
- **Distinct data give distinct polynomials:**
  - Same length gives the same block count and a one-to-one block map.
  - A different length changes the leading coefficient or the degree, since len >= 30.
  - The difference has no constant term, so after subtracting (t − t') it is nonzero, with at most b+1 roots.
- **Non-uniform key words:** r and s are 61 bits reduced mod p, so zero has weight 2^-60. My own derivation gives success <= p(b+2)/2^122 + 2^-61 < (b+3)/p, even when the forger's choice depends on t.
- **Exact best-possible forger in a small version** (p = 127, 7-bit words, zero counted twice, any b+1 roots allowed). The bound holds and is nearly tight:

  | b | best forger | bound (b+3)/p |
  |---|---|---|
  | 1 | 0.0273 | 0.0315 |
  | 2 | 0.0377 | 0.0394 |
  | 3 | 0.0464 | 0.0472 |
  | 5 | 0.0621 | 0.0630 |
  | 8 | 0.0853 | 0.0866 |

- **Two halves:** the posteriors are independent given (t1, t2). The best success over the forger's choices is at most the product of the two halves' maxima, and the sums factor.
- **Many attempts on one slot:** a failure reveals only "not these r". On the path where every attempt fails, each attempt is a function of t, so the union bound applies.
- **Numbers:**
  - b at MAX_LEN = ⌈(2^20+30)/7⌉ = 149,801.
  - One attempt: 2^-87.61, below 2^-87.
  - 65,536 attempts: 2^-71.61, below 2^-71.
  - 65,536 × 46 bytes = 3,014,656, which is "about 3 megabytes".
- **The tag's leak:** per half, s is about 2^-61 from uniform in statistical distance. Between two plaintexts it is at most 2^-61 per half, since Pr[t = x] = 2^-61(1 + μ_d(x)), so 2^-60 for both halves. "About 2^-60" holds.
- **The confirmation's plaintext:** the print p depends on the key slot bytes, because the print covers them. W makes p uniform and independent of every other byte, so the authenticator's precondition still holds.

**Print bound (constraint 5, `cirislock.rs:52-77`).**
- **`gf_mul` is multiplication in GF(2)[x]/(x^128+x^7+x^2+x+1), bit i = x^i:**
  - 20,000 random products agree with long division, and a^(2^128) = a (`x_gf_mul_agrees_with_long_division_and_fixed_vectors`).
  - Four fixed vectors agree with an independent Python implementation (`checks.py`).
  - The modulus passes Rabin's irreducibility test.
- **The code computes D_1·K^(b+1) + ... + D_b·K^2 + W·K, short block first:** checked by direct evaluation with powers at every length from 1,056 to 1,095 (`x_print_is_the_stated_polynomial`).
- **The two cases:** checked by hand, and exhaustively in small fields (`printsmall.py`). The changer was given D and p and allowed every difference and every c. The worst count of K values is exactly b+1 when k = 0 and b+2 when k ≠ 0, out of 2^m − 1. This was checked in GF(2^3) with b = 1 and 2, and in GF(2^4) with b = 1. The constant term p·k is right.
- **Total:** given D and p with p ≠ 0, K is uniform over the nonzero values, and Pr[p = 0 or K = 0] < 2^-126. The total is (b+2)/(2^128−1) + 2^-126 < (b+7)/2^128 <= (N/16+8)/2^128.
- **Numbers:** 1 MiB gives 2^-112.0 (below 2^-111); 1 GiB gives 2^-102.0 (below 2^-101).
- **Repeated confirmations:** the first one whose tag passes decides (match or poison). The changer's value c on each try is independent of K given what it sees, so the total stays within the bound.
- **Pad shapes:** I found no shape where the argument fails.
  - Minimum pad: 64 blocks, no short block.
  - Odd lengths: the short block comes first. When the remainder is odd, its last byte belongs to no direction but is in the print.
  - Lengths that differ at the two ends are refused by the joiner.

**State rules.**
- Rolling the counters back over wiped bytes loads only at a consistent earlier pair, which then refuses with PadSpent or Replayed. Counters that are ahead or mismatched are refused at load.
- Prefix tears, where the later sectors are lost, are refused. Torn reader states are refused, or stuck and safe.
- A real slot is taken for spent with probability 2^-192 (24 zero bytes). A spent slot is always seen as spent.
- Dead states hold no pad, a closed state loads only if it is all zero, and confirmed with next_i 0 is refused.

**Before the tag.**
- Every path that computes a tag (`open`, `check`) counts a failure on a mismatch. The free refusals (NotForThisPad, Malformed, Replayed, Unconfirmed, a stamp passed to `open`) do no tag work.
- `x_structured_fuzz` sent 60,000 headers with the right pad and direction, counters and offsets near the live ones, and every kind. Nothing was accepted, and a refusal changed nothing in the saved state except the failure count, by at most one.
- A timing observer can learn whether the receiver has confirmed and whether a counter is below next_i. Both are public in the headers anyway.

**Joiner and split.**
- Any arrival order, with repeats, gives the same pad.
- A conflicting share before `take` poisons the round in every order; after `take`, nothing voids it.
- A wrong n, index or length is Malformed and poisons nothing.
- `round_bytes` and `take` refuse before every share is in.
- 20,000 random joiner sequences ran with no panic.

**Layout** (`x_layout_at_every_length`). Checked at every length from 1,056 to 8,192 with position-coded pads, and to the cap by the code's own arithmetic:
- the four parts are disjoint, and none touches the first 32 bytes;
- together with the one unused byte of an odd remainder, they cover [32, N) exactly;
- A's send part is B's receive part.

**Panics.** No panic and no loop under:
- their fuzz and mine;
- every truncation of a saved state;
- every length field set to edge values;
- `pads` at every length from 0 to 1,199.

**Lean (`lean/Lock.lean`).**
- It checks with `lake env lean` (exit 0), and there is no `sorry`.
- `#print axioms` on `view_count_eq`, `view_all_count_eq`, `join_split` and `views_equinumerous` shows only propext, Classical.choice and Quot.sound.
- It is not vacuous: I instantiated it at ZMod 2 with n = 2.
- The theorems say what `README.md:93` says: with one share hidden, each view arises equally often, for any number of shares over any finite commutative group, and `view_all_count_eq` covers the last share too. As the README says, there is no probability measure and no link to the bytes.
- Constraint 1 does not cover a growth round's stamp, which is a function of every share. Its leak is the tag leak above, about 2^-60, and the README does not claim otherwise.

**Test count:** 25 tests, as `README.md:35` says.

## What I am unsure of

- **O1 could be argued a BREAK.** Every stated secrecy condition holds (no one saw every road), and "never exposed" fails. I filed it as OVERSTATED because `README.md:150-151` already concedes a man-in-the-middle at a first meeting over roads, and an outsider who can deliver on every road is close to that. The README should say which it means.
- **F1 needs either a tear that lands later sectors before earlier ones, or someone who can write the state.** How likely such a tear is depends on the storage stack, and the README's atomicity condition forbids it.
- **F2's reallocation copies were not seen with glibc here.** Other allocators move blocks.
- **I did not run a 1 GiB pad** (memory); the cap was checked by arithmetic only.

## What version 6 did

| # | Finding | Version 6 |
|---|---|---|
| F1 | A torn save seals the next message in the clear | A stored state ends with a check keyed by the pad's print. A state made of pieces of two saves, or changed by someone who cannot read it, is refused as `Damaged`. Test `review5_a_torn_or_blindly_changed_state_is_refused`. |
| F2 | Copies freed unwiped on error paths | `load` copies nothing until the state has passed every check; `split` wipes on its early return; `save` and `round_bytes` allocate once. |
| F3 | The leak detector saturates | It counts in 32 bits, and the reviewer's leak is a fifth plant it must catch. |
| F4 | A tear the other way strands the writer | Such a state is now refused when loaded. The README says the direction is then finished. |
| O1 | "Never exposed" | `seal` and `stamp` take this end's own receiver and refuse until it has confirmed. The README states what remains: a first pad is made with whoever filled its every place (condition 5). Tests `review5_an_end_seals_only_when_its_own_receiver_has_confirmed`, `review5_a_first_pad_is_made_with_whoever_filled_every_place`. |
| O2 | "The receivers close" | Reworded: each receiver closes or never confirms. |
| O3 | A comment about `load` | Removed; the README lists what a reader of the state can do. |
| O4 | What is not wiped | Listed in full; the print is wiped when a pad is dropped. |
| O5 | "Nothing is spent on a refusal" | Reworded. |
| G1 | Roles | The same rule as O1: two ends with one role never confirm and never seal. The README says roles differ and how they are agreed. |
| G2 | The stamp and the pad | `Joiner::take_stamped` takes a growth round's pad only if the stamp checks. The README and the code say the stamped bytes of a growth round never travel. |
| G3 | The reader's save | Stated: the reader saves before it acts on a message, and what a stop between a refusal and its save gives away. |
| G4 | The cost of saving | Stated, with the numbers. A small record for the counters is owed. |
| G5 | What a writer of the state can do | Stated in full, and narrowed: a writer who cannot read the state is refused by the check. |
| G6 | The smallest pad | `MIN_PAD`, 1,056 bytes, stated. Test `review5_sizes_at_their_edges`. |
| D1 to D6 | Wording | Corrected. |
