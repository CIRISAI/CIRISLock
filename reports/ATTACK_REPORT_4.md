# CIRISLock version 4: fourth hostile review

Blind: the reviewer was given `README.md`, `cirislock.rs` (version 4, kept as
`history/cirislock_v4.rs`) and `lean/Lock.lean`, and nothing else. Harness: the reference with five
tests appended (`reports/attack4_tests.rs`). Built with `rustc --edition 2021 -O --test`. The run
passed 24 of 24: the 19 original tests and the 5 new ones, each asserting that the weakness is
present. Line numbers refer to version 4. The report is the reviewer's own text.

Version 5 answers every item. What it did with each is at the end.

**Counts:** 0 breaks, 3 faults, 4 overstated. I found no break of the core: the authenticator, the layout and the forgery arithmetic all held.

**Top three:**
1. **F1 (fault).** A sender whose mask counter lags its wiped mask bytes sends the plaintext in the clear. The third review's fault c2 was fixed for the key counter only, so the README sentence "a state whose counters lag its wiped bytes is refused when used" is false.
2. **F2 (fault).** A receiver that reaches 65,536 failures keeps its whole pad until another message arrives. A save taken then writes the whole pad to storage, and `load` accepts it.
3. **O1 (overstated).** Two different pads can have the same print with probability 1, if they differ only in the 12 print-key bits `word61` drops or in the unused trailing byte of an odd-length pad. This is harmless, but the bound as stated is literally false, and its proof assumes both ends hold the same print key without saying so.

---

## F1. A lagging mask counter seals in the clear (fault)

`state_ok` (`cirislock.rs:236`) checks that the mask bytes below `next_mask` are zero. It never checks that the bytes from `next_mask` on are unspent. `emit` (`:277`) refuses a wiped key slot but not a wiped mask range.

So a sender state with the right `next_i` and a lagging `next_mask` (from a torn write or a corrupted field) loads, takes a fresh key slot, and XORs the message with zeros. The receiver refuses it (`mo < next_mask`, so `Forged`), but the plaintext has already left. The receiver side is not affected.

Steps: seal one 32-byte message, `save`, set bytes 18..26 to 16, `load`, then seal.

```rust
let mut st = a_s.save(); st[18..26].copy_from_slice(&16u64.to_le_bytes());
let mut lag = SendPad::load(&st).expect("loads");
let c = lag.seal(b"ATTACK AT DAWN").unwrap();
assert_eq!(&c[HEAD..HEAD + 14], b"ATTACK AT DAWN");
```

Output: `ciphertext body = Ok("ATTACK AT DAWN")`.

**Fix:** bind the mask counter to the key counter.
- When `emit` spends a slot, wipe bytes 0..24 and write the new mask offset into bytes 24..32.
- `all_zero` then tests only bytes 0..24 of a slot.
- `load` requires that offset in the last spent slot to equal `next_mask`.

A weaker stopgap is to refuse at load when the 16 bytes at `mask[next_mask..]` are all zero; that misses lags under 16 bytes. Until a fix lands, cut the README sentence back to the key counter.

## F2. The closed receiver keeps its pad (fault)

The wipe at `:342` runs only on entry with `fails >= MAX_FAILS`. The failure that brings the count to the limit returns `Forged` and wipes nothing.

The README asks for a save after every refusal. A save at that moment stores the whole pad with `fails = 65536`, and `load` accepts it. The test `r4_receiver_at_max_fails_keeps_pad_until_next_message` prints `keys all zero? false mask all zero? false`, and the reloaded state still holds the pad.

**Fix:** after each `fails += 1`, wipe keys and mask once the count reaches the limit. One helper at the five increment sites does it.

## F3. Unwiped copies of a growth round's shares (fault, low)

- `check` copies `public` into `tagged` at `:397` and never wipes it. In a growth round `public` is `round_bytes`, which holds every share and so the whole new pad. `emit` and `open` both wipe their `tagged`.
- `round_bytes` hands the caller a second full copy, and its comment does not say it must be wiped.
- A failed `load` drops its `keys` and `mask` buffers without wiping them.

**Fix:** wipe `tagged` in `check`, say in the `round_bytes` comment that the caller must wipe it, and wipe the buffers on a failed `load`.

## O1. The print bound (overstated)

Test `r4_different_pads_same_print`: an 8193-byte pad, with `bad[7] ^= 0xe0` and `bad[8192] ^= 0xff`. The prints are equal and both receivers confirm.

**Fix:** restrict the claim to pads that "differ in a byte the pad uses and agree on the print key". Then either argue the case of a differing print key or cover the print key with the print.

## O2. "Void the round in every order" (overstated)

A conflicting share that arrives after `take` voids nothing. If a false share arrives first and the true one comes after `take`, the joiner gives a different pad (`r4_conflict_after_take_is_not_a_void`). The stamp catches this in growth rounds and the print catches it for a first pad.

**Fix:** "...in every order in which both arrive before `take`".

## O3. Lean: `view_last_indep` proves nothing (overstated)

The theorem is `(fun _ => r) s = (fun _ => r) s' := rfl`: a constant function is constant. It never mentions `view`, `split` or a count, yet the README cites it as the last-share case of the counting statement.

**Fix:** state the count, or drop the theorem and say in prose that the case is immediate. Also, the Lean header names `CIRISLOCK.md`, not the README.

## O4. The forgery argument in the file head (overstated; the number holds)

"Near-uniform r" after seeing one tag is wrong for a given tag. Given `t`, `r` is twice as likely as usual on each root of `f_d(r) = t` (where `s` would be 0), and the forger can compute those roots. Averaged over `t`, the extra weight adds at most 2^-61. Per half that gives `(p(b+2) + 2^61) / 2^122 < (b+3)/(2^61-1)`, and the square follows.

So the stated bound is right, but the written argument does not prove it. **Fix:** replace that sentence with the averaged count.

Arithmetic checked:

| quantity | value | matches README |
|---|---|---|
| block count b | 149,801 | yes |
| one forgery attempt | 2^-87.61 | yes |
| over 65,536 failures | 2^-71.61 | yes |
| print collision at 1 MiB | 2^-87.61 | yes |
| print collision at 1 GiB | 2^-67.61 | yes |

## Tried, held

- **Layout:** no overlap at any length from 1056 bytes to 2^30, odd lengths included. No byte is both key and mask, and `load` re-imposes the layout.
- **Tag polynomial:** one-to-one across lengths, and the division-free reduction is exact.
- **Binding:** cross-kind, cross-direction, cross-pad, reflection and replay are all refused, because the header is under the tag.
- **Failure budget:** every tag check is counted. The refusals that are not counted all come before any tag work, so there is no uncounted oracle.
- **Receiver rollback:** counters rolled back over wiped bytes are refused or harmless, and counters ahead are refused at load.
- **The print:** nothing leaks from the sealed print, and a road tampered anywhere the print covers makes the receiver close.
- **Growth:** a share swapped, altered, relabelled, or given a wrong `n` or `len` is refused, either by the stamp or by the joiner.
- **Panics:** a 200,000-iteration fuzz of `open`, `check`, both `load`s and `Joiner::add` (`r4_fuzz_no_panic`) found no panic and no loop. Every slice is guarded.

## Unsure

- I did not check that `Lock.lean` compiles; I ran no Mathlib project. Whether the proof of `sum_shift` goes through depends on the Mathlib version.
- "What it seals before the far end confirms is lost" is not quite what the code does. A message refused as `Unconfirmed` spends nothing, so if it is delivered again after the confirmation it opens. That is benign.
- I have no proof of the print bound when an attacker's XOR difference touches the print key's used bits together with pad data. I found no strategy better than about (b+1)/p per half.

## What version 5 did

| # | Finding | Version 5 |
|---|---|---|
| F1 | A lagging mask counter seals in the clear | A spent key slot records the mask counter. `load` refuses a state whose mask counter does not equal the one its last spent slot records, at the writer and the reader. Test `review4_a_mask_counter_that_lags_or_leads_is_refused_when_loaded`. |
| F2 | A closed receiver keeps its pad until the next message | The pad is wiped at the failure that reaches the limit. `load` refuses a closed or poisoned state that still holds pad. Test `review4_a_reader_that_reaches_its_limit_holds_no_pad_at_once`. |
| F3 | Unwiped copies | `check` wipes its copy of the public data; a refused `load` wipes what it read; `round_bytes` says its caller must wipe. Stack copies are still not wiped, and the README says so. |
| O1 | The print bound | The print is a new function: a polynomial over the field of 2^128 elements in which every bit of the pad takes part, the print key and an unused tail included. Its bound is argued at the head of the reference for a pad that differs in any bit, with the changer given every byte but the two print blocks. Tests `review4_pads_that_differ_in_any_bit_have_different_prints`, `review4_the_print_is_linear_in_the_pad_and_the_field_is_a_field`. |
| O2 | "Void the round in every order" | Reworded: every order in which both shares arrive before the pad is taken. Test `review4_a_share_that_comes_after_the_pad_was_taken_voids_nothing_and_the_print_shows_it`. |
| O3 | `view_last_indep` proves nothing | Removed. `view_all_count_eq` states the count with any one of the `n + 1` shares hidden, the last included. The header names `README.md`. |
| O4 | The forgery argument | Rewritten as the count over every key pair, grouped by the tag it shows. The number is unchanged. |
| Unsure | "what it seals before the far end confirms is lost" | Reworded: it is refused there and never exposed. |

The reviewer's fuzz is kept as `review4_no_input_makes_the_reference_panic`, at 40,000 rounds.
