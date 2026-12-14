# CIRISLock version 7: seventh hostile review

Blind: the reviewer was given `README.md`, `cirislock.rs` (version 7, kept as
`history/cirislock_v7.rs`) and `lean/Lock.lean`, and nothing else. Its 7 tests are
`reports/attack7_tests.rs` (appended to the reference; all passed, each asserting that the
weakness it names is present). Line numbers refer to version 7. The report is the reviewer's
own text.

Verdict: **no break and no fault. Counts: BREAK 0, FAULT 0, OVERSTATED 2, GAP 2, DOC 2.** The
reviewer was unsure whether the first item should count as a break: the page did not forbid
the use that it attacks. It is answered as if it were one.

O1 (OVERSTATED, high). A growth round shows who the far end is only at the end that checks the stamp. At the end that makes the stamp, the new pad has nothing behind it but its roads, and the stamp can be made over bytes the caller chose.

Claims:
- README.md:212-213: "The print says two ends hold one pad. It does not say who they are. Contact does, and so does a growth round: its stamp is under a pad already held, and is made only over shares the stamping end itself holds."
- README.md:99, cirislock.rs:31-32 and 125-126: a round's stamp is one "which no call makes over bytes of the caller's choosing".

How it works:
- `stamp_round` gives the stamping end whatever its joiner holds, with no check of where the shares came from (cirislock.rs:514-522).
- `Joiner::add` accepts any `Share`, so the caller chooses every byte the ROUND stamp covers.
- Nothing on the page says the stamping end must be the end that split the round. README.md:136 ("Each end computes them from the shares it holds") reads as if both ends gather shares from roads.

Steps:
1. B makes the round and sends the shares to A by two roads.
2. An injector who reads no road is first on both roads to A.
3. A calls `stamp_round` and gets the injector's pad.
4. At B, `take_stamped` refuses with Forged and counts one failure, but A already holds the new pad.
5. The injector plays role B on that pad and both confirmations pass. A seals, and the injector opens it.

This is the version 6 attack shape again, at the stamping end.

Observed:
- `o1_growth_round_stamper_takes_the_injectors_pad`
- `o1_a_round_stamp_over_bytes_of_the_callers_choosing`: an arbitrary 54-byte document, cut into two "shares", gets a ROUND stamp, and `take_stamped` at the far end accepts it.

Smallest fix, either of:
- Make `stamp_round` split the round itself, taking `secret` and `random` and returning the shares to send, so a stamp is only ever made over shares this end generated.
- Or state as a condition that the stamping end must be the end that split the round, and change README.md:213 and :99 to say so. At present only the checking end is protected.

O2 (OVERSTATED, proof as written). The print argument hands the changer the far print.

Claims:
- cirislock.rs:83-84: "Give the changer more than it has: every byte of the pad but K and W, and p too", together with "let c be any value the changer names" (:80-82).
- cirislock.rs:97-98: "It does not rest on the tag or the mask of the message that carries the print."

How it works:
- In this model the changer holds the far-to-near mask bytes.
- It decrypts the far end's own sealed confirmation and reads p_far.
- It names c = p_far XOR p. The far end then compares p_far with p + c, which is equal every time. The success probability is 1, not (b+7)/2^128.
- The bound likely still holds in reality, because c is chosen only from the ciphertexts. Those are one-time-padded, so c is independent of K and W. But that is exactly reliance on the mask of the confirmations, so the sentence at :97-98 is false and the argument as written proves nothing.

Observed: `o2_the_print_argument_as_written_gives_the_changer_the_far_print`.

Smallest fix: require c to be chosen independently of (K, W). Withhold the confirmations' mask bytes from the changer's gift, and argue that c depends only on one-time-padded ciphertexts. Strike "or the mask".

G1 (GAP). Nothing says how a growth round's terms are agreed, and the type system does not tie a growth round to an old pad.
- Who splits a round, and how the two ends agree its pad_id, n, len and new roles, is never stated. O1 depends on the first of these.
- `Joiner::growth` and `Joiner::new` differ only by a flag the caller picks. A checking end that builds the same shares with `Joiner::new` gets the pad by `take()` with no stamp.
- So "a growth round admitted by anything but its own stamp" is prevented only by caller discipline. The page should say so (README.md:94, 138-139).

G2 (GAP, kind confusion). `open` returns `Ok(vec![])` both for a confirmation sent again and for an empty sealed message.
- cirislock.rs:593 and :615 document this; README.md says nothing.
- The confirmation "may be sent again at any time" (cirislock.rs:475). The layer above then gets an empty "message" that the writer never sealed, which is at odds with constraint 4's "what the reader accepts is what the writer sealed".
- Observed: `g2_a_confirmation_and_an_empty_message_open_alike`.
- Fix: return the kind, or `Option<Vec<u8>>`.

D1 (DOC). Refusal names:
- `Closed` (cirislock.rs:141) is documented as "too many forged messages were received". It is also returned by a sender closed with `close()`, closed by `may_send`, or whose receiver hit the limit. Observed: `d1_closed_without_any_forgery`.
- `Malformed` is also returned by `pads` for a joined pad of valid length whose print fails `check_key_ok` (cirislock.rs:362). That refusal means "run the round again", not "malformed".

D2 (DOC).
- README.md:202-205 lists "three things it hands out are the caller's to wipe". `split` returns a fourth: its shares, which together are the whole pad. The splitting end of every round holds them.
- README.md:107 says "Each sends its print once", while cirislock.rs:475 says it "may be sent again at any time". The README sentence is meant for ends of the same role; say that.

---

WHAT HELD

- **Lean.** `Lock.lean` checks under Lean v4.14 / Mathlib. `#print axioms` for `view_count_eq` and `view_all_count_eq` shows only propext, Classical.choice and Quot.sound. It proves what README.md:115 says, and no more; the page states its limits (no probability measure, no link to the Rust) honestly.
- **Numbers, recomputed.** All agree:
  - b = 149,801 blocks.
  - One forgery attempt is about 2^-87.6, and 65,536 attempts together about 2^-71.6.
  - Print bound at 1 MiB: 2^-111.9998 by the code's formula, 2^-111.9998 by the README's. At 1 GiB: 2^-101.99999 by both.
  - 3,014,656 bytes to close a pad; 32 TiB of writes; 524,279 bytes a round at n = 2.
  - `save`'s capacity is exact, so no reallocation leaves copies of pad bytes behind.
- **Forgery argument.** I checked it in full: the root count (including r = 0), the excess weight at s = 0, and the two halves multiplying even when the forger adapts its choice to both tags. It is sound.
- **Print argument, k ≠ 0 case.** Correct: the constant term is p·k and Q(0) = 0.
- **`red` and `gf_mul`.** `red` folds correctly for every product that occurs. `gf_mul` uses the standard reduction polynomial.
- **Kind confusion.** Each of the four genuine kinds, relabelled to all 256 kind values, is refused by `open`, `check` and `take_stamped`, and nothing is taken.
- **ROUND stamp tampering.** Every single-bit flip of a ROUND stamp is refused, and the genuine stamp then still works.
- **Failure budget.** 65,536 forgeries through `take_stamped` alone close the receiver and wipe its pad (`held_kind_relabels_and_round_fuzz`).
- **Torn states.** 3,000 random cut points × 2 directions × both halves, mixing a save before a seal and a stamp with a save after: none loaded (`held_torn_states_random_cuts`).
- **Misuse refused.** Reflection, same-role pairs, a receiver from another pad passed to `seal`, a first-pad joiner passed to `stamp_round`, and a growth joiner passed to `take` are all refused.
- **Edges, by reading.** Integer edges in `admit`, `load`, `get` and `state_ok` cannot panic, and work on hostile input is bounded by MAX_LEN or by the input's own size.
- **Limits the page already states** (checked, not findings): rollback, writers to the store, a first pad filled by an injector, and the uncounted attempt per forced restart.

UNSURE

- **O1 as a BREAK.** O1 is a BREAK if the reader takes "the sender then sends ONE stamp over all of them" (README.md:134) to allow a stamping end that did not make the shares. Nothing on the page forbids that.
- **Injected growth shares at the checking end.** One injected share costs the checking end one count against the old pad's failure budget, even though the stamp was genuine. The page's general "line noise counts as attack" may be meant to cover this.

---

## What version 8 did

| # | Finding | Version 8 |
|---|---|---|
| O1 | The end that made a round's stamp took the round's pad from a joiner, and so from the roads | `stamp_round` is gone. `SendPad::split_round` makes the shares and the stamp in one call, at the end that drew the new pad. No call gives the stamping end a pad from shares. Test `review7_the_end_that_stamps_a_round_made_it`. The README no longer says a round's stamp is made over no bytes of the caller's choosing: the caller draws the pad. It says who holds the pad before any share leaves. |
| O2 | The print's argument gave the changer the far print | Written again for what the changer sees: the sealed prints, whose masks and key slots it does not hold. The argument now says it rests on those. The same game is counted over every pad of a field of 16 elements, with the masks hidden and with them given (`review7_the_print_argument_counted_on_a_small_field`). The bound is unchanged. |
| G1 | How a round's terms are agreed; nothing ties a growth joiner to an old pad | The README states who makes a round, that its terms travel with the shares and are covered by the stamp, that a name is new, that each end keeps its role, and that which kind of round it is, is the caller's to say. `split_round` refuses the name of the pad it stamps under. |
| G2 | A confirmation and an empty message opened alike | `seal` refuses an empty message and `open` refuses a sealed message that says it is empty, so what opens empty is the far end's print and nothing else. Test `review7_what_opens_empty_is_a_print_and_nothing_else`. |
| D1 | `Closed` and `Malformed` said less than they meant | `Closed` is documented for each way a half closes. A pad whose print would key an empty check is refused as `Unfit`, by `pads` and by `split_round` before anything is spent. Test `review7_refusals_say_what_happened`. |
| D2 | The shares `split` returns are the pad; "sends its print once" | The README lists the shares among what the caller wipes, and says a print may be sent again. |
| Unsure | An injected growth share costs the old pad a counted failure | Stated in the README and at `take_stamped`. |
