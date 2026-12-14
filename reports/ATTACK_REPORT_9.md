# CIRISLock version 9: ninth hostile review

Blind: the reviewer was given `README.md`, `LINK.md`, `cirislock.rs` (version 9, kept as
`history/cirislock_v9.rs`), `cirislink.rs`, `lean/Lock.lean` and `lean/Link.lean`, and nothing
else; its lens was the lock. Its 7 tests are `reports/attack9_tests.rs` (appended to the
reference; all passed, each asserting that the weakness it names is present). Line numbers
refer to version 9. The report is the reviewer's own text.

Verdict: **one break, of a property this page stated, and no fault. Counts: BREAK 1, FAULT 0,
OVERSTATED 2, GAP 5, DOC 3.** The break costs no secret and no origin: two pads that gave the
two ends opposite roles let two rounds take one name.

Version 10 answers every item. What it did with each is at the end.

---

COUNTS: break 1, fault 0, overstated 2, gap 5, doc 3

**What I ran.**
- `rustc --edition 2021 -O --test cirislock.rs`: all 44 tests pass.
- `lean/Lock.lean` checks clean through grace-sched. `#print axioms` on `view_count_eq`, `view_all_count_eq` and `join_split` shows only propext, Classical.choice and Quot.sound.
- I read the theorem statements. `view` and `viewAll` blank one share and show every other share, the last share included. The equal fiber counts are what README row 1 says.
- I wrote 7 tests (`reports/attack9_tests.rs`). All pass, and each one demonstrates its finding.
- A 60,000-step fuzz of `take_stamped`, `check`, `open` and `split_round` found no panic.
- Copies only: `blind6_tests.rs` (kept as `reports/attack9_tests.rs`), appended to the reference as `lockb.rs`.

Ranked by severity. The one BREAK sits fourth because its impact is low.

---

**G1 — GAP (high). The save-before-send rule names only sealed messages, but stamps spend key slots too.**
- **Where:** README.md:240 says "A writer saves its whole state (`save`) before a sealed message leaves." cirislock.rs:551 says "BEFORE it lets sealed bytes leave the device." The page itself uses "sealed" for `seal` and for prints, and keeps stamps separate.
- **What goes wrong:** a writer can follow that rule literally and never load a state older than the newest it stored. It stamps data, stops before saving, restarts, and stamps other data under the same key slot. That is two tags under one key.
- **Demonstrated:** `blind6_a_writer_that_saves_only_before_sealed_messages_gives_away_a_key_slot`. An outsider withholds both stamps and solves r and s for each half; the data differ only in the last 7-byte block, so the solve is linear. It then forges a stamp over "public notice: device 4 is trusted", and `b_r.check` returns `Ok(())`. A round's stamp is exposed the same way.
- **Fix:** "A writer saves before anything it makes leaves: a confirmation, a sealed message, a stamp or a round's stamp." Apply the same wording to `SendPad::save`.

**O1 — OVERSTATED (medium-high). A growth round does not prove who is speaking under the grown pad.**
- **Where:**
  - README.md:209-212: "That gives integrity. … One moment of contact protects what was traded then and proves who is speaking afterwards."
  - README.md:288-291: "It does not say who they are. Contact does, and so does a growth round".
- **What goes wrong:** the stamp makes the far end take the bytes the maker drew. But anyone who read every road of that round also holds those bytes. Under the grown pad they can confirm, seal and open as either end, and no stamp is needed for that.
- **Demonstrated:** `blind6_a_watcher_of_every_road_of_a_round_speaks_as_either_end_under_the_grown_pad`. B opens "from A: pay the watcher", and the watcher reads what B seals to A.
- **Fix:** "A growth round says who drew the new pad. Whoever saw every road of the round holds it too, and can read and speak as either end under it."

**O2 — OVERSTATED (medium). The print bound's proof counts two tries, but the changer gets up to 65,537 at each end.**
- **Where:**
  - cirislock.rs:100-105: "the tag is counted as passed … So the changer has TWO tries".
  - cirislock.rs:173-174: "It does not rest on what a tag proves: every try is counted as opened."
  - README.md:140, the same wording, marked "PROVED on paper".
- **What goes wrong:** counting every try as opened is not the changer's strongest position. In the code, a try whose tag fails is refused as `Forged`, counted, and leaves the end open for the next try.
- **Demonstrated:** `blind6_a_refused_try_leaves_the_end_open_for_the_next`. After 5,000 refused tries the end is neither confirmed nor closed, and the next try opens and only then decides.
- **Consequence (argued):** without using the tag, the changer has 65,536 refused tries plus one that opens, at each end, plus one per forced restart. That gives about 2^16 × (N/8+8)/2^128: about 2^-85 at the 1 GiB cap and 2^-95 at 1 MiB, not the stated 2^-100 and 2^-110. The stated figures are very likely still true once the tag is used: a try confirms only if its tag also passes on the end's own print, which is a forgery. But then the argument does rest on what a tag proves.
- **Fix:** either add that step (bound, for each try, the chance that its tag passes and its body confirms), or state the bound with the factor (MAX_FAILS + 1) per end and mention restarts.

**B1 — BREAK, of the page's own challenge 5 (low impact). Two rounds under one name, with every stated rule kept.**
- **Where:**
  - README.md:335-339, challenge 5: "two rounds under one name, made by two ends that kept their roles and never used a name of their own twice".
  - README.md:125-128: roles are agreed per pad, "by the order of their names, say".
  - README.md:191-192: "two ends that make a round at the same moment make two rounds with two names".
- **History:** X and Y hold first pad 77 (X is A, Y is B) and first pad 88 (X is B, Y is A). Y's first round under 77 and X's first round under 88 are both role-B rounds, so both are odd, and both are named 1001. Both are admitted.
- **Demonstrated:** `blind6_two_rounds_one_name_when_two_pads_give_the_ends_opposite_roles`.
- **Impact:** the two pads are still told apart by (name, direction) in every header. The stated property fails; no secrecy or origin is lost.
- **Fix:** make roles fixed per pair for every pad as a rule, not an example; or make a name unique per pair by more than its low bit.

**G2 — GAP (low-medium). A round may take the name of any other pad the pair still holds.**
- **Where:** cirislock.rs:652 and :362 refuse only the name of the pad the round is made under. README.md:194 says uniqueness comes from "a count kept beside the pad", which reads as one count per pad.
- **History:** under pad 1000, which was grown from 77, B's first round is named 77. Both ends then hold two live pads named 77 with the same roles.
- **Demonstrated:** `blind6_a_round_may_take_the_name_of_a_pad_the_pair_still_holds`. B's next messages under the two pads have byte-identical 30-byte headers. Handing a message to the wrong receiver is a counted forgery; storage keyed by name would collide.
- **Fix:** a round's name differs from every pad the pair holds or has held, first pads included. The count is kept per end, for the pair, across all its pads. Also say what a name is unique among when a device has several peers.

**G3 — GAP (low). Received shares are not listed among the things the caller must wipe.**
- README.md:277-281 lists four things the caller wipes. `Joiner::add` takes `&Share` and clones it (cirislock.rs:332).
- The shares a receiving end got off its roads, a growth round's included, are together the new pad. Only the shares that `split` and `split_round` return are listed.
- **Fix:** add "the shares handed to `add`, once added".

**G4 — GAP (low; argued, not tested). Combining a strong and a weak pad is not specified.**
- README.md:152: "Pads from both are XORed". No function does it, and no rule says which strong bytes are used, at what offsets, with what lengths, or that those strong bytes are then spent.
- If the same strong bytes go into two combinations, someone watching every road knows W1 ⊕ W2. Two messages at one mask offset under the two pads then give m1 ⊕ m2.
- **Fix:** state those rules.

**G5 — GAP (low).** The two ends must number their roads the same way, and README.md:228-229 never says how. If they don't, every share is refused as `WrongRoad`. That fails safe: no pad is made.

**D1 — DOC.** README.md:207-209 says a stamp "of another kind … is refused on its own 46 bytes, uncounted". `admit` reads and counts the counter and mask offset (cirislock.rs:714-723) before `admit_stamp` checks the kind (:779). So a wrong-kind stamp with an out-of-range counter or offset is counted. Demonstrated: `blind6_a_stamp_of_another_kind_is_counted_when_its_counter_is_out_of_range`. Similarly, `open`'s comment "one that did tag work is counted" (:740) leaves out these probes, which are counted without any tag work.

**D2 — DOC.** README.md:269 says "A state whose key counter lags its spent slots is refused when used". That holds for a writer. A reader refuses only messages for the spent slots and opens the next one. Demonstrated: `blind6_a_reader_whose_key_counter_lags_still_opens_what_comes_next`.

**D3 — DOC.** README.md:350 says "Kept by the node: its pads and counters. Nothing else." The page itself also requires the node to keep a round-name count (:194), joiners and the shares they hold (:198), and messages held back while a round is in flight (:223).

**Checked and found sound:**
- The forgery bound's derivation, including the double weight at zero and that each half's bound holds for any d′ the forger picks.
- The k = 0 and k ≠ 0 cases of the print argument, apart from O2.
- Prints never reach the last block.
- The state check against accidents.
- What `load` refuses.
- Wiping on every error path.
- Refusal order.
- The parity checks for round names.

---

# What version 10 did

| # | Finding | Version 10 |
|---|---|---|
| G1 | The rule to save before sending named only sealed messages; a stamp spends a key slot too | A writer saves before anything it made leaves: its print, a sealed message, a stamp, or a round's shares and stamp (README condition 3, `SendPad::save`). |
| O1 | A growth round was said to prove who speaks under the new pad | It says who drew the new pad. Whoever saw every road of the round holds it too and can read and speak as either end under it (README, the growth round and condition 5). |
| O2 | The print's bound counted one try at each end; a try a tag refuses leaves the end open | The argument counts every try an end is given: at most `2^16 + 1` at each end and one more for each stop before a refusal was stored. The bound is `(2^16 + 1 + s) (N/8 + 8) / 2^128`: below `2^-94` at 1 MiB and `2^-84` at the cap, with `s` below `2^15`. |
| B1 | Two pads that gave the ends opposite roles let two rounds share a name | Roles are fixed for the pair, the same for every pad it shares: the end whose name sorts first is A. |
| G2 | A round could take the name of another pad the pair holds | A round's name differs from every pad the pair holds or has held, first pads included; each end keeps one count for the pair. Names are unique within a pair. |
| G3 | Received shares were not among the things the caller wipes | They are, once handed to `add`. |
| G4 | Combining a strong and a weak pad was not specified | One length, byte for byte from the start, a new name, and the bytes of each spent by it; what reuse gives away is stated. |
| G5 | How the two ends number their roads was not written | In the road report's order, at both ends; ends that differ make no pad. |
| D1 | A stamp of another kind was counted when its counter was out of range | Code: `admit_stamp` reads the kind before the counter and offset, so such a stamp is refused uncounted (`review9_a_stamp_of_another_kind_is_refused_uncounted_whatever_its_counter`, which fails on version 9). `open`'s comment names the counted probes. |
| D2 | A lagging key counter is refused when used, said of both halves | Said of the writer; a reader refuses a spent slot and opens the next. |
| D3 | The node keeps more than its pads and counters | The round-name count, joiners in flight with their shares, and messages held back while a round is in flight are listed. |

The reviewer's tests are in the reference as `review9_*`; six of them pass on both versions,
because what they show is answered by a rule or a sentence, not by code.
