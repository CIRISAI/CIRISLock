# CIRISLock version 6: sixth hostile review

Blind: the reviewer was given `README.md`, `cirislock.rs` (version 6, kept as
`history/cirislock_v6.rs`) and `lean/Lock.lean`, and nothing else. Its 9 tests are
`reports/attack6_tests.rs` (appended to the reference; all passed, each asserting that the
weakness it names is present), and its fuzzing is `reports/attack6_fuzz.rs`. Line numbers refer
to version 6. The report is the reviewer's own text.

Verdict: **two breaks. Counts: BREAK 2, FAULT 0, OVERSTATED 1, GAP 3, DOC 1.** Both breaks are
in what version 6 had added to answer the fifth review: the check on stored states, and the
stamp that admits a growth round. The core held: the split, the forgery bound, the print.

Version 7 answers every item. What it did with each is at the end.

**B1. BREAK: a state changed by someone who cannot read it still loads, and the next message leaves in the clear.**
- Claims:
  - README.md:153-156: "A state ... which someone changed without being able to read it, is refused when loaded, but for a chance of about (bytes/7/2^61)^2."
  - README.md:228, challenge 5.
  - cirislock.rs:365-368 and 137-139 (`Damaged`).
  - README.md:34-37 lists five conditions that no code can refuse. This would be a sixth.
- Why it fails: the check's key is the print, and the print is stored in the state it checks, at a fixed public offset (26..42 for a sender, 30..46 for a receiver). `state_check` sets s1 = s2 = 0 and takes r1, r2 from the print. If a writer sets the print field to all 0x00 or all 0xFF, `word61` gives r = 0. Then `tag` = acc·0 + 0 = 0 for every body. So a writer who sets the print field to 0x00 or 0xFF and the check to zero can change any other byte, without reading anything, and the state loads.
- The cheapest attack, `b1_blind_writer_zero_print_makes_any_state_load`, uses only public offsets:
  1. In the sender state, zero the print, the check and the next mask range. That range's place follows from the pad length and the header counters, the same input the reference's own review5 test uses.
  2. In the receiver state, zero the print and the check. `may_send` needs the two prints to be equal, and both are now zero. The `confirmed` flag survives.
  3. Both states load. `seal` then emits the plaintext in the clear. The far end refuses it as `Forged`, but only after the plaintext has left the device.
- `b1_blind_writer_resets_failure_count`: the same edit, with an all-0xFF print, resets `fails` from 5 to 0. So whoever can make blind writes gets unlimited forgery attempts, and constraint 4's 2^-71 total no longer holds. The test also asserts `state_check([0xff;16], any) == 0`, which means erased flash reads as a valid check key.
- `b1_blind_writer_replaces_whole_state`: the general form. A writer swaps in states made from a pad of its own with the public API, and the victim seals to it. No check computed from the state alone can stop this.
- Smallest fix: refuse a print whose 61-bit words reduce to 0 or have s = 0. That stops only the zero-key trick. The real fix is one of two:
  - key the check with a secret held outside the writable store, such as a device key;
  - or reword the claim: the check catches accidents (torn writes, bit rot), and an attacker who can write the store counts as one who can read it.

**B2. BREAK, if the sender stamps public data an attacker chose: an ordinary stamp passes as a growth round's stamp.**
- Claims:
  - README.md:124-126: "The receiver takes the new pad only through the stamp ... That gives integrity."
  - README.md:183-184: "so does a growth round, whose stamp is under a pad already held."
  - cirislock.rs:217-218.
- Why it fails: `stamp` and the growth-round stamp share the same kind (`STAMP`) and the same key slots. `round_bytes` is just pad_id | n | len | shares concatenated. `take_stamped` accepts any `STAMP` whose public data equals those bytes.
- `b2_ordinary_stamp_admits_a_growth_round`:
  1. The attacker writes a "public document" shaped like round bytes for pad 500, n = 2, len 1056, made from shares of its own.
  2. A stamps it as ordinary data, which the page allows ("prove the origin of data that is not hidden").
  3. The attacker withholds that stamp from B's `check`, fills B's joiner with its shares, and hands the stamp to `take_stamped`. The stamp checks.
  4. B takes the attacker's pad. The attacker confirms with B's print, B seals "for A only", and the attacker opens it.
- What it needs: B is running a round whose (pad_id, n, len) the attacker can predict, and the attacker gets its shares in first. That is the same race as condition 5, which the page says growth rounds do not have.
- Smallest fix: give growth stamps their own kind byte, for example `ROUND = 3`, through something like `SendPad::stamp_round(far, &Joiner)`. `take_stamped` should accept only that kind, and `check` should refuse it.

**O1. OVERSTATED: README.md:153-158 and cirislock.rs:365-370 ("changed without being able to read it ... is refused").**
This is the sentence-level side of B1. The defence stops accidental tearing. It does not stop an adversary who can write but not read. The README's own list of things a reader of the state can do (README.md:159-162: "says the prints matched ... failure count is reset ... next mask bytes are zero") is all reachable by a blind writer.

**G1. GAP: opening any later message while a growth round is still waiting kills the round.**
- `g1_a_later_message_kills_a_pending_round`: the stamp's counter falls below `next_i`, so `take_stamped` returns `Replayed`.
- The page says shares "travel by their roads in any order" (README.md:120-124). It never says the receiver must hold back every later message until all shares have arrived, or lose the round. The first rule only shows up indirectly in README.md:205.
- Fix: say so in the README. Alternatively, have the sender stamp only after the receiver acknowledges that it holds every share.

**G2. GAP: `Joiner::take` gives a growth round's pad without its stamp.**
- README.md:83 and 124-125 say the receiver takes the new pad only through `take_stamped`. The joiner does not know whether it is building a first pad or a growth pad, so plain `take()` works on a growth round (`g2_take_bypasses_the_stamp`).
- Fix: a constructor flag such as `Joiner::new_growth` that refuses `take()`, or an explicit "MUST" in the README.

**G3. GAP: an end whose own receiver is poisoned or closed keeps its sender's half for good.**
- That half can never seal again (`may_send` refuses), but every `save` still writes it to storage (`g3_sender_keeps_its_half_after_own_receiver_is_poisoned`).
- The page's wiping list in README.md:171-177 covers only the receiver.
- Fix: wipe the sender's half when `may_send` sees `poisoned` or a closed receiver, or state the gap.

**D1. DOC: two ends that took the same role do use the same bytes twice.**
- README.md:94 says "never confirm and never seal", and constraint 3 says "a byte is used once". But `confirm()` is not gated, so both ends send a confirmation under A-to-B slot 0 and mask bytes 0..16 (`d_same_role_confirm_reuses_slot`).
- This is harmless here because the plaintexts are equal prints, so the ciphertexts are byte-identical. Constraint 3 should still say it applies only to ends with distinct roles.

**WHAT HELD**
- **Reference tests:** all 29 pass, in 7.9 s.
- **Lean (`lean/Lock.lean`):** it builds on the given Mathlib with no errors. `#print axioms` shows only propext, Classical.choice and Quot.sound for `view_count_eq` and `view_all_count_eq` (a copy of the file with `#print axioms` added). The file proves what the README says it proves, and its listed limits (no probability measure, not tied to the Rust code) are stated honestly.
- **Forgery argument (cirislock.rs:43-61):** I re-derived it. Distinct data give distinct polynomials with no constant term. The bound p(b+2)/2^122 + 2^-61 < (b+3)/(2^61-1) holds. Squaring for the two halves is valid because the per-t bound is a sum over t of a maximum, so it survives a joint choice of d' across both halves. The union over adaptive attempts is valid because every attempt before the success fails, so the forger's attempt sequence is fixed in advance.
- **Numbers, recomputed in `numbers`:**
  - b = 149,801;
  - one attempt below 2^-87.6, and 65,536 attempts below 2^-71.6;
  - print bound 2^-111.9999 at 1 MiB and 2^-101.99999 at 1 GiB;
  - MIN_PAD = 1056;
  - 46 × 65,536 = 3.01 MB to close a pad;
  - 32 TiB of writes at the 1 GiB cap;
  - tag leak about 2^-60 (2^-61 per half);
  - test count 29.
- **Print argument (cirislock.rs:63-91):** I re-derived both cases. With k = 0 the difference is a nonzero polynomial with no constant term, degree ≤ b+1. With k ≠ 0, multiplying by K gives constant term p·k, degree ≤ b+2. `print_of` matches the formula, including a short first block. `gf_mul` matches its stated modulus.
- **Wiping:** I traced every allocation in `emit`, `open`, `check`, `save`, `load`, `pads`, `split`, `Joiner` and `take_stamped`. Capacities are exact in `save`. The only reallocations copy just the public 30-byte header. Every error path wipes what it copied. Only stack copies remain, and the page states that.
- **Fuzzing (`reports/attack6_fuzz.rs`):** 300,000 structured state mutations (counters, flags, length prefixes, key/mask split, fails), resealed two-thirds of the time, then used through `open`, `check`, `confirm`, `seal`, `stamp` and `save`. Plus 200,000 hostile joiner and share sequences through `add`, `round_bytes`, `take_stamped` and `take`. No panic, and no unbounded work.
- **Attacks I reasoned through and found refused or already stated:**
  - replay, reorder, reflection, relabelled direction;
  - confirm-before-seal reordering, which recovers once the confirmation arrives;
  - counter and offset probes (counted as failures);
  - rollback, which is a stated condition;
  - first-pad injection, which is condition 5;
  - torn states that keep the print field.

**UNSURE**
- B2 depends on the sender stamping data an attacker chose and on the round's (pad_id, n, len) being predictable. If the maintainers treat that as misuse, it becomes a GAP plus an OVERSTATED claim at README.md:183-184. I called it a BREAK because the page forbids neither.
- Timing and what the compiler does to the "branch-free" code (README.md:250) were not examined. The page already says this.

## What version 7 did

| # | Finding | Version 7 |
|---|---|---|
| B1 | A state changed by someone who cannot read it loads | The claim is withdrawn. The check is stated as a guard against accidents: a state stored in pieces, or damaged. The README says that whoever can write the stored state owns the pad, able to read it or not, and that a check which held against a writer needs a key the store's writer cannot reach, which is owed to the device. A print that would key an empty check is made by no pad and accepted in no state. Test `review6_the_state_check_is_for_accidents_and_has_no_empty_key`, which also shows the whole-state replacement that nothing here refuses. |
| B2 | An ordinary stamp admits a growth round | A growth round has a stamp of its own kind, made only by `SendPad::stamp_round` over the shares a joiner holds. `check` refuses that kind, `take_stamped` accepts no other, and the kind is under the tag. Test `review6_an_ordinary_stamp_admits_no_growth_round`. |
| O1 | The sentence side of B1 | Reworded as above, in the README and at `state_check`. |
| G1 | A later message opened first loses a pending round | Stated in the README and at `stamp_round` and `take_stamped`. Test `review6_a_message_opened_before_a_round_is_complete_loses_the_round`. |
| G2 | `take` gave a growth round's pad without its stamp | `Joiner::growth` makes a joiner whose `take` refuses (`WrongTake`); its pad comes only with the stamp, at both ends. |
| G3 | A sender whose own receiver closed kept its half | It is closed and wiped at its next `seal` or `stamp`, or at once by `close`; a closed sender's stored state holds no pad. Test `review6_a_sender_whose_own_receiver_closed_keeps_no_pad`. |
| D1 | Two ends with one role | Constraint 3 says it is for ends that took different roles, and the page says the two confirmations of same-role ends are the same bytes. |
