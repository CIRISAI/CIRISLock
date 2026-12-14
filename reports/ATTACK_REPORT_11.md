# CIRISLock version 11: eleventh hostile review

Blind: the reviewer was given `README.md`, `LINK.md`, `cirislock.rs` (version 11, kept as
`history/cirislock_v11.rs`), `cirislink.rs`, `lean/Lock.lean` and `lean/Link.lean`, and nothing
else; its lens was the lock. Its 2 tests are `reports/attack11_tests.rs` (appended to the
reference; both passed, each asserting what it names). Line numbers refer to version 11. The
report is the reviewer's own text, with the path of its working directory left out.

Verdict: **no break and no fault. Counts: BREAK 0, FAULT 0, OVERSTATED 2, GAP 3, DOC 3.** The
count of tries in the print's argument followed one history, where a print that opens and
differs closes its end and the tries at the other end may be made knowing when. The reviewer
argued this from the text and built no counterexample.

Version 12 answers every item. What it did with each is at the end.

---

COUNTS: break 0, fault 0, overstated 2, gap 3, doc 3

I found no break and no fault. Two of the gaps carry real risk (G1, G2). The rest are wording.

**What I checked and found sound**
- **Build and tests:** `rustc --edition 2021 -O --test cirislock.rs` builds and all 53 tests pass (10 s).
- **Lean:** `lean/Lock.lean` checks clean against Mathlib. `#print axioms` on `view_count_eq` and `view_all_count_eq` shows only propext, Classical.choice and Quot.sound.
- **Lean against the README:** the theorem statements match what the README claims for constraint 1, as counting statements over a finite commutative group. The share order (`Fin.snoc r (last s r)`) matches `split`.
- **Numbers recomputed:**
  - b = 149,801 blocks gives one forgery try below 2^-87.6, and 2^16 tries below 2^-71.6.
  - The print bound comes to 2^-94.4 at 1 MiB and 2^-84.4 at 1 GiB.
  - 65,536 × 46 bytes is about 3 MB, and 65,536 × 512 MiB is 32 TiB.
  - The game runs count 256+7 = 263 and 9+8 = 17 differences, as the README says.
- **The print and the authenticator:** the K² coefficient of the last block is k(K+k), as stated. "At least 224 mask bytes per slot" holds at `MIN_PAD`. The two-try game in `review8_…` tries fixed pairs (a, b), but with one failure history that equals adaptive play.
- **Shares, roads and state:** I found no wrong road, swap, late-share or kind/length path that differs from the page. Wiping on every failure path and every load and torn-state refusal behave as the code comments say. `Vec` growth in `emit`, `open` and `finish_stamp` frees only header bytes.

---

**O1 — OVERSTATED (medium; argued, not demonstrated).** The print bound's "how many tries" step does not cover a close at one end.

*Where:* `cirislock.rs:189-202` and `:205-209`, and README constraint 5, "That counts every try an end is given…".

*What is wrong:* The argument says to "follow the history in which every try is refused until one confirms". That history leaves out the protocol's most ordinary event: the genuine far print arrives at an end and closes it. It also leaves out a forged try whose tag passes on a print that is not equal, which closes the end at a time the changer did not choose. In either case the later tries at the other end depend on when the first end closed. That timing is a pad-dependent event (it depends on the tag and on the opened plaintext), and the game does not model it.

*What the written argument actually gives:* Treat an unplanned close as "refused" and union-bound over that one history. The bound becomes the stated figure plus the chance that some forged tag passes, about 2·2^-71. Union-bounding over when the close happened instead costs a factor of MAX_FAILS + 1, about 2^-78 at 1 MiB. Either way the result is well above the stated 2^-94. So "It does not rest on what a tag proves" (`:205-209`) is not supported as written.

*Smallest fix:* Either state the bound with the tag term (stated figure + 2·2^-71), or add the missing step: close is the only non-confirming decision, an end decides at most once, and the timing of a close carries no information. The second needs a real argument.

**O2 — OVERSTATED (low).** The lists of conditions leave things out.

*Where:* README 5-9 and 92-95, and `cirislock.rs:68-71`.
- The opening says safety "rests on five things", including "each device's stored state stays its own to write". Nothing on the list says the state must also not be readable by others. Yet README 302-303 says "It must be kept as secret as the pad", and README 381 says "A copied device is a copied pad."
- The list of five conditions no code can refuse (README 92-95, `cirislock.rs:68-71`) limits the roads condition to "a first pad each of whose places someone else filled or saw". A growth round whose every road one party saw is just as unrefusable (README 253-254, "each round of growth is secret only if no one party saw every road in that round").

*Fix:* Write "its own to read and to write", and state the roads condition for every pad made over roads.

**G1 — GAP (medium).** Nothing says how the layer above decides between a first pad and a growth round.

*Where:* README 261-263 and `Joiner::new` docs (`cirislock.rs:352-353`).

*What is wrong:* Shares carry no kind, and the page says only that the choice "is the caller's to say". A layer that builds `Joiner::new` for incoming shares from a peer it already holds a pad with is quietly downgraded to an unauthenticated first pad. An injector who fills every road then becomes that peer's far end. `review5_a_first_pad_is_made_with_whoever_filled_every_place` shows the mechanism, and `review9_…watcher…` shows growth shares taken through `Joiner::new`.

*Fix:* State the rule. For example: an end that holds a pad with a peer takes shares from that peer only through `Joiner::growth`, and makes a first pad only by its own user's act. Alternatively, put the kind into `Share`.

**G2 — GAP (low-medium).** Nothing orders the saving of what a round produces. Demonstrated by a test.

*Reader side:* The reader must save after `take_stamped` and before acting on it. But a `Joiner` is not stored, and nothing says the taken pad must be stored before or together with that save. If the reader stops in between, the kept shares can never be taken again: the stamp is now `Replayed`, and `take` gives `WrongTake`. The maker keeps a pad the reader will never hold.

*Maker side:* The save-before-anything-leaves rule (README condition 3) names only the `SendPad` state. It does not name the new pad or the per-pair count of names. A maker that stops after the round leaves, and before its count is stored, can reuse a name. That gives the "two pads under one name" result while every rule as written was kept.

*Fix:* The reader stores the taken pad (as `pads` gives it) before, or in one write with, its own save. The maker stores the new pad and its increased name count before any share or the stamp leaves. A round that is run again uses a fresh secret, fresh random strings and a new name.

**G3 — GAP (low).** The naming rule has no case for a combined pad.

*Where:* README 179-183, "a new pad with a name of its own".

*What is wrong:* XOR-ing a strong pad with a weak one makes a pad that no single end drew. Every naming rule on the page is keyed to "the end that drew its bytes" (README 226-228), so this pad has no rule. A contact pad that both ends contribute to has the same problem.

*Fix:* Name such pads from the role-A end's count, or from the end that proposes the combination.

**D1 — DOC.** README 238-241 says "each stamp tried on a joiner it was not made for is one of the old pad's counted failures."
- That holds only when the joiner's count × length equals the round's.
- Otherwise `admit` refuses the stamp on its header length as `Malformed`, uncounted.
- A joiner that is not yet full gives `NotReady`, also uncounted.
- Shown by the first test below. Fix: add "of the same count times length".

**D2 — DOC.** The header of `Lock.lean` (lines 10-12) says `last_share_bij` covers the case where every random share but one is fixed. The theorem (lines 64-65) only proves that `x ↦ s - x` is a bijection. The general case follows by putting s minus the other shares in place of s, but that substitution is not in the file.

**D3 — DOC.**
- The `Conflict` and `Closed` docs (`cirislock.rs:256-263`) describe a receiver that met another print as closed. In fact every later `open`, `check` and `take_stamped` on it returns `Conflict`, through `admit` at line 749.
- README condition 4 describes only the sender's `Conflict` then `Closed` sequence.

---

**Tests for D1 and G2.** I appended these to a copy of the reference (`reports/attack11_tests.rs`). Both pass, which confirms the behaviour described above.

```rust
#[cfg(test)]
mod blind8_lock {
    use super::*;
    fn stream(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed; (0..n).map(|_| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (x >> 33) as u8 }).collect()
    }
    fn pair(seed: u64, bytes: usize) -> ((SendPad, RecvPad), (SendPad, RecvPad)) {
        let (mut a, mut b) = (pads(77, Role::A, stream(seed, bytes)).unwrap(), pads(77, Role::B, stream(seed, bytes)).unwrap());
        let (ca, cb) = (a.0.confirm().unwrap(), b.0.confirm().unwrap());
        assert_eq!(b.1.open(&ca), Ok(vec![])); assert_eq!(a.1.open(&cb), Ok(vec![]));
        (a, b)
    }
    #[test] // D1
    fn b8_a_stamp_tried_on_a_joiner_of_other_terms_is_not_always_counted() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(500, 8192);
        let mine = stream(501, 1200);
        let (sh, st) = a_s.split_round(&a_r, 2000, &mine, &[stream(502, 1200)]).unwrap();
        let other = split(2000, &stream(503, 1100), &[stream(504, 1100), stream(505, 1100)]).unwrap();
        let mut jo = Joiner::growth(2000, 3, 1100).unwrap(); for x in &other { jo.add(x.index, x).unwrap(); }
        assert_eq!(jo.take_stamped(&mut b_r, &st), Err(Refusal::Malformed));
        assert_eq!(b_r.fails(), 0); // not counted
        let mut jt = Joiner::growth(2000, 2, 1200).unwrap(); for x in &sh { jt.add(x.index, x).unwrap(); }
        assert_eq!(jt.take_stamped(&mut b_r, &st), Ok(mine));
    }
    #[test] // G2
    fn b8_a_stop_between_the_readers_save_and_storing_the_new_pad_loses_the_round() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(510, 8192);
        let mine = stream(511, 1056);
        let (sh, st) = a_s.split_round(&a_r, 2002, &mine, &[stream(512, 1056)]).unwrap();
        let mut jb = Joiner::growth(2002, 2, 1056).unwrap(); for x in &sh { jb.add(x.index, x).unwrap(); }
        let got = jb.take_stamped(&mut b_r, &st).unwrap();
        let saved = b_r.save();             // as README condition 3 orders, before acting
        drop(got); drop(jb);                // stop: the taken pad was not yet stored
        let mut b_r2 = RecvPad::load(&saved).unwrap();
        let mut again = Joiner::growth(2002, 2, 1056).unwrap(); for x in &sh { again.add(x.index, x).unwrap(); }
        assert_eq!(again.take_stamped(&mut b_r2, &st), Err(Refusal::Replayed));
        assert_eq!(again.take(), Err(Refusal::WrongTake));
    }
}
```

**Demonstrated versus argued:** D1 and the reader side of G2 are shown by the tests above. D2, D3, O2, G1, G3 and the maker side of G2 rest on the quotes cited. O1 is argued from the text of the proof only; I did not build a counterexample.

Everything I made was in a working directory of my own: the test-extended copy of `cirislock.rs`, the Lean result and the axiom check. I did not touch the given directory.

---

# What version 12 did

| # | Finding | Version 12 |
|---|---|---|
| O1 | The print bound's count of tries followed the one history in which every try is refused; a print that opens and differs closes its end, and later tries at the other end may be made knowing when | The count takes a close at any try. A history is the tries made and which of them closed an end; a try is made after at most `1 + c` closes, where `c` counts the stops that lost a close; so there are fewer than `(2n + 1)^(2 + c)` tries over all histories, each a function of what the changer has seen. The bound is `(2n + 1)^(2 + c) (N/16 + 4) / 2^128`, with `n = 2^16 + 1 + s`: below `2^-76` at 1 MiB and `2^-66` at the cap with `s` below `2^15` and no close lost. It was stated as `2^-94` and `2^-84`. It still uses nothing a tag proves. |
| O2 | The lists of conditions left out a stored state someone else can read, and a growth round whose every road one party saw | The head says the stored state stays its own "to read and to write". The list of what no code can refuse says "a stored state that someone else can read or write" and "a pad made over roads every one of which one party saw or, for a first pad, filled". |
| G1 | Nothing said how the layer above tells a first pad from a growth round | An end that holds a confirmed pad with a peer takes shares in that peer's name only through `Joiner::growth`, and makes a first pad with that peer again only on its own person's act. A share cannot say which it is: before a first pad nothing has checked what a share says of itself. |
| G2 | Nothing ordered the storing of what a round produces | The maker stores the new pad and its count of names before any share or the stamp leaves. The reader stores the pad `take_stamped` gave it before its own state, or in one write with it: the older state takes the same stamp again and gives the same pad. A round run again is a new round. `review11_a_rounds_pad_is_stored_before_the_readers_state` runs both orders. |
| G3 | No naming rule for a pad no single end drew | A pad that both ends' bytes went into, a combination or a pad both drew at contact, is named by the end that proposes it, from its one count for the pair, as it names a pad it drew. |
| D1 | "Each stamp tried on a joiner it was not made for is … counted" | Counted on a full joiner of the stamp's own count times length. On a joiner of another count times length it is `Malformed`, and on one not yet full `NotReady`; neither is counted (`review11_a_stamp_on_a_joiner_of_other_terms_is_refused_uncounted`). |
| D2 | The Lean file's head said more of `last_share_bij` than it states | The head gives the statement, `x ↦ s - x` is a bijection for any `s`, and says the reading for fixed other shares is not a statement of the file. |
| D3 | The `Conflict` and `Closed` docs, and condition 4, on a receiver that met a different print | Such a receiver is wiped at once and answers `Conflict` to every later `open`, `check` and `take_stamped`; `Closed` is the sending half's answer after its own `Conflict`. |

Version 12 has not been attacked.
