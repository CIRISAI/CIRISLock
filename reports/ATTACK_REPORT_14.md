# CIRISLock version 14: fourteenth hostile review

Blind: the reviewer was given `README.md`, `LINK.md`, `cirislock.rs` (version 14, kept as
`history/cirislock_v14.rs`), `cirislink.rs`, `lean/Lock.lean` and `lean/Link.lean`, and nothing
else; its lens was the lock. Its 2 tests are `reports/attack14_tests.rs` (appended to the
reference; both passed, each asserting what it names). Line numbers refer to version 14. The
report is the reviewer's own text, with the path of its working directory left out.

Verdict: **no break and no fault. Counts: BREAK 0, FAULT 0, OVERSTATED 3, GAP 4, DOC 4.** The
head of the page let a meeting heal a pad the new bytes never entered, where the body asks that
the pad be grown from or combined with a pad traded at contact. And the check version 14 named
for a loaded state checks nothing: a pad's name and direction are the same for two peers' pads.

Version 15 answers every item. What it did with each is at the end.

---

COUNTS: break 0, fault 0, overstated 3, gap 4, doc 4

**What was checked**
- The tests all pass: `rustc --edition 2021 -O --test cirislock.rs -o t && ./t` gives 63 passed, 0 failed.
- `lean/Lock.lean` checks cleanly against Mathlib, with no errors or warnings. I ran it through `grace-sched` (rc 0, 2 s, 0.6 GB peak).
- The theorem statements (`view_count_eq`, `view_all_count_eq`, `viewAll_last`, `views_equinumerous`) say what README constraint 1 claims, and no more.
- I re-derived the arithmetic and it holds:
  - Forgery bound: b = 149,801; one try below 2^-87.6; 65,536 tries below 2^-71.6.
  - Print bound: below 2^-76.8 at 1 MiB and below 2^-66.8 at the cap.
  - Test counts: 17 and 263 differences, 63 tests, 5 planted leaks.
  - Every test name the README cites exists.
- I traced every refusal order the README states against the code: `Conflict` first, `may_send` before an empty `seal`, the stamp read before the shares, `NotReady` and `Malformed` uncounted, `load` refusing counters that lag or lead, and the wipes. I found no break and no code-versus-page fault.

My two tests, `b1` and `b4`, were appended to a copy of the file (`reports/attack14_tests.rs`) and both pass. Their source is at the end.

---

**O1. OVERSTATED (medium).** The opening says the pad heals at any meeting; the body says only a combined contact pad heals it.
- **Location:** README.md:5-7, "no party other than the two ends saw or filled every road … in a pad's making or in any round behind it **since the two last traded at contact**". The same timing wording appears at :137-138 ("since a pad traded at contact") and in the header comment at cirislock.rs:89-90.
- **What is wrong:** The body states a stronger condition, about the pad's ancestry:
  - :233-235 "nor of any round behind it **back to a pad traded at contact**"
  - :239-240 "only a pad traded at contact, **or one combined with such a pad**, ends that"
  - :129 "only contact heals a pad"
- **The history:**
  1. W watches every road of round R1 and so holds R1.
  2. The pair then meets and trades a new strong pad S2, but does not combine it into the chain.
  3. A makes round R2, stamped under R1. W sees every road of R2 but one.
- **Result:** The opening's condition holds, because R1's round came before the last meeting and no party saw every road of R2. Yet W holds R2's stamping pad. By the README's own :466-468 (test `review13_a_stamp_under_a_held_pad_tells_which_pad_a_round_made`), the stamp then gives W two equations mod 2^61-1, about 122 bits, on the share it did not see, and W can test any guess at R2. So R2 is not uniform to W, while the opening says the conditions for secrecy were met.
- **Demonstrated or argued:** Argued from the existing review13 test plus the quoted text. The meeting adds nothing to the computation, so I wrote no new test.
- **Fix:** In both the opening and the italic list, replace "since the two last traded at contact" with "back to a pad traded at contact that it descends from or was combined with".

**O2. OVERSTATED (medium).** The check after `load` cannot tell two peers' pads apart. Demonstrated by `b1`.
- **Location:** README.md:130, "Both halves give their pad's name and direction, so a node checks a loaded state against its pair". Also :509-511.
- **What is wrong:** `pad_id` and `dir` do not name the pair. Pads are named from a count kept per pair (:279-281), so two peers' first pads are both 0. The direction matches whenever the device has the same role with both peers. So two peers' states sharing one name and direction is the usual case, not a rare one.
- **Evidence:** In `b1`, the stored records for peers P and Q are swapped. The README's check passes, `seal` succeeds, P opens the message meant for Q, and Q gets `Forged`. The existing test `review13_a_stored_state_names_its_pad_and_not_its_peer` (cirislock.rs:2514-2516) concedes this in a comment, but the page presents the check as the answer to that finding.
- **Fix:** Have `pads` take a pair identifier (for example both device names), keep it in the state, cover it with the state check, and return it from an accessor. Alternatively, name pads uniquely per device rather than per pair.

**O3. OVERSTATED (low).** One flood of forgeries ends growth for the whole pair, which is more than "costs a pad". Demonstrated by `b4`.
- **Location:** README.md:138-140, "closing a pad by forgeries … cost a pad or a round, never a secret".
- **What `b4` shows:** 65,536 forged packets (about 3 MB) to one end close B's receiver. After that:
  - B's `split_round` returns `Closed`.
  - A's `split_round` still succeeds, but B's `take_stamped` returns `Closed`.
  - A is not told (:212, "Not enforced").
- **Why it matters:** No growth is possible in either direction, so the attacker has cut the pair's pad chain. The only remote remedy left is a first pad over roads ("only on its own person's act", :327). Under condition 5, whoever fills the roads owns that first pad. So the denial works as a lever to force a downgrade.
- **Demonstrated or argued:** The closing is demonstrated. The downgrade is argued from the quoted text.
- **Fix:** State this consequence. Better, give the sender a signal that the far receiver has closed, so the pair knows it must meet.

**G1. GAP (medium).** The first-pad rule needs a per-peer fact that the "Kept by the node" list leaves out.
- **Location:** README.md:325-329, "An end that holds, **or has held**, a confirmed pad with a peer takes shares in that peer's name only through `Joiner::growth`". Compare :511-517, "Kept by the node: … Nothing else".
- **What is missing:** The rule needs a durable record, for each peer, that a confirmed pad was ever held. That record is not in the list. Once spent pads are deleted (:371-372), a node following the list has nothing that says "has held". It would then build a first pad's joiner from whatever arrives in that peer's name, which is the exact hole :328-329 describes.
- **Fix:** Add "for each peer, whether a confirmed pad was ever held" to the "Kept by the node" list, stored before the first confirmation opens.

**G2. GAP (medium-low).** Combining a strong pad with a weak one is not specified far enough to implement safely.
- **Location:** README.md:224-229 ("No function here does it").
- **What is not written:**
  - **Whether the weak input is confirmed first.** It cannot be: `pads` consumes the joined bytes, and nothing gives raw bytes back except `save`. So the combination must use an unconfirmed weak pad. If that weak pad came from a first pad, one party on one road can silently spoil it. The combined print then fails, and the strong bytes are spent anyway (:227-228, "neither is used again"). Each try burns irreplaceable strong stock, which goes beyond :138's "cost a pad or a round".
  - **Where the strong stock lives.** It is not in the storage rules (:357-375) or the kept list.
  - **The strong stock's offset counter.** It has to be agreed between the two ends and must never go back. If it goes back, two combinations use one strong range, which gives the XOR leak stated at :228-229.
- **Fix:** Specify that the weak input of a combination comes only from a stamped round, or else accept the stock loss in writing. Add the stock and its offset to the stored-state rules and to the kept list.

**G3. GAP (low).** The forgery bound leaves out restarts, though the page admits them.
- **Location:** README.md:211, "over the life of one direction of one pad the total is below `2^-71`", on the condition that "the failure count is never rolled back".
- **What is wrong:** :377-378 says "Whoever can make a device restart at will gets one uncounted forgery attempt for each restart". The print bound (:212) counts stops as `s`; this bound does not. The window comes from the order the reference chose (the tag is checked first, the count is saved after). It is not inherent.
- **Fix:** Either state the bound as (65,536 + s) tries, or add a call that raises the failure count and must be saved before the tag work is done, then lowers it on success.

**G4. GAP (low).** Several things an implementer needs to interoperate are not written.
- There is no byte format for a share or for the round's terms that travel "beside" the stamp (:294).
- The sort order of the device names that decide roles A and B is unspecified (:198). Ends that sort differently take the same role and never confirm; that is a denial only.
- Nothing says what to do with a stamp whose stated terms match no joiner at all. :294-296 covers only trying "the other joiners of that name only if it fails".

**D1. DOC.** README.md:317-319 says "`(2^20 - 18) / n` bytes of new pad a round, and at least 1,056". For n ≥ 993 roads no round can exist: both `Joiner::growth` and `split_round` refuse it.

**D2. DOC.** The lists of "five" conditions disagree.
- The opening (:5-10) includes "that the shares of a first pad came from the far end".
- The italic list (:134-138), which says it names the five things no code can refuse, drops that item and splits storage into two items instead.
- The "What must be true" list (:346-440) is numbered differently again.

**D3. DOC.** The print argument (cirislock.rs:211-212) lists the answers an end can give as "`Replayed`, `Malformed`, `NotForThisPad`". It leaves out `Unfit` from `pads`, which depends on the pad and can be seen as a re-run. The argument also treats `p` as uniform over every value, although `pads` refuses prints with a half that reduces to zero. The effect is about 2^-59, so this changes nothing in the bounds.

**D4. DOC.** `may_send` (cirislock.rs:693-694) checks the pad's name, direction and print before `closed`. So a closed sender handed a receiver from another pad answers `NotForThisPad`, not the `Closed` that README.md:418 promises for "later calls". This only happens when the caller makes an error.

---

**Test source** (append to `cirislock.rs`):
```rust
#[cfg(test)]
mod blind11_lock {
    use super::*;
    fn stream(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed; (0..n).map(|_| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (x >> 33) as u8 }).collect()
    }
    fn pair(id: u64, seed: u64, bytes: usize) -> ((SendPad, RecvPad), (SendPad, RecvPad)) {
        let (mut a, mut b) = (pads(id, Role::A, stream(seed, bytes)).unwrap(), pads(id, Role::B, stream(seed, bytes)).unwrap());
        let (ca, cb) = (a.0.confirm().unwrap(), b.0.confirm().unwrap());
        assert_eq!(b.1.open(&ca), Ok(vec![])); assert_eq!(a.1.open(&cb), Ok(vec![]));
        (a, b)
    }
    #[test]
    fn b1_the_check_after_load_does_not_tell_two_peers_apart() {
        let ((dp_s, dp_r), (_p_s, mut p_r)) = pair(0, 1, 4096);   // D with P, pad 0
        let ((dq_s, dq_r), (_q_s, mut q_r)) = pair(0, 2, 4096);   // D with Q, pad 0
        let stored_under_q = (dp_s.save(), dp_r.save());           // the store swapped
        let (mut s, r) = (SendPad::load(&stored_under_q.0).unwrap(), RecvPad::load(&stored_under_q.1).unwrap());
        assert_eq!((s.pad_id(), s.dir(), r.pad_id(), r.dir()), (dq_s.pad_id(), dq_s.dir(), dq_r.pad_id(), dq_r.dir()));
        let for_q = s.seal(&r, b"for Q only").unwrap();
        assert_eq!(p_r.open(&for_q).unwrap(), b"for Q only");
        assert_eq!(q_r.open(&for_q), Err(Refusal::Forged));
    }
    #[test]
    fn b4_closing_one_receiver_ends_growth_for_the_pair() {
        let ((mut a_s, a_r), (mut b_s, mut b_r)) = pair(77, 3, 8192);
        let g = a_s.seal(&a_r, b"hello").unwrap(); let n = g.len();
        for k in 0..MAX_FAILS { let mut f = g.clone(); for (j, x) in (k + 1).to_le_bytes().iter().enumerate() { f[n - TAG + j] ^= x; } let _ = b_r.open(&f); }
        assert_eq!(b_s.split_round(&b_r, 1001, &stream(4, 1056), &[stream(5, 1056)]).err(), Some(Refusal::Closed));
        let (sh, st) = a_s.split_round(&a_r, 1000, &stream(6, 1056), &[stream(7, 1056)]).unwrap();
        let mut jb = Joiner::growth(1000, 2, 1056).unwrap(); for x in &sh { jb.add(x.index, x).unwrap(); }
        assert_eq!(jb.take_stamped(&mut b_r, &st), Err(Refusal::Closed));
    }
}
```

---

# What version 15 did

| # | Finding | Version 15 |
|---|---|---|
| O1 | The head said a pad is safe "since the two last traded at contact"; the body asks more | The head, the list of conditions and the reference's head say what the body says: no party other than the two ends saw or filled every road of a pad's making or of any round behind it, back to a pad traded at contact that it was grown from or combined with. |
| O2 | `pad_id` and `dir` do not tell two peers' pads apart | A stored state is bound to its pair by its own check. `save_for(pair)` and `load_for(state, pair)` cover the pair's bytes, which are not stored, with the state's check: a state stored for one pair and loaded for another is refused, `Damaged`. With no pair named the check is as before. `review14_a_state_stored_for_one_pair_is_refused_for_another`; a copy of the reference whose check ignores the pair fails it. |
| O3 | Closing a pad by forgeries also ends its growth | Said, under what the lock makes plain: the closed end stamps no round and takes none, the far end is not told, and the pair then meets or makes a first pad over roads, as weak as its roads (`review14_closing_a_receiver_ends_growth_in_both_directions`). |
| G1 | The node must keep that it ever held a confirmed pad with a peer | Added to what the node keeps, stored before the first print of a pad with that peer opens. |
| G2 | Combining a strong pad with a weak one is not specified far enough to build | The page says so: how two ends agree which strong bytes a combination takes, and where the unspent strong bytes and their place are kept, is OWED, and is listed under what the lock is not yet. It states what any combination keeps: its weak bytes are those of a stamped round, never a first pad's. |
| G3 | The forgery bound left out stops | A stop before a failure was stored gives the forger that try again: `65,536 + s` tries, and with `s` below `2^15` the total stays below `2^-71`. |
| G4 | Byte formats, the order of names, a stamp with no joiner | How a share and a round's terms are written on a road is the layer above's. One name sorts before another by its bytes, a name that starts a longer one first. A stamp whose terms match no joiner is kept until shares arrive or the round is given up, tried on nothing and not counted. |
| D1 | "At least 1,056" bytes with any number of roads | A round has at most 992 roads. |
| D2 | Three lists of "five" that differ | The head's five are the five numbered under "What must be true". The list of what no code can refuse no longer gives a count. |
| D3 | The print argument's list of answers, and a print that is refused | The reference notes `Unfit` and what it moves: less than `2^-59`. |
| D4 | A closed sender handed another pad's receiver answered `NotForThisPad` | `may_send` reads `closed` first (`review14_a_closed_sender_answers_closed_whatever_receiver_it_is_handed`). |

Version 15 has not been attacked.
