# CIRISLock version 12: twelfth hostile review

Blind: the reviewer was given `README.md`, `LINK.md`, `cirislock.rs` (version 12, kept as
`history/cirislock_v12.rs`), `cirislink.rs`, `lean/Lock.lean` and `lean/Link.lean`, and nothing
else; its lens was the lock. Its 4 tests are `reports/attack12_tests.rs` (appended to the
reference; all passed, each asserting what it names). Line numbers refer to version 12. The
report is the reviewer's own text, with the path of its working directory left out.

Verdict: **no break. Counts: BREAK 0, FAULT 1, OVERSTATED 1, GAP 3, DOC 5.** The fault: a
receiver that met another print answered some later calls with another refusal than
`Conflict`, where the page said every one. The weightiest gap: nothing said a stored pad is cut
once, and a pad cut twice seals two messages under one mask and one key slot. Both came from
sentences version 12 added.

Version 13 answers every item. What it did with each is at the end.

---

COUNTS: break 0, fault 1, overstated 1, gap 3, doc 5

**Summary.** I found no break of the lock. The highest-severity finding is GAP-1: nothing on the page stops an end from cutting a stored round pad a second time, and doing so seals two messages under one mask and one key slot. The fault and the other findings are low.

What was run:
- The reference builds, and all 55 tests pass (55 counted, as the page says).
- `lean/Lock.lean` checks with no errors (`grace-sched`, exit 0, 6 s). `#print axioms` gives only `propext`, `Classical.choice` and `Quot.sound` for `view_count_eq`, `view_all_count_eq` and `join_split`.
- Read against the page, the theorem statements match constraint 1: the counting form, any one share hidden, the last share included.

What I checked by hand and found sound:
- The forgery bound's arithmetic: b = 149,801; below 2^-87 per try and 2^-71 over a direction's life.
- The print bound's arithmetic: below 2^-76.8 at 1 MiB and 2^-66.8 at the cap.
- The tag-weight figures, and the claim that a tag reveals at most about 2^-60 (total variation is at most 2^-61 per half).
- The print field: I checked that x^128+x^7+x^2+x+1 is irreducible.
- The print game's claim that no sealed print's mask ever shares a window with the pad's last block.
- The parity of round names in `split_round` and `take_stamped`.
- Stamp kinds are read before counters.
- `load`'s state rules.
- Every panic path I could reach.

Tests demonstrate GAP-1, FAULT-1, DOC-1 and DOC-3. DOC-4 rests on an existing test. Everything else is argued from quotes.

---

**GAP-1 (medium, demonstrated).** Nothing says a stored round pad is cut once, or when it is deleted.
- **Where:** README.md:315-318, README.md:443; `pads`, cirislock.rs:538.
- **What is wrong:** The page says "The maker stores the new pad … The reader stores the pad `take_stamped` gave it before its own state", and keeps "its pads and counters". It never says that the stored joined pad is cut by `pads` at most once, or that it is deleted only after the two cut states are stored. Cutting it again after a restart gives fresh counters. `pads` and `load` cannot refuse that. The rule "never loads a state older" names `load`, and a second cut is not a load.
- **Evidence:** `b9_a_stored_round_pad_cut_twice_seals_two_messages_under_one_mask`. Both seals have one header (one counter, one mask offset), and the XOR of the two ciphertexts equals the XOR of the plaintexts. Two tags under one key slot then give up the slot, as `review9_a_writer_that_saves_only_before_sealed_messages_gives_away_a_key_slot` shows.
- **Smallest fix:** Add to condition 3: "A stored joined pad is the oldest state of that pad. Cut it once, store both states, then delete it; once states exist, never cut it again."

**FAULT-1 (low, demonstrated).** A receiver that met a different print does not answer `Conflict` to every later call.
- **Where:** README.md:360-361 says it "answers `Conflict` to every later `open`, `check` and `take_stamped`"; so does the doc of `Refusal::Conflict`, cirislock.rs:282-284.
- **What the code does:** Shape checks run before the poisoned flag is read: cirislock.rs:810 (`open`), 844-846 (`admit_stamp`), 424-426 (`take_stamped`). So the receiver answers `Malformed` to a short message, a short stamp or a stamp of another kind, `Malformed` to a joiner with a name of its own end's parity, and `WrongTake` to a first-pad joiner.
- **Evidence:** `b9_a_poisoned_receiver_does_not_answer_conflict_to_every_later_call`. RecvPad has no public `poisoned()`, so a layer can only learn this state through `Conflict`.
- **Smallest fix:** Either say "every later well-formed call", or test `poisoned` first in `open`, `admit_stamp` and `take_stamped`, and add a `poisoned()` accessor.

**GAP-2 (low, argued).** Nobody is named as holding back messages during a round, and no signal for "taken" is given.
- **Where:** README.md:291-293 says "the layer above holds what follows until the round is taken or given up". README.md:447 says the node keeps "the messages it holds back". cirislock.rs:708-710 tells the sender to "send nothing after it that the far end might open before every share has arrived".
- **What is wrong:** The sender cannot know when the far end has every share. The receiver cannot know which messages come after a stamp it has not yet seen.
- **Consequence if the receiver does the holding:** "in flight" would be triggered by a share, which proves nothing. So a party on one road could stall messages travelling on another road.
- **Smallest fix:** The sender holds back. It resumes on the far end's print of the new pad, or on a timeout.

**GAP-3 (low, argued).** The stamp of a round in flight is not kept, but the page's explanation relies on it.
- **Where:** README.md:324-327 says "the older state takes the same stamp again and gives the same pad". README.md:443-448 lists what the node keeps and ends "Nothing else": the stamp is not listed, and the shares are wiped "once the round's pad is taken".
- **What is wrong:** After a stop there is no stamp, and possibly no shares, to take again. The claim "a stop loses nothing" still holds, but only because the pad was stored first, not for the reason given. Separately, a stop after the stamp arrived and before the last share arrived loses the round.
- **Smallest fix:** Add the stamp to what the node keeps, and wipe the shares when the pad is stored, not when it is taken.

**OVERSTATED-1 (low, argued).** "Spoils no other" holds only below the layer's joiner limit.
- **Where:** README.md:251-253: a share "with another count or length then fills a joiner of its own and spoils no other", with joiners kept "up to a number it sets".
- **What is wrong:** One party on one road can offer one share per term set (index equal to its road, any count, any length) until the limit is reached. After that, the true terms get no joiner, or some joiner is evicted.
- **Context:** The same party could void the round anyway with a conflicting share under the true terms, so this is about the wording, not a new attack.

**DOC-1 (demonstrated).** Ends that number roads differently do not refuse every share.
- **Where:** README.md:299-300: "ends that number them differently refuse every share as `WrongRoad`".
- **What is wrong:** With 3 roads and two of them swapped, the third road's share is taken. It is still true that no pad is made.
- **Evidence:** `b9_ends_that_number_roads_differently_need_not_refuse_every_share`.

**DOC-2.** A round's stamped bytes do travel.
- **Where:** README.md:400-401: "a growth round's stamped bytes are the new pad and do not travel".
- **What is wrong:** The stamped bytes are the round's terms followed by every share, and each share travels in the clear on its own road. Their XOR is the pad. The list of what an outsider on a road sees should include its road's share of a round.

**DOC-3 (demonstrated).** A later confirmation does change something.
- **Where:** cirislock.rs:659-661: "the far end takes the first that opens and a later one changes nothing".
- **What is wrong:** A confirmation sent again is a message in the sender's order. Opened at the far end, it passes over earlier sealed messages, and those are lost.
- **Evidence:** `b9_a_confirmation_sent_again_loses_what_was_sealed_before_it`.

**DOC-4.** `split_round` can spend the whole sending half on a refusal.
- **Where:** cirislock.rs:711 says "On a refusal nothing is spent and no share is made".
- **What is wrong:** `may_send` closes and wipes the whole sending half and returns `Conflict` or `Closed` (cirislock.rs:677-678). README.md:358-360 says so, and the existing test `review8_a_receiver_that_met_another_print_ends_the_sender_at_its_next_call` shows it.

**DOC-5.** Two places give different times to wipe received shares.
- **Where:** README.md:364-366 says to wipe "the shares a receiving end got off its roads, once it has handed them to `add`". README.md:445-447 says to keep them, durably, to add again after a stop, and wipe them "once the round's pad is taken".

---

Test source, appended to a copy of `cirislock.rs`. It passes 4/4 with `rustc --edition 2021 -O --test cirislock_b9.rs -o t9 && ./t9 blind9`.

```rust
#[cfg(test)]
mod blind9 {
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
    #[test]
    fn b9_a_poisoned_receiver_does_not_answer_conflict_to_every_later_call() {
        let good = stream(900, 4096);
        let mut bad = good.clone(); bad[3000] ^= 1;
        let (mut a, mut b) = (pads(78, Role::A, good).unwrap(), pads(78, Role::B, bad).unwrap());
        let _ = a.0.confirm().unwrap();
        assert_eq!(a.1.open(&b.0.confirm().unwrap()), Err(Refusal::Conflict));
        assert!(a.1.poisoned);
        let mut st = header(78, 1, STAMP, 5, 0, 3).to_vec(); st.extend_from_slice(&[0u8; TAG]);
        assert_eq!(a.1.check(b"abc", &st), Err(Refusal::Conflict));
        assert_eq!(a.1.open(&[0u8; 10]), Err(Refusal::Malformed));
        assert_eq!(a.1.check(b"abc", &st[..HEAD + TAG - 1]), Err(Refusal::Malformed));
        let mut wrong_kind = st.clone(); wrong_kind[9] = SEALED;
        assert_eq!(a.1.check(b"abc", &wrong_kind), Err(Refusal::Malformed));
        let mut j = Joiner::growth(1000, 2, 1056).unwrap();
        assert_eq!(j.take_stamped(&mut a.1, &st), Err(Refusal::Malformed));
        let mut jf = Joiner::new(1001, 2, 1056).unwrap();
        assert_eq!(jf.take_stamped(&mut a.1, &st), Err(Refusal::WrongTake));
        let mut jr = Joiner::growth(1001, 2, 1056).unwrap();
        let mut rs = header(78, 1, ROUND, 5, 0, (ROUND_HEAD + 2 * 1056) as u32).to_vec(); rs.extend_from_slice(&[0u8; TAG]);
        assert_eq!(jr.take_stamped(&mut a.1, &rs), Err(Refusal::Conflict));
    }
    #[test]
    fn b9_a_stored_round_pad_cut_twice_seals_two_messages_under_one_mask() {
        let ((mut a_s, a_r), (_b_s, mut b_r)) = pair(910, 8192);
        let fresh = stream(911, 2048);
        let stored_joined = fresh.clone();
        let (sh, st) = a_s.split_round(&a_r, 1000, &fresh, &[stream(912, 2048)]).unwrap();
        let mut jb = Joiner::growth(1000, 2, 2048).unwrap(); for x in &sh { jb.add(x.index, x).unwrap(); }
        let got = jb.take_stamped(&mut b_r, &st).unwrap();
        let (mut n_as, mut n_ar) = pads(1000, Role::A, fresh).unwrap();
        let (mut n_bs, mut n_br) = pads(1000, Role::B, got).unwrap();
        assert_eq!(n_br.open(&n_as.confirm().unwrap()), Ok(vec![]));
        assert_eq!(n_ar.open(&n_bs.confirm().unwrap()), Ok(vec![]));
        let m1 = b"PAY 0100 TO BOB, invoice 17".to_vec();
        let c1 = n_as.seal(&n_ar, &m1).unwrap();
        let _saved = (n_as.save(), n_ar.save());
        assert_eq!(n_br.open(&c1).unwrap(), m1);
        let (mut r_as, mut r_ar) = pads(1000, Role::A, stored_joined).unwrap();
        let _ = r_as.confirm().unwrap();
        assert_eq!(r_ar.open(&n_bs.confirm().unwrap()), Ok(vec![]));
        let m2 = b"meet at the north gate, 9pm".to_vec();
        let c2 = r_as.seal(&r_ar, &m2).unwrap();
        assert_eq!(&c1[..HEAD], &c2[..HEAD]);
        let x: Vec<u8> = c1[HEAD..HEAD + m1.len()].iter().zip(&c2[HEAD..]).map(|(p, q)| p ^ q).collect();
        let y: Vec<u8> = m1.iter().zip(&m2).map(|(p, q)| p ^ q).collect();
        assert_eq!(x, y);
    }
    #[test]
    fn b9_ends_that_number_roads_differently_need_not_refuse_every_share() {
        let sh = split(9, &stream(920, 64), &[stream(921, 64), stream(922, 64)]).unwrap();
        let b_road_of = |a_road: u16| match a_road { 0 => 1, 1 => 0, r => r };
        let mut j = Joiner::new(9, 3, 64).unwrap();
        let answers: Vec<_> = sh.iter().map(|s| j.add(b_road_of(s.index), s)).collect();
        assert_eq!(answers, vec![Err(Refusal::WrongRoad), Err(Refusal::WrongRoad), Ok(())]);
        assert!(!j.ready());
    }
    #[test]
    fn b9_a_confirmation_sent_again_loses_what_was_sealed_before_it() {
        let ((mut a_s, a_r), (_, mut b_r)) = pair(930, 8192);
        let m1 = a_s.seal(&a_r, b"sealed before the print was sent again").unwrap();
        let again = a_s.confirm().unwrap();
        assert_eq!(b_r.open(&again), Ok(vec![]));
        assert_eq!(b_r.open(&m1), Err(Refusal::Replayed));
    }
}
```

The reviewer's working files (its test-extended copy of `cirislock.rs`, the run and Lean logs, and the axiom check) were kept in a working directory of its own; its tests are `reports/attack12_tests.rs`.

---

# What version 13 did

| # | Finding | Version 13 |
|---|---|---|
| GAP-1 | Nothing said a stored round pad is cut once | **A pad's name is cut once** (README condition 3): an end cuts a pad with `pads` once for its name; before it cuts one it looks for stored states under that name, and where they exist keeps them and wipes the bytes it was given; it deletes a stored pad once the two states cut from it are stored. `review12_a_pad_name_cut_twice_seals_two_messages_under_one_mask` keeps the hazard as a test. |
| FAULT-1 | A receiver that met another print answered `Malformed` or `WrongTake` to some later calls | `open`, `check` (through `admit_stamp`) and `take_stamped` read the receiver's state first and answer `Conflict` before any other check. `review12_a_receiver_that_met_another_print_answers_conflict_first`; a mutant without the line in `open` fails it. |
| GAP-2 | Nobody was named as holding back messages during a round | The sender holds what follows: it seals nothing more under the old pad until the far end's print of the new pad opens, or until it gives the round up after a time it sets. The receiver cannot hold back, since a share proves nothing before the stamp. `split_round`'s doc says the same. |
| GAP-3 | The stamp of a round in flight was not kept, though a stop needs it | The node keeps each round's stamp with its shares, and wipes both once the round's pad is stored or the round is void; it keeps a round's pad until the two states cut from it are stored. Where states cut from a pad are already stored, the pad taken again is wiped, not cut. |
| OVERSTATED-1 | "Spoils no other" holds only below the joiners' limit | "Below that number ... spoils no other. Past it, the round's own terms may find no joiner: whoever is on one road can fill the joiners that way, as it can void the round by a share of its own." |
| DOC-1 | Ends that number roads differently do not refuse every share | They refuse the share of every road they number differently, and make no pad (`review12_ends_that_number_roads_differently_make_no_pad`). |
| DOC-2 | A growth round's stamped bytes do travel | A growth round's shares travel in the clear, each on its own road, and whoever is on a road sees that road's share; the new pad is all of them together and never travels whole. |
| DOC-3 | A print sent again does change something | It is a message in the sender's order, and opened at the far end it passes over what was sealed before it and had not yet arrived (`review12_a_print_sent_again_passes_over_what_was_sealed_before_it`). |
| DOC-4 | `split_round` can spend the whole sending half on a refusal | Its doc names that case: where this end's own receiver has closed or met another print, the whole sending half is closed and wiped (`Conflict`, then `Closed`). |
| DOC-5 | Two times to wipe received shares | One: once the round's pad is stored or the round is void; until then the node keeps them, and the round's stamp, to add again after a stop. |

Version 13 has not been attacked.
