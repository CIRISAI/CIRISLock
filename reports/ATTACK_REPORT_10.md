# CIRISLock version 10: tenth hostile review

Blind: the reviewer was given `README.md`, `LINK.md`, `cirislock.rs` (version 10, kept as
`history/cirislock_v10.rs`), `cirislink.rs`, `lean/Lock.lean` and `lean/Link.lean`, and nothing
else; its lens was the lock. Its 2 tests are `reports/attack10_tests.rs` (appended to the
reference; both passed, each asserting that the weakness it names is present). Line numbers
refer to version 10. The report is the reviewer's own text, with the path of its working
directory left out.

Verdict: **one break, of what this page said a first pad rests on, and no fault. Counts: BREAK
1, FAULT 0, OVERSTATED 1, GAP 5, DOC 4.** A party that read every road but one, and put its own
share first on that one, holds the pad the joining end takes. No code can refuse it; the page
had said only someone who filled every place could.

Version 11 answers every item. What it did with each is at the end.

---

COUNTS: break 1, fault 0, overstated 1, gap 5, doc 4

The given files are unchanged. All my work is in a working directory of my own. The reference builds and its 51 tests pass. With my two tests appended, 53 pass. `lean/Lock.lean` checks against Mathlib and uses only the axioms `propext`, `Classical.choice` and `Quot.sound`. A false example I added to a copy was refused, so the check really runs.

---

## B1 — BREAK — A party that watched every road but one, and put its own share first on the last road, becomes the far end of a first pad for the joining end. The print does not show it.

**Demonstrated** by the test below, which passes.

**Statements it falsifies:**
- README.md:344-346: "Tampering with one road while a pad is made voids that pad. The prints differ. Each receiver closes or never confirms, nothing is sealed and nothing is accepted".
- README.md:150: "A share that arrives after the pad was taken voids nothing: if the first was the false one, the print shows it."
- README.md:173-174: "a weak pad is secret if no one party saw every road".
- README.md:78-81 and cirislock.rs:59-62: the only case that cannot be refused is said to be "a first pad whose **every** place was filled by someone else".
- README.md:310-314 and 325-327: the impersonator is described as someone who "can put a share of its own on every road".
- The print argument. cirislock.rs:98-99 says a changer "adds a difference of its own choosing … by XOR". cirislock.rs:117 says the changer may see shares "fewer than all". README.md:153 states the condition "the whole pad is uniform and unseen by whoever changed it".

**The history.** A first pad over three roads:
1. The attacker reads shares 1 and 2 as they pass. It never reads road 0.
2. It puts its own share on road 0 before the true one arrives.
3. B's joiner takes each share from the road of its own place. The true share 0 arrives late and voids nothing (`Conflict`).
4. B's pad is then `x0 ^ s1 ^ s2`, which the attacker knows completely.
5. The attacker confirms with B, reads what B seals, and B accepts what the attacker seals. The true A never confirms.

No one party saw every road, only one road was changed, and every caller rule was kept.

**Why the argument misses it.** A share that arrives first replaces the true one; it does not XOR a chosen difference onto it. The difference is `s0 ^ x0`. Together with the n−1 shares the attacker saw, that makes B's pad known to it. The stated condition holds for the pad A drew, which stays uniform and unseen by the attacker. Yet B confirms with probability 1. Growth rounds are not affected, because the stamp catches a replaced share.

**Argued, not run.** An injector that always races its share onto road j either:
- voids the round, when the true share reaches B before the pad is taken; or
- wins it, when the true share arrives after the take.

Voided rounds are run again, so the injector keeps getting chances at no cost.

**Counter-reading.** The top-line condition five ("the shares of a first pad came from the far end", README.md:8) excludes this history. Under that reading B1 is OVERSTATED rather than a BREAK. But lines 150 and 344-346 make claims about exactly the case where a share did not come from the far end, and those claims are false.

**Smallest fix (wording only; no code can refuse this):**
- Change "no one party saw every road" to "no one party saw or filled every place, where a place is filled by whoever's share reaches it first". This applies at README.md:5, 162-163 and 173-174, and in condition 1.
- Restrict lines 150 and 344-346 to a changer that neither saw nor filled at least one other place.
- In the print argument, state the change model that way.
- Widen the fifth unrefusable case to "a first pad each of whose places was filled by someone else or seen by them".

```rust
#[cfg(test)]
mod blind7_lock {
    use super::*;
    fn stream(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed; (0..n).map(|_| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (x >> 33) as u8 }).collect()
    }
    #[test]
    fn blind7_one_road_filled_and_the_rest_watched_is_the_far_end_of_a_first_pad() {
        let len = 4096;
        let truth = stream(300, len);
        let sh = split(9, &truth, &[stream(301, len), stream(302, len)]).unwrap();
        // all the attacker ever holds: shares 1 and 2 as they passed, and its own share for place 0
        let (seen1, seen2) = (sh[1].clone(), sh[2].clone());
        let mine = Share { pad_id: 9, index: 0, n: 3, bytes: stream(303, len) };
        let mut j = Joiner::new(9, 3, len).unwrap();
        j.add(0, &mine).unwrap();
        j.add(1, &sh[1]).unwrap();
        j.add(2, &sh[2]).unwrap();
        let at_b = j.take().unwrap();
        assert_eq!(j.add(0, &sh[0]), Err(Refusal::Conflict)); // the true share 0, too late: it voids nothing
        let known: Vec<u8> = (0..len).map(|x| mine.bytes[x] ^ seen1.bytes[x] ^ seen2.bytes[x]).collect();
        assert_eq!(known, at_b);   // the attacker holds B's pad
        assert_ne!(at_b, truth);   // the two ends' pads differ
        let (mut a_s, mut a_r) = pads(9, Role::A, truth).unwrap();
        let (mut b_s, mut b_r) = pads(9, Role::B, at_b).unwrap();
        let (mut m_s, mut m_r) = pads(9, Role::A, known).unwrap(); // the attacker plays A
        let (ca, cb, cm) = (a_s.confirm().unwrap(), b_s.confirm().unwrap(), m_s.confirm().unwrap());
        assert_eq!(b_r.open(&ca), Err(Refusal::Forged));  // the true A's print: refused, counted
        assert_eq!(b_r.open(&cm), Ok(vec![]));            // the attacker's: B confirms
        assert_eq!(m_r.open(&cb), Ok(vec![]));
        let to_a = b_s.seal(&b_r, b"for A only").unwrap();
        assert_eq!(m_r.open(&to_a).unwrap(), b"for A only");
        let from_a = m_s.seal(&m_r, b"from A: trust device 9").unwrap();
        assert_eq!(b_r.open(&from_a).unwrap(), b"from A: trust device 9");
        assert_eq!(a_r.open(&cb), Err(Refusal::Forged));
        assert!(!a_r.confirmed());
        assert_eq!(a_s.seal(&a_r, b"x"), Err(Refusal::Unconfirmed));
    }
}
```

## O1 — OVERSTATED — README.md:153, the RUN line for `review8_the_print_game_with_any_header_and_a_try_at_each_end`

The page says "the changer's best play wins no more often than the argument allows". The test (cirislock.rs:1940-1942) counts only 17 differences out of 2^24 − 1: 9 at a fixed stride plus 8 chosen by hand. The late-choice check (cirislock.rs:1953, 1964) takes its maximum over the same 17. For each difference, the choice of mask block and body is searched exhaustively; the choice of difference itself is sampled.

**Fix:** write "for 17 differences", as the review7 line already does with "263 differences".

## G1 — GAP — Nothing says how a stamp is matched to its joiner

- The stamp's header carries the old pad's name (cirislock.rs:386). The round's own name appears only inside the bytes the stamp covers (cirislock.rs:306-311).
- The layer above keeps one joiner per set of terms (README.md:217-220). Several joiners can have the same covered length: for example n=2 with len=2048 and n=4 with len=1024, or the same terms under another name.
- Trying a stamp against the wrong joiner costs one counted failure. The existing test shows this: `fails()==1` at cirislock.rs:1610-1611.

**Fix:** send the round's name beside the stamp as an unauthenticated hint and try only that joiner, or state whatever rule the layer should follow.

## G2 — GAP — How first pads and ends are named

- README.md:139 says "the end whose name sorts first is A", but the lock has no notion of an end's identity, so which name this means is not defined.
- README.md:210-213 requires a round's name to differ from every first pad's name. The parity rule (README.md:205-206) is stated for rounds only, and a pad made at contact has no maker.
- The code refuses only the name of the pad that does the stamping (cirislock.rs:676 and 385).

**Fix:** name a first pad from its drawer's count, with the drawer's parity. State a rule for contact pads. Define what an end's name is.

## G3 — GAP — The reader's save rule (README.md:265-266) covers only "after a message opens"

A successful `check`, or a successful `take_stamped`, spends a slot through `accept` (cirislock.rs:815). Neither is "a message opens". The doc on `RecvPad::save` (cirislock.rs:695) says "every accepted message", which is the better wording. A reader that acts on a checked stamp and stops before saving will accept the same stamp again.

**Fix:** name `check` and `take_stamped` in the README rule.

## G4 — GAP — `Joiner::new` accepts terms no pad can have (cirislock.rs:328-331)

`Joiner::new` takes up to 65,535 places of any length and holds a clone of every share. Demonstrated below: `Joiner::new(1, u16::MAX, 1<<40)` is accepted, while `Joiner::growth` refuses the same terms. The README is silent; only a test comment at cirislock.rs:1767-1769 mentions it.

**Fix:** refuse a length outside `MIN_PAD..=MAX_PAD` in `Joiner::new`, or tell the layer above to do so.

## G5 — GAP — README.md:377-379 says the node keeps "the joiners of rounds in flight, with the shares they hold"

`Joiner` has no `save` or `load`, and its fields are private. A restart therefore loses every round in flight, unless the layer stores the raw shares itself and adds them again.

**Fix:** say so on the page, or add `save` and `load` to `Joiner`.

## D1 — DOC — README.md:86 says "44 tests"

The file has 51 `#[test]` functions: 44 in `tests` and 7 in `review9`. LINK.md:44 agrees with 51: it counts "97 with the lock's", which is 46 + 51.

## D2 — DOC — README.md:195-197

"those bytes never travel … and only the stamp travels". Every share does travel, each on its own road. What never travels is the shares joined together, which cirislock.rs:359-363 states correctly.

## D3 — DOC — README.md:322, "This is the only cryptography on the wire"

That is true of the lock alone. But the second part of this repository (README.md:108-110; LINK.md:1-7 and 59) puts session keys derived with HMAC-SHA256 on the wire, and LINK.md:149 shows it uses the lock's `split` and `Joiner`.

## D4 — DOC — The doc on `Refusal::Damaged` (cirislock.rs:256)

It says "stored in pieces, or damaged". A state whose length prefix was damaged comes back as `Malformed`, because `open_state` parses the state before it checks it (cirislock.rs:561-565). It is still refused, so nothing changes.

```rust
#[cfg(test)]
mod blind7_lock_doc {
    use super::*;
    #[test]
    fn blind7_damage_to_a_length_prefix_is_malformed_and_first_joiners_take_any_terms() {
        let s = pads(77, Role::A, vec![7u8; 4096]).unwrap().0.save();
        let mut st = s.clone(); st[26 + TAG + 3] ^= 0x10;   // inside the key slots' 8-byte length
        assert_eq!(SendPad::load(&st).err(), Some(Refusal::Malformed));
        assert!(Joiner::new(1, u16::MAX, 1 << 40).is_ok()); // 65,535 places of 1 TiB each
        assert!(Joiner::growth(1, u16::MAX, 1 << 40).is_err());
    }
}
```

---

## Checked and found to hold

These come from reading the code and redoing the arithmetic, not from tests of my own.

- **Lean.** `view_count_eq` and `view_all_count_eq` say what README.md:149 says. Hide one share, for any n and any finite commutative group, and each view arises from equally many random choices under any two secrets. As the README states, the file is not tied to the Rust.
- **Forgery bound.** ((149,801 + 3) / (2^61 − 1))^2 is 2^-87.6, and 2^16 tries of that is 2^-71.6. The accounting for the doubled weight of zero is sound. A changed attempt always gives different authenticated data. No uncounted refusal does any tag work.
- **Print.** I re-derived the factor k(K+k) on the last block. A direction has at least 224 mask bytes per slot, so no sealed print's mask reaches the last block. The bounds come out at 2^-94.4 at 1 MiB and 2^-84.4 at the cap. The union bound over the history in which every try is refused is correct. For a changer who XORs a difference, I found no hole.
- **`load`.** Counters that lag, counters that lead, a mask counter that disagrees with its last spent slot, closed or poisoned states that still hold pad, a print of zeros, and states stored in pieces are all refused, or are harmless as stated. A live state of all zeros does load, but it opens and seals nothing, because every slot reads as spent.
- **Wipes.** No buffer holding secret bytes is reallocated before it is wiped. The buffers that do get reallocated in `emit`, `open` and `finish_stamp` hold only a header or ciphertext at that point.
- **Order of checks.** `admit_stamp` reads a stamp's kind before its counter. `take_stamped` checks the round's name before it reads the stamp. The size limits in `Joiner::growth` match those in `split_round`.
- **Panics.** Reading the index arithmetic in `admit`, `open`, `check`, both `load`s, `add`, `take_stamped` and `split_round`, I found no input that panics.

---

# What version 11 did

| # | Finding | Version 11 |
|---|---|---|
| B1 | A party that read every road but one and filled that one holds the joining end's first pad, and no print shows it | What a first pad rests on is that no one party saw or filled every road: the head of the README, its roads and its weak pads, constraint 2's late share, constraint 5's conditions, condition 5, the five things no code refuses, and what the lock makes plain about watching and tampering. The print argument at the head of the reference states the changer it covers, one with a place whose share it neither saw nor filled. The reviewer's test is in the reference as `review10_one_road_filled_and_the_rest_watched_is_the_far_end_of_a_first_pad`. The link's page says the same of a first round. |
| O1 | The print game's run was said to cover the changer's best play; it counts 17 differences | "for 17 differences, each with the mask block and the body searched in full". |
| G1 | Nothing said which joiner a round's stamp is tried on | The round's terms travel beside its stamp, unchecked. The end tries it on the joiner of those terms once every share has arrived, and on the other joiners of that name only if it fails; each wrong try is one of the old pad's counted failures. |
| G2 | How first pads and ends are named | Every pad, a round's, a first pad over roads or one traded at contact, is named by the end that drew its bytes, from that end's one count for the pair, with its role in the lowest bit. An end's name is the one the layer above knows the device by, the same at both ends. |
| G3 | The reader's save rule named only a message that opens | A reader saves after a message opens or a stamp checks (`check`, `take_stamped`), before it acts on either; `RecvPad::save` says the same. |
| G4 | `Joiner::new` took terms no pad can have | It refuses a length of zero or above `MAX_PAD`; it keeps any count from 2 and short lengths, because the link joins 32 bytes with it. It holds only the shares that arrive, and the layer above bounds what it is offered. `review10_damage_to_a_length_is_malformed_and_a_first_joiner_takes_only_pad_lengths`. |
| G5 | The node was said to keep joiners, which are not stored | The node keeps the shares of rounds in flight as they arrived with their roads, adds them again to new joiners after a stop, and wipes them once the pad is taken or the round is void. |
| D1 | "44 tests" | 53. |
| D2 | "Only the stamp travels" | Each share travels on its own road; the shares joined, which are the new pad, never travel. |
| D3 | "The only cryptography on the wire" | In the lock; the link adds HMAC-SHA256. |
| D4 | The `Damaged` doc | Damage to a length the state is read by is `Malformed`, refused as well. |

Version 11 has not been attacked.
