# CIRISLock version 3: third hostile review

Harness: `work/attack3.rs` is `given/cirislock.rs` unchanged with `work/attack3_tests.rs` appended.
Built with `rustc --edition 2021 -O --test attack3.rs -o attack3`. The run passes 27 of 27: the 16
original tests and 11 attacks (`c1`..`c8`), each asserting that the weakness is present. A prototype of
fix 1 is in `work/fixed.rs`. With it, all 16 original tests pass and C2 is refused (`work/fixed_attack.rs`).
Line numbers refer to `given/cirislock.rs`.

## Verdict: sound after these fixes

I found no break of the core under its stated conditions. No forgery beats the bound, nothing about the
mask or plaintext leaks through the pre-authentication decryption, the print does not leak or circle back
on itself, a stamp cannot move the reader's mask, and the arithmetic is exact. The tag over the plaintext
and the print together close both of version 2's tampered-road attacks.

Four things are still wrong:

1. A reader or writer whose counters go back over bytes the reference has already wiped holds an all-zero
   key. Every message then forges with a zero tag, and the writer sends plaintext in the clear. `load`
   checks nothing that would catch this. It needs state the spec forbids, but the spec states a far
   milder consequence.
2. Stamped growth over two roads breaks constraint 2 (any arrival order). A stamp also does not bind a
   share's place.
3. Constraint 5's text promises more than the code does. A sender seals before the prints match, and a
   poisoned end goes on sealing. The print has no stated bound.
4. Anyone who can inject one share can stop a first pad from being made, for ever, at no cost.

## Item 1: both earlier reports

| # | Finding | v3 status | Where |
|---|---|---|---|
| R1.1 | The message chose its key offset | **answered** | Key slot fixed by counter, l.316–317. Keys and mask in separate `Vec`s, l.203–204. Test `attack_known_plaintext_forgery_is_refused`. |
| R1.2 | A header overflow panicked | **answered** | `try_from`/`checked_mul`/range checks, l.316–321. Test `attack_edge_headers_never_panic`. |
| R1.3 | Unlimited guesses; timing | **answered** | `MAX_FAILS` l.307; counted at l.317, 319, 321, 343, 362. Constant-time `same` l.163–167. Reduction without division l.140–146. a4b is not kept as a test (see finding 6). |
| R1.4 | The bound's form | **answered** | l.22–34 and constraint 4. `b` is 149,801, not 149,802. Conservative, so harmless (finding 7). |
| R1.5 | Growth "for good" | **answered in text** | "each round of growth is secret only if no one party saw every road in that round". Stamped growth now has an ordering fault (finding 2). |
| R1.6 | Road refusals | **text only, honest** | Condition 1, "OWED in the networking stack". |
| R1.7 | Directions | **answered** | Types l.183–185; `dir` in the header l.171, checked l.310. Test `attack_reflection_is_refused`. |
| R1.8 | join and CALM | **answered for `Joiner`** | Poison l.117, test `any_arrival_order_gives_the_same_pad`. Order dependence returns one layer up, in stamped growth (finding 2). |
| R1.9 | split, plant, proof | **answered** | Exhaustive test through `split`, l.405–417. Proof l.15–20. The degenerate input (a6) is still accepted by design (l.83–85, C5). That is fine as a stated condition. |
| R1.10 | Reordering is deletion | **answered in text** | "A late message is a lost message." |
| R1.11 | Unstated conditions | **partly** | Conditions 3 and 4 and the outsider list are present. Still missing: the kind byte is visible on the wire; the integrity and confidentiality of the saved state; what a counter-only rollback does (finding 1). |
| R1.12 | Length truncation | **answered** | `MAX_LEN` refused before spending, l.241, test l.484. |
| R1.13 | Wording | **partly** | See finding 6. |
| R2.1 | One active road gave authenticated altered plaintext | **answered** | Tag over `header | plaintext`, l.245–247 and l.340–344. Print l.200, confirm l.262–264, poison l.347–350. Test `attack_one_tampered_road_is_refused`. Fix (c) is in the text ("provided shares … were first stamped"). |
| R2.2 | Could not resume | **partly** | `save`/`load` l.224–238 and l.284–301; reader rollback stated in condition 3. `load` re-checks no cross-field invariant, and a counter rollback over wiped bytes is a known key, not a reuse (finding 1). |
| R2.3 | `messages` was unauthenticated | **answered** | Layout fixed by length, l.196–199. Test `the_layout_is_not_a_choice`. A length mismatch is caught by the print before anything is accepted. |
| R2.4 | First writer wins | **answered** | l.117. |
| R2.5 | Spent pad not gone | **partly** | `take` wipes l.122–131, `pads` wipes l.202 and l.206, `Drop` l.133 and l.187–188. A poisoned or closed pad keeps every unspent byte (C8). b7 is not kept as a test. |
| R2.6 | Growth cost more than it made | **answered** | `stamp` l.272–275, test `a_stamp_costs_no_mask`. Ordering fault in finding 2. |
| R2.7 | split's redraw | **answered** | Removed; plant at l.426. |
| R2.8 | The bound was under-specified | **answered** | l.22–34. |
| R2.9 | Timing; probing capacity | **partly** | Out-of-range counters and offsets now count, l.316–321, with a probe test at l.573. They still return before any tag is computed, so a timing observer can tell "out of range" from "bad tag". Line noise is stated. |
| R2.10 | Wording | **answered** | File names and the conflict poison. "Every attack is a test that must be refused" is new and not true (finding 6). |

## Findings, most severe first

### 1. Medium: counters that go back over wiped bytes make a known key; `load` checks nothing

**Line.** `wipe` sets spent key slots and mask to zero (l.256, l.252, l.326–327). `tag` with an all-zero
slot gives `r = s = 0`, so the tag is 0 for every input (l.152–156). `load` (l.230–238, l.292–301) checks
only ranges.

Condition 3 says "If a reader is restored, old messages open again and its failure count starts over."
That is true for a whole old state, which still holds unwiped bytes. It is false for the commonest partial
rollback: a counter record that lags the pad bytes. For example, the pad is wiped in place on disk and the
counters live in a separate small file, or a torn write leaves new bytes with old counters.

**Attack** (`c2_counter_rollback_over_wiped_bytes_is_a_known_key`). Take a reader after three messages
and set `next_i = 1`, `next_mask = 16`. The offsets of the wiped bytes were visible on the wire.

```
C2: zero-tag chosen plaintext on a counter-rolled reader -> Ok("PAY 9999 TO")
C2: rolled writer emits body "secret", tag [0, 0, ... 0]
```

There is no guessing and no failure is counted. Every wiped slot accepts any data with tag 0, so the
attack repeats once per slot. A rolled-back writer sends plaintext in the clear under a zero tag.

`c2b_load_accepts_inconsistent_states` shows more of the same. `load` accepts `confirm_sent = 1` with
`next_i = 0`, which puts a SEALED message on slot 0. It accepts a pad with no keys, a `fails` value beyond
the budget, and any `pad_id` or `dir`. The test in `attack_one_tampered_road_is_refused` forces `confirmed`
by editing one byte of saved state (l.612–614). That is the same weakness used on purpose: whoever can
write the state can turn off the print check.

**True statement.** A state whose counters are behind the bytes is worse than a stale state. Every wiped
slot is a public key, and every wiped mask byte is a zero mask. The saved state is the pad itself. Its
integrity and its confidentiality are both conditions, and neither is stated.

**Fix.** (a) Treat an all-zero key slot as spent at both ends: `emit` refuses with `PadSpent`, `admit`
refuses with `Replayed` (`work/fixed.rs`, l.244 and l.321; C2 is then refused, and the 16 originals pass).
A real slot is all zero with probability 2^-256. Write the test with a constant-time OR, not `all`. (b)
`load` should require `confirm_sent == (next_i > 0)` for a fresh pad, every slot below `next_i` to be zero,
every mask byte below `next_mask` to be zero, and the key and mask lengths to match the layout of one pad
length. (c) Add to condition 3: "counters and pad bytes must be stored together and atomically; the saved
state must be kept as secret as the pad and protected from change."

### 2. Medium: stamped growth needs in-order delivery across roads, and a stamp does not bind the place

**Sentences.** Constraint 2: "Any arrival order gives the same outcome." "Growing the pad. New shares
arriving over the roads are stamped under old pad … A share that was swapped on the way is refused."

**Line.** `check` → `admit` refuses `i < next_i` as `Replayed` (l.312). Each stamp takes the next counter
of one direction (l.243–244).

**Attack.**
- `c1_stamped_growth_is_order_dependent`: A stamps share X (counter i) for road 1 and share Y (counter i+1)
  for road 2. Y arrives first: `road 2 first -> Ok(()), then road 1 -> Err(Replayed)`. The round is void.
  A direct road and a road through a server reorder routinely, so growth fails without any attacker. An
  attacker on one road can void every growth round just by delaying.
- `c1b_stamp_does_not_bind_the_place`: the stamp covers only the bytes. A share relabelled from
  `pad 500 index 0` to `pad 501 index 1` passes its stamp. The joiner then sees a conflict at best. That is
  denial of service only, but the sentence "a share that was swapped on the way is refused" is not what the
  stamp gives.

**True statement.** Stamped growth is order-independent only if stamps reach the reader in counter order.
A stamp proves that these bytes came from the sender. It does not prove which pad, place or count they
belong to.

**Fix.** Give `check` a replay window: a bitmap of used slots above `next_i`, so slots can be accepted out
of order, each at most once. The mask is untouched, so nothing else moves. Alternatively, spend one slot
per round on a single stamp over every share, checked after all have arrived. Define the stamped data as
`pad_id | index | n | road | bytes`, put it in the reference (a `stamp_share` and `check_share`), and test
both.

### 3. Medium (specification against code): what the confirmation really guarantees

**Sentences.** Constraint 5: "Each end sends its print, sealed, first. An end that receives a different
print closes for good. Nothing else is sealed or opened until then." Limits: "The prints differ and both
ends close."

**Line.** `seal` and `stamp` require only `confirm_sent`, that is, that this end has SENT its print
(l.267, l.273). Nothing connects a `SendPad` to its own `RecvPad`. `poisoned` is a field of `RecvPad` only
(l.185).

**Attack** (`c3_sealing_before_the_prints_match_and_after_poison`). A seals before any print has arrived:
`ok=true`. Its receiver is then poisoned by B's print, and A keeps sealing: `ok=true`. The far sender is
never told either. Nothing is accepted wrongly, because every receiver needs `confirmed` (l.339, l.360). So
this costs no secrecy: a different pad's mask is still unknown to the tamperer. The text is still wrong in
three places.

- **"Nothing else is sealed until then"** is false. Opening is what is gated.
- **"Both ends close"** is false for the sending halves, and false outright if one confirmation is dropped.
  That end stays `Unconfirmed` and is never closed.
- **The print has no stated bound.** The data under it is the whole pad, so the true bound grows with the
  pad: per tampered round, about `((ceil((N-32)/7) + 3) / (2^61 - 1))^2` for a joined length `N`. That is
  2^-87.6 at 1 MiB, 2^-67.6 at 1 GiB, 2^-47.6 at 1 TiB and 2^-27.6 at 1 PiB. Nothing caps `N`. A tamperer
  gets one try per round. Even after a print collision, the tag over the plaintext still refuses a mask
  difference, so a collision matters only together with a key-slot difference. With a key difference
  confined to `s`, it lets the genuine message through with an adjusted tag (one in four per try; worked out on paper, not run). It never
  changes content.
- The print covers too much and too little (`c7_print_covers_too_much_and_too_little`). A difference in
  the 32-byte print key, which is used for nothing else, is declared a conflict. A difference in the odd
  final byte, which is never used, is not seen. A flip of the top 3 bits of a print-key word changes
  nothing at all. All three are harmless, but "an authenticator of the whole pad" is not exact.

**Fix.** Text: "Each end sends its print first. A receiver opens nothing until it has an authentic print
equal to its own, and one that differs closes that receiver for good. A sender may seal at once; what it
seals before the far end confirms is lost, not exposed." State the print's bound with `N`, or cap the pad
length. Or, in code, pass the receiver's result to the sender (`SendPad::seal` refuses until the paired
`RecvPad` is confirmed) and close both halves on poison.

### 4. Low to medium: one injected share voids a first pad, for ever, at no cost

**Sentence.** "Tampering with one road while a pad is made voids that pad … the round must be run again."

**Line.** l.117, and shares are unauthenticated at a first meeting.

**Attack** (`c4_one_injected_share_voids_every_round`): `100 rounds, 100 voided by one 64-byte injected
share each`. The attacker does not have to control a road. Delivering one packet with the right
`(pad_id, index, n, len)` is enough, and the road label is whatever the stack reports. Nothing limits
repeats. In growth, checking the stamp before `add` stops it, and the cost then falls on the receive budget.
`c4b_take_before_ready_destroys_the_shares`: `take` consumes the joiner even when it refuses with
`PadSpent`, so a caller who probes `take` instead of `ready` loses the shares it held. Calling that refusal
`PadSpent` is also misleading.

**Fix.** Add to the limits: "Anyone who can deliver one packet on any road can prevent a first pad
indefinitely; the lock cannot tell who." Make `take(&mut self)` return `Err(NotReady)` without consuming.

### 5. Low: what `Lock.lean` proves and does not prove

- `join_split`: correct.
- `last_share_bij`: `x ↦ s − x` is a bijection. Correct. It is the two-share case.
- `views_equinumerous`: for a hidden RANDOM share `j : Fin n` and two secrets, the fixed map `shift j (s'−s)`
  leaves the other random shares unchanged and turns `last s r` into `last s' (shift …)`. `shiftEquiv`
  separately shows the map is a bijection. Together these give "the view with share `j` hidden is the same
  function of the random choices, up to a bijection, for every secret". With `r` uniform on a finite `G^n`,
  that gives equal distributions. The argument is right.

Not proved:
- **Hiding the LAST share** is not stated. The view is then `r` itself and is trivially independent of
  `s`, but the claim "hide any ONE share" covers only `j : Fin n`, the random ones.
- **No distribution appears.** There is no `Fintype G`, no uniform measure on `Fin n → G`, no independence,
  and no statement that the push-forward under the view is the same. The file assumes only
  `[AddCommGroup G]`, while the header and the spec say "any finite commutative group". The step from
  bijection to equal distributions needs exactly the uniformity and finiteness that are not stated.
- **No link to the code.** The group is never instantiated as bytes under XOR, and the Rust's
  `random.len()` is the Lean `n`, which is one fewer than the share count.
- I did not run Lean. "Zero errors, no `sorry`" is the builder's report, not checked here.

**Fix.** Add `theorem view_dist_eq [Fintype G] [DecidableEq G]` stating that, for each hidden share
including the last, the number of `r` giving any view `v` is the same for `s` and `s'`. That follows from
`Fintype.card_congr` with `shiftEquiv`. Then say "PROVED: equal counts of random choices per view", which
is the distributional statement under uniform `r`.

### 6. Low (specification): claims about the record

- "Version 3 answers every finding of both reports. Every attack is a test that must be refused." Not
  true. a6/b3 (repeated randomness hands out the secret) is still accepted by design (C5). b5/b6 (stale
  load) cannot be refused and has no test. b7 (spent pad recoverable) and a4b (the timing prefix oracle)
  are not kept as tests. Write: "every attack the reference can refuse is a test; these are conditions
  instead: …".
- "PROVED (Shannon 1949), and machine-checked … for every number of shares over any finite commutative
  group": overclaims, per finding 5.
- "What an outsider on a road still sees" leaves out the **kind byte** (l.171), which is in the clear.
  Confirmations and stamps, and so growth rounds, are visible (`c6_confirm_and_kind_in_the_clear`). A
  stamp's public data also travels in the clear, which is by design.
- "Spent pad is gone": a poisoned or closed pad keeps every unspent byte in memory and in `save`
  (`c8_closed_pad_is_not_wiped`). Wipe on poison and on close.
- "The lock hides content": true up to a statistical distance of about 2^-60 per tag, because `s` is near
  uniform and zero has double weight. The same holds for the print. That is negligible, but it is not the
  "no information at all" of constraint 1, and the text should not suggest that it is.

### 7. Arithmetic (correct, one figure off)

- `red`: for every `u128`, the third fold gives `y ≤ P`, and one masked subtract finishes. The largest
  input the tag can produce is `(P−1)² + 2^56 < 2^122`. Correct.
- `word61`: masks to 61 bits; every residue appears once and zero twice. Correct, and it is in the bound.
- The bound: `b = ceil((30 + 2^20)/7) = 149,801`, not 149,802. `((149,804)/(2^61−1))² = 2^-87.61` and
  `× 2^16 = 2^-71.61`. Both stated bounds hold. The argument's "zero has double weight" is right: the
  difference polynomial has no constant term, so `r = 0` is always a root. That makes `(b+2)/2^61` exact
  and `(b+3)/(2^61−1)` safe.
- "65,536 bad messages, about 3 megabytes": 65,536 × 46 = 3,014,656 bytes. Correct.

## What I tried that did NOT break

- **Decrypting before authenticating, at an attacker-chosen `mo`.** The scratch plaintext goes only into
  a tag under a slot the attacker does not know. The only output is equal or not equal, and the time
  depends only on the public length. Each attempt counts. Nothing is spent or released on a refusal, and
  `tagged` is wiped. There is no oracle on mask bytes. A known-plaintext `mo` is the ordinary one-message
  case and is inside the bound.
- **A MAC over the plaintext with a one-time pad.** The tag is `f_m(r) + s` with `s` used once, so many
  messages reveal nothing beyond about 2^-60 each (finding 6). The halves are independent.
- **Pads that differ only in a key slot**, with `confirmed` forced. The genuine message at that slot fails
  and is counted. A difference only in `s` lets the genuine message through with a shifted tag; it never
  changes the content. No chosen content is possible without `r`.
- **The print.** It does not leak: its own `s` (bytes 8..16 and 24..32) blinds it and is used for nothing
  else. It is not circular: sealing it under slot 0 and mask 0..16 encrypts a value independent of those
  bytes. The 6 mask bits it shows are never used again. To poison with one message, an attacker needs an
  authentic CONFIRM, so a forgery. A confirmation that is replayed is `Replayed`; one that is reordered
  behind a seal makes the seal `Unconfirmed`, and it opens later. A lost one can be sent again. Counter 0
  is not special. If the difference falls in slot 0 or mask 0..16, the confirmation fails as `Forged`; the
  next one, on slot 1, poisons.
- **Separating kinds.** The kind byte is inside the tagged data. `open` refuses STAMP and `check` refuses
  anything but STAMP, both before the tag is computed and without counting. An empty SEALED message has the
  shape of a stamp and is refused as `Malformed`.
- **A stamp and the mask position.** A stamp's `mo` is the writer's `next_mask`, and it is tagged. `admit`
  requires `mo ≥ next_mask`, so `mo.max(next_mask)` is just `mo`. Only an authentic stamp moves the
  reader, and only to where the writer already is.
- **The order of checks in `admit`.** `Replayed` and `Malformed` are not counted and reveal only counters
  that are already on the wire. Out-of-range counters count once each, so a pad closes no faster than with
  forgeries of the same size.
- **The layout.** The minimum size gives two slots a side. An odd length leaves one byte unused and wiped.
  Keys running out first leaves the mask unusable, and mask running out first still allows stamps. Both
  are refused cleanly as `PadSpent`. No index arithmetic overflows.
- **`split` and `Joiner`.** They are correct under the stated conditions. Every share is wiped on `take`
  and on drop. Conflicts poison in every order.
