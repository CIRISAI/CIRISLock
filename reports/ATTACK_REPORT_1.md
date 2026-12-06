# CIRISLock: hostile review

Harness: `attack.rs` in this folder (the given reference with `attack_tests.rs` appended), built with
`rustc --edition 2021 -O --test attack.rs -o attack`. All 17 tests pass: the 7 original ones and 10 attacks.
Line numbers refer to `given/cirislock.rs`.

## Verdict: broken

An attacker on the road can get the reader to accept a message the writer never sealed, with plaintext
the attacker chooses. The only requirement is knowing the plaintext of one message still on its way.
A second bug lets one unauthenticated header crash the reader. Both are fixable, so the scheme can be
made sound, but the authenticator's key layout has to change.

## Findings, most severe first

### 1. Critical: forgery with a chosen message

**Line.** `open`, line 113: `let k = pad.bytes[at..at + KEY].to_vec();`. `at` comes from the message
itself and is used before the message is authenticated.

**Why it fails.** The tag covers the offset, but the key that checks the tag is picked by that same
offset. That is circular. Because the reader accepts any `at >= next`, the 32 bytes the writer used as
message mask can become the reader's tag key.

**Attack.** Hold back a genuine message sealed at offset A whose plaintext you know. Ciphertext XOR
plaintext gives `pad[A+32 ..]`. Send your own message at `at = A+32`, using `pad[A+32..A+64]` as the
tag key and the bytes after it as your mask.

- `a1_known_plaintext_chosen_forgery`: `A1: forged message accepted: "PAY 9999 TO MALLORY"`. The
  genuine message then fails as `Replayed`.
- `a1b_32_known_bytes_then_bitflip_the_rest`: only 32 known bytes, such as a fixed header, are needed.
  The attacker flips bits in the unknown rest: `A1b: reader accepts "amount=9000100;to=acct-1234567"`.
- `a1c_empty_forgery_deletes_genuine`: an empty forged message silently destroys a genuine one.

**True statement.** The bound in constraint 4 holds only if the tag key's position is fixed
independently of anything the attacker sends. In the reference it is not. This also breaks challenge 3
(the reader's mask bytes become key bytes) and challenge 4 outright.

**Fix.** Keep tag keys in a separate stream (a second pad, or fixed 32-byte slots), indexed by a message
counter `i`. The reader accepts only `i >= next_i`, and the key is always `keypad[32i..32i+32]`. Put the
mask offset inside the authenticated data. A pad byte must never be able to serve as both key and mask.
Add a test that exactly this attack is refused.

### 2. Critical: one header crashes the reader

**Line.** `open`, line 111: `if at + KEY + len > pad.bytes.len()`. With `at` near `u64::MAX` the sum
overflows. In a release build it wraps, the check passes, and the slice on line 113 panics. In a debug
build the addition itself panics. Either way this happens before the tag is checked.

**Test.** `a2_offset_overflow_panics_before_tag_check`: `range start index 18446744073709551605 out of
range for slice of length 4096`, and `A2: open on at=u64::MAX-10 -> panicked = true`.

**32-bit targets.** `le(&sealed[0..8]) as usize` (line 107) cuts the offset to 32 bits, and the same sum
can wrap.

**Fix.** Parse the offset as `u64` and use `usize::try_from(at)` and `checked_add`, refusing with
`Malformed` on failure. Do the same in `take_at` (line 57).

### 3. High: no limit on guesses against one key, and the tag comparison leaks timing

**Line.** Spec: "spends no pad on a refusal". Reference: the refusal path in `open`, lines 110 to 115.

**Unlimited guesses.** Every key position takes unlimited guesses, so the key is not one-time on the
reader's side. `a4_unlimited_attempts_on_one_key` made 100,000 failed attempts against one key, and the
next genuine message still opened.

**Timing.** Line 115, `tag(&k, body)[..] != sealed[HEAD + len..]`, compiles to an early-exit comparison.
If that timing leaks, the correct tag for any chosen message can be recovered byte by byte.
`a4b_prefix_leak_recovers_tag` uses a model of that leak (the oracle reports how many leading bytes
matched) and printed `A4b: tag recovered in 2034 queries`; the forgery then opened.

**Fix.** Compare in constant time. Count failures for each key position (or each message counter) and
burn the slot after a fixed number. State the bound as `q · ε`, where `q` is the number of attempts.

### 4. Medium: the forgery bound as written is wrong in form

**Line.** Spec, constraint 4, and the reference comment on line 69: "at most (blocks / 2^61)^2".

- The polynomial's degree in `r` is `blocks + 1`, because the length is a coefficient too.
- Reducing an 8-byte key word modulo `P` (lines 73 and 74) is biased. `2^64 mod P = 8`, so residues 0
  to 7 have 9 preimages and every other residue has 8. `key_bias` printed `residues 0..7 get 9
  preimages, others 8`. That costs a factor of about 9/8 on `r`, and the same again on `s`.

**True bound.** For each attempt after one genuine tag, with `b` blocks: about
`((b+1) · (81/64) / (2^61 − 1))^2`. Over `q` attempts it is `q` times that. This is only valid once
Finding 1 is fixed.

**Fix.** Reject any key word at or above `8P` (then it is exactly uniform), or state the factor. Change
the text to `(blocks+1)` and include `q`.

### 5. High (wording): "growing the pad … can keep itself supplied for good"

**Sentence.** "New shares arriving over the roads are checked with 32 bytes of the old pad. … After one
moment of contact a pair can keep itself supplied for good."

**Why it fails.** Checking new shares with old pad gives integrity only. A passive watcher of every road
in any one growth round learns that round's new pad completely. One moment of contact does not protect
later rounds.

**What must be authenticated.** The sender tags a tuple of pad id, share index, `n`, road, and share
bytes, with a key used once. Otherwise a road attacker can swap a share and leave the two sides holding
different pads. That only denies service, but no side ever learns why. There is no circularity once an
initial pad exists; the circular step is Finding 1, not this.

**True statement.** Each round is secret only if no one party saw every road in that round.

**Fix.** Say so in those words.

### 6. High (the reference does not implement the spec): the promised refusals are not there

**Sentence.** "Refused before any pad is made: two roads that pass through the same third; a 'direct'
road that is in fact relayed by the canonical server; a road with no report."

**What is there.** No code, no road type and no test. The road report also comes from the stack itself.
A device generally cannot detect that a "direct" road is secretly relayed.

**Fix.** Mark this as OWED, not as a property. Say the road report is trusted input, not something the
lock checks.

### 7. Medium: nothing separates the two directions

**Sentence.** "Each pair holds two pads, one for each direction."

**What is there.** One `Pad` type (line 38), no direction bit in the tag, and nothing stops the same
bytes being used both ways. `a7_reflection_if_pads_coincide` shows that if the two directional pads ever
hold the same bytes (a bad derivation, or a mix-up over which half is whose), a node's own message is
reflected back and accepted. Sealing on both sides with one pad is a two-time pad.

**Fix.** Give the two directions different types (`SendPad` and `RecvPad`), and put a direction byte and
a pad id in the authenticated data.

### 8. Medium: the arrival-order (CALM) claim does not hold for `join` as written

**Line.** `join`, lines 26 to 34, and constraint 2's "a pad exists when all its shares are held".

**Attack.** `join` XORs a multiset and has no pad id and no `n`. `a5_duplicate_share_changes_pad` shows a
share received twice changes the pad, and the result is then just the other share, which travelled in
the clear. A substituted share likewise changes the pad without any refusal.

**True statement.** The monotone set argument applies only with a known, authenticated `n` and no
duplicates.

**Fix.** Shares carry `(pad_id, index, n)`; the reader keeps one per index and refuses conflicting ones;
the pad appears only when the full set of `n` is present.

### 9. Medium: `split` and the planted test

**Lines.** `split`, lines 10 to 23; test `plant_same_share_twice_is_caught`, lines 157 to 166.

- `split(secret, n)` in the spec takes the random strings directly in the reference. It does not check
  that they are independent or even distinct. `a6_repeated_random_makes_last_share_the_secret` shows
  that with `r1 = r2`, the last share is the secret itself.
- `plant_same_share_twice_is_caught` catches nothing. It builds a leak and asserts the leak exists,
  without calling the reference at all.
- The table says the test is exhaustive "over every 1-byte secret … every pair for n = 3". The `n = 3`
  case uses a 4-bit secret.
- The spec says the two-line proof "is in the reference's comments". The comments state the claim but
  do not prove it.

**True statement.** Any n−1 shares are independent and uniform, provided the n−1 inputs are independent,
uniform and used once.

**Fix.** Rename the test or make it call `split`. State the claim exactly as above. Correct the size in
the table and add the proof.

### 10. Medium: an attacker can turn reordering into silent deletion

**Sentence.** "the reader skips forward and never back".

**Attack.** Delivering message B before A loses A as `Replayed` (as the reference's own
`a_lost_message_is_skipped` shows), and the writer is never told. Combined with Finding 1, deletion is
targeted.

**Fix.** The spec should say that reordering counts as loss, and that delivery needs acknowledgement at a
higher layer.

### 11. Medium: things the spec does not say but must

- **Crash and restore.** The writer must save `next` durably before releasing any sealed bytes. A
  restore from backup or a crash rollback reuses pad bytes. That is a two-time pad, and two tags under
  one `(r, s)` let an attacker solve for `r` and forge at will. This is worse than "a copied device is a
  copied pad".
- **Multi-device.** Two devices sharing one send pad are the same failure.
- **Traffic in the clear.** The offset field reveals the total bytes sent so far in that direction, and
  the length field reveals each message's length.
- **What refusals reveal.** Whether a refusal was `Replayed`, `PadSpent` or `Forged` tells an attacker
  the reader's counter and the pad's size.
- **Randomness.** Listed as open, but it needs a minimum requirement.
- **Pad storage and wiping on real media.** Zeroing a `Vec` (lines 50 and 59) is not erasure on flash
  or under swap, and the compiler may drop the writes; the spec's "spent bytes are wiped" needs this
  scope.

### 12. Low: length truncation in `seal`

**Line.** Line 97, `message.len() as u32`. A message of 4 GiB or more burns pad and produces output the
reader rejects as `Malformed`.

**Fix.** Refuse messages over `u32::MAX` before taking pad.

### 13. Wording

- "it carries no information at all" and "the halves are perfect" hold only for uniform, independent,
  single-use randomness.
- "refuses a forged, altered or replayed message" is false today (Finding 1).
- "Status: PROVED (cited)" in constraint 4 cites Wegman and Carter. Their result does not cover this
  use: offsets set by the attacker, unlimited retries, biased keys.
- "rests on no problem believed to be hard" is true. It should sit next to the fact that security then
  rests entirely on road independence, randomness and state handling, none of which the reference
  checks.

## What I tried that did not break

- **The message encoding inside the tag.** 7-byte chunks are below `P`, so distinct chunks stay
  distinct. The length is the leading coefficient and is at least 12, so a short final chunk and the
  same bytes padded with zeros, or with extra trailing zeros, give different polynomials. Different
  numbers of chunks give different degrees. The empty message is still covered by its 12-byte header.
  No two inputs give the same polynomial.
- **Other tag details.** The 61-bit result fits in the 8 bytes written. The two halves use separate pad
  bytes, so they are independent. A zero `r` makes the tag ignore the message, but it happens with
  probability about 2^-60.8 per half and is already inside the bound.
- **Shares.** With n−1 fresh uniform inputs, any n−1 shares are uniform and independent, and the
  exhaustive tests confirm this at small sizes.
- **The writer.** `Pad::take` and `seal` bounds checks are correct, and the writer never reuses a byte.
- **Wiping in `take_at`.** It only wipes bytes the reader skips past, which it never needs again. Lost
  messages and replays behave as stated.
- **Denial of service by a huge offset inside the pad.** An in-range `at` with a bad tag burns nothing
  (the overflow case is Finding 2).
- **The tag reveals nothing about the message.** The mask `s` is uniform and used once.
