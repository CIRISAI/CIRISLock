# CIRISLock version 2: second hostile review

Harness: `work/attack.rs`, which is `given/cirislock.rs` unchanged with `work/attack2_tests.rs` appended.
Built with `rustc --edition 2021 -O --test attack.rs -o attack` (rustc 1.95.0, x86_64). The run passes 21 of 21:
the 12 original tests and 9 attacks (`b1`..`b9`), each asserting that the attack succeeds.
A prototype of fix 1 is in `work/fixed.rs`. It moves the tag onto the plaintext. With it, all 12 original tests
still pass and B1 is refused as `Forged` (`work/fixed_attack.rs`).
Line numbers refer to `given/cirislock.rs`.

## Verdict: broken

The authenticator itself, the key-slot and counter logic, and the overflow handling now hold. But the
specification's headline promise, "proof of origin", fails. An attacker who is active on ONE road while a pad
is being made can make the receiver accept messages that open, with valid tags, to plaintext the writer did not
send. The attacker controls exactly which bytes change. Mixing in a contact pad by XOR does not stop it.
The fix is small (tag the plaintext, and confirm the pad at creation). Separately, the reference cannot resume
after a restart without reusing pad, and the spec names only half of that danger.

## Item 1: the first report's 13 findings

| # | Finding (v1) | v2 status | Where |
|---|---|---|---|
| 1 | Forgery: message picks its key offset | **answered** | l.200–203 `if i >= slots … let ko = … i … checked_mul(KEY)`; keys and mask are separate ranges (l.120); mask offset sits in the tagged header (l.156, l.204). Test `attack_known_plaintext_forgery_is_refused`. **But B8 brings the overlap back when the two ends disagree on `messages`.** |
| 2 | Header overflow panics | **answered** | l.202 `usize::try_from(i)…checked_mul`, l.209–210 `try_from`/`checked_add`; the 32-bit truncation is gone (fields parsed as u64). Test `attack_edge_headers_never_panic`. |
| 3 | Unlimited guesses; timing | **partly** | Budget: l.192, l.205. Constant-time compare: l.147–151. But `tag` makes 4 calls to `__umodti3` on operands that depend on the secret (finding 9). The a4b attack is not kept as a test, although the spec says "every attack in the report is now a test". |
| 4 | Bound form | **partly** | Text now reads `((b+2)/2^60)^2`, and the key words are masked to 61 bits (l.126), so the bound is valid. It does not say that `b` is the larger block count of the two messages, header included. It calls the life-of-pad bound "65,536 times that" (finding 8). It says "the argument is in the reference's comment on `tag`" (l.128–132), but the comment states the bound and gives no argument. |
| 5 | Growth "for good" | **answered in text only** | "each round of growth is secret only if no one party saw every road in that round." The new phrase "each sealed under old pad" cannot be done with the reference's operations at a gain (finding 6). |
| 6 | Road refusals absent | **answered in text only** | "The road report is trusted input… OWED in the networking stack." This is honest. |
| 7 | Directions | **answered** | `SendPad`/`RecvPad` (l.108–110), `dir` in the tagged header (l.155), separate halves (l.122). Test `attack_reflection_is_refused`. |
| 8 | join / CALM | **partly** | `Joiner` has pad id, index and n (l.75–97), and a repeat no longer changes the pad. But first-writer-wins makes the pad depend on arrival order whenever a conflicting share exists (B2), and it keeps the attacker's share (B1). |
| 9 | split / planted test / proof | **partly** | Proof added (l.11–16); size corrected; plants are labelled as detector plants. But the exhaustive test still does not call `split` (l.258–260 admits it), and the new equality refusal both misses the real degenerate cases and biases the output (B3, B4). |
| 10 | Reordering is deletion | **answered** | Spec "A late message is a lost message"; l.199; test `a_byte_is_used_once_and_a_late_message_is_lost`. |
| 11 | Unstated conditions | **partly** | Writer restore, multi-device, traffic, refusal reasons, minimum randomness and media erasure are all now stated. Missing: the reader's state going back (replays reopen, the budget resets), and that the reference provides no way to resume at all (B5, B6). |
| 12 | Length truncation | **answered** | l.169 refuses before any pad is spent. (No test.) |
| 13 | Wording | **partly** | The randomness condition is attached and "no hard problem" is balanced. But "refuses a forged, altered … message" and "proves who is speaking afterwards" are false under B1, and "PROVED … the argument is in the reference's comment" is still not true. |

## Findings, most severe first

### 1. High: one active road at pad creation gives authenticated, chosen plaintext changes

**Line.** l.174–175: the tag is computed over `header | ciphertext`. Spec: "refuses a forged, altered … message";
"Pads from both are XORed, and the result is secret if either fact held"; "One moment of contact … proves who is
speaking afterwards"; and, under its limits, "Someone who controls every road … can stand in the middle".

**Attack** (`b1_one_road_delta_flips_authenticated_plaintext`). The attacker is on road 1 only, has no contact
pad, and has no pad of any kind. It replaces share 1 with `share1 ⊕ D`, where `D` is zero on the key ranges and
nonzero at chosen mask positions. It also works if the attacker merely gets its share in first, because the
`Joiner` keeps the first share and refuses the genuine one as `Conflict`. B's pad becomes `pad ⊕ D`. The
contact pad XORed in afterwards leaves `D` in place, because XOR is linear. Every tag verifies, since the keys
agree and the tag covers only ciphertext. B decrypts `m ⊕ D`. Mask offsets are deterministic and travel in the
clear, so the attacker knows which plaintext byte each byte of `D` hits.

```
B1: genuine share then Err(Conflict); A sealed "PAY 0100 TO BOB"; B opened Ok("PAY 9100 TO BOB")
```

Later messages also open, and the failure count stays 0.

**True statement.** In v2, a tag proves that the ciphertext came from someone holding the key slot. It does not
prove that the receiver recovers the plaintext that was sent. Integrity of content needs every road
authenticated, not just "no one sees every road". A single active road is enough, and contact does not help
unless the road shares are authenticated under the contact pad before they are combined.

**Fix.** (a) Tag `header | plaintext`. In `open`, check the offsets with checked arithmetic, decrypt into a
scratch buffer, verify, and release or spend nothing on failure. The prototype is `work/fixed.rs`: the 12
original tests pass and B1 becomes `Err(Forged)`. The one-time `s` keeps the tag independent of the plaintext.
(b) At pad creation, make each end seal one fixed confirmation message before using the pad, so that a pad
mismatch shows up at once instead of draining the failure budget. (c) Say in the spec that road shares combined
with a contact pad must be authenticated under the contact pad first.

### 2. High: the reference cannot resume, so every restart reuses pad; the reader's half is unstated

**Line.** `pads` (l.115–123) is the only constructor, and it always sets `next_i: 0, next_mask: 0, fails: 0`.
`counters()` (l.165, l.185) reads the counters out, but nothing reads them back in. Spec condition 3 speaks only
of the writer ("it will use pad bytes twice"). Constraint 4 says "A receiver closes after 65,536 failed
attempts, so over the life of a pad the bound is 65,536 times that."

**Attack.**
- `b6_writer_restart_reuses_pad_through_the_only_constructor`: `c1 ⊕ c2 == m1 ⊕ m2`, and both messages use the
  same key slot, which lets an attacker solve for `r` and forge at will.
- `b5_reader_restart_reopens_old_messages_and_resets_budget`:
  `after restart, replay -> Ok("opened"), fails 1000 -> 0`.

**True statement.** Both ends must keep `next_i`, `next_mask` and `fails` durably. They must also keep the pad
itself in its wiped state, or a restart rebuilds the old key slots. The forgery bound is
`(restarts + 1) × 65,536 × ε` per direction unless `fails` is durable.

**Fix.** Add `SendPad::resume` and `RecvPad::resume`, taking the stored bytes and counters. Have both refuse
unless the counters are at or beyond the stored high-water mark. State the reader condition in condition 3 and
in constraint 4.

### 3. Medium: `messages` is unauthenticated, so a mismatch opens wrong plaintext and brings back v1's forgery

**Line.** l.115: `messages` is a free argument at each end, and the spec says the ranges are cut "the same way
at both ends". Nothing checks that they are.

**Attack** (`b8_…`). A uses `messages = 8` and B uses 9.

```
B8: genuine message, ends disagree on messages (8 vs 9) -> Ok, plaintext correct = false, fails = 0
B8: forged message at slot 8 with key = writer's mask bytes -> Ok("ACCEPTED")
```

B's key slot 8 is A's mask bytes 0..32. One known plaintext gives the key, and the first report's critical
forgery works again. A genuine message near the end of the pad can also hit the post-authentication
`Malformed` branch (l.211), because B's mask range is shorter.

**Fix.** Fix 1(a) catches the silent wrong plaintext, but not the slot-8 forgery, since the attacker then knows
that key. Make the layout a function of the pad length alone, or carry it in the pad's identity and confirm it
with fix 1(b).

### 4. Medium: the Joiner is first-writer-wins, so the pad depends on arrival order

**Line.** l.85–88: `Some(_) => Err(Refusal::Conflict)` keeps whatever share came first. Spec constraint 2:
"Any arrival order gives the same pad … Monotone, so by the CALM theorem it needs no coordination."

**Attack** (`b2_…`). The same three shares (the genuine pair plus one conflicting share) in two orders give two
different pads: `pads equal = false`. In B1, this is what lets an attacker who can only race, without blocking,
win.

**True statement.** Order-independence holds only when there are no conflicting shares.

**Fix.** A conflict poisons the joiner: `pad()` returns `Err(Conflict)` for good, whatever the order, and the
layer above re-runs the round. That is order-independent, and the spec should say so.

### 5. Medium: spent pad is not gone in the reference

**Line.** `Joiner.held` (l.75) keeps every share for the joiner's lifetime, and its fields are private with no
wipe method. `pads` copies out of `joined` (l.120–121), which the caller still holds. `SendPad` and `RecvPad`
have no `Drop` that zeroes them, and an odd final byte of `joined` is left unused and unwiped. Spec: "The
reference overwrites spent bytes in memory."

**Attack** (`b7_…`). `recovered from the Joiner after sealing: "spent and gone?"`

**Fix.** `Joiner::take(self) -> Vec<u8>`, which consumes and wipes the shares. Have `pads` take ownership of the
joined `Vec` and wipe it. Add zeroing `Drop` impls. Narrow the sentence to "overwrites the bytes it has spent in
the send and receive pads".

### 6. Medium (specification): growth "each sealed under old pad" costs more pad than it makes

**Sentence.** "New shares arriving over the roads are each sealed under old pad, so a share that was swapped on
the way is refused."

**What the reference gives.** `seal` is the only authenticating operation, and it spends one mask byte per byte
of the message (l.174, l.178). Sealing the `n` shares of an `L`-byte growth round spends `n·L` old mask bytes
and `n` key slots to gain `L` new bytes. Since `n ≥ 2`, the pad shrinks every round.

**Fix.** Add an authenticate-only operation that spends one 32-byte key slot and no mask, and tags
`(pad_id, index, n, road, bytes)`. Until it exists, mark growth as OWED.

### 7. Low: `split`'s refusal is too narrow to help, and it makes the scheme leak

**Line.** l.63 refuses two equal random strings. Spec constraint 1: "RUN, exhaustive: n = 3, every 1-byte
secret, all 65,536 random choices."

**Attacks.**
- `b3_…`: `split` accepts an all-zero string with `n = 2`, and `[a, b, a⊕b]` with `n = 4`. Both hand out the
  secret as the last share. With `n = 4`, the refused case `r1 = r2` does not even make the last share the
  secret.
- `b4_…`: the leak detector, run on the reference `split` with a redraw on refusal, reports
  `view (share0, share2) depends on the secret = true; share2 is never the secret`. The size of the leak is the
  probability of an equal pair, `2^(-8L)`. That is negligible at real lengths, but it means the stated "perfect"
  property does not hold for the reference. The exhaustive test avoids this only because it does not call
  `split` (l.258–260).
- The check `q == r` is an early-exit comparison of pad material: locally, its timing reveals the length of
  the common prefix of two random strings.

**Fix.** Delete the check. Or move it to a separate diagnostic that never feeds a redraw, and either test for
any XOR-dependent subset or none. Run the exhaustive test through `split` itself.

### 8. Low: the forgery bound is valid but under-specified

**Checked.** Suppose the attacker has seen one genuine tag at slot `i`. The difference polynomial in `r` has
degree `d ≤ max(b, b') + 1`. The 61-bit words give `r = 0` and `s = 0` double weight. The posterior on `r` is
then at most `(d + 2)/(2^61 − 1)` per half, which is `(b + 3)/(2^61 − 1)`. With no tag seen, `s` alone gives
at most `2/2^61` per half. The two halves have independent keys, so the probabilities multiply. The union
bound over `q` adaptive attempts holds. So the spec's `((b+2)/2^60)^2` is about 4 times generous, and it is
correct. The encoding is still injective, because the 29-byte header is fixed-length, the 7-byte chunks are
below `P`, and the length `≥ 29` is the leading coefficient. An `r = 0` key is inside the bound.

**What is missing.**
- `b` must be the larger of the forged and genuine block counts, counted as `⌈(29 + len)/7⌉`. A forger may
  choose `len` up to `2^32 − 1`, which makes `b ≈ 2^29.2` and the per-attempt bound about `2^-61.6`.
- Over the budget the bound is a sum, `Σ ((b_j + 2)/2^60)^2 ≤ 2^16 · ((b_max + 2)/2^60)^2`, which is about
  `2^-45.6` at the maximum length. It is per direction (there are two receivers), and per restart (finding 2).
- The argument is not in the comment, as the spec claims.

**Fix.** State all of the above, and put the five-line argument in the comment.

### 9. Low: timing, and what an outsider learns

- `tag` compiles to 4 calls to `__umodti3`, whose operands depend on the secret `r`, so its running time can
  vary with the key. The spec admits that only the comparison is attempted, but the leak sits in the key
  arithmetic, not just in the comparison. Use a fixed-time Mersenne reduction:
  `(x & P) + (x >> 61)`, then one conditional subtract.
- The refusals before the tag (`NotForThisPad`, `Malformed`, `Replayed`, `PadSpent`) are fast and uncounted,
  while `Forged` costs a tag over `len` bytes. `b9_…` shows that `PadSpent` at `i ≥ slots` locates the pad's
  message capacity without spending any budget: `capacity located at i = 8`. Add "the number of messages the
  pad can carry, by probing" to "what an outsider sees", or check the tag before the capacity refusal.
- The budget counts line noise and configuration mismatch the same as attack. On a link without a lower-layer
  checksum, honest corruption closes the pad over its life. Say so.

### 10. Wording

- The header comment (l.3) cites `ATTACK_REPORT.md`, but the file is `ATTACK_REPORT_1.md`.
- "every attack in the report is now a test": a4b, the timing prefix oracle, is not.
- "a different share at a held index is refused": true, but that keeps the first share, not the right one
  (finding 4).

## What I tried that did NOT break

- **Pad reuse in `seal`.** `next_i` and `next_mask` only grow, the checks happen before anything is spent
  (l.169–170), and the key and mask ranges are disjoint at either end when both ends use the same layout.
- **Attacker-chosen `i ≥ next_i`.** A refused message changes nothing: no counter moves and nothing is wiped
  (`every_bit_flip_is_refused` checks this). A blind guess at an unused slot succeeds with probability at most
  `2^-120` and counts against the budget. Only an accepted message wipes slots, and a genuine message delivered
  out of order wipes only slots the writer has already used. That is loss, which is stated, not
  desynchronisation.
- **The post-authentication `Malformed` (l.211).** It is unreachable for a genuine writer when both ends share a
  layout, because the offsets of accepted messages increase. It does not wipe or advance anything.
- **Arithmetic.** `next_i as usize * KEY` (l.171, l.213) is bounded by `slots`. On 32-bit targets every parse
  goes through `u64` and `try_from`. `messages.checked_mul(KEY)` and `k >= half` are both checked. An odd
  `joined` length is handled the same way at both ends.
- **Joiner memory** is `n × len`, both chosen by the caller. It is a concern only if the stack takes `n` and
  `len` from an unauthenticated first share, which the reference does not do.
- **The key words.** Masking to 61 bits gives every residue once and zero twice, which the bound accounts for.
- **Reflection and pad id.** Both are refused before the tag, and they do not count as failures because they
  spend no key.
- **Locking a pair out.** 65,536 bad messages cost about 3 MB of traffic and close the pad. The spec states
  this honestly ("costs the pair their pad, not their secrets").
