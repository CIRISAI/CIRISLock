# CIRISLock

**Secrecy and proof of origin between two parties, from parts that say nothing alone, stated as one
function. It rests on no problem believed to be hard: no key exchange, no signature, no hash. Its
safety rests instead on three things anyone can name: that no outsider saw every road, that the
random bytes were truly random, and that a byte of pad is never used twice.**

*Version 3, 6 December 2026. This design has been broken twice by hostile reviews, both on the day
it was written, and both reports are kept beside it.*

- *Version 1 let a message choose where its own authenticator key was read from. An attacker who
  knew one plaintext could forge (`ATTACK_REPORT_1.md`, `cirislock_v1_broken.rs`).*
- *Version 2 fixed that. Its tag covered the ciphertext, so if one road was tampered with while a
  pad was being made, the two ends held slightly different pads and the receiver accepted altered
  plaintext under a valid tag. It also could not resume after a restart
  (`ATTACK_REPORT_2.md`, `cirislock_v2_broken.rs`).*
- *Version 3 answers every finding of both reports. Every attack is a test that must be refused.*

*A lock is only as good as the recorded attempts to break it. Two breaks in one day mean a third is
likely; this is published so that it can be found.*

*The reference is `cirislock.rs`: one file, the standard library only, 16 tests. It is a statement
of the design that can be run. It is not hardened software and guards nothing yet.*

## The picture

Tear a banknote in two. Either half alone is worth nothing and tells you nothing about the other.
Send the halves by two different roads. Whoever holds both has the note; whoever intercepts one has
paper. CIRISLock tears random bytes instead of banknotes. When the bytes used to tear are truly
random and used once, one half carries no information at all about the whole.

## The whole of it

Everything is XOR and arithmetic modulo the prime `2^61 - 1`.

| operation | what it does | what it costs |
|---|---|---|
| `split(pad_id, secret, random)` | makes `n` shares: the `n - 1` random strings it is given, and one more so that all `n` XOR to the secret | `n - 1` random strings, uniform, independent, never used before |
| `Joiner` | holds one share per place; two different shares for one place void the round; `take` gives the pad once all are held, and wipes the shares | nothing |
| `pads(pad_id, role, joined)` | cuts a joined pad into parts that never overlap, as a function of its length alone, and computes the pad's **print** | the first 32 bytes, for the print |
| `SendPad::confirm()` | sends the print, sealed; must be sent before anything else | one key slot, 16 mask bytes |
| `SendPad::seal(message)` | hides the message and adds a one-time authenticator of the header and the plaintext | the message's length in mask bytes, one 32-byte key slot |
| `SendPad::stamp(public)` | proves the origin of data that is not hidden | one key slot, no mask |
| `RecvPad::open`, `RecvPad::check` | refuse anything forged, altered, replayed, late, misdirected, or sent before the prints matched | the same bytes, only when genuine |
| `save`, `load` | the whole state of a pad, for durable storage | nothing |

A **pad** is random bytes two parties both hold. Each end has one sender and one receiver, of
different types, so an end cannot seal with its receiving half or open its own message.

## The function, in the kernel's terms

Like the kernel, the lock is a function of what a node holds and of nothing else.

| | The constraint | How it is met | Status |
|---|---|---|---|
| 1 | **A part alone says nothing.** Hide any one share: the others have the same distribution whatever the secret, against unlimited computing. *Condition:* the `n - 1` random strings are uniform, independent and used once. | XOR with a fixed value is a bijection (the two-line proof is at the head of the reference). | PROVED (Shannon 1949), and machine-checked in Lean for every number of shares over any finite commutative group (`lean/Lock.lean`: `join_split`, `last_share_bij`, `views_equinumerous`; zero errors, no `sorry`). RUN, exhaustive and through `split` itself: `n = 3`, every 1-byte secret, all 65,536 random choices, every pair of shares; `n = 2`, every secret (`a_part_alone_says_nothing`). Four planted leaks must be caught by the same detector, among them a split that redraws when two random strings are equal (`planted_leaks_are_caught`). |
| 2 | **Any arrival order gives the same outcome.** | A share carries its pad, its place and the count. One share is held per place; the same share again changes nothing; no pad exists before the last share. | Monotone when no two shares conflict, so by the CALM theorem it needs no coordination. Two different shares for one place void the round in every order; the round is run again. RUN: four orders with repeats; a conflicting share in three orders (`any_arrival_order_gives_the_same_pad`). |
| 3 | **A byte is used once, with nobody to ask.** | One writer per direction; counters that only grow; keys and masks in separate ranges fixed by the pad's length. | RUN: `a_byte_is_used_once_and_a_late_message_is_lost`, `the_layout_is_not_a_choice`, `save_and_load_carry_on`. *Condition:* both ends store their state durably and never load an older one (below). |
| 4 | **What the reader accepts is what the writer sealed.** The tag covers the header and the plaintext. One forgery attempt succeeds with probability at most `((b + 3) / (2^61 - 1))^2`, where `b` is the larger number of 7-byte blocks of the forged and the genuine data. Messages are capped at 1 MiB, so one attempt is below `2^-87`. A receiver closes after 65,536 failures, so over the life of one direction of one pad the total is below `2^-71`, whatever the forger's computing. *Conditions:* the key slot is uniform, unknown to the forger and used once; the failure count is never rolled back. | Wegman and Carter (1981). The key slot is fixed by the message counter. The argument is written out at the head of the reference. | PROVED on paper for this construction, given its conditions; not machine-checked. RUN: every single-bit change refused; both reviews' forgery, crash, guessing, reflection and tampered-road attacks refused (`attack_*`). |
| 5 | **Two ends whose pads differ find out before anything is accepted.** | Each pad has a print: an authenticator of the whole pad under 32 bytes of the pad itself. Each end sends its print, sealed, first. An end that receives a different print closes for good. Nothing else is sealed or opened until then. | RUN: `attack_one_tampered_road_is_refused`, `nothing_before_confirmation`. |

## Where the secrecy comes from

Not from mathematics. From facts about the world that a person can judge.

- **Contact.** Two devices touch, or one reads the other's screen, and they trade pad. *Nobody else
  was in the room.*
- **Roads through a third.** A sends one share straight to B and the other by way of a canonical
  server. The server holds one share. A watcher of one road holds one share. *No one party saw
  every road.* More servers in more places are more roads.

Pads from both are XORed, and the result is secret if either fact held.

**Growing the pad.** New shares arriving over the roads are stamped under old pad: one key slot
each and no mask, so a round gains more pad than it spends. A share that was swapped on the way
is refused, and the new pad is confirmed by its print before use. That gives integrity. It does
not give secrecy: **each round of growth is secret only if no one party saw every road in that
round.** One moment of contact protects what was traded then and proves who is speaking
afterwards, provided shares that are mixed with the contact pad were first stamped under it. It
does not protect later rounds from someone who watches every road.

## What must be true, and what the lock cannot check

1. **The roads really are different.** The lock is told which road a share came by; it cannot see
   the road. A "direct" link that is quietly relayed by the canonical server, two roads that leave
   a device by the same connection, two thirds run by one operator: the lock cannot detect any of
   these. The road report is trusted input. Refusing to make a pad over roads that are reported
   as shared is OWED in the networking stack; it is not in the reference.
2. **The random bytes are random.** Uniform, independent, never reused. The reference takes them as
   input and makes none. The least a source must give is one unpredictable bit per bit; a
   generator stretched from a short seed puts a hard problem back in.
3. **The state never goes back, at either end.** If a writer is restored from a backup, or crashes
   after sending and before saving, it will use pad bytes twice. Two messages under one mask reveal
   each other, and two tags under one key let an attacker forge at will. If a reader is restored,
   old messages open again and its failure count starts over. Each end must save its whole state
   (`save`) before a sealed message leaves or after one is opened or refused, and must never load
   an older state. The reference cannot detect a stale load. Two devices must never share a pad.
4. **Spent pad is gone.** The reference overwrites the bytes it has spent, the shares a joiner held and the joined pad it was given. That is not erasure on
   flash storage or in a swap file, and a compiler may remove such writes. Real erasure is OWED.

## What the lock makes plain, because nothing else is in the way

This is the only cryptography on the wire.

- **If one party watches every road and there was never contact, there is no secrecy at all.**
- **A first meeting over roads alone is not proof of who is there.** Someone who controls every
  road at that moment can stand in the middle.
- **There is no signature anyone can check.** A sealed message proves its origin to the one party
  who shares the pad. For something a whole group must be able to check, the lock offers only a
  count of witnesses: the author seals it to several canonical servers, and each seals its word
  to each reader. That is trust in the servers.
- **Naming a record by its digest is outside the lock.** A digest is a hash.
- **What an outsider on a road still sees:** that a message was sent, its length, the running
  count of messages and of bytes in each direction, and the pad's name. The lock hides content
  and nothing else.
- **A late message is a lost message.** If B arrives before A, A is refused. The layer above must
  acknowledge and resend. An attacker who can delay can therefore delete, as on any road.
- **An attacker can close a pad** by sending 65,536 bad messages, about 3 megabytes. That costs the
  pair their pad, not their secrets. Line noise counts the same as attack, so a road without its
  own checksum will close a pad over time.
- **Tampering with one road while a pad is made voids that pad.** The prints differ and both ends
  close. Nothing is accepted, and the round must be run again.
- **A copied device is a copied pad.**

## How to challenge it

1. Two secrets and a test that tells the shares of one from the shares of the other with one share
   hidden, better than a shuffle of the labels, over repeated trials. The test must say how many
   shares it looks at together.
2. Two orders of arrival, with or without repeats, that give different pads; or a pad that exists
   before its last share.
3. A sealed message that opens twice; two messages sealed under one pad byte; a pad byte used both
   as key and as mask; a message accepted before the prints matched.
4. A message the writer did not seal that the reader opens, more often than the bound.
5. An input to `open` or `Joiner::add` that makes the reference panic, loop or spend pad.
6. A place in the reference where a byte comes from anywhere but the pad or the message.
7. A sentence in this document that promises more than the reference and the cited theorems give.

## As one function of the networking stack

- **In:** shares as they arrive, each with its pad, index, count and reported road; messages to seal.
- **Out:** sealed bytes, or a refusal: `PadSpent`, `Replayed`, `Forged`, `Malformed`,
  `NotForThisPad`, `Closed`, `Conflict`, `Unconfirmed`. The reason is for the node itself. Sending it back down
  the road would tell an attacker the receiver's counters.
- **Kept by the node:** its pads and counters. Nothing else.

## What it is not yet

- Sound by any record. Two hostile reviews, two breaks. Version 3 has had a third review if
  `ATTACK_REPORT_3.md` is present.
- Stated in Lean beyond constraint 1. OWED: the forgery bound of constraint 4.
- Sized: pad per pair per year.
- Supplied with randomness, erasure, durable counters, or road checking. Each is named above.
- Hardened. The tag comparison and the modular reduction avoid data-dependent branches and
  division, as written; what a compiler makes of them has not been examined.

## Prior art: this is not a new lock

Nothing in CIRISLock is new as cryptography. A search on 6 December 2026 (not exhaustive; abstracts
and summaries read, the papers themselves not yet read in full) found the whole shape already
published, and in stronger forms:

- **Distributed Symmetric Key Establishment (DSKE).** Lo, Montagna, von Willich and others,
  arXiv:2205.00615; a composable security proof, arXiv:2304.13789; an IETF Internet-Draft,
  draft-mwag-dske. Clients and several "Security Hubs" hold pre-shared random data; a key is
  agreed through the hubs with secret sharing so that no hub learns it; the security is
  information-theoretic. This is the canonical-server design, already specified and proved. It
  uses Shamir's threshold sharing, so it survives a hub that fails or lies, which CIRISLock's
  all-or-nothing XOR does not. OWED: read it in full; decide whether to adopt its threshold
  scheme or the draft itself; check its intellectual-property statements before building.
- **Secrecy over several roads without any key.** Dolev, Dwork, Waarts and Yung (1993). Ahmadi and
  Safavi-Naini, "Multipath private communication", arXiv:1401.3659. Haghighi and others (IEEE CNS
  2022), all-of-n sharing over node-disjoint paths, with the same warning that paths are hard to
  keep apart in practice. Rass, IETF draft-rass-panrg-mpath-usecase, the same argument for
  multipath routing. An XOR-only scheme for layered multipath networks, arXiv:2509.25113.
- **The one-time pad with a Wegman and Carter authenticator** is the standard way keys from quantum
  key distribution are used, and its key handling has its own literature (Portmann, "Key
  recycling in authentication", arXiv:1202.1229).

What this repository adds is not a scheme. It is a bare statement of one in plain words, a
reference short enough to read in one sitting, a machine-checked proof of its first claim, and
the record of how it was broken and what was changed.

## Credits

Vernam (1917) and Shannon (1949), the one-time pad and perfect secrecy. Wegman and Carter (1981),
the unconditional authenticator. Dolev, Dwork, Waarts and Yung (1993), secrecy over several roads.
Maurer (1993), why two parties on one watched road cannot do it. Hellerstein and Alvaro, the CALM
theorem. The hostile reviewer of version 1, for the forgery.

*AI-assisted, stated openly.*
