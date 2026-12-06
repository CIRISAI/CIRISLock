# CIRISLock

**Secrecy and proof of origin between two parties, from parts that say nothing alone, stated as one
function. It rests on no problem believed to be hard: no key exchange, no signature, no hash. Its
safety rests instead on three things anyone can name: that no outsider saw every road, that the
random bytes were truly random, and that a byte of pad is never used twice.**

*Version 2, 6 December 2026. Version 1 was broken by a hostile review within an hour of being
written: a message could choose where its own authenticator key was read from, which let an
attacker forge. The report is `ATTACK_REPORT_1.md`; the broken reference is kept as
`cirislock_v1_broken.rs`; every attack in the report is now a test that must be refused. A lock is
only as good as the attempts to break it that are on the record.*

*The reference is `cirislock.rs`: one file, the standard library only, 12 tests. It is a statement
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
| `Joiner::add(share)` | holds one share per index; the pad exists when all `n` are held | nothing |
| `pads(pad_id, role, joined, messages)` | cuts a joined pad into four ranges that never overlap: keys and mask for each direction | nothing |
| `SendPad::seal(message)` | hides the message under mask bytes and adds a one-time authenticator from its own key slot | message length in mask bytes, and one 32-byte key slot |
| `RecvPad::open(sealed)` | checks the authenticator first; refuses a forged, altered, replayed, late or misdirected message | the same bytes, only when the message is genuine |

A **pad** is random bytes two parties both hold. Each end has one sender and one receiver, of
different types, so an end cannot seal with its receiving half or open its own message.

## The function, in the kernel's terms

Like the kernel, the lock is a function of what a node holds and of nothing else.

| | The constraint | How it is met | Status |
|---|---|---|---|
| 1 | **A part alone says nothing.** Hide any one share: the others have the same distribution whatever the secret, against unlimited computing. *Condition:* the `n - 1` random strings are uniform, independent and used once. | XOR with a fixed value is a bijection (the two-line proof is at the head of the reference). | PROVED (Shannon 1949), and machine-checked in Lean for every number of shares over any finite commutative group (`lean/Lock.lean`: `join_split`, `last_share_bij`, `views_equinumerous`; zero errors, no `sorry`). RUN, exhaustive: `n = 3`, every 1-byte secret, all 65,536 random choices, every pair of shares; `n = 2`, every secret (`a_part_alone_says_nothing`). Three planted leaks must be caught by the same detector (`planted_leaks_are_caught`). |
| 2 | **Any arrival order gives the same pad.** | A share carries its pad, its index and the count. One share is held per index; the same share again changes nothing; a different share at a held index is refused; no pad exists before the last share. The held set only grows. | Monotone, so by the CALM theorem it needs no coordination. RUN: four orders with repeats, a substituted share, a share for another pad (`any_arrival_order_gives_the_same_pad`). |
| 3 | **A byte is used once, with nobody to ask.** | One writer per direction; two counters that only grow; keys and masks in separate ranges. | RUN: `a_byte_is_used_once_and_a_late_message_is_lost`. *Condition:* the writer stores its counters durably BEFORE sealed bytes leave the device (below). |
| 4 | **A message the writer did not seal is refused.** One attempt succeeds with probability at most `((b + 2) / 2^60)^2` for a message of `b` 7-byte blocks, whatever the forger's computing. A receiver closes after 65,536 failed attempts, so over the life of a pad the bound is 65,536 times that. *Condition:* the 32 key bytes of a slot are uniform, unknown to the forger and used for one message. | Wegman and Carter (1981), with the key slot fixed by the message counter and never by anything the message says about pad offsets. | PROVED for this construction given its condition; the argument is in the reference's comment on `tag`. RUN: every single-bit change refused with no pad spent; the review's forgery, crash, guessing and reflection attacks refused (`attack_*`). |

## Where the secrecy comes from

Not from mathematics. From facts about the world that a person can judge.

- **Contact.** Two devices touch, or one reads the other's screen, and they trade pad. *Nobody else
  was in the room.*
- **Roads through a third.** A sends one share straight to B and the other by way of a canonical
  server. The server holds one share. A watcher of one road holds one share. *No one party saw
  every road.* More servers in more places are more roads.

Pads from both are XORed, and the result is secret if either fact held.

**Growing the pad.** New shares arriving over the roads are each sealed under old pad, so a share
that was swapped on the way is refused and the two ends do not drift apart. That gives integrity.
It does not give secrecy: **each round of growth is secret only if no one party saw every road in
that round.** One moment of contact protects what was traded then, and proves who is speaking
afterwards. It does not protect later rounds from someone who watches every road.

## What must be true, and what the lock cannot check

1. **The roads really are different.** The lock is told which road a share came by; it cannot see
   the road. A "direct" link that is quietly relayed by the canonical server, two roads that leave
   a device by the same connection, two thirds run by one operator: the lock cannot detect any of
   these. The road report is trusted input. Refusing to make a pad over roads that are reported
   as shared is OWED in the networking stack; it is not in the reference.
2. **The random bytes are random.** Uniform, independent, never reused. The reference takes them as
   input and makes none. The least a source must give is one unpredictable bit per bit; a
   generator stretched from a short seed puts a hard problem back in.
3. **The counters never go back.** If a device is restored from a backup, or crashes after sending
   and before saving its counters, it will use pad bytes twice. Two messages under one mask reveal
   each other, and two tags under one key let an attacker forge at will. The writer must save its
   counters before a sealed message leaves. Two devices must never share one sending pad.
4. **Spent pad is gone.** The reference overwrites spent bytes in memory. That is not erasure on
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
- **An attacker can close a pad** by sending 65,536 bad messages. That costs the pair their pad,
  not their secrets.
- **A copied device is a copied pad.**

## How to challenge it

1. Two secrets and a test that tells the shares of one from the shares of the other with one share
   hidden, better than a shuffle of the labels, over repeated trials. The test must say how many
   shares it looks at together.
2. Two orders of arrival, with or without repeats, that give different pads; or a pad that exists
   before its last share.
3. A sealed message that opens twice; two messages sealed under one pad byte; a pad byte used both
   as key and as mask.
4. A message the writer did not seal that the reader opens, more often than the bound.
5. An input to `open` or `Joiner::add` that makes the reference panic, loop or spend pad.
6. A place in the reference where a byte comes from anywhere but the pad or the message.
7. A sentence in this document that promises more than the reference and the cited theorems give.

## As one function of the networking stack

- **In:** shares as they arrive, each with its pad, index, count and reported road; messages to seal.
- **Out:** sealed bytes, or a refusal: `PadSpent`, `Replayed`, `Forged`, `Malformed`,
  `NotForThisPad`, `Closed`, `Conflict`. The reason is for the node itself. Sending it back down
  the road would tell an attacker the receiver's counters.
- **Kept by the node:** its pads and counters. Nothing else.

## What it is not yet

- Attacked more than once. One hostile review broke version 1; version 2 answers it and has had
  its own second review (see `ATTACK_REPORT_2.md` when present).
- Stated in Lean beyond constraint 1. OWED: the forgery bound of constraint 4.
- Sized: pad per pair per year.
- Supplied with randomness, erasure, durable counters, or road checking. Each is named above.
- Hardened: constant-time behaviour is attempted for the tag comparison only.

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
