# CIRISLock

**Secrecy and proof of origin between two parties, from parts that say nothing alone, stated as one
function. It rests on no problem believed to be hard: no key exchange, no signature, no hash.**

*Private draft, 6 December 2026. Not in any repository. One author, not yet attacked by anyone else.
The reference is `cirislock.rs` beside this file: one file, the standard library only, 7 tests.*

Every lock in use today rests on a problem nobody has yet solved. When someone solves it, every
door with that lock opens at once. This lock has no such problem in it. What it asks for instead
is stated in one sentence, and anyone can check whether it holds for them: **an outsider must not
have seen every part.**

## The picture

Tear a banknote in two. Either half alone is worth nothing and tells you nothing about the other.
Send the halves by two different roads. Whoever holds both has the note; whoever intercepts one has
paper. CIRISLock tears random bytes instead of banknotes, and the halves are perfect: one half is
not merely hard to use, it carries no information at all.

## The whole of it

Five operations. Everything is XOR and arithmetic modulo the prime `2^61 - 1`.

| operation | what it does | what it costs |
|---|---|---|
| `split(secret, n)` | makes `n` shares: `n - 1` random strings and one more so that all `n` XOR to the secret | `n - 1` random strings |
| `join(shares)` | XORs them back, in any order | nothing |
| `pad.take(k)` | hands out `k` pad bytes, once, and wipes them | `k` pad bytes |
| `seal(pad, message)` | hides the message under pad bytes and adds a one-time authenticator | message length + 32 pad bytes |
| `open(pad, sealed)` | checks the authenticator first; refuses a forged, altered or replayed message; spends no pad on a refusal | the same bytes, on the reader's copy |

A **pad** is random bytes two parties both hold. It is made once by `join`, then spent by `seal`.
Each pair holds two pads, one for each direction, so each side spends only its own and the two
never need to agree on who used which byte.

## The function, in the kernel's terms

`lock(shares held, bytes spent, message)`. Like the kernel, it is a function of what a node holds
and of nothing else.

| | The constraint | How it is met | Status |
|---|---|---|---|
| 1 | **A part alone says nothing.** Any `n - 1` of the `n` shares have the same distribution whatever the secret, against unlimited computing. | XOR with a uniform string is a bijection. | PROVED (Shannon 1949; the two-line argument is in the reference's comments). RUN: exhaustive over every 1-byte secret for `n = 2`, every pair for `n = 3` (`a_part_alone_says_nothing`). OWED: the general statement in Lean. |
| 2 | **Any arrival order gives the same pad.** | XOR commutes. Shares are only ever added; a pad exists when all its shares are held and never changes after. | Monotone, so by the CALM theorem it needs no coordination. RUN: `any_arrival_order_gives_the_same_pad`. |
| 3 | **A byte is used once, with nobody to ask.** | One writer per pad; a counter that only grows; the reader skips forward and never back. | RUN: `a_byte_is_used_once`, `a_lost_message_is_skipped`. This is the non-monotone part, and it is made local by giving each direction its own pad. |
| 4 | **A message that was forged or changed is refused.** | Wegman and Carter (1981): the message as a polynomial at a secret point, plus a secret mask, fresh for every message. A forger succeeds with probability at most `(blocks / 2^61)^2`, whatever their computing. | PROVED (cited). RUN: every single-bit change refused, and a refusal spends no pad (`every_bit_flip_is_refused`). |

## Where the secrecy comes from

Not from mathematics. From one of two facts about the world, each of which a person can judge:

- **Contact.** Two devices touch, or one reads the other's screen. They trade pad. *Nobody else was
  in the room.*
- **Roads through a third.** A sends one share straight to B and the other by way of a canonical
  server. The server holds one share: paper. A watcher of one road holds one share: paper. *No one
  party saw every road.* More servers in more places are more roads.

The two add. Pads from both are XORed, and the result is secret if either fact held.

**Growing the pad.** New shares arriving over the roads are checked with 32 bytes of the old pad.
So a small spend of old pad admits a large amount of new pad, and an outsider who tampers with a
road is refused. After one moment of contact a pair can keep itself supplied for good.

## What the lock makes plain, because nothing else is in the way

This is the only cryptography on the wire. The roads carry shares in the clear. So:

- **If one party watches every road and there was never contact, there is no secrecy at all.** Not
  weakened: none. The last mile out of a device is one road unless the device has two ways out.
- **A first meeting over roads alone is not proof of who is there.** Someone who controls every
  road at that moment can stand in the middle. Contact, or a pad already held, closes this.
- **There is no signature anyone can check.** A sealed message proves its origin to the one party
  who shares the pad. For a statement the whole group must be able to check, the lock offers only
  this: the author seals it to several canonical servers, and each server seals its word to each
  reader. That is a count of witnesses, which is trust in the servers and not mathematics.
- **Naming a record by its digest is outside the lock.** A digest is a hash, and a hash rests on a
  hard problem. The lock neither uses one nor replaces one.
- **A copied device is a copied pad.** Spent bytes are wiped; unspent ones are only as safe as the device.

Every other lock hides these questions behind a hard problem. Here they are the whole of the risk,
in words.

## How to challenge it

Each claim has a row anyone can file against it.

1. Two secrets and a test that tells one share of the first from one share of the second, better
   than a shuffle of the labels, over repeated trials.
2. Two orders of arrival that give different pads.
3. A sealed message that opens twice, or two messages sealed under one pad byte.
4. A message the writer did not seal that the reader opens, found more often than the stated bound.
5. A place in the reference where a byte comes from anywhere but the pad or the message.

A test of claim 1 must say how many shares it looks at together. A test that looks only at pairs
says nothing about three.

## As one function of the networking stack

The stack hands the lock three things and takes back one.

- **In:** share bytes as they arrive, each tagged with its pad and its road; the road report (which
  third, which way out of the device); messages to seal.
- **Out:** sealed bytes, or a refusal with its reason: `PadSpent`, `Replayed`, `Forged`, `Malformed`.
- **Refused before any pad is made:** two roads that pass through the same third; a "direct" road
  that is in fact relayed by the canonical server; a road with no report.
- **Kept by the node:** its pads and two counters per pair. Nothing else.

No part of the stack needs to understand the lock, and the lock needs nothing from the stack but
bytes and the names of roads.

## What it is not yet

- Reviewed by anyone but its author.
- Stated in Lean. Owed: constraint 1 for all `n` and all lengths; the forgery bound of constraint 4.
- Sized. Owed: pad per pair per year for the messages that matter, and for everything.
- Supplied with randomness. The reference takes random bytes as an input and makes none. Where a
  device gets true random bytes is the one hard engineering question the lock leaves open.
- Measured on real roads: how often two roads really are independent.

## Credits

Shannon (1949), the one-time pad and perfect secrecy. Vernam (1917), the cipher. Wegman and Carter
(1981), the unconditional authenticator. Dolev, Dwork, Waarts and Yung (1993), secrecy over several
roads. Maurer (1993), why two parties on one watched road cannot do it. Hellerstein and Alvaro, the
CALM theorem. The shape is the one the CIRIS record began with: two wholes alike in every part and
different only as wholes.
