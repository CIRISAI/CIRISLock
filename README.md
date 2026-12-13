# CIRISLock

**Secrecy and proof of origin between two parties, from parts that say nothing alone, stated as one
function. It rests on no problem believed to be hard: no key exchange, no signature, no hash. Its
safety rests instead on three things anyone can name: that no outsider saw every road, that the
random bytes were truly random, and that a byte of pad is never used twice.**

*Version 7, 13 December 2026. This design was broken twice by hostile reviews on the day it was
written. A third review found no break of the core and four faults, a fourth three, a fifth
four. A sixth broke two things the fifth's answers had added. All six reports are kept beside
it.*

- *Version 1 let a message choose where its own authenticator key was read from. An attacker who
  knew one plaintext could forge (`reports/ATTACK_REPORT_1.md`, `history/cirislock_v1_broken.rs`).*
- *Version 2 fixed that. Its tag covered the ciphertext, so if one road was tampered with while a
  pad was being made, the receiver accepted altered plaintext under a valid tag. It also could not
  resume after a restart (`reports/ATTACK_REPORT_2.md`, `history/cirislock_v2_broken.rs`).*
- *Version 3 fixed those. The third review's verdict was "sound after these fixes": a counter
  rolled back over wiped bytes met an all-zero key; pad growth depended on arrival order; one
  sentence about confirmation promised more than the code; a half-written state was accepted
  (`reports/ATTACK_REPORT_3.md`, `history/cirislock_v3.rs`).*
- *Version 4 answered them. The fourth review found no break of the core and three faults: a
  writer whose mask counter was rolled back over wiped bytes sealed with a mask of zeros, so the
  message left in the clear; a reader that reached its failure limit kept its pad until the next
  message came; and copies of pad bytes were left unwiped. It also found the print's bound stated
  for more than was proved (`reports/ATTACK_REPORT_4.md`, `history/cirislock_v4.rs`).*
- *Version 5 answered them. The fifth review found no break of the core and four faults. A state
  stored in pieces, some from before a seal and some from after, still loaded, and the next
  message left in the clear. An end could seal before its own receiver held the far end's print:
  whoever filled every place of a first pad read what was sealed at once, and two ends that took
  one role used every byte twice. Copies of pad bytes were freed unwiped where a call failed
  (`reports/ATTACK_REPORT_5.md`, `history/cirislock_v5.rs`).*
- *Version 6 answered them with a check on stored states, a rule that an end seals nothing until
  its own receiver has confirmed, and a stamp for growth rounds. The sixth review broke two of
  those. The page said a state changed by someone who could not read it was refused: a print
  field of zeros keyed a check that was zero for every state, and no check made from the state
  alone stops a writer who replaces the whole of it. And a growth round was admitted by any
  stamp over bytes of the right shape, so an end that stamped a document of an outsider's
  choosing could admit that outsider's pad (`reports/ATTACK_REPORT_6.md`,
  `history/cirislock_v6.rs`).*
- *Version 7 answers them. The check is stated as what it is, a guard against accidents, and has
  no empty key. A growth round has a stamp of its own kind, which no call makes over bytes of
  the caller's choosing. It has not yet been attacked.*

*Every attack the reference can refuse is a test in it. Five cannot be refused by any code here,
and are conditions instead: random strings that are not random; a state loaded from an older
save; a stored state that someone else can write; storage that keeps what was wiped; and a first
pad whose every place was filled by someone else.*

*A lock is only as good as the recorded attempts to break it. This is published so that the next
break can be found.*

*The reference is `cirislock.rs`: one file, the standard library only, 33 tests. It is a statement
of the design that can be run. It is not hardened software and guards nothing yet.*

## What it is for

Private, secure and safe coordination between people, with nobody in the middle, free and open
source, and **with no quantum component**. Everything here is ordinary arithmetic on ordinary
devices and ordinary networks. Schemes with the same guarantee have mostly been built around
quantum links or key material shipped on hardware; this one is meant for a network of people's
own devices.

It is one of three parts, each stated as one function and each published with its limits:

- the **kernel** decides what a group's statements mean: who is in a room, what counts, what is
  settled ([CIRISKernel](https://github.com/CIRISAI/CIRISKernel));
- the **record** carries those statements between devices (the CIRIS evidence graph, CEG);
- the **lock**, this repository, is meant to keep what travels between two devices secret and
  proves which of the two sent it.

The lock is not yet joined to the other two. What joining needs from the network is listed under
"What must be true, and what the lock cannot check".

A second part stands beside the lock: `LINK.md` and `cirislink.rs`. Two devices that have met
carry a secret they traded in the keys of every later session between them. That rests on a
hash. No claim on this page is about it.

## The picture

Tear a banknote in two. Either half alone is worth nothing and tells you nothing about the other.
Send the halves by two different roads. Whoever holds both has the note; whoever intercepts one has
paper. CIRISLock tears random bytes instead of banknotes. When the bytes used to tear are truly
random and used once, one half carries no information at all about the whole.

## The whole of it

Everything is XOR, arithmetic modulo the prime `2^61 - 1`, and, for the print alone,
multiplication in the field of `2^128` elements.

| operation | what it does | what it costs |
|---|---|---|
| `split(pad_id, secret, random)` | makes `n` shares: the `n - 1` random strings it is given, and one more so that all `n` XOR to the secret | `n - 1` random strings, uniform, independent, never used before |
| `Joiner::new`, `Joiner::growth` | holds one share per place; two different shares for one place void the round. A first pad's joiner gives the pad by `take` once all are held, and wipes the shares. A growth round's joiner gives it only with the round's stamp: by `take_stamped` if the far end's round stamp over all its shares checks | nothing |
| `pads(pad_id, role, joined)` | cuts a joined pad (1,056 bytes to 1 GiB) into parts that never overlap, as a function of its length alone, and computes the pad's **print** | the first 32 bytes, for the print |
| `SendPad::confirm()` | sends the print, sealed; must be sent before anything else | one key slot, 16 mask bytes |
| `SendPad::seal(far, message)` | hides the message and adds a one-time authenticator of the header and the plaintext. `far` is this end's own receiver: nothing is sealed until it has confirmed | the message's length in mask bytes, one 32-byte key slot |
| `SendPad::stamp(far, public)` | proves the origin of data that is not hidden, under the same rule. It admits no growth round, whatever the data | one key slot, no mask |
| `SendPad::stamp_round(far, joiner)` | the one stamp that admits a growth round, over every share the joiner holds, with this end's copy of the new pad. It is a kind of its own: `check` refuses it, and no call makes it over bytes of the caller's choosing | one key slot, no mask |
| `RecvPad::open`, `RecvPad::check` | refuse anything forged, altered, replayed, late, misdirected, or sent before the prints matched | the same bytes, only when genuine |
| `save`, `load` | the whole state of a pad, for durable storage. It ends with a check against accidents; `load` refuses a state whose check fails | nothing |

A **pad** is random bytes two parties both hold. Each end has one sender and one receiver, of
different types, so an end cannot seal with its receiving half or open its own message. The two
ends take different roles, A and B, and agree which is which before the pad is cut: by the order
of their names, say. Two ends that take the same role never confirm and never seal. Each sends
its print once, and the two confirmations are the same bytes.

## The function, in the kernel's terms

Like the kernel, the lock is a function of what a node holds and of nothing else.

| | The constraint | How it is met | Status |
|---|---|---|---|
| 1 | **A part alone says nothing.** Hide any one share: the others have the same distribution whatever the secret, against unlimited computing. *Condition:* the `n - 1` random strings are uniform, independent and used once. | XOR with a fixed value is a bijection (the two-line proof is at the head of the reference). | PROVED (Shannon 1949). Machine-checked in Lean (`lean/Lock.lean`) for any number of shares over any finite commutative group, as a counting statement: with one share hidden, each view arises from exactly as many random choices under one secret as under any other (`view_count_eq`; `view_all_count_eq` for any one of all the shares, the last included). Under uniform random shares that is equal distributions. The Lean file defines no probability measure and is not tied to the Rust. RUN, exhaustive and through `split` itself: `n = 3`, every 1-byte secret, all 65,536 random choices, every pair of shares; `n = 2`, every secret (`a_part_alone_says_nothing`). Five planted leaks must be caught by the same detector, among them a split that redraws when two random strings are equal (`planted_leaks_are_caught`). |
| 2 | **Any arrival order gives the same outcome.** | A share carries its pad, its place and the count. One share is held per place; the same share again changes nothing; no pad exists before the last share. | Monotone when no two shares conflict, so by the CALM theorem it needs no coordination. Two different shares for one place void the round in every order in which both arrive before the pad is taken; the round is run again. A share that arrives after the pad was taken voids nothing: if the first was the false one, the print shows it. RUN: four orders with repeats; a conflicting share in three orders (`any_arrival_order_gives_the_same_pad`); a true share that arrives too late (`review4_a_share_that_comes_after_the_pad_was_taken_voids_nothing_and_the_print_shows_it`). |
| 3 | **A byte is used once, with nobody to ask.** | One writer per direction, when the two ends took different roles; counters that only grow; keys and masks in separate ranges fixed by the pad's length. | RUN: `a_byte_is_used_once_and_a_late_message_is_lost`, `the_layout_is_not_a_choice`, `save_and_load_carry_on`. *Condition:* both ends store their state durably and never load an older one (below). |
| 4 | **What the reader accepts is what the writer sealed.** The tag covers the header and the plaintext. One forgery attempt succeeds with probability at most `((b + 3) / (2^61 - 1))^2`, where `b` is the larger number of 7-byte blocks of the forged and the genuine data. Messages are capped at 1 MiB, so one attempt is below `2^-87`. A receiver closes after 65,536 failures, so over the life of one direction of one pad the total is below `2^-71`, whatever the forger's computing. *Conditions:* the key slot is uniform, unknown to the forger and used once; the failure count is never rolled back. | Wegman and Carter (1981). The key slot is fixed by the message counter. The argument is written out at the head of the reference. | PROVED on paper for this construction, given its conditions; not machine-checked. RUN: every single-bit change refused; the reviews' forgery, crash, guessing, reflection and tampered-road attacks refused (`attack_*`). |
| 5 | **A receiver opens nothing, and its own end seals nothing, until it holds an authentic print equal to its own.** | Each pad has a print: 16 bytes made from every bit of the pad, used or not, under the pad's first 32 bytes, which are used for nothing else. Each end sends its print, sealed, first. A receiver that opens a different print closes for good and wipes its pad. A receiver that cannot open the far print at all, because the pads differ in its key slots, never confirms, counts each try and closes at the limit. `seal` and `stamp` take this end's own receiver and refuse until it has confirmed. When two pads have one length and differ in any bit, an end confirms the far pad with probability at most `(N/16 + 8) / 2^128` for a pad of `N` bytes: below `2^-111` at 1 MiB and below `2^-101` at the 1 GiB cap, whatever the computing of whoever changed a share. *Condition:* the pad's first 32 bytes are uniform and unseen by whoever changed it. The argument is written out at the head of the reference; it is on paper, not machine-checked. | PROVED on paper for this construction, given its condition. RUN: `attack_one_tampered_road_is_refused`, `nothing_before_confirmation`, `a_closed_or_poisoned_receiver_keeps_no_pad`, `review4_pads_that_differ_in_any_bit_have_different_prints` (every single bit of a small pad), `review4_the_print_is_linear_in_the_pad_and_the_field_is_a_field`, `review5_an_end_seals_only_when_its_own_receiver_has_confirmed`. Not enforced: a sender is not told that the FAR receiver closed. This says the two ends hold one pad. It does not say who the far end is (below). |

## Where the secrecy comes from

Not from mathematics. From facts about the world that a person can judge.

- **Contact.** Two devices touch, or one reads the other's screen, and they trade pad. *Nobody else
  was in the room.*
- **Roads through a third.** A sends one share straight to B and the other by way of a canonical
  server. The server holds one share. A watcher of one road holds one share. *No one party saw
  every road.* More servers in more places are more roads.

Pads from both are XORed, and the result is secret if either fact held.

**Growing the pad.** The shares of a new pad travel by their roads in any order. The sender then
sends ONE stamp over all of them, under old pad (`stamp_round`): one key slot and no mask, so a
round gains far more pad than it spends. What the stamp covers is every share, which is the new
pad: those bytes never travel and are never handed out. Each end computes them from the shares
it holds, and only the stamp travels. A round's stamp is a kind of its own. An ordinary stamp
admits no round, whatever data it was made over, and the receiver's joiner gives the new pad
only if the round's stamp checks (`take_stamped`), when every share has arrived. A share that
was altered, swapped between places or relabelled voids the round, and the new pad is confirmed
by its print before use. That gives integrity. It does not give secrecy: **each round of growth
is secret only if no one party saw every road in that round.** One moment of contact protects
what was traded then and proves who is speaking afterwards. It does not protect later rounds
from someone who watches every road. A round is at most 1 MiB less 18 bytes of shares, so `n`
roads give at most `(2^20 - 18) / n` bytes of new pad a round.

**The stamp is a message in its sender's order.** A receiver that opens a later message from
that sender before every share has arrived finds the stamp late, and the round is lost and run
again (`review6_a_message_opened_before_a_round_is_complete_loses_the_round`). The sender sends
the stamp after the shares, and the layer above holds what follows until the round is taken or
given up.

## What must be true, and what the lock cannot check

1. **The roads really are different.** The lock is told which road a share came by; it cannot see
   the road. A "direct" link that is quietly relayed by the canonical server, two roads that leave
   a device by the same connection, two thirds run by one operator: the lock cannot detect any of
   these. The road report is trusted input. Refusing to make a pad over roads that are reported
   as shared is OWED in the networking stack; it is not in the reference.
2. **The random bytes are random.** Uniform, independent, never reused. The reference takes them as
   input and makes none. The least a source must give is one unpredictable bit per bit; a
   generator stretched from a short seed puts a hard problem back in.
3. **The state never goes back, at either end, and is stored whole.** If a writer is restored
   from a backup, or crashes after sending and before saving, it will use pad bytes twice. Two
   messages under one mask reveal each other, and two tags under one key let an attacker forge
   at will. If a reader is restored, old messages open again and its failure count starts over.
   A writer saves its whole state (`save`) before a sealed message leaves. A reader saves after
   a message opens and BEFORE it acts on the message, and after every refusal. Neither ever
   loads a state older than the newest it stored. The reference cannot detect a stale load. Two
   devices must never share a pad.
   - **A reader that stops between opening and saving opens that message again.** A reader that
     stops between a refusal and its save gets that failure back. Whoever can make a device
     restart at will gets one uncounted forgery attempt for each restart.
   - **A state must be stored in one piece.** A stored state ends with a check keyed by the
     pad's print. It is there for accidents: a state in which some bytes are from one save and
     some from another, or which storage damaged, is refused when loaded, but for a chance of
     about `(bytes / 7 / 2^61)^2` (`review5_a_state_stored_in_pieces_is_refused`). The pad is
     then finished in that direction and a new one is made. Write the new state beside the old
     and rename it.
   - **The saved state is the pad, and whoever can write it owns the pad.** It must be kept as
     secret as the pad and out of anyone else's reach to write. The check is no defence against
     a writer, able to read the state or not: the print that keys it is stored in the state. A
     writer who reads the state can leave any state with its check made again: one that says
     the prints matched, one whose failure count is reset, one whose next mask bytes are zero so
     that the next message leaves in the clear. A writer who cannot read it can put a whole
     state of its own making in its place, and the device then seals to the writer
     (`review6_the_state_check_is_for_accidents_and_has_no_empty_key`). A check that held
     against a writer would need a key the store's writer cannot reach. That is OWED to the
     device, not to this file.
   - **Saving costs the size of the state.** The state is half the pad, and it is saved after
     every message and every refusal. At the 1 GiB cap that is about 512 MiB a save, and the
     65,536 bad messages that close a pad would force about 32 TiB of writes. Keeping the
     counters in a small record of their own is OWED. Until then a pad should be small.
   - Inside one state, a spent key slot records the mask counter as it stood when the slot was
     spent. A state whose key counter lags its spent slots is refused when used. A state whose
     mask counter differs from the one its last spent slot records, or whose counters run ahead,
     is refused when loaded (`review4_a_mask_counter_that_lags_or_leads_is_refused_when_loaded`).
4. **Spent pad is gone.** The reference overwrites the bytes it has spent, the shares a joiner
   held, the joined pad it was given, the whole pad of a receiver that closes, at the failure
   that closes it, and the print when a pad is dropped. A sender whose own receiver has closed,
   or met a different print, is closed and wiped at its next `seal` or `stamp`, or at once by
   `close`. The reference does not overwrite copies on the stack. Three things it hands out
   are the caller's to wipe: what `save` returns, which is the pad; the plaintext `open`
   returns; and the pad `take`, `take_stamped` and `stamp_round` return, until `pads` has
   consumed it. That is not erasure on flash storage or in a swap
   file, and a compiler may remove such writes. Real erasure is OWED.
5. **A first pad over roads is made with whoever filled its places.** Nothing stands behind a
   first pad but its roads. A share must be taken only from the hop it is due from, by a means
   outside this file. Someone who reads no road, and can put a share of its own on every road
   before the true ones arrive, is the far end of the pad that is then taken
   (`review5_a_first_pad_is_made_with_whoever_filled_every_place`). The print says two ends hold
   one pad. It does not say who they are. Contact does, and so does a growth round: its stamp is
   under a pad already held, and is made only over shares the stamping end itself holds.

## What the lock makes plain, because nothing else is in the way

This is the only cryptography on the wire.

- **If one party watches every road and there was never contact, there is no secrecy at all.**
- **A first meeting over roads alone is not proof of who is there.** Someone who can put a share
  on every road at that moment can be the far end, or stand in the middle, without reading any
  road (condition 5).
- **There is no signature anyone can check.** A sealed message proves its origin to the one party
  who shares the pad. For something a whole group must be able to check, the lock offers only a
  count of witnesses: the author seals it to several canonical servers, and each seals its word
  to each reader. That is trust in the servers.
- **Naming a record by its digest is outside the lock.** A digest is a hash.
- **What an outsider on a road still sees:** that a message was sent, its kind (a message, a
  stamp, a round's stamp or a confirmation, so growth rounds are visible), its length, the running count of
  messages and of bytes in each direction, and the pad's name. Ordinary stamped data travels in
  the clear by design; a growth round's stamped bytes are the new pad and do not travel. The lock hides the content of sealed messages and nothing else. A tag is
  masked by a value that is uniform but for one value in `2^61` having double weight, so what a
  tag reveals is not exactly nothing: it is bounded by about `2^-60`.
- **A late message is a lost message.** If B arrives before A, A is refused. The layer above must
  acknowledge and resend. An attacker who can delay can therefore delete, as on any road.
- **An attacker can close a pad** by sending 65,536 bad messages, about 3 megabytes. That costs the
  pair their pad, not their secrets. Line noise counts the same as attack, so a road without its
  own checksum will close a pad over time.
- **Tampering with one road while a pad is made voids that pad.** The prints differ. Each
  receiver closes or never confirms, nothing is sealed and nothing is accepted, and the round
  must be run again.
- **Anyone who can deliver one packet can prevent a FIRST pad, indefinitely, at no cost.** Before
  any pad exists a share cannot be checked, and one false share voids the round. The lock cannot
  tell who sent it. Contact does not have this weakness.
- **A copied device is a copied pad.**

## How to challenge it

1. Two secrets and a test that tells the shares of one from the shares of the other with one share
   hidden, better than a shuffle of the labels, over repeated trials. The test must say how many
   shares it looks at together.
2. Two orders of arrival, with or without repeats, that give different pads; or a pad that exists
   before its last share.
3. A sealed message that opens twice; two messages sealed under one pad byte; a pad byte used both
   as key and as mask; a message sealed or accepted before the prints matched.
4. A message the writer did not seal that the reader opens, more often than the bound.
5. An input to `open`, `check`, `load` or `Joiner::add` that makes the reference panic, loop or
   spend pad; or a stored state in pieces of two saves that loads; or a growth round admitted
   by anything but its own stamp.
6. A place in the reference where a byte comes from anywhere but the pad or the message.
7. A sentence in this document that promises more than the reference and the cited theorems give.

## As one function of the networking stack

- **In:** shares as they arrive, each with its pad, index, count and reported road; messages to seal.
- **Out:** sealed bytes, or a refusal: `PadSpent`, `Replayed`, `Forged`, `Malformed`,
  `NotForThisPad`, `Closed`, `Conflict`, `Unconfirmed`, `NotReady`, `Damaged`, `WrongTake`. The reason is for the node itself. Sending it back down
  the road would tell an attacker the receiver's counters.
- **Kept by the node:** its pads and counters. Nothing else.

## What it is not yet

- Sound by any record. Six hostile reviews: two breaks, then four faults, three, four, and two
  breaks again, in what the answers to the fifth had added. Version 7 has had a seventh review
  only if `reports/ATTACK_REPORT_7.md` is present.
- Stated in Lean beyond constraint 1. OWED: the forgery bound of constraint 4, the print bound of constraint 5, and a link between
  the Lean group and the reference's bytes.
- Sized: pad per pair per year.
- Supplied with randomness, erasure, durable and atomic storage, a small record for its counters,
  or road checking. Each is named above.
- Hardened. The tag comparison, the modular reduction and the field multiplication avoid
  data-dependent branches and division, as written; what a compiler makes of them has not been examined.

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

## Reporting a break

Open an issue with the smallest input that shows it: a test that can be appended to `cirislock.rs`,
or the sentence of this document that is false and why. Breaks are published here with their
reports, as the first three were. Nothing in this repository guards anything.

## License and ethical use

CIRISLock is licensed under the **GNU AGPL-3.0** (see `LICENSE`). This project is intended
for **ethical use cases only**, as understood by the
[CIRIS Constitution](https://github.com/CIRISAI/CIRISConstitution). We state precisely how
that intention binds, because pretending a copyright license can carry it would be false:

- **The code license is pure AGPL-3.0, with no added restrictions.** The AGPL grants its
  freedoms without discrimination by field of use, and its terms (§7, §10) do not permit
  bolting an ethics clause onto it; a license modified to do so would no longer be the AGPL
  and would be incompatible with the ecosystem this project belongs to. The AGPL's network
  copyleft is itself the structural safeguard we rely on most: anyone operating a modified
  CIRISLock as a service must offer its source to that service's users.
- **The name is where the ethics gate is enforceable.** "CIRISLock" and the CIRIS marks
  (CIRIS is a trademark of CIRIS L3C) may be used only by deployments consistent with the
  CIRIS Constitution. Forks are welcome under the AGPL; calling an unethical deployment by
  this project's name is not.
- **The community is governed by the Constitution.** Contribution, maintainer support,
  partnership, and any commercial licensing beyond the AGPL are extended only to
  Constitution-aligned uses, at the maintainers' discretion.

If your use case needs a grant the AGPL does not give, the ethical-use review IS the
licensing conversation: contact the maintainers.
