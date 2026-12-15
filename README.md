# CIRISLock

**Secrecy and proof of origin between two parties, from parts that say nothing alone, stated as one
function. It rests on no problem believed to be hard: no key exchange, no signature, no hash. Its
safety rests instead on five things anyone can name, set out below: that no party other than
the two ends saw or filled every road, by reading the share on it or putting its own there
first, in a pad's making or in any round behind it, back to a pad traded at contact that it was
grown from or combined with; that the random
bytes were truly random; that each device's stored state stays its own to read and to write and
never goes back, so that no byte of pad is used twice; that spent pad is gone; and
that the shares of a first pad came from the far end.**

*Version 16, 14 December 2026. This design was broken twice by hostile reviews on the day it was
written. A third review found no break of the core and four faults, a fourth three, a fifth
four. A sixth broke two things the fifth's answers had added. A seventh found no break and no
fault, and two places where this page said more than was so. An eighth found no break and no
fault, and two more such places. A ninth broke one property this page stated, that no two
rounds share a name, at no cost to secrecy or origin; it found no fault. A tenth broke what this
page said of a first pad: one party that read every road but one and put its own share first on
that one holds the pad the joining end takes. An eleventh found no break and no fault, and two
places where this page said more than was so. A twelfth found no break, one fault and one
place where this page said more than was so. A thirteenth broke what this page said of a
growth round: whoever holds the pad that stamps a round can make the round itself. A fourteenth
found no break and no fault, and three places where this page said more than was so. A fifteenth
read, the first by another maker's model, declined to attack and found three errors of wording.
All fifteen reports are kept beside it. No attack has yet come from outside.*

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
- *Version 7 answered them. The check is stated as what it is, a guard against accidents, and
  has no empty key. A growth round has a stamp of its own kind. The seventh review found no
  break and no fault. It found that the end which made a round's stamp took the round's pad
  from the shares it held, wherever they had come from, so only the end that checked the stamp
  was protected; and that the print's argument, as written, handed the changer the far print
  (`reports/ATTACK_REPORT_7.md`, `history/cirislock_v7.rs`).*
- *Version 8 answered them. A growth round is made, split and stamped in one call by the end
  that drew the new pad, so the stamping end takes no pad from a road. The print's argument was
  written again for what the changer sees. The eighth review found no break and no fault. It
  found that the print's argument counted one try where the changer has two, one at each end,
  and let the changer add to a sealed print where it may give an end any header and any body;
  that this page's first lines named three conditions where proof of origin needs five; that a
  growth round's stamp was read only after every share had been copied, and a growth joiner
  took terms no round can have; and that nothing kept two ends from giving two rounds one name
  (`reports/ATTACK_REPORT_8.md`, `history/cirislock_v8.rs`).*
- *Version 9 answered them. The print's argument is written for a try at each end and for any
  header and body; its bound is twice what it was, and the game is counted exactly on a small
  field. A round's stamp is read before its shares are looked at. A round's name ends in its
  maker's role. A joiner is told the road a share arrived by and takes a share only from the
  road of its place. The ninth review broke one stated property: two pads that gave the two ends
  opposite roles let two rounds take one name. It found that the rule to save before sending
  named only sealed messages, though a stamp spends a key slot too; that the print's bound
  counted one try at each end, where a try a tag refuses leaves the end open for the next; that
  a growth round was said to prove who speaks under the new pad, which whoever saw every road
  can do too; and that a stamp of another kind was counted when its counter was out of range
  (`reports/ATTACK_REPORT_9.md`, `history/cirislock_v9.rs`).*
- *Version 10 answers them. Roles are fixed for the pair, the same for every pad it shares, and
  a round's name differs from every pad the pair has held. A writer saves before anything it
  made leaves. The print's bound counts every try an end is given. A stamp's kind is read
  before its counter. The tenth review
  broke what this page said of a first pad: a party that read every road but one, and put a
  share of its own first on that one, holds the pad the joining end takes, and the print shows
  nothing; this page had said only someone who filled every place could. It found that the
  print game's run counts 17 differences, not all; that nothing said which joiner a round's
  stamp is tried on, how a first pad and an end are named, or that a checked stamp is saved
  for; that a first pad's joiner took any terms; and that a joiner is not stored
  (`reports/ATTACK_REPORT_10.md`, `history/cirislock_v10.rs`).*
- *Version 11 answers them. A road is safe from a party that neither saw it nor filled it: what
  a first pad rests on, everywhere this page names it, is that no one party saw or filled every
  road. A round's terms travel beside its stamp; every pad is named by the end that drew it;
  a reader saves after a stamp checks; a first pad's joiner refuses a length of zero or above
  the cap; and the layer above keeps the shares of a round in flight. The eleventh review
  found no break and no fault. It found that the print's count of tries followed one history,
  where a print that opens and differs closes its end and the tries at the other end may be
  made knowing when; and that the lists of conditions left out a stored state someone else can
  read, and a growth round whose every road one party saw. It found that nothing said when an
  end takes shares as a first pad and when as a growth round, in what order a round's pad and
  the two states are stored, or who names a pad that both ends' bytes went into
  (`reports/ATTACK_REPORT_11.md`, `history/cirislock_v11.rs`).*
- *Version 12 answers them. The print's count takes a close at any try, and its bound is the
  larger for it: below `2^-76` at 1 MiB and `2^-66` at the cap. An end that holds a confirmed
  pad with a peer takes that peer's shares only as a growth round. A round's pad is stored
  before the reader's state, and a maker stores its new pad and its count of names before
  anything leaves. A pad both ends' bytes went into is named by the end that proposes it. The
  twelfth review found no break. It found one fault: a receiver that met another print answered
  some later calls with another refusal than `Conflict`, where this page said every one. It found
  that nothing said a stored pad is cut once, and that a pad cut twice seals two messages under
  one mask. It also found that nothing named who holds messages back during a round, and that the
  node did not keep the round's stamp that a stop needs. Smaller findings concerned the joiners'
  limit, the shares on the roads, a print sent again and the wording of `split_round`'s refusals
  (`reports/ATTACK_REPORT_12.md`, `history/cirislock_v12.rs`).*
- *Version 13 answers them. A receiver that met another print answers `Conflict` before any
  other check. A pad's name is cut once: an end looks for stored states under that name before
  it cuts. The sender of a round holds what follows until the far end's print of the new pad
  opens. The node keeps a round's stamp and shares until the round's pad is stored. The
  thirteenth review broke what this page said a growth round rests on. A round's stamp refuses
  a filled road only against a filler that does not hold the stamping pad. Whoever already holds
  that pad, having watched every road of the round that made it, can fill every road of the next
  round with its own shares and stamp them, so a weak pad someone else holds never heals. It
  found one fault: an empty `seal` neither closed a sending half that should close nor answered
  `Closed`. It found that a stamp under a held pad tells its holder which pad a round made, and
  that a stored state names its pad and not its peer. It also found that nothing said what
  giving a round up does, or how the two states cut from one pad are stored
  (`reports/ATTACK_REPORT_13.md`, `history/cirislock_v13.rs`).*
- *Version 14 answers them. What a pad rests on is that no party other than the two ends saw or
  filled every road of its making, nor of any round behind it back to a pad traded at contact:
  only contact heals a pad. `seal` reads whether it may send before it reads the message. Both
  halves give their pad's name and direction, so a node checks a loaded state against its pair.
  The two states cut from a pad are stored in one write, and giving a round up ends the holding
  back and nothing else. The fourteenth review found no break and no fault. It found that the
  head of this page let a meeting heal a pad the new bytes never entered; that a pad's name and
  direction do not tell two peers' pads apart, so the check version 14 named checks nothing; and
  that closing a pad by forgeries also ends its growth. It found that the node must keep that
  it ever held a confirmed pad with a peer, that combining a strong pad with a weak one was not
  specified far enough to build, and that the forgery bound left out stops
  (`reports/ATTACK_REPORT_14.md`, `history/cirislock_v14.rs`).*
- *Version 15 answers them. A pad is healed only by a pad traded at contact that it was grown
  from or combined with. A stored state is bound to its pair by its own check (`save_for`,
  `load_for`), and a closed sender answers `Closed` whatever it is handed. The page says what
  closing a pad costs, counts stops in the forgery bound, and marks the combination's protocol
  as owed. It was not attacked: the fifteenth reader, another maker's model, declined to, and
  checked the page against the code instead, and found three errors of wording (`reports/ATTACK_REPORT_15.md`, `history/cirislock_v15.rs`).*
- *Version 16 corrects the three. No code changed. It has not yet been attacked.*

*Every attack the reference can refuse is a test in it. Some cannot be refused by any code here,
and are conditions instead, set out under "What must be true": random strings that are not
random; a state loaded from an older save; a stored state that someone else can read or write;
storage that keeps what was wiped; and a pad over roads every one of which one party other than
the two ends saw or filled, in its making or in any round behind it, back to a pad traded at
contact that it was grown from or combined with. Denials are not among them: closing a pad by
forgeries, voiding a round by one share and deleting by delay cost a pad or a round and what
would have grown from it, never a secret, and are listed under what the lock makes plain.*

*A lock is only as good as the recorded attempts to break it. This is published so that the next
break can be found.*

*The reference is `cirislock.rs`: one file, the standard library only, 66 tests. It is a statement
of the design that can be run. It is not hardened software and guards nothing yet.*

## What it is for

It is meant for private coordination between people's own devices, with nobody in the middle,
free and open source. Everything here is ordinary arithmetic on ordinary devices and ordinary
networks. It has no quantum component.

**It does not replace post-quantum cryptography. It is meant to be used with it.** The link
adds a secret two devices traded to the key of a session, beside whatever that session's own
key exchange gives, post-quantum or not. Under the link's assumptions the session key then
holds if either the traded secret or the exchange does (`LINK.md`, constraints 1 and 2). The
lock is for the narrower case of two ends that can keep its five conditions, and it is paid for
in pad, byte for byte. Neither part does what public-key cryptography does for strangers: both
need two devices that have met, or roads that no one party saw all of. Neither signs anything a
third party can check.

It is one of three parts, each stated as one function and each published with its limits:

- the **kernel** decides what a group's statements mean: who is in a room, what counts, what is
  settled ([CIRISKernel](https://github.com/CIRISAI/CIRISKernel));
- the **record** carries those statements between devices (the CIRIS Epistemic Grammar, CEG);
- the **lock**, this repository, is meant to keep what travels between two devices secret and
  proves which of the two sent it.

The lock is not yet joined to the other two. What joining needs from the network is listed under
"What must be true, and what the lock cannot check", and how the parts divide the work is in
`INTEGRATION.md`. The whole design is also written as an Internet-Draft, built from this page
and `LINK.md` (`ietf/`); it has not been submitted.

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
| `Joiner::new`, `Joiner::growth`, `Joiner::add(road, share)` | holds one share per place, and takes it only from the road of that place: a share that arrives by another road is refused and changes nothing. Two different shares for one place void the round. A first pad's joiner gives the pad by `take` once all are held, and wipes the shares. A growth round's joiner is for the end that did not make the round, and gives the pad only by `take_stamped`: if the far end's round stamp over all its shares checks | nothing |
| `pads(pad_id, role, joined)` | cuts a joined pad (1,056 bytes to 1 GiB) into parts that never overlap, as a function of its length alone, and computes the pad's **print** | the first 32 bytes, for the print |
| `SendPad::confirm()` | sends the print, sealed; must be sent before anything else, and may be sent again | one key slot, 16 mask bytes, each time |
| `SendPad::seal(far, message)` | hides the message and adds a one-time authenticator of the header and the plaintext. `far` is this end's own receiver: nothing is sealed until it has confirmed. A message has at least one byte | the message's length in mask bytes, one 32-byte key slot |
| `SendPad::stamp(far, public)` | proves the origin of data that is not hidden, under the same rule. It admits no growth round, whatever the data | one key slot, no mask |
| `SendPad::split_round(far, pad_id, secret, random)` | makes a growth round at the end that drew the new pad: its shares, as `split` does, and the one stamp that admits them, over the round's name, count and length and every share. The stamp is a kind of its own: `check` refuses it, and no other call makes one. A round's name ends in its maker's role, and any other name is refused | one key slot, no mask, and what `split` costs |
| `RecvPad::open`, `RecvPad::check` | refuse anything forged, altered, replayed, late, misdirected, or sent before the prints matched. `open` returns the message, or nothing at all for the far end's print | the same bytes, only when genuine |
| `save`, `load` | the whole state of a pad, for durable storage. It ends with a check against accidents; `load` refuses a state whose check fails | nothing |

A **pad** is random bytes two parties both hold. Each end has one sender and one receiver, of
different types, so an end cannot seal with its receiving half or open its own message. The two
ends take different roles, A and B, by a rule fixed for the pair and the same for every pad
they share: the end whose name sorts first is A. One name sorts before another by its bytes,
compared from the first, and a name that is the start of a longer one sorts first. Two ends that take the same role never confirm and never seal: their first
confirmations are the same bytes, and neither opens the other's. An end that cuts a growth
round's pad keeps the role it has under the old one.

## The function, in the kernel's terms

Like the kernel, the lock is a function of what a node holds and of nothing else.

| | The constraint | How it is met | Status |
|---|---|---|---|
| 1 | **A part alone says nothing.** Hide any one share: the others have the same distribution whatever the secret, whatever the computing of whoever sees them. *Condition:* the `n - 1` random strings are uniform, independent and used once. | XOR with a fixed value is a bijection (the two-line proof is at the head of the reference). | PROVED (Shannon 1949). Machine-checked in Lean (`lean/Lock.lean`) for any number of shares over any finite commutative group, as a counting statement: with one share hidden, each view arises from exactly as many random choices under one secret as under any other (`view_count_eq`; `view_all_count_eq` for any one of all the shares, the last included). Under uniform random shares that is equal distributions. The Lean file defines no probability measure and is not tied to the Rust. RUN, exhaustive and through `split` itself: `n = 3`, every 1-byte secret, all 65,536 random choices, every pair of shares; `n = 2`, every secret (`a_part_alone_says_nothing`). Five planted leaks must be caught by the same detector, among them a split that changes one when two random strings are equal (`planted_leaks_are_caught`). |
| 2 | **Any arrival order gives the same outcome.** | A share carries its pad, its place and the count. One share is held per place, taken only from the road of that place; the same share again changes nothing; no pad exists before the last share. | Monotone when no two shares conflict, so by the CALM theorem it needs no coordination. Two different shares for one place void the round in every order in which both arrive before the pad is taken; the round is run again. A share that arrives after the pad was taken voids nothing: if the first was the false one, the print shows it, unless whoever put it there saw or filled every other place, and then it holds the pad this end took (condition 5). RUN: four orders with repeats; a conflicting share in three orders (`any_arrival_order_gives_the_same_pad`); a true share that arrives too late (`review4_a_share_that_comes_after_the_pad_was_taken_voids_nothing_and_the_print_shows_it`); a share from another road than its place's, which is refused and spoils nothing (`review8_a_share_is_taken_only_from_its_own_road`). |
| 3 | **A byte is used once, with nobody to ask.** | One writer per direction, when the two ends took different roles; counters that only grow; keys and masks in separate ranges fixed by the pad's length. | RUN: `a_byte_is_used_once_and_a_late_message_is_lost`, `the_layout_is_not_a_choice`, `save_and_load_carry_on`. *Condition:* both ends store their state durably and never load an older one (below). |
| 4 | **What the reader accepts is what the writer sealed.** The tag covers the header and the plaintext. One forgery attempt succeeds with probability at most `((b + 3) / (2^61 - 1))^2`, where `b` is the larger number of 7-byte blocks of the forged and the genuine data. Messages are capped at 1 MiB, so one attempt is below `2^-87`. A receiver closes after 65,536 failures, and a stop before a failure was stored gives the forger that try again. So over the life of one direction of one pad the forger has `65,536 + s` tries, for `s` such stops, and with `s` below `2^15` the total is below `2^-71`, whatever the forger's computing. *Conditions:* the key slot is uniform, unknown to the forger and used once; the failure count is never rolled back but by such a stop. | Wegman and Carter (1981). The key slot is fixed by the message counter. The argument is written out at the head of the reference. | PROVED on paper for this construction, given its conditions; not machine-checked. RUN: every single-bit change refused; the reviews' forgery, crash, guessing, reflection and tampered-road attacks refused (`attack_*`). |
| 5 | **A receiver opens nothing, and its own end seals nothing, until it holds an authentic print equal to its own.** | Each pad has a print: 16 bytes made from every bit of the pad, used or not, under the pad's first 32 bytes, which are used for nothing else. Each end sends its print, sealed, first. A receiver that opens a different print closes for good and wipes its pad. A receiver that cannot open the far print at all, because the pads differ in its key slots, never confirms, counts each try and closes at the limit. `seal` and `stamp` take this end's own receiver and refuse until it has confirmed. When two pads have one length and differ in any bit, the chance that either end confirms the far pad is at most `(2n + 1)^(2 + c) (N/16 + 4) / 2^128` for a pad of `N` bytes. Here `n = 2^16 + 1 + s` is the most tries one end is given, `s` counts the stops at either end before a refusal or a close was stored, and `c` counts those of them that lost a close. With `s` below `2^15` and no close lost, that is below `2^-76` at 1 MiB and below `2^-66` at the 1 GiB cap, whatever the computing of whoever changed a share. That counts every try an end is given, the later made knowing how the earlier went. A try whose tag fails is refused, counted and decides nothing. The first print that opens at an end confirms it or closes it, and a closed end opens nothing again. A close can come at any try, and the tries that follow at the other end may be made knowing when it came: the count takes each try that could close an end as the start of a history of its own. An end that stops after a print opened and before the close was stored comes back open, and each such stop multiplies the bound by `2n + 1`. *Conditions:* each end's pad is uniform and unseen by whoever changed a share and by whoever makes the tries (a party that put its own share on a road and saw or filled every other holds the pad the joining end took, which no print refuses: condition 5); its first 32 bytes are used for nothing but the print; the mask bytes and the key slot of each sealed print are used for nothing else. The argument is written out at the head of the reference. It takes the changer at its strongest: it may give an end any header and any body, each try that decides is counted as opened, and it may choose the difference after seeing a print the maker of the pad sent early. It rests on the masks and key slots hiding the two prints from whoever makes the tries: someone who read both prints would name their difference. It is on paper, not machine-checked. | PROVED on paper for this construction, given its conditions. RUN: the same game over a field of 16 elements, counted exactly over every pad: any mask block named, any body, a try at each end, two layouts of 16,777,216 pads each, and for 17 differences, each with the mask block and the body searched in full, the changer's best play wins no more often than the argument allows (`review8_the_print_game_with_any_header_and_a_try_at_each_end`); the one-try game for 263 differences, which the changer wins every time if it is given the masks (`review7_the_print_argument_counted_on_a_small_field`); `attack_one_tampered_road_is_refused`, `nothing_before_confirmation`, `a_closed_or_poisoned_receiver_keeps_no_pad`, `review4_pads_that_differ_in_any_bit_have_different_prints` (every single bit of a small pad), `review4_the_print_is_linear_in_the_pad_and_the_field_is_a_field`, `review5_an_end_seals_only_when_its_own_receiver_has_confirmed`. Not enforced: a sender is not told that the FAR receiver closed. This says the two ends hold one pad. It does not say who the far end is (below). |

## Where the secrecy comes from

Not from mathematics. From facts about the world that a person can judge.

- **Contact.** Two devices touch, or one reads the other's screen, and they trade pad. *Nobody else
  was in the room.* A pad made so is a **strong pad**.
- **Roads through a third.** A sends one share straight to B and the other by way of a canonical
  server. The server holds one share. A watcher of one road holds one share. *No one party saw
  or filled every road.* More servers in more places are more roads. A pad made so is a **weak pad**.

Pads from both are XORed, and the result is secret if either fact held. No function here does
it, and this page does not specify it: how two ends agree which strong bytes a combination
takes, and where the unspent strong bytes and their place are kept, is OWED. What any such
combination keeps is stated here. Its weak bytes are those of a stamped round, never a first
pad's, so that one share spoiled on one road spends no strong byte. The two are of one length, combined byte for byte from the start of each, and the result is
a new pad with a name of its own, given by the end that proposes the combination as it names a
pad it drew. The bytes of each are spent by it: neither is used again, in
another combination or alone. Two combinations of one strong pad with two weak ones give
whoever saw every road the XOR of the two results.

**Weak and strong say what a pad's secrecy rests on.** A strong pad rests on a room: a person
can judge whether anyone else was in it. A weak pad rests on its roads being separate, which
nobody at either end can see for themselves. Weak does not mean broken: a weak pad is secret
if no party other than the two ends saw or filled every road of its making, nor of any round
behind it back to a pad traded at contact. A growth round's stamp refuses a filled road only
against a filler that does not hold the pad that stamps it. Whoever holds that pad can make the
round itself, filling every road with shares of its own, and the far end takes them as the
maker's (`review13_a_holder_of_the_stamping_pad_fills_every_road_of_a_later_round`). So a pad
someone else holds stays theirs through every round grown from it, and only a pad traded at
contact, or one combined with such a pad, ends that. Strong does not mean large. Bytes grown
over roads are weak, whatever pad stamped the round (below): the stamp proves who sent them and
adds no secrecy. A strong pad is a stock: it is spent byte for byte, and only another meeting
makes more. An application that shows a grade shows the grade of the bytes in use: strong where
bytes traded at contact are in them, weak otherwise.

**Whether a pad is weak or strong is a separate matter from whether a device is listed.** A
strong pad never travelled: nothing was sent in its making. Once it is used, its name is in
every header, and whoever saw no round carry that name learns that a pad not made over roads
exists. A weak pad's
shares travelled, and every third party on a road knows that these two devices made one. A
device that is listed nowhere can hold a strong pad with anyone it has met. A device that will
not be seen making a pad has that one choice.

The lock hides what travels and proves which of the two sent it. It does not hide that something
travelled, or between which devices. That is the network's to hide or to show.

**Growing the pad.** One end makes a growth round: the end that draws the new pad. In one call
(`split_round`) it splits the new pad into shares and makes ONE stamp over all of them, under
old pad: one key slot and no mask, so a round gains far more pad than it spends. It sends share
`i` by road `i`, in any order, and the stamp after them. The end that stamps a round therefore
holds the round's pad before any share leaves, and takes nothing from a road. The other end
holds a growth joiner, and that joiner gives the new pad only if the round's stamp checks
against the shares it holds (`take_stamped`), when every share has arrived. What the stamp
covers is every share, which is the new pad. Each share travels on its own road; the shares
joined, which are the new pad, never travel and are never handed out. A round's stamp is a kind of its own. An ordinary stamp admits no
round, whatever data it was made over.

A round's terms are its name, its count of shares and its length. Each share carries them, and
the stamp covers them, so the end that did not make the round learns them from the shares and
is sure of them when the stamp checks. A growth joiner takes only terms a round can have: a
pad of at least 1,056 bytes, and shares that are together within what one stamp covers.

**A round's name ends in its maker's role.** Its lowest bit is 0 when A makes the round and 1
when B does. `split_round` refuses any other name, and the name of the pad it stamps under.
`take_stamped` refuses a joiner under a name its own end would give a round, or under the old
pad's name, before it reads the stamp. Each end keeps its role, so two ends that make a round
at the same moment make two rounds with two names
(`review8_a_rounds_name_ends_in_its_makers_role`). A round's name differs from the name of every pad
the pair holds or has held, first pads included: every pad, a round's, a first pad over roads
or one traded at contact, is named by the end that drew its bytes, from that end's one count
for the pair, with that end's role in the lowest bit. A pad that both ends' bytes went into, a
combination or a pad both drew at contact, is named the same way by the end that proposes it.
Nothing in the reference can check it.
An end's name, by which the two take roles, is the name the layer above knows the device by,
the same at both ends. Names are unique within a pair; a
device with several peers tells their pads apart by the peer. An end that broke it would leave
the far end with two pads under one name; no pad byte would be used twice by it, but a message
handed to the wrong pad is a counted forgery.

The layer above keeps one joiner for each set of terms it is offered (a name, a count and a
length), up to a number it sets, because a share proves nothing before its stamp. Below that
number, a share that carries a true name with another count or length fills a joiner of its own
and spoils no other. Past it, the round's own terms may find no joiner: whoever is on one road
can fill the joiners that way, as it can void the round by a share of its own. A round's stamp travels with the round's terms beside it, unchecked. The end tries the
stamp on the joiner of those terms once every share of it has arrived, and on the other joiners
of that name only if it fails. A stamp whose terms match no joiner the end holds is kept until
shares of those terms arrive or the round is given up: it is tried on nothing, and nothing is
counted. How a share and a round's terms are written on a road is the layer above's: the
reference holds them as fields. A stamp tried on a full joiner of its own count times length
that it was not made for is one of the old pad's counted failures. On a joiner of another count
times length it is refused on its own length, `Malformed`, and on a joiner that is not yet
full, `NotReady`: neither is counted
(`review11_a_stamp_on_a_joiner_of_other_terms_is_refused_uncounted`). A first pad's joiner (`Joiner::new`) takes any count from 2 and any
length from 1 to the cap, and holds only the shares that arrive; the layer above bounds what it
is offered.

A share that names a place other than its road's is refused where it arrives and changes
nothing. A share that was altered on its own road voids the round, and so does a share someone
else put on that road, or two shares swapped by someone who holds both roads; a stamp tried
against such shares is one of the old pad's counted failures. What the stamp says of itself is
checked before the shares are looked at: a stamp for another pad, of another kind or over
another length is refused on its own 46 bytes, uncounted
(`review8_a_stamp_is_read_before_the_shares_are_looked_at`). The new pad is confirmed by its print before use. That gives integrity: the
new pad is the one an end that holds the old pad drew, and that is the far end only where no one
else holds the old pad. It does not give secrecy, and it does
not say who speaks under the new pad: **each round of growth is secret only if no one party saw
every road in that round**, and whoever saw every road holds the new pad too and can read and
speak as either end under it. One moment of contact protects what was traded then, and proves
who is speaking under that pad. It does not protect later rounds from someone who watches every
road. A round is at
most 1 MiB less 18 bytes of shares, so `n` roads give at most `(2^20 - 18) / n` bytes of new
pad a round, and at least 1,056: a round has at most 992 roads.

**Which kind of round it is, is the caller's to say.** Nothing in the reference can tell a
first pad from a growth round, and a share cannot say: before a first pad, nothing has checked
what a share says of itself. A caller that gives a growth round's shares to a first pad's
joiner gets a first pad: as good as its roads and no better (condition 5). So the rule is the
caller's. An end that holds, or has held, a confirmed pad with a peer takes shares in that
peer's name only
through `Joiner::growth`. It makes a first pad with that peer again only on its own person's
act. An end that made a first pad of whatever arrived in a peer's name would give that peer's
place to whoever filled every road.

**The stamp is a message in its sender's order.** A receiver that opens a later message from
that sender before every share has arrived finds the stamp late, and the round is lost and run
again (`review6_a_message_opened_before_a_round_is_complete_loses_the_round`). The sender sends
the stamp after the shares, and the sender holds what follows. It seals nothing more under the
old pad until the far end's print of the new pad opens, which shows that every share arrived and
the round was taken, or until it gives the round up after a time it sets. The receiver cannot
hold back: a share proves nothing before the stamp. Giving a round up ends the holding back and
nothing else: the maker keeps the new pad's states, so a print of it that opens later still
confirms it. Until then the maker keeps the round's shares and stamp, which together with its
states are the new pad, and sends them again after a stop. While the round is in flight it does
not send its print of the old pad again: a print is a message in its order, and would pass over
the stamp.

## The attackers

The lock rests on no hard problem, so every attacker here may compute anything. What separates
them is what they see and touch. The link's attackers are in `LINK.md`.

- **A road watcher** reads some roads, never every road of a pad's making nor of any round behind
  it, back to a pad traded at contact. It learns nothing of the pad: a share alone is uniform.
- **A road filler** puts its own share on a road before the true one arrives. Short of every
  place, the two ends then hold different pads, their prints differ, and nothing is sealed under
  either. On a first pad, one that fills every place, or reads every road but one and fills that
  one, is the far end (condition 5 below).
- **An every-road attacker** saw or filled every road of a pad's making, or of any round behind
  it back to contact. It holds the pad, and reads and speaks as either end. A later round over
  roads does not shut it out. Only a pad traded at contact does.
- **A road that delays or drops** deletes messages and voids rounds, and about 3 megabytes of bad
  messages close a pad. It never leaves the two ends holding different pads.
- **Whoever writes the road report** names the road each share came by, and the lock believes it.
  Two roads that are one, a direct link the server quietly relays, two relays of one operator and
  two paths through one network operator all look like separate roads. Against such roads that
  party is an every-road attacker (condition 1 below).
- **A copier, or a writer of a device's stored state,** holds or owns the pad, since the state is
  the pad. A device restored from a backup reuses pad (condition 3 below).
- **Inside a device** an attacker sees what that device sees, and nothing here is against it. The
  references are not hardened against timing or other side channels.

**Who can see every road is the open question of any deployment.** An observer of every link at
both ends sees every road. Roads are separate only as far as the networking stack can show that no
one operator, network or relay carries two of them. How it shows that is OWED to the stack, and is
not yet built.

## What must be true, and what the lock cannot check

1. **The roads really are different.** The lock is told which road a share came by, and takes
   a share only from the road of its place (`WrongRoad` otherwise); it cannot see the road.
   Both ends number the roads in one order, the road report's: ends that number them
   differently refuse the share of every road they number differently, as `WrongRoad`, and no
   pad is made (`review12_ends_that_number_roads_differently_make_no_pad`). A "direct" link that is quietly relayed by the canonical server, two roads that leave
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
   A writer saves its whole state (`save`) before anything it made leaves: its print, a sealed
   message, a stamp, or a round's shares and stamp. Each spent a key slot. A reader saves after
   a message opens or a stamp checks (`check`, `take_stamped`), BEFORE it acts on either, and
   after every refusal. Neither ever
   loads a state older than the newest it stored. A round's pad is stored with the states that
   made it, in this order. The maker stores the new pad and its count of names before any share
   or the stamp leaves. The reader stores the pad `take_stamped` gave it before its own state,
   or in one write with it. **A pad's name is cut once.** It stores the two states cut from a pad
   in one write, before anything made under either leaves. An end cuts a pad with `pads` once
   for its name. Before it cuts one it looks for stored states under that name, and where they
   exist it keeps them and wipes the bytes it was given. It deletes a stored pad once the two
   states cut from it are stored. A pad cut twice gives two sets of counters, which seal two
   messages under one mask and one key slot
   (`review12_a_pad_name_cut_twice_seals_two_messages_under_one_mask`). The reference cannot detect a stale load. Two
   devices must never load one end's state.
   - **A reader that stops between opening and saving opens that message again.** A reader that
     stops between a refusal and its save gets that failure back. Whoever can make a device
     restart at will gets one uncounted forgery attempt for each restart.
   - **A reader that stores its state before the round's pad can lose the round.** If it stops
     between the two, the stamp is `Replayed` and the kept shares give no pad: the maker holds a
     pad this end never will. Stored the other way, a stop loses nothing: the older state takes
     the same stamp again and gives the same pad, and a pad stored twice under one name is one
     pad (`review11_a_rounds_pad_is_stored_before_the_readers_state`). That needs the round's
     stamp and shares, so the node keeps both until the round's pad is stored. Where states cut
     from that pad are already stored, the pad taken again is wiped, not cut. A maker that stops
     before its count of names is stored would give a later pad the same name. A round that is
     run again is a new round: a fresh secret, fresh random strings and a new name.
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
     spent. A slot that a reader passed over, because its message never came, is spent with
     the slot used and records the same (`review8_a_slot_passed_over_records_the_mask_counter`). A writer whose key counter lags its spent slots refuses to seal; a reader whose key counter lags refuses a message for a spent slot and opens the next. A state whose
     mask counter differs from the one its last spent slot records, or whose counters run ahead,
     is refused when loaded (`review4_a_mask_counter_that_lags_or_leads_is_refused_when_loaded`).
4. **Spent pad is gone.** The reference overwrites the bytes it has spent, the shares a joiner
   held, the joined pad it was given, the whole pad of a receiver that closes, at the failure
   that closes it, and the print when a pad is dropped. A sender whose own receiver has closed,
   or met a different print, is closed and wiped at its next `seal`, `stamp` or `split_round`,
   or at once by `close`; that call returns `Conflict` where a different print was met, and
   later calls return `Closed`. The receiver that met the different print is wiped at once, and
   answers `Conflict` to every later `open`, `check` and `take_stamped`, before any other check (`review12_a_receiver_that_met_another_print_answers_conflict_first`). The reference does not overwrite copies on the stack. Five things are the
   caller's to wipe: what `save` returns, which is the pad; the plaintext `open` returns; the
   pad `take` and `take_stamped` return, until `pads` has consumed it; the shares `split` and
   `split_round` return, which together are the pad, once they are sent; and the shares a
   receiving end got off its roads, once the round's pad is stored or the round is void. Until
   then the node keeps them, and the round's stamp, to add again after a stop.
   The new pad and the random strings a caller gives to `split` or `split_round` are its own
   to wipe as well. That is not erasure on flash storage or in a swap
   file, and a compiler may remove such writes. Real erasure is OWED.
5. **A first pad over roads is made with whoever saw or filled its places.** Nothing stands
   behind a first pad but its roads. The joiner takes a share only from the road of its place,
   as the caller names that road; that the caller's name for it is true is outside this file.
   A place is filled by whoever's share reaches it first. A party that, for every place, read
   the share on its road or filled it holds the pad that is then taken, and can be its far end:
   one that reads no road and fills every place
   (`review5_a_first_pad_is_made_with_whoever_filled_every_place`), and one that reads every road
   but one and fills that one
   (`review10_one_road_filled_and_the_rest_watched_is_the_far_end_of_a_first_pad`). The print says two ends hold
   one pad. It does not say who they are. Contact does. A growth round says that whoever drew the
   new pad holds the old one: its stamp is under the old pad, made in the call that makes its
   shares. That is the far end only where nobody else holds the old pad. Whoever saw every road of the round holds the new pad too, and can
   read and speak as either end under it.

## What the lock makes plain, because nothing else is in the way

In the lock, this is the only cryptography on the wire; the link, the second part, adds
HMAC-SHA256 (`LINK.md`).

- **If one party watches every road and there was never contact, there is no secrecy at all.**
  For a first pad, filling a road counts as watching it, and for a round so does holding the pad
  that stamps it.
- **A first meeting over roads alone is not proof of who is there.** Someone who can put a share
  on every road it does not read, at that moment, can be the far end, or stand in the middle
  (condition 5).
- **There is no signature anyone can check.** A sealed message proves its origin to the one party
  who shares the pad. For something a whole group must be able to check, the lock offers only a
  count of witnesses: the author seals it to several canonical servers, and each seals its word
  to each reader. That is trust in the servers.
- **Naming a record by its digest is outside the lock.** A digest is a hash.
- **What an outsider on a road still sees:** that a message was sent, its kind (a message, a
  stamp, a round's stamp or a confirmation, so growth rounds are visible), its length, the running count of
  messages and of bytes in each direction, and the pad's name. Ordinary stamped data travels in
  the clear by design. A growth round's shares travel in the clear, each on its own road, and
  whoever is on a road sees that road's share; the new pad is all of them together and never
  travels whole. The lock hides the content of sealed messages and nothing else. A tag is
  masked by a value that is uniform but for one value in `2^61` having double weight, so what a
  tag reveals is not exactly nothing: it is bounded by about `2^-60`, to whoever has not seen its
  key slot. Whoever holds the pad that stamps a round has: the stamp, with the shares it saw,
  then gives it two equations in the shares it did not see, and it can tell which pad the round
  made (`review13_a_stamp_under_a_held_pad_tells_which_pad_a_round_made`).
- **A late message is a lost message.** If B arrives before A, A is refused. The layer above must
  acknowledge and resend. An attacker who can delay can therefore delete, as on any road.
- **An attacker can close a pad** by sending 65,536 bad messages, about 3 megabytes. That costs the
  pair their pad, not their secrets. It ends that pad's growth too: the closed end stamps no
  round and takes none, and the far end is not told
  (`review14_closing_a_receiver_ends_growth_in_both_directions`). The pair then meets, or makes
  a first pad over roads on each person's act, which is as weak as its roads. Line noise counts the same as attack, so a road without its
  own checksum will close a pad over time.
- **Tampering with one road while a pad is made voids that pad**, when the tamperer did not
  see or fill every other road. The prints differ. Each receiver closes or never confirms,
  nothing is sealed and nothing is accepted, and the round must be run again. A tamperer that
  saw every other road of a first pad holds the pad the joining end took (condition 5).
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
5. An input to `open`, `check`, `load`, `Joiner::add`, `take_stamped` or `split_round` that
   makes the reference panic, loop or spend pad; or a stored state in pieces of two saves that
   loads; or a growth round admitted by anything but its own stamp; or an end that holds a
   growth round's pad it neither drew nor checked a round stamp for; or two pads one pair
   holds under one name, made by two ends that kept the pair's roles and its count of names.
6. A place in the reference where a byte comes from anywhere but the pad or the message.
7. A sentence in this document that promises more than the reference and the cited theorems give.

## As one function of the networking stack

- **In:** shares as they arrive, each with its pad, index, count and reported road; messages to seal.
- **Out:** sealed bytes, or a refusal: `PadSpent`, `Replayed`, `Forged`, `Malformed`,
  `NotForThisPad`, `Closed`, `Conflict`, `Unconfirmed`, `NotReady`, `Damaged`, `WrongTake`,
  `WrongRoad`, `Unfit`. The reason is for the node itself. Sending it back down
  the road would tell an attacker the receiver's counters.
- **Kept by the node:** its pads and counters, each stored for its pair with `save_for` and
  loaded with `load_for`: a pad's name and direction do not tell two peers' pads apart, and a
  state stored for one pair is refused for another, as a damaged state is
  (`review14_a_state_stored_for_one_pair_is_refused_for_another`); for each peer, that a
  confirmed pad was ever held with it, stored before the first print of a pad with that peer
  opens; for each pair, the count that names its pads,
  stored before a pad it names leaves;
  the shares of rounds in flight, as they arrived with their roads, and each round's stamp,
  which it adds again to new joiners after a stop (a `Joiner` is not stored), and wipes once
  the round's pad is stored or the round is void; a round's pad until the two states cut from
  it are stored; and the messages it holds back as the sender of a round in flight. Nothing
  else.

## What it is not yet

- Sound by any record. Fourteen hostile reviews: two breaks, then four faults, three, four, two
  breaks again, in what the answers to the fifth had added, then two overstated claims, then
  two more, then one broken property (`reports/ATTACK_REPORT_9.md`), then one broken statement
  of what a first pad rests on (`reports/ATTACK_REPORT_10.md`), then two overstated claims and
  no break (`reports/ATTACK_REPORT_11.md`), then one fault and no break
  (`reports/ATTACK_REPORT_12.md`), then one broken statement of what a growth round rests on
  (`reports/ATTACK_REPORT_13.md`), then three overstated claims and no break
  (`reports/ATTACK_REPORT_14.md`). A fifteenth read, from outside, declined to attack
  (`reports/ATTACK_REPORT_15.md`). Version 16 has had a sixteenth review only if
  `reports/ATTACK_REPORT_16.md` is present.
- A specified combination of a strong pad with a weak one. OWED: how two ends agree which strong
  bytes a combination takes, and where the unspent strong bytes and their place are kept.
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
the one-time authenticator. Dolev, Dwork, Waarts and Yung (1993), secrecy over several roads.
Maurer (1993), why two parties on one watched road cannot do it. Hellerstein and Alvaro, the CALM
theorem. The hostile reviewer of version 1, for the forgery.

*AI-assisted, stated openly.*

## Reporting a break

Open an issue with the smallest input that shows it: a test that can be appended to `cirislock.rs`,
or the sentence of this document that is false and why. Breaks are published here with their
reports, as every one so far has been. Nothing in this repository guards anything.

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
