# How the lock joins the kernel, the record and the transport

*A design note. Each part named here belongs to its own repository and is changed only there.
Nothing in this note has been run. The design of the first cut is locked:
[`design/FSD-009_HARDENED_LINK.md`](design/FSD-009_HARDENED_LINK.md). It is built and released in CIRISVerify 24.1.0, and no transport calls it yet.*

*The file in `design/` is CIRISVerify's FSD-009 as merged in CIRISVerify at `804dbaf3`, re-cut
after the blind reads of the code, byte for byte: SHA-256 `fc4e13df008814db67f2823a08c51dfbec9702f232f268c71d37f76bbc606ca0`.
It is changed in CIRISVerify and copied here with its new digest. It is pinned to link version 10
(`cirislink.rs` SHA-256 `88ef530eee83d589b4afb9d939de55a76a6d38655c3685d7ace5d2284b7a2b75`); the
session part's code is the same as at link version 9.*

## The rule of the division

1. **Whatever is a function of the rows a device holds is the kernel's.** Who is in a room, who
   owns a device, which route is in force, which devices may relay a road, whether a set of
   roads is exclusive, what a clear's messages conclude: each is asked of the kernel
   ([CIRISKernel](https://github.com/CIRISAI/CIRISKernel)) and written nowhere else. Two nodes
   that hold the same rows get the same answer, in whatever order the rows arrived.
2. **Whatever is a secret, or is made from one, is the lock's and the link's.** A secret, its
   stored state, fresh bytes, proofs, shares and pad bytes are never rows. The transport's
   cryptography runs them and the device's keyring holds them.
3. **The record carries signed rows and keeps them.** It carries nothing of rule 2.
4. **The transport carries bytes.** It decides nothing that rule 1 decides.
5. **A conclusion from rows can make an end refuse. It never removes a traded secret, and it
   never lets a session run without a secret the end holds.** Rows are signed, and the forging
   attacker of `LINK.md` signs anything. Dropping a traded secret stays an act of the two
   people, at both ends (`LINK.md`, condition 3).

## The parts

| Part | What it decides or does | Where |
|---|---|---|
| The kernel | What a set of signed rows means. It carries no bytes and holds no secret. | CIRISKernel |
| The record | Carries signed rows between devices and keeps them. | the CIRIS Epistemic Grammar (CEG) |
| The lock | Pads: split, join, seal, stamp. It decides nothing about meaning. | `cirislock.rs` |
| The link | A secret between two devices: the trade, the session, the step, rounds over roads, and the acts of the clear. | `cirislink.rs` |
| The transport's cryptography and keyring | The link's session part as hardened software, its binding to the transit handshake, and the stored slot. | CIRISVerify, FSD-009 |
| The transport | Frames, the forward a road rides, shaping. | CIRISEdge |

None of them needs a quantum component.

## What is a function of rows

Each line is one answer the kernel gives. "In the kernel" names a function its crate has
today. "Not written" is work.

| The answer | The rows it reads | State |
|---|---|---|
| Which device a name is, and the route in force to it | key records, and the device's signed transport destinations | in the kernel (`route::in_force`, with the key's end) |
| Who owns a device | owner bindings | in the kernel (`seat::live_owner`) |
| Which first key a device's signing key descends from by concluded rotations: the name a stored secret is kept under | the key's rotation records | in the kernel (`key_end::first_key`); the name itself the handshake carries, so no row is read to find a stored secret (FSD-009 section 5.7) |
| Which pairs of a room should hold a secret | the room's seats at a head | the members are in the kernel (`seat::members_at`); the reading for pairs is not written |
| Which devices may relay a road | the relay's route in force, its live owner, its own yes to carrying | the parts are in the kernel; the answer is not written |
| Whether the roads of a round are exclusive | the three lines above for every relay, with this end's own hops as it gives them | `exclusive(report)` in `cirislink.rs` states the predicate over a report; the kernel's answer is not written |
| What a clear's messages conclude for a round, and which rounds an end never joins again | the three signed messages of the clear | not written |
| When rows end a peer | a key's end, a withdrawn binding, an ended seat | in the kernel; it ends the route to that peer, and by rule 5 it removes no traded secret |

**Why one function, at both ends.** A round binds its whole report into its value: every relay
of every road, each relay's owner, and what is said of every hop (`LINK.md`, "The bytes" and
condition 8). Two ends that read different owners from their rows make different values, and
the round does not confirm. So the two ends ask one function, whose answer does not depend on
the order in which rows arrived.

**An answer is an answer at the rows held.** A row that arrives later can show two relays under
one owner. What an end does with a round it split before that row arrived is not written. A
secret a first round made is not strong: it guards nothing until an attempt under it has
confirmed, and it never makes two devices met (`LINK.md`, `Secret::from_round` and
`exclusive`).

**What signed rows do not show.** Nothing in them shows that two owner names are not one party
(`LINK.md`, condition 9). The forging attacker writes any row, so nothing a row concludes is
part of what the link claims against that attacker. Rule 5 is what the claim keeps.

## What is not a function of rows

- **The secret and its stored state,** and whether a slot exists for a peer. The keyring holds
  them. No row says that two devices have traded.
- **Fresh bytes, proofs, shares and pad bytes.** A share travels on its road and is never
  written into the record: the record is replicated, and a share in many places is hidden no
  longer.
- **What a link is doing now:** that it is up, that it is shaped, that it confirmed under a
  traded secret. The device that holds the link knows this of its own hops and gives it to the
  kernel beside the rows. An end takes nobody else's word for a hop of its own. Whether a hop
  between two relays joins devices that have met is those relays' word (`LINK.md`,
  condition 9).
- **The acts of the clear.** Freezing, answering and hearing read the secret's own state
  (`freeze`, `answer_clear`, `heard_kept`, `heard_dropped`). The kernel says which messages
  stand; the link acts on its secret.

## What the kernel gives the lock and the link

1. **Which pairs need a secret or a pad.** The members of a room at a head are the kernel's
   answer. Neither the lock nor the link keeps a list of its own.
2. **Which devices may relay, and who owns each.** A round is split only over roads the kernel
   answers are exclusive, at the rows this end holds.
3. **What the clear's messages conclude.** A message is believed only when the far device
   signed it. A round that has been dropped is never joined again.
4. **When rows end a peer.** The route to it ends. A pad made for a membership that has ended
   is closed: it seals nothing more. Whether a closed pad's bytes are wiped on a row's word is
   not decided here.

## What the lock and the link give the kernel

1. **The private channel the secret vote assumes.** The kernel's secret vote splits each
   member's choice between two members drawn from the roster, each of whom adds up what it
   received. That split is the lock's `split`. The two parts reach the two counters sealed
   under each pair's pad.
2. **Sealed delivery of rows that must not be read on the way.** A row is still signed as the
   kernel requires. The lock hides its content from the roads and proves to the receiver that
   the bytes came from the paired device.
3. **Nothing the kernel counts.** A sealed message, and a confirmed session, prove their origin
   to one party only. Neither is a row anyone else can check, and the kernel counts neither.

## How it stays coordination-free

The kernel's own split (CALM) is that keeping and concluding need no coordination, and counting
needs receipts. The lock and the link fall on the same line:

| Operation | Kind | Coordination |
|---|---|---|
| collecting the shares of a pad or a round | only grows; the same outcome in any order | none |
| confirming a pad by its print, or a round by its attempt | one message each way | none beyond delivery |
| what a clear's messages conclude | a late or repeated message changes nothing | none beyond delivery |
| spending pad | not monotone | made local: each direction has one writer and its own range |
| stepping a secret | not monotone | made local: one live secret for each stored state, and the far end finds a value up to 4 steps on |
| whether roads are exclusive | an answer at the rows held; a later row can change it | none; the round binds the answer, so ends that differ confirm nothing |
| closing a pad when a membership ends | follows a settled row | none beyond the kernel's own |

## What the record must carry, and what it must not

- **Must not:** a share, a secret's stored state, fresh bytes before they are sent, or pad
  bytes.
- **Must, for rounds:** the three messages of the clear as rows, each signed by the device that
  sends it and naming its round (`LINK.md`, "The clear").
- **Must, where others are to check a round's roads:** the report for each road, with the
  operators and the access networks crossed. The lock cannot check a report; the record makes
  it something others can.
- **May:** the names of the relays through which a pad or a round was made, and the digest of a
  pad's print, so that a later dispute can say which pad a pair used without revealing it. A
  digest is a hash; this is outside the lock's no-hard-problem rule and is stated as such.

## The first cut, and the order of work

The first cut is the secret two devices trade in one room, mixed into every transit session
between them (FSD-009). It has no round, no clear and no pad, and it writes no row.

1. **The transport's cryptography and keyring (CIRISVerify).** FSD-009's three phases: the
   session part, the binding to the transit handshake, the stored slot. Nothing in them reads a
   row.
2. **The kernel (CIRISKernel).** The answers above that are not written. For the first cut, one
   reading only: the first key a signing key descends from, so that a reader MAY refuse a session
   whose rows do not show that descent. Verify reads no row and does not wait on it. The rest is
   for rounds over roads, and can be written while step 1 is built.
3. **The transport (CIRISEdge).** It carries the frames FSD-009 names (its section 7), and asks
   the kernel for every answer above. It writes no such rule of its own.
4. **The record.** No part in the first cut. For rounds, it carries the clear's messages.
5. **The screen on which two people trade.** The caller's, outside these repositories.

## What has to be built, and where

| Piece | Where | State |
|---|---|---|
| the lock's operations | this repository | reference, version 16; not hardened software |
| the link's operations | this repository | reference, version 13 (page, version 14); not hardened software |
| the traded secret in every transit session, and its stored slot | CIRISVerify | design locked (FSD-009); built and released (24.1.0) |
| the frames of FSD-009, and no session without the link where a slot exists | CIRISEdge | not started (CIRISEdge#1138) |
| the kernel's answers marked "not written" above | CIRISKernel | the first key a signing key descends from is written; the rest not started |
| rounds over roads: the forward a share rides, and each end's word for its own hops | CIRISEdge | not started |
| the clear's messages carried as rows | the record | not started |
| pads opened and closed from settled membership rows | the node that runs the kernel | not started |
| the secret vote's two parts carried sealed | the node that runs the kernel | not started |

Neither reference has survived outside attack. Every read so far was blind and made for this
repository; none has come from outside.
