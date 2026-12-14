# How the lock joins the kernel and the record

*A design note, not built. Each part named here belongs to its own repository and is changed
only there. Nothing in this note has been run.*

## The three parts, and what each decides

- **The kernel** decides what a set of signed rows means: who is in a room, who holds a duty, what
  counts, what is settled ([CIRISKernel](https://github.com/CIRISAI/CIRISKernel)). It does not
  carry bytes.
- **The record** (the CIRIS evidence graph) carries signed rows between devices and keeps them.
- **The lock** keeps what travels between two devices secret, and proves to each which of the two
  sent it. It decides nothing about meaning.

None of the three needs a quantum component, and none needs a party in the middle.

## What the kernel gives the lock

1. **Which pairs need a pad.** The kernel's answer to "who is in this room, at this head" is the
   set of members. Every pair of members that must speak privately needs one pad. The lock does
   not decide membership and does not keep a list of its own.
2. **Which servers are the third.** The canonical servers that carry the second road are named by
   signed rows the kernel already interprets. A pad is made only through a third the kernel says
   is in standing for that room.
3. **When a pad must end.** When the kernel settles that a member has left or a device was
   revoked, the pads of that member's pairs are closed and wiped. The lock adds no rule of its
   own about who may hold a pad.

## What the lock gives the kernel

1. **The private channel the secret vote already assumes.** The kernel's secret vote splits each
   member's choice between two members drawn from the roster, each of whom adds up what it
   received. That split is the lock's `split`. The two parts must reach the two counters
   privately; a sealed message under each pair's pad does that, and the vote's secrecy then
   rests on no hard problem.
2. **Sealed delivery of rows that must not be read on the way.** A row is still signed as the
   kernel requires; the lock hides its content from the roads and proves to the receiver that the
   bytes came from the paired device.
3. **Nothing the kernel counts.** A sealed message proves its origin to one party only. It is not
   a row anyone else can check, and the kernel must not count it as one.

## How it stays coordination-free

The kernel's own split (CALM) is that keeping and concluding need no coordination, and counting
needs receipts. The lock falls on the same line:

| lock operation | kind | coordination |
|---|---|---|
| collecting the shares of a pad | only grows; the same outcome in any order | none |
| confirming a pad by its print | one message each way | none beyond delivery |
| spending pad | not monotone | made local: each direction has one writer and its own range |
| closing a pad when the kernel ends a membership | follows a settled row | none beyond the kernel's own |

## What the record must carry, and what it must not

- **Must not:** shares of a pad. A share travels on its road and is never written into the record,
  because the record is replicated and a share in many places is a share no longer hidden.
- **May:** the names of the thirds through which a pad was made, and the digest of a pad's print,
  so that a later dispute can say which pad a pair used without revealing it. (A digest is a hash;
  this is outside the lock's no-hard-problem rule and is stated as such.)
- **Must:** the road report for each road of a pad, as trusted input from the network stack, with
  the operators and access networks crossed. The lock cannot check it; the record makes it
  something others can.

## What has to be built, and where

| piece | where | state |
|---|---|---|
| the lock's operations | this repository | reference, version 4; not hardened |
| a secret traded in person, mixed into each link's session keys (as RFC 8784 and RFC 9867 do for IKEv2) and stepping forward | the transit handshake (CIRISVerify) | stated and run as a reference (`LINK.md`, `cirislink.rs`); not joined to the handshake; a Constitution decision |
| a second road keyed on its own, and a path report both ends can check | CIRISEdge | not started |
| pads opened and closed from settled membership rows | the node that runs the kernel | not started |
| the secret vote's two parts carried sealed | the node that runs the kernel | not started |
