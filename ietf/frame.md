---
title: "CIRISLock: Secrecy and Origin Between Two Devices from Shares Sent over Several Roads, and a Traded Secret in Every Session"
abbrev: "CIRISLock"
category: info
submissiontype: IRTF
docname: draft-moore-cfrg-cirislock-latest
number:
date: 2026-12-14
v: 3
workgroup: "Crypto Forum"
keyword:
 - secret sharing
 - one-time pad
 - one-time authentication
 - multipath
 - pre-shared key
venue:
  github: "CIRISAI/CIRISLock"
  latest: "https://github.com/CIRISAI/CIRISLock/tree/main/ietf"

author:
 -
    fullname: Eric Moore
    organization: CIRIS L3C
    email: eric@ciris.ai

normative:
  RFC2104:
  RFC6234:

informative:
  I-D.moore-scitt-ciris-ceg:

--- abstract

This document describes CIRISLock, a design in two parts for secrecy and
proof of origin between two devices. The first part, the lock, splits
random bytes into shares, sends each share by a different road, and uses
the joined bytes once as pad and as authentication keys. It uses XOR,
arithmetic modulo a prime and multiplication in a binary field, and no
hash, key exchange or signature. The second part, the link, is a 32-byte
secret that two devices trade when they meet and carry in the key of
every later session between them. It rests on HMAC-SHA256 under four
stated assumptions. Each part is given as a list of operations, the
exact bytes, the properties it is meant to have, the status of each
property as proved, assumed or run, and the conditions no code can
check. Reference implementations and machine-checked models accompany
the document. The references are not hardened software.

--- middle

# Introduction

CIRISLock has two parts. Each is stated as a small set of operations
with its limits beside it.

The lock ({{lock}}) is meant to keep what travels between two devices
secret and to prove which of the two sent it. Its safety rests on five
conditions, set out in {{lock}}: that no party other than the two ends
saw or filled every road in a pad's making or in any round behind it,
back to a pad traded at contact; that the random bytes were truly
random; that each device's stored state stays its own and never goes
back; that spent pad is gone; and that the shares of a first pad came
from the far end.

The link ({{link}}) is a 32-byte secret that two devices trade when
they meet, carried in the key of every later session between them, and
a way for two devices that have not met to make one over several roads.
Everything it derives rests on HMAC-SHA256 {{RFC2104}} {{RFC6234}}.
Nothing it derives is information-theoretic. Only the split of a round
is.

The design does not replace post-quantum cryptography. It is meant to
be used with it. The link adds a traded secret to the key of a session,
beside whatever that session's own key exchange gives. Under the link's
assumptions the session key then holds if either the traded secret or
the exchange does (constraints 1 and 2 of {{link}}). The lock is for
the narrower case of two ends that can keep its five conditions.
Neither part does what public-key cryptography does for strangers: both
need two devices that have met, or roads that no one party saw all of.

CIRISLock is one of three parts, each stated as one function. The
record is the CIRIS Epistemic Grammar (CEG)
{{I-D.moore-scitt-ciris-ceg}}: signed rows that carry a group's
statements between devices. A second function, over the rows a node
holds, decides what those statements mean. The lock and the link are
meant to keep what travels between two devices secret, and neither
signs anything a third party can check. Signatures are the record's.
The link is built into one implementation's session handshake, and no
transport calls it yet. The lock is not joined to the other two. This
document can be read without them.

The text of {{lock}} and {{link}} is the text of the design's two
pages, `README.md` and `LINK.md` of the repository named above, at lock
version 16 and link version 14. Names in code font that end in `.rs`,
`.lean` or `.md`, and the names of tests and theorems, are files and
items of that repository.

## Status of the Design {#status}

The references, `cirislock.rs` and `cirislink.rs`, are statements of
the design that can be run. They are not hardened software and guard
nothing yet.

The design has been read many times by reviewers given only the pages,
the references and the models, and asked to break them. Several
versions were broken, and each report is kept in the repository beside
the version that answered it. Every such read was commissioned for the
design. One reader from another maker declined to attack and checked
the pages against the code instead. No attack has yet come from
outside. This document is published so that the next break can be
found.

## Conventions

The words MUST, MUST NOT and MAY, where they appear in capitals, state
a rule for an implementer or a caller. Each property in this document
is marked PROVED, ASSUMED or RUN: proved in the cited source or
machine-checked model, assumed as stated, or exercised by the named
test of the reference.

<!-- PARTS -->

# Security Considerations

This whole document is about security. Three things are restated here
because a reader should not miss them.

First, each part holds only under conditions that no code in it can
check. They are listed under "What must be true" in {{lock}} and in
{{link}}. A deployment that cannot keep them does not have the
properties.

Second, the two parts give different kinds of assurance. The lock's
split is proved as a counting statement under uniform random shares
used once; its forgery and print bounds are argued on paper and are not
machine-checked. Every property of the link is assumed under the four
assumptions of {{link}} or run on the reference; its machine-checked
models cover the state machine and leave out the hash, storage and
other things listed in {{link}}.

Third, what each part gives up is listed under "What the lock makes
plain" and "What this part makes plain", and what is not yet built or
specified under "What it is not yet".

# IANA Considerations

This document has no IANA actions.

--- back

<!-- BACK -->
