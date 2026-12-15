# CIRISLink

**A 32-byte secret that two devices trade when they meet, carried in the key of every later
session between them, and a way for two devices that have not met to make one over several
roads. Everything it derives rests on HMAC-SHA256, under four stated assumptions: two about
HMAC-SHA256 as a whole and two about SHA-256 beneath it. Nothing it derives is
information-theoretic. Only the split of a round is.**

*Version 14, 14 December 2026. Version 1 was read blind and broken: one relay, with the other
roads cut off, chose the value an end joined (`reports/LINK_REPORT_1.md`,
`history/cirislink_v1_broken.rs`). Version 2 answered that. A second blind read, by two readers,
found no break and three faults: a round held and not saved before its proof left could be lost
at one end and mixed at the other; `save` left a copy of the value in a freed buffer; and a
network that repeated one honest proof could close an attempt. It also found the second
assumption stated for less than the derivation used, and the proof of the round rule read for
more rounds than it covers (`reports/LINK_REPORT_2.md`, `history/cirislink_v2.rs`). Version 3
answered those. A third blind read, by two readers, found no break and two faults, both of
liveness: a network that replayed proofs from earlier attempts closed an attempt this page said
it could not, and a stored state carried no check, so damage looked like a copy. It also found
three claims stated for more than their assumptions give (`reports/LINK_REPORT_3.md`,
`history/cirislink_v3.rs`). Version 4 answered those. A fourth blind read, by two readers, broke
it: an initiator opened its half of an attempt when the reply came, however late, and by then
the end that made the reply's proof could have given that attempt up and finished another. A
proof for a round made before that was still accepted, one end mixed the round at a value the
other had stepped past, and two honest ends never confirmed again. The same read found five
claims stated for more than they give and several things an implementer needs that were not
written (`reports/LINK_REPORT_4.md`, `history/cirislink_v4.rs`). Version 5 answers those: an
initiator's half exists from the moment its fresh bytes do and holds the secret until it is
opened or given up, so a proof is accepted only in a half that was already there when the
proof was made. A fifth blind read, by two readers, found no break and one fault: the
reference marks a first round's value proven when a round's confirmation finishes, and this
page said only a session did. It also found two claims stated for more than they give, and
several things an implementer needs that were not written (`reports/LINK_REPORT_5.md`,
`history/cirislink_v5.rs`). Version 6 answers those, and its stored state says whether a secret
was traded at contact. Version 7 adds the clear: two ends end a first round's value that
neither proved, and never one a far end has proven. A sixth blind read, by two readers, broke
it: an end that said "kept" from a proven state it had not stored could stop, load an older
state, and drop the value at a late "frozen" after the far end had proven it. A round's name
used twice let a replayed "dropped" do the same. The read also found four claims stated for
more than they give and things an implementer needs that were not written
(`reports/LINK_REPORT_6.md`, `history/cirislink_v7.rs`). Version 8 answers those: "kept" leaves
only from a stored state, and a round is known by its name and the device that split it. A
seventh blind read, by two readers, found no break and no fault. Both found that the page let
a proven end forget the name of the round that made its secret, so that it could answer a
"frozen" with "dropped". It also found that a share names its round but not its splitter, two
claims stated for more than they give, and things an implementer needs that were not written
(`reports/LINK_REPORT_7.md`, `history/cirislink_v8.rs`). Version 9 answers those: the name is
kept beside every secret a first round made, proven or not, and a round's name ends in its
splitter's bit. An eighth blind read, by two readers, found no break and no fault. It found
that the page did not say that an end which opens a round's confirmation may not drop the
round, as one that answers may not, nor when a round's name is stored beside its state. It
also found three claims stated for more than they give, and things an implementer needs that
were not written (`reports/LINK_REPORT_8.md`, `history/cirislink_v9.rs`). Version 10 answers
those: the mark that lets a round be dropped is stated in full, and a round's name is stored
in one write with the state it names. It also says that a secret traded at contact allows no
session without it from the trade on. A ninth blind read found one break: a round's
confirmation ran no exchange, so a copier of one device's secret on every road of a later round
could confirm the round at one end in that device's name and part the two for good. It found
no fault, and that a fact the Lean results rest on was stated wrongly, though what it supports
holds (`reports/LINK_REPORT_9.md`, `history/cirislink_v10.rs`). Version 11 runs a round's
confirmation inside a session, with that session's exchange transcript in its own, and states
the fact as a reader ran it. No derivation and no code outside the tests changed. A tenth blind
read, by two readers, found no break and no fault. Both found that version 11 credited the
session's exchange transcript with what the session's keys do: the transcript is made from the
wire, and a copier that reads the wire computes it (`reports/LINK_REPORT_10.md`,
`history/cirislink_v11.rs`). Version 12 says a round's frames travel sealed and authenticated
under the session's keys, and that against a copier constraint 9 rests on that session's cipher
too. It also brings stale sentences up to date. Again no derivation and no code outside the
tests changed. An eleventh blind read, by two readers, found no break and no fault. The claims
reader found no gap: two sentences said more than they give, and two were worded wrongly. The
other reader found that the page did not say an end gives up its half when it freezes, nor
what a meeting does to a first round still pending (`reports/LINK_REPORT_11.md`,
`history/cirislink_v12.rs`). Version 13 answers those, again with no derivation and no code
outside the tests changed. A twelfth read, the first by another maker's model, declined to
attack. Its implementation of every derivation matched the
reference on 39 outputs, and it found one sentence that said more than is proved and four
worded wrongly (`reports/LINK_REPORT_12.md`). Version 14 corrects them on this page alone: the
reference is unchanged. Every read so far was made for this page, and no attack has yet come
from outside. The reference is `cirislink.rs`: one file beside the lock's, which it uses for a round's split
and join, the standard library only, 61 tests of its own (127 with the lock's).
`lean/Link.lean` proves its step rule for any number of sessions, its round rule for any
number of rounds taken one after another, that with halves opened at different times two
ends with no half open are a pair the simpler model reaches, and that the clear never drops a value the far end
has proven or could still prove. The reference is a statement of the design that can be run. It is not hardened software
and guards nothing yet.*

This is the second part of this repository. The first, the lock (`README.md`, `cirislock.rs`),
rests on no hard problem and is paid for in pad. This part costs 32 bytes once and rests on a
hash. The two are for different attackers, and no claim on either page is about the other.

## The attackers

Every claim below names one of these.

- **The bounded attacker** breaks nothing. It reads and changes what is on the wire.
- **The recording attacker** records the wire now and later breaks every public-key scheme,
  classical and post-quantum alike. It never breaks HMAC-SHA256 or the cipher a session uses.
- **The forging attacker** breaks every public-key scheme while a session runs, so it can stand
  in the middle of any public-key exchange and forge any signature. It does not break
  HMAC-SHA256 or the cipher either.
- **The breaking attacker** breaks everything computed. Against it this part gives nothing. Only
  the lock does.

Any of them may also be **a copier**: it holds a copy of one device's secret.

## The four assumptions

- **PRF.** Under a uniform 32-byte key nobody else holds, the output of HMAC-SHA256 cannot be told from
  a random function's.
- **DUAL.** Under 32-byte keys the attacker knows or chooses as it goes, any number of them, the outputs of
  HMAC-SHA256 on one message that is uniform, secret and of a known length cannot be told from
  random. This is HMAC as a dual PRF with keys of one length, the case analysed by Backendal,
  Bellare, Günther and Scarlata ("When Messages are Keys", 2023). It is used in three places: the
  one call where the secret meets what the exchange gave; the first call of a round's value,
  `H(C, joined)`; and, in constraint 10, the `mid` over a round's value. That last message is
  an HMAC output, not a uniform string: the claim there is by a hybrid, DUAL on `H(C, joined)`,
  then PRF on the call with the context, then DUAL on `mid`, so the value cannot be told from
  uniform (two independent messages where a share was altered). In each the secret message
  stands alone: no other byte is in the call. It does not cover a
  message that is not uniform, such as a raw Diffie-Hellman value.

Both rest on SHA-256's compression function; the paper named reduces its case to assumptions
on that function, one of them itself about related keys. Two more assumptions are used, and
neither follows from the two above.

- **Collisions.** Nobody finds two different inputs with one SHA-256 output. Two ends whose
  values are not within each other's search then never confirm each other's own proofs, because two different inputs that
  gave one output anywhere in the chain would be such a pair.
- **Related inputs.** Any round whose share was altered, a first round or a later one, leaves
  the two ends with joined bytes `j` and `j XOR D`, for a `D` the attacker chose. It may choose
  `D` after it has seen proofs made under `j`: the end that split a round holds its value at
  once, and nothing stops it from opening an attempt before the other end has every share. So
  the assumption is stated for differences chosen as the attacker goes: for a secret uniform
  `j`, the values `H(C, j XOR D)`, for distinct differences `D` it picks one after another, each after
  seeing whatever was made from the ones before, cannot be told from independent random
  values. DUAL is stated for one message and does not give this, and the paper named above
  does not cover it. In terms of the primitive: `j` fills 32 bytes of the block that SHA-256's
  compression function uses as the key of its block cipher, SHACAL-2, so the assumption is
  that SHACAL-2 with the feed-forward resists related-key differences of the attacker's
  choosing in those 256 key bits, on one known input, seen only through proofs. Published
  related-key attacks reach 42 and 44 of its 64 rounds (Lu, Kim, Keller and Dunkelman 2006; Lu
  and Kim 2008), at costs far beyond any computing; none found reaches the full cipher.
  Second-order differential results on SHA-256's compression function, with differences in
  these same message words, reach 46 and 47 of its 64 steps (Lamberger and Mendel 2011;
  Biryukov, Lamberger, Mendel and Nikolić 2011).
  Collisions in which the attacker also picks the chaining value reach 39 of SHA-256's 64 steps
  (Li, Liu and Wang 2024); here the chaining value is fixed. A search, not a proof.

## The whole of it

`H(k, m)` is HMAC-SHA256 with key `k`. `v` is the secret's current value.

```
step         v' = H(v, 01)
kx              = H(v, 03 || kind)                kind: a session, or a round's confirmation
mid             = H(kx, x)                        x: what the exchange gave, or a round's value
prk             = H(mid, 04 || transcript)        transcript: both ends' fresh bytes, then the caller's
mixed        v' = H(mid, 05)                      mid with kind 01 and x a round's value
session key     = H(prk, 10)
proof           = H(prk, 11 || role)
a round's value = H(H(C, joined), 07 || context)  C: thirty-two bytes of 06
a state's check = first 8 bytes of H(S, state)    S: thirty-two bytes of 08
```

Under `v`, `mid` and `prk` the messages begin with different bytes, and two that share one
differ in the next: `03` is followed by the kind, `11` by the role. Under `kx` and under `C`
every message is a secret input alone, with no other byte in the call. (`accept` also computes, and throws away, outputs under a round's `kx` over a round of zeros, so that its timing does not show whether a round is held.) `mixed` always takes the `mid` of a
round's confirmation, `H(H(H(v, 03 || 01), r), 05)` for a round's value `r`, also when an end
looks for a far end that mixed from inside a session. The transcript and the context, which
an attacker may choose, enter under keys that an attacker without the secret does not hold. A
copier holds `v` and so `kx`. In a session, constraint 2 says what it still lacks. A round's
confirmation has no `x` of its own, and there the copier lacks only the session's keys (below). What an attacker on one
road chooses is a change to a share: that enters as a change to the message under `C`, which
everyone holds, and is what the related-inputs assumption is for. A state's check is made from
the stored state and kept beside it: whoever reads the check reads the secret. It catches a
state that storage damaged or wrote in part. It does not catch an older state put back whole.
An end that looks at a proof
computes 20 values: its own, whose keys were made when the attempt opened, the 4 that follow, and
the 15 it would hold had a round been mixed in: `step^a(mixed(step^b v, r))` for every `a` and
`b` with `a + b` at most 4. In a round's confirmation, and in a session with no round held, the
15 count for nothing, so 5 are tried.

| operation | what it does |
|---|---|
| `Secret::trade(mine, theirs)` | two devices in one room each give 32 bytes; the secret is the XOR, and it is strong (`strong()`). Two equal strings are refused (`Malformed`) |
| `offer(fresh)` | the initiator's half of a session, from the moment its fresh bytes exist: at least 16 bytes, drawn at random when the offer is made and known to nobody before it is sent. It makes no proof. It borrows the secret until it is opened or dropped, so an end with an offer out does nothing else with that secret: to answer the far end's offer it gives its own up, and a reply that comes for an offer given up finds nothing to open |
| `answer(theirs, mine, x, transcript)` | the responder's half: the offer's fresh bytes, fresh bytes of its own drawn as the offer's are, and `x`, at least 32 bytes. An end answers one offer's fresh bytes once. Returns an attempt that borrows the secret, and this end's proof under its current value, which is sent with `mine` whether or not the far end's has been seen |
| `offer.open(theirs, x, transcript)` | the initiator was shown the responder's fresh bytes: its half opens, once, and gives its proof under its current value. Both proofs are over both ends' fresh bytes |
| `attempt.accept(their proof)` | tries the proof under this end's value, then under the 4 values that follow, then, in a session, under the values the far end would hold had it mixed a held round and stepped. A match confirms the attempt. A match under a later value moves this end there at once and gives a new proof to send; from then on the attempt's proof and its session key are made under the value it moved to. No match changes nothing in the secret. The attempt counts each different proof it refuses and closes at the fourth; a proof it has refused before, and its own proof sent back to it, are refused again and not counted |
| `attempt.finish()` | only if confirmed: for a session, gives the session key, replaces the value by `step` of itself, overwrites the old one |
| `round_split`, `RoundJoin` | `split` and `Joiner` of `cirislock.rs` for 32 bytes: one share for each road, and each share taken only from the road it arrived by. Place `i` is road `i` of the report. The joiner makes the context itself, from its own round and the report it is given, and refuses a report with another number of roads. `take_first` gives a first round's secret; `take_later` holds a later round's value in the secret it is for |
| `round_context`, `round_value` | what was joined, bound to the round's name, whether it is a first round or a later one, the two devices (the one that split the round first) and the whole road report: every relay of every road, in the report's order, and what the report says of every hop |
| `Secret::from_round(value)` | the value of a first round; a value of all zeros is refused, as `hold_round` refuses one. It is not strong. It is a secret only after an attempt under it has confirmed and been finished. That attempt is a session, or a round's confirmation run inside a session the two hold, with or without the secret. Until then it is tried first in every session and is never dropped by one end alone: the clear ends it at both ends |
| `freeze`, `answer_clear`, `heard_kept`, `heard_dropped` | the clear (below). `freeze` refuses a secret that is proven or strong (`Kept`); a frozen secret refuses `offer`, `offer_round`, `answer`, `answer_round`, `hold_round` and `take_later` (`Frozen`, where no other refusal of the call comes first). `answer_clear` keeps a secret that is proven or strong, once `save` has handed out its state as it stands (`Unsaved` until then; whether the bytes were stored the reference cannot see), and drops any other, a frozen one too. `heard_kept` thaws a frozen secret; `heard_dropped` drops a frozen one and keeps any other |
| `hold_round`, `offer_round`, `answer_round`, `offer.open_round`, `void_round` | a later round is held, confirmed under the old secret and the new value together by an attempt of its own kind, offered, answered and opened as a session is, and then replaces the value by `mixed`. Its confirmation gives no session key. No new round is held until a session has confirmed and been finished after the last one was mixed in. That guard is the one the proof of the round rule is made under. A reviewer ran the reference without it and found no failure (`reports/LINK_REPORT_3.md`); it is kept so that the reference is the machine the proof is about. `void_round` drops the held round only when a session has confirmed and been finished since this end last took the round or made a proof for it, as responder or as initiator; until then it refuses (`Pending`). The mark that allows it is set when a session finishes while a round is held, and cleared by `hold_round`, by `answer_round`, by `offer.open_round` and by `load` |
| `exclusive(report)` | true when the report shows at least two roads, at least one relay on each, lists of hops met and shaped one longer than the road's relays, every hop between devices that have met, every hop shaped, no device twice in the report and no owner on two roads. Two devices have met when they hold a strong secret: one a first round made does not make them met |
| `save`, `load` | the whole durable state of the secret: 78 bytes (what the clear also needs, the round that made a secret and the rounds answered "dropped" for, the layer above keeps), the last 8 a check against accidents. `load` refuses a state whose check fails or whose length is wrong (`Damaged`), and a state of the right length and check whose shape no `save` gives (`Malformed`): a layout byte other than 6, a flag above 1, a round held by a state that is not settled, frozen together with proven or strong, a value of all zeros, or a round flag that disagrees with whether the round's bytes are all zeros. The check's key is public: it is no defence against anyone who can write the store. `offer`, `offer_round`, `answer` and `answer_round` refuse a state that has changed since `save` last handed it out. The mark that lets a round be dropped is not stored: a loaded state may not drop its round until a session has confirmed again |

The exchange that gives `x`, and the cipher that uses the session key, are outside this file. In
the network this is written for the exchange is a key encapsulation between the two devices, `x`
is the secret that exchange derives, and the transcript is the running hash of the handshake
with both devices' names (a device's name, here and in a round's context, is the bytes the
layer above knows the device by, the same at both ends; one name sorts before another by its
bytes, compared from the first, and a name that is the start of a longer one sorts first; the
caller's part is the caller's to encode, and both ends give the same bytes), taken after the offer and the exchange's reply data and before any
frame that carries a proof, so that both ends give the same bytes. The order on the wire:

1. The initiator draws fresh bytes, makes its offer and sends them. From here on its half
   exists.
2. The responder draws fresh bytes, answers, and sends them with its proof.
3. The initiator opens its offer on that reply, looks at the proof, and sends its own proof in
   its next frame, protected, if at all, under the exchange's own handshake key: no frame is
   sealed under the session key before `finish` has given it.
4. The responder looks at it. A responder that had to move sends one more frame with its new
   proof.

A round's confirmation runs in the same order, inside a session the two devices hold. Its
offer, reply and proofs travel sealed and authenticated under that session's keys, and an end
takes them only from that session. Its transcript is both ends' fresh bytes, then that session's
exchange transcript. The exchange told each device which device is at the other end
(constraint 3), and the session's keys keep everyone else out of the round. The transcript alone
does not: it is made from what crossed the wire, and a copier of one device's secret that reads
the wire computes it. So against a copier on every road of the round, or on every road but one
with its own share first on that one, what holds is that session: the secrecy and
authentication of its exchange, which the copier cannot break, and the integrity of its cipher.
All of that is outside the four assumptions. A copier that can also stand in the exchange is
that device (constraint 3), and parts the pair with or without a round. A round's confirmation whose frames travel outside the
session's keys has nothing but the secret to say who is at the far end: the copier confirms the
round at one end in the other device's name, and the two are parted for good
(`review9_a_round_confirmed_outside_a_session_lets_a_copier_part_the_pair`,
`review10_a_copier_that_reads_the_transcript_parts_the_pair_unless_the_session_keys_keep_it_out`).

**A proof is accepted only in a half that was already there when the proof was made.** The
responder made its proof after it was shown the offer's fresh bytes. The initiator made its own
after it was shown the responder's. Each proof is over both. Fresh bytes are drawn at random
and known to nobody before they are sent, so "after it was shown them" means "after the half
existed"; bytes that are only unique, such as a counter, do not give that. So while an end
waits in a half, the far end has no proof of its making that any other half of this end
accepts. Since it made the proof this half is waiting for, the far end has moved only inside
this same attempt: on a proof this half's end made for it, and by finishing it.
`lean/Link.lean`, its third part, takes the halves as they are: each end opens its half at its
own time, holds or voids a round between halves, and has one half at a time, and the network
gives any proof ever made to any half it fits. It proves that whenever neither end has a half
open the two are a pair the simpler model reaches. It assumes that an end is shown only fresh
bytes that were already made, and it leaves storage out (constraint 5 says how a stop is read).

## The clear

A first round that never confirms leaves each end with a value it cannot prove: a share was
altered on its road, or every proof was lost. Neither end can drop it alone, because one lost
proof leaves one end proven and the other not, and an end cannot tell that from an altered
share (constraint 3). The clear ends such a value at both ends with three kinds of message. The layer
above carries them as it carries its rows: each is signed by the device that sends it and
names the round. A round is known by its name and the device that split it, and its name says
which: the name's lowest bit is 0 when the device whose name sorts first, byte by byte, split
it, and 1 when the other did (`RoundJoin` refuses any other, `Malformed`). A device never gives
two of its own rounds one name with a peer: it names its rounds with a peer from one count
that only grows, and stores the count before any share of a round leaves. So no two rounds of a
pair share a name, and a message or a share of one round is never taken for another's. The layer above keeps durably,
beside every secret a first round made and for as long as it holds it, proven or not, the name
of that round; and, for each peer and each splitter, the highest name of a round whose value
it has dropped, or for which it has answered "dropped". It joins no first round from that
splitter under that name or a lower one. So what it keeps is bounded: three names for each
peer. It stores a round's name in one
write with the state `from_round` made, before anything made under that state is sent: no
secret a first round made is ever stored without its round's name. That record carries a check
of its own, or one check covers the name and the state together: a name that storage damaged
would answer its own round's "frozen" with "dropped". It stores a dropped round's
name in the write that deletes the state, before "dropped" leaves, and where it held no state
of the round it stores the name before "dropped" leaves all the same. It believes a clear's
message only when the far device signed it, never its own reflected back. A "frozen" for a
round is answered by `answer_clear` on the secret that round made, whatever its state;
"dropped" is said only by an end that holds no secret of that round, after it has given up
any joiner of it.

1. An end that is not proven FREEZES (`freeze`): it gives up any half it has open, and from then
   on it makes no proof under the value, opens no half and takes no round. It stores that, then says "frozen", and says it
   again until it hears an answer. A secret that is proven, or was traded at contact, is never
   frozen.
2. The far end gives up any half it has open and ANSWERS (`answer_clear`). An end whose STORED
   state is proven MAY say "kept" at once instead, keeping its half:
   that state survives any stop, so the answer holds. If it is proven,
   it keeps the value and says "kept", once its state as it
   stands is stored: until then `answer_clear` gives `Unsaved`, and nothing is said. Otherwise it drops the
   value, deletes the stored state, and then says "dropped". An end that holds no secret of the
   round gives up its joiner, if it has one, and then answers "dropped". Every end that drops a
   round's value or answers "dropped" records the round's name, and never joins that round
   afterward.
3. The frozen end HEARS. On "kept" it thaws (`heard_kept`), and the next session repairs the
   pair. On "dropped" it drops the value too (`heard_dropped`). An end that is not frozen keeps
   its value whatever answer it hears.

An end freezes when a time the caller sets has passed with no attempt under the value
confirmed and finished, measured from the later of the value's making and the end's last thaw.
That time is longer than an attempt may last (condition 7), or an end gives up attempts that
would have confirmed and drops a value both ends share. A device
makes no new first round with a peer while it holds a secret for it, frozen or not, and takes
none from that peer: it clears the one it holds first. A secret that is proven, or was traded
at contact, is not cleared, so an end that holds one joins no first round from that peer
(condition 3). Two devices that hold a first round's secret or joiner for each other and then
meet drop it at both ends, as the two people's act, and trade. Each records the round's name as
dropped, so a late "frozen" for that round is answered "dropped". No round's "frozen" is
answered on a traded secret, which no round made.

Two devices that split first rounds for each other at once go on with the round split by the
device whose name sorts first. The other device ends its own round by the clear and then joins
that one; the first never joins the other's round, and answers its "frozen" with "dropped".

Why no end drops a value the far end has proven, or could still prove. An end becomes proven
only by taking a proof in a half of its own, and neither a frozen end nor one that has dropped
has a half. The far end answers "dropped" only when it is not proven, and then takes nothing
more: when the frozen end hears "dropped", the far end is not proven and never will be. An end
that hears "frozen" and drops is not proven, so it never said "kept" and now never will. The
far end that said "frozen" is frozen or has dropped, thaws only on "kept", and so is never
proven either. Two ends that freeze at once both drop. A late or repeated message changes
nothing: "kept" comes only from a proven end whose proven state is stored, which stays proven
across any stop, and "dropped" only from an end that has dropped the value or never held it,
and in either case never takes it. Who made the proof an end takes does not enter, so this holds when
someone on every road of the round made it. `lean/Link.lean`, its fourth part, proves this for
any history of the three messages, lost, delayed, repeated and reordered, with an end that may
become proven at any step while it holds the value and is not frozen. A random test runs it on the reference, against the
same network the staggered test uses, with devices that stop and reload, each change stored as
it is made, and with a forger. A reviewer's driver that also splits and joins real rounds,
reflects offers and replies, and stops between a change and its store found nothing either
(`reports/LINK_REPORT_6.md`). A driver whose caller stores a finished session late, and hears
any message ever sent, runs in the reference too
(`review6_a_late_store_and_a_late_frozen_drop_nothing_the_far_end_proved`).

What it costs. The clear's messages are only as good as their signatures. The forging attacker
can say "frozen" for an end that never froze, or "dropped" for one that kept its value, and so
leave one end proven and the other with nothing. That parts the two until they meet. It reveals
nothing: a proven end never drops its value whatever it is told, so it holds no session
without it. The clear also ends no value an end has proven. A first round that someone on every
road joined can leave one end proven by that someone, and that end keeps the value; the two
people end it, by meeting.

## The bytes

What the derivations above leave to the code, written out. Every number is one byte unless a
width is given.

| | bytes |
|---|---|
| the tags `01`, `03`, `04`, `05`, `07`, `10`, `11` | the bytes 0x01, 0x03, 0x04, 0x05, 0x07, 0x10, 0x11 |
| `kind` | 0x00 for a session, 0x01 for a round's confirmation |
| `role` | 0x01 for the initiator, 0x02 for the responder |
| `C`, `S` | thirty-two bytes of 0x06; thirty-two bytes of 0x08 |
| `x`, `context` | as given, with no length before them: each is the rest of its message |
| `transcript` | the length of the initiator's fresh bytes, 8 bytes, and those bytes; the same for the responder's; then what the caller gave, with no length before it |
| `context` | the 16 bytes `ciris-link/round`; the round's name, 8 bytes; 0x00 for a first round or 0x01 for a later one; the length of `from`, 8 bytes, and `from`; the same for `to`; the number of roads, 8 bytes; then for each road: the number of relays, 8 bytes; each relay as its device, 8 bytes, and its owner, 8 bytes; the length of the road's list of hops met, 8 bytes, and one byte for each entry, 0x01 if the hop's two devices have met and 0x00 if not; the length of its list of hops shaped, 8 bytes, and one byte for each entry in the same way |
| a stored state, 78 bytes | 0x06, the number of this layout; five bytes, each 0x00 or 0x01: proven, a round is held, settled, strong, frozen; the value, 32 bytes; the held round's value, 32 bytes, all zero if none; the check, 8 bytes: the first 8 of `H(S, the 70 bytes before it)` |
| the five flags | **proven**: 0 from `trade` and `from_round`; set by `finish` of either kind; never cleared. **a round is held**: set by `hold_round`; cleared by `void_round`, by `finish` of a round's confirmation, and by `accept` when the proof matched under a mixed value. **settled**: 1 from `trade` and `from_round`; set by `finish` of a session; cleared by `finish` of a round's confirmation and by `accept` when the proof matched under a mixed value. **strong**: 1 from `trade`, 0 from `from_round`; nothing changes it. **frozen**: 0 from `trade` and `from_round`; set by `freeze`; cleared by `heard_kept`; never 1 with proven or strong |
| a clear's message | the layer above's, signed by its sender: which of "frozen", "kept" and "dropped" it is, the round's name, the device that split it and the device it was split for, in that order |
| a share | the round's name, its place, the count of shares and 32 bytes. The reference holds these as fields; how a share is written on a road is the layer above's |

A relay's device and its owner are each 8 bytes: identifiers that the answer for the round's
roads assigns one-to-one from signed rows, the same at both ends, and both ends read them from
the report. One device or owner given two identifiers would let `exclusive` count it as two. Every multi-byte number in a context or a transcript is big-endian. A label carries no version: the reference's
version is not part of anything derived.

## The function

| | The constraint | How it is met | Status |
|---|---|---|---|
| 1 | **Without the secret there is no session key.** Whoever knows or chose `x` and the transcript and does not hold `v` cannot tell the session key from random. | `v` keys `kx`, `kx` keys `mid`, `mid` keys `prk`, and `prk` keys the session key. | ASSUMED: PRF. Holds against the recording and the forging attacker. |
| 2 | **Without the exchange there is no session key either**, for a session the two devices themselves ran. A copier that only listens, and cannot break the exchange, cannot tell the session key from random. | `x` is the whole message of the call that makes `mid`. | ASSUMED: DUAL. Holds against the bounded attacker. *Condition:* `x` is uniform to whoever did not run the exchange, and at least 32 bytes. A key encapsulation's shared secret is; a raw Diffie-Hellman value is not, and goes through the exchange's own derivation first. A copier that runs the exchange itself is in constraint 3's condition. |
| 3 | **An end confirms only on a proof made under the secret for this attempt.** A proof from another attempt, another exchange, another role, another kind or its own maker is refused. | The proof is under `prk`, which takes `x`, the kind and the transcript; the role is in the proof. | ASSUMED: PRF. RUN: `a_proof_cannot_be_sent_back_replayed_or_moved_to_another_attempt`, `without_the_secret_no_proof_is_accepted_and_nothing_moves`. *Conditions:* each end gives every attempt, a round's confirmation included, fresh bytes it has never used before (condition 5). Within one attempt the role byte refuses an end's own proof. Across attempts only this end's own fresh bytes do: an end confirms on its own proof from an earlier attempt in which it took the other role only if it now uses, as its own fresh bytes, the bytes the far end used in that attempt, to an offer that carries its own bytes from it. Bytes drawn at random never are. Against a copier, the exchange must itself tell each device which device is at the other end; a copier that can stand in for one device in the exchange is that device. |
| 4 | **Nothing moves a secret but a proof that matched, or a message of the clear.** | `accept` changes state only on a match; `finish` only if confirmed; an attempt borrows its secret and can be finished on no other. The clear's messages drop or thaw a first round's value that is not proven; they are signed rows, as good as their signatures ("The clear"). | ASSUMED: PRF, against whoever makes a proof without the secret. RUN: `an_attempt_closes_after_too_many_bad_proofs_and_the_secret_stays`, `a_repeated_proof_is_refused_once_and_counted_once`. The borrow is checked by the compiler, for one `Secret` in memory; that a stored state is loaded into one at a time is condition 2. |
| 5 | **Lost messages never part two ends for good.** After any losses, in any order, one attempt with nothing lost and nothing added gives both ends one key and one value, unless the two have cleared it: a first round's value that neither proved may be dropped at both ends by the clear, which is not a parting. An end that is frozen makes no attempt until it has heard the far end's answer to its "frozen", and a lost answer is repaired by saying "frozen" again (`review9_a_lost_kept_blocks_every_attempt_until_the_clear_is_heard_again`). Against the bounded attacker, which loses, delays, repeats and reorders. Two ends that both confirmed hold one key. | An end always sends its proof. The end that is behind finds the far end's value among the 4 that follow its own. Two ends are never more than one apart. | PROVED for any number of sessions (`lean/Link.lean`: `never_parted`, `confirmed_agree`, `stay_near`), and with rounds in the history (`never_parted_with_rounds`, `confirmed_agree_with_rounds`), for a model in which a proof is the index of the value it was made under and both halves of an attempt start together. PROVED also for halves that open at different times, as the reference's do: an offer that makes no proof, an answer to any offer ever made, an offer completed on any answer ever made, any proof ever made given to any half it fits, and halves given up at any point. Whenever neither end has a half open, the two ends are a pair the simpler model reaches (`async_quiet_reach`), so one clean session confirms them at one value (`async_never_parted`), and two halves of one session that are both open and both confirmed hold one value (`async_confirmed_agree`). That a half which has finished and a half which confirms after it hold one key, the order the wire runs in, is not stated as a theorem there; it is RUN below, where the random network checks that two ends finishing one session hold one key. *Assumed there:* an end is shown only fresh bytes that were already made, which is what unguessable bytes give; each end uses its fresh bytes once and has one half at a time (condition 5). RUN on the reference: `review4_a_reply_that_comes_late_finds_no_half`, `review4_two_slow_replies_part_nothing`, and a random network that delays, reorders and repeats every offer, reply and proof ever sent and reflects proofs, with callers that give up, stop and reload, each change stored as it is made: 1,000 histories in the test, and 300,000 run once, none parted (`halves_that_open_at_different_times_part_nothing`). The same network parts the two ends in about one history in 370 when a caller uses its fresh bytes twice (54 of 20,000) (`the_same_network_parts_an_end_that_uses_its_fresh_bytes_twice`). RUN on the reference for every pattern of losses over 4 handshakes, roles fixed and swapped. The model has no storage and no stop. A device that stops between a move and its save is, under condition 6, a device that did not move; one that stops between `finish` and its save is one that did not finish, so long as nothing made under the finished state has left: no key used, and no "kept" said. Both are histories the model has. *Condition:* whenever the state changes it is stored before anything made under the new state is sent or used (condition 6). The proof does not show that condition to be enough; it takes it as kept. `offer` and `answer` refuse a state `save` has not handed out since it changed: `a_state_that_changed_is_saved_before_anything_opens_on_it`. |
| 6 | **A device taken later opens no session whose value it has stepped past.** | `finish` overwrites the value. | ASSUMED: PRF (under it `step` is one-way). *Conditions:* storage and memory forget what was overwritten; the session key itself is dropped when the session ends. A link that stays up is one session. The reference wipes the buffers it allocates and not the copies a compiler leaves on the stack. A saved state it hands out is the caller's to wipe. |
| 7 | **Any shares but one say nothing of what a round joins**, whatever the computing of whoever holds them. | XOR split, as constraint 1 of the lock. | PROVED (`lean/Lock.lean`), *given* random strings that are uniform, independent and used once. From a generator stretched from a seed it rests on that generator. This is the one claim on this page that rests on no assumption about computing. |
| 8 | **A round makes a secret only when both ends joined the same bytes for the same round, roads and devices.** A share altered on its road, or a report that differs in anything, gives two values, and nothing confirms. Whoever is on one road fills one place and no other. Against the bounded attacker on any road. | `round_value` binds the context; `RoundJoin::add` refuses a share that names another road's place; the first attempt that confirms under the value is its confirmation. | ASSUMED: DUAL, PRF, and the two further assumptions above (collisions, related inputs). RUN: `a_first_round_over_three_roads_makes_a_secret_only_when_both_hold_one_value`, `whoever_is_on_one_road_fills_one_place_and_no_other`. *Condition:* the caller knows which road a share arrived by. |
| 9 | **A later round is never mixed in by one end and dropped by the other.** Whoever is on every road of a later round can void it and cannot part the two ends: the bounded attacker; a copier of one device's secret too, since a round's confirmation travels under the keys of a session whose exchange named both devices, and against a copier that cannot break the exchange this rests also on that exchange's secrecy and authentication and on the integrity of the session's cipher, all outside the four assumptions. | Its proofs are under the old secret with the round's value as `x`. An end that mixed alone is found by the other's next `accept` in a session. A round is dropped only after a session has confirmed on the unmixed value and been finished: the far end made that session's proof after every proof this end had made for the round, in a half that was shown fresh bytes drawn for that session, so its half that could have accepted one of those is over. | The first sentence is PROVED for any history of any number of rounds, each a round whose value both ends hold (`lean/Link.lean`: `never_parted_with_rounds`, `drop_is_safe`, `settled_means_followed`), and, with halves that open at different times, at every state where neither end has a half open (`async_quiet_reach`, which carries those three over to such states). A round dropped while the far end has a half open is covered from the next such state, and by no theorem at the moment of the drop. The second is about two ends whose values for a round differ, which the model leaves out: it is ASSUMED (PRF, collisions, related inputs: a proof for one value confirms nothing at the end that holds another, and none can be made for it) and RUN (`a_round_that_differs_at_the_two_ends_is_void_and_parts_nothing`). The reference takes no new round until a session has finished confirmed after the last was mixed in; the third theorem says the far end has then followed it, or is ahead by exactly the next round. RUN on the reference for every pattern of losses over a round and two sessions (`a_round_half_mixed_is_repaired_by_the_next_session`), over two rounds and two sessions (`no_new_round_is_taken_until_a_session_has_confirmed_after_the_last`), and `a_loaded_state_never_drops_a_round_the_far_end_may_have_mixed`. *Conditions:* as constraints 3 and 5: fresh bytes from each end in the transcript of a round's confirmation, and the state stored whenever it changes. Without the first, an end can confirm on a recorded proof, with no far end there at all: it then mixes alone a round the far end may never have held, and the two are parted for good. |
| 10 | **From a round on, the secret is safe if either the old secret or that round's value was.** | `mixed` is derived from `mid`, which is HMAC keyed by `kx`, made from the old value, over the round's value. | ASSUMED: PRF where the old secret was safe; DUAL where only the round's value was, with related inputs where a copier that holds the old secret also altered a share of the round: each end's value then cannot be told from uniform by it (the hybrid under DUAL above), and it must not be able to make the proof under one from proofs under the other. It says nothing of what was said before that round. |

## What must be true, and what this part cannot check

1. **The 32 bytes were random and nobody else got them.** A screen read by a camera gives them to
   every camera that saw it. The 32 bytes a round joins are the same: uniform, made fresh for
   that round, and given to no one but by the split. The reference takes them as input and
   cannot tell.
2. **A secret has two copies.** Its saved state is the secret. It is in no backup and no sync. A
   copied device is a copied secret, from then on. A copied device, or a copier that can stand in the exchange, can also run sessions with one end
   until the other end is more than 4 steps behind, and then the real pair never confirms again.
   Two devices that can no longer confirm should take it as the sign of a copy, unless one of
   them lost its state or came back with an older one. A state that storage damaged or wrote
   in part is refused when loaded and is a lost state, not that sign. A write that storage
   lost is different: the older state is still there whole, its check passes, and nothing in
   this file tells that end from a copy. That is condition 6, broken by the storage.
   A stored state is loaded into one live `Secret` at a time: two processes on one device that
   each load it are two copies.
3. **No session without it, and no end drops it alone.** An end that is `proven()` holds no
   session with that device that did not confirm here. An end whose secret was traded at
   contact holds none from the trade on, proven or not: no share of it could have been altered,
   and the two devices run one session before they part. Otherwise the forging attacker removes
   the secret by standing in the middle and acting as if it had been lost. A trade that one
   end completed and the other did not refuses every session at the end that completed it,
   until the two people remove it and trade again. Dropping a secret is
   an act of the two people, at both ends. A first round's value that has not confirmed is not
   dropped by one end either, only by the clear, at both ends: one lost proof leaves one end
   proven and the other not, and an end
   cannot tell that from an altered share. An end whose value a first round made, and that is
   not yet proven, tries the value first in every session. It guards nothing with it yet, shows the pair as it stood before the round,
   and may still hold a session without it. The far end, if it is proven, will refuse that
   session, and the next one under the value repairs the pair.
4. **The exchange and the transcript.** `x` is the output of an exchange the two devices ran for
   this attempt, uniform to whoever did not run it. It is an output the exchange derives for
   this use alone, under its own label, by its own key derivation. It is not the shared secret
   that the exchange's handshake keys are also made from: DUAL speaks of a message used once,
   and says nothing of a value that another derivation also takes. Constraint 2 then rests on
   that derivation as well. The transcript the caller gives names both devices, and the secret
   is chosen by the peer it names.
5. **Fresh bytes are drawn at random and used once, and an end is in one attempt at a time.**
   Each end draws at least 16 random bytes for every attempt, a round's confirmation included,
   when it makes the offer or the answer. Nobody knows them before they are sent, and they are
   never used again: not for another offer, not for another answer. The reference takes them
   as input and cannot tell.
   - Bytes that are unique but can be guessed, such as a counter, part the two ends for good
     where the exchange adds nothing fresh of the initiator's own, as when the responder
     encapsulates to the initiator's static key. An attacker gets one end's session proof for
     the other end's next bytes; once that first end has mixed a round in, the attacker gives
     the proof to the other end's later half, which finishes on the unmixed value and may then
     drop the round
     (`review10_guessable_session_bytes_part_the_pair_with_rounds_inside_a_session`). A caller
     that runs a round's confirmation outside a session is open to the same with a round's
     proof (`review8_fresh_bytes_that_can_be_guessed_part_the_pair`).
   - An end answers a given offer's fresh bytes once, and an initiator looks only at proofs
     made for the attempt its half was opened on: the reply's, and a moved responder's next
     frame. A frame that carries a proof carries the two fresh strings of its attempt, or
     travels in the one handshake that carried them, so that an end can tell its own attempt's
     proofs from others. A network that repeats an offer to an end
     that answers every copy otherwise gives the initiator honest proofs of other attempts, and
     four of them close its attempt: nothing confirms, nothing is lost, and the next attempt
     confirms (`review5_a_repeated_offer_closes_an_attempt_unless_the_caller_rules_are_kept`).
     An end remembers the fresh bytes it has answered for as long as an attempt may last
     (condition 7), and need not store them. After that time, or after a stop, a repeated
     offer is answered again, at this cost and no other.
   - An end that offers twice with the same bytes can accept a proof whose maker has since
     given the attempt up and moved. If that proof is for a round, this end mixes the round at
     a value the other has stepped past, and the two are parted for good
     (`review4_a_reply_that_comes_late_finds_no_half` shows it). An end that answers twice with
     the same bytes is open to the same.
   - An offer is given up before anything else is done with its secret. In memory the borrow
     makes that so. A caller that keeps a half as bytes of its own between messages keeps the
     rule itself: one half for a secret at a time, and none carried across a stop or a freeze. A
     half finished after its end froze gives a state that is proven and frozen, which `load`
     refuses (`review11_a_half_kept_across_a_freeze_finishes_into_a_state_load_refuses`). Two halves
     kept at once can part the two ends for good: a slow round proof accepted in a half kept
     beside a session that finished mixes the round at a value the far end has stepped past.
   - An initiator that uses its fresh bytes twice can also leave two ends that both finished
     one transcript holding two keys.
   - Two ends that offer at the same time cannot both go on. One gives its offer up and
     answers: the one whose name comes second, say. If both give up, nothing confirms and
     nothing is harmed.
   - The two ends agree what kind of attempt it is. An end that is offered a session answers a
     session, whether or not it holds a round. The roles are not a choice: the end that offered
     is the initiator.
6. **Stored whenever it changes, and never an older state.** What `save` returns is stored
   durably before anything made under the new state is sent or used: after `trade`,
   `from_round` (with its round's name, in one write), `hold_round`, `void_round`, `freeze` and
   `heard_kept`; before "kept" leaves,
   which `answer_clear` refuses until then; and before "dropped" leaves the stored state is
   deleted; when `accept` has moved the secret, before the
   new proof is sent; and when `finish` returns, before the key is used. The reference refuses
   to open an attempt on a state `save` has not handed out since it changed. Whether the bytes
   were stored it cannot see. A state older than the newest stored is never loaded.
   - An end that loads a state more than 4 steps behind is refused. An end that loads a state
     from before it took a round, when the far end has gone on to mix that round in, is refused
     too, even if that state is one change old. Nothing is exposed by either, and the two
     devices must meet again.
   - An end that uses a key and stops before its state is stored comes back holding the value
     that made the key. Constraint 6 is then void for that session.
   - A proof sent before its state was stored, with the state then lost, leaves the two ends
     two steps apart where one was the most. Each time it happens again adds a step, and past
     the margin of 4 the two ends are parted for good.
   - A round held and not stored parts the two ends for good the first time: the end answers
     the round's confirmation, the far end mixes it, and the end comes back from its last
     stored state, which holds no round.
7. **Attempts end.** The caller drops an attempt, or an offer that was not answered, after a
   time it sets.
8. **A share comes by its own road, and both ends read one report.** The caller tells
   `RoundJoin::add` which road a share arrived by, and knows it from the device that handed the
   share over. Share `i` travels road `i` of the report, and both ends list the roads in one
   order and agree whether the round is a first or a later one. Ends that differ in any of
   this hold different values, and nothing confirms. A value made for a first round is used by
   `from_round` and one made for a later round by `hold_round`, never the other way.
9. **The road report is true, and two owners are two parties.** `exclusive` is a function of what
   the report says. Which relays and which owners is checked against signed rows by the layer
   above. Whether a hop between two relays joins devices that have met is those relays' word.
   Nothing here or in signed rows shows that two owner names are not one party.
10. **Both ends are on one round.** A round has a name, and the layer above carries it with the
    shares and with every request for the round's confirmation. Nothing in this file says
    which round the far end holds. An end that holds a round the far end does not, or another
    round, confirms no round until it has dropped its own and the two have taken one again. It
    drops it when a session that allows it finishes: at once if the far end has said it holds
    no such round, otherwise after a time the caller sets. That parts nothing, and sessions go
    on meanwhile. Two devices that split later rounds for each other at once go on with the
    round split by the device whose name sorts first: the other drops its own when
    `void_round` allows and then takes that one, and the first gives up its joiner of the
    other's round.

## What this part makes plain

- **It hides nothing from whoever breaks HMAC-SHA256 or the session's cipher.**
- **Who holds a secret with whom can be seen by the recording attacker.** It computes the keys a
  link would have had without a secret and sees that they do not open the frames. Equal sizes do
  not hide this.
- **Against the forging attacker, signed rows prove nothing.** What stands is what each end knows
  in person: the devices it met. Constraints 1 and 3 hold against it, and 4 for everything but
  the clear, whose messages are signed rows. The owner checks behind
  `exclusive` do not.
- **A first round that never confirms leaves a value that the two ends clear together**: at
  the end that split it, and at the other end if it joined one. Whoever can alter one share can
  cause that, each time, and whoever sends a second share for its road leaves the joining end
  with nothing and the splitting end with a value. Until it is cleared the two devices stand as
  they did before the round, and can make no new first round. The clear takes three kinds of message
  and rests on their signatures: the forging attacker can use it to part two ends, one of them
  proven, until they meet.
- **A secret traded at contact is strong and one made by a first round is weak**, in the lock's
  words. The stored state says which (`strong()`), and no step and no later round changes it. The first never travelled: its making shows nothing, though its use shows that it exists. The second was made of
  shares on roads: it is as secret as its roads were separate, and every third party on a road
  knows that these two devices made one. A later round over roads adds what its roads give and
  takes away nothing that contact gave. Which of the two a secret is has nothing to do with
  whether a device is listed: a device listed nowhere can trade a strong one. This part hides
  no traffic: who talks to whom is the network's to hide or to show.
- **A first round over roads is not proof of who is there.** Whoever is on every road can stand in
  the middle, and is then the device that `proven()` speaks of. So can whoever read the shares on
  every road but one and put its own share first on that one: the lock's condition 5. Whoever is on fewer can void a
  later round and no more. To a first round it can do what the line on a first round that never confirms says.
- **Each relay on a road can read that road's share** when it can open what the share travelled
  in, and it learns which two devices made the round.
- **A round does not heal a copied device against an attacker that also breaks the exchanges.**
  The copier holds that device's secrets with its neighbours, so it opens the hops the shares
  arrive by. A round heals against a copier that only holds the one secret and is on none of
  the round's roads. One that is on a road can void every round. It parts nothing, since it
  cannot send under the keys of the session a round's confirmation runs inside.
- **Everything said under a secret before an exclusive round was open to whoever held every road
  of the rounds before it.**
- **Anyone who can drop messages, or send four different bad proofs, can make an attempt fail.**
  They cannot move a secret or part two ends. A network that repeats the frames of one attempt
  within that attempt closes nothing, where both ends keep the two caller rules of condition 5. Proofs it kept from earlier attempts are different
  proofs: four of them close an attempt like any four bad proofs.
- **Anyone who can start a handshake in a device's name gets the far end's proof for it and holds
  that secret busy until the attempt is dropped.** The proof says nothing of the secret (constraint 1); that a proof came says that one exists.
- **Whoever can send an offer in a device's name can make the end that gives way give up its own
  offers.** An offer proves nothing before it is answered, so the end whose rule is to give way
  cannot tell a true offer from a forged one. The other end's offers still go through.
- **The wire shows when an end fell behind.** The extra frame a responder sends after it moves
  can be seen.
- **Whoever can ask for a round's confirmation holds a round in place.** An end that answers,
  or that opens its own offer on a reply, has sent a proof for the round, so it may not drop
  the round until a session has confirmed again. The asker needs a session with that end. An end that means to drop a round does so when the session
  that allows it finishes, before it opens anything else.
- **A session key covers the wire and nothing else.** What two devices say to each other and
  others then hold, sealed under other keys, is as open as those keys.
- **A device that is taken opens its open sessions**, and the last session if this end had not
  yet stepped past it.
- **A round's confirmation gives no key.** The first session under a first round's value does,
  and it has an exchange in it like any other.

## How to challenge it

1. A session key computed, or told from random, without the secret, by someone who chose `x` and
   the transcript. Or a proof accepted that was not made by the far end for this attempt.
2. Any sequence of offered, answered, opened, lost, delayed, replayed, reordered or altered
   messages, and of attempts given up, after which two ends that both follow this page cannot
   confirm a session with nothing lost and nothing added. Or two ends that both
   confirmed one attempt and hold different keys.
3. A message from someone without the secret that changes a `Secret`'s value or the round it
   holds, other than a message of the clear signed by the far device and a share of a round
   (whoever is on every road of a round chooses what it joins, as constraint 8 says). (An end that answers a request for a round's confirmation has itself sent a proof, and
   may not drop the round until its next confirmed session: that is stated above.)
4. Two derivations in this file that can be made to give the same output for different purposes.
5. A round after which the two ends hold different secrets for good, a round's value that
   enters a secret at one end while the other can never follow, or a value an end joins that
   someone on fewer than all its roads chose or knows.
6. A report `exclusive` passes in which one device or one owner name is on two roads.
7. An input to `offer`, `answer`, `open`, `accept`, `finish`, `load`, `RoundJoin::add`,
   `round_context` or `exclusive` that makes the reference panic or loop.
8. A step of `lean/Link.lean`'s model that the reference does not take, or takes differently,
   beyond what the next section lists.
9. A sentence on this page that promises more than the reference and the stated assumptions give.

## What the Lean model leaves out

`lean/Link.lean` needs only Lean's core and is checked alone (`lean Link.lean`); the package
file beside it asks for Mathlib, which only `lean/Lock.lean` uses. It proves `never_parted`, `confirmed_agree`, `stay_near`, `never_parted_with_rounds`,
`drop_is_safe`, `settled_means_followed` and `confirmed_agree_with_rounds` of a model whose two halves start together, and `async_quiet_reach`, `async_quiet_J`, `async_never_parted` and `async_confirmed_agree` of one whose halves open at different times. Neither model is the reference. They leave out:

- the hash: a proof is the index of the value it was made under, so "one key" is proved as "one
  value", and a proof from another attempt or made without the secret is taken to match nothing;
- unguessable bytes: fresh bytes are a counter in the model, and an end is shown only bytes
  that were already made. Bytes shown before they are made would be a guess of random bytes.
  A made-up value that matches nothing is in the model;
- other peers: the model has two ends, and "does nothing else while a half is open" is with
  this peer;
- storage: every change of state is taken as kept, no older state is ever loaded, and no device
  stops. A stop is a history the model has only when condition 6 is kept (constraint 5);
- a round taken while another is still held: the reference refuses it, and the model's step
  that takes a round requires that none is held;
- which round an end holds: a round has no name in the model, and whenever both ends hold a
  round its confirmation may confirm. In the reference two ends that hold different values
  never confirm one. So the model has every history the reference has, and more. What the
  proofs say of the reference also rests on one fact the model does not state: at one value an
  end makes proofs for at most one round, and once it has made one it holds that round until
  it leaves that value. A proof for a round clears the mark that lets it be dropped; only a
  finished session sets the mark, that finish steps the value, and `load` clears it. So where
  one end is behind by a round, the round it holds is the one the other mixed. (An end may hold
  two rounds at one value, one dropped and the next taken, but makes proofs for one:
  `review9_at_one_value_an_end_makes_proofs_for_one_round`.) A reader ran the model's shapes on
  the reference's values at 537,456 points where neither end had a half open, and found them
  all (`reports/LINK_REPORT_9.md`);
- a first round as such: its value is a chain's start like any other;
- the limit of four different bad proofs on an attempt, which acts as a loss;
- the flag that lets a round be dropped, which the reference never saves and the model keeps;
- the flag that says a secret was traded at contact, which changes nothing in the machine.

Its fourth part, the clear, is a model of its own. It proves `never_drops_a_proven_value`,
`never_proven_after`, `never_proven_later` and `clear_ends`: no end drops a value the far end
has proven; once an end has dropped, the far end is not proven at the next step, nor at any
step after it (`never_proven_later`, a reader's corollary); and from any state a frozen end can be thawed or dropped within two steps, the
far end's answer and its hearing of it: such a schedule exists, which a network that delivers
the two messages gives. It leaves out:

- sessions and their proofs: an end may become proven at any step while it holds the value and
  is not frozen, whoever made the proof. The reference takes a proof only in a half that was
  already there when it was made, and a frozen end has no half, so the model has every history
  the reference has, and more;
- signatures: a message comes from the end it names. Against the forging attacker that is not
  so, and "What it costs" above says what follows;
- the "dropped" an end says to a later "frozen" after it has itself dropped on hearing
  "dropped": that end dropped only after the far end said "dropped", so the far end holds
  nothing, and the message changes nothing;
- other rounds: there is one value, so a message of another round is not in the model. The
  round's name and splitter in every message, and a device that never gives two of its own
  rounds one name with a peer, keep them apart;
- storage: the frozen state is stored before "frozen" leaves, the proven state before "kept"
  leaves (the reference refuses until it is), and the stored state is deleted before "dropped"
  leaves;
- a secret traded at contact: it is never frozen and always kept, so it drops nothing;
- a joiner that has not finished: it is an end that holds the value and has made no proof, and
  answering "dropped" gives it up.

## Prior art

Nothing here is new. Mixing a preshared key into a key exchange so that the session survives the
fall of the public-key part is RFC 8784 and RFC 9867 for IKEv2, and WireGuard's optional
preshared key. None of those steps the key. A cached secret that is mixed into every later
session's key and replaced after each session is ZRTP's retained secret (RFC 6189), which keeps
two of them so that one end failing to update does not part the pair: that is this design's
step and its margin. A symmetric key exchange that steps its key forward and comes back into
step after messages are lost, with that property defined and proved, is Boyd, Davies, de Kock,
Gellert, Jager and Millerjord (2021), which is the closest published work to constraint 5. TLS
1.3 resumption with a key exchange (RFC 8446) also carries a secret from one session into the
next and replaces it, though it makes the new one from the whole handshake and does not ask
that old ones be erased. Stepping a key forward by a one-way function and erasing the old
value is the forward-secure generator of Bellare and Yee (2003). Sharing a secret
across several paths is Dolev, Dwork, Waarts and Yung (1993). Finding the peer's value by trial within a
window, with nothing sent that names it, is the look-ahead window of HOTP (RFC 4226, section
7.4). Using HMAC with the secret in the message is HKDF-Extract (RFC 5869). The paper
named under DUAL analyses HMAC used that way with a uniform message.
