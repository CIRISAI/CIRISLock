# CIRISLink

**A 32-byte secret that two devices trade when they meet, carried in the keys of every later
session between them, and a way for two devices that have not met to make one over several
roads. It rests on one assumption: that HMAC-SHA256 under a key nobody else holds cannot be told
from a random function. Nothing in it is information-theoretic.**

*Version 1, 13 December 2026. It has not been attacked from outside. One hostile read of its
design was made before the reference was written; what it found is answered below or stated as a
limit. The reference is `cirislink.rs`: one file, the standard library only, 18 tests. It is a
statement of the design that can be run. It is not hardened software and guards nothing yet.*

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

## The whole of it

`H(k, m)` is HMAC-SHA256 with key `k`. `v` is the secret's current value.

```
step         v' = H(v, 01)
mixed        v' = H(v, 02 || r)                       r: the joined value of a round
prk             = H(v, 03 || kind || th || len || x)  x: what the exchange gave; th: SHA-256 of the transcript
session key     = H(prk, 10)
proof           = H(prk, 11 || role)
```

| operation | what it does |
|---|---|
| `Secret::trade(mine, theirs)` | two devices in one room each give 32 bytes; the secret is the XOR |
| `open(role, x, transcript)` | starts a session; returns this end's proof under its current value. The proof is always sent, whether or not the far end's has matched |
| `accept(attempt, their proof)` | tries the proof under this end's value, then under the 4 values that follow, then under the values the far end would hold had it mixed a held round. A match confirms the attempt. A match under a later value moves this end there and gives a new proof to send. No match changes nothing |
| `finish(attempt)` | only if confirmed: gives the session key, replaces the value by `step` of itself, overwrites the old one |
| `round_split`, `RoundJoin` | `split` and `Joiner` of `cirislock.rs` for a 32-byte value: one share for each road |
| `Secret::from_round(joined)` | the value of a first round. It is a secret only after one attempt has confirmed under it |
| `hold_round`, `open_round`, `void_round` | a later round is held, confirmed under the old secret and the new value together, and then replaces the value by `mixed` |
| `exclusive(report)` | true when the report shows at least two roads, every hop between devices that have met, every hop shaped, no device and no owner on two roads |
| `save`, `load` | the whole state: 68 bytes |

The exchange that gives `x`, and the cipher that uses the session key, are outside this file. In
the network this is written for the exchange is a key encapsulation between the two devices, `x`
is its shared secrets, and the transcript is the running hash of the handshake with both
devices' names. The responder's proof travels in its reply. The initiator's proof is its first
sealed frame. A responder that had to move sends one more sealed frame.

## The function

| | The constraint | How it is met | Status |
|---|---|---|---|
| 1 | **Without the secret there is no session key.** Whoever knows `x` and the transcript and not `v` cannot tell the session key from random. | `prk` is HMAC keyed by `v`. | ASSUMED: HMAC-SHA256 is a pseudorandom function. Holds against the recording and the forging attacker. |
| 2 | **Without the exchange there is no session key either.** Whoever holds `v` (a copied device) and cannot break the exchange cannot tell the session key from random. | `x` is in the message of the same HMAC. | ASSUMED: HMAC-SHA256 with a known key and a secret, high-entropy message gives output that cannot be told from random (the assumption HKDF-Extract makes). Holds against the bounded attacker. |
| 3 | **An end confirms only on a proof made under the secret for this attempt.** A proof from another attempt, another role, another kind or its own maker is refused. | The proof is under `prk`, which takes the transcript, the kind and the role. | RUN: `a_proof_cannot_be_sent_back_replayed_or_moved_to_another_attempt`, `without_the_secret_no_proof_is_accepted_and_nothing_moves`. *Condition:* the transcript holds bytes each end chose fresh. |
| 4 | **Nothing moves a secret but a proof that matched.** | `accept` changes state only on a match; `finish` only if confirmed. | RUN: `an_attempt_closes_after_too_many_bad_proofs_and_the_secret_stays`. |
| 5 | **Lost messages never part two ends for good.** After any losses, one handshake with nothing lost gives both ends one key and one value. | An end always sends its proof. The end that is behind finds the far end's value among the 4 that follow its own. Two ends are never more than one apart. | RUN, exhaustively for every pattern of losses over 4 handshakes, roles fixed and swapped: `lost_messages_never_part_two_ends_for_good`. OWED: the argument for any number of handshakes, machine-checked. |
| 6 | **A device taken later opens no session whose value it has stepped past.** | `finish` overwrites the value. | By construction, on constraint 1. *Conditions:* storage forgets what was overwritten; the session key itself is dropped when the session ends. A link that stays up is one session. |
| 7 | **Any shares but one say nothing of a round's value**, whatever the computing of whoever holds them. | XOR split, as constraint 1 of the lock. | PROVED (`lean/Lock.lean`), *given* random strings that are uniform, independent and used once. From a generator stretched from a seed it rests on that generator. |
| 8 | **A round makes a secret only when both ends joined one value.** A share altered on its road gives two values, and nothing confirms. | The first attempt under a round's value is its confirmation. | RUN: `a_first_round_over_three_roads_makes_a_secret_only_when_both_hold_one_value`. |
| 9 | **A later round is mixed in by both ends or, in the end, by neither.** Whoever is on every road of a later round can void it and cannot part the two ends. | Its proofs are under the old secret with the round's value as `x`. An end that mixed alone is found by the other's next `accept`. | RUN, exhaustively for every pattern of losses over the round and two sessions: `a_round_half_mixed_is_repaired_by_the_next_session`. |
| 10 | **From a round on, the secret is safe if either the old secret or that round's value was.** | `mixed` is HMAC keyed by the old value over the round's value. | ASSUMED, as constraints 1 and 2. It says nothing of what was said before that round. |

## What must be true, and what this part cannot check

1. **The 32 bytes were random and nobody else got them.** A screen read by a camera gives them to
   every camera that saw it.
2. **A secret has two copies.** Its saved state is the secret. It is in no backup and no sync. A
   copied device is a copied secret, from then on.
3. **No session without it.** Two devices that hold a secret for each other use no session that
   did not confirm here. Otherwise the forging attacker removes the secret by standing in the
   middle and acting as if it had been lost. Dropping a secret is an act of the person.
4. **The transcript is fresh and names both devices.** Each end's own fresh bytes are in the
   transcript it computes, and the secret is chosen by the peer the transcript names.
5. **One attempt at a time for one secret.**
6. **An older state is never loaded.** An end more than 4 steps behind is refused. Nothing is
   exposed by it, and the two devices must meet again.
7. **The road report is true.** `exclusive` is a function of what the report says. Which relays
   and which owners is checked against signed rows by the layer above. Whether a hop between two
   relays joins devices that have met is those relays' word.

## What this part makes plain

- **It hides nothing from whoever breaks HMAC-SHA256 or the session's cipher.**
- **Who holds a secret with whom can be seen by the recording attacker.** It computes the keys a
  link would have had without a secret and sees that they do not open the frames. Equal sizes do
  not hide this.
- **Against the forging attacker, signed rows prove nothing.** What stands is what each end knows
  in person: the devices it met. Constraints 1, 3 and 4 hold against it. The owner checks behind
  `exclusive` do not.
- **A first round over roads is not proof of who is there.** Whoever is on every road can stand in
  the middle. Whoever is on fewer can void the round and no more.
- **Each relay on a road can read that road's share** when it can open what the share travelled
  in, and it learns which two devices made the round.
- **Everything said under a secret before an exclusive round was open to whoever held every road
  of the rounds before it.**
- **Anyone who can drop messages can make a session fail.** They cannot move a secret or part two
  ends.
- **A session key covers the wire and nothing else.** What two devices say to each other and
  others then hold, sealed under other keys, is as open as those keys.
- **A device that is taken opens its open sessions**, and the last session if this end had not
  yet stepped past it.

## How to challenge it

1. A session key computed, or told from random, without the secret, by someone who chose `x` and
   the transcript. Or a proof accepted that was not made by the far end for this attempt.
2. Any sequence of opened, lost, replayed, reordered or altered messages after which two ends
   that both follow this file cannot confirm a session with nothing lost. Or two ends that both
   confirmed one attempt and hold different keys.
3. A message from someone without the secret that changes a `Secret`'s state.
4. Two derivations in this file that can be made to give the same output for different purposes.
5. A round after which the two ends hold different secrets for good, or a round's value that
   enters a secret at one end while the other can never follow.
6. A report `exclusive` passes in which one device or one owner is on every road.
7. An input to `accept`, `finish`, `load`, `RoundJoin::add` or `exclusive` that makes the
   reference panic or loop.
8. A sentence on this page that promises more than the reference and the stated assumption give.

## Prior art

Nothing here is new. Mixing a preshared key into a key exchange so that the session survives the
fall of the public-key part is RFC 8784 and RFC 9867 for IKEv2, and WireGuard's optional
preshared key. Stepping a key forward by a one-way function and erasing the old value is the
forward-secure generator of Bellare and Yee (2003). Sharing a secret across several paths is
Dolev, Dwork, Waarts and Yung (1993). Finding the peer's key by trial and sending nothing that
names it is how a skipped-message window is handled in ratcheting messengers.
