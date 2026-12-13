# CIRISLink

**A 32-byte secret that two devices trade when they meet, carried in the key of every later
session between them, and a way for two devices that have not met to make one over several
roads. Everything it derives rests on HMAC-SHA256, under two stated assumptions. Nothing it
derives is information-theoretic. Only the split of a round is.**

*Version 2, 13 December 2026. Version 1 was read blind the same day and broken: one relay, with
the other roads cut off, chose the value an end joined. The same read found five claims that
said more than the reference gave. Version 2 answers them (`reports/LINK_REPORT_1.md`,
`history/cirislink_v1_broken.rs`), and has not itself been attacked from outside. The reference is `cirislink.rs`: one file, the standard library only, 26 tests.
`lean/Link.lean` proves its step rule and its round rule for any number of sessions. The reference is a statement of
the design that can be run. It is not hardened software and guards nothing yet.*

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

## The two assumptions

- **PRF.** Under a key nobody else holds, the output of HMAC-SHA256 cannot be told from a random
  function's.
- **DUAL.** The same holds when the key is known and it is the message that is random and secret,
  the other bytes of that message being fixed. This is the dual-PRF assumption (Backendal,
  Bellare, Günther and Scarlata, "When Messages are Keys", 2023). It is used in two places: the
  one call where the secret meets what the exchange gave, and the first call of a round's value.

A first round whose share was altered leaves the two ends with inputs that differ by an XOR the
attacker chose. Constraint 8 therefore also assumes that the outputs of HMAC-SHA256 on two secret
messages that differ by a known XOR are unrelated. No attack is known.

## The whole of it

`H(k, m)` is HMAC-SHA256 with key `k`. `v` is the secret's current value.

```
step         v' = H(v, 01)
mid             = H(v, 03 || kind || len || x)    x: what the exchange gave, or a round's value
prk             = H(mid, 04 || transcript)
mixed        v' = H(mid, 05)                      only where x is a round's value
session key     = H(prk, 10)
proof           = H(prk, 11 || role)
a round's value = H(H(0, 06 || joined), 07 || context)    0: thirty-two zero bytes
```

Every message under one key begins with a different byte. The secret and `x` meet in one call,
where the only other bytes are fixed. Everything an attacker may choose, the transcript and the
context, enters under a key it does not hold.

| operation | what it does |
|---|---|
| `Secret::trade(mine, theirs)` | two devices in one room each give 32 bytes; the secret is the XOR |
| `open(role, x, transcript)` | starts a session; `x` is at least 32 bytes. Returns an attempt that borrows the secret, and this end's proof under its current value. The proof is always sent, whether or not the far end's has matched |
| `attempt.accept(their proof)` | tries the proof under this end's value, then under the 4 values that follow, then under the values the far end would hold had it mixed a held round and stepped. A match confirms the attempt. A match under a later value moves this end there at once and gives a new proof to send. No match changes nothing |
| `attempt.finish()` | only if confirmed: gives the session key, replaces the value by `step` of itself, overwrites the old one |
| `round_split`, `RoundJoin` | `split` and `Joiner` of `cirislock.rs` for 32 bytes: one share for each road, and each share taken only from the road it arrived by |
| `round_context`, `round_value` | what was joined, bound to the round's name, the two devices and every relay of every road in the report |
| `Secret::from_round(value)` | the value of a first round. It is a secret only after one session has confirmed under it. Until then it is used like any other and is never dropped by one end alone |
| `hold_round`, `open_round`, `void_round` | a later round is held, confirmed under the old secret and the new value together, and then replaces the value by `mixed`. Its confirmation gives no session key |
| `exclusive(report)` | true when the report shows at least two roads, at least one relay on each, every hop between devices that have met, every hop shaped, no device and no owner on two roads |
| `save`, `load` | the whole state: 67 bytes |

The exchange that gives `x`, and the cipher that uses the session key, are outside this file. In
the network this is written for the exchange is a key encapsulation between the two devices, `x`
is its shared secrets, and the transcript is the running hash of the handshake with both
devices' names. The responder's proof travels in its reply. The initiator's proof is its first
sealed frame. A responder that had to move sends one more sealed frame.

## The function

| | The constraint | How it is met | Status |
|---|---|---|---|
| 1 | **Without the secret there is no session key.** Whoever knows or chose `x` and the transcript and does not hold `v` cannot tell the session key from random. | `mid` is HMAC keyed by `v`; all else is keyed by `mid`. | ASSUMED: PRF. Holds against the recording and the forging attacker. |
| 2 | **Without the exchange there is no session key either**, for a session the two devices themselves ran. A copier that only listens, and cannot break the exchange, cannot tell the session key from random. | `x` is the message of the call that makes `mid`, with fixed bytes beside it. | ASSUMED: DUAL. Holds against the bounded attacker. *Condition:* `x` is random and at least 32 bytes. A copier that runs the exchange itself is in constraint 3's condition. |
| 3 | **An end confirms only on a proof made under the secret for this attempt.** A proof from another attempt, another exchange, another role, another kind or its own maker is refused. | The proof is under `prk`, which takes `x`, the kind and the transcript; the role is in the proof. | ASSUMED: PRF. RUN: `a_proof_cannot_be_sent_back_replayed_or_moved_to_another_attempt`, `without_the_secret_no_proof_is_accepted_and_nothing_moves`. *Conditions:* the transcript holds bytes each end chose fresh. Against a copier, the exchange must itself tell each device which device is at the other end; a copier that can stand in for one device in the exchange is that device. |
| 4 | **Nothing moves a secret but a proof that matched.** | `accept` changes state only on a match; `finish` only if confirmed; an attempt borrows its secret and can be finished on no other. | RUN: `an_attempt_closes_after_too_many_bad_proofs_and_the_secret_stays`. The borrow is checked by the compiler. |
| 5 | **Lost messages never part two ends for good.** After any losses, in any order, one attempt with nothing lost gives both ends one key and one value. Two ends that both confirmed hold one key. | An end always sends its proof. The end that is behind finds the far end's value among the 4 that follow its own. Two ends are never more than one apart. | PROVED for any number of sessions (`lean/Link.lean`: `never_parted`, `confirmed_agree`, `stay_near`), for a model in which a proof is the index of the value it was made under. RUN on the reference for every pattern of losses over 4 handshakes, roles fixed and swapped. *Condition:* the state is saved before a new proof is sent and before a key is used. |
| 6 | **A device taken later opens no session whose value it has stepped past.** | `finish` overwrites the value. | ASSUMED: PRF, one-way. *Conditions:* storage and memory forget what was overwritten; the session key itself is dropped when the session ends. A link that stays up is one session. The reference wipes the buffers it allocates and not the copies a compiler leaves on the stack. |
| 7 | **Any shares but one say nothing of what a round joins**, whatever the computing of whoever holds them. | XOR split, as constraint 1 of the lock. | PROVED (`lean/Lock.lean`), *given* random strings that are uniform, independent and used once. From a generator stretched from a seed it rests on that generator. This is the one claim on this page that rests on no assumption about computing. |
| 8 | **A round makes a secret only when both ends joined the same bytes for the same round, roads and devices.** A share altered on its road, or a report that differs, gives two values, and nothing confirms. Whoever is on one road fills one place and no other. | `round_value` binds the context; `RoundJoin::add` refuses a share that names another road's place; the first session under the value is its confirmation. | ASSUMED: DUAL, PRF, and the related-input assumption above. RUN: `a_first_round_over_three_roads_makes_a_secret_only_when_both_hold_one_value`, `whoever_is_on_one_road_fills_one_place_and_no_other`. *Condition:* the caller knows which road a share arrived by. |
| 9 | **A later round is mixed in by both ends or, in the end, by neither.** Whoever is on every road of a later round can void it and cannot part the two ends. | Its proofs are under the old secret with the round's value as `x`. An end that mixed alone is found by the other's next `accept` in a session. A round is dropped only after a session has confirmed on the unmixed value. | PROVED for any history (`lean/Link.lean`: `never_parted_with_rounds`, `drop_is_safe`), for a model of one round whose value both ends hold. RUN on the reference for every pattern of losses over the round and two sessions: `a_round_half_mixed_is_repaired_by_the_next_session`; and `a_loaded_state_never_drops_a_round_the_far_end_may_have_mixed`. *Condition:* as constraint 5. |
| 10 | **From a round on, the secret is safe if either the old secret or that round's value was.** | `mixed` is derived from `mid`, which is HMAC keyed by the old value over the round's value. | ASSUMED: PRF where the old secret was safe, DUAL where only the round's value was. It says nothing of what was said before that round. |

## What must be true, and what this part cannot check

1. **The 32 bytes were random and nobody else got them.** A screen read by a camera gives them to
   every camera that saw it.
2. **A secret has two copies.** Its saved state is the secret. It is in no backup and no sync. A
   copied device is a copied secret, from then on. A copier can also run sessions with one end
   until the other end is more than 4 steps behind, and then the real pair never confirms again.
   Two devices that can no longer confirm, and lost no state, should take it as the sign of a copy.
3. **No session without it, and no end drops it alone.** Two devices that hold a secret for each
   other use no session that did not confirm here. Otherwise the forging attacker removes the
   secret by standing in the middle and acting as if it had been lost. Dropping a secret is an
   act of the two people, at both ends. That holds for a first round's value that has not
   confirmed too: one lost proof leaves one end proven and the other not, and an end cannot tell
   that from an altered share. It keeps the value and opens the next session under it.
4. **The exchange and the transcript.** `x` is the output of an exchange the two devices ran for
   this attempt. Each end's own fresh bytes are in the transcript it computes, the transcript
   names both devices, and the secret is chosen by the peer it names.
5. **Roles and kind.** The two ends take different roles and agree what kind of attempt it is.
   An end that is offered a session opens a session, whether or not it holds a round.
6. **Saved in time, and never an older state.** The state is saved when `accept` moves it, before
   the new proof is sent, and when `finish` returns, before the key is used. An older state is
   never loaded. An end more than 4 steps behind is refused; nothing is exposed by it, and the two
   devices must meet again.
7. **Attempts end.** The caller drops an attempt after a time it sets.
8. **A share comes by its own road.** The caller tells `RoundJoin::add` which road a share arrived
   by, and knows it from the device that handed the share over.
9. **The road report is true, and two owners are two parties.** `exclusive` is a function of what
   the report says. Which relays and which owners is checked against signed rows by the layer
   above. Whether a hop between two relays joins devices that have met is those relays' word.
   Nothing here or in signed rows shows that two owner names are not one party.

## What this part makes plain

- **It hides nothing from whoever breaks HMAC-SHA256 or the session's cipher.**
- **Who holds a secret with whom can be seen by the recording attacker.** It computes the keys a
  link would have had without a secret and sees that they do not open the frames. Equal sizes do
  not hide this.
- **Against the forging attacker, signed rows prove nothing.** What stands is what each end knows
  in person: the devices it met. Constraints 1, 3 and 4 hold against it. The owner checks behind
  `exclusive` do not.
- **A first round that never confirms leaves a value at each end that only the people can
  clear.** Whoever can alter one share can cause that, each time.
- **A first round over roads is not proof of who is there.** Whoever is on every road can stand in
  the middle, and is then the device that `proven()` speaks of. Whoever is on fewer can void the
  round and no more.
- **Each relay on a road can read that road's share** when it can open what the share travelled
  in, and it learns which two devices made the round.
- **A round does not heal a copied device against an attacker that also breaks the exchanges.**
  The copier holds that device's secrets with its neighbours, so it opens the hops the shares
  arrive by. A round heals against a copier that only holds the one secret.
- **Everything said under a secret before an exclusive round was open to whoever held every road
  of the rounds before it.**
- **Anyone who can drop messages, or send four bad proofs, can make an attempt fail.** They cannot
  move a secret or part two ends.
- **Anyone who can start a handshake in a device's name gets the far end's proof for it and holds
  that secret busy until the attempt is dropped.** The proof tells them nothing (constraint 1).
- **The wire shows when an end fell behind.** The extra frame a responder sends after it moves
  can be seen.
- **A session key covers the wire and nothing else.** What two devices say to each other and
  others then hold, sealed under other keys, is as open as those keys.
- **A device that is taken opens its open sessions**, and the last session if this end had not
  yet stepped past it.
- **A round's confirmation gives no key.** The first session under a first round's value does,
  and it has an exchange in it like any other.

## How to challenge it

1. A session key computed, or told from random, without the secret, by someone who chose `x` and
   the transcript. Or a proof accepted that was not made by the far end for this attempt.
2. Any sequence of opened, lost, replayed, reordered or altered messages after which two ends
   that both follow this page cannot confirm a session with nothing lost. Or two ends that both
   confirmed one attempt and hold different keys.
3. A message from someone without the secret that changes a `Secret`'s state.
4. Two derivations in this file that can be made to give the same output for different purposes.
5. A round after which the two ends hold different secrets for good, a round's value that
   enters a secret at one end while the other can never follow, or a value an end joins that
   someone on fewer than all its roads chose or knows.
6. A report `exclusive` passes in which one device or one owner name is on two roads.
7. An input to `accept`, `finish`, `load`, `RoundJoin::add`, `round_context` or `exclusive` that
   makes the reference panic or loop.
8. A step of `lean/Link.lean`'s model that the reference does not take, or takes differently.
9. A sentence on this page that promises more than the reference and the stated assumptions give.

## Prior art

Nothing here is new. Mixing a preshared key into a key exchange so that the session survives the
fall of the public-key part is RFC 8784 and RFC 9867 for IKEv2, and WireGuard's optional
preshared key. None of those steps the key. Stepping a key forward by a one-way function and
erasing the old value is the forward-secure generator of Bellare and Yee (2003). Sharing a secret
across several paths is Dolev, Dwork, Waarts and Yung (1993). Finding the peer's key by trial and
sending nothing that names it is how a skipped-message window is handled in ratcheting
messengers. Using HMAC with the secret in the message is HKDF-Extract (RFC 5869), and its
analysis is the paper named under DUAL.
