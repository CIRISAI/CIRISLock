# CIRISLink version 8: seventh blind read

Two readers, each given `LINK.md`, `cirislink.rs` (version 8, kept as `history/cirislink_v8.rs`),
`lean/Link.lean` and the lock's files (version 10), and nothing else. One read the claims and
derivations. The other read the state machine and the Lean model against the reference. Each
report below is the reader's own text, with the paths of its working directory replaced by the
names of the files kept here. Line numbers refer to version 8.

- Claims and derivations: **BREAK 0, FAULT 0, OVERSTATED 2, GAP 6, DOC 4.** Its tests are
  `reports/link7_claims_tests.rs` (a dump of values for its implementation, and the history of
  its G1); `reports/link7_claims_impl.py` is every derivation written from the page alone,
  which matched the reference on 12,400 cases.
- State machine and model: **BREAK 0, FAULT 0, OVERSTATED 0, GAP 3, DOC 4.** Its random drivers
  are `reports/link7_machine_driver1.rs` and `reports/link7_machine_driver2.rs`, and its directed
  tests `reports/link7_machine_tests.rs`.

The two readers found the same first gap on their own: the page let a proven end forget the name
of the round that made its secret, and such an end answered a "frozen" with "dropped".

To run the claims reader's tests as it did: put `history/cirislink_v8.rs` with the lines of
`reports/link7_claims_tests.rs` from its fifth on inserted before its last line, in one
directory as `cirislink.rs`, beside `history/cirislock_v10.rs` as `cirislock.rs`. For the other
reader, put a driver beside `history/cirislink_v8.rs` and append to the reference
`#[cfg(test)] #[path = "<the driver's file>"] mod m1;` (any module name). Build either with
`rustc --edition 2021 -O --test cirislink.rs`. The tests pass on version 8, each showing what
it names; the two drivers and the directed tests also pass on version 9.

Version 9 answers every item. What it did with each is at the end.

---

# Part 1. Claims and derivations

COUNTS: break 0, fault 0, overstated 2, gap 6, doc 4

I found no break and no fault. I found no case where the code does something the page does not say. The most serious finding is G1, below. Read by the sentence at LINK.md:198-201 alone, it lets the clear drop a value the far end has proven. I demonstrated that consequence with a test, but class it as a GAP, because LINK.md:155 can be read the other way.

## What I demonstrated

- **Independent implementation.** I wrote every derivation in Python's standard library from LINK.md alone (its derivations table and its bytes table). A dump test added to my copy of cirislink.rs compared it with the reference on 12,400 random cases across two seeds, and every case matched:
  - 3,400 cases of step, kx, mid, prk, mixed, the session key, both proofs and the transcript bytes;
  - 3,400 of the context bytes and the round's value;
  - 3,400 of the 78-byte stored state with its check (`load` accepted every one);
  - 3,400 of `accept` and `finish`: the outcome, the value moved to, the new proof, the flags, the key and the next value.

  The search cases included 10 matches made through a mixed round. They also confirmed the edges: a+b=4 is accepted and a+b=5 refused, and a chain 4 ahead is accepted and 5 ahead refused. The checker catches one flipped hex digit in each of the four kinds. The only thing I had to guess was the session key after a move (G5), and the guess was right.
- **The given suite and Lean.** All 97 tests pass (46 of the link's, 51 of the lock's; 99 with my two added). `lean lean/Link.lean` checks with core Lean: exit 0, no messages, about 5 s.
- **The page's run numbers:**
  - With fresh bytes used twice, 54 of 20,000 histories part. The first three seeds are 122, 434 and 1140, as LINK.md:283 and cirislink.rs:2173-2180 say.
  - The clear test passed with 20,000 histories, and the late-store test with 20,000.
  - The halves test passed with 300,000 histories (28 min 26 s).
- **The Lean theorems.** Every theorem the page names exists, and its statement says what the page's sentence says. That covers `never_parted`, `confirmed_agree`, `stay_near`, `never_parted_with_rounds`, `drop_is_safe`, `settled_means_followed`, `confirmed_agree_with_rounds`, `async_quiet_reach`, `async_quiet_J`, `async_never_parted`, `async_confirmed_agree`, `never_drops_a_proven_value`, `never_proven_after` and `clear_ends`. Two notes:
  - `never_proven_after` is stated for one step, but it follows for every later step from `never_drops_a_proven_value` together with `dropped_stays`.
  - `clear_ends` is an existence statement: a schedule of at most two steps exists.
- **The tables against the code.** I checked the operations table, the five-flag table and the refusal order of `freeze`, the Frozen refusals and `answer_clear`. All match the code.

## What I only argued

I found no crossing between derivations:
- Under v the messages are 01, 03‖00 and 03‖01. Under mid they are 04‖t and 05. Under prk they are 10, 11‖01 and 11‖02.
- Under kx the only message is x, and under C the only message is the joined bytes.
- A round's value made for a later round cannot equal a first round's value, because the 0x00/0x01 byte in the context differs.

The transcript and the context are each injective: every variable part has an 8-byte length before it, except the last one. Here is how each assumption is used:
- PRF carries constraints 1, 3, 4, 6 and the old-secret half of 10.
- DUAL is used at `mid` (constraint 2 and the round's-value half of 10) and at `H(C, j)` (constraints 8 and 10). It needs a hybrid argument where its message is itself an HMAC output (see O2).
- Related inputs is needed only where nobody holds the old secret (a first round) or where a copier altered a share. Otherwise PRF of v is enough.
- Collisions adds nothing that PRF does not already give, but it does no harm.

## Findings, ranked

**G1. GAP (high).** A proven far end cannot recognise the round a "frozen" names. Under one literal reading this breaks the clear's own property.

*Where:* LINK.md:196-201 and 207-212, cirislink.rs:134-140, against LINK.md:155.

*The rules as written:*
- "The layer above keeps durably, beside each secret that is not yet proven, the name and the splitter of the round that made it ... It believes a clear's message ... only for that secret."
- Step 2 asks a far end that may be proven to answer "kept".
- "An end that holds nothing of the round answers 'dropped'."
- Only LINK.md:155, in a parenthesis, says the layer keeps "the round that made a secret" with no condition.

Neither the reference's driver (`hear`, which matches by peer) nor the Lean clear model (one value) ever uses a round's name.

*History.* The bounded attacker only drops messages.
1. A splits first round (7, A) for B.
2. A session runs with B as initiator. B's proof to A is dropped, so B is proven and A is not.
3. B's layer drops the name, as LINK.md:198 allows once the secret is proven.
4. The attacker drops B's later proofs to A until A's timer passes. A freezes and says "frozen (7, A)".
5. B finds no secret recorded for (7, A) and answers "dropped".
6. A believes it and calls `heard_dropped`.

B now holds a proven value and A holds nothing. Under condition 3 B holds no session without that value, so the pair is parted until the two people meet. This contradicts "Why no end drops a value the far end has proven" (LINK.md:225).

*Other readings:*
- If "only for that secret" means a proven B believes no "frozen" at all, A stays frozen for good. It refuses every session and may make no new first round (LINK.md:218-219). That contradicts the way LINK.md:503-505 describes `clear_ends`.
- Matching by peer, as `hear` does, contradicts "only for that secret". It would also make the first device in the rule for simultaneous splits (LINK.md:221-223) answer "frozen (7, B)" by running `answer_clear` on its own unproven (7, A) secret, which drops its own round.

*Evidence:* the test `blind7_a_proven_end_that_no_longer_keeps_the_round_name_answers_dropped`, below, passes.

*Fix:* "Beside every secret a first round made, for as long as it is held, proven or not, the layer keeps the round's name and splitter. A 'frozen' for a round is answered by `answer_clear` on the secret that round made, whatever its state. 'Dropped' is answered only when neither a secret nor a joiner of that round is held." Add a two-round history to the clear test or to the Lean model.

**O1. OVERSTATED (low).** LINK.md:416 says of a secret traded at contact: "nobody else can know it exists." LINK.md:438 says: "The proof tells them nothing." Against these:
- LINK.md:401-403 says the recording attacker sees who holds a secret with whom.
- A proof is made only by an end that holds a `Secret` for the named peer (`answer`, LINK.md:145). The page never has an end without a secret send anything shaped like a proof.

So whoever can start a handshake in A's name learns that B holds a secret for A. *Fix:* "Its making shows nothing; its use shows that it exists." At :438: "The proof says nothing of the secret; that a proof came says one exists."

**O2. OVERSTATED (low).** DUAL is stated for a message "that is uniform" and is said to be "used in two places" (LINK.md:74-79). Constraint 10 (LINK.md:288) uses it at `mid` of kind 01, whose message is a round's value. That value is the HMAC output `H(H(C,j), 07‖ctx)`, not a uniform string, and constraint 10 says "each end's value is then uniform to it." The claim holds only by a hybrid: DUAL on `H(C,j)`, then PRF on the context call, then DUAL on `mid`, with two independent messages where a share was altered. Without that hybrid it claims uniformity, which the page itself rules out at line 6. *Fix:* list the third use, write "indistinguishable from uniform", and state the hybrid in one sentence.

**G2. GAP (low).** A share carries the round's name but not its splitter (LINK.md:270, cirislock.rs:285), and the joiner checks only that name. Version 8 allows each device a round of the same name (LINK.md:196-198, 221-223), so the reference's joiner cannot tell the shares of (7, A) from those of (7, B). The effect is on liveness only: the contexts differ, so nothing confirms. *Fix:* a share names its splitter, or joiners are keyed by name and splitter.

**G3. GAP (low, interoperation).** The bytes of a device's name are not stated:
- In the context, `from` and `to` are byte strings, while relays are 8-byte numbers (LINK.md:266).
- The caller's part of the transcript is "the running hash of the handshake with both devices' names" (LINK.md:159-161), and for a round's confirmation it is "both devices' names" (172-173). No encoding, order or hash is named.

**G4. GAP (low).** `load`'s Malformed shapes are given only as "whose shape no save gives" (LINK.md:155). The code refuses (cirislink.rs:582-588):
- a layout byte other than 6;
- a flag above 1;
- a held round on a state that is not settled;
- frozen together with proven or strong;
- an all-zero value;
- a held flag that disagrees with an all-zero round.

Also unstated on the page: `trade` refuses two equal strings, and `from_round` and `hold_round` refuse an all-zero value (cirislink.rs:420, 433, 496).

**G5. GAP (low).** After a move, the session key and the new proof come from the prk under the value moved to (cirislink.rs:669-674, 691). LINK.md:147-148 says only that the end moves and "gives a new proof". An implementation that kept the opening prk would give the two ends two different keys.

**G6. GAP (lowest).** To answer any "frozen", including a genuine old one that someone replays, a proven or strong end must give up its open half (LINK.md:207; `answer_clear(self)` at cirislink.rs:542). Against the bounded attacker, who can drop messages anyway, this adds nothing. It does let an attacker that can only replay abort every attempt. *Fix:* a proven or stored "kept" is answered without ending the half.

**D1. DOC.** cirislink.rs:93 says "every message begins with a different byte". It is false for 03‖kind and 11‖role. LINK.md:125-126 states it correctly.

**D2. DOC.** cirislink.rs:51-52 says "Two ends whose values differ then never confirm each other's proofs." Ends one step apart do confirm each other. LINK.md:87 states it correctly ("not within each other's search").

**D3. DOC.** LINK.md:424 says "what the line above says". The bullet above (415-421) is about strong and weak secrets; the one meant is at 408-414.

**D4. DOC.** LINK.md:332-333 (and cirislink.rs:110-111) say an initiator "looks only at the proofs that came with the reply". But the proof of a responder that moved comes in a later frame (LINK.md:169-170). Read strictly, the rule contradicts the clean attempt of constraint 5 and Lean's `Clean`. *Fix:* "only at proofs made for the attempt its half was opened on".

## Independent implementation (`indep.py`)

```python
import hashlib, hmac as _hmac, random, sys
def H(k, m): assert len(k) == 32; return _hmac.new(k, m, hashlib.sha256).digest()
def be8(n): return n.to_bytes(8, 'big')
SESSION, ROUNDK = 0, 1; INIT, RESP = 1, 2
C = b'\x06' * 32; S = b'\x08' * 32
def step(v): return H(v, b'\x01')
def kx(v, kind): return H(v, bytes([3, kind]))
def mid(v, kind, x): return H(kx(v, kind), x)
def transcript(fi, fr, rest): return be8(len(fi)) + fi + be8(len(fr)) + fr + rest
def prk(m, t): return H(m, b'\x04' + t)
def mixed(v, r): return H(mid(v, ROUNDK, r), b'\x05')
def session_key(p): return H(p, b'\x10')
def proof(p, role): return H(p, bytes([0x11, role]))
def prk_under(v, kind, x, t): return prk(mid(v, kind, x), t)
def context(rid, later, frm, to, roads):
    t = b'ciris-link/round' + be8(rid) + bytes([1 if later else 0])
    for part in (frm, to): t += be8(len(part)) + part
    t += be8(len(roads))
    for relays, met, shaped in roads:
        t += be8(len(relays))
        for dev, own in relays: t += be8(dev) + be8(own)
        for fl in (met, shaped): t += be8(len(fl)) + bytes(1 if f else 0 for f in fl)
    return t
def round_value(joined, ctx): return H(H(C, joined), b'\x07' + ctx)
def state(proven, held, settled, strong, frozen, value, rnd):
    body = bytes([6, proven, held, settled, strong, frozen]) + value + (rnd if held else bytes(32))
    return body + H(S, body)[:8]
def candidates(v, rnd, session):
    out = [(v, False)]; w = v
    for _ in range(4): w = step(w); out.append((w, False))
    if session and rnd is not None:
        for b in range(5):
            base = v
            for _ in range(b): base = step(base)
            m = mixed(base, rnd)
            for a in range(5 - b): out.append((m, True)); m = step(m)
    return out
def accept_expect(role, kind, v, rnd, x, fi, fr, rest, theirs):
    t = transcript(fi, fr, rest); want = RESP if role == INIT else INIT
    if theirs == proof(prk_under(v, kind, x, t), role): return ('err',)
    for i, (w, by_round) in enumerate(candidates(v, rnd, kind == SESSION)):
        p = prk_under(w, kind, x, t)
        if proof(p, want) == theirs:
            if i == 0: return ('none', w, rnd, True, p)
            return ('some', w, None if by_round else rnd, not by_round, p, proof(p, role))
    return ('err',)
# finish expected: session -> key session_key(p), next step(w), settled 1;
#                  round   -> no key, next mixed(w, rnd), settled 0, no round held
```

The full file, with the case generator and the checker, is `reports/link7_claims_impl.py`. Run `python3 indep.py gen cases.txt`, then `LINK_CASES=$PWD/cases.txt LINK_OUT=$PWD/out.txt ./t2 blind7_dump`, then `python3 indep.py check cases.txt out.txt`.

## Test for G1 (appended inside `mod tests` of my copy)

```rust
struct Layer { s: Option<Secret>, round: Option<(u64, &'static [u8])> }
impl Layer {
    fn after_change(&mut self) { if self.s.as_ref().map_or(false, |s| s.proven()) { self.round = None; } }
    fn hear_frozen(&mut self, r: (u64, &'static [u8])) -> Said {
        if self.round != Some(r) { return Said::Dropped; }
        let s = self.s.take().unwrap();
        match s.answer_clear() { Clear::Kept(k) => { self.s = Some(k); Said::Kept }
            Clear::Unsaved(k) => { store(&k); self.s = Some(k); self.hear_frozen(r) } Clear::Dropped => Said::Dropped }
    }
}
#[test]
fn blind7_a_proven_end_that_no_longer_keeps_the_round_name_answers_dropped() {
    let roads = vec![Road { relays: vec![Relay { device: 1, owner: 10 }], met: vec![true; 2], shaped: vec![true; 2] },
                     Road { relays: vec![Relay { device: 2, owner: 20 }], met: vec![true; 2], shaped: vec![true; 2] }];
    let name: (u64, &'static [u8]) = (7, b"A");
    let v = round_value(&[0x44u8; 32], &round_context(7, false, b"A", b"B", &roads));
    let mut a = Layer { s: Some(Secret::from_round(v).unwrap()), round: Some(name) };
    let mut b = Layer { s: Some(Secret::from_round(v).unwrap()), round: Some(name) };
    let (kb, ka) = run(b.s.as_mut().unwrap(), a.s.as_mut().unwrap(), false, X, b"s1", [false, true, true]);
    assert!(kb.is_some() && ka.is_none());
    b.after_change(); a.after_change();
    assert!(b.s.as_ref().unwrap().proven() && !a.s.as_ref().unwrap().proven() && b.round.is_none());
    a.s.as_mut().unwrap().freeze().unwrap(); store(a.s.as_ref().unwrap());
    assert_eq!(b.hear_frozen(name), Said::Dropped);
    assert!(a.s.take().unwrap().heard_dropped().is_none());
    assert!(b.s.as_ref().unwrap().proven() && a.s.is_none());   // passes: the clear dropped a value B proved
}
```

The dump test (`blind7_dump`, about 60 lines) and this test are `reports/link7_claims_tests.rs`, added to the reader's copy of the reference; the only difference from the given file is the 109 appended lines. The given directory was not modified.

---

# Part 2. State machine and Lean model

COUNTS: break 0, fault 0, overstated 0, gap 3, doc 4

I found no break and no fault in the link's state machine. Nothing I ran parted two ends that keep the rules, left one session with two keys, dropped a value the far end had proven, or left an end stuck. The most important finding is GAP-1: the page lets the layer above stop keeping a round's name once its secret is proven, and read literally that drops a value the far end has proven.

## What I ran
All work was done in a working directory of the reader's own. The given directory was not touched.

- **The reference's own suite:** 97 of 97 pass. `lean/Link.lean` checks cleanly. Every main theorem uses only `propext`, `Classical.choice` and `Quot.sound`, with no `sorry` and no axiom of its own.
- **The page's run counts:**
  - The staggered driver run as 8 parallel ranges over 300,000 histories parted none, as stated.
  - With fresh bytes reused it parted 54 of 20,000, and the first seeds are 122, 434 and 1140, as stated.
- **First driver, `m1.rs`:** halves opened at different times, offers and replies made up by an attacker, junk and reflected proofs, later rounds (some taken with different values at the two ends), the clear, stops, and stores made late where condition 6 allows. It ran 72,000 histories on the reference with no failure. After tuning it also catches version 7's fault ("kept" said from an unsaved proven state).
- **Second driver, `m3.rs`:** whole attempts where any message can be lost, halves given up and stops at any point, a moved state stored late, a finished session stored before its key is used, proofs replayed from earlier attempts, rounds held, confirmed, mixed and voided, and the clear with every message ever sent deliverable any number of times. It ran 96,000 histories on the reference with no failure. After each step it checks three things: no end has dropped while the far end holds the value proven; no two keys exist for one transcript; and at the end, after the clear, a clean session confirms in both role orders, or both ends have dropped.
- **Mutants**, to show the drivers have teeth. Each is caught by a driver or by load's shape check:
  - "kept" said without saving
  - `void_round` ignoring the round-clear mark
  - `answer_round` or `open_round` not resetting the mark
  - `load` restoring the mark
  - `freeze` allowed when proven
  - `hold_round` ignoring the settled flag

  The mutant where `answer_round` does not reset the mark is caught in the reference's own suite only by the random clear test.

## Reading of `lean/Link.lean`
I read the definitions against the reference:
- **`accept` and `raccept`:** the same 4 values ahead, and the same crossing window of before + after ≤ 4, only in a session and only while a round is held.
- **The settle step:** the round-clear mark becomes "a round is held", and settled is set.
- **The flags at a cross:** cleared as the reference clears them.
- **The asynchronous `Act` steps:** an offer makes no proof; the clear mark is reset on answering or completing a round; one half at a time; and a proof fits only its own pair, kind and the other role.

These match the reference. The theorem statements say what LINK.md says they prove:
- `async_confirmed_agree` covers only two halves that are open and confirmed at once, and the page says so.
- `async_never_parted` gives the synchronous `Clean` for a quiet pair, not a run through the `Act` steps. That is equivalent here, since the same functions are applied.

The Clear model's `take` (an end becomes proven only while not frozen and not dropped) matches the reference: proven is set only by `finish`, an attempt needs an end that is not frozen, and the borrow forbids `freeze` while an attempt is open. I found nothing assumed that the page does not state.

## Findings, by severity

**GAP-1 — a round's name kept only while the secret is unproven.**
- **Where:** LINK.md:198-201, 210-212, 221-223; cirislink.rs:136-140.
- **What the page says:** the layer above keeps "beside each secret that is not yet proven, the name and the splitter of the round that made it", and believes a message "only for that secret". It also says "An end that holds nothing of the round answers 'dropped'". Nothing says what an end whose secret is proven does with a "frozen" that names a round it no longer records.
- **What goes wrong:** the main case of the clear is exactly that: Y finished, Y's proof to X was lost, and X's timer fires. A layer that keeps only what is written cannot tie the round to its secret, answers "dropped", and X drops a value Y holds proven.
- **Why answering by peer is not enough:** the rule for two first rounds split at once (LINK.md:221-223) needs the name. The device that sorts first must answer "dropped" to the other device's round and "kept" to its own, so keying the answer on the peer alone fails there.
- **Evidence:** demonstrated with a caller model on the reference API (`m2.rs`, passes).
- **Smallest fix:** keep the name and splitter for as long as the secret is held. A "frozen" naming the round of a proven or strong secret is answered with `answer_clear`, never with "dropped".

```rust
fn layer_answer(name_kept: Option<u64>, frozen_names: u64, s: Secret) -> (&'static str, Option<Secret>) {
    if name_kept != Some(frozen_names) { return ("dropped", Some(s)); } // "holds nothing of the round"
    match s.answer_clear() { Clear::Kept(k) => ("kept", Some(k)), Clear::Unsaved(k) => ("unsaved", Some(k)), Clear::Dropped => ("dropped", None) }
}
#[test]
fn gap_a_layer_that_keeps_the_round_name_only_while_unproven_drops_a_proven_value() {
    let v = round_value(&[0x33; 32], b"ctx");
    let (mut x, mut y) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
    let _ = x.save(); let _ = y.save();
    let (x_name, mut y_name) = (Some(7u64), Some(7u64));
    {   let (mut ay, _lost) = y.answer(FI, FR, X, b"s1").unwrap();
        let (_ax, px) = x.offer(FI).and_then(|o| o.open(FR, X, b"s1")).unwrap();
        assert_eq!(ay.accept(&px), Ok(None));
        assert!(ay.finish().unwrap().is_some()); }
    let _ = y.save();
    assert!(y.proven() && !x.proven());
    y_name = if y.proven() { None } else { y_name };   // kept only "beside each secret that is not yet proven"
    x.freeze().unwrap(); let _ = x.save();
    let (said, y_left) = layer_answer(y_name, 7, y);
    assert_eq!(said, "dropped");
    assert!(x_name == Some(7));
    assert!(x.heard_dropped().is_none());              // x drops
    assert!(y_left.unwrap().proven());                 // y still holds it, proven
}
```

**GAP-2 — the freeze timer is not restarted at thaw.**
- **Where:** LINK.md:217-218 against LINK.md:213-214.
- **What the page says:** "An end freezes when a time the caller sets has passed with no attempt under the value confirmed." It also says "On 'kept' it thaws, and the next session repairs the pair."
- **What goes wrong:** after a thaw the time has still passed and nothing has confirmed. A literal implementation freezes again before any session, and loops freeze, "kept", thaw without ever repairing the pair. This is argued, not run, and it costs liveness only.
- **Smallest fix:** say the time is measured from the later of the value's making and the last thaw.

**GAP-3 — only one of the ends that drop is told never to rejoin the round.**
- **Where:** LINK.md:210-212; cirislink.rs:138-140.
- **What the page says:** "never joins that round afterward" is said only of the end that held nothing. It is not said of an end that answered "dropped" while holding the value, nor of a frozen end that dropped on `heard_dropped`.
- **What goes wrong:** a replay of the round's shares lets such an end join again. It then holds a stale value, which needs another clear and, meanwhile, blocks any new first round with that peer. This is argued; it loses no safety, but an attacker who can replay can repeat it.
- **Smallest fix:** every end that drops a round's value records the round and never joins it again.

**DOC-1 — wrong test count in README.md:86.** It says "44 tests"; `cirislock.rs` has 51. The 46 + 51 = 97 in LINK.md:44 is right.

**DOC-2 — stale COLLISIONS comment at cirislink.rs:51-52.** "Two ends whose values differ then never confirm each other's proofs" is false: ends one step apart confirm by the search. LINK.md:86-88 has the corrected wording ("not within each other's search").

**DOC-3 — stale tag comment at cirislink.rs:93.** "Under `v`, `mid` and `prk` every message begins with a different byte" is false: `03||kind` and `11||role` each share a first byte. LINK.md:125-127 says it correctly.

**DOC-4 — wording of `clear_ends`.**
- **Where:** LINK.md:503-505 and Link.lean:45-46.
- **The difference:** they say a frozen end "is thawed or dropped after at most two steps". `clear_ends` (Link.lean:2121) proves only that such a two-step continuation exists; its own docstring says "can always end". In the reference the answer may also need a store first (`Unsaved`).
- **Smallest fix:** "can be thawed or dropped within two steps".

## Demonstrated and argued
- **Demonstrated by running:** GAP-1 (the `m2.rs` test), DOC-1 (test listing), the page's run counts, the clean driver runs, and the mutant catches.
- **Argued from the text and the code:** GAP-2, GAP-3, DOC-2, DOC-3 and DOC-4. Also argued, and backing the clean result: no two keys can come from one transcript (including through the crossing search); `round_clear` is never true while frozen; and every flag combination `load` accepts is one some `save` can give.

The files kept here: `m1.rs` is `reports/link7_machine_driver1.rs`, `m2.rs` is `reports/link7_machine_tests.rs`, and `m3.rs` is `reports/link7_machine_driver2.rs`. The mutants and the 300,000-history range run were run once and are not kept.

---

# What version 9 did

Claims and derivations:

| # | Finding | Version 9 |
|---|---|---|
| G1 | A proven far end cannot recognise the round a "frozen" names | The layer above keeps durably, beside every secret a first round made and for as long as it holds it, proven or not, that round's name. A "frozen" is answered by `answer_clear` on the secret that round made, whatever its state; "dropped" is said only by an end that holds neither a secret nor a joiner of that round. `review7_a_proven_end_keeps_its_rounds_name_and_answers_kept`, and the simultaneous splits as a history of two rounds, `review7_two_first_rounds_split_at_once_end_in_the_one_whose_splitter_sorts_first`. |
| O1 | "Nobody else can know it exists"; "the proof tells them nothing" | "Its making shows nothing, though its use shows that it exists"; "the proof says nothing of the secret; that a proof came says that one exists". |
| O2 | DUAL said to be used in two places | Three: the third is `mid` over a round's value, and the page states the hybrid it rests on (DUAL on `H(C, joined)`, PRF on the call with the context, DUAL on `mid`). Constraint 10 says the value cannot be told from uniform, not that it is uniform. |
| G2 | A share names its round but not its splitter | A round's name ends in its splitter's bit: 0 when the device whose name sorts first, byte by byte, split it, 1 otherwise. `RoundJoin` refuses any other, so no two rounds of a pair share a name. `review7_a_rounds_name_ends_in_its_splitters_bit`. |
| G3 | The bytes of a device's name | A device's name, in the transcript and in a round's context, is the bytes the layer above knows the device by, the same at both ends; the caller's part of the transcript is the caller's to encode, and both ends give the same bytes. |
| G4 | `load`'s refused shapes; refusals of `trade`, `from_round`, `hold_round` | The shapes `load` refuses as `Malformed` are listed; `trade` refuses two equal strings; `from_round` and `hold_round` refuse a value of all zeros. |
| G5 | The key and proof after a move | From a move on, the attempt's proof and its session key are made under the value it moved to. |
| G6 | A proven end gives up its half to answer any "frozen" | An end whose stored state is proven, or was traded at contact, may say "kept" at once, keeping its half: that state survives any stop. |
| D1 | "Every message begins with a different byte" in the reference | Two that share a first byte differ in the next. |
| D2 | "Two ends whose values differ never confirm" in the reference | "values not within each other's search". |
| D3 | "What the line above says" | "What the line on a first round that never confirms says". |
| D4 | "Only the proofs that came with the reply" | "Only proofs made for the attempt its half was opened on: the reply's, and a moved responder's next frame". |

State machine and model:

| # | Finding | Version 9 |
|---|---|---|
| GAP-1 | A round's name kept only while the secret is unproven | As G1 of the other part. |
| GAP-2 | The freeze timer is not restarted at a thaw | The time is measured from the later of the value's making and the end's last thaw. |
| GAP-3 | Only the end that held nothing is told never to rejoin | Every end that drops a round's value or answers "dropped" records the round's name and never joins that round again. |
| DOC-1 | The lock's page said 44 tests | 53 (the lock's tenth review added two). |
| DOC-2, DOC-3 | Stale comments in the reference | As D2 and D1 of the other part. |
| DOC-4 | `clear_ends` worded as "is thawed or dropped after at most two steps" | "Can be thawed or dropped within two steps: such a schedule exists", on the page and in the Lean file; the page also says `never_proven_after` is stated for one step and holds after it with `dropped_stays`. |

Version 9 has not been read. Every read so far was blind and made for this page; none has come
from outside.
