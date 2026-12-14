# CIRISLink version 11: tenth blind read

Two readers, each given `LINK.md`, `cirislink.rs` (version 11, kept as `history/cirislink_v11.rs`),
`lean/Link.lean` and the lock's files (version 13), and nothing else. One read the claims and
derivations. The other read the state machine and the Lean model against the reference. Each
report below is the reader's own text, with the paths of its working directory replaced by the
names of the files kept here. Line numbers refer to version 11.

- Claims and derivations: **BREAK 0, FAULT 0, OVERSTATED 1, GAP 2, DOC 4.** Its implementation of
  every derivation, written from the page alone, matched the reference on 65,075 vectors
  (`reports/link10_claims/`).
- State machine and model: **BREAK 0, FAULT 0, OVERSTATED 1, GAP 1, DOC 4.** No failure in 48,000
  histories of 400 steps, with four planted faults caught. Its tests are
  `reports/link10_machine_tests.rs`.

Both readers found the same first item: version 11 credited the session's exchange transcript
with what the session's keys do. The transcript is made from the wire, and a copier of one
device's secret that reads the wire computes it. It is no break under the page as written,
which said the round's messages travel under the session's keys, but that sentence carries the
claim, and the page credited another.

To run the claims reader's tests: put the first block of `reports/link10_claims/tests.rs` after
line 2317 of `history/cirislink_v11.rs` and the second after its line 2546, as `cirislink.rs`,
beside the lock at version 13 as `cirislock.rs`, and run the filter `blind10`. For the other
reader, append `reports/link10_machine_tests.rs` from its fifth line to
`history/cirislink_v11.rs`. Build with `rustc --edition 2021 -O --test cirislink.rs`. Both pass
on version 11, each showing what it names.

Version 12 answers every item. No derivation and no code outside the tests changed. What it did
with each is at the end.

---

# Part 1. Claims and derivations

COUNTS: break 0, fault 0, overstated 1, gap 2, doc 4

I found no break and no fault. One claim is overstated, and I demonstrated it with a test: the version 11 fix for the ninth read's break does not work the way the page says it does. All the other checks agreed with the page.

What I demonstrated:
- **Python against the reference:** my Python implementation, written only from LINK.md, matches the reference on 65,075 vectors with 0 mismatches. The vectors cover step, kx for both kinds, mid for both kinds, the transcript and prk, mixed, the session key, both proofs, whole sessions and round confirmations through the public calls, contexts built from structured reports, round values, stored states with random flags, `accept` at 10 kinds of far position (own value, steps 1 to 4, mixed values, just outside the window, junk) including the moved value, new proof and round flag, and `finish`. Nothing in the bytes table had to be guessed.
- **Reference suite:** 117 tests pass, 58 of them the link's own.
- **Large runs:** 300,000 staggered histories parted no pair. The reuse driver parted 54 of 20,000, and its first three were seeds 122, 434 and 1140, exactly as the page says.
- **Lean:** `Link.lean` checks with core Lean in about 6 seconds. The 11 theorems the page names rest only on `propext`, `Classical.choice` and `Quot.sound`, and their statements match the sentences that name them. Comparing the model's steps with the reference's calls, I found no step taken differently beyond the omissions the page lists.
- **Table claims:** the five flags, `load`'s refusals, the frozen refusals ("where no other refusal comes first"), `Unsaved` on the four opening calls, and what sets and clears the drop mark all behave as stated.
- **No crossing between derivations:**
  - Each key's messages are distinct: under `v` the messages are 01, 03‖00 and 03‖01; under mid, 04‖… and 05; under prk, 10, 11‖01 and 11‖02.
  - Under `kx` there is only `x`, and under `C` only `joined`.
  - The context and transcript encodings are injective.

---

**C1 OVERSTATED (highest).** LINK.md:199-208, :346 (constraint 9), :5-7, :155-156; cirislink.rs:53-55, :2455-2490.

- **What the page says:** "its transcript is both ends' fresh bytes, then that session's exchange transcript, which names both devices. So the exchange tells each device which device is at the other end, for a round as for a session." Constraint 9 says a copier on every road "cannot part the two ends ... since a round's confirmation runs inside a session whose exchange names both devices", with status ASSUMED (PRF, collisions, related inputs). cirislink.rs:53-55 says everything "rests on HMAC-SHA256 and on nothing else".
- **What is wrong:** a round's proof is `H(H(H(H(kx_round(v), r), 04‖len fi‖fi‖len fr‖fr‖T), 11‖role)`. The enclosing session's `x` is in none of it.
  - `T` is a hash of handshake bytes that crossed the wire plus the two names, so a bounded copier that reads the wire holds `T`.
  - A copier on every road holds `r`.
  - It holds `v` by definition.
  - The only thing it lacks is the clause "Its messages travel under that session's keys", meaning the session's cipher. That cipher is outside this file and outside the four assumptions.
  - LINK.md:155-156 says "A copier holds `v` and so `kx`, and constraint 2 says what it still lacks." For a round there is no `x`, so constraint 2 says nothing about what it lacks.
- **The test that reports the fix is handicapped:** `review9_a_round_confirmed_inside_a_session_parts_nothing` passes only because its copier is handed a transcript different from the one on the wire (cirislink.rs:2475-2476).
- **Demonstrated:** the test below passes. A takes the copier's proof and mixes, and A and B never confirm again in either role order. It is not a break under LINK.md's rules, because the sealing sentence is there.
- **Smallest fix, either:**
  - (a) say in constraint 9's status and conditions, at :199-208 and in "What must be true", that against a copier the round rests on the session cipher's integrity of its frames (and the secrecy of its fresh bytes), not on the transcript; and give the review9 copier the true transcript with the seal modelled; or
  - (b) bind the round to the session's secret, for example by putting a session exporter such as `H(prk_S, 12)`, returned by `finish`, into the round's transcript. Then DUAL and PRF cover it as they do for a session.

```rust
#[test]
fn blind10_a_wire_reading_copier_confirms_a_round_inside_a_session_unless_its_frames_are_sealed() {
    let (mut a, mut b) = proven_pair();
    let t_s: &[u8] = b"hash(A's offer || reply data || name A || name B)";
    let (ka, kb) = run(&mut a, &mut b, false, X, t_s, NONE);
    assert!(matches!(ka, Some(Some(_))) && ka == kb);
    let b_copy = b.save();                                   // the copier's copy of B's secret
    let roads = three_roads(); let joined = [0x77u8; 32];
    let shares = round_split(9, &joined, &[[0x11u8; 32].to_vec(), [0x22u8; 32].to_vec()]).unwrap();
    let mut j = RoundJoin::new(9, 3).unwrap();
    for (i, sh) in shares.iter().enumerate() { j.add(i as u16, sh).unwrap(); }
    j.take_later(&mut a, b"B", b"A", &roads).unwrap(); store(&a);
    let r = round_value(&joined, &round_context(9, true, b"B", b"A", &roads));
    let mut c = Secret::load(&b_copy).unwrap(); c.hold_round(r).unwrap(); store(&c);
    let fi: &[u8] = b"A round fresh, drawn at random..";
    let fr: &[u8] = b"copier's own fresh bytes........";
    let (mut hc, pc) = c.answer_round(fi, fr, t_s).unwrap();   // fi and t_s read off the wire
    let (mut ha, pa) = a.offer_round(fi).unwrap().open_round(fr, t_s).unwrap();
    assert_eq!(ha.accept(&pc), Ok(None));
    assert_eq!(hc.accept(&pa), Ok(None));
    assert_eq!(ha.finish(), Ok(None)); store(&a);
    assert!(!a.holds_round() && !b.holds_round());
    for i in 0..6u8 {
        assert_eq!(run(&mut a, &mut b, false, X, &[b's', i], NONE), (None, None));
        assert_eq!(run(&mut b, &mut a, false, X, &[b'u', i], NONE), (None, None));
    }
}
```

**C2 GAP (high).** cirislink.rs:131-135; LINK.md:346, constraint 9's conditions.
- **What is wrong:** the reference's list of what the caller must do says a round's confirmation "runs inside a session the two devices hold, and the rest of its transcript is that session's exchange transcript". It says nothing about sealing the round's frames. Constraint 9's conditions list only fresh bytes and storage.
- **Consequence:** an implementer who keeps every rule in cirislink.rs, and believes LINK.md's reasoning that the transcript binds, could run the round's frames unsealed on the session's connection. That implementer meets C1's test exactly.
- **Fix:** add "its frames, fresh bytes and proofs travel sealed and authenticated under that session's keys" to the caller list and to constraint 9's conditions.

**C3 DOC (medium).** Stale after version 11: LINK.md:516-519 ("The asker needs no secret."), LINK.md:391-394 (condition 5, first bullet), and the test `review8_fresh_bytes_that_can_be_guessed_part_the_pair` at cirislink.rs:2400-2425, which runs the request outside any session.
- **What is wrong:** under :199-202, a request for a round's confirmation travels under a session's keys, which need both `v` and `x`. An outsider can neither ask in an end's name nor hand that end's later half a proof, so these sentences describe a history the page's own rule now excludes.
- **Argued, not run.** It changes no security claim.
- **Fix:** say the asker must hold a session with the end. Restate the guessable-bytes danger as one for a caller that runs a round's confirmation outside a session.

**C4 GAP (low).** LINK.md:158-159, :236-245, :323, :359-361.
- **What is wrong:** the clear's safety rests on the round's name kept beside every secret a first round made, but the state's check covers only the 70 state bytes. Damage to the name passes every check.
- **Consequence:** the damaged end answers its own round's "frozen" with "dropped", because it holds no secret under that name, and keeps its proven value. The frozen end drops its value, and the two are parted until they meet. That contradicts "is refused when loaded and is a lost state" at :359-361.
- **Argued, not run:** that layer is not in the reference.
- **Fix:** put the name inside the checked record, or require the layer above's record to carry its own check.

**C5 DOC.** LINK.md:160-163 says "An end that looks at a proof tries 20 values". In a round's confirmation, and in a session with no round held, 15 of the 20 are computed and never count (cirislink.rs:691, :698), so 5 are tried. The table row at :171 states it correctly.

**C6 DOC.** The wording of two assumptions does not match how they are used.
- **Related inputs (:117-120):** "independent random values" for D picked one after another is false as written if the same D is picked twice. It should say distinct D.
- **DUAL (:94):** it is stated for keys "the attacker knows", but in constraint 2 `x` is hashed under `kx(step^a(mixed(step^b v, r)))`. A copier on every road of that round chose `r`, so it chose those keys too. The cited dual-PRF notion allows adversary-chosen keys, so the wording should say "chooses, adaptively".

**C7 DOC.** LINK.md:356-357 says "A copier can also run sessions with one end". A copier as defined at :88 holds only the secret, and cannot run a session if the exchange names devices (constraint 3). The sentence should say "a copied device, or a copier that can stand in the exchange".

---

**Independent implementation** (`link_indep.py`, written from LINK.md only):
```python
import hashlib, hmac as _hmac, struct
def H(k, m): assert len(k) == 32; return _hmac.new(k, m, hashlib.sha256).digest()
BE8 = lambda n: struct.pack(">Q", n)
C, S = b"\x06"*32, b"\x08"*32
INITIATOR, RESPONDER = 1, 2
def step(v): return H(v, b"\x01")
def kx(v, kind): return H(v, bytes([3, kind]))
def mid(v, kind, x): return H(kx(v, kind), x)
def transcript(fi, fr, rest): return BE8(len(fi))+fi+BE8(len(fr))+fr+rest
def prk(m, t): return H(m, b"\x04"+t)
def mixed(v, r): return H(mid(v, 1, r), b"\x05")
def session_key(p): return H(p, b"\x10")
def proof(p, role): return H(p, bytes([0x11, role]))
def round_value(j, ctx): return H(H(C, j), b"\x07"+ctx)
def context(name, later, frm, to, roads):      # roads: [(relays[(dev,own)], met[bool], shaped[bool])]
    t = b"ciris-link/round"+BE8(name)+bytes([1 if later else 0])
    for p in (frm, to): t += BE8(len(p))+p
    t += BE8(len(roads))
    for rel, met, sh in roads:
        t += BE8(len(rel)) + b"".join(BE8(d)+BE8(o) for d, o in rel)
        for fl in (met, sh): t += BE8(len(fl)) + bytes(1 if f else 0 for f in fl)
    return t
def state(proven, held, settled, strong, frozen, v, rnd):
    body = bytes([6, proven, held, settled, strong, frozen]) + v + (rnd or b"\0"*32)
    return body + H(S, body)[:8]
def candidates(v, rnd, kind):
    out = [(v, False)]; w = v
    for _ in range(4): w = step(w); out.append((w, False))
    if rnd is not None and kind == 0:
        base = v
        for b in range(5):
            m = mixed(base, rnd)
            for a in range(5-b): out.append((m, True)); m = step(m)
            base = step(base)
    return out
def accept(v, rnd, kind, x, t, role, theirs):
    want = RESPONDER if role == INITIATOR else INITIATOR
    for i, (w, by_round) in enumerate(candidates(v, rnd, kind)):
        if proof(prk(mid(w, kind, x), t), want) == theirs:
            return ("own",) if i == 0 else ("moved", w, proof(prk(mid(w, kind, x), t), role), by_round)
    return None
def finish(w, kind, rnd, x, t):
    return (session_key(prk(mid(w, 0, x), t)), step(w)) if kind == 0 else (None, mixed(w, rnd))
```

The comparison harness reads the dump line by line, recomputes each value with the functions above, and counts mismatches. The dump is the `dump_vectors` test, about 100 lines, appended to my copy of cirislink.rs as `mod dump`. It draws random `v`, `r`, `x`, fresh bytes, transcripts and reports; writes every derivation from both the private functions and the public calls; and for `accept` builds the far proof at the chosen far position and records what the reference returns, including the moved value and new proof, and what `finish` gives. My other additions to the copy are only tests: `blind10_frozen_refusals_and_flags` and `range_staggered`, the parallel driver for the large runs. The given directory is untouched.

The files kept here, in `reports/link10_claims/`: `link_indep.py`, and `tests.rs`, the two blocks the reader added to its copy of the reference. The vectors and run outputs were made once and are not kept.

---

# Part 2. State machine and Lean model

COUNTS: break 0, fault 0, overstated 1, gap 1, doc 4

**Summary.** I found no break and no fault. Under the page's caller rules, nothing I ran parted the two ends, gave one session two keys, or dropped a value the far end had proven. The one finding that matters concerns the version 11 fix. What stops a copier of one device's secret, on every road of a later round, is the session's channel. The exchange transcript in the round's transcript does not stop it, because an on-path copier can compute that transcript from the wire. The rest are documentation items: sentences that version 11 left stale.

**What I ran** (modules `blind10` and `blind10_directed`, kept as `reports/link10_machine_tests.rs`; the given directory is untouched):

- **Baseline.** The reference passes its 117 tests, 58 of them the link's own. `lean/Link.lean` checks clean on Lean 4.14. I reran `LINK_REUSE_SEARCH=20000`: 54 of 20,000 histories are parted, exactly as the page says.
- **Combined driver** (`blind10_combined_machine`), 48,000 histories of 400 steps:
  - **Starts:** traded pairs, first rounds with the same value, and first rounds with different values.
  - **Halves:** they open at different times; every offer, reply and proof stays deliverable; proofs are reflected and junk is injected.
  - **Rounds:** each end takes rounds in order and voids them when allowed; some round values differ between the two ends.
  - **The clear:** "frozen", "kept" and "dropped" can be delivered at any time and repeated. "Kept" is sometimes said at once from a stored proven state while the half stays open.
  - **Storage:** stores are lazy (a moved proof, a key or a clear message is released only after its store). Stops come at any point, including between a change and its store.
  - **Per-step checks:** no two keys for one transcript; no end has dropped while the far end is proven; and, wherever neither end has a half open, the reference's values fit the model's three shapes, with its rules for dropping a round (`drop_is_safe`) and for taking one (`settled_means_followed`). The shapes are checked on the in-memory states and on every combination with what each end has stored.
  - **At the end:** the clear finishes; then a clean session confirms both ends in both role orders; then both ends void, take one new round, confirm it, and confirm another session.
  - **Result:** no failure. The histories included 9,124 round finishes, 59,454 session finishes, 9,696 moves, 7,623 voids and 11,184 "kept" heard.
- **Driver strength.** The driver catches four mutants of the reference:
  - `answer_round` no longer clears the mark;
  - `open_round` no longer clears it (the eighth read's finding, caught in under a minute by the shape check);
  - "kept" is said from an unsaved state;
  - `load` keeps the mark.

**Lean, read.**
- **Definitions match the reference.** `raccept`/`crosses` are the reference's 20-value search; `rsettle` is `finish`; each `Act` step matches its reference call and the flag it clears; `Clear.Step` matches `answer_clear`/`heard_*`.
- **Theorem statements say what the page says they prove.** This covers `async_confirmed_agree` (one session's pair of halves, both confirmed) and `never_proven_later`.
- **The unstated fact holds on the reference.** The page states the fact the transfer rests on (one round per value) as unproved. The shape checks above found no counterexample to it.

---

**O1 — OVERSTATED (highest severity). In a round's confirmation, the session transcript does not stop a copier; only the session's channel does.**

*Where:*
- `LINK.md:199-202`: "…its transcript is both ends' fresh bytes, then that session's exchange transcript, which names both devices. So the exchange tells each device which device is at the other end."
- `LINK.md:346`, constraint 9: the copier "cannot part the two ends … since a round's confirmation runs inside a session whose exchange names both devices". The Status lists PRF, collisions and related inputs only.
- `LINK.md:500-502`: "It parts nothing, since it cannot stand in the exchange…"
- `cirislink.rs:2455-2459`, test comment: "a copier that cannot stand in that exchange gives another transcript".

*What is wrong:* the exchange transcript is, by the page's own definition (`LINK.md:183-187`), a running hash of the handshake's wire data and the two names. An on-path copier can compute it. The copier also knows:
- the stepped value, since `step` is a public function of the value it copied;
- the round's value, since it is on every road.

So nothing in the derivations stops it. What stops it is that the round's frames travel under the session's keys: either authenticated, or with the fresh bytes hidden. That is the cipher's integrity or confidentiality, which is not among constraint 9's stated assumptions.

*Evidence (demonstrated):* in `b10_inside_a_session_only_the_channel_stops_an_on_path_copier` the copier uses session S's transcript `t_s`. A accepts its proof and mixes the round in, and A and B never confirm again (source below). This is not a break of `LINK.md` as written, because `LINK.md:200` does say the messages "travel under that session's keys". It is the load-bearing rule, though, and it is credited to the transcript.

*Fix:*
- Credit the copier case to the channel: a round's offer, reply and proofs are taken only when they arrive authenticated under the key of a session whose exchange authenticated the far device.
- Add the cipher's integrity to constraint 9's assumptions.
- Reword the test comment.

**G1 — GAP. The code's caller list leaves out the channel requirement.**

*Where:* `cirislink.rs:131-135` says only that a round's confirmation "runs inside a session … and the rest of its transcript is that session's exchange transcript".

*What is missing:* it does not say the frames travel under that session's keys. Nor does it say that round frames arriving outside the session's authenticated channel must be ignored. An implementer who follows this list exactly is open to O1's history. Neither page says what the cipher must provide (integrity, or confidentiality of the round's fresh bytes).

*Evidence:* the same test as O1.

*Fix:* add one bullet to the list.

**D1 — DOC. The first bullet of condition 5 describes a history that version 11 rules out.**

*Where:* `LINK.md:391-394`, and its test `review8_fresh_bytes_that_can_be_guessed_part_the_pair` (`cirislink.rs:2399-2425`).

*What is wrong:* the stated mechanism is "an attacker asks for a round's confirmation in one end's name". Under version 11 that needs the attacker inside a session with that end. The test runs the confirmation outside any session, with transcript `b"t"`.

*What still holds:* the conclusion does, by another route.
1. The attacker obtains B's **session** proof for A's guessed next bytes.
2. B mixes a round in, inside session S; A's confirmation is lost.
3. A takes the old session proof in its next session and finishes.
4. That session sets the mark, A voids the round, and the pair is parted.

This needs an exchange in which the initiator adds nothing fresh beyond those bytes (for example, B encapsulating to A's static key).

*Evidence (demonstrated):* `b10_guessable_session_bytes_part_the_pair_with_rounds_inside_a_session` passes.

*Fix:* replace the mechanism and the test, and say the route depends on the exchange. With a fresh initiator key in the exchange, x and the transcript differ and the old proof matches nothing.

**D2 — DOC. "The asker needs no secret" no longer holds.**

*Where:* `LINK.md:516-519`: "Whoever can ask for a round's confirmation holds a round in place … The asker needs no secret."

*What is wrong:* since version 11 the request travels inside a session the end holds with the far device. The asker therefore needs that session, which means the secret and the exchange.

**D3 — DOC. A later round's confirmation can no longer be what proves a first round's value.**

*Where:*
- `LINK.md:175`: "a session or the confirmation of a later round";
- `cirislink.rs:463-466` and `:534`;
- tests `review5_a_first_rounds_value_is_proven_by_a_rounds_confirmation_too` and `one_lost_proof_in_a_first_round_is_repaired_by_the_next_session`.

*What is wrong:* a round's confirmation now runs inside a session both ends have finished, and finishing it already proved the value. So the round route is unreachable under version 11, and those tests exercise histories the rules forbid. It is harmless.

**D4 — DOC (minor). `accept`'s doc omits one case that is not counted.**

*Where:* `cirislink.rs:666-668`.

*What is wrong:* the doc says a refused proof is counted "unless it had refused the same one before". The attempt's own proof is not counted either (`cirislink.rs:677`); the table at `LINK.md:171` says so, the code doc does not.

---

Driver key check (in `blind10`):
```rust
pub fn j_shape(a: &Secret, b: &Secret) -> Result<(), String> {
    let near = |x: &Secret, y: &Secret| x.value == y.value || step(&x.value) == y.value || step(&y.value) == x.value;
    let alone = |m: &Secret, o: &Secret| o.round.map_or(false, |r| mixed(&o.value, &r) == m.value) && m.round.is_none() && !m.settled && !o.round_clear;
    if !(near(a, b) || alone(a, b) || alone(b, a)) { return Err("not J".into()); }
    for (x, y) in [(a, b), (b, a)] {
        if x.round.is_some() && x.round_clear && !near(x, y) { return Err("droppable round the far end mixed".into()); }
        if x.settled && !(near(x, y) || x.round.map_or(false, |r| mixed(&x.value, &r) == y.value)) { return Err("settled, far end not followed".into()); }
    }
    Ok(())
}
```

Helper used by the directed tests (top level of the copied `cirislink.rs`):
```rust
#[cfg(test)]
pub(crate) fn tests_run(i: &mut Secret, r: &mut Secret, round: bool, t: &[u8]) -> (Option<Option<[u8; 32]>>, Option<Option<[u8; 32]>>) {
    const FI: &[u8] = b"initiator fresh."; const FR: &[u8] = b"responder fresh."; let x: &[u8] = &[0x58; 32];
    i.save(); r.save();
    let (mut ar, mut pr) = if round { r.answer_round(FI, FR, t).unwrap() } else { r.answer(FI, FR, x, t).unwrap() };
    let (mut ai, mut pi) = if round { i.offer_round(FI).and_then(|o| o.open_round(FR, t)).unwrap() } else { i.offer(FI).and_then(|o| o.open(FR, x, t)).unwrap() };
    if let Ok(Some(p)) = ai.accept(&pr) { pi = p; }
    let mut again = false;
    if let Ok(Some(p)) = ar.accept(&pi) { pr = p; again = true; }
    if again || !ai.confirmed() { let _ = ai.accept(&pr); }
    let ki = if ai.confirmed() { Some(ai.finish().unwrap()) } else { drop(ai); None };
    let kr = if ar.confirmed() { Some(ar.finish().unwrap()) } else { drop(ar); None };
    i.save(); r.save(); (ki, kr)
}
```

O1/G1 evidence:
```rust
#[test]
fn b10_inside_a_session_only_the_channel_stops_an_on_path_copier() {
    let (mut a, mut b) = (Secret::trade(&[1u8; 32], &[2u8; 32]).unwrap(), Secret::trade(&[2u8; 32], &[1u8; 32]).unwrap());
    st(&a); st(&b);
    let b_copy = b.save();                                   // the copier's copy of B, before S
    let t_s: &[u8] = b"running hash of S's handshake on the wire, with the names A and B";
    let (ka, kb) = super::tests_run(&mut a, &mut b, false, t_s);   // session S, both finish
    assert!(matches!(ka, Some(Some(_))) && ka == kb);
    let mut c = Secret::load(&b_copy).unwrap();
    c.value = step(&c.value);                                // step is public
    assert_eq!(c.value, a.value);
    let r = [0x77u8; 32];                                    // a round "split by B"; the copier is on every road
    a.hold_round(r).unwrap(); st(&a); c.hold_round(r).unwrap(); st(&c);
    let (fa, fc): (&[u8], &[u8]) = (b"A round fresh 01", b"C round fresh 01");
    let (mut hc, pc) = c.answer_round(fa, fc, t_s).unwrap(); // copier uses S's transcript, read off the wire
    let (mut ha, pa) = a.offer_round(fa).unwrap().open_round(fc, t_s).unwrap();
    assert_eq!(ha.accept(&pc), Ok(None));
    assert_eq!(ha.finish(), Ok(None)); st(&a);
    assert_eq!(hc.accept(&pa), Ok(None)); drop(hc);
    for i in 0..6u8 {
        assert_eq!(super::tests_run(&mut a, &mut b, false, &[b's', i]), (None, None));
        assert_eq!(super::tests_run(&mut b, &mut a, false, &[b'u', i]), (None, None));
    }
}
```

D1 evidence:
```rust
#[test]
fn b10_guessable_session_bytes_part_the_pair_with_rounds_inside_a_session() {
    let (mut a, mut b) = (Secret::trade(&[1u8; 32], &[2u8; 32]).unwrap(), Secret::trade(&[2u8; 32], &[1u8; 32]).unwrap());
    st(&a); st(&b);
    let r = [0x66u8; 32]; a.hold_round(r).unwrap(); b.hold_round(r).unwrap(); st(&a); st(&b);
    let (x_s, t_s): (&[u8], &[u8]) = (&[0x51; 32], b"S: names A,B; offer 0001; reply");
    let (ka, kb) = { let o = a.offer(b"A counter 0000001").unwrap();
        let (mut hb, pb) = b.answer(b"A counter 0000001", b"B random fresh 1", x_s, t_s).unwrap();
        let (mut ha, pa) = o.open(b"B random fresh 1", x_s, t_s).unwrap();
        assert_eq!(ha.accept(&pb), Ok(None)); assert_eq!(hb.accept(&pa), Ok(None));
        (ha.finish().unwrap(), hb.finish().unwrap()) };
    assert!(ka.is_some() && ka == kb); st(&a); st(&b);
    // attacker, in A's name, with A's next counter bytes; B's reply encapsulates to A's static key
    let (x_static, t_2): (&[u8], &[u8]) = (&[0x52; 32], b"S2: names A,B; offer 0002; reply ct");
    let p_old = { let (_h, p) = b.answer(b"A counter 0000002", b"B random fresh 2", x_static, t_2).unwrap(); p };
    // inside S: B mixes the round, A's confirmation is lost
    let (mut hb, _pb) = b.answer_round(b"A round fresh 01", b"B round fresh 01", t_s).unwrap();
    let pa = { let (_ha, pa) = a.offer_round(b"A round fresh 01").unwrap().open_round(b"B round fresh 01", t_s).unwrap(); pa };
    assert_eq!(hb.accept(&pa), Ok(None)); assert_eq!(hb.finish(), Ok(None)); st(&b);
    assert_eq!(a.void_round(), Err(Refusal::Pending));
    { let (mut ha, _) = a.offer(b"A counter 0000002").unwrap().open(b"B random fresh 2", x_static, t_2).unwrap();
      assert_eq!(ha.accept(&p_old), Ok(None)); assert!(ha.finish().unwrap().is_some()); }
    st(&a);
    assert_eq!(a.void_round(), Ok(())); st(&a);
    for i in 0..6u8 {
        assert_eq!(super::tests_run(&mut a, &mut b, false, &[b's', i]), (None, None));
        assert_eq!(super::tests_run(&mut b, &mut a, false, &[b'u', i]), (None, None));
    }
}
```
(`st(s)` calls `s.save()` and wipes the bytes it returns.)

**Argued, not demonstrated:** with the round's frames authenticated, or its fresh bytes hidden, under the session's keys, the copier in O1 can neither read nor inject, so the pair is safe. That rests on the cipher, which is outside this file.

The full extended suite in the working copy passes: 120 tests (117 original plus my 3).

---

# What version 12 did

| # | Finding | Version 12 |
|---|---|---|
| C1, O1 | The transcript was credited with keeping a copier out of a round's confirmation | A round's offer, reply and proofs travel sealed and authenticated under the session's keys, and an end takes them only from that session. The page says the transcript alone keeps no copier out, since it is made from the wire, and that against a copier on every road of the round what holds is the integrity of the session's cipher, which is outside the four assumptions. Constraint 9 says so; the reference's head says this one claim rests on more than HMAC-SHA256. `review10_a_copier_that_reads_the_transcript_parts_the_pair_unless_the_session_keys_keep_it_out` keeps the readers' history, and `review9_a_round_confirmed_inside_a_session_parts_nothing` now says what it shows and what it does not. |
| C2, G1 | The caller list left out the channel | The caller list and constraint 9 carry it. |
| C3, D1, D2 | Sentences stale after version 11 | Condition 5's first bullet takes the route the reader ran, through sessions where the exchange adds nothing fresh of the initiator's own (`review10_guessable_session_bytes_part_the_pair_with_rounds_inside_a_session`); the old route stays named for a caller that runs a round's confirmation outside a session. "The asker needs a session with that end." |
| C4 | The round's name had no check | The layer's record of a round's name carries a check of its own, or one check covers the name and the state together. |
| C5 | "Tries 20 values" | Computes 20; in a round's confirmation, and in a session with no round held, the 15 count for nothing, so 5 are tried. |
| C6 | Two assumptions' wording | Related inputs: distinct differences. DUAL: keys the attacker knows or chooses as it goes. |
| C7 | "A copier can also run sessions" | "A copied device, or a copier that can stand in the exchange". |
| D3 | A round's confirmation can no longer prove a first round's value first | Under the caller's rules a first round's value is proven by a session, since a round's confirmation runs inside one; the reference's doc of `from_round` says the same. |
| D4 | `accept`'s doc omitted its own proof sent back | Named. |

Version 12 has not been read. Every read so far was blind and made for this page; none has come
from outside.
