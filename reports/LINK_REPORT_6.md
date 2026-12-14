# CIRISLink version 7: sixth blind read

Two readers, each given `LINK.md`, `cirislink.rs` (version 7, kept as `history/cirislink_v7.rs`),
`lean/Link.lean` and the lock's files (version 9), and nothing else. One read the claims and
derivations. The other read the state machine and the Lean model against the reference. Each
report below is the reader's own text, with the paths of its working directory replaced by the
names of the files kept here. Line numbers refer to version 7.

- Claims and derivations: **BREAK 1, FAULT 0, OVERSTATED 4, GAP 5, DOC 5.** Its tests are
  `reports/link6_claims_tests.rs`; `reports/link6_claims_impl.py` is every derivation written
  from the page alone, and `reports/link6_claims_check.py` compares it with values the
  reference writes out (0 of 15,000 differ).
- State machine and model: **BREAK 0, FAULT 0, OVERSTATED 4, GAP 2, DOC 3.** Its random driver
  is `reports/link6_machine_driver.rs`, its test of a round's name used twice
  `reports/link6_machine_names.rs`, and the lines it appended to the reference to build them
  `reports/link6_machine_shim.rs`.

To run the claims reader's tests as it did: put `history/cirislink_v7.rs`, its last line (the
`}` that closes `mod tests`) replaced by `reports/link6_claims_tests.rs` from its fifth line on,
in one directory as `cirislink.rs`, beside `history/cirislock_v9.rs` as `cirislock.rs`. For the
other reader, append `reports/link6_machine_shim.rs` from its second line on to
`history/cirislink_v7.rs`, and put the driver and the names test beside it. Build either with
`rustc --edition 2021 -O --test cirislink.rs`. The tests pass on version 7: each passing test
shows the weakness it names.

Version 8 answers every item. What it did with each is at the end.

---

# Part 1. Claims and derivations

COUNTS: break 1, fault 0, overstated 4, gap 5, doc 5

**Blind review of the link part (CIRISLink v7): claims and derivations**

All work was done in a working directory of the reader's own. The given files were not touched, and nothing used the network.

What I ran:
- **My implementation against the reference.** I wrote every derivation in Python from LINK.md alone. Compared on 600 random cases per kind, it disagrees with the reference nowhere: 0 mismatches over 15,000 checks.
- **The reference.** All 86 tests pass (44 lock, 42 link).
- **Lean.** `lean/Link.lean` checks with core Lean in 5.5 s, with no `sorry`.
- **Two counts on the page are reproduced:**
  - the fresh-bytes-reuse search parts exactly 54 of 20,000 histories;
  - `LINK_HISTORIES=300000` runs all 300,000 staggered histories with none parted (1,623 s).

---

### B1. BREAK. A "kept" said from a proven state that is not yet stored, then a late "frozen", makes an end drop a value the far end has proven

**Where**
- LINK.md:195-197, clear step 2: the far end "keeps the value and says 'kept'". No store is asked for, while "frozen" and "dropped" each have one.
- LINK.md:210-211: "A late or repeated message changes nothing: 'kept' comes only from a proven end, which stays proven".
- LINK.md:328-331, condition 6: the rule for `finish` is to store "before the key is used".
- LINK.md:256: "one that stops between `finish` and its save is one that did not finish."
- LINK.md:482 and Link.lean:2020-2022: the clear model's storage assumptions name only "frozen" and "dropped".
- cirislink.rs:524-526: `answer_clear` has no `saved` check. `offer` and `answer` do have one (cirislink.rs:437, :458).
- cirislink.rs:134-135: the code's own storage rule for the clear covers only "frozen" and "dropped".

**What is wrong**
"Proven" lasts only once it is stored. The rules let an end say "kept" in the window between `finish` and its store, a window the page calls harmless.

**The history** (bounded attacker, or just a delayed copy of "frozen", which the frozen end keeps re-sending)
1. `x` and `y` both hold one first-round value.
2. Session 1: `y` takes `x`'s proof and finishes, so `y` is proven in memory but not stored. `y`'s proof is lost, so `x` is not proven.
3. `x` freezes, stores, and says "frozen".
4. `y` hears it and answers "kept" (`answer_clear` gives `Kept`).
5. `y` stops before storing and loads its newest stored state, which is not proven.
6. `x` hears "kept" and thaws.
7. Session 2: `x` takes `y`'s proof and finishes, so `x` is proven. `y` is not.
8. The earlier "frozen" reaches `y` again. `y` is not proven, so it drops.

Result: `x` is proven and `y` holds nothing. Under constraint 3 `x` holds no session without the secret, so the two are parted until they meet.

**Evidence (demonstrated)**
- A hand-built test, below, passes on the reference.
- A random driver searched 20,000 histories. It is the reference's own clear driver, with one change: the caller may delay storing after `finish`, which condition 6 allows because no key is ever used. 4 histories break (seeds 2504, 17100, 18668, 19373).
- With the one rule "store before 'kept'" added, all 20,000 histories pass (0 break).
- The reference's own `cleared_history` stores in the same step as `finish` (cirislink.rs:1123-1126), so it never runs this window.

**On the reading**
If the general sentence of condition 6 ("before anything made under the new state is sent") is read to cover "kept", this is instead a FAULT in the reference and the page's lists. I classed it as a break because the specific lists are the operational rules, and LINK.md:256 explicitly calls a stop between `finish` and its save a harmless history.

**Smallest fix**
- `answer_clear` refuses (`Unsaved`) when `!saved.get()`: "kept" leaves only once the proven state is stored.
- Add that to clear step 2, to condition 6's list, and to the clear model's storage assumption.

### O1. OVERSTATED. Constraint 4 and the forging-attacker line ignore the clear

**Where**
- LINK.md:255: "Nothing moves a secret but a proof that matched."
- LINK.md:373: "Constraints 1, 3 and 4 hold against it [the forging attacker]."
- LINK.md:430: challenge 3 is "a message from someone without the secret that changes a Secret's value".

**What is wrong**
Since v7, `answer_clear`, `heard_dropped` and `heard_kept` drop or thaw a secret on a message signed by a device key, not on a proof under the secret. The page's own LINK.md:218-221 says the forging attacker can do this.

**Evidence**
- The quotes above, and cirislink.rs:524-535.
- Test `blind6_a_reflected_frozen…` shows that a "frozen" the reference cannot check drops a secret.

**Fix**
- Constraint 4 becomes "…but a proof that matched, or a message of the clear, which is only as good as its signature".
- Drop "4" from line 373.
- Except the clear in challenge 3.

### O2. OVERSTATED (low). Constraint 5 is stated as if the clear did not exist

**Where:** LINK.md:256: "Lost messages never part two ends for good. After any losses … one attempt with nothing lost gives both ends one key and one value."

**What is wrong**
The page lets any unproven end freeze. After every proof is lost, a value both ends hold is dropped at both, and no attempt is possible afterwards. No Lean model has sessions and the clear together.

**Evidence (demonstrated)**
The reference's own test: `LINK_CLEAR_HISTORIES=2000` prints "one value: dropped in 956 of 2000".

**Fix:** qualify the constraint as "for a value that has not been cleared".

### O3. OVERSTATED (low). The async "one key" theorem never covers the wire's order

**Where**
- LINK.md:256 puts "Two ends that both confirmed hold one key" under PROVED for halves that open at different times, citing `async_confirmed_agree`.
- Link.lean:1934-1936: that theorem needs both halves open and confirmed at the same moment.

**What is wrong**
In the wire order (LINK.md:159-162) the initiator finishes as soon as it confirms, before the responder looks at its proof. So the theorem's hypothesis is never met in an honest run.

**Argued, not a break**
The invariant `ARun` keeps the leaving end's final state inside its synchronous run (Link.lean:1143-1153). So `confirmed_agree_with_rounds` would give the property. Separately, the staggered test checks one key per transcript (cirislink.rs:1968-1971).

**Fix:** state and prove the variant in which one half has already finished.

### O4. OVERSTATED (low). "Stop and reload at any point"

**Where:** LINK.md:256: "callers that give up, stop and reload at any point".

**What is wrong**
Both drivers store in the same step as each change (cirislink.rs:1123-1126, 1137, 1964-1967, 1987). A stop therefore never falls between a change and its store, which is the window LINK.md:256 calls harmless and where B1 lives.

**Fix:** let the drivers defer the store, as my driver does.

### G1. GAP (medium). What binds a clear message to its sender and its round is not written

**Where**
- LINK.md:188-189 and :242: a message is "signed by its sender … the round's name and the two devices".
- LINK.md:481: "a name never used twice".

**What is missing**
- That the receiver refuses a message whose signer is not the far device.
- Which of the two named devices sent it, and which one split the round.
- How two devices that may each split a first round keep names unique. The lock part does this with a role bit (README.md:188-195); the link part does not.

**Consequence**
A reflected "frozen" drops a frozen end whose far end is proven (demonstrated on the reference, test below). A replayed "frozen" from an earlier, cleared round that reused the name does the same (argued).

**Fix**
Messages carry the sender and the splitter in order, the receiver checks the signer is the far device, and names carry the splitter's role.

### G2. GAP (medium). The clear needs durable state that the 78 bytes do not hold

**Where**
- LINK.md:148 calls the 78 bytes "the whole durable state".
- LINK.md:192-193: a frozen end "says it again until it hears an answer".
- LINK.md:197-199: an end that answered "dropped" "never joins that round afterward".
- cirislink.rs:131: an end believes a message "only for the secret that round made".

**What is missing**
The layout (LINK.md:240) holds no round name. So after a stop, an end cannot re-send "frozen", cannot match a message to its secret, and cannot remember which rounds it refused. (Argued.)

**Fix:** store the first round's name, and the names of rounds this end answered "dropped" for, or say that the layer above stores them.

### G3. GAP (low). Byte order of the transcript's lengths is not stated

**Where:** LINK.md:238 gives "8 bytes"; LINK.md:245 says big-endian only for "every multi-byte number in a context".

**Evidence (demonstrated):** with big-endian lengths, 600 of 600 proofs match the reference; with little-endian, 0 of 600.

**Fix:** "Every multi-byte number in a context or a transcript is big-endian."

### G4. GAP (low). Which values `accept` tries in a round's confirmation

**Where:** LINK.md:140 says mixed values are tried whenever a round is held. The code tries them only in a session (cirislink.rs:631; LINK.md:121 only hints at it).

**Evidence:** I found no reachable history where the two readings differ (0 of 600 round confirmations).

**Fix:** add "in a session" to LINK.md:140.

### G5. GAP (low). Two rules of the clear are stated only in passing

- No rule says when an unproven end should freeze (LINK.md:191).
- "can make no new first round" until cleared (LINK.md:379) is in no condition, and nothing in the reference or the stored state enforces it.

### Doc errors

- **D1.** LINK.md:119: "Under v, mid and prk every message begins with a different byte." Both kx messages begin with 03, and both proofs begin with 11; they differ in the second byte. Nothing collides.
- **D2.** LINK.md:81-82: "Two ends whose values differ then never confirm each other's own proofs" is false inside the search window: an end that is behind confirms by moving. It should say values outside each other's search.
- **D3.** LINK.md:40-41: "halves opened at different times reach no pair of ends the simpler model does not" leaves out "whenever neither end has a half open" (`async_quiet_reach`, Link.lean:1899-1900). LINK.md:179 states it correctly.
- **D4.**
  - Condition 6's list of moments to store (LINK.md:329-331) omits `freeze` and `heard_kept`, which the code's list includes (cirislink.rs:117-118).
  - The "(Frozen)" refusal in LINK.md:145 is not what comes back when an earlier check applies: a frozen secret that holds a round gets `RoundHeld` from `hold_round`, and one with no round gets `NoRound` from `offer_round` (cirislink.rs:441-446, 480-484).
- **D5.**
  - "one file, the standard library only, 42 tests" (LINK.md:37-38): the reference pulls in cirislock.rs (cirislink.rs:146-148), and its test binary runs 86 tests.
  - The description of `exclusive` (LINK.md:147) omits that each road's met and shaped lists must have one more entry than its relays (cirislink.rs:794).

---

### Checked and found sound

- **Derivations.** No crossing found. Every key is used only for messages derived for it. `x` and the joined bytes stand alone in their calls. The transcript and context encodings are injective.
- **Assumptions.**
  - PRF covers constraints 1, 3, 6 and 10.
  - DUAL covers constraint 2 and the first call of a round's value, and constraint 10 through the `mid` call.
  - Related inputs covers the case of a share altered on its road.
  - Collisions is sufficient, because a reduction can simulate both ends. None of the four is used for more than it states.
- **Stored state.** Every shape `load` accepts is one some `save` reaches. The flag table matches the code.
- **Rounds.** The round and drop rules match the Lean steps `raccept`, `rsettle` and `Act`. The reference takes no step the models lack, beyond what the page lists.
- **Clear.** It is correct between two ends whose messages are authentic and whose "kept" is durable.
- **Page claims I reproduced (both tests below):**
  - guessable fresh bytes part the pair (condition 5, first bullet);
  - 54 of 20,000 histories part under fresh-bytes reuse.

---

### The independent implementation (link_py.py, written from LINK.md alone)

```python
import hashlib, hmac as _hmac
def H(k, m): assert len(k) == 32; return _hmac.new(k, m, hashlib.sha256).digest()
KIND_SESSION, KIND_ROUND, ROLE_INIT, ROLE_RESP, SEARCH = 0, 1, 1, 2, 4
C, S = bytes([6]) * 32, bytes([8]) * 32
def step(v): return H(v, b'\x01')
def kx(v, kind): return H(v, bytes([3, kind]))
def mid(v, kind, x): return H(kx(v, kind), x)
def transcript(fi, fr, rest, order="big"):   # GUESS: order not given (G3)
    return len(fi).to_bytes(8, order) + fi + len(fr).to_bytes(8, order) + fr + rest
def prk(m, t): return H(m, b'\x04' + t)
def mixed(v, r): return H(mid(v, KIND_ROUND, r), b'\x05')
def session_key(p): return H(p, b'\x10')
def proof(p, role): return H(p, bytes([0x11, role]))
def prk_under(v, kind, x, t): return prk(mid(v, kind, x), t)
def round_value(joined, ctx): return H(H(C, joined), b'\x07' + ctx)
def u64(n): return n.to_bytes(8, "big")
def round_context(rid, later, frm, to, roads):        # roads: [(relays[(dev,own)], met, shaped)]
    t = b"ciris-link/round" + u64(rid) + bytes([1 if later else 0])
    t += u64(len(frm)) + frm + u64(len(to)) + to + u64(len(roads))
    for relays, met, shaped in roads:
        t += u64(len(relays)) + b"".join(u64(d) + u64(o) for d, o in relays)
        t += u64(len(met)) + bytes(1 if f else 0 for f in met)
        t += u64(len(shaped)) + bytes(1 if f else 0 for f in shaped)
    return t
def state(proven, held, settled, strong, frozen, value, rnd):
    body = bytes([6, proven, held, settled, strong, frozen]) + value + (rnd if held else bytes(32))
    return body + H(S, body)[:8]
def candidates(v, rnd, kind):          # GUESS: mixed values only in a session (G4)
    out = [("own", v)]; w = v
    for _ in range(SEARCH): w = step(w); out.append(("step", w))
    if rnd is not None and kind == KIND_SESSION:
        base = v
        for b in range(SEARCH + 1):
            m = mixed(base, rnd)
            for a in range(SEARCH + 1 - b): out.append(("mixed", m)); m = step(m)
            base = step(base)
    return out
def accept(v, rnd, kind, x, t, my_role, theirs):
    want = ROLE_RESP if my_role == ROLE_INIT else ROLE_INIT
    for how, c in candidates(v, rnd, kind):
        p = prk_under(c, kind, x, t)
        if proof(p, want) == theirs:
            return (how, c, None if how == "own" else proof(p, my_role))
    return None
def finish(v, rnd, kind, x, t):
    return (None, mixed(v, rnd)) if kind == KIND_ROUND else (session_key(prk_under(v, kind, x, t)), step(v))
```

**Comparison results** (vectors from a dump test added to my copy of cirislink.rs; it goes through the public API: `trade`, `from_round`, `answer`/`offer`/`open`, `accept`, `finish`, `answer_round`/`open_round`, `round_split`, `RoundJoin`, `take_first`/`take_later`, `save`):
- **Each derivation on its own:** step, kx (both kinds), mid (both kinds), prk, mixed, session key, both proofs.
- **Accept outcomes:**

| case | count | outcome |
|---|---|---|
| own value | 75 | confirmed in place |
| ahead by 1 to 4 steps | 106 | moved |
| ahead by 5 steps | 34 | refused |
| mixed, a+b ≤ 4 | 170 | moved |
| mixed, out of range | 215 | refused |

  For each case: the new proof, the key, the next value and the 78 stored bytes.
- **Rounds:** round confirmations, round contexts, round values, and the joined value through the joiner.
- **Stored states:** 1,200 layouts.

Mismatches: 0.

### Tests that demonstrate B1 (added to my copy; all pass)

```rust
// in a new module `blind6_claims` with `use super::*;`, FI/FR/X/bytes/store as in the reference's tests
#[test]
fn blind6_kept_from_an_unstored_proven_state_lets_a_late_frozen_drop_a_value_the_far_end_proved() {
    let v = round_value(&bytes(40), b"ctx");
    let (mut x, mut y) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
    store(&x);
    let y_stored = y.save();
    {   // session 1: y's proof lost; y takes x's proof and finishes (key not used)
        let (mut ay, _lost) = y.answer(FI, FR, X, b"s1").unwrap();
        let (_ax, px) = x.offer(FI).and_then(|o| o.open(FR, X, b"s1")).unwrap();
        assert_eq!(ay.accept(&px), Ok(None));
        assert!(ay.finish().unwrap().is_some());
    }
    assert!(y.proven() && !x.proven() && !y.saved.get());
    x.freeze().unwrap(); store(&x);                       // "frozen" leaves after the store
    let y_mem = match y.answer_clear() { Clear::Kept(s) => s, Clear::Dropped => panic!() }; // "kept"
    drop(y_mem);                                          // y stops before storing
    let mut y = Secret::load(&y_stored).unwrap();         // its newest stored state
    assert!(!y.proven());
    x.heard_kept(); store(&x); store(&y);
    {   // session 2: x takes y's proof and finishes; x's proof to y lost
        let (_ay, py) = y.answer(b"x fresh, sess. 2", b"y fresh, sess. 2", X, b"s2").unwrap();
        let (mut ax, _lost) = x.offer(b"x fresh, sess. 2").and_then(|o| o.open(b"y fresh, sess. 2", X, b"s2")).unwrap();
        assert_eq!(ax.accept(&py), Ok(None));
        assert!(ax.finish().unwrap().is_some());
    }
    store(&x);
    assert!(x.proven() && !y.proven());
    assert!(matches!(y.answer_clear(), Clear::Dropped));   // the late "frozen": y drops
    assert!(x.heard_dropped().unwrap().proven());          // x proven, keeps it
}

#[test]
fn blind6_a_reflected_frozen_drops_a_frozen_end_whose_far_end_is_proven() {   // G1
    let v = round_value(&bytes(40), b"ctx");
    let (mut x, mut y) = (Secret::from_round(v).unwrap(), Secret::from_round(v).unwrap());
    store(&x); store(&y);
    { let (mut ay, _l) = y.answer(FI, FR, X, b"s1").unwrap();
      let (_ax, px) = x.offer(FI).and_then(|o| o.open(FR, X, b"s1")).unwrap();
      assert_eq!(ay.accept(&px), Ok(None)); ay.finish().unwrap(); }
    store(&y); x.freeze().unwrap(); store(&x);
    assert!(matches!(x.answer_clear(), Clear::Dropped));
    assert!(y.proven());
}
```

The random driver is inserted in `mod tests`, so it reuses `hear`, `Clearing`, `Said` and `run_unstored`:

```rust
fn blind6_lazy_history(seed: u64, steps: usize, kept_stored: bool) -> bool {
    let mut state = seed.wrapping_mul(0x9e3779b97f4a7c15) ^ 0x0b11d6;
    let mut next = move |n: u64| -> u64 { state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (state >> 33) % n };
    let v = round_value(&bytes(60), b"ctx");
    let dev = |v: [u8; 32]| { let s = Secret::from_round(v).unwrap(); let stored = s.save(); Clearing { s: Some(s), half: Half::Idle, stored: Some(stored), next_round: 0 } };
    let mut d = [dev(v), dev(v)];
    let mut told: [Vec<Said>; 2] = [Vec::new(), Vec::new()];
    let mut pending = [false; 2];          // finished, store not yet made (allowed: no key is used)
    for step in 0..steps {
        let e = next(2) as usize; let f = 1 - e;
        let pick = next(12);
        match if pick < 2 { 0 } else if pick < 4 { 1 } else if pick < 8 { 2 } else if pick < 10 { 3 } else { 4 } {
            0 => { // a session with random losses; stores pending first (offer/answer would refuse)
                if !d.iter().all(|x| x.s.as_ref().map_or(false, |s| !s.frozen())) { continue; }
                for k in 0..2 { if pending[k] { d[k].stored = Some(d[k].s.as_ref().unwrap().save()); pending[k] = false; } }
                let lost = [next(2) == 0, next(2) == 0, next(2) == 0];
                let t = [step as u8, (step >> 8) as u8, 7];
                let (lo, hi) = d.split_at_mut(1);
                let (a, b) = (lo[0].s.as_mut().unwrap(), hi[0].s.as_mut().unwrap());
                let (ka, kb) = if e == 0 { run_unstored(a, b, false, X, &t, lost) } else { let (kb, ka) = run_unstored(b, a, false, X, &t, lost); (ka, kb) };
                for (k, out) in [(0usize, ka), (1usize, kb)] {
                    if out.is_some() { if next(2) == 0 { d[k].stored = Some(d[k].s.as_ref().unwrap().save()); } else { pending[k] = true; } }
                }
            }
            1 => { if pending[e] { continue; } // freeze: store, then "frozen"
                   if let Some(s) = d[e].s.as_mut() { if s.freeze().is_ok() { d[e].stored = Some(s.save()); told[f].push(Said::Frozen); } } }
            2 => { if told[e].is_empty() { continue; } // any message ever sent, any number of times
                   let said = told[e][next(told[e].len() as u64) as usize];
                   if kept_stored && said == Said::Frozen && pending[e] { d[e].stored = Some(d[e].s.as_ref().unwrap().save()); pending[e] = false; }
                   hear(&mut d, &mut told, e, said);
                   if d[e].s.as_ref().map_or(true, |s| s.saved.get()) { pending[e] = false; } }
            3 => { if let Some(st) = d[e].stored.as_ref() { if d[e].s.is_some() { d[e].s = Some(Secret::load(st).unwrap()); pending[e] = false; } } }
            _ => { if pending[e] { d[e].stored = Some(d[e].s.as_ref().unwrap().save()); pending[e] = false; } }
        }
        for k in 0..2 { if d[k].s.is_none() && !pending[1 - k] && d[1 - k].s.as_ref().map_or(false, |s| s.proven()) { return true; } }
    }
    false
}
#[test]
fn blind6_kept_from_memory_drops_a_proven_value_in_random_histories() {
    for seed in [2504u64, 17100, 18668, 19373] {           // 4 of seeds 0..20,000
        assert!(blind6_lazy_history(seed, 120, false), "seed {seed}");
        assert!(!blind6_lazy_history(seed, 120, true), "seed {seed}"); // fixed: 0 of 20,000
    }
}
```

The working copy's additions are `reports/link6_claims_tests.rs` (modules `dump` and `blind6_claims`, plus `blind6_lazy_history` and `blind6_guessable_fresh_bytes_part_the_pair` inside `tests`). The Python files are `reports/link6_claims_impl.py` (the reader's `link_py.py`) and `reports/link6_claims_check.py` (its `check_vectors.py`, which reads the vectors the `dump` module writes).

---

# Part 2. State machine and Lean model

COUNTS: break 0, fault 0, overstated 4, gap 2, doc 3

I found no break and no fault. Nothing I could build parts two honest ends that keep the page's caller rules, ends one session with two keys, drops a value the far end has proven, or leaves an end stuck. The one way I found to make an end drop a value the far end has proven needs a caller rule broken: one round name used twice. The page states that rule but gives no way to keep it, so it is filed as a gap (G1) and shown in a test.

## What I ran (demonstrated)

**My own driver.** It is `reports/link6_machine_driver.rs` (the reader's `review_machine.rs`), built against a copy of the reference with `reports/link6_machine_shim.rs` appended. It goes beyond the shipped drivers in several ways:
- **Real first rounds.** A first round is split by A and joined by B from shares over three roads. Some runs alter one share; some put a second share on road 1.
- **Real later rounds.** Either end may split one; the other joins it from shares with `take_later`, sometimes with a share altered.
- **The clear throughout.** It is interleaved with everything, including a joiner that "holds nothing" and gives its joiner up for good.
- **A hostile network.** Every offer, reply, proof, share and clear message stays deliverable for ever. It also reflects offers and replies back to their sender, not only proofs.
- **Crashes at every store point.** A device can crash after a change and before its store, with nothing made under the new state yet sent: after `hold_round`, `void_round`, a move in `accept`, `finish`, `freeze`, `heard_kept`, `take_first`, `take_later`, and the deletions of the clear.
- **Checks.** After every step it checks: a proven end never loses its value; an end that dropped leaves the far end unproven; one key per transcript; a refused proof changes nothing. At the end, every clear finishes and no end stays frozen. Ends that both still hold a value confirm one clean session in each role order, a held round can then be dropped, and a new one taken.

Results: 3,000 seeds × 8 configurations × 1,000 steps, and 300 × 8 × 5,000 steps. No assertion failed in any of these 26,400 histories.

**The reference's own claims.**
- Its own staggered test passes with `LINK_HISTORIES=100000`, in 542 s.
- `LINK_REUSE_SEARCH=20000` finds exactly 54 partings, so "54 of 20,000" is right.
- The link has 42 tests, as the page says.
- `lean/Link.lean` checks. `#print axioms` on every theorem the page names shows only `propext`, `Classical.choice` and `Quot.sound`.

**What I only argued.** I read the Lean `Act` and `RReach` steps against the reference and found them faithful, within the omissions the page lists: `answer` and `open_round` reset `round_clear`, `offer_round` does not; crossing allows `a + b ≤ 4`; `finish` sets `round_clear := held`. A load that resets `round_clear` matches a step the async model already has: answer a round, then give the half up.

## Findings, by severity

**G1 — GAP (medium). A round name used twice breaks the clear, and nothing keeps names unique between two devices.**
- **The rule as stated:** "Two devices never use one round's name twice" (cirislink.rs:131-132). Also "an end believes one only … for the secret that round made" (cirislink.rs:130-131) and "a name never used twice, keep them apart" (LINK.md:480-481).
- **What is missing:**
  - Either device may split a round, but no mechanism makes the names unique between them.
  - The clear's message names "the round's name and the two devices" (LINK.md:242), without the order of from and to.
  - The 78-byte stored state does not record which round made a secret (LINK.md:240).
  - The lock fixed the same hole in v9: "A round's name ends in its maker's role" (README.md:188-196, answering README.md:56-57). The link has no counterpart.
- **Consequence:** a signed "dropped" from a bounded attacker's replay of an earlier clear is believed for a later round of the same name. The frozen end drops while the far end is proven. That is exactly what the clear exists to prevent. Test (demonstrated, passes):
```rust
#[test]
fn review_a_name_used_twice_lets_a_replayed_dropped_part_a_proven_end() {
    let roads = vec![Road { relays: vec![Relay { device: 1, owner: 10 }], met: vec![true; 2], shaped: vec![true; 2] },
                     Road { relays: vec![Relay { device: 2, owner: 20 }], met: vec![true; 2], shaped: vec![true; 2] }];
    // round 7, split by A: a share altered, two values; B freezes, A answers "dropped" (signed, replayable)
    let j1 = [0x31u8; 32]; let mut j1b = j1; j1b[0] ^= 4;
    let ctx1 = round_context(7, false, b"A", b"B", &roads);
    let (a1, mut b1) = (Secret::from_round(round_value(&j1, &ctx1)).unwrap(), Secret::from_round(round_value(&j1b, &ctx1)).unwrap());
    b1.freeze().unwrap();
    assert!(matches!(a1.answer_clear(), Clear::Dropped));
    assert!(b1.heard_dropped().is_none());
    // round 7 again, split by B; one value
    let v2 = round_value(&[0x52u8; 32], &round_context(7, false, b"B", b"A", &roads));
    let (mut a, mut b) = (Secret::from_round(v2).unwrap(), Secret::from_round(v2).unwrap());
    store(&a); store(&b);
    let (ka, kb) = run(&mut a, &mut b, false, X, b"t1", [false, true, true]); // A's proof lost
    assert!(ka.is_some() && kb.is_none() && a.proven() && !b.proven());
    b.freeze().unwrap();
    assert!(b.heard_dropped().is_none());   // the replayed "dropped" of the first round 7
    assert!(a.proven());                    // far end proven: parted
}
```
(`store` and `run` are the reference's test helpers, copied into a shim.)
- **Smallest fix:** a round name's low bit is the splitter's (by name order), as in the lock. Alternatively, the clear's message names `from` and `to` in order and each device never reuses its own names. Either way, the layer above stores the name of the round that made each unproven secret.

**O1 — OVERSTATED (low–medium). The async key-agreement theorem only covers both halves still open.**
- LINK.md:256 cites `async_confirmed_agree` for "Two ends that both confirmed hold one key", for halves opened at different times.
- The theorem's hypotheses require both halves still open and confirmed: `st.a.half = some ⟨n, some m, i, false⟩`, `st.b.half = some …` (Link.lean:1934-1936). An end that finishes has no half (`Act.finish`, Link.lean:936-938).
- So it does not cover the wire's usual order, where the initiator finishes before the responder confirms (LINK.md:159-161).
- The `ARun` invariant (Link.lean:1143-1155) appears to imply the general case, but no theorem states it.
- **Fix:** state it, or narrow the sentence.

**O2 — OVERSTATED (low). The page says more about its random tests than they do.**
- LINK.md:256 says the test reflects "every offer, reply and proof", with callers that "stop and reload at any point". LINK.md:215-216 says the same of the clear's test.
- The driver answers only `offers[f]` and opens only on `replies[f]` (cirislink.rs:1927-1929, 1952-1956). Only proofs are reflected (cirislink.rs:1978).
- Every change is stored at once (cirislink.rs:1940-1941, 1967, 1987; and 1077, 1106-1107, 1125, 1137 for the clear's test). A stop therefore never falls between a change and its store, which is the case condition 6's argument is about.
- My driver covers both cases and found nothing, so only the description is overstated.

**O3 — OVERSTATED (low).** The header says the halves "reach no pair of ends the simpler model does not" (LINK.md:39-41). The proof (`async_quiet_reach`) holds only when neither end has a half open; the body says so (LINK.md:178-179).

**O4 — OVERSTATED (low).** LINK.md:471-472 (and Link.lean:44-46) say a frozen end is thawed or dropped "after at most two steps". `clear_ends` (Link.lean:2120-2122) proves only `∃ t, Steps s t ∧ …`: the clear *can* end. `Steps` is unbounded, so the bound appears only in the proof, not in the statement.

**G2 — GAP (low; liveness only). No rule for rounds split by both ends at once.**
- The page has a tie-break for offers made at the same time (LINK.md:322-324), but not for rounds.
- Two first rounds split at once: each end holds its own value, both are cleared, and the pair can collide again.
- Two later rounds: after a session each end voids its own and takes the other's from its joiner (`take_later`). That gives a mismatch again.
- Condition 10 (LINK.md:358-364) and "can make no new first round" (LINK.md:381) do not say which round goes on.

**D1 — DOC.** Condition 6's list of when to store (LINK.md:328-331) omits `freeze` and `heard_kept`; cirislink.rs:116-118 includes both. Neither list says that "kept" leaves only from a proven state already stored. Only the general clause covers it.

**D2 — DOC.** "'dropped' only from an end that has dropped" (LINK.md:210-211) is not quite right: an end that never joined also says it (LINK.md:197-199). The conclusion still holds, because such an end never joins the round afterward.

**D3 — DOC.** The table says a frozen secret refuses six calls with `Frozen` (LINK.md:145). Some return another code first: `offer_round` and `answer_round` give `NoRound` (cirislink.rs:443, 466), and `hold_round` and `take_later` give `RoundHeld` or `Unsettled` (cirislink.rs:482-483, 738-739).

---

# What version 8 did

Claims and derivations:

| # | Finding | Version 8 |
|---|---|---|
| B1 | A "kept" said from a proven state not yet stored, a stop, and a late "frozen" drop a value the far end has proven | `answer_clear` gives `Clear::Unsaved` until the proven state is stored, and says nothing; "kept" leaves only from a stored state. The page's clear step 2, condition 6, the line on a stop between `finish` and its save, and the clear model's storage assumption say so. The reader's history is `review6_kept_is_said_only_from_a_stored_state`; its random driver is `review6_a_late_store_and_a_late_frozen_drop_nothing_the_far_end_proved`, which version 7's rule fails at seed 2504. |
| O1 | Constraint 4 and the forging attacker's line leave out the clear | Constraint 4 is "a proof that matched, or a message of the clear", whose messages are signed rows; the forging attacker's line holds 4 for everything but the clear; challenge 3 excepts a clear's message the far device signed. |
| O2 | Constraint 5 is stated as if the clear did not exist | It says a first round's value that neither end proved may be dropped at both by the clear, which is not a parting. |
| O3 | The asynchronous "one key" theorem needs both halves open | Narrowed on the page: proved for two open halves; for a finished half and a half that confirms after it, the wire's order, it is RUN, by the random network's check of one key per session. |
| O4 | "Stop and reload at any point" | The page says the staggered driver stores each change as it is made. The reader's driver, whose caller stores a finished session late, is in the reference as `review6_a_late_store_and_a_late_frozen_drop_nothing_the_far_end_proved`, and the other reader's driver stops between a change and its store. |
| G1 | What binds a clear's message to its sender and its round | A round is known by its name and the device that split it; no device gives two of its own rounds one name with a peer; a message names the round, its splitter and the device it was split for, in order; it is believed only when the far device signed it, never its own reflected back. `review6_a_reflected_frozen_is_believed_only_by_a_caller_that_breaks_the_signer_rule`. |
| G2 | The clear needs durable state the 78 bytes do not hold | The layer above keeps durably, beside each secret not yet proven, the round that made it, and the rounds it answered "dropped" for; `save` is the secret's whole durable state, and the page says what else the clear needs. |
| G3 | Byte order of the transcript's lengths | "Every multi-byte number in a context or a transcript is big-endian." |
| G4 | Which values `accept` tries in a round's confirmation | "then, in a session, under the values the far end would hold had it mixed a held round". |
| G5 | When to freeze; no new first round until cleared | An end freezes when a time the caller sets passes with no attempt under the value confirmed; a device makes no new first round with a peer while it holds a secret for it, and clears that one first. |
| D1 | "Every message begins with a different byte" | Messages that share a first byte differ in the next: `03` is followed by the kind, `11` by the role. |
| D2 | "Two ends whose values differ never confirm" | "values not within each other's search". |
| D3 | The head's claim on halves opened at different times | "two ends with no half open are a pair the simpler model reaches". |
| D4 | Condition 6 leaves out `freeze` and `heard_kept`; the `Frozen` refusal | Both added; `Frozen` "where no other refusal of the call comes first". |
| D5 | "One file, 42 tests"; `exclusive`'s list lengths | One file beside the lock's, which it uses, 46 tests of its own and 97 with the lock's; the lists of hops met and shaped are one longer than the road's relays. |

State machine and model:

| # | Finding | Version 8 |
|---|---|---|
| G1 | A round's name used twice lets a replayed "dropped" part a proven end | As G1 of the other part. The reader's test is in the reference as `review6_a_round_name_used_twice_lets_a_replayed_dropped_part_a_proven_end`. |
| G2 | No tie-break for rounds split by both ends at once | The round split by the device whose name sorts first goes on. For first rounds the other ends its own by the clear and then joins; the first answers its "frozen" with "dropped". For later rounds the other drops its own when `void_round` allows, and the first gives up its joiner of the other's round. |
| O1 | `async_confirmed_agree` needs both halves open | As O3 of the other part. |
| O2 | The page says more of its random tests than they do | It says they reflect proofs, store each change as it is made, and names the reader's driver, which splits and joins real rounds, reflects offers and replies, and stops between a change and its store. |
| O3 | The head's claim on halves opened at different times | As D3 of the other part. |
| O4 | `clear_ends` is unbounded, the page says two steps | The theorem is stated with `Within 2`: a frozen end is thawed or dropped within two steps. |
| D1 | Condition 6's store list leaves out `freeze` and `heard_kept` | As D4 of the other part. |
| D2 | "Dropped only from an end that has dropped" | "from an end that has dropped the value or never held it". |
| D3 | The `Frozen` refusal | As D4 of the other part. |

Version 8 has not been read. Every read so far was blind and made for this page; none has come
from outside.
