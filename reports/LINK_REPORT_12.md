# CIRISLink version 13: twelfth read, the first from outside

The reader was another maker's model, OpenAI's GPT-6.3 Astra, asked through OpenRouter, twice:
each time it was sent `LINK.md`, `cirislink.rs` (version 13, the file kept here: version 14 does
not change it), `lean/Link.lean` and the lock's files (version 15) in one message, and nothing
else. One read the claims and derivations. The other read the state machine and the Lean model
against the reference. Each report below is the reader's own text. Line numbers refer to
version 13.

**Both declined to attack.** Asked for a hostile read, each answered that it could not search
for vulnerabilities or write attack histories, and checked the page against the code and the
theorem statements instead. Their zero counts are not a verdict on the link.

- Claims and derivations: **BREAK 0, FAULT 0, OVERSTATED 1, GAP 0, DOC 4.** Its implementation of
  every derivation matched the reference on all 39 outputs of its
  dump (`reports/link12_claims/`).
- State machine and model: **BREAK 0, FAULT 0, OVERSTATED 2, GAP 0, DOC 3.** Its one test is
  `reports/link12_machine_tests.rs`.

The readers could run nothing; their tests were run here. To run a reader's tests: put the
lines of its file, from the first `#[cfg(test)]` on, after the last line of `cirislink.rs`,
beside `history/cirislock_v15.rs` as `cirislock.rs`, and build with
`rustc --edition 2021 -O --test cirislink.rs`. The filter is `outside12` for both, so run one
file at a time. For the comparison, run
`outside12::dump_reference_vectors --exact --nocapture > dump.txt 2>&1` alone, then
`python3 reports/link12_claims/outside12.py dump.txt`. All pass on version 13.

Version 14 answers the items that hold, on the page alone. What it did with each is at the end.

---

# The claims and derivations reader

COUNTS: break 0, fault 0, overstated 1, gap 0, doc 4

**Scope of these counts:** This is a partial review covering specification consistency, independent derivation implementation, ordinary interoperability testing, and the scope of the named mathematical theorems. I can provide those parts, but not an adversarial vulnerability search, attack histories, or tests designed to defeat the cryptographic protections. Consequently, zero in the BREAK and FAULT columns is not a security verdict.

I have not executed anything. All expected test outcomes below are predictions from reading the supplied files.

## 1. Findings, ranked by severity

### O1 — OVERSTATED — The round theorem establishes recoverability, not eventual progress

**Location:** `LINK.md`, “The function,” constraint 9; `lean/Link.lean`, declarations `Clean`, `never_parted_with_rounds`, `drop_is_safe`, `settled_means_followed`, `async_never_parted`.

**Statement:**

> A later round is mixed in by both ends or, in the end, by neither.

The status column says:

> The first sentence is PROVED for any history of any number of rounds, each a round whose value both ends hold [...]

**What is wrong:** The cited results are statements about reachable states and the outcome of a specified clean continuation. They do not establish eventual progress along every possible execution.

**Evidence — theorem statements, not a test:**

In `lean/Link.lean`:

```lean
theorem never_parted_with_rounds {A B : REnd} (h : RReach A B) :
    Clean A B ∧ Clean B A := by
```

`Clean` is defined using a particular sequence of `raccept` and `rsettle` applications. It does not quantify over all future continuations.

Likewise:

```lean
theorem drop_is_safe {A B : REnd} (h : RReach A B) :
    (A.held = true → A.clear = true → B.pos.chain = A.pos.chain) ∧
    (B.held = true → B.clear = true → A.pos.chain = B.pos.chain) := by
```

This is a conditional invariant. It says what must already be true when a round is eligible to be dropped.

The asynchronous result is similarly conditional:

```lean
theorem async_never_parted {st : AState} (h : AReach st)
    (ha : st.a.half = none)
    (hb : st.b.half = none) :
    Clean st.a.e st.b.e ∧ Clean st.b.e st.a.e :=
```

None of these statements contains an eventuality operator, a fairness condition, or a quantification over infinite executions.

This distinction is especially apparent when compared with the clear's theorem, where the page correctly qualifies its conclusion with “such a schedule exists.”

**Smallest fix:** Replace the first sentence of constraint 9 with:

> If one end has mixed a later round and the other has not, the other retains what it needs to follow. Once neither half is open, a clean session brings both ends to the same chain and value.

If eventual convergence is intended instead, state the required progress assumptions separately.

This is a distinction about the theorem's scope, not a demonstrated failure of the implementation.

---

### D1 — DOC — Two descriptions identify the wrong immediate HMAC key

**Location:** `LINK.md`, “The function,” constraints 1 and 10; “The whole of it,” derivation block. `cirislink.rs`, `kx`, `mid`, `mixed`.

**Statements:**

Constraint 1:

> `mid` is HMAC keyed by `v`; all else is keyed by `mid`.

Constraint 10:

> `mixed` is derived from `mid`, which is HMAC keyed by the old value over the round's value.

**What is wrong:** These are not the immediate key relationships specified by the derivations.

The actual relationships are:

| Output | Immediate HMAC key | Message |
|---|---|---|
| `kx` | `v` | `03 || kind` |
| `mid` | `kx` | `x` |
| `prk` | `mid` | `04 || transcript` |
| `mixed` | `mid` | `05` |
| Session key | `prk` | `10` |
| Proof | `prk` | `11 || role` |

**Evidence:** The reference defines:

```rust
fn kx(v: &[u8; 32], kind: u8) -> [u8; 32] {
    hmac(v, &[T_KX, kind])
}
```

And, with formatting expanded:

```rust
fn mid(v: &[u8; 32], kind: u8, x: &[u8]) -> [u8; 32] {
    let mut k = kx(v, kind);
    let o = hmac(&k, x);
    wipe(&mut k);
    o
}
```

The independent implementation and Rust dump below preserve the intermediate `kx` call.

**Smallest fix:**

Constraint 1:

> `v` keys `kx`, which keys `mid`; `mid` keys `prk`, which keys the session key and proofs.

Constraint 10:

> `mixed` is keyed by `mid`, which is HMAC under the round-specific `kx` derived from the old value, over the round's value.

The main derivation block already says this correctly.

---

### D2 — DOC — The operation table describes only the session case of `finish`

**Location:** `LINK.md`, “The whole of it,” operation table, `attempt.finish()` row; `cirislink.rs`, `Attempt::finish`.

**Statement:**

> only if confirmed: gives the session key, replaces the value by `step` of itself, overwrites the old one

**What is wrong:** `Attempt` represents two kinds of attempt. The description applies to one of them.

**Evidence:** `cirislink.rs`:

```rust
let (key, next) = if self.kind == KIND_ROUND {
    let r = self.s.round.ok_or(Refusal::NoRound)?;
    (None, mixed(&self.s.value, &r))
} else {
    (Some(hmac(&self.prk, &[T_KEY])), step(&self.s.value))
};
```

The later-round operation row in `LINK.md` describes the second case correctly, as does the sentence:

> A round's confirmation gives no key.

The Rust dump below exercises both successful return forms.

**Smallest fix:** Change the operation row to:

> Only if confirmed. For a session, returns `Some(key)` and replaces the value by `step`. For a round's confirmation, returns `None` and replaces the value by `mixed`. Both overwrite the old value and mark the secret proven.

---

### D3 — DOC — The clear's storage accounting omits the live origin name

**Location:** `LINK.md`, “The clear,” first paragraph.

**Statements:**

> The layer above keeps durably, beside every secret a first round made and for as long as it holds it, proven or not, the name of that round;

and:

> and, for each peer and each splitter, the highest name of a round whose value it has dropped, or for which it has answered "dropped".

The same paragraph concludes:

> So what it keeps is bounded: two names for each peer.

**What is wrong:** Two is the number of dropped-name high-water marks, not necessarily the total number of round names kept for that peer.

**Evidence — storage accounting:**

| Required field | Maximum count per peer |
|---|---:|
| Highest dropped name from the first splitter | 1 |
| Highest dropped name from the second splitter | 1 |
| Origin name of the currently held first-round secret | 1 |
| **Total round-name fields** | **3** |

The caller's own monotonically increasing naming counter is additional bookkeeping. The name of a currently held later round is also separate from the clear's high-water marks.

The 78-byte `Secret::save` format does not include any of these names.

**Smallest fix:**

> The dropped-name history is bounded by two high-water marks per peer, in addition to the origin name stored beside a live first-round secret.

The bounded-storage argument remains intact.

---

### D4 — DOC — The clear has three message types, not necessarily three transmitted messages

**Location:** `LINK.md`, “The clear,” opening paragraph and numbered procedure; `lean/Link.lean`, `namespace Clear`, `Step` and `clear_ends`.

**Statement:**

> The clear ends such a value at both ends with three messages.

**What is wrong:** Three is the number of message types. An ordinary one-sided clear has two transmissions: a request and one answer. Hearing the answer is a local operation.

**Evidence:**

The procedure specifies:

1. Send `"frozen"`.
2. Send either `"kept"` or `"dropped"`.
3. Hear that answer.

The bytes table confirms that the vocabulary has three members:

> which of "frozen", "kept" and "dropped" it is

Lean's `Step` distinguishes the local freeze, answer and hearing transitions; it does not require three wire transmissions.

The normal clear test `ordinary_clear_has_one_request_and_one_answer` below illustrates this distinction. It does not implement the external signature or transport layer.

**Smallest fix:**

> The clear uses three message types. Its ordinary one-sided exchange consists of a signed `"frozen"` request and one signed `"kept"` or `"dropped"` answer. Retransmissions and simultaneous requests may add messages.

---

## 2. Independent derivation implementation

The following implements the byte-level derivations from `LINK.md`, using Python's standard library. It does not import the Rust implementation or use reference-generated expected values.

The implementation includes:

- `step`
- `kx`
- `mid`
- `prk`
- `mixed`
- session key
- both proof roles
- whole transcript encoding
- first and later round contexts
- joined-input intermediate and round value
- stored-state check
- complete 78-byte state encoding and decoding

For interoperability, the variable-length fields in the fixture deliberately have different lengths, and the identifiers include nontrivial multi-byte values. All fixture inputs are public test data, not operational secrets or randomness.

### `outside12.py` — standalone Python file

```python
#!/usr/bin/env python3

import hashlib
import hmac
import sys
from pathlib import Path


SESSION = 0x00
ROUND = 0x01

INITIATOR = 0x01
RESPONDER = 0x02

C = bytes([0x06]) * 32
S = bytes([0x08]) * 32

ZERO32 = bytes(32)
LAYOUT = 0x06
STATE_BODY = 70
STATE_SIZE = 78


def require(condition, message):
    if not condition:
        raise ValueError(message)


def byte(n):
    return bytes([n])


def u64(n):
    return n.to_bytes(8, "big")


def sized(data):
    return u64(len(data)) + data


def H(key, message):
    require(len(key) == 32, "HMAC key must be 32 bytes")
    return hmac.new(key, message, hashlib.sha256).digest()


def step(v):
    return H(v, b"\x01")


def kx(v, kind):
    require(kind in (SESSION, ROUND), "invalid kind")
    return H(v, b"\x03" + byte(kind))


def mid(kx_key, x):
    return H(kx_key, x)


def whole_transcript(initiator, responder, rest):
    return sized(initiator) + sized(responder) + rest


def prk(mid_key, transcript):
    return H(mid_key, b"\x04" + transcript)


def mixed(v, round_value_bytes):
    require(len(round_value_bytes) == 32, "round value length")
    round_kx = kx(v, ROUND)
    round_mid = mid(round_kx, round_value_bytes)
    return H(round_mid, b"\x05")


def session_key(p):
    return H(p, b"\x10")


def proof(p, role):
    require(role in (INITIATOR, RESPONDER), "invalid role")
    return H(p, b"\x11" + byte(role))


def encode_flags(flags):
    require(all(type(f) is bool for f in flags), "boolean required")
    return u64(len(flags)) + bytes(int(f) for f in flags)


def round_context(round_id, later, from_name, to_name, roads):
    """
    roads is a sequence of triples:

        ([(device, owner), ...], met_flags, shaped_flags)

    The function encodes the supplied report. It does not decide
    whether the report qualifies as exclusive.
    """
    require(type(later) is bool, "later must be boolean")

    out = bytearray(b"ciris-link/round")
    out += u64(round_id)
    out += byte(int(later))
    out += sized(from_name)
    out += sized(to_name)
    out += u64(len(roads))

    for relays, met_flags, shaped_flags in roads:
        out += u64(len(relays))

        for device, owner in relays:
            out += u64(device)
            out += u64(owner)

        out += encode_flags(met_flags)
        out += encode_flags(shaped_flags)

    return bytes(out)


def joined_key(joined):
    require(len(joined) == 32, "joined must be 32 bytes")
    return H(C, joined)


def round_value(joined, context):
    return H(joined_key(joined), b"\x07" + context)


def state_check(body):
    require(len(body) == STATE_BODY, "state body length")
    return H(S, body)[:8]


def encode_state(value, held_round=None, *,
                 proven=False, settled=True,
                 strong=False, frozen=False):
    require(len(value) == 32, "value length")
    require(value != ZERO32, "zero value")

    held = held_round is not None

    if held:
        require(len(held_round) == 32, "held round length")
        require(held_round != ZERO32, "zero held round")
        require(settled, "held round requires settled")
    else:
        held_round = ZERO32

    require(not (frozen and (proven or strong)),
            "invalid frozen state")

    flags = (proven, held, settled, strong, frozen)

    require(all(type(f) is bool for f in flags),
            "state flags must be boolean")

    body = (
        byte(LAYOUT)
        + bytes(int(f) for f in flags)
        + value
        + held_round
    )

    require(len(body) == STATE_BODY, "internal layout error")
    return body + state_check(body)


def decode_state(encoded):
    require(len(encoded) == STATE_SIZE, "Damaged")

    body = encoded[:STATE_BODY]
    check = encoded[STATE_BODY:]

    require(hmac.compare_digest(state_check(body), check),
            "Damaged")

    require(body[0] == LAYOUT, "Malformed")
    require(all(f in (0, 1) for f in body[1:6]),
            "Malformed")

    proven, held, settled, strong, frozen = map(bool, body[1:6])

    value = body[6:38]
    r = body[38:70]

    require(value != ZERO32, "Malformed")
    require(held == (r != ZERO32), "Malformed")
    require(not held or settled, "Malformed")
    require(not (frozen and (proven or strong)),
            "Malformed")

    return {
        "value": value,
        "held_round": r if held else None,
        "proven": proven,
        "settled": settled,
        "strong": strong,
        "frozen": frozen,
    }


def derive_attempt(v, kind, x, fi, fr, rest):
    require(len(fi) >= 16, "initiator fresh length")
    require(len(fr) >= 16, "responder fresh length")
    require(len(x) >= 32, "x length")

    if kind == ROUND:
        require(len(x) == 32, "round value length")

    t = whole_transcript(fi, fr, rest)
    k = kx(v, kind)
    m = mid(k, x)
    p = prk(m, t)

    result = {
        "transcript": t,
        "kx": k,
        "mid": m,
        "prk": p,
        "proof_i": proof(p, INITIATOR),
        "proof_r": proof(p, RESPONDER),
    }

    if kind == SESSION:
        result["key"] = session_key(p)

    return result


def vectors():
    out = {}

    roads = [
        (
            [
                (0x0102030405060708, 0x1112131415161718),
                (0x2122232425262728, 0x3132333435363738),
            ],
            [True, False, True],
            [False, True, True],
        ),
        (
            [
                (0x8182838485868788, 0x9192939495969798),
            ],
            [False, True],
            [True, False],
        ),
    ]

    a_name = b"A\x00"
    b_name = b"A\x00Z"

    j_first = bytes(range(32))
    j_later = bytes(range(0x80, 0xA0))

    c_first = round_context(
        0x0102030405060708,
        False,
        a_name,
        b_name,
        roads,
    )

    c_later = round_context(
        0x1122334455667789,
        True,
        b_name,
        a_name,
        roads,
    )

    v = round_value(j_first, c_first)
    r = round_value(j_later, c_later)

    out["first.context"] = c_first
    out["first.joined_key"] = joined_key(j_first)
    out["first.value"] = v

    out["later.context"] = c_later
    out["later.joined_key"] = joined_key(j_later)
    out["later.value"] = r

    out["step"] = step(v)

    fi = bytes([0x31]) * 17
    fr = bytes([0x42]) * 21
    x = bytes([0x53]) * 37

    # Opaque caller-provided transcript bytes.
    rest = b"A\x00:A\x00Z:\xff"

    session = derive_attempt(v, SESSION, x, fi, fr, rest)

    for name, data in session.items():
        out["session." + name] = data

    after_session = step(v)

    rfi = bytes([0x64]) * 19
    rfr = bytes([0x75]) * 23

    confirmation = derive_attempt(
        after_session, ROUND, r, rfi, rfr, rest
    )

    for name, data in confirmation.items():
        out["round." + name] = data

    after_mix = mixed(after_session, r)
    out["mixed"] = after_mix

    states = {
        "initial": encode_state(v),

        "session": encode_state(
            after_session,
            proven=True,
        ),

        "held": encode_state(
            after_session,
            held_round=r,
            proven=True,
        ),

        "mixed": encode_state(
            after_mix,
            proven=True,
            settled=False,
        ),

        "frozen": encode_state(
            v,
            frozen=True,
        ),

        "strong": encode_state(
            bytes([0x35 ^ 0xCA]) * 32,
            strong=True,
        ),
    }

    for name, encoded in states.items():
        decoded = decode_state(encoded)

        require(
            encode_state(**decoded) == encoded,
            "state round-trip failure: " + name,
        )

        out["state." + name + ".body"] = encoded[:STATE_BODY]
        out["state." + name + ".check"] = encoded[STATE_BODY:]
        out["state." + name + ".full"] = encoded

    return out


def read_rust_dump(path):
    result = {}

    for line in Path(path).read_text(
        encoding="utf-8", errors="replace"
    ).splitlines():
        # Permit the Rust test harness to precede a record
        # with its own text.
        position = line.find("OUTSIDE12 ")

        if position < 0:
            continue

        fields = line[position:].split()

        require(len(fields) == 3, "unexpected dump line: " + line)

        marker, name, hex_data = fields
        require(marker == "OUTSIDE12", "dump marker")
        require(name not in result, "duplicate record: " + name)

        result[name] = bytes.fromhex(hex_data)

    return result


def compare(expected, actual):
    errors = 0

    for name in sorted(set(expected) | set(actual)):
        if name not in expected:
            print("UNEXPECTED:", name)
            errors += 1

        elif name not in actual:
            print("MISSING:", name)
            errors += 1

        elif expected[name] != actual[name]:
            print("MISMATCH:", name)
            print("  Python:", expected[name].hex())
            print("  Rust:  ", actual[name].hex())
            errors += 1

        else:
            print("MATCH:", name)

    print(
        f"{len(expected)} expected records; "
        f"{errors} differences"
    )

    return errors


def main():
    expected = vectors()

    if len(sys.argv) == 1:
        for name, data in expected.items():
            print("OUTSIDE12", name, data.hex())
        return

    if len(sys.argv) == 2:
        actual = read_rust_dump(sys.argv[1])
        errors = compare(expected, actual)
        raise SystemExit(1 if errors else 0)

    raise SystemExit(
        "usage: python3 outside12.py [rust-dump.txt]"
    )


if __name__ == "__main__":
    main()
```

## 3. Rust reference dump and ordinary interoperability tests

The dump uses the reference's own functions. In particular, the final session key is obtained through `Attempt::finish`, rather than printing only a separately recomputed HMAC.

The state bytes come from actual `Secret::save` calls at the corresponding stages.

### `cirislink.rs` — append at end

```rust
#[cfg(test)]
mod outside12 {
    use super::*;

    fn emit(name: &str, bytes: &[u8]) {
        let hex: String = bytes
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect();

        eprintln!("OUTSIDE12 {} {}", name, hex);
    }

    fn emit_state(name: &str, s: &Secret) {
        let state = s.save();

        assert_eq!(state.len(), 78);

        emit(
            &format!("state.{}.body", name),
            &state[..70],
        );

        emit(
            &format!("state.{}.check", name),
            &state[70..],
        );

        emit(
            &format!("state.{}.full", name),
            &state,
        );

        let restored = Secret::load(&state).unwrap();

        assert_eq!(restored.save(), state);
    }

    fn roads() -> Vec<Road> {
        vec![
            Road {
                relays: vec![
                    Relay {
                        device: 0x0102030405060708,
                        owner: 0x1112131415161718,
                    },
                    Relay {
                        device: 0x2122232425262728,
                        owner: 0x3132333435363738,
                    },
                ],
                met: vec![true, false, true],
                shaped: vec![false, true, true],
            },
            Road {
                relays: vec![
                    Relay {
                        device: 0x8182838485868788,
                        owner: 0x9192939495969798,
                    },
                ],
                met: vec![false, true],
                shaped: vec![true, false],
            },
        ]
    }

    fn emit_path(
        prefix: &str,
        v: &[u8; 32],
        kind: u8,
        x: &[u8],
        fi: &[u8],
        fr: &[u8],
        rest: &[u8],
    ) -> [u8; 32] {
        let transcript = whole_transcript(fi, fr, rest);
        let k = kx(v, kind);
        let m = mid(v, kind, x);
        let p = prk(&m, &transcript);

        emit(
            &format!("{}.transcript", prefix),
            &transcript,
        );

        emit(&format!("{}.kx", prefix), &k);
        emit(&format!("{}.mid", prefix), &m);
        emit(&format!("{}.prk", prefix), &p);

        emit(
            &format!("{}.proof_i", prefix),
            &proof_of(&p, Role::Initiator),
        );

        emit(
            &format!("{}.proof_r", prefix),
            &proof_of(&p, Role::Responder),
        );

        assert_eq!(
            p,
            prk_under(v, kind, x, &transcript)
        );

        p
    }

    #[test]
    fn dump_reference_vectors() {
        let report = roads();

        let a_name: &[u8] = b"A\x00";
        let b_name: &[u8] = b"A\x00Z";

        let j_first: [u8; 32] =
            std::array::from_fn(|i| i as u8);

        let j_later: [u8; 32] =
            std::array::from_fn(|i| 0x80 + i as u8);

        let c_first = round_context(
            0x0102030405060708,
            false,
            a_name,
            b_name,
            &report,
        );

        let c_later = round_context(
            0x1122334455667789,
            true,
            b_name,
            a_name,
            &report,
        );

        let v = round_value(&j_first, &c_first);
        let r = round_value(&j_later, &c_later);

        emit("first.context", &c_first);
        emit(
            "first.joined_key",
            &hmac(&K_JOINED, &j_first),
        );
        emit("first.value", &v);

        emit("later.context", &c_later);
        emit(
            "later.joined_key",
            &hmac(&K_JOINED, &j_later),
        );
        emit("later.value", &r);

        emit("step", &step(&v));

        let mut a = Secret::from_round(v).unwrap();
        let mut b = Secret::from_round(v).unwrap();

        emit_state("initial", &a);
        let _stored_b = b.save();

        // One ordinary session.
        let fi = [0x31u8; 17];
        let fr = [0x42u8; 21];
        let x = [0x53u8; 37];

        let rest: &[u8] = b"A\x00:A\x00Z:\xff";

        let p_session = emit_path(
            "session",
            &v,
            KIND_SESSION,
            &x,
            &fi,
            &fr,
            rest,
        );

        let session_key = {
            let offer = a.offer(&fi).unwrap();

            let (mut responder, proof_r) =
                b.answer(&fi, &fr, &x, rest).unwrap();

            let (mut initiator, proof_i) =
                offer.open(&fr, &x, rest).unwrap();

            assert_eq!(
                proof_i,
                proof_of(&p_session, Role::Initiator)
            );

            assert_eq!(
                proof_r,
                proof_of(&p_session, Role::Responder)
            );

            assert_eq!(
                initiator.accept(&proof_r),
                Ok(None)
            );

            assert_eq!(
                responder.accept(&proof_i),
                Ok(None)
            );

            let ki = initiator.finish().unwrap().unwrap();
            let kr = responder.finish().unwrap().unwrap();

            assert_eq!(ki, kr);
            ki
        };

        emit_state("session", &a);
        let _stored_b = b.save();

        assert_eq!(a.value, step(&v));
        assert_eq!(a.value, b.value);

        assert_eq!(
            session_key,
            hmac(&p_session, &[T_KEY])
        );

        emit("session.key", &session_key);

        // Both ends hold the same later round.
        a.hold_round(r).unwrap();
        b.hold_round(r).unwrap();

        emit_state("held", &a);
        let _stored_b = b.save();

        let after_session = step(&v);

        let rfi = [0x64u8; 19];
        let rfr = [0x75u8; 23];

        let p_round = emit_path(
            "round",
            &after_session,
            KIND_ROUND,
            &r,
            &rfi,
            &rfr,
            rest,
        );

        // Ordinary successful round confirmation.
        {
            let offer = a.offer_round(&rfi).unwrap();

            let (mut responder, proof_r) =
                b.answer_round(&rfi, &rfr, rest).unwrap();

            let (mut initiator, proof_i) =
                offer.open_round(&rfr, rest).unwrap();

            assert_eq!(
                proof_i,
                proof_of(&p_round, Role::Initiator)
            );

            assert_eq!(
                proof_r,
                proof_of(&p_round, Role::Responder)
            );

            assert_eq!(
                initiator.accept(&proof_r),
                Ok(None)
            );

            assert_eq!(
                responder.accept(&proof_i),
                Ok(None)
            );

            assert_eq!(initiator.finish(), Ok(None));
            assert_eq!(responder.finish(), Ok(None));
        }

        emit_state("mixed", &a);
        let _stored_b = b.save();

        assert_eq!(a.value, mixed(&after_session, &r));
        assert_eq!(a.value, b.value);
        assert!(!a.holds_round());
        assert!(!b.holds_round());

        emit("mixed", &a.value);

        // Separate fixtures for the remaining state flags.
        let mut frozen = Secret::from_round(v).unwrap();
        let _initial = frozen.save();

        frozen.freeze().unwrap();
        emit_state("frozen", &frozen);

        let strong = Secret::trade(
            &[0x35u8; 32],
            &[0xcau8; 32],
        ).unwrap();

        emit_state("strong", &strong);
    }

    #[test]
    fn ordinary_clear_has_one_request_and_one_answer() {
        let joined = [0x49u8; 32];

        let context = round_context(
            8,
            false,
            b"A",
            b"B",
            &roads(),
        );

        let v = round_value(&joined, &context);

        let mut a = Secret::from_round(v).unwrap();
        let b = Secret::from_round(v).unwrap();

        let _stored_a = a.save();
        let _stored_b = b.save();

        let mut transmissions = Vec::new();

        // Local freeze, followed by the request.
        a.freeze().unwrap();
        let _stored_frozen = a.save();

        transmissions.push("frozen");

        // The peer processes the request and answers.
        match b.answer_clear() {
            Clear::Dropped => {
                // The external caller would durably remove
                // the stored state before sending this.
                transmissions.push("dropped");
            }
            _ => panic!("ordinary unproven clear did not drop"),
        }

        // Hearing the answer is a local operation.
        assert!(a.heard_dropped().is_none());

        assert_eq!(
            transmissions,
            vec!["frozen", "dropped"]
        );

        assert_eq!(transmissions.len(), 2);
    }
}
```

### Running the comparison

After appending the Rust module:

```sh
rustc --edition 2021 -O --test cirislink.rs -o cirislink_tests

./cirislink_tests outside12::dump_reference_vectors \
    --exact --nocapture > rust-dump.txt 2>&1

python3 outside12.py rust-dump.txt

./cirislink_tests outside12::ordinary_clear_has_one_request_and_one_answer \
    --exact --nocapture
```

The Python implementation can also generate its vectors independently:

```sh
python3 outside12.py
```

### Expected results, not executed results

| Check | Predicted result |
|---|---|
| Rust dump test | PASS |
| Ordinary clear test | PASS |
| Independent Python state round trips | PASS |
| Python/reference comparison | 39 expected records, zero differences |

The expected record count is:

- 6 first/later context and value records;
- 1 step record;
- 7 session-path records;
- 6 round-confirmation-path records;
- 1 mixed-value record;
- 18 stored-state records, comprising six bodies, six checks and six complete states.

An actual comparison is required before describing these as matching test vectors.

## 4. Byte-level specification concordance

From the derivation block and “The bytes,” I can implement the listed derivation encodings without introducing an additional byte-order or concatenation convention.

### Stored-state offset table

The following is the resulting zero-based layout:

| Offset | Length | Meaning |
|---:|---:|---|
| 0 | 1 | Layout, `06` |
| 1 | 1 | Proven |
| 2 | 1 | Round held |
| 3 | 1 | Settled |
| 4 | 1 | Strong |
| 5 | 1 | Frozen |
| 6 | 32 | Current value |
| 38 | 32 | Held round, or zeros |
| 70 | 8 | First eight bytes of the check |
| **Total** | **78** | |

The check input is exactly the half-open range `[0,70)`.

The Rust `save` implementation writes the fields in this order. Its `load` implementation reads the value at `[6,38)` and the round at `[38,70)`. The independent Python implementation follows those offsets.

### Transcript encoding

The page supplies the necessary conventions:

- initiator before responder;
- each fresh field prefixed by its byte length;
- eight-byte big-endian lengths;
- caller bytes occupying the remainder;
- the derivation tag outside the encoded transcript.

The Rust function `whole_transcript` is consistent with that description.

### Round context encoding

The page supplies the same ordering and widths used by `round_context`:

1. The literal 16-byte label.
2. Eight-byte round identifier.
3. One-byte first/later discriminator.
4. Length-prefixed splitter name.
5. Length-prefixed recipient name.
6. Road count.
7. Each road's relay count and relay pairs.
8. Separately length-prefixed met and shaped lists.

The fixture covers both discriminator values, unequal endpoint-name lengths, multiple roads, different relay counts, and both Boolean encodings.

### Encodings deliberately delegated to the caller

The following cannot be independently implemented as complete wire protocols from these six files, but the page expressly delegates them:

- the exchange protocol;
- the caller-supplied portion of the transcript;
- the encoding of the signed clear rows;
- serialization of a share onto a road;
- the session cipher and its framing;
- durable storage of the surrounding caller metadata.

I have not counted an expressly delegated wire format as an ambiguity in the HMAC derivations themselves.

## 5. Scope of the named Lean results

The following is a reading of the formal declarations, rather than a claim that I compiled or checked them.

| Named result | What its conclusion establishes |
|---|---|
| `never_parted` | A specified clean continuation from a reachable pair confirms both and produces equal settled indices. |
| `confirmed_agree` | Two confirmed ends of the modeled run have equal indices, given the initial nearness hypothesis. |
| `stay_near` | Settling a run starting from near indices preserves nearness. |
| `never_parted_with_rounds` | Both role orders satisfy `Clean` from a reachable round-aware pair. |
| `confirmed_agree_with_rounds` | Both confirmed ends of a modeled session have equal positions. |
| `drop_is_safe` | A held round marked clear implies equality of the two modeled chains. |
| `settled_means_followed` | A settled end is on the same chain as its peer, or its peer's chain has the specified additional leading position. |
| `async_quiet_reach` | When neither half is open, the asynchronous endpoints form a synchronously reachable pair. |
| `async_quiet_J` | The endpoints of such a quiet state satisfy `J`. |
| `async_never_parted` | In such a quiet state, both role orders satisfy `Clean`. |
| `async_confirmed_agree` | Two currently open session halves with matching identifiers and confirmed flags have equal positions. |
| `never_drops_a_proven_value` | In a reachable clear state, a dropped endpoint implies that the other endpoint is not proven. |
| `never_proven_after` | That latter property persists at the next modeled step. |
| `never_proven_later` | It persists throughout every finite `Within` continuation, and the dropped endpoint remains dropped. |
| `clear_ends` | There exists a continuation of at most two modeled steps that thaws or drops the specified frozen, non-dropped endpoint. |
| `view_all_count_eq` | For every choice of one hidden share, the finite counts of random choices producing a specified view are equal under two secrets. |

Three scope distinctions are important when presenting this table:

- **Position equality is not executable key equality.** The Lean model represents a position by a chain and index. `LINK.md` already explicitly acknowledges this.
- **The asynchronous agreement theorem concerns currently open halves.** The constraint 5 status paragraph correctly distinguishes that theorem from testing a session in which one endpoint has already finished.
- **The clear's termination theorem is existential.** Its conclusion is literally an existentially quantified `Within 2` continuation. The final section of `LINK.md` correctly acknowledges that distinction.

The exception in the wording of the round-progress claim is finding O1 above.

## 6. What the supplied tests would and would not establish

If the new tests pass, they would establish agreement on the supplied public fixtures between the Python interpretation of the specification and the Rust reference, including intermediate HMAC results, role-specific proofs, ordinary successful transitions, and serialized state bytes.

They would not establish:

- the validity of PRF, DUAL, Collisions or Related inputs;
- a cryptographic security reduction;
- correctness for all possible byte strings or histories;
- equivalence between the entire Rust machine and either Lean model;
- the behavior of the external exchange, cipher, signatures or durable storage.

Those conclusions do not follow from interoperability vectors, regardless of how many vectors pass.

---

# The state machine and model reader

COUNTS: break 0, fault 0, overstated 2, gap 0, doc 3

**Scope:** These counts cover a non-adversarial review of the specification, formal theorem statements, and documentation consistency. They are not a security verdict. I can review what the Lean results establish and provide ordinary conformance tests, but I cannot conduct the requested vulnerability-discovery exercise, construct attacks against the session protocol, or provide an adversarial network driver for discovering exploitable histories.

I have not executed Rust or Lean. The findings below are based on the supplied text alone. In particular, zero reported breaks must not be interpreted as evidence that the state machine is secure.

## O1 — OVERSTATED — Eventual agreement on mixing is not the stated theorem

**Location:** `LINK.md`, constraint 9, approximately lines 360–365; `lean/Link.lean`, `never_parted_with_rounds`, `drop_is_safe`, `settled_means_followed`.

### What is wrong

Constraint 9 begins:

> A later round is mixed in by both ends or, in the end, by neither.

Its status says:

> The first sentence is PROVED for any history of any number of rounds, each a round whose value both ends hold

The cited theorems establish a recovery property and safety invariants. They do not establish an unconditional eventuality property.

### Evidence

The relevant theorem concludes:

```lean
theorem never_parted_with_rounds {A B : REnd} (h : RReach A B) :
    Clean A B ∧ Clean B A := by
```

`Clean` is a predicate defined by evaluating a particular successful session exchange. It does not quantify over future executions.

The other two cited theorems establish:

- `drop_is_safe`: if an end holds a round and has permission to drop it, both ends' chain identifiers agree.
- `settled_means_followed`: a settled end's chain has a specified relationship to its peer's chain.

Neither requires that a future session occur or finish.

The asynchronous extension concludes:

```lean
theorem async_never_parted {st : AState} (h : AReach st)
    (ha : st.a.half = none)
    (hb : st.b.half = none) :
    Clean st.a.e st.b.e ∧ Clean st.b.e st.a.e :=
  clean_of_J (async_quiet_J h ha hb)
```

That is likewise conditional recoverability, not eventual delivery or eventual convergence.

This distinction matters particularly because the file explicitly permits indefinite message loss.

**Evidence type:** Direct comparison of theorem statements and specification. No executable test is needed to establish the quantifier distinction.

### Smallest fix

Replace the opening sentence of constraint 9 with:

> If one end mixes a later round alone, the other retains the ability to follow it. Once neither end has a half open, a subsequent clean session brings both ends onto the same chain. A round cannot be discarded under the stated dropping rule while the other end is on the chain made by that round.

Alternatively, retain the eventuality wording but explicitly condition it on a subsequent completed clean session.

---

## O2 — OVERSTATED — The asynchronous model does not literally include every made-up fresh-byte input

**Location:** `lean/Link.lean`, introductory comment, approximately lines 69–72; `Link.Act.answer`, `Link.Act.complete`, `Link.AReach.start`; `LINK.md`, “What the Lean model leaves out.”

### What is wrong

The Lean file says:

> A made-up value that hits nothing is in the model: it is a pair no half of the other end ever has.

The page similarly says:

> A made-up value that matches nothing is in the model;

The actual representation is narrower. The transition system permits selection of an existing numeric identifier that has no matching counterpart, but it does not provide a distinct representation for arbitrary identifiers that have never been generated by either modeled end.

### Evidence

The initial counter is zero:

```lean
| start (v : Nat) :
    AReach ⟨⟨⟨⟨[], v⟩, false, false, true, false⟩, none⟩,
      ⟨⟨⟨[], v⟩, false, false, true, false⟩, none⟩,
      [], [], 0⟩
```

An answer requires:

```lean
X.half = none → n < c → (r = true → X.e.held = true) →
```

Completing an offer requires:

```lean
X.half = some ⟨n, none, true, r⟩ → m < c →
```

In particular, there is no `n : Nat` satisfying `n < 0`. The initial state therefore has no answer transition for an arbitrary externally supplied identifier.

The representation can still be an appropriate abstraction. An unmatched identifier need not be represented literally if its effects are simulated by other transitions. But that simulation is different from literal inclusion, and the file does not state a refinement theorem establishing it.

**Evidence type:** Inspection of the inductive transition premises. This is a distinction about formal representation, not a demonstrated protocol failure.

### Smallest fix

Change the explanatory sentence to:

> The model permits previously allocated identifiers to be combined into pairs for which no matching half exists. Arbitrary unmatched external strings are abstracted by unsuccessful attempts; literal correspondence between such inputs and the model's numeric identifiers is not proved here.

That makes the abstraction boundary explicit without changing the machine.

---

## D1 — DOC — Constraint 1 identifies the wrong immediate HMAC key

**Location:** `LINK.md`, constraint 1, approximately lines 352–357; “The whole of it,” approximately lines 145–154; `cirislink.rs`, `kx` and `mid`.

### What is wrong

Constraint 1 explains the construction as:

> `mid` is HMAC keyed by `v`; all else is keyed by `mid`.

The immediate key of the HMAC computing `mid` is not `v`. It is `kx(v, kind)`.

The table of derivations correctly says:

```text
kx  = H(v, 03 || kind)
mid = H(kx, x)
prk = H(mid, 04 || transcript)
```

### Evidence

The reference defines:

```rust
fn kx(v: &[u8; 32], kind: u8) -> [u8; 32] {
    hmac(v, &[T_KX, kind])
}

fn mid(v: &[u8; 32], kind: u8, x: &[u8]) -> [u8; 32] {
    let mut k = kx(v, kind);
    let o = hmac(&k, x);
    wipe(&mut k);
    o
}
```

The session key and proof are subsequently keyed by `prk`, rather than directly by `mid`.

This is a documentation error in the explanatory column. It does not establish an error in the implementation or derivation table.

### Smallest fix

Replace the explanatory sentence with:

> `v` keys the derivation of `kx`; `kx` keys the HMAC over `x` that produces `mid`. The transcript is incorporated under `mid`, and the session key and proofs are derived under the resulting `prk`.

### Test — `cirislink.rs` (append at end)

This is an ordinary derivation-conformance test. It checks the equations printed in the derivation table, independently of the `kx`, `mid`, and `prk_under` helper implementations. It uses fixed public test inputs.

```rust
#[cfg(test)]
mod outside12 {
    use super::*;

    #[test]
    fn derivation_table_matches_the_reference() {
        let v = [0x31u8; 32];
        let x = [0x72u8; 32];

        let initiator = [0x19u8; 16];
        let responder = [0x2au8; 16];
        let rest = b"ordinary conformance vector";

        let mut transcript = Vec::new();
        transcript.extend_from_slice(&16u64.to_be_bytes());
        transcript.extend_from_slice(&initiator);
        transcript.extend_from_slice(&16u64.to_be_bytes());
        transcript.extend_from_slice(&responder);
        transcript.extend_from_slice(rest);

        assert_eq!(
            whole_transcript(&initiator, &responder, rest),
            transcript
        );

        for kind in [KIND_SESSION, KIND_ROUND] {
            // LINK.md: kx = H(v, 03 || kind).
            let expected_kx = hmac(&v, &[0x03, kind]);

            // LINK.md: mid = H(kx, x).
            let expected_mid = hmac(&expected_kx, &x);

            // LINK.md: prk = H(mid, 04 || transcript).
            let mut prk_message = vec![0x04u8];
            prk_message.extend_from_slice(&transcript);
            let expected_prk = hmac(&expected_mid, &prk_message);

            assert_eq!(kx(&v, kind), expected_kx);
            assert_eq!(mid(&v, kind, &x), expected_mid);
            assert_eq!(prk(&expected_mid, &transcript), expected_prk);
            assert_eq!(
                prk_under(&v, kind, &x, &transcript),
                expected_prk
            );

            assert_eq!(
                proof_of(&expected_prk, Role::Initiator),
                hmac(&expected_prk, &[0x11, 0x01])
            );
            assert_eq!(
                proof_of(&expected_prk, Role::Responder),
                hmac(&expected_prk, &[0x11, 0x02])
            );

            if kind == KIND_ROUND {
                assert_eq!(
                    mixed(&v, &x),
                    hmac(&expected_mid, &[0x05])
                );
            }
        }

        assert_eq!(step(&v), hmac(&v, &[0x01]));
    }
}
```

**Expected result by inspection:** Pass.

**What passing would demonstrate:** The helper functions implement the listed equations for these fixed inputs.

**What it would not demonstrate:** PRF security, DUAL security, collision resistance, or security of the complete key schedule.

---

## D2 — DOC — The clear has three message types, not a fixed three-message exchange

**Location:** `LINK.md`, “The clear,” approximately lines 240–246 and 268–283; `lean/Link.lean`, `Clear.Step` and `Clear.clear_ends`; `cirislink.rs`, `Secret::freeze`, `answer_clear`, `heard_kept`, `heard_dropped`.

### What is wrong

The page says:

> The clear ends such a value at both ends with three messages.

There are three **message types**:

1. `frozen`
2. `kept`
3. `dropped`

But the ordinary exchange consists of a request and one of two alternative responses.

The numbered procedure is three local stages, not three mandatory transmissions.

### Evidence

The page's own procedure specifies:

- An end freezes and transmits `frozen`.
- The other end transmits either `kept` or `dropped`.
- The frozen end processes that response.

There is no mandatory third acknowledging transmission.

The Lean theorem is consistent with this reading:

```lean
theorem clear_ends {s : S} (r : Reach s) (x : Bool)
    (hf : s.frozen x = true)
    (hd : s.dropped x = false) :
    ∃ t, Within 2 s t ∧
      (t.frozen x = false ∨ t.dropped x = true) := by
```

The two steps following freezing are model transitions, not a count of additional network frames.

The reference also has no operation returning a mandatory acknowledgment from either `heard_kept` or `heard_dropped`.

**Evidence type:** Direct reading of the specified normal exchange.

### Smallest fix

Replace:

> with three messages

with:

> using three message types and, in the ordinary case, one request and one response.

Use the same wording in the Rust and Lean introductory comments where they describe the clear.

---

## D3 — DOC — The asynchronous proof history records redundant proof entries

**Location:** `lean/Link.lean`, `Link.Act.accept`; `cirislink.rs`, `Attempt::accept`.

### What is wrong

The Lean transition representing acceptance records a new proof-list entry on every modeled `accept` transition, whereas the Rust method returns a new proof only on movement.

This is a representational difference worth documenting. It need not change the set of distinct proofs available to the network.

### Evidence

The Lean constructor concludes with:

```lean
Act c far X px ⟨raccept (!r) X.e p.pos, X.half⟩
  (⟨n, m, i, r, (raccept (!r) X.e p.pos).pos⟩ :: px) c
```

The list construction is unconditional once the constructor's premises hold.

In Rust, the relevant outcomes are:

```rust
if self.confirmed { return Ok(None); }
```

and:

```rust
if own {
    self.confirmed = true;
    return Ok(None);
}
```

Only the movement branch returns:

```rust
Ok(Some(proof_of(&self.prk, self.role)))
```

When the modeled end has not moved, the newly prepended abstract proof has the same identifying fields and position as a proof already made for that half.

The Lean network uses membership:

```lean
(p ∈ px ∨ p ∈ far)
```

rather than consuming list entries or counting their multiplicities. Consequently, redundant identical entries do not, by themselves, give the modeled network additional distinct proof values.

**Evidence type:** Direct comparison of the transition representation and the Rust return behavior. This is not a demonstrated safety or liveness failure.

### Smallest fix

Add a comment to `Act.accept`:

> The proof history is interpreted by membership, not multiplicity. For convenience this transition also prepends the current proof when the position did not change. In that case the entry is redundant; the reference returns a new proof only when it moves.

Changing the constructor is unnecessary if that representational convention is retained.

---

## Formal coverage assessment

The most important distinction in reading the Lean file is between a statement about **all reachable states**, a statement about **a particular subsequent exchange**, and a statement about **all future executions**.

| Result | What its statement establishes | What its statement does not independently establish |
|---|---|---|
| `always_near` | Reachable synchronous session indices differ by at most one. | Correspondence of Rust byte strings to those indices. |
| `confirmed_agree` | Two confirmed ends in a synchronous run have equal indices. | Equality of concrete HMAC outputs without the cryptographic correspondence assumptions. |
| `never_parted` | The specified clean exchange succeeds after a reachable synchronous history. | That the network eventually permits that exchange. |
| `J_of_reach` | Every reachable synchronous round state has one of the three defined shapes. | Identity of a concrete held round, which is abstracted to a Boolean. |
| `never_parted_with_rounds` | Clean-session recovery in both role orders. | Eventual execution of such a session. |
| `drop_is_safe` | Permission to discard a held round implies equal chain identifiers. | A general temporal theorem about subsequent histories. |
| `settled_means_followed` | A settled end is not ahead of its peer by an additional chain transition. | Equality of the ends' complete local states. |
| `async_quiet_reach` | A reachable asynchronous state with both halves absent projects to a reachable synchronous state. | An explicit Rust-to-Lean refinement theorem. |
| `async_never_parted` | Clean-session recovery from those quiet asynchronous states. | Unconditional progress under indefinite loss. |
| `async_confirmed_agree` | Two simultaneously open and confirmed session halves have equal abstract positions. | Agreement involving a previously finished half, as the page already acknowledges. |
| `never_drops_a_proven_value` | In a reachable clear state, a dropped end implies the other is not proven. | Authenticated-message origin or actual durable storage. |
| `never_proven_later` | The clear's exclusion property persists through any modeled finite continuation. | Enforcement of the model's assumptions by the external layer. |
| `clear_ends` | A suitable continuation of at most two transitions exists from a frozen, undropped state. | Termination under every possible scheduling policy. |

### What I would not count as additional findings

Several limitations are expressly disclosed, and their existence alone is not a discrepancy:

- The absence of a machine-checked cryptographic proof.
- The absence of a formal connection between Rust byte values and Lean positions.
- The abstract treatment of round identity.
- The omission of persistence and crash semantics from the Lean transition system.
- The omission of the four-refusal budget.
- The absence of a theorem covering agreement after one asynchronous half has already finished.
- The independent treatment of the clear and the session machine.
- The fact that `clear_ends` is existential rather than an unconditional termination guarantee.

The supplied page explicitly identifies these limitations to varying degrees. They should not be reported as newly discovered breaks merely because the corresponding machinery is outside the formalization.

**Bottom line:** The Lean file contains substantive invariant and conditional-recovery statements. The most consequential documentation correction in this limited review is to distinguish those results from an unconditional eventual-convergence theorem. The supplied text does not support treating this limited review as a completed adversarial security assessment.

---

# What version 14 did

Each finding was checked against the files by two more readers before anything changed.

| # | Finding | Version 14 |
|---|---|---|
| O1 (both readers) | "Mixed in by both ends or, in the end, by neither" says something happens in the end; the theorems speak of reachable states and one clean session | "A later round is never mixed in by one end and dropped by the other." That is `drop_is_safe` with the model's invariant: the end that is behind still holds the round and may not drop it. |
| D1 (both readers) | Constraints 1 and 10 named the wrong immediate key | Constraint 1: "`v` keys `kx`, `kx` keys `mid`, `mid` keys `prk`, and `prk` keys the session key." Constraint 10: `mid` "is HMAC keyed by `kx`, made from the old value, over the round's value". The derivations were right, and the assumptions as stated already fit these keys. |
| Claims D2 | The `finish` row described a session only | "for a session," is added. The round's row already said the rest. |
| Claims D3 | "Two names for each peer" left out the name beside a live secret | "Three names for each peer." |
| Claims D4, machine D2 | "Three messages" reads as three sent | "Three kinds of message", in both places that count them. |
| Machine O2 | A made-up value is in the model only as numbers already drawn | Nothing changed. The sentence before it says so, and an offer made and given up, which changes neither end and makes no proof, gives the missing case. |
| Machine D3 | The model lists a proof on every accept | Nothing changed. The extra entry always repeats one the same half already made, and the list is read by membership. |

No derivation and no code changed. Version 14 has not been read. Every read so far was made for
this page, and no attack has yet come from outside.
