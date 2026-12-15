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
