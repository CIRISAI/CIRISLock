#!/usr/bin/env python3
"""Independent implementation of every CIRISLink derivation, written from LINK.md alone
(sections "The whole of it" and "The bytes"). Standard library only."""
import hashlib, hmac as _hmac, struct, sys

def H(k: bytes, m: bytes) -> bytes:
    assert len(k) == 32
    return _hmac.new(k, m, hashlib.sha256).digest()

BE8 = lambda n: struct.pack(">Q", n)
C = b"\x06" * 32
S = b"\x08" * 32
KIND_SESSION, KIND_ROUND = 0x00, 0x01
INITIATOR, RESPONDER = 0x01, 0x02

def step(v):            return H(v, b"\x01")
def kx(v, kind):        return H(v, bytes([0x03, kind]))
def mid(v, kind, x):    return H(kx(v, kind), x)
def transcript(fi, fr, rest): return BE8(len(fi)) + fi + BE8(len(fr)) + fr + rest
def prk(m, t):          return H(m, b"\x04" + t)
def mixed(v, r):        return H(mid(v, KIND_ROUND, r), b"\x05")
def session_key(p):     return H(p, b"\x10")
def proof(p, role):     return H(p, bytes([0x11, role]))
def round_value(joined, context): return H(H(C, joined), b"\x07" + context)

def context(name, later, frm, to, roads):
    """roads: list of (relays=[(device, owner)], met=[bool], shaped=[bool])"""
    t = b"ciris-link/round"
    assert len(t) == 16
    t += BE8(name) + bytes([1 if later else 0])
    for part in (frm, to):
        t += BE8(len(part)) + part
    t += BE8(len(roads))
    for relays, met, shaped in roads:
        t += BE8(len(relays))
        for d, o in relays:
            t += BE8(d) + BE8(o)
        for flags in (met, shaped):
            t += BE8(len(flags)) + bytes(1 if f else 0 for f in flags)
    return t

def state(proven, held, settled, strong, frozen, value, rnd):
    body = bytes([0x06, proven, held, settled, strong, frozen]) + value + (rnd if rnd is not None else b"\x00" * 32)
    assert len(body) == 70
    return body + H(S, body)[:8]

def candidates(v, rnd, kind):
    """The 20 values, in the page's order: own, the 4 that follow, then
    step^a(mixed(step^b v, r)) for a + b <= 4. Returns (value, came_by_round)."""
    out = [(v, False)]
    w = v
    for _ in range(4):
        w = step(w); out.append((w, False))
    if rnd is not None and kind == KIND_SESSION:
        base = v
        for b in range(5):
            m = mixed(base, rnd)
            for a in range(0, 5 - b):
                out.append((m, True)); m = step(m)
            base = step(base)
    return out

def accept(v, rnd, kind, x, t, role, theirs):
    """What the page says `accept` does with a far proof: None = no match;
    ('own',) = matched own value; ('moved', new_value, new_proof, by_round)."""
    want = RESPONDER if role == INITIATOR else INITIATOR
    for i, (w, by_round) in enumerate(candidates(v, rnd, kind)):
        if proof(prk(mid(w, kind, x), t), want) == theirs:
            if i == 0: return ("own",)
            return ("moved", w, proof(prk(mid(w, kind, x), t), role), by_round)
    return None

def finish(v_after_accept, kind, rnd, x, t):
    """session: key under the (possibly moved) value, then step; round: mixed, no key."""
    if kind == KIND_SESSION:
        return session_key(prk(mid(v_after_accept, kind, x), t)), step(v_after_accept)
    return None, mixed(v_after_accept, rnd)

# --------------------------------------------------------------------- comparison
def main(path):
    n = 0; bad = 0
    for line in open(path):
        f = line.split()
        if not f: continue
        tag, a = f[0], [bytes.fromhex(z) if z != "-" else b"" for z in f[1:]]
        n += 1
        def check(name, got, want):
            nonlocal bad
            if got != want:
                bad += 1
                if bad < 20: print("MISMATCH", tag, name, got.hex() if isinstance(got, bytes) else got, want.hex() if isinstance(want, bytes) else want)
        if tag == "D":   # v x fi fr rest r  | step kx0 kx1 mid0 mid1 prk0 mixed key pi pr
            v, x, fi, fr, rest, r, o_step, o_kx0, o_kx1, o_mid0, o_mid1, o_prk, o_mixed, o_key, o_pi, o_pr = a
            t = transcript(fi, fr, rest)
            check("step", step(v), o_step); check("kx0", kx(v, 0), o_kx0); check("kx1", kx(v, 1), o_kx1)
            check("mid0", mid(v, 0, x), o_mid0); check("mid1", mid(v, 1, r), o_mid1)
            p = prk(mid(v, 0, x), t)
            check("prk", p, o_prk); check("mixed", mixed(v, r), o_mixed)
            check("key", session_key(p), o_key)
            check("proof_i", proof(p, INITIATOR), o_pi); check("proof_r", proof(p, RESPONDER), o_pr)
        elif tag == "S":  # full session through the public API: v x fi fr rest | proof_r proof_i key value_after
            v, x, fi, fr, rest, o_pr, o_pi, o_key, o_after = a
            t = transcript(fi, fr, rest); p = prk(mid(v, 0, x), t)
            check("api proof_r", proof(p, RESPONDER), o_pr); check("api proof_i", proof(p, INITIATOR), o_pi)
            check("api key", session_key(p), o_key); check("api after", step(v), o_after)
        elif tag == "R":  # round's confirmation through the API: v r fi fr rest | proof_r proof_i value_after
            v, r, fi, fr, rest, o_pr, o_pi, o_after = a
            t = transcript(fi, fr, rest); p = prk(mid(v, 1, r), t)
            check("round proof_r", proof(p, RESPONDER), o_pr); check("round proof_i", proof(p, INITIATOR), o_pi)
            check("round after", mixed(v, r), o_after)
        elif tag == "V":  # joined context | value
            j, ctx, o = a
            check("round_value", round_value(j, ctx), o)
        elif tag == "X":  # context from structured fields: name later from to roadsenc | ctx
            name = int.from_bytes(a[0], "big"); later = a[1] == b"\x01"; frm, to = a[2], a[3]
            enc = a[4]; o = a[5]
            # roadsenc: nroads(1) then per road: nrel(1), rel(16 each), nmet(1), met, nsh(1), shaped
            i = 0; roads = []
            nr = enc[i]; i += 1
            for _ in range(nr):
                k = enc[i]; i += 1
                rel = []
                for _ in range(k):
                    rel.append((int.from_bytes(enc[i:i+8], "big"), int.from_bytes(enc[i+8:i+16], "big"))); i += 16
                nm = enc[i]; i += 1; met = list(enc[i:i+nm]); i += nm
                ns = enc[i]; i += 1; sh = list(enc[i:i+ns]); i += ns
                roads.append((rel, [m == 1 for m in met], [s == 1 for s in sh]))
            check("context", context(name, later, frm, to, roads), o)
        elif tag == "T":  # state: flags(5) value round | saved
            fl, v, r, o = a
            check("state", state(*fl, v, r if any(r) else None), o)
        elif tag == "A":  # accept: v r(or -) kind x fi fr rest role theirs | outcome
            v, r, kind, x, fi, fr, rest, role, theirs, outc = a
            t = transcript(fi, fr, rest)
            res = accept(v, r if r else None, kind[0], x, t, role[0], theirs)
            if res is None: enc = b"N"
            elif res[0] == "own": enc = b"O"
            else: enc = b"M" + res[1] + res[2] + bytes([1 if res[3] else 0])
            check("accept", enc, outc)
        elif tag == "F":  # finish after accept: v r kind x fi fr rest role theirs | key(or -) value_after
            v, r, kind, x, fi, fr, rest, role, theirs, okey, oafter = a
            t = transcript(fi, fr, rest)
            res = accept(v, r if r else None, kind[0], x, t, role[0], theirs)
            w = v if res[0] == "own" else res[1]
            rr = None if (res[0] == "moved" and res[3]) else (r if r else None)
            key, after = finish(w, kind[0], rr, x, t)
            check("finish key", key or b"", okey); check("finish after", after, oafter)
        else:
            print("unknown tag", tag); bad += 1
    print(f"{n} vectors, {bad} mismatches")
    return bad

if __name__ == "__main__":
    sys.exit(1 if main(sys.argv[1]) else 0)
