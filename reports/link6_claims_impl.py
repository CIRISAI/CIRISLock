"""An independent implementation of the derivations of LINK.md, written from the page alone
(its section "The whole of it" and its table "The bytes"), Python standard library only.

Where the page leaves a choice open, the choice made here is marked GUESS.
"""
import hashlib
import hmac as _hmac

def H(k: bytes, m: bytes) -> bytes:
    assert len(k) == 32
    return _hmac.new(k, m, hashlib.sha256).digest()

T_STEP, T_KX, T_PRK, T_MIXED, T_CTX, T_KEY, T_PROOF = 0x01, 0x03, 0x04, 0x05, 0x07, 0x10, 0x11
KIND_SESSION, KIND_ROUND = 0x00, 0x01
ROLE_INIT, ROLE_RESP = 0x01, 0x02
C = bytes([0x06]) * 32
S = bytes([0x08]) * 32
SEARCH = 4

def step(v): return H(v, bytes([T_STEP]))
def kx(v, kind): return H(v, bytes([T_KX, kind]))
def mid(v, kind, x): return H(kx(v, kind), x)

# GUESS: the page gives "8 bytes" for the two lengths in a transcript but states the byte order
# only for "every multi-byte number in a context". Big-endian is assumed here too.
def transcript(fi, fr, rest, order="big"):
    return len(fi).to_bytes(8, order) + fi + len(fr).to_bytes(8, order) + fr + rest

def prk(m, t): return H(m, bytes([T_PRK]) + t)
def mixed(v, r): return H(mid(v, KIND_ROUND, r), bytes([T_MIXED]))
def session_key(p): return H(p, bytes([T_KEY]))
def proof(p, role): return H(p, bytes([T_PROOF, role]))
def prk_under(v, kind, x, t): return prk(mid(v, kind, x), t)

def round_value(joined, context): return H(H(C, joined), bytes([T_CTX]) + context)

def u64(n): return n.to_bytes(8, "big")

def round_context(round_id, later, frm, to, roads):
    """roads: list of (relays, met, shaped); relays a list of (device, owner)."""
    t = b"ciris-link/round"
    assert len(t) == 16
    t += u64(round_id) + bytes([1 if later else 0])
    t += u64(len(frm)) + frm + u64(len(to)) + to
    t += u64(len(roads))
    for relays, met, shaped in roads:
        t += u64(len(relays))
        for dev, own in relays:
            t += u64(dev) + u64(own)
        t += u64(len(met)) + bytes(1 if f else 0 for f in met)
        t += u64(len(shaped)) + bytes(1 if f else 0 for f in shaped)
    return t

def state(proven, held, settled, strong, frozen, value, rnd):
    body = bytes([0x06, proven, held, settled, strong, frozen]) + value + (rnd if held else bytes(32))
    assert len(body) == 70
    return body + H(S, body)[:8]

def candidates(v, rnd, kind):
    """In the order the page gives: own, the 4 that follow, then step^a(mixed(step^b v, r)) for
    a + b <= 4. GUESS: the page's table says the mixed values are tried when a round is held; its
    prose says "also when an end looks ... from inside a session". Here they are tried only in a
    session, and only when a round is held."""
    out = [("own", v)]
    w = v
    for _ in range(SEARCH):
        w = step(w)
        out.append(("step", w))
    if rnd is not None and kind == KIND_SESSION:
        base = v
        for b in range(SEARCH + 1):
            m = mixed(base, rnd)
            for a in range(SEARCH + 1 - b):
                out.append(("mixed", m))
                m = step(m)
            base = step(base)
    return out

def accept(v, rnd, kind, x, t, my_role, theirs):
    """Returns None (no match), ("own", v) or (how, new_value, new_proof)."""
    want = ROLE_RESP if my_role == ROLE_INIT else ROLE_INIT
    for how, c in candidates(v, rnd, kind):
        p = prk_under(c, kind, x, t)
        if proof(p, want) == theirs:
            if how == "own":
                return ("own", c, None)
            return (how, c, proof(p, my_role))
    return None

def finish(v, rnd, kind, x, t):
    """Session: (key, step(v)). Round: (None, mixed(v, r))."""
    if kind == KIND_ROUND:
        return None, mixed(v, rnd)
    return session_key(prk_under(v, kind, x, t)), step(v)
