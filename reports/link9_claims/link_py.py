"""An independent implementation of CIRISLink's derivations, written from LINK.md alone
(its "The whole of it" block, its bytes table and its operation table). Standard library only."""
import hmac, hashlib

def H(k, m):
    assert len(k) == 32
    return hmac.new(bytes(k), bytes(m), hashlib.sha256).digest()

def be8(n): return n.to_bytes(8, 'big')

# -- tags, from the bytes table
T_STEP, T_KX, T_PRK, T_MIXED, T_CTX, T_KEY, T_PROOF = 0x01, 0x03, 0x04, 0x05, 0x07, 0x10, 0x11
KIND_SESSION, KIND_ROUND = 0x00, 0x01
INITIATOR, RESPONDER = 0x01, 0x02
C = b'\x06' * 32
S = b'\x08' * 32
SEARCH = 4

def step(v):            return H(v, bytes([T_STEP]))
def kx(v, kind):        return H(v, bytes([T_KX, kind]))
def mid(v, kind, x):    return H(kx(v, kind), x)
def prk(m, transcript): return H(m, bytes([T_PRK]) + transcript)
def mixed(v, r):        return H(mid(v, KIND_ROUND, r), bytes([T_MIXED]))
def session_key(p):     return H(p, bytes([T_KEY]))
def proof(p, role):     return H(p, bytes([T_PROOF, role]))
def round_value(joined, context): return H(H(C, joined), bytes([T_CTX]) + context)
def check(body70):      return H(S, body70)[:8]

def transcript(fi, fr, rest):
    return be8(len(fi)) + fi + be8(len(fr)) + fr + rest

def context(name, later, frm, to, roads):
    """roads: list of (relays [(device:int, owner:int)], met [bool], shaped [bool])."""
    t = b'ciris-link/round'
    assert len(t) == 16
    t += be8(name) + bytes([1 if later else 0])
    t += be8(len(frm)) + frm + be8(len(to)) + to
    t += be8(len(roads))
    for relays, met, shaped in roads:
        t += be8(len(relays))
        for d, o in relays: t += be8(d) + be8(o)
        t += be8(len(met)) + bytes(1 if m else 0 for m in met)
        t += be8(len(shaped)) + bytes(1 if s else 0 for s in shaped)
    return t

def save(proven, held, settled, strong, frozen, value, rnd):
    body = bytes([0x06, proven, held, settled, strong, frozen]) + value + (rnd if rnd is not None else b'\0' * 32)
    assert len(body) == 70
    return body + check(body)

def load(b):
    """Returns ('Ok', fields) or ('Err', name), by the page's rules (operation table, `save`, `load`)."""
    if len(b) != 78: return ('Err', 'Damaged')
    if check(b[:70]) != b[70:]: return ('Err', 'Damaged')
    layout, proven, held, settled, strong, frozen = b[0:6]
    value, rnd = b[6:38], b[38:70]
    if layout != 6: return ('Err', 'Malformed')
    if any(f > 1 for f in b[1:6]): return ('Err', 'Malformed')
    if held == 1 and settled == 0: return ('Err', 'Malformed')       # a round held by a state that is not settled
    if frozen == 1 and (proven == 1 or strong == 1): return ('Err', 'Malformed')
    if value == b'\0' * 32: return ('Err', 'Malformed')
    if (held == 1) == (rnd == b'\0' * 32): return ('Err', 'Malformed')
    return ('Ok', (proven, held, settled, strong, frozen, value, rnd if held else None))

def candidates(v, kind, rnd):
    """What `accept` tries, in the page's order: own, the 4 that follow, then (a session that
    holds a round) step^a(mixed(step^b v, r)) for a + b <= 4. The page does not fix the order of
    the last 15; this guesses b outer, a inner."""
    out = [(v, 'own')]
    w = v
    for _ in range(SEARCH):
        w = step(w); out.append((w, 'ahead'))
    if kind == KIND_SESSION and rnd is not None:
        base = v
        for b in range(SEARCH + 1):
            m = mixed(base, rnd)
            for a in range(SEARCH + 1 - b):
                out.append((m, 'mixed'))
                m = step(m)
            base = step(base)
    return out

def accept(v, kind, x, T, role, rnd, theirs):
    """The far end's proof `theirs`, looked at by an end of `role` at value v. Returns
    (matched, new_value, by_round, new_proof_or_None)."""
    want = INITIATOR if role == RESPONDER else RESPONDER
    for val, how in candidates(v, kind, rnd):
        p = prk(mid(val, kind, x), T)
        if proof(p, want) == theirs:
            if how == 'own': return (True, v, False, None)
            return (True, val, how == 'mixed', proof(p, role))
    return (False, v, False, None)

def finish(v_now, kind, x, T, rnd):
    """After a confirmed attempt at value v_now: (key or None, next value)."""
    if kind == KIND_ROUND: return (None, mixed(v_now, rnd))
    return (session_key(prk(mid(v_now, kind, x), T)), step(v_now))
