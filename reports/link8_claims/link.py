# Independent implementation of LINK.md's derivations, from the page alone. Standard library only.
import hmac as _h, hashlib, struct

def H(k, m):
    assert len(k) == 32
    return _h.new(k, m, hashlib.sha256).digest()

C = bytes([0x06]) * 32
S = bytes([0x08]) * 32
SESSION, ROUND = 0, 1
INIT, RESP = 1, 2
SEARCH = 4

def step(v): return H(v, b'\x01')
def kx(v, kind): return H(v, bytes([0x03, kind]))
def mid(v, kind, x): return H(kx(v, kind), x)
def u64(n): return struct.pack('>Q', n)
def transcript(fi, fr, rest): return u64(len(fi)) + fi + u64(len(fr)) + fr + rest
def prk(m, t): return H(m, b'\x04' + t)
def mixed(v, r): return H(mid(v, ROUND, r), b'\x05')
def session_key(p): return H(p, b'\x10')
def proof(p, role): return H(p, bytes([0x11, role]))

def context(rid, later, frm, to, roads):
    # roads: list of (relays [(device, owner)], met [bool], shaped [bool])
    c = b'ciris-link/round' + u64(rid) + bytes([1 if later else 0])
    c += u64(len(frm)) + frm + u64(len(to)) + to + u64(len(roads))
    for relays, met, shaped in roads:
        c += u64(len(relays))
        for d, o in relays: c += u64(d) + u64(o)
        c += u64(len(met)) + bytes(1 if m else 0 for m in met)
        c += u64(len(shaped)) + bytes(1 if s else 0 for s in shaped)
    return c

def round_value(joined, ctx): return H(H(C, joined), b'\x07' + ctx)

def state(proven, held, settled, strong, frozen, value, rnd):
    body = bytes([6, proven, held, settled, strong, frozen]) + value + (rnd if held else bytes(32))
    return body + H(S, body)[:8]

def load(b):
    if len(b) != 78: return 'Damaged'
    if H(S, b[:70])[:8] != b[70:]: return 'Damaged'
    if b[0] != 6 or any(f > 1 for f in b[1:6]) or (b[2] == 1 and b[3] == 0): return 'Malformed'
    if b[5] == 1 and (b[1] == 1 or b[4] == 1): return 'Malformed'
    if b[6:38] == bytes(32) or (b[2] == 1) == (b[38:70] == bytes(32)): return 'Malformed'
    return 'ok'

def search(v, r_held, kind, x, t, theirs, role_far):
    """Returns ('own',None) | ('moved', newvalue, by_round) | ('no',)"""
    cands = [(v, False)]
    w = v
    for _ in range(SEARCH):
        w = step(w); cands.append((w, False))
    if kind == SESSION and r_held is not None:
        for b in range(SEARCH + 1):
            base = v
            for _ in range(b): base = step(base)
            m = mixed(base, r_held)
            for a in range(SEARCH + 1 - b):
                cands.append((m, True)); m = step(m)
    for i, (c, by) in enumerate(cands):
        if proof(prk(mid(c, kind, x), t), role_far) == theirs:
            return ('own',) if i == 0 else ('moved', c, by)
    return ('no',)
