"""An independent implementation of CIRISLink's derivations, from LINK.md alone (v12)."""
import hmac as _h, hashlib, struct

def H(k, m): assert len(k) == 32; return _h.new(k, m, hashlib.sha256).digest()
def be8(n): return struct.pack('>Q', n)
C = b'\x06' * 32
S = b'\x08' * 32
SESSION, ROUND = 0, 1
INITIATOR, RESPONDER = 1, 2
SEARCH = 4

def step(v): return H(v, b'\x01')
def kx(v, kind): return H(v, bytes([0x03, kind]))
def mid(v, kind, x): return H(kx(v, kind), x)
def transcript(fi, fr, rest): return be8(len(fi)) + fi + be8(len(fr)) + fr + rest
def prk(m, t): return H(m, b'\x04' + t)
def mixed(v, r): return H(mid(v, ROUND, r), b'\x05')
def session_key(p): return H(p, b'\x10')
def proof(p, role): return H(p, bytes([0x11, role]))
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
def state(flags, v, r):
    body = bytes([6]) + bytes(flags) + v + (r if r is not None else b'\x00' * 32)
    return body + H(S, body)[:8]
def candidates(v, r, kind, held):
    """(value, by_round) in the order the page gives: own, 4 following, then the 15 mixed."""
    out = [(v, False)]
    w = v
    for _ in range(SEARCH): w = step(w); out.append((w, False))
    if kind == SESSION and held:
        for b in range(SEARCH + 1):
            base = v
            for _ in range(b): base = step(base)
            m = mixed(base, r)
            for a in range(SEARCH + 1 - b):
                out.append((m, True)); m = step(m)
    return out
