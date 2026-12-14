#!/usr/bin/env python3
"""Independent implementation of every CIRISLink derivation, written from LINK.md alone
(its derivations table and its bytes table). Standard library only.

  gen  <cases-file>                 write random cases for the Rust dump test
  check <cases-file> <rust-out>     recompute every case and compare with the reference
"""
import hashlib, hmac as _hmac, random, sys

def H(k: bytes, m: bytes) -> bytes:
    assert len(k) == 32
    return _hmac.new(k, m, hashlib.sha256).digest()

def be8(n: int) -> bytes: return n.to_bytes(8, 'big')

# ---- the derivations, from "The whole of it" and "The bytes"
SESSION, ROUNDK = 0x00, 0x01
INIT, RESP = 0x01, 0x02
C = bytes([0x06]) * 32
S = bytes([0x08]) * 32

def step(v):            return H(v, b'\x01')
def kx(v, kind):        return H(v, bytes([0x03, kind]))
def mid(v, kind, x):    return H(kx(v, kind), x)
def transcript(fi, fr, rest): return be8(len(fi)) + fi + be8(len(fr)) + fr + rest
def prk(m, t):          return H(m, b'\x04' + t)
def mixed(v, r):        return H(mid(v, ROUNDK, r), b'\x05')
def session_key(p):     return H(p, b'\x10')
def proof(p, role):     return H(p, bytes([0x11, role]))
def prk_under(v, kind, x, t): return prk(mid(v, kind, x), t)

def context(round_id, later, frm, to, roads):
    t = b'ciris-link/round' + be8(round_id) + bytes([1 if later else 0])
    for part in (frm, to): t += be8(len(part)) + part
    t += be8(len(roads))
    for relays, met, shaped in roads:
        t += be8(len(relays))
        for dev, own in relays: t += be8(dev) + be8(own)
        for flags in (met, shaped):
            t += be8(len(flags)) + bytes(1 if f else 0 for f in flags)
    return t

def round_value(joined, ctx): return H(H(C, joined), b'\x07' + ctx)

def state(proven, held, settled, strong, frozen, value, rnd):
    body = bytes([0x06, proven, held, settled, strong, frozen]) + value + (rnd if held else bytes(32))
    return body + H(S, body)[:8]

# ---- the search of `accept`, from the paragraph under the derivations and the operations table
def candidates(v, rnd, session):
    """(value, by_round) in the page's order: own, the 4 that follow, then the mixed ones."""
    out = [(v, False)]
    w = v
    for _ in range(4): w = step(w); out.append((w, False))
    if session and rnd is not None:
        for b in range(5):
            base = v
            for _ in range(b): base = step(base)
            m = mixed(base, rnd)
            for a in range(5 - b):
                out.append((m, True)); m = step(m)
    return out

def accept_expect(role, kind, v, rnd, x, fi, fr, rest, theirs):
    t = transcript(fi, fr, rest)
    want = RESP if role == INIT else INIT
    if theirs == proof(prk_under(v, kind, x, t), role): return ('err',)
    for i, (w, by_round) in enumerate(candidates(v, rnd, kind == SESSION)):
        p = prk_under(w, kind, x, t)
        if proof(p, want) == theirs:
            if i == 0: return ('none', w, rnd, True, p)
            held = None if by_round else rnd
            return ('some', w, held, not by_round, p, proof(p, role))
    return ('err',)

# ---- case generation
def rb(rng, n): return bytes(rng.getrandbits(8) for _ in range(n))

def gen(path, n=400, seed=7):
    rng = random.Random(seed)
    L = []
    for _ in range(n):
        kind = rng.choice([SESSION, ROUNDK])
        v, r = rb(rng, 32), rb(rng, 32)
        x = rb(rng, rng.choice([32, 33, 64, 100]))
        fi, fr = rb(rng, rng.choice([16, 17, 32])), rb(rng, rng.choice([16, 24, 40]))
        rest = rb(rng, rng.choice([0, 1, 5, 60, 200]))
        L.append('D %d %s %s %s %s %s %s' % (kind, v.hex(), x.hex(), fi.hex(), fr.hex(), rest.hex() or '-', r.hex()))
    for _ in range(n):
        joined = rb(rng, 32); rid = rng.getrandbits(64); later = rng.random() < .5
        frm, to = rb(rng, rng.choice([0, 1, 8, 20])), rb(rng, rng.choice([0, 3, 8]))
        roads = []
        for _ in range(rng.choice([0, 1, 2, 3, 5])):
            k = rng.choice([0, 1, 2, 4])
            relays = [(rng.getrandbits(64), rng.getrandbits(64)) for _ in range(k)]
            met = [rng.random() < .7 for _ in range(rng.choice([k + 1, k, 0, 3]))]
            shaped = [rng.random() < .7 for _ in range(rng.choice([k + 1, k + 2, 1]))]
            roads.append((relays, met, shaped))
        enc = '|'.join(','.join('%x.%x' % rr for rr in relays) + '/' + ''.join('1' if f else '0' for f in met)
                       + '/' + ''.join('1' if f else '0' for f in shaped) for relays, met, shaped in roads)
        L.append('R %s %x %d %s %s %s' % (joined.hex(), rid, later, frm.hex() or '-', to.hex() or '-', enc or '-'))
    for _ in range(n):
        held = rng.random() < .5
        settled = 1 if held else rng.choice([0, 1])
        frozen = rng.random() < .2
        proven = 0 if frozen else rng.choice([0, 1])
        strong = 0 if frozen else rng.choice([0, 1])
        L.append('S %d %d %d %d %d %s %s' % (proven, held, settled, strong, frozen, rb(rng, 32).hex(), rb(rng, 32).hex()))
    for _ in range(n):
        role = rng.choice([INIT, RESP]); kind = rng.choice([SESSION, ROUNDK])
        has = kind == ROUNDK or rng.random() < .6
        v, r = rb(rng, 32), rb(rng, 32)
        x = r if kind == ROUNDK else rb(rng, rng.choice([32, 48]))
        fi, fr, rest = rb(rng, 16), rb(rng, 16), rb(rng, rng.choice([0, 9, 33]))
        t = transcript(fi, fr, rest)
        want = RESP if role == INIT else INIT
        # the far end's value: on this chain a steps on, or mixed after b steps and then a steps
        mode = rng.choice(['chain', 'mixed', 'junk', 'own', 'far'])
        a, b = rng.randrange(0, 6), rng.randrange(0, 6)
        if mode == 'chain' or mode == 'far':
            w = v
            for _ in range(a if mode == 'chain' else 5 + a): w = step(w)
            theirs = proof(prk_under(w, kind, x, t), want)
        elif mode == 'mixed':
            base = v
            for _ in range(b): base = step(base)
            w = mixed(base, r)
            for _ in range(a): w = step(w)
            theirs = proof(prk_under(w, kind, x, t), want)
        elif mode == 'own':
            theirs = proof(prk_under(v, kind, x, t), role)
        else:
            theirs = rb(rng, 32)
        L.append('A %d %d %s %d %s %s %s %s %s %s' % (role, kind, v.hex(), has, r.hex(), x.hex(), fi.hex(), fr.hex(), rest.hex() or '-', theirs.hex()))
    open(path, 'w').write('\n'.join(L) + '\n')

def unhex(s): return b'' if s == '-' else bytes.fromhex(s)

def check(cases, out):
    C_ = open(cases).read().split('\n'); O = open(out).read().split('\n')
    C_ = [c for c in C_ if c]; O = [o for o in O if o]
    assert len(C_) == len(O), (len(C_), len(O))
    bad = 0; counts = {}
    for c, o in zip(C_, O):
        f = c.split(' '); g = o.split(' ')
        tag = f[0]; counts[tag] = counts.get(tag, 0) + 1
        if tag == 'D':
            kind = int(f[1]); v, x, fi, fr, rest, r = (unhex(z) for z in f[2:8])
            t = transcript(fi, fr, rest)
            m = mid(v, kind, x); p = prk(m, t)
            want = [step(v), kx(v, kind), m, p, mixed(v, r), session_key(p), proof(p, INIT), proof(p, RESP), t]
            got = [unhex(z) for z in g[1:]]
        elif tag == 'R':
            joined = unhex(f[1]); rid = int(f[2], 16); later = f[3] == '1'; frm, to = unhex(f[4]), unhex(f[5])
            roads = []
            if f[6] != '-':
                for part in f[6].split('|'):
                    rel, met, sh = part.split('/')
                    relays = [tuple(int(q, 16) for q in z.split('.')) for z in rel.split(',') if z]
                    roads.append((relays, [ch == '1' for ch in met], [ch == '1' for ch in sh]))
            ctx = context(rid, later, frm, to, roads)
            want = [ctx, round_value(joined, ctx)]
            got = [unhex(z) for z in g[1:]]
        elif tag == 'S':
            pv, hd, st, sg, fz = (int(z) for z in f[1:6]); val, rnd = unhex(f[6]), unhex(f[7])
            want = [state(pv, hd, st, sg, fz, val, rnd)]
            got = [unhex(z) for z in g[1:]]
        elif tag == 'A':
            role, kind = int(f[1]), int(f[2]); v = unhex(f[3]); has = f[4] == '1'; r = unhex(f[5])
            x, fi, fr, rest, theirs = (unhex(z) for z in f[6:11])
            e = accept_expect(role, kind, v, r if has else None, x, fi, fr, rest, theirs)
            # the reference's line: outcome, value after accept, round held after finish,
            # settled after finish, key from finish, value after finish
            if e[0] == 'err':
                want = ['err', v.hex(), r.hex() if has else '-', '1', '-', '-']
            else:
                w, held, p = e[1], e[2], e[4]
                if kind == SESSION: key, after, settled = session_key(p).hex(), step(w).hex(), '1'
                else: key, after, settled, held = '-', mixed(w, held).hex(), '0', None
                head = 'none' if e[0] == 'none' else 'some:' + e[5].hex()
                want = [head, w.hex(), held.hex() if held else '-', settled, key, after]
            if want != g[1:]:
                bad += 1
                if bad < 10: print('MISMATCH', c, '\n want', want, '\n got ', g[1:])
            continue
        if want != got:
            bad += 1
            if bad < 10: print('MISMATCH', c, '\n want', [w.hex() for w in want], '\n got ', [z.hex() for z in got])
    print('cases', counts, 'mismatches', bad)
    return bad

if __name__ == '__main__':
    if sys.argv[1] == 'gen': gen(sys.argv[2])
    else: sys.exit(1 if check(sys.argv[2], sys.argv[3]) else 0)
