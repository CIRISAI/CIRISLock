# Independent implementation of LINK.md "The whole of it" and "The bytes", from the page alone.
import hashlib, hmac as _h, sys
def H(k, m): assert len(k) == 32; return _h.new(k, m, hashlib.sha256).digest()
def fill(seed, n): return bytes((((i * 37 + seed) & 0xff) * 13 & 0xff) ^ seed for i in range(n))
def u64(n): return n.to_bytes(8, 'big')
SESSION, ROUNDK = b'\x00', b'\x01'
INIT, RESP = b'\x01', b'\x02'
C, S = b'\x06' * 32, b'\x08' * 32
step = lambda v: H(v, b'\x01')
kx = lambda v, kind: H(v, b'\x03' + kind)
mid = lambda v, kind, x: H(kx(v, kind), x)
def transcript(fi, fr, rest): return u64(len(fi)) + fi + u64(len(fr)) + fr + rest
prk = lambda v, kind, x, t: H(mid(v, kind, x), b'\x04' + t)
# The page leaves the kind of `mid` in `mixed` implicit; reading: the round's confirmation kind.
mixed = lambda v, r: H(mid(v, ROUNDK, r), b'\x05')
key = lambda p: H(p, b'\x10')
proof = lambda p, role: H(p, b'\x11' + role)
def context(rid, later, frm, to, roads):
    t = b'ciris-link/round' + u64(rid) + (b'\x01' if later else b'\x00')
    for part in (frm, to): t += u64(len(part)) + part
    t += u64(len(roads))
    for relays, met, shaped in roads:
        t += u64(len(relays))
        for d, o in relays: t += u64(d) + u64(o)
        for fl in (met, shaped): t += u64(len(fl)) + bytes(1 if f else 0 for f in fl)
    return t
round_value = lambda j, ctx: H(H(C, j), b'\x07' + ctx)
def state(proven, round_, settled, v):
    body = bytes([4, proven, 1 if round_ else 0, settled]) + v + (round_ or bytes(32))
    return body + H(S, body)[:8]
# the 20 candidates of accept, as I read the page: own, 4 following, 15 "had a round been mixed in"
def candidates(v, r):
    out = [('own', v)]
    w = v
    for i in range(4): w = step(w); out.append(('fwd', w))
    if r is not None:
        base = v
        for b in range(5):
            m = mixed(base, r)
            for a in range(b, 5): out.append(('mix', m)); m = step(m)
            base = step(base)
    return out
def accept(v, r, kind, x, t, wantrole, p):
    for tag, w in candidates(v, r if kind == SESSION else None):
        if proof(prk(w, kind, x, t), wantrole) == p: return tag, w
    return None, None

d = {}
for line in open(sys.argv[1]):
    _, n, h = line.split(); d[n] = bytes.fromhex(h)
ok = fails = 0
def chk(n, val):
    global ok, fails
    if d[n] == val: ok += 1
    else: fails += 1; print('MISMATCH', n, d[n].hex(), val.hex())
for n in list(d):
    if n.startswith('sha'): L = int(n[3:]); chk(n, hashlib.sha256(fill(L % 251, L)).digest())
    if n.startswith('hmac'): L = int(n[4:]); chk(n, H(fill(L % 200, 32), fill(L % 251, L)))
ma, mb = fill(1, 32), fill(2, 32)
v = bytes(x ^ y for x, y in zip(ma, mb)); chk('v0', v)
fa, fb, x, t = fill(10, 16), fill(11, 20), fill(12, 32), b'names:A,B'
T = transcript(fa, fb, t); p = prk(v, SESSION, x, T)
chk('s1_pb', proof(p, RESP)); chk('s1_pa', proof(p, INIT)); chk('s1_key', key(p)); v = step(v); chk('v1', v)
fa, fb, x, t = fill(20, 17), fill(21, 16), fill(22, 40), b'names:A,B;2'
T = transcript(fa, fb, t); p = prk(v, SESSION, x, T)
chk('s2_pb', proof(p, RESP)); chk('s2_pa', proof(p, INIT)); chk('s2_key', key(p)); va = step(v); vb = v; chk('a_v2', va)
fb_, fa_, x, t = fill(30, 16), fill(31, 16), fill(32, 33), b'names:B,A;3'
T = transcript(fb_, fa_, t)
chk('s3_pa', proof(prk(va, SESSION, x, T), RESP)); chk('s3_pb', proof(prk(vb, SESSION, x, T), INIT))
tag, w = accept(vb, None, SESSION, x, T, RESP, d['s3_pa']); assert tag == 'fwd'
chk('s3_pb2', proof(prk(w, SESSION, x, T), INIT)); chk('s3_key', key(prk(va, SESSION, x, T)))
v = step(va); chk('v3', v)
roads = [([(0x0102030405060708, 9)], [1, 0], [1, 1]), ([(2, 20), (3, 30)], [1, 1, 1], [0, 1, 1]), ([(4, 40)], [1, 1], [1, 1])]
cl = context(77, True, b'device-A', b'dev-B', roads); chk('ctx_later', cl)
j = fill(40, 32); r = round_value(j, cl); chk('r_later', r)
cf = context(77, False, b'device-A', b'dev-B', roads); chk('ctx_first', cf); chk('r_first', round_value(j, cf))
chk('a_state_held', state(1, r, 1, v))
fa, fb, t = fill(50, 16), fill(51, 16), b'names:A,B;r'
T = transcript(fa, fb, t); p = prk(v, ROUNDK, r, T)
chk('r_pb', proof(p, RESP)); chk('r_pa', proof(p, INIT)); am = mixed(v, r); chk('a_mixed', am)
chk('a_state_mixed', state(1, None, 0, am))
fa, fb, x, t = fill(60, 16), fill(61, 16), fill(62, 32), b'names:A,B;5'
T = transcript(fa, fb, t)
chk('s5_pb', proof(prk(v, SESSION, x, T), RESP)); chk('s5_pa', proof(prk(am, SESSION, x, T), INIT))
tag, w = accept(v, r, SESSION, x, T, INIT, d['s5_pa']); assert tag == 'mix' and w == am
chk('s5_pb2', proof(prk(am, SESSION, x, T), RESP)); chk('s5_key', key(prk(am, SESSION, x, T)))
fin = step(am); chk('a_state_end', state(1, None, 1, fin)); chk('b_state_end', state(1, None, 1, fin))
print('ok', ok, 'mismatch', fails)
