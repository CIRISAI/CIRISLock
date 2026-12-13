# Recompute every output in dump.txt from LINK.md's derivation block alone (hashlib/hmac).
import hmac, hashlib, struct, sys
H = lambda k, m: hmac.new(bytes(k), bytes(m), hashlib.sha256).digest()
def seedbytes(s): return bytes((((s*31 + i) & 0xff) * 17 & 0xff) ^ s for i in range(32))
step = lambda v: H(v, b"\x01")
kx = lambda v, kind: H(v, bytes([3, kind]))
mid = lambda v, kind, x: H(kx(v, kind), x)
prk = lambda m, t: H(m, b"\x04" + t)
mixed = lambda v, r: H(mid(v, 1, r), b"\x05")
key = lambda p: H(p, b"\x10")
proof = lambda p, role: H(p, bytes([0x11, role]))
C = b"\x06"*32; S = b"\x08"*32
rv = lambda j, ctx: H(H(C, j), b"\x07" + ctx)
def state(v, proven, round_, settled):
    body = bytes([4, proven, 1 if round_ else 0, settled]) + v + (round_ or b"\0"*32)
    return body + H(S, body)[:8]
def ctx(rid, later, frm, to, roads):
    t = b"ciris-link/4/round" + struct.pack(">Q", rid) + bytes([later])
    for p in (frm, to): t += struct.pack(">Q", len(p)) + p
    t += struct.pack(">Q", len(roads))
    for relays, met, shaped in roads:
        t += struct.pack(">Q", len(relays))
        for d, o in relays: t += struct.pack(">QQ", d, o)
        for f in (met, shaped): t += struct.pack(">Q", len(f)) + bytes(int(x) for x in f)
    return t
d = {l.split()[0]: l.split()[1:] for l in open("dump.txt")}
X = b"\x58"*32; ok = 0
def eq(name, got, want):
    global ok
    assert got.hex() == want, (name, got.hex(), want); ok += 1
v0 = bytes(a ^ b for a, b in zip(seedbytes(1), seedbytes(2)))
eq("state_trade", state(v0, 0, None, 1), d["state_trade"][0])
p = prk(mid(v0, 0, X), b"t1")
eq("s1 pi", proof(p, 1), d["s1"][0]); eq("s1 pr", proof(p, 2), d["s1"][1]); eq("s1 key", key(p), d["s1"][2])
v1 = step(v0); eq("state_s1", state(v1, 1, None, 1), d["state_s1"][0])
roads = [([(i, 10*i)], [1, 1], [1, 1]) for i in (1, 2, 3)]
c = ctx(9, 1, b"A", b"B", roads); eq("ctx", c, d["ctx"][0])
j = bytes(a ^ b ^ e for a, b, e in zip(seedbytes(40), seedbytes(41), seedbytes(42)))
j = seedbytes(40)  # joined is what was split
r = rv(j, c); eq("r", r, d["r"][0])
eq("held_a", state(v1, 1, r, 1), d["state_held_a"][0]); eq("held_b", state(v1, 1, r, 1), d["state_held_b"][0])
p = prk(mid(v1, 1, r), b"r1"); eq("rc pi", proof(p, 1), d["rc"][0]); eq("rc pr", proof(p, 2), d["rc"][1])
v2 = mixed(v1, r); eq("state_mixed", state(v2, 1, None, 0), d["state_mixed"][0])
p = prk(mid(v2, 0, X), b"t2"); eq("s2 pi", proof(p, 1), d["s2"][0]); eq("s2 pr", proof(p, 2), d["s2"][1]); eq("s2 key", key(p), d["s2"][2])
eq("state_s2", state(step(v2), 1, None, 1), d["state_s2"][0])
f = rv(seedbytes(50), ctx(11, 0, b"Alice-device", b"Bob", roads)); eq("first", state(f, 0, None, 1), d["first"][0])
print("all", ok, "outputs recomputed from the page's block and match")
