import sys
sys.path.insert(0, sys.argv[2] if len(sys.argv) > 2 else ".")
from link_py import *

def hx(s): return b"" if s == "-" else bytes.fromhex(s)
def H_(b): return b.hex() if b else "-"

counts = {}
bad = []
def ok(tag, cond, line):
    counts.setdefault(tag, [0, 0])
    counts[tag][0 if cond else 1] += 1
    if not cond: bad.append((tag, line[:160]))

lines = open(sys.argv[1]).read().splitlines()
for ln in lines:
    kind, rest = ln.split(" ", 1)
    if kind == "S":
        fl, val, rnd, saved = rest.split(" ")
        f = [int(c) for c in fl]
        ok("S.layout", state(*f, hx(val), hx(rnd)).hex() == saved, ln)
        continue
    left, right = rest.split(" | ")
    L, R = left.split(" "), right.split(" ")
    if kind == "P":
        v, x, fi, fr, rs, r = map(hx, L)
        t = transcript(fi, fr, rs)
        p0 = prk_under(v, 0, x, t)
        mine = [step(v), kx(v, 0), kx(v, 1), mid(v, 0, x), mid(v, 1, r), p0, mixed(v, r), session_key(p0), proof(p0, 1), proof(p0, 2)]
        names = ["step", "kx0", "kx1", "mid0", "mid1", "prk", "mixed", "key", "proofI", "proofR"]
        for nm, a, b in zip(names, mine, R):
            ok("P." + nm, a.hex() == b, ln)
    elif kind == "A":
        tag, a_init, hold = L[0], L[1] == "1", L[2] == "1"
        v, r, target, x, fi, fr, rs = map(hx, L[3:])
        pa, pb, res, fin, saved = R
        t = transcript(fi, fr, rs)
        my_role = ROLE_INIT if a_init else ROLE_RESP
        far_role = ROLE_RESP if a_init else ROLE_INIT
        # the far end's proof, made under its own value
        ok("A.far_proof", proof(prk_under(target, 0, x, t), far_role).hex() == pb, ln)
        ok("A.own_proof", proof(prk_under(v, 0, x, t), my_role).hex() == pa, ln)
        got = accept(v, r if hold else None, 0, x, t, my_role, hx(pb))
        if got is None:
            ok("A.accept", res == "Unconfirmed", ln)
            ok("A.finish", fin == "Unconfirmed", ln)
            exp_state = state(0, 1 if hold else 0, 1, 1, 0, v, r)
        else:
            how, newv, newp = got
            ok("A.accept", (res == "own") if how == "own" else (res == newp.hex()), ln)
            key, nxt = finish(newv, None, 0, x, t)
            ok("A.finish", fin == key.hex(), ln)
            held_after = hold and how != "mixed"
            exp_state = state(1, 1 if held_after else 0, 1, 1, 0, nxt, r)
        ok("A.state", exp_state.hex() == saved, ln)
    elif kind == "R":
        k = int(L[0]); v, r, fi, fr, rs = map(hx, L[1:])
        qa, qb, ra, rb, fa, fb, aval, saved = R
        t = transcript(fi, fr, rs)
        w = v
        for _ in range(k): w = step(w)
        ok("R.proofI", proof(prk_under(v, 1, r, t), 1).hex() == qa, ln)
        ok("R.proofR", proof(prk_under(w, 1, r, t), 2).hex() == qb, ln)
        got = accept(v, r, 1, r, t, ROLE_INIT, hx(qb))
        assert got is not None
        how, newv, newp = got
        ok("R.accept", (ra == "own") if how == "own" else ra == newp.hex(), ln)
        _, nxt = finish(newv, r, 1, r, t)
        ok("R.value", nxt.hex() == aval, ln)
        ok("R.state", state(1, 0, 0, 1, 0, nxt, r).hex() == saved, ln)
    elif kind == "C":
        rid, later = int(L[0]), L[1] == "1"
        frm, to, joined = hx(L[2]), hx(L[3]), hx(L[4])
        roads = []
        for rd in L[5].split("/"):
            rel, met, shp = rd.split(";")
            relays = [tuple(int(z) for z in q.split(":")) for q in rel.split(",")] if rel else []
            roads.append((relays, [c == "1" for c in met], [c == "1" for c in shp]))
        ctx, val, got = R
        mine = round_context(rid, later, frm, to, roads)
        ok("C.context", mine.hex() == ctx, ln)
        ok("C.value", round_value(joined, mine).hex() == val, ln)
        ok("C.joined", round_value(joined, mine).hex() == got, ln)

for k in sorted(counts): print(f"{k:14s} match {counts[k][0]:5d}  mismatch {counts[k][1]}")
for b in bad[:10]: print("MISMATCH", b)
