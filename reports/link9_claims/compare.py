import sys
sys.path.insert(0, sys.argv[2] if len(sys.argv) > 2 else '.')
from link_py import *

def h(s): return b'' if s == '-' else bytes.fromhex(s)
bad = {}
def miss(kind, msg):
    bad.setdefault(kind, []).append(msg)

counts = {}
for line in open(sys.argv[1]):
    line = line.rstrip('\n')
    tag = line[0]
    counts[tag] = counts.get(tag, 0) + 1
    lhs, rhs = line[2:].split(' | ')
    if tag == 'D':
        v, kind, x, fi, fr, rest, r = lhs.split(' ')
        v, kind, x, fi, fr, rest, r = h(v), int(kind), h(x), h(fi), h(fr), h(rest), h(r)
        st, k, m, t, p, mx, key, pi, pr = [h(z) for z in rhs.split(' ')]
        T = transcript(fi, fr, rest)
        mm = mid(v, kind, x); pp = prk(mm, T)
        mine = [step(v), kx(v, kind), mm, T, pp, mixed(v, r), session_key(pp), proof(pp, INITIATOR), proof(pp, RESPONDER)]
        names = ['step', 'kx', 'mid', 'transcript', 'prk', 'mixed', 'key', 'proof_i', 'proof_r']
        for n_, a, b in zip(names, mine, [st, k, m, t, p, mx, key, pi, pr]):
            if a != b: miss('D.' + n_, lhs[:40])
    elif tag == 'R':
        # joined name later from to [roads] | ctx value
        joined, name, later, frm, to, rest = lhs.split(' ', 5)
        enc = rest[1:-1]
        roads = []
        if enc:
            for rd in enc.split('/'):
                rel, met, shp = rd.split(';')
                relays = [tuple(int(z) for z in pr.split(':')) for pr in rel.split(',')] if rel else []
                roads.append((relays, [c == '1' for c in met], [c == '1' for c in shp]))
        ctx, val = [h(z) for z in rhs.split(' ')]
        mc = context(int(name), later == '1', h(frm), h(to), roads)
        if mc != ctx: miss('R.context', lhs[:60])
        if round_value(h(joined), mc) != val: miss('R.value', lhs[:60])
    elif tag == 'S':
        pv, held, settled, strong, frozen, value, rnd = lhs.split(' ')
        st = save(int(pv), int(held), int(settled), int(strong), int(frozen), h(value), None if rnd == '-' else h(rnd))
        if st != h(rhs): miss('S.save', lhs[:60])
    elif tag == 'L':
        b = h(lhs)
        mine = load(b)
        got = rhs.split(' ')
        if got[0] == 'err':
            if mine != ('Err', got[1]): miss('L.load', f'{lhs[:20]}.. ref={rhs} mine={mine}')
        else:
            pv, held, settled, strong, frozen, value, rnd = got[1:]
            exp = ('Ok', (int(pv), int(held), int(settled), int(strong), int(frozen), h(value), None if rnd == '-' else h(rnd)))
            if mine != exp: miss('L.load', f'{lhs[:20]}.. ref={rhs[:30]} mine={str(mine)[:60]}')
    elif tag == 'A':
        u, w, how, round_kind, held, r, me_init, x, fi, fr = lhs.split(' ')
        rest, mine_p, theirs, res, after_v, after_r, after_settled, fin, fin_v, fin_r = rhs.split(' ')
        u, w, r, x, fi, fr, rest = h(u), h(w), h(r), h(x), h(fi), h(fr), h(rest)
        kind = KIND_ROUND if round_kind == '1' else KIND_SESSION
        role = INITIATOR if me_init == '1' else RESPONDER
        other = RESPONDER if role == INITIATOR else INITIATOR
        xx = r if kind == KIND_ROUND else x
        T = transcript(fi, fr, rest)
        rnd = r if held == '1' else None
        # proofs made at open
        if proof(prk(mid(u, kind, xx), T), role) != h(mine_p): miss('A.own_proof', how)
        if proof(prk(mid(w, kind, xx), T), other) != h(theirs): miss('A.far_proof', how)
        ok, nv, by_round, np = accept(u, kind, xx, T, role, rnd, h(theirs))
        exp_res = ('none' if np is None else 'some:' + np.hex()) if ok else 'err:Unconfirmed'
        if exp_res != res: miss('A.accept', f'{how} kind={kind} held={held} ref={res[:12]} mine={exp_res[:12]}')
        if nv != h(after_v): miss('A.value_after_accept', how)
        exp_r = None if by_round else rnd
        if (exp_r.hex() if exp_r else '-') != after_r: miss('A.round_after_accept', how)
        if (('0' if by_round else '1')) != after_settled: miss('A.settled_after_accept', how)
        if ok:
            key, nxt = finish(nv, kind, xx, T, exp_r if kind == KIND_SESSION else r)
            exp_fin = 'nokey' if key is None else 'key:' + key.hex()
            if exp_fin != fin: miss('A.finish_key', how)
            if nxt != h(fin_v): miss('A.finish_value', how)
        else:
            if fin != 'unconfirmed': miss('A.finish', how)

print('lines:', counts)
if not bad: print('NO MISMATCH')
for k, v in bad.items():
    print(k, len(v), v[:5])
