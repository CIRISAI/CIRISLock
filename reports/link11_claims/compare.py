import sys; sys.path.insert(0, sys.argv[1])
from link import *
def kv(line): return dict(p.split('=', 1) for p in line.split()[1:])
lines = open(sys.argv[2]).read().split('\n')
bad = 0; n = 0; moved = 0; same = 0; unc = 0
for i in range(0, len(lines) - 1, 3):
    c, o, e = kv(lines[i]), kv(lines[i+1]), kv(lines[i+2])
    hx = bytes.fromhex
    v = hx(c['v']); kind = int(c['kind']); x = hx(c['x']); fi, fr, rest = hx(c['fi']), hx(c['fr']), hx(c['rest'])
    r = hx(c['r']); joined = hx(c['joined'])
    roads = []
    if c['roads'] != '-':
        for rd in c['roads'].rstrip(';').split(';'):
            rel, met, sh = rd.split('/')
            relays = [(int(a, 16), int(b, 16)) for a, b in (p.split('.') for p in rel.split(',') if p)]
            roads.append((relays, [ch == '1' for ch in met], [ch == '1' for ch in sh]))
    flags = [int(ch) for ch in c['flags']]
    t = transcript(fi, fr, rest); p = prk(mid(v, kind, x), t)
    ctx = context(int(c['rid'], 16), c['later'] == '1', hx(c['from']), hx(c['to']), roads)
    mine = dict(step=step(v), kx0=kx(v, 0), kx1=kx(v, 1), mid=mid(v, kind, x), prk=p, mixed=mixed(v, r), key=session_key(p),
                pi=proof(p, INITIATOR), pr=proof(p, RESPONDER), ctx=ctx, rv=round_value(joined, ctx),
                state=state(flags, v, r if flags[1] else None))
    for k, val in mine.items():
        n += 1
        if val.hex() != o[k]: bad += 1; print('MISMATCH', i // 3, k)
    # end to end: a far end at the drawn value answers a session; this end (holding r) opens and accepts
    a, b, cc, plain = int(e['a']), int(e['b']), int(e['c']), e['plain'] == '1'
    far = v
    if plain:
        for _ in range(cc): far = step(far)
    else:
        for _ in range(b): far = step(far)
        far = mixed(far, r)
        for _ in range(a): far = step(far)
    tt = transcript(fi, fr, rest)
    pf = proof(prk(mid(far, SESSION, x), tt), RESPONDER)
    pm0 = proof(prk(mid(v, SESSION, x), tt), INITIATOR)
    assert pf.hex() == e['pf'] and pm0.hex() == e['pm0'], ('e2e proofs', i // 3)
    hit = None
    for val, br in candidates(v, r, SESSION, True):
        if proof(prk(mid(val, SESSION, x), tt), RESPONDER) == pf: hit = (val, br); break
    if hit is None:
        exp_res, exp_state, exp_key, exp_after = 'Unconfirmed', state([1, 1, 1, 1, 0], v, r), '-', state([1, 1, 1, 1, 0], v, r)
        unc += 1
    else:
        val, br = hit
        pp = prk(mid(val, SESSION, x), tt)
        exp_res = 'same' if val == v else 'moved:' + proof(pp, INITIATOR).hex()
        if val == v: same += 1
        else: moved += 1
        fl = [1, 0 if br else 1, 0 if br else 1, 1, 0]
        exp_state = state(fl, val, None if br else r)
        # finish of a session: value -> step, settled -> 1, round kept if not by_round
        exp_after = state([1, 0 if br else 1, 1, 1, 0], step(val), None if br else r)
        exp_key = session_key(pp).hex()
    for k, want in (('res', exp_res), ('state', exp_state.hex() if isinstance(exp_state, bytes) else exp_state), ('key', exp_key), ('after', exp_after.hex())):
        n += 1
        if e[k] != want: bad += 1; print('E2E MISMATCH', i // 3, k, e[k][:40], want[:40])
print('compared', n, 'mismatches', bad, 'e2e same/moved/unconfirmed', same, moved, unc)
