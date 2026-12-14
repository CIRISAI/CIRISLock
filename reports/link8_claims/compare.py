import sys; sys.path.insert(0, sys.argv[1])
from link import *
def kv(s):
    d = {}
    for tok in s.split():
        k, _, val = tok.partition('='); d[k] = val
    return d
bad = 0; n = 0
for line in open(sys.argv[2]):
    head, _, tail = line.partition(' | ')
    i = kv(head); o = kv(tail); b = bytes.fromhex
    if line.startswith('D '):
        v = b(i['v']); kind = int(i['kind']); x = b(i['x']); r = b(i['r'])
        t = transcript(b(i['fi']), b(i['fr']), b(i['rest']))
        roads = []
        for rd in i['roads'].split('/')[:-1]:
            nr, rel, met, sh = rd.split(':')
            relays = [tuple(int(z) for z in p.split(',')) for p in rel.split(';')[:-1]]
            assert len(relays) == int(nr)
            roads.append((relays, [c == '1' for c in met], [c == '1' for c in sh]))
        ctx = context(int(i['rid']), i['later'] == '1', b(i['from']), b(i['to']), roads)
        m = mid(v, kind, x); p = prk(m, t)
        f = [int(c) for c in i['flags']]
        mine = {'step': step(v), 'kx': kx(v, kind), 'mid': m, 'prk': p, 'mixed': mixed(v, r), 'key': session_key(p),
                'pi': proof(p, INIT), 'pr': proof(p, RESP), 'ctx': ctx, 'rv': round_value(b(i['joined']), ctx),
                'state': state(f[0], f[1], f[2], f[3], f[4], v, r)}
        for k, val in mine.items():
            n += 1
            if val.hex() != o[k]: bad += 1; print('MISMATCH', head.split()[1], k)
        ld = load(b(o['state']))
        n += 1
        if ld != o['load']: bad += 1; print('LOAD MISMATCH', head.split()[1], ld, o['load'])
    elif line.startswith('S '):
        v = b(i['v']); r = b(i['r']); kr = i['kindround'] == '1'
        kind = ROUND if kr else SESSION
        x = r if kr else b(i['x'])
        t = transcript(b(i['fi']), b(i['fr']), b(i['rest']))
        res = search(v, r if i['aholds'] == '1' else None, kind, x, t, b(i['bproof']), RESP)
        n += 1
        if res[0] == 'own': ok = o['res'] == 'own' and o['aval'] == v.hex()
        elif res[0] == 'no': ok = o['res'] == 'Unconfirmed' and o['aval'] == v.hex()
        else:
            nv, by = res[1], res[2]
            newp = proof(prk(mid(nv, kind, x), t), INIT)
            held_after = 0 if by else int(i['aholds'])
            settled_after = 0 if by else 1
            ok = o['res'] == 'moved:' + newp.hex() and o['aval'] == nv.hex() and o['aflags'] == f'{held_after}{settled_after}'
        if not ok: bad += 1; print('SEARCH MISMATCH', head.split()[1], res[0], o['res'][:12])
print(f'{n} comparisons, {bad} mismatches')
import collections
