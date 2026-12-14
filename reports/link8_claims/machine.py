# Replays the reference's trace on a model of the secret written from LINK.md's text.
import sys; sys.path.insert(0, sys.argv[1])
from link import *

class Sec:
    def __init__(s, value, strong):
        s.value, s.round, s.mark, s.proven, s.settled, s.strong, s.frozen, s.saved = value, None, False, False, True, strong, False, False
    def st(s):
        return f"{s.value.hex()} {s.round.hex() if s.round else '-'} {int(s.mark)} {int(s.proven)} {int(s.settled)} {int(s.strong)} {int(s.frozen)} {int(s.saved)}"
    def body(s):
        b = bytes([6, s.proven, s.round is not None, s.settled, s.strong, s.frozen]) + s.value + (s.round or bytes(32))
        return b + H(S, b)[:8]

class Att:
    def __init__(a, role, kind, x, t): a.role, a.kind, a.x, a.t, a.confirmed, a.refused = role, kind, x, t, False, []
    def myproof(a, v): return proof(prk(mid(v, a.kind, a.x), a.t), a.role)

def run(lines):
    bad = []
    dev = None
    for ln in lines:
        ln = ln.rstrip('\n')
        if ln.startswith('SEED'):
            _, seed, start = ln.split()
            if start == '0': v = bytes(a ^ b for a, b in zip(bytes([1]) * 32, bytes([2]) * 32)); dev = [[Sec(v, True), None, None], [Sec(v, True), None, None]]
            elif start == '1': dev = [[Sec(bytes([7]) * 32, False), None, None], [Sec(bytes([7]) * 32, False), None, None]]
            else: dev = [[Sec(bytes([7]) * 32, False), None, None], [Sec(bytes([8]) * 32, False), None, None]]
            continue
        if not ln.startswith('OP'): continue
        head, _, state = ln.partition(' | ')
        parts = head.split()
        e = int(parts[1]); op = parts[2]; res = head.split(' -> ')[1]
        d = dev[e]; s = d[0]
        def refuse(appl):
            if res == 'ok' or not appl:
                if appl: bad.append((seed, ln, f'expected one of {appl}'))
                return False
            if res not in appl: bad.append((seed, ln, f'refusal {res} not in {appl}'))
            return True
        if op == 'renew':
            d[0] = Sec(bytes([7]) * 32, False); d[1] = None
        elif op == 'offer':
            kind = int(parts[3]); fresh = bytes.fromhex(parts[4])
            appl = []
            if len(fresh) < 16: appl.append('Malformed')
            if kind == 1 and s.round is None: appl.append('NoRound')
            if s.frozen: appl.append('Frozen')
            if not s.saved: appl.append('Unsaved')
            if res == 'ok':
                if appl: bad.append((seed, ln, f'should refuse {appl}'))
                d[1] = ('offer', kind, fresh)
            elif not appl: bad.append((seed, ln, 'refused for nothing the page names'))
            elif res not in appl: bad.append((seed, ln, f'refusal {res} not in {appl}'))
        elif op == 'answer':
            kind = int(parts[3]); theirs = bytes.fromhex(parts[4]); mine = bytes.fromhex(parts[5])
            appl = []
            if len(theirs) < 16 or len(mine) < 16: appl.append('Malformed')
            if kind == 1 and s.round is None: appl.append('NoRound')
            if s.frozen: appl.append('Frozen')
            if not s.saved: appl.append('Unsaved')
            if len(res) == 64:
                if appl: bad.append((seed, ln, f'should refuse {appl}'))
                x = s.round if kind == 1 else bytes([0x58]) * 32
                a = Att(RESP, kind, x, transcript(theirs, mine, b't'))
                if a.myproof(s.value).hex() != res: bad.append((seed, ln, 'answer proof'))
                if kind == 1: s.mark = False
                d[1] = ('open', a)
            elif not appl: bad.append((seed, ln, 'refused for nothing the page names'))
        elif op == 'open':
            kind = int(parts[3]); mine = bytes.fromhex(parts[4]); theirs = bytes.fromhex(parts[5])
            x = s.round if kind == 1 else bytes([0x58]) * 32
            a = Att(INIT, kind, x, transcript(mine, theirs, b't'))
            if a.myproof(s.value).hex() != res: bad.append((seed, ln, 'open proof'))
            if kind == 1: s.mark = False
            d[1] = ('open', a)
        elif op == 'accept':
            a = d[1][1]; p = bytes.fromhex(parts[3])
            if a.confirmed: exp = 'own'
            elif len(a.refused) >= 4: exp = 'Closed'
            elif p in a.refused or p == a.myproof(s.value): exp = 'Unconfirmed'
            else:
                r = search(s.value, s.round, a.kind, a.x, a.t, p, 3 - a.role)
                if r[0] == 'own': a.confirmed = True; exp = 'own'
                elif r[0] == 'no': a.refused.append(p); exp = 'Unconfirmed'
                else:
                    s.value = r[1]; a.confirmed = True; s.saved = False
                    if r[2]: s.round = None; s.mark = False; s.settled = False
                    exp = 'moved ' + a.myproof(s.value).hex()
            if exp != res: bad.append((seed, ln, f'accept expected {exp[:20]}'))
        elif op == 'finish':
            a = d[1][1]
            if not a.confirmed: exp = 'Unconfirmed'
            else:
                if a.kind == 0:
                    exp = 'key ' + session_key(prk(mid(s.value, 0, a.x), a.t)).hex(); s.value = step(s.value); s.settled = True
                    s.mark = s.round is not None
                else:
                    exp = 'none'; s.value = mixed(s.value, s.round); s.round = None; s.settled = False; s.mark = False
                s.proven = True; s.saved = False; d[1] = None
            if exp != res: bad.append((seed, ln, f'finish expected {exp[:20]}'))
        elif op == 'drophalf': d[1] = None
        elif op == 'hold':
            v = bytes.fromhex(parts[3]); appl = []
            if v == bytes(32): appl.append('Malformed')
            if s.round is not None: appl.append('RoundHeld')
            if not s.settled: appl.append('Unsettled')
            if s.frozen: appl.append('Frozen')
            if not refuse(appl):
                if res == 'ok': s.round = v; s.mark = False; s.saved = False
                else: bad.append((seed, ln, 'refused for nothing the page names'))
        elif op == 'void':
            appl = []
            if s.round is None: appl.append('NoRound')
            elif not s.mark: appl.append('Pending')
            if not refuse(appl):
                if res == 'ok': s.round = None; s.mark = False; s.saved = False
                else: bad.append((seed, ln, 'refused for nothing the page names'))
        elif op == 'freeze':
            appl = ['Kept'] if (s.proven or s.strong) else []
            if not refuse(appl):
                if res == 'ok':
                    if not s.frozen: s.frozen = True; s.saved = False
                else: bad.append((seed, ln, 'refused for nothing the page names'))
        elif op == 'answer_clear':
            exp = ('Kept' if s.saved else 'Unsaved') if (s.proven or s.strong) else 'Dropped'
            if exp != res: bad.append((seed, ln, f'answer_clear expected {exp}'))
            if exp == 'Dropped': d[0] = None
        elif op == 'heard_kept':
            if s.frozen: s.frozen = False; s.saved = False
        elif op == 'heard_dropped':
            exp = 'dropped' if s.frozen else 'kept'
            if exp != res: bad.append((seed, ln, f'heard_dropped expected {exp}'))
            if exp == 'dropped': d[0] = None
        elif op == 'save':
            b = s.body()
            if b.hex() != res: bad.append((seed, ln, 'save bytes'))
            s.saved = True; d[2] = b
        elif op == 'load':
            r = load(d[2])
            if r != res: bad.append((seed, ln, f'load expected {r}'))
            if r == 'ok':
                b = d[2]; n = Sec(b[6:38], bool(b[4])); n.round = b[38:70] if b[2] else None
                n.proven, n.settled, n.frozen, n.saved, n.mark = bool(b[1]), bool(b[3]), bool(b[5]), True, False
                d[0] = n
        mine = d[0].st() if d[0] else 'gone'
        if mine != state: bad.append((seed, ln, f'state differs: page {mine} ref {state}'))
        # keep python's device synchronised to the reference so one difference is not reported many times
        if mine != state and state != 'gone' and d[0] is not None:
            f = state.split(); d[0].value = bytes.fromhex(f[0]); d[0].round = None if f[1] == '-' else bytes.fromhex(f[1])
            d[0].mark, d[0].proven, d[0].settled, d[0].strong, d[0].frozen, d[0].saved = [x == '1' for x in f[2:8]]
    return bad

bad = run(open(sys.argv[2]))
print(len(bad), 'differences')
for b in bad[:30]: print(b)
