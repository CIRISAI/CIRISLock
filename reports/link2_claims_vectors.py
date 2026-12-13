import hashlib, hmac, sys
bad = 0; n = 0
for line in open(sys.argv[1]):
    p = line.split()
    L = int(p[1]); d = bytes(((i*7+3) & 0xff) for i in range(L))
    if p[0] == 'S':
        ok = hashlib.sha256(d).hexdigest() == p[2]
    else:
        ok = hmac.new(bytes.fromhex(p[2]), d, hashlib.sha256).hexdigest() == p[3]
    n += 1; bad += (not ok)
print(n, "checked,", bad, "mismatches")
