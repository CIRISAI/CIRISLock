# Independent SHA-256 / HMAC-SHA256 vectors from Python's hashlib/hmac.
import hashlib, hmac, random, sys
rnd = random.Random(20261213)
out = open(sys.argv[1], "w")
for n in list(range(0, 1100)) + [4095, 4096, 4097, 65535, 65536, 100003]:
    d = bytes(rnd.getrandbits(8) for _ in range(n))
    out.write("S %s %s\n" % (d.hex() or "-", hashlib.sha256(d).hexdigest()))
for n in list(range(0, 400)) + [1000, 5000]:
    k = bytes(rnd.getrandbits(8) for _ in range(32))
    m = bytes(rnd.getrandbits(8) for _ in range(n))
    out.write("H %s %s %s\n" % (k.hex(), m.hex() or "-", hmac.new(k, m, hashlib.sha256).hexdigest()))
