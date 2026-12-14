import math, itertools
# 1. GF(2^128), bit i = x^i, modulus x^128+x^7+x^2+x+1, independent of the Rust
M = (1<<128)|0x87
def clmul(a,b):
    r=0
    while b:
        if b&1: r^=a
        a<<=1; b>>=1
    return r
def red(x):
    for i in range(x.bit_length()-1,127,-1):
        if x>>i&1: x^=M<<(i-128)
    return x
g=lambda a,b: red(clmul(a,b))
for a,b,want in [(1<<127,1<<127,0xc0000000000000000000000000001067),(0x87,1<<127,0x80000000000000000000000000002049),
                 ((1<<128)-1,(1<<128)-1,0x5555555555555555555555555555402f),
                 (0x0123456789abcdeffedcba9876543210,0xdeadbeef00000000cafebabe12345678,0x04e319e85ecb1f779a5372dd43367eb0)]:
    assert g(a,b)==want, hex(g(a,b))
# irreducibility of the modulus (Rabin): x^(2^128) = x mod f and gcd(x^(2^64)-x, f) = 1
def pmod(a,m):
    while a.bit_length()>=m.bit_length(): a^=m<<(a.bit_length()-m.bit_length())
    return a
def pgcd(a,b):
    while b: a,b=b,pmod(a,b)
    return a
x=2; y=x
for _ in range(128): y=g(y,y)
assert y==x
y=x
for _ in range(64): y=g(y,y)
assert pgcd(M, y^x)==1
print("GF vectors agree; modulus irreducible")

# 2. numbers in the README and the head
p=2**61-1
b=math.ceil(((1<<20)+30)/7); print("b at MAX_LEN", b)
one=((b+3)/p)**2; print("one attempt log2", math.log2(one), " 65536 attempts log2", math.log2(one*65536))
for N in [1<<20, 1<<30]:
    bb=math.ceil((N-32)/16); print("pad",N,"blocks",bb,"(b+7)/2^128 log2",math.log2((bb+7)/2**128),"(N/16+8)/2^128 log2",math.log2((N/16+8)/2**128))
print("close cost bytes", 65536*46)
# statistical distance of s from uniform mod p
sd = 0.5*((p-1)*(1/p-1/2**61) + (2/2**61-1/p)); print("SD(s, uniform) log2", math.log2(sd))

# 3. the forgery bound in a small analogue: p = 2^7-1, words of 7 bits reduced mod p
#    (zero twice). Exact optimal one-seen-tag forger: for each t the forger takes the b+1
#    heaviest posterior r (any b+1 values are roots of some admissible difference polynomial).
q=127
w=[0]*q
for v in range(128): w[v% q]+=1   # weights in units of 1/128
def best(fd, nroots):
    tot=0
    for t in range(q):
        post=sorted((w[r]*w[(t-fd(r))%q] for r in range(q)), reverse=True)
        tot+=sum(post[:nroots])
    return tot/128**2
for deg in [1,2,3,5,8]:
    # genuine data: an arbitrary polynomial of degree deg+1 with no constant term
    import random; random.seed(deg)
    worst=0
    for trial in range(30):
        cs=[random.randrange(q) for _ in range(deg+1)]
        fd=lambda r,cs=cs: sum(c*pow(r,i+1,q) for i,c in enumerate(cs))%q
        worst=max(worst,best(fd,deg+1))
    print(f"small analogue b={deg}: best forger {worst:.5f}  bound (b+3)/p {(deg+3)/q:.5f}  ok={worst<=(deg+3)/q}")
