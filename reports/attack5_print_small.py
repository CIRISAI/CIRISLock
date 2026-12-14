# The print argument in a small field, exhaustively: GF(2^m), b data blocks. The changer is given
# D and p, then picks any difference (k, w, E) != 0 and any c. For p != 0, K is uniform over the
# nonzero values with W = (p + Q(K)) / K. The argument says success <= (b+2)/(2^m - 1) (k != 0)
# and <= (b+1)/(2^m - 1) (k = 0).
import itertools, sys
def field(m, poly):
    N=1<<m
    mul=[[0]*N for _ in range(N)]
    for a in range(N):
        for b in range(N):
            r=0; x=a; y=b
            while y:
                if y&1: r^=x
                y>>=1; x<<=1
                if x>>m&1: x^=poly
            mul[a][b]=r
    inv=[0]*N
    for a in range(1,N):
        for b in range(1,N):
            if mul[a][b]==1: inv[a]=b
    return N,mul,inv
def run(m,poly,b):
    N,mul,inv=field(m,poly)
    def pw(a,e):
        r=1
        for _ in range(e): r=mul[r][a]
        return r
    def printf(K,W,D):
        acc=mul[W][K]
        for i,d in enumerate(D): acc^=mul[d][pw(K,b+1-i)]
        return acc
    worst={0:0,1:0}
    for D in itertools.product(range(N),repeat=b):
        Q=[printf(K,0,D) for K in range(N)]
        for p in range(1,N):
            pairs=[(K, mul[p^Q[K]][inv[K]]) for K in range(1,N)]
            for k in range(N):
                for w in range(N):
                    for E in itertools.product(range(N),repeat=b):
                        if k==0 and w==0 and not any(E): continue
                        D2=[x^e for x,e in zip(D,E)]
                        cnt={}
                        for K,W in pairs:
                            c=printf(K^k,W^w,D2)^p
                            cnt[c]=cnt.get(c,0)+1
                        best=max(cnt.values())
                        key=1 if k else 0
                        if best>worst[key]: worst[key]=best
    print(f"GF(2^{m}) b={b}: worst count k=0: {worst[0]} (bound {b+1}), k!=0: {worst[1]} (bound {b+2}) of {N-1} values of K")
    sys.stdout.flush()
run(3,0b1011,1); run(3,0b1011,2); run(4,0b10011,1)
