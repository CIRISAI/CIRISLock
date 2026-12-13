import hashlib, hmac, sys
H=lambda k,m: hmac.new(k,m,hashlib.sha256).digest()
d={}; n_sha=n_hmac=0
for line in open(sys.argv[1]):
    p=line.split()
    if p[0]=='sha':
        m=bytes.fromhex(p[1]) if len(p)==3 else b''; out=p[-1]
        assert hashlib.sha256(m).hexdigest()==out,(len(m)); n_sha+=1
    elif p[0]=='hmac':
        k=bytes.fromhex(p[1]); m=bytes.fromhex(p[2]) if len(p)==4 else b''; out=p[-1]
        assert H(k,m).hex()==out; n_hmac+=1
    else: d[p[0]]=bytes.fromhex(p[1])
v,x,t,r=d['v'],d['x'],d['t'],d['r']
assert H(v,b'\x01')==d['step']
kx0=H(v,b'\x03\x00'); kx1=H(v,b'\x03\x01')
assert kx0==d['kx0'] and kx1==d['kx1']
mid=H(kx0,x); prk=H(mid,b'\x04'+t)
assert prk==d['prk']
assert H(prk,b'\x10')==d['key']
assert H(prk,b'\x11\x01')==d['proofI'] and H(prk,b'\x11\x02')==d['proofR']
assert d['openR']==d['proofR']
midr=H(kx1,r)
assert H(midr,b'\x05')==d['mixed']
assert H(H(midr,b'\x04'+t),b'\x11\x01')==d['rproofI']
assert H(H(b'\x06'*32,r),b'\x07'+b'ctx')==d['rv']
import struct
ctx=b'ciris-link/3/round'+struct.pack('>Q',7)+struct.pack('>I',1)+b'A'+struct.pack('>I',1)+b'B'+struct.pack('>I',1)+struct.pack('>I',1)+struct.pack('>QQ',1,2)+struct.pack('>I',2)+b'\x01\x00'+struct.pack('>I',2)+b'\x01\x01'
assert ctx==d['ctx']
print('ok sha',n_sha,'hmac',n_hmac,'derivations 12')
