# soor_ref.py — pure-Python BLAKE3 + XChaCha20-Poly1305 reference (chunk sealing).
import struct
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

IV = [0x6A09E667,0xBB67AE85,0x3C6EF372,0xA54FF53A,0x510E527F,0x9B05688C,0x1F83D9AB,0x5BE0CD19]
PERM = [2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8]
CHUNK_START,CHUNK_END,PARENT,ROOT,KEYED_HASH,DKC,DKM = 1,2,4,8,16,32,64
M = 0xffffffff

def _rotr(x,n): return ((x>>n)|(x<<(32-n)))&M
def _g(s,a,b,c,d,x,y):
    s[a]=(s[a]+s[b]+x)&M; s[d]=_rotr(s[d]^s[a],16)
    s[c]=(s[c]+s[d])&M;   s[b]=_rotr(s[b]^s[c],12)
    s[a]=(s[a]+s[b]+y)&M; s[d]=_rotr(s[d]^s[a],8)
    s[c]=(s[c]+s[d])&M;   s[b]=_rotr(s[b]^s[c],7)
def _round(s,m):
    _g(s,0,4,8,12,m[0],m[1]); _g(s,1,5,9,13,m[2],m[3]); _g(s,2,6,10,14,m[4],m[5]); _g(s,3,7,11,15,m[6],m[7])
    _g(s,0,5,10,15,m[8],m[9]); _g(s,1,6,11,12,m[10],m[11]); _g(s,2,7,8,13,m[12],m[13]); _g(s,3,4,9,14,m[14],m[15])
def _compress(cv,bw,counter,blen,flags):
    s = cv[:] + IV[:4] + [counter&M,(counter>>32)&M,blen,flags]; m = bw[:]
    for i in range(7):
        _round(s,m)
        if i < 6: m = [m[PERM[j]] for j in range(16)]
    for i in range(8): s[i] ^= s[i+8]; s[i+8] ^= cv[i]
    return s
def _words(b):
    b = b.ljust(64,b"\0"); return [int.from_bytes(b[i:i+4],"little") for i in range(0,64,4)]
def _kw(k): return [int.from_bytes(k[i:i+4],"little") for i in range(0,32,4)]

class _Out:
    def __init__(s,cv,bw,c,bl,f): s.cv,s.bw,s.c,s.bl,s.f = cv,bw,c,bl,f
    def chaining(s): return _compress(s.cv,s.bw,s.c,s.bl,s.f)[:8]
    def root(s,n):
        out=b""; c=0
        while len(out) < n:
            w=_compress(s.cv,s.bw,c,s.bl,s.f|ROOT); out += b"".join(x.to_bytes(4,"little") for x in w); c+=1
        return out[:n]

class _CS:
    def __init__(s,key,counter,flags): s.cv=key[:]; s.counter=counter; s.buf=b""; s.blocks=0; s.flags=flags
    def len(s): return 64*s.blocks + len(s.buf)
    def st(s): return CHUNK_START if s.blocks == 0 else 0
    def update(s,d):
        while d:
            if len(s.buf) == 64:
                s.cv=_compress(s.cv,_words(s.buf),s.counter,64,s.flags|s.st())[:8]; s.blocks+=1; s.buf=b""
            t=64-len(s.buf); s.buf+=d[:t]; d=d[t:]
    def out(s): return _Out(s.cv,_words(s.buf),s.counter,len(s.buf),s.flags|s.st()|CHUNK_END)

class Hasher:
    def __init__(s,key=IV,flags=0): s.key=key[:]; s.cs=_CS(key,0,flags); s.stack=[]; s.flags=flags
    def _add(s,cv,total):
        while total & 1 == 0:
            cv=_Out(s.key,s.stack.pop()+cv,0,64,PARENT|s.flags).chaining(); total >>= 1
        s.stack.append(cv)
    def update(s,d):
        d=bytes(d)
        while d:
            if s.cs.len() == 1024:
                cv=s.cs.out().chaining(); total=s.cs.counter+1; s._add(cv,total); s.cs=_CS(s.key,total,s.flags)
            t=1024-s.cs.len(); s.cs.update(d[:t]); d=d[t:]
        return s
    def digest(s,n=32):
        o=s.cs.out()
        for cv in reversed(s.stack): o=_Out(s.key,cv+o.chaining(),0,64,PARENT|s.flags)
        return o.root(n)

def blake3(d,n=32): return Hasher().update(d).digest(n)
def blake3_keyed(key,d,n=32): return Hasher(_kw(key),KEYED_HASH).update(d).digest(n)
def blake3_derive_key(ctx,mat,n=32):
    ck = Hasher(IV,DKC).update(ctx.encode()).digest()
    return Hasher(_kw(ck),DKM).update(mat).digest(n)

def _qr(s,a,b,c,d):
    s[a]=(s[a]+s[b])&M; s[d]^=s[a]; s[d]=((s[d]<<16)|(s[d]>>16))&M
    s[c]=(s[c]+s[d])&M; s[b]^=s[c]; s[b]=((s[b]<<12)|(s[b]>>20))&M
    s[a]=(s[a]+s[b])&M; s[d]^=s[a]; s[d]=((s[d]<<8)|(s[d]>>24))&M
    s[c]=(s[c]+s[d])&M; s[b]^=s[c]; s[b]=((s[b]<<7)|(s[b]>>25))&M
def hchacha20(key,n16):
    s=[0x61707865,0x3320646e,0x79622d32,0x6b206574]+list(struct.unpack("<8I",key))+list(struct.unpack("<4I",n16))
    for _ in range(10):
        _qr(s,0,4,8,12); _qr(s,1,5,9,13); _qr(s,2,6,10,14); _qr(s,3,7,11,15)
        _qr(s,0,5,10,15); _qr(s,1,6,11,12); _qr(s,2,7,8,13); _qr(s,3,4,9,14)
    return struct.pack("<8I",*(s[0:4]+s[12:16]))
def xchacha_seal(key,nonce,aad,pt):
    return ChaCha20Poly1305(hchacha20(key,nonce[:16])).encrypt(b"\0"*4+nonce[16:],pt,aad)
def xchacha_open(key,nonce,aad,ct):
    return ChaCha20Poly1305(hchacha20(key,nonce[:16])).decrypt(b"\0"*4+nonce[16:],ct,aad)

# ---- SOOR v1 chunk sealing ----
def seal_chunk(master, pt, kind=0):
    id_key  = blake3_derive_key("soor v1 chunk-id",  master)
    enc_key = blake3_derive_key("soor v1 chunk-enc", master)
    cid   = blake3_keyed(id_key, pt)
    ck    = blake3_keyed(enc_key, b"key" + cid)
    nonce = blake3_keyed(enc_key, b"nonce" + cid)[:24]
    header = b"SOOR" + struct.pack("<HIB",1,1,kind) + cid + struct.pack("<IB",len(pt),0)
    ct = xchacha_seal(ck, nonce, header, pt)
    framed = header + struct.pack("<I",len(ct)) + ct
    return cid, ck, nonce, framed, blake3(framed)
