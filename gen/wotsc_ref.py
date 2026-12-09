"""WOTS+C reference (improve.blue #50 proposal): LM-OTS framing (RFC 8554), SHA-256, n=32, w=16, 64 chains, no checksum.
Chain step:  tmp = H(I || u32(q) || u16(i) || u8(j) || tmp), j = a_i .. 14   (15 - a_i steps)
Message:     d   = H(I || u32(q) || u16(D_MESG) || C || txid)
Public key:  K   = H(I || u32(q) || u16(D_PBLC) || y_0 .. y_63)
q is 0 (one-time key). Valid iff sum of the 64 nibbles of d == S and the rebuilt K matches."""
import hashlib, os
D_PBLC=b"\x80\x80"; D_MESG=b"\x81\x81"; Q=b"\x00\x00\x00\x00"
H=lambda b: hashlib.sha256(b).digest()
def digits(d): return [x for b in d for x in (b>>4, b&15)]
def chain(I,i,x,start,end):
    for j in range(start,end): x=H(I+Q+i.to_bytes(2,"big")+bytes([j])+x)
    return x
def keygen(seed=None):
    I=os.urandom(16); xs=[os.urandom(32) for _ in range(64)]
    ys=[chain(I,i,xs[i],0,15) for i in range(64)]
    return (I,xs),(I+H(I+Q+D_PBLC+b"".join(ys)))
def sign(sk,txid,S,target=None,maxtries=1<<34):
    I,xs=sk; t=S if target is None else target
    pre=I+Q+D_MESG
    for k in range(maxtries):
        C=k.to_bytes(32,"big"); d=H(pre+C+txid); a=digits(d)
        if sum(a)==t:
            return C+b"".join(chain(I,i,xs[i],0,a[i]) for i in range(64)), k+1
    raise RuntimeError("no signature")
def verify(pk,txid,sig,S):
    if len(pk)!=48 or len(txid)!=32 or len(sig)!=2080: return False
    I,K=pk[:16],pk[16:]; C=sig[:32]
    a=digits(H(I+Q+D_MESG+C+txid))
    if sum(a)!=S: return False
    ys=[chain(I,i,sig[32+32*i:64+32*i],a[i],15) for i in range(64)]
    return H(I+Q+D_PBLC+b"".join(ys))==K
