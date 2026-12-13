import struct
d=open("chroot-trusty.bin",'rb').read();off=0;recs=[]
while off+12<=len(d):
    ts=struct.unpack_from("<Q",d,off)[0]
    ln=struct.unpack_from("<H",d,off+8)[0];dr=struct.unpack_from("<H",d,off+10)[0]
    if ln==0 or ln>0x200000 or dr>10: off+=1; continue
    if len(d)<off+12+ln: break
    if dr==4 and ln>=5:
        cmd=struct.unpack_from("<I",d,off+12)[0]
        if 0<cmd<0x200:
            buf=d[off+12:off+12+ln]
            # trim trailing zeros
            nz=len(buf)
            while nz>0 and buf[nz-1]==0: nz-=1
            recs.append((ts,cmd,buf[:nz]))
    off+=12+ln
# find finger wait: first gap > 2000ms AFTER the first enrollBegin(0x12d)
begidx=next((i for i,(t,c,b) in enumerate(recs) if c==0x12d), 0)
cut=len(recs)
for i in range(max(begidx,1),len(recs)):
    gap=(recs[i][0]-recs[i-1][0])/1e6
    if i>begidx and gap>2000:
        cut=i; break
seq=recs[:cut]
print(f"total TX recs={len(recs)}, first enrollBegin idx={begidx}, cut at idx={cut} (finger wait)")
print(f"replaying {len(seq)} commands up to finger wait")
import collections
h=collections.Counter(c for t,c,b in seq)
print("cmd histogram:", {hex(k):v for k,v in h.most_common(12)})
# write binary seq: [u32 gap_ms][u16 len][bytes]
out=bytearray()
prev=None
for t,c,b in seq:
    gap=0 if prev is None else max(0,int((t-prev)/1e6))
    prev=t
    out+=struct.pack("<IH",min(gap,60000),len(b))+b
open("chroot-preamble.seq","wb").write(out)
print(f"seq file: {len(out)} bytes, {len(seq)} records")
