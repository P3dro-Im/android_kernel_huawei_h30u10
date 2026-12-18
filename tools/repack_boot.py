#!/usr/bin/env python3
"""Repack an MTK boot.img with a new kernel (zImage). Ramdisk/params are kept from the original.
usage: repack_boot.py original_boot.img new_zImage output_boot.img"""
import struct,sys,hashlib
orig,zimg,out=sys.argv[1:4]
d=open(orig,'rb').read()
ksz,kaddr,rsz,raddr,ssz,saddr,taddr,page,hver,osver=struct.unpack('<10I',d[8:48])
def al(n): return (n+page-1)//page*page
koff=page; roff=koff+al(ksz); soff=roff+al(rsz)
oldk=d[koff:koff+ksz]; ramdisk=d[roff:roff+rsz]; second=d[soff:soff+ssz]
assert oldk[:4]==bytes.fromhex('88168858'), 'not an MTK-wrapped kernel'
payload=open(zimg,'rb').read()
if payload[:4]==bytes.fromhex('88168858'): payload=payload[512:]   # already wrapped
hdr=bytearray(oldk[:512]); hdr[4:8]=struct.pack('<I',len(payload))
newk=bytes(hdr)+payload
h=bytearray(d[:page])
h[8:12]=struct.pack('<I',len(newk))
sha=hashlib.sha1(); 
for blob in (newk,ramdisk,second): sha.update(blob); sha.update(struct.pack('<I',len(blob)))
h[576:576+20]=sha.digest()
pad=lambda b:b+b'\0'*(al(len(b))-len(b))
open(out,'wb').write(bytes(h)+pad(newk)+pad(ramdisk)+(pad(second) if ssz else b''))
print('wrote',out,'kernel',len(newk),'ramdisk',len(ramdisk))
