#!/usr/bin/env python3
"""Unpack an (MTK) Android boot.img with no external tools (works in Termux: pkg install python).

usage: unpack_boot.py boot.img outdir

outdir/
  info.txt          header values (page size, load addresses, cmdline, ...)
  zImage            kernel payload WITHOUT the 512-byte MTK header  (feed this to repack_boot.py)
  Image             decompressed kernel (only if a gzip/xz stream was found inside zImage)
  ramdisk.cpio      decompressed ramdisk
  ramdisk/          extracted ramdisk files (device nodes are only listed in ramdisk_special.txt)
"""
import struct, sys, os, zlib, lzma, re, gzip

def al(n, page): return (n + page - 1) // page * page

def mtk_strip(b):
    if b[:4] == bytes.fromhex('88168858'):
        return b[512:], b[8:40].split(b'\0')[0].decode(errors='replace')
    return b, None

def find_stream(b, minlen=1000000):
    """return (offset, kind, data) of the first big gzip/xz stream inside b"""
    for m in re.finditer(b'\x1f\x8b\x08', b):
        try:
            raw = zlib.decompressobj(31).decompress(b[m.start():])
        except Exception:
            continue
        if len(raw) >= minlen: return m.start(), 'gzip', raw
    for m in re.finditer(b'\xfd7zXZ\x00', b):
        try:
            raw = lzma.LZMADecompressor().decompress(b[m.start():])
        except Exception:
            continue
        if len(raw) >= minlen: return m.start(), 'xz', raw
    return None

def decompress_ramdisk(b):
    if b[:2] == b'\x1f\x8b': return gzip.decompress(b), 'gzip'
    if b[:6] == b'\xfd7zXZ\x00': return lzma.decompress(b), 'xz'
    if b[:6] == b'070701' or b[:6] == b'070702': return b, 'none'
    raise SystemExit('unknown ramdisk compression (lz4/bzip2?) - header: ' + b[:8].hex())

def extract_cpio(data, out):
    """newc cpio parser. Paths are checked so nothing can be written outside `out`."""
    root = os.path.realpath(out)
    os.makedirs(root, exist_ok=True)
    pos, n_files, special = 0, 0, []
    while pos + 110 <= len(data):
        if data[pos:pos+6] not in (b'070701', b'070702'): raise SystemExit('bad cpio magic at %d' % pos)
        f = [int(data[pos+6+i*8:pos+14+i*8], 16) for i in range(13)]
        mode, filesize, namesize = f[1], f[6], f[11]
        name = data[pos+110:pos+110+namesize-1].decode(errors='replace')
        pos = (pos + 110 + namesize + 3) & ~3
        body = data[pos:pos+filesize]
        pos = (pos + filesize + 3) & ~3
        if name == 'TRAILER!!!': break
        if name in ('.', ''): continue
        target = os.path.realpath(os.path.join(root, name))
        if not (target == root or target.startswith(root + os.sep)):
            print('skipping unsafe path:', name); continue
        fmt = mode & 0o170000
        if fmt == 0o040000:
            os.makedirs(target, exist_ok=True)
        elif fmt == 0o100000:
            os.makedirs(os.path.dirname(target), exist_ok=True)
            open(target, 'wb').write(body); os.chmod(target, mode & 0o7777); n_files += 1
        elif fmt == 0o120000:
            os.makedirs(os.path.dirname(target), exist_ok=True)
            if os.path.lexists(target): os.remove(target)
            os.symlink(body.decode(errors='replace'), target); n_files += 1
        else:
            special.append('%s mode=%o' % (name, mode))
    return n_files, special

def main():
    if len(sys.argv) != 3: raise SystemExit(__doc__)
    src, out = sys.argv[1], sys.argv[2]
    d = open(src, 'rb').read()
    if d[:8] != b'ANDROID!': raise SystemExit('not an Android boot image')
    ksz, kaddr, rsz, raddr, ssz, saddr, taddr, page, hver, osver = struct.unpack('<10I', d[8:48])
    name = d[48:64].split(b'\0')[0].decode(errors='replace')
    cmd = d[64:576].split(b'\0')[0].decode(errors='replace')
    os.makedirs(out, exist_ok=True)
    off = page
    kern = d[off:off+ksz]; off += al(ksz, page)
    ramd = d[off:off+rsz]; off += al(rsz, page)
    sec = d[off:off+ssz]

    zimg, kname = mtk_strip(kern)
    open(os.path.join(out, 'zImage'), 'wb').write(zimg)
    info = ['page_size=%d' % page, 'kernel_size=%d' % ksz, 'kernel_addr=0x%x' % kaddr,
            'ramdisk_size=%d' % rsz, 'ramdisk_addr=0x%x' % raddr, 'second_size=%d' % ssz,
            'tags_addr=0x%x' % taddr, 'header_version=%d' % hver, 'os_version=0x%x' % osver,
            'name=%s' % name, 'cmdline=%s' % cmd, 'kernel_mtk_header=%s' % kname]
    s = find_stream(zimg)
    if s:
        open(os.path.join(out, 'Image'), 'wb').write(s[2])
        v = re.search(rb'Linux version [^\n]{0,200}', s[2])
        info.append('kernel_stream=%s at %d, decompressed %d bytes' % (s[1], s[0], len(s[2])))
        if v: info.append('kernel_version=' + v.group(0).decode(errors='replace'))
    rbody, rname = mtk_strip(ramd)
    cpio, comp = decompress_ramdisk(rbody)
    open(os.path.join(out, 'ramdisk.cpio'), 'wb').write(cpio)
    nfiles, special = extract_cpio(cpio, os.path.join(out, 'ramdisk'))
    info += ['ramdisk_mtk_header=%s' % rname, 'ramdisk_compression=%s' % comp, 'ramdisk_files=%d' % nfiles]
    if special: open(os.path.join(out, 'ramdisk_special.txt'), 'w').write('\n'.join(special) + '\n')
    if ssz: open(os.path.join(out, 'second.img'), 'wb').write(sec)
    open(os.path.join(out, 'info.txt'), 'w').write('\n'.join(info) + '\n')
    print('\n'.join(info))

main()
