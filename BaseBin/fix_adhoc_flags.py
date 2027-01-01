#!/usr/bin/env python3
import os, struct, sys

CS_ADHOC = 0x2

def rd32be(b, o): return struct.unpack_from('>I', b, o)[0]
def rd32le(b, o): return struct.unpack_from('<I', b, o)[0]

def patch_slice(data, off, size):
    if size < 32 or rd32le(data, off) != 0xfeedfacf:
        return 0
    filetype = rd32le(data, off + 12)
    if filetype not in (2, 6):
        return 0
    ncmds = rd32le(data, off + 16)
    sizeofcmds = rd32le(data, off + 20)
    if sizeofcmds > 0x100000 or 32 + sizeofcmds > size:
        return -1
    cur = off + 32
    end = cur + sizeofcmds
    codeoff = codesize = 0
    for _ in range(ncmds):
        if cur + 8 > end: return -1
        cmd, cmdsize = rd32le(data, cur), rd32le(data, cur + 4)
        if cmdsize < 8 or cur + cmdsize > end: return -1
        if cmd == 0x1d and cmdsize >= 16:
            codeoff = rd32le(data, cur + 8)
            codesize = rd32le(data, cur + 12)
        cur += cmdsize
    if not codeoff:
        return 0
    if codeoff > size or codesize > size - codeoff or codesize < 0xc or codesize > 0x4000000:
        return -1
    sig = off + codeoff
    if rd32be(data, sig) != 0xfade0cc0:
        return 0
    length = rd32be(data, sig + 4)
    count = rd32be(data, sig + 8)
    if length > codesize or 12 + 8 * count > length:
        return -1
    slots = []
    for i in range(count):
        st = rd32be(data, sig + 12 + 8 * i)
        so = rd32be(data, sig + 16 + 8 * i)
        if so > length or length - so < 8: return -1
        slots.append((st, so))
    # Skip CMS-signed files
    for st, so in slots:
        if st == 0x10000 and rd32be(data, sig + so + 4) > 8:
            return 0
    changed = 0
    for st, so in slots:
        if st == 0 or 0x1000 <= st <= 0x1004:
            p = sig + so
            if rd32be(data, p) != 0xfade0c02:
                continue
            version = rd32be(data, p + 8)
            flags = rd32be(data, p + 12)
            # If TeamID present, TXM is happy without CS_ADHOC.
            if version >= 0x20200 and rd32be(data, p + 48) != 0:
                continue
            if (flags & CS_ADHOC) == 0:
                struct.pack_into('>I', data, p + 12, flags | CS_ADHOC)
                changed = 1
    return changed

def patch_file(path):
    with open(path, 'rb') as f:
        data = bytearray(f.read())
    if len(data) < 8:
        return 0
    magic = rd32be(data, 0)
    changed = 0
    if magic in (0xcafebabe, 0xcafebabf):
        n = rd32be(data, 4)
        if n > 16: return 0
        esz = 20 if magic == 0xcafebabe else 32
        for i in range(n):
            o = 8 + i * esz
            if o + esz > len(data): break
            if magic == 0xcafebabe:
                soff, ssz = rd32be(data, o + 8), rd32be(data, o + 12)
            else:
                soff, ssz = struct.unpack_from('>QQ', data, o + 8)
            r = patch_slice(data, soff, ssz)
            if r > 0: changed = 1
    elif magic == 0xfeedfacf:
        if patch_slice(data, 0, len(data)) > 0: changed = 1
    if changed:
        with open(path, 'wb') as f:
            f.write(data)
    return changed

def main():
    root = sys.argv[1] if len(sys.argv) > 1 else '.build'
    n = 0
    for base, dirs, files in os.walk(root):
        for fn in files:
            p = os.path.join(base, fn)
            if not os.path.isfile(p): continue
            try:
                if patch_file(p):
                    print('fixed CS_ADHOC:', p)
                    n += 1
            except Exception as e:
                print('skip', p, e)
    print('patched', n, 'files')

if __name__ == '__main__':
    main()
