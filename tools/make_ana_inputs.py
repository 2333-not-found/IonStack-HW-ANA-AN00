#!/usr/bin/env python3
"""Build the two inputs generate_target.py needs from kernel.elf:
   ana_kallsyms.txt  ("<addr> <type> <name>")
   ana_Image.bin     (flat image, file_off == VA - _text)
"""
import struct, sys

elf = sys.argv[1] if len(sys.argv) > 1 else "kernel.elf"
d = open(elf, "rb").read()

e_shoff, = struct.unpack_from("<Q", d, 0x28)
n, = struct.unpack_from("<H", d, 0x3A)
sh = []
for i in range(n):
    o = e_shoff + i * 64
    nm, ty, fl, ad, off, sz, lk, inf, al, es = struct.unpack_from("<IIQQQQIIQQ", d, o)
    sh.append((nm, ty, ad, off, sz, lk, es))

st = [s for s in sh if s[1] == 2][0]
so, ss = st[3], st[4]
strb = sh[st[5]][3]

out = []
for i in range(ss // 24):
    o = so + i * 24
    nm, info, oth, shn, val, sz = struct.unpack_from("<IBBHQQ", d, o)
    if nm == 0 or val == 0:
        continue
    e = d.index(b"\0", strb + nm)
    name = d[strb + nm:e].decode("latin1", "replace")
    if not name or " " in name:
        continue
    typ = "T" if (info & 0xF) == 2 else ("D" if (info & 0xF) == 1 else "R")
    out.append("%016x %s %s" % (val, typ, name))
open("ana_kallsyms.txt", "w").write("\n".join(out) + "\n")

# PT_LOAD[0]: off 0x1c0, vaddr 0xffffffc010000000, filesz 0x45d2e6c
img = d[0x1C0:0x1C0 + 0x45D2E6C]
open("ana_Image.bin", "wb").write(img)
print("symbols", len(out), "image", len(img))
