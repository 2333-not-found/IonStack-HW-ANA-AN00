#!/usr/bin/env python3
"""Dump selected symbols (and __crc_* values) from kernel.elf symtab."""
import struct, sys, re

path = sys.argv[1] if len(sys.argv) > 1 else "kernel.elf"
pats = sys.argv[2:] or ["ashmem", "configfs_read", "configfs_write", "simple_attr",
                        "sig_enforce", "module_layout", "kallsyms_lookup_name",
                        "ashmem_misc", "misc_open", "misc_register"]

with open(path, "rb") as f:
    data = f.read()

assert data[:4] == b"\x7fELF", "not ELF"
is64 = data[4] == 2
e_shoff, = struct.unpack_from("<Q", data, 0x28)
e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)

secs = []
for i in range(e_shnum):
    off = e_shoff + i * e_shentsize
    name, typ, flags, addr, offset, size, link, info, align, entsize = \
        struct.unpack_from("<IIQQQQIIQQ", data, off)
    secs.append(dict(name=name, typ=typ, addr=addr, off=offset, size=size,
                     link=link, entsize=entsize))

shstr = secs[e_shstrndx]
def sname(o):
    end = data.index(b"\0", shstr["off"] + o)
    return data[shstr["off"] + o:end].decode("latin1")

for s in secs:
    s["sname"] = sname(s["name"])

symtab = next((s for s in secs if s["typ"] == 2), None)   # SHT_SYMTAB
if not symtab:
    print("no .symtab (stripped?)"); sys.exit(1)
strtab = secs[symtab["link"]]
strbase = strtab["off"]

n = symtab["size"] // 24
print(f"sections={e_shnum} syms={n} symtab_off=0x{symtab['off']:x}")

hits = []
crc_hits = []
for i in range(n):
    off = symtab["off"] + i * 24
    st_name, st_info, st_other, st_shndx, st_value, st_size = \
        struct.unpack_from("<IBBHQQ", data, off)
    if st_name == 0:
        continue
    end = data.index(b"\0", strbase + st_name)
    name = data[strbase + st_name:end].decode("latin1", "replace")
    if name.startswith("__crc_"):
        crc_hits.append((name, st_value, st_size))
        continue
    for p in pats:
        if p in name:
            hits.append((name, st_value, st_size, st_shndx, st_info))
            break

print("--- named hits ---")
for name, val, size, shndx, info in hits[:80]:
    print(f"{val:#016x} size={size:#08x} shndx={shndx:#x} info={info:#x} {name}")

print(f"--- __crc_ count={len(crc_hits)} ---")
want = ["module_layout", "printk", "kallsyms_lookup_name", "set_memory_rw",
        "vmalloc", "kfree", "misc_register", "commit_creds"]
by = {n[6:]: v for n, v, s in crc_hits}
for w in want:
    print(f"__crc_{w} = {by[w]:#010x}" if w in by else f"__crc_{w} = <absent>")
