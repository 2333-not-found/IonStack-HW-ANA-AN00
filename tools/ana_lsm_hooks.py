#!/usr/bin/env python3
"""Resolve Huawei LSM hook chains (security_hook_heads) from the flat image.

struct security_hook_list { struct list_head list; union hook hook; const char *lsm; }
  list_head: next @0x00, prev @0x08
  union hook: function pointer @0x10
  lsm name: char * @0x18
The heads live in .data (__lsm_ro_after_init) and are filled at link time, so the
image already contains the whole chain with link-time addresses.
"""
import struct, sys

img = open("ana_Image.bin", "rb").read()
sym = {}
for line in open("ana_kallsyms.txt"):
    p = line.split()
    if len(p) >= 3:
        sym[p[2]] = int(p[0], 16)
T = 0xFFFFFFC010000000
NAMES = {}
for n, a in sym.items():
    NAMES.setdefault(a, n)


def rd(off, n):
    return img[off:off + n]


def q(va):
    return struct.unpack_from("<Q", img, va - T)[0]


def name_of(val):
    if val in NAMES:
        return NAMES[val]
    # try symbol containing it
    for n, a in sym.items():
        pass
    best = None
    for n, a in sym.items():
        if a <= val and (best is None or a > sym[best]):
            best = n
    if best is None:
        return hex(val)
    return f"{best}+0x{val - sym[best]:x}"


heads = sym["security_hook_heads"] - T
# walk the whole heads array (0x6b0 bytes per target.h) looking for chains
print("security_hook_heads @", hex(heads + T))
seen = {}
for slot in range(0, 0x6b0, 8):
    first = q(heads + slot + T)
    if not first or first < 0xFFFFFFC000000000:
        continue
    chain = []
    cur = first
    guard = 0
    while cur and guard < 32:
        try:
            nxt = q(cur)
            hook = q(cur + 0x10)
            lsm = q(cur + 0x18)
            lname = ""
            if 0xFFFFFFC000000000 <= lsm < 0xFFFFFFC000000000 + len(img):
                raw = rd(lsm - T, 24).split(b"\x00")[0]
                lname = raw.decode("latin1", "replace")
        except Exception:
            break
        chain.append((hook, lname))
        if nxt == first:
            break
        cur = nxt
        guard += 1
    if chain:
        seen[slot] = chain

for slot, chain in sorted(seen.items()):
    hooks = [name_of(h) for h, _ in chain]
    lsms = [l for _, l in chain]
    interesting = any(("fix_setuid" in h) or ("hkip" in l.lower()) or ("hkip" in h.lower())
                      for h, l in zip(hooks, lsms))
    tag = "  <== task_fix_setuid" if any("cap_task_fix_setuid" in h for h in hooks) else ""
    if interesting or tag:
        print(f"  slot +0x{slot:03x}: {list(zip(hooks, lsms))}{tag}")
