#!/usr/bin/env python3
"""Find every security_hook_list entry that registers on the gid chain.

In 5.10 each LSM's hook array is statically initialised, and .head is a
link-time pointer to &security_hook_heads.<hook>, so the image itself tells us
which callbacks sit on task_fix_setgid (0x2620d08) / task_fix_setuid (0x2620d00).
"""
import struct, sys

img = open("ana_Image.bin", "rb").read()
sym = {}
for line in open("ana_kallsyms.txt"):
    p = line.split()
    if len(p) >= 3:
        sym[p[2]] = int(p[0], 16)
T = 0xFFFFFFC010000000
TEXT_LO, TEXT_HI = T, T + len(img)

# reverse map for symbol names (nearest-symbol fallback)
addrs = sorted(sym.items(), key=lambda kv: kv[1])


def name_of(val):
    best = None
    for n, a in addrs:
        if a <= val:
            best = (n, a)
        else:
            break
    if not best:
        return hex(val)
    return f"{best[0]}+0x{val - best[1]:x}" if val != best[1] else best[0]


def cstr(va, maxlen=24):
    if not (TEXT_LO <= va < TEXT_HI):
        return ""
    raw = img[va - T: va - T + maxlen].split(b"\x00")[0]
    try:
        return raw.decode("ascii")
    except Exception:
        return repr(raw)


targets = {"task_fix_setuid": 0x2620D00, "task_fix_setgid": 0x2620D08}
for label, off in targets.items():
    needle = struct.pack("<Q", T + off)
    print(f"== {label} head @0x{T+off:x}")
    start = 0
    hits = 0
    while True:
        i = img.find(needle, start)
        if i < 0:
            break
        start = i + 1
        # .head sits somewhere inside a security_hook_list; dump the surrounding
        # 0x30 bytes plus the pointer words on both sides
        lo = max(0, i - 0x20)
        words = [struct.unpack_from("<Q", img, lo + k * 8)[0] for k in range(12)]
        rel = (i - lo) // 8
        pretty = []
        for k, w in enumerate(words):
            tag = "<head>" if k == rel else ""
            if TEXT_LO <= w < TEXT_HI:
                pretty.append(f"[{k}]{name_of(w)}{tag}")
            else:
                pretty.append(f"[{k}]{w:#x}{tag}")
        print("   @0x%08x rel=%d: %s" % (i, rel, " ".join(pretty)))
        hits += 1
    print(f"   hits={hits}\n")
