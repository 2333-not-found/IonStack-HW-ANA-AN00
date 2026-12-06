#!/usr/bin/env python3
"""Compute the slide.c symbol table (offset + size) for the new target."""
import sys

sym = {}
for line in open("ana_kallsyms.txt"):
    p = line.split()
    if len(p) >= 3:
        sym[p[2]] = int(p[0], 16)
TEXT = sym["_text"]
order = sorted(sym.items(), key=lambda kv: kv[1])
idx = {n: i for i, (n, a) in enumerate(order)}
for want in ("worker_thread", "rcu_gp_kthread"):
    a = sym[want]
    nxt_name, nxt = order[idx[want] + 1]
    print(f"{want}: off=0x{a-TEXT:08x} size=0x{nxt-a:x} (next {nxt_name})")
