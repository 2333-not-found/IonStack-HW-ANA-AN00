#!/usr/bin/env python3
"""Compare the P40 symbol-derived offsets still hardcoded in target.h."""
import sys

sym = {}
for line in open("ana_kallsyms.txt"):
    p = line.split()
    if len(p) >= 3:
        sym[p[2]] = int(p[0], 16)

TEXT = sym["_text"]
assert TEXT == 0xFFFFFFC010000000, hex(TEXT)

def find(*names):
    for n in names:
        if n in sym:
            return n, sym[n]
    return None, None

want = [
    ("MEM_SECTION_OFF", ("mem_section",)),
    ("MAX_PFN_OFF", ("max_pfn",)),
    ("MEMBLOCK_OFF", ("memblock",)),
    ("SECURITY_HOOK_HEADS_OFF", ("security_hook_heads",)),
    ("TASK_STRUCT_CACHEP_OFF", ("task_struct_cachep", "task_struct_cachep_sym")),
    ("CRED_JAR_SYM_OFF", ("cred_jar",)),
    ("MM_CACHEP_OFF", ("mm_cachep",)),
    ("SLAB_CACHES_OFF", ("slab_caches",)),
    ("CORE_PATTERN_OFF", ("core_pattern",)),
    ("RUNQUEUES_OFF", ("runqueues",)),
    ("PER_CPU_OFFSET_OFF", ("__per_cpu_offset",)),
    ("SELINUX_AVC_OFF", ("selinux_avc", "avc_cache", "selinux_avc_cache")),
    ("AUDIT_INITIALIZED_OFF", ("audit_initialized",)),
    ("AUDIT_ENABLED_OFF", ("audit_enabled",)),
    ("CPU_POSSIBLE_MASK_OFF", ("__cpu_possible_mask", "cpu_possible_mask")),
    ("PANIC_ON_WARN_OFF", ("panic_on_warn",)),
    ("ASHMEM_MISC_OFF", ("ashmem_misc",)),
    ("DATA_DUMP_LO", ("_sdata",)),
    ("DATA_DUMP_HI", ("__bss_stop",)),
    ("MEMSTART_ADDR_OFF", ("memstart_addr",)),
    ("MEMBLOCK_OFF", ("memblock",)),
]
for define, names in want:
    n, a = find(*names)
    if a is None:
        print(f"{define:28s} MISSING  (tried {names})")
    else:
        print(f"{define:28s} 0x{a - TEXT:08x}  <- {n}")

# ashmem / configfs jt sanity
for n in ("ashmem_fops", "ashmem_misc", "configfs_read_file", "configfs_write_bin_file",
          "noop_llseek", "generic_file_splice_read", "anon_pipe_buf_ops",
          "call_usermodehelper_exec_work", "system_unbound_wq", "runner_thread",
          "selinux_state", "kmalloc_caches"):
    if n in sym:
        print(f"  {n:34s} 0x{sym[n]-TEXT:08x}")
    else:
        print(f"  {n:34s} MISSING")
