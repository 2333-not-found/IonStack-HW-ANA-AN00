# IonStack-HW 架构与移植规范（WLZ-AN00 / HW 5.10.43）

本文件定义代码分层、模块职责、注释规范与移植契约。目标：**逻辑与设备解耦**——移植到新 HW 5.10.43 target 时只改 `target.h`（及必要的反汇编复核），不改逻辑模块。

---

## 1. 分层总览

```
┌────────────────────────────────────────────────────────────┐
│ orchestration  fops.c                                       │
│   CFI 编排 + cred/fk3/rootsvc 两阶段接管 + 失败归因/毒化        │
├───────────────┬───────────────────┬────────────────────────┤
│ relay.c       │ selinux_spoof.c   │ hvc_rw.c               │
│ root shell    │ SELinux 绕过       │ configfs arb-rw 原语    │
│ relay/pty/hu  │ policydb/sidtab   │ + owned-page scan      │
├───────────────┴───────────────────┴────────────────────────┤
│ primitive/support  util.c(reclaim/groom) slide.c(KASLR)      │
│                    vmemmap.c(sparsemem/struct-page 支持)      │
│                    exp64/(stamp/trigger)                      │
├────────────────────────────────────────────────────────────┤
│ target description  target.h  (唯一设备相关单点)             │
│   符号偏移 / 结构偏移 / slab-DRAM 几何 / SELinux 布局 / payload│
└────────────────────────────────────────────────────────────┘
```

依赖方向自上而下；同层模块互不依赖（relay 不依赖 selinux/hvc_rw；selinux 依赖 hvc_rw 原语）。

## 2. 模块职责（分工准确）

| 模块 | 职责 | 关键符号 | 不该做 |
|---|---|---|---|
| `fops.c` | CFI 编排：rb-write 校验、misc_fops 恢复、boot_id 恢复、ADB_VERIFY、DIAG_READ；cred/fk3/rootsvc 两阶段接管；失败归因与同 boot 毒化 | `try_cfi_stage`、`repair_fake_fops_llseek`、`restore_slide_boot_id`、`gid0_arm/finish_fake_jar`、`hvc3_pi_cleanup` | 不实现 relay/SELinux/arb-rw 细节 |
| `relay.c` | root shell relay：blob 读写桥、命令 runner、pty/tty、hu abstract socket、cgroup 逃逸 | `relay_blob_service`、`relay_run_service`、`hu_sock_pump`、`tty_pump`、`cgroup_escape_self` | 不做提权/SELinux |
| `selinux_spoof.c` | .bss scratch 选页、假 policydb、permissive ebitmap、sidtab 扫描、AVC flush | `hvc3_scratch`、`hvc3_fake_policydb`、`scan_sidtab`、`struct resolved_sids` | 不做 cred/relay |
| `hvc_rw.c` | configfs 16MB 块加速 arb-rw、owned-page 校验扫描、iomem 边界 | `struct hvc_rw`、`hvc_forge/read_at/write_at/read64`、`hvc3_find_owned`、`hvc3_page_held` | 不做 SELinux 语义 |
| `util.c` | reclaim/groom、kernelsnitch、configfs 单次原语、payload 组装 | `prepare_good_kernel_page`、`configfs_read/write_once` | — |
| `slide.c` | KASLR slide 泄漏 | `slide_leak_kernel_base` | — |
| `vmemmap.c` | sparsemem/vmemmap/struct-page 地址支持：mem_section 行走解析 vmemmap 基址、linear-map↔struct page 换算、section 存在性校验 | `resolve_vmemmap_base`、`direct_to_page`、`page_to_direct`、`direct_to_head_page`、`wlz_va_page_ok`、`phys_memstart`、`vmemmap_runtime` | 不做 phys-r/w（原 pipe 死路由已删除） |
| `exp64/` | stamp/trigger（waiter/owner/consumer/clean） | `do_stamp_stack`、`exp_stack_once` | — |
| `target.h` | 全部设备相关常量（见 §4） | 宏 | 不含逻辑 |

跨模块接口仅经头文件：`relay.h`、`selinux_spoof.h`、`hvc_rw.h`。私有 helper 保持 `static`。

## 3. 注释规范

- 每个 `.c/.h` 顶部统一文件头：
  ```
  /*
   * <module> — <one-line responsibility>.
   * Layer: <primitive|selinux|relay|orchestration|support|target>.
   * Target-agnostic logic; all device-specific offsets live in target.h.
   */
  ```
- 行内注释英文、解释"为什么"（反汇编证据、pstore 归因、竞态窗口），不重复代码字面意思。
- 偏移宏必须带来源注释（反汇编地址 / GDB ptype / live 验证）。
- 头文件用 include guard（`<MODULE>_H`）。

## 4. 移植契约（新 HW 5.10.43 target 必改/必复核）

1. **符号偏移**（随 kernel_Image 变，必须反汇编复核）：`INIT_TASK/INIT_CRED/CRED_JAR_SYM/PER_CPU_OFFSET/MEM_SECTION/MAX_PFN/ASHMEM_MISC/ASHMEM_FOPS/CONFIGFS_*_JT/SELINUX_STATE/SELINUX_AVC/CPU_POSSIBLE_MASK/scr_prefer[]`。
2. **结构偏移**（随厂商 packing 变）：`TS_*`、`CRED_*`、`STRUCT_PAGE_*`、`FAKE_WAITER_*`、`CFG_*`、`FOPS_*`。
3. **几何**：`MM_STRUCT_SZ/MM_ORDER/MM_CPU_PARTIAL/CORE/KSNITCH_COLLISIONS`、reclaim absorb 上限。
4. **SELinux 布局**（随 policy 版本变；当前部分仍为 selinux_spoof.c 内字面量，移植时需复核）：policydb `nprim@0x70/symtab@0x60/size@0x68/symval@0xf0`、sidtab `next@0x10`、leaf stride `0x68`/type@0x10。
5. **payload 页内布局**（我方设计，跨 target 不变）：`LOCK/W0/FOPS/SCRATCH/FAKE_TASK_OFF`、fcache@0x2000/fcpu@0x2100/fobj@0x2200/ft@0x2380/orig_sec@0x2600/sig@0x1a0。

移植步骤：复制 `targets/WLZ-AN00/target.h` 为新 target → 反汇编新 kernel_Image 填 §4.1–4.4 → `make PROJECT=<new>` → 上机回归（提权/hu/cgroup/浸泡）。逻辑模块零改动。

## 5. 已知硬约束（不可在本机消除，见 OPTIMIZATION.md §7.6）

- slab 读被 HARDENED_USERCOPY 挡；`usercopy_fallback`/`bypass` 只读（PRMEM）⇒ 无法开 slab 读。
- vmemmap/struct-page 经 configfs 读会 fault ⇒ pipe phys-r/w 路由不可用（死代码已删除；`vmemmap.c` 仅保留 sparsemem/struct-page 地址支持）。
- reclaim 命中概率性；stamp/trigger 极窗竞态固有。当前以 fake_task 加固 + `ret=0` 可重试 + 窗口收紧为最优可行解。