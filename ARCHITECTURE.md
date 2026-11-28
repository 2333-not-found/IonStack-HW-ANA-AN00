# 架构与移植规范（IonStack-HW / HW 5.10.43）

定义分层、模块职责、代码风格、注释规范与移植契约。核心原则：**逻辑与设备解耦**——
移植到新 HW 5.10.43 target 只改 `target.h`（+ 反汇编复核），逻辑模块零改动。

## 1. 分层

```
orchestration   fops.c            CFI 编排 + cred/fk3/rootsvc + 失败归因/毒化
modules         relay.c           root shell relay / pty / hu socket / cgroup
                selinux_spoof.c   scratch / 假 policydb / permissive / sidtab / AVC
                hvc_rw.c          configfs 16MB 块 arb-rw + owned-page scan
support         vmemmap.c         sparsemem / vmemmap / struct-page 地址支持
                util.c            reclaim/groom + configfs 单次原语 + payload 组装
                slide.c           KASLR slide 泄漏
                api.c             嵌入 exp64 安装/launch
                kernelsnitch/     futex 哈希侧信道（vendored）
                exp64/            EL0 stamp/trigger（waiter/owner/consumer/clean）
target          target.h          唯一设备相关单点
```

依赖自上而下；同层模块互不依赖（selinux_spoof 依赖 hvc_rw 原语；relay 独立）。
跨模块接口仅经 `relay.h` / `selinux_spoof.h` / `hvc_rw.h`；私有 helper 保持 `static`。

## 2. 模块职责

| 模块 | 职责 | 关键符号 | 禁止 |
|---|---|---|---|
| fops.c | CFI 校验/恢复、boot_id 恢复、ADB_VERIFY、DIAG_READ、cred 两阶段、失败毒化 | `try_cfi_stage`、`repair_fake_fops_llseek`、`restore_slide_boot_id`、`gid0_arm/finish_fake_jar`、`hvc3_pi_cleanup` | 不实现 relay/SELinux/arb-rw 细节 |
| relay.c | blob 读写桥、命令 runner、pty/tty、hu socket、cgroup 逃逸 | `relay_blob_service`、`relay_run_service`、`hu_sock_pump`、`tty_pump`、`cgroup_escape_self` | 不做提权/SELinux |
| selinux_spoof.c | .bss scratch 选页、假 policydb、permissive ebitmap、sidtab 扫描、AVC flush | `hvc3_scratch`、`hvc3_fake_policydb`、`scan_sidtab` | 不做 cred/relay |
| hvc_rw.c | 16MB 块 forge/pread/pwrite、owned-page 校验、iomem 边界 | `struct hvc_rw`、`hvc_forge/read_at/write_at/read64`、`hvc3_find_owned` | 不做 SELinux 语义 |
| vmemmap.c | mem_section 解析、vmemmap base、pfn↔page↔VA | `resolve_vmemmap_base`、`direct_to_page`、`page_to_direct`、`wlz_va_page_ok` | 不含 pipe phys-r/w（已删） |
| util.c | reclaim/groom、kernelsnitch、configfs 单次原语、payload | `prepare_good_kernel_page`、`configfs_read/write_once` | — |
| target.h | 全部设备常量 | 宏 | 不含逻辑 |

## 3. 代码风格与注释规范

- 风格：`.clang-format`（BasedOnStyle LLVM, IndentWidth 2, ColumnLimit 90,
  BreakBeforeBraces Attach, PointerAlignment Right, SortIncludes false,
  ReflowComments false）。仅第一方源码；vendored `kernelsnitch/` 不格式化。
- 每个 `.c/.h` 统一文件头：
  ```
  /*
   * <module> — <one-line responsibility>.
   * Layer: <orchestration|module|support|target>.
   * Target-agnostic logic; all device-specific offsets live in target.h.
   */
  ```
- 头文件 include guard（`<MODULE>_H`）。
- 行内注释英文、解释"为什么"（反汇编地址 / pstore 归因 / 竞态窗口），不重复字面代码。
- 偏移宏必须带来源注释（反汇编 / GDB ptype / live 验证）。

## 4. 移植契约（新 HW 5.10.43 必改/必复核）

1. **符号偏移**（随 kernel_Image 变，反汇编复核）：`INIT_TASK/INIT_CRED/CRED_JAR_SYM/
   PER_CPU_OFFSET/MEM_SECTION/MAX_PFN/ASHMEM_MISC/ASHMEM_FOPS/CONFIGFS_*_JT/
   SELINUX_STATE/SELINUX_AVC/CPU_POSSIBLE_MASK/scr_prefer[]`。
2. **结构偏移**（随厂商 packing 变）：`TS_*`、`CRED_*`、`STRUCT_PAGE_*`、
   `FAKE_WAITER_*`、`CFG_*`、`FOPS_*`。
3. **几何**：`MM_STRUCT_SZ/MM_ORDER/MM_CPU_PARTIAL/CORE/KSNITCH_COLLISIONS`、absorb 上限。
4. **SELinux 布局**（随 policy 版本变；部分仍为 selinux_spoof.c 字面量，需复核）：
   policydb `nprim@0x70/symtab@0x60/size@0x68/symval@0xf0`、sidtab `next@0x10`、
   leaf stride `0x68`/type@0x10。
5. **payload 页内布局**（我方设计，跨 target 不变）：`LOCK/W0/FOPS/SCRATCH/FAKE_TASK_OFF`、
   fcache@0x2000/fcpu@0x2100/fobj@0x2200/ft@0x2380/orig_sec@0x2600/sig@0x1a0。

步骤：复制 `targets/WLZ-AN00/target.h` → 反汇编新 Image 填 1–4 → `make PROJECT=<new>`
→ 上机回归（提权/hu/cgroup/浸泡）。

## 5. 已知硬约束

slab 读被 HARDENED_USERCOPY 挡且开关只读；vmemmap 经 configfs 读 fault；reclaim
概率性 + stamp 极窗竞态。详见 OPTIMIZATION.md。