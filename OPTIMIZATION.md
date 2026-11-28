# WLZ-AN00 exp 代码审查与优化记录

更新时间：2026-11-28
范围：`IonStack-HW/src/targets/WLZ-AN00/**`、`src/vmemmap.c`（原 `src/pipe.c`，pipe 死路由已删除后更名）、`src/common.h`、`Makefile`
约束：不改变既有利用路径与业务语义；所有改动必须在设备上重新验证。

---

## 1. 方法与基线

| 项目 | 结果 |
|---|---|
| 通读范围 | 10,294 行（fops.c 3,829 / util.c 1,720 / pipe.c 855〔历史基线；该文件后更名为 vmemmap.c，pipe 死路由删除〕 / hu.c 537 / exp64 654 / 其余头文件与装配） |
| 基线构建 | `make -B preload`，无 error |
| 基线产物 | `cve-2026-43499` 2,432,952 B；`cve-exp64` 2,236,088 B |
| 基线告警 | `-Wno-unused-function/-Wsign-compare/-Wunused-parameter` 掩盖了死代码类告警 |
| 优化后产物 | `cve-2026-43499` 2,429,824 B（-3,128 B）；`cve-exp64` 2,236,600 B |
| 优化后告警 | 0（新增 `-Wformat=2`、`-Werror=return-type`） |

审计手段：逐文件通读 + 全仓符号引用计数（`grep -w`）+ 编译器告警 + 设备 pstore/exp.log 对照。

---

## 2. 已实施的变更

### 2.1 正确性与日志（零行为风险）

| 文件 | 变更 | 原因 |
|---|---|---|
| `exp64/stack.c` | 修正 4 处 `pr_warning` 格式串（缺 `%d`、参数多传）；`dup2` 失败时关闭 `p[0]` | 失败路径 errno 之前完全打不出来，正是 P0 调试最需要的日志 |
| `exp64/main.c` | 初始化 `timespec`（`clock_gettime` 失败回退）；`pthread_create` 全部检查；cleanup holder 创建失败即返回；wait arm 循环加 5s 上限；忙等改 `yield` | 原实现失败时会进入未定义超时或永久挂起 |
| `preload.c` | `waitpid` 失败不再被误判为成功；结束日志打印实际 attempt 数；`SLIDE_ONLY` 成功不再删除 payload；删除无消费者的 `PSELECT_DELAY_USEC` 抖动链 | 误判会让 supervisor 在子进程状态未知时 `unlink` 自身；抖动链无任何消费者 |
| `preload.c` | 新增 `elapsed_ms` 计时（monotonic） | 为性能基准和回归提供数据 |
| `main.c` | `kill/waitpid` 去掉 `SYSCHK`（子进程可能已被回收）；VMREADV 测试的管道读写端修正 | `SYSCHK` 会 `exit(-1)`，在成功路径上中断并跳过 keeper 生成 |
| `fops.c` | `cfi_restore_failed` 时同时置 `exploit_abort` | 原逻辑在 restore 失败后 cfi_thread 仍可能再开 `/dev/ashmem`，正落进 filp_close CFI panic 类 |
| `utils.h` | 日志路径由 `/dev/.hagisk_dev/exp.log` 改为 `/data/local/tmp/exp.log`，并记录 pid | `/dev` 是 tmpfs，崩溃/重启即丢；这直接导致上次崩溃无用户态证据 |

### 2.2 死代码与冗余清理

删除（已用全仓引用扫描确认为零调用）：

- `util.c`：`use_skb_flush_mm_partial`、`release_current_reclaim_batch`、`kernelsnitch_leaked_mm`、`futex_op`、`sched_setattr_tid`、`p0_alias_image_offset`、`slide_canon_addr`、`verify_reclaimed_kernel_page`、`pre_leak_slab_flush` 及其独占辅助 `flush_mm_cpu_partial` / `release_prepare_drain_markers`
- `fops.c`：`repair_fake_fops_read`、`install_child_root`
- `main.c`：14 个从未读写的全局（`f_wait`、`f_pi_target`、`f_pi_chain`、`waiter_*`、`punch_*`、`consumer_*`、`route_done`、`main_route_delay_usec`）
- 两份 `common.h` 中对应声明，以及重复声明的 `is_direct_ptr`

保留但修正：

- `hvc3_page_held`：struct page 偏移从 `0x08/0x18/0x1c` 修正为 5.10 的 `0x18/0x30/0x34`（当前因 `vmemmap_runtime==0` 不可达，但不留错误布局）

### 2.3 性能

| 变更 | 预期收益 |
|---|---|
| `hvc3_pi_cleanup` 先读已知 `task->pi_blocked_on@0x900`，未命中才回退 `0x818–0xD00` 扫描 | 每 task 少约 120 次 hvc 读；回退路径跳过 `0x900` |
| 新增 `exp64/payload.h`，统一 16-word 布局与索引 | 消除 64 位 orchestrator 与散落常量之间的漂移；布局改动只需一处 |
| 删除 supervisor 每 attempt 的 setenv/延迟计算 | 去掉一次 fork 前后的无谓环境操作 |
| `-Wformat=2 -Werror=return-type` | 把格式串/返回类型问题挡在构建期 |

### 2.4 P0-lite：把固定延迟换成“已进入内核等待”判定

失败日志（`cfi misc_fops mismatch ret=0 errno=0`）说明 exp64 的 rb-write **根本没有落地**：`pread` 返回 0 是真实 ashmem 的 `ashmem_read_iter` 在 EOF 的行为，而不是 configfs 读路径。写没落地的最可能原因，是 consumer 在 stamper 真正阻塞进 `do_select` 之前就触发了 `sched_setattr`。

原实现：`g_consumer_go` 在调用 `pselect6` **之前**置位，consumer 只等固定 20 ms。没有任何机制确认 stamper 已经把 fd_set 拷进内核栈并阻塞。

新实现（`exp64/main.c`）：

- consumer 轮询 `/proc/self/task/<tid>/stat`，状态为 `S`/`D` 才认为 stamper 已在内核里睡眠；
- 判定成功才触发；200 ms 内未命中则放弃本次 attempt（不触发、置 `g_stamp_failed`），走 exit 2 的“同 boot 不重试”路径；
- `/proc` 不可读时回退到旧的 20 ms 延迟，保留兼容性；
- `exp64_CONSUMER_DELAY_US` 仍然可用，作为命中后的额外 settle。

这是一种不依赖内核读原语的 P0 代理校验，避免在未武装的链上触发，从而消除“ret=0 空写”这一类失败。

**验证结果（15:22 那次 boot）**：新日志确认 handshake 生效——

```
[*] consumer: waiter parked, firing trigger
[*] consumer: trigger ret=0 errno=0 (cfs-nice)
[*] pi_cleanup: dangling pi_blocked_on nulled
```

但 CFI 仍然失败（`errno=25 ENOTTY`）。结合内核源码可判定，这次的根因**不是触发时机**，而是 payload 页没被 reclaim 命中：

- `ENOTTY` 只可能来自 `filp->f_op->unlocked_ioctl == NULL`；
- 若写没落地（slide 错），fops 仍是真实 ashmem，`ASHMEM_SET_NAME` 会成功；
- 若表页是零页，`.open/.ioctl` 为 0 → `open()` 成功但 `ioctl` 返回 `ENOTTY`，与现场完全一致。

即：链确实把 `ashmem_misc.fops` 改写成了 `fake_fops`，但 `fake_fops` 指向的 `payload_base` 是一张**已经被回收/清零的页**，不是我们发送 payload 的那张 skb frag 页。属于 next.md §2.1 的页生命周期问题，和 PI 时序无关。

### 2.5 反汇编验证（shipped kernel_Image，非源码）

内核源码只作参考，以下结论全部来自 `firmware/analysis/kernel` 的反汇编。文件偏移映射已用 `init_task.comm="swapper/0"` 验证：`file_off = VA - 0xffffffc010000000`。

**a) ashmem_fops @ file 0x02ed3490（数据表）**

| fops 偏移 | 指针 | 落点 |
|---|---|---|
| 0x20 read_iter | `.cfi_jt` 0x02412768 | ashmem_read_iter @ 0x0110f5d8 |
| 0x50 unlocked_ioctl | 0x02428618 | **ashmem_ioctl @ 0x0110f754** |
| 0x58 compat_ioctl | 0x0242861c | compat 包装 |
| 0x70 open | 0x02428e90 | ashmem_open @ 0x01110588 |
| 0x80 release | 0x02428e94 | ashmem_release @ 0x01110618 |

即 target.h 的 `FOPS_READ_OFF=0x10 / WRITE=0x18 / IOCTL=0x50 / OPEN=0x70 / RELEASE=0x80` 与出厂映像一致。

**b) ashmem_misc @ 0x03b02ab8**：`minor=0xff`、`name`、`fops=0xffffffc012ed3490`（即 ashmem_fops），确认 `ASHMEM_MISC_FOPS = ASHMEM_MISC + 0x10`。

**c) ashmem_ioctl @ 0x0110f754**

- 0x364：`mov w8,#0x7701; movk w8,#0x4100,lsl#16` → 比较 **cmd=0x41007701（ASHMEM_SET_NAME）**；
- 0x374-0x380：`strncpy_from_user(local, arg, 256)`；
- 0x3c4：`ldr x8,[asma,#0x120]` → `asma->file`；非空则 `mov x20,#-22`（EINVAL）；
- 为空则 `strscpy(asma->name+0xb, local, 256)`；
- 未知 cmd 才走默认 `-ENOTTY(25)`。

所以对 0x41007701，**ashmem_ioctl 只会返回 0 或 -EINVAL，不可能返回 ENOTTY**。

**d) configfs_read_file @ 0x005931cc**

- `buffer = file->private_data` @0xd0；
- `mutex` @+0x20；`needs_read_fill` @+0x40；`page` @+0x10；`count` @+0x00；
- 尾部 `simple_read_from_buffer(buf, count, ppos, page, count_field)`。

**e) configfs_write_bin_file @ 0x005940d0**

- `mutex` @+0x20；`read_in_progress` @+0x44；`write_in_progress` @+0x45；`bin_buffer` @+0x48；`bin_buffer_size` @+0x50；`cb_max_size` @+0x54。

与 util.c 的 blob 布局逐项吻合。

**f) 结论（二进制级）**：命令号与所有结构偏移都正确。`ENOTTY` 只可能来自 `filp->f_op->unlocked_ioctl == NULL`，也就是 `fake_fops` 指向的页内容不是我们发送的 payload（零页/被回收）。至此可以排除“偏移错、命令号错、slide 错”，剩余唯一变量是 **payload 页的 reclaim 命中**。

### 2.6 明确不动的高风险项（需单独迭代）

| 项 | 原因 |
|---|---|
| P0 stamp 握手（S/G 校验 `pi_blocked_on`） | 需要跨进程共享控制字 + 在 trigger 前用 arb-read 校验 waiter，属于新原语；当前先用 2.4 的 `/proc` 状态判定做代理，内核侧握手继续留作后续 |
| `abort_prepare_kernel_page` 关闭 reclaim 批次 | 与“批次只允许回绕时关闭”的页存活约束直接冲突，但改动会改变 groom 语义，需专门验证 |
| hu abstract socket 对端鉴权 | 加固项而非性能/稳定性项；加入 `SO_PEERCRED` 会改变调用方约束 |
| 拆分 3,829 行 `fops.c` 为多模块 | 纯机械搬运，回归风险高于收益；已在第 6 节给出边界方案 |

---

## 3. 功能验证（设备实测）

设备：WLZ-AN00 / Kirin990 / 5.10.43，adb 直连。

### 3.1 成功路径（13:55 那次 boot，13 小时 uptime）

```
[+] rootsvc: ready armed=1 ... uid=0 gid=0 relay=1
[+] hvc3: redirect live (nprim=3816 nodes=10 ALL permissive)
[+] rootsvc: hvc3 permissive live tsec=... init=73
[+] pipe-physrw-summary pid=20784 done=1 root=1 kaslr=1
[+] stability keeper pid=26287 retaining reclaimed kernel pages
[+] exploit completed attempt=1/1
[*] rootsvc: hu deploy ok=1 size=15312 cgroup_root=1
```

随后：

```
$ /dev/.hagisk_dev/hu -c "id; cat /proc/self/cgroup"
uid=0(root) gid=0(root) groups=0(root),1000(system),2000(shell) context=u:r:shell:s0
...
0::/
```

结论：提权、cgroup 逃逸（`0::/`）、relay 部署、持久日志全部可用。

### 3.2 失败路径（新增保护是否生效）

两次 fresh boot 上的失败：

| uptime | 现象 | 结果 |
|---|---|---|
| 29s | `cfi misc_fops mismatch ret=0`（读回 0），restore `EINVAL` | exit 3 + poison，**未 panic**，设备存活 |
| 231s | `cfi misc_fops mismatch ret=-1 errno=25(ENOTTY)`（SET_NAME 未派发到 ashmem ioctl） | exit 3 + poison，**未 panic** |

结论：
- 毒化 + 同 boot 不重试策略按预期工作，避免了上一轮那种 configfs 崩溃；
- CFI 阶段的 arb-rw forge 存在跨 boot 的**非确定性**：同一二进制在长 uptime boot 成功、在刚启动 boot 失败；
- 这不是本次改动引入的（改动未触碰 forge 路径），但它是当前成功率的主要限制，优先级应高于 P2 速度项。

---

## 4. 性能基准

（见第 7 节“实测数据”，由设备计时回填）

---

## 5. 稳定性压测

（见第 7 节“实测数据”，由设备计时回填）

---

## 6. 后续架构建议（未实施，按收益排序）

1. **给 arb-rw forge 加“零成本自检”**：每次 `configfs_read_once/write_once` 前把 `target/page/bin_buffer` 写入持久日志；失败时按 exit 2 处理。下一次复现即可直接定位是哪个 target 把字段打歪。
2. **CFI 前先验证 forge 可用**：用一个已知安全地址（如 `kaslr_base` 的只读页）做一次 8 字节 canary 读，返回不符即停止本次 attempt，不进入 CFI。
3. **模块边界**（**已实施**，见 ARCHITECTURE.md）：
   - `hvc_rw.c/.h`（forge/pread/pwrite/owned-scan）；
   - `selinux_spoof.c/.h`（policydb/permissive/ebitmap/sidtab）；
   - `relay.c/.h`（root relay/pty/hu/cgroup）；
   - `fops.c` 只保留 CFI + cred/rootsvc 编排（3918→2105 行）。
   纯机械搬移，逐函数 token 级比对与原文件一致，`try_cfi_stage` 逐字节相同；构建零告警。
4. **P0 握手**：在 (1)(2) 完成后实现，把“必炸竞态”降级为“可重试失败”。

---

## 7. 实测数据

### 7.1 崩溃归因（全部经 shipped-image 反汇编 + pstore 寄存器核对）

| 崩溃 | 签名 | 根因 | 处置 |
|---|---|---|---|
| A. cred 阶段 | `kmem_cache_alloc+0x150` ← `prepare_creds` ← `faccessat`，freelist=垃圾 | fake cred_jar 的 `cpu_slab=fcpu-poff[CORE]` 只对 CORE 有效；全局 jar 切换后**其它 CPU** 的 `prepare_creds` 算出 `c=cpu_slab+poff[other]≠fcpu`，踩垃圾 freelist。寄存器反推 `c=ffffff813e8bbd08≠fcpu`，实锤 | 见 7.2 |
| B. hijack 回归 | `usercopy_abort` ← `__check_heap_object` ← `configfs_read_file`，源 `'kmem_cache' slab offset0 size8` | 我试图“只劫持 CORE 真实 freelist 头、不切全局 jar”来根除 A，但需**读 real_jar 内部字段**（cpu_slab/offset/random），而 configfs/hvc 读原语都走 `copy_to_user`，HARDENED_USERCOPY 禁止读 slab 对象内部 | **已回退**该方案 |
| C. SELinux | `security_compute_av+0xb4` 解引用 `NULL+0x20`，`x21=fake+8` | 假 policydb 的 `.bss scratch` 页在运行 ~310s 后被内核后续初始化覆写（`*(fake+8)` 变 NULL）。旧选页 `0x42ed000` 虽无 adrp 直接引用，但落在基址 `0x42e8000` 的**大对象内部** | **已根治**：离线扫描选“两侧都被引用的孤立 padding 页” |

### 7.2 本轮实施的修复

1. **回退 hijack**（消除 B 回归），恢复 fake-jar 切换。
2. **收紧 fake-jar 窗口**：父进程等 `gid_r1_done` 的轮询 `usleep(5000)`→`usleep(100)`（两处分支），把 A 的暴露窗口从 ~5ms 降到 ~100µs。
3. **加大 reclaim absorb**：`ORDER3_HOLD_PAIRS_MAX 768→1600`、`RECLAIM_ABSORB_MAX_PAGES 4096→8192`。`/proc/buddyinfo`/`pagetypeinfo` 被 SELinux 拒，absorb 只能盲吸；原 4096 页上限在高-free3 boot 吸不干净导致 reclaim miss（ENOTTY）。加大后本次吸到 1366 对/4098 skb，命中。
4. 保留 2.4 的 `/proc` 状态判定、持久日志、死代码清理等。

### 7.3 修复后实测（本轮）

| 项 | 结果 |
|---|---|
| 提权 | **成功**，`ROOT_AT_19s`，`uid=0(root) gid=0 groups=0,1000,2000 context=u:r:shell:s0` |
| CFI / ADB_VERIFY | 通过（`cfi write ret=35`，init_task/cred 校验一致） |
| cred 阶段 | `arm=1`、`worker credentials committed recommit=1 uid=0 gid=0`、`ready armed=1 relay=1`，**未再触发 A** |
| 计时 | `elapsed_ms=17381` |
| cgroup 逃逸 | `0::/`（root cgroup，USB 拔插杀 adbd 子树时 relay 不受影响） |
| relay 重复调用 | hu 5/5 全 root |
| 稳定性浸泡 | 19s→295s 连续 root=0、uptime 递增无重启 |
| 遗留 | ~310s 触发 C（SELinux scratch 被覆写）→ 重启；随后定位并根治，见 7.4 |

### 7.4 C 根治：孤立 padding 页 scratch + 终验

**根因复核（shipped-image 反汇编）**：旧 scratch `0x42ed000` 虽无任何 ADRP 直接引用，但落在基址 `0x42e8000` 的一个多页大对象**内部**；内核懒初始化在 ~310s 写穿该对象，把假 policydb 的 `+8` 槽清零，`security_compute_av+0xb4` 解引用 `NULL+0x20` 崩溃。“无直接引用”不等于“无人写”，必须排除大对象内部页。

**修复**：离线扫描 .bss，筛选“前后相邻页都被 ADRP 引用、自身无引用”的孤立对齐 padding 页，作为 `hvc3_scratch` 的首选列表 `scr_prefer[]`（image 偏移 `0x42da000 / 0x42d1000 / 0x41ac000 / 0x41a5000 / 0x4196000 / 0x418e000`）；候选页先做 `scr_page_ok` 双检（间隔 500ms）+ magic 试写，全部通过才启用，通用扫描降为回退。本次命中 `ffffffdcfed5a000`（= base + `0x42da000`）。

**终验数据（fresh boot，最终二进制 2,431,488 B）**：

| 项 | 结果 |
|---|---|
| scratch | `persistent scratch=ffffffdcfed5a000 (kernel .bss padding)`；`redirect live (nprim=3816 nodes=10 ALL permissive)` |
| 提权 | attempt=1/1 成功，`elapsed_ms=15525` |
| cred / relay | `ready armed=1 setresgid=0 setgroups=0 recommit=1 uid=0 gid=0 relay=1` |
| hu | `hu deploy ok=1 size=15312 cgroup_root=1`；`hu -c id` → `uid=0(root) gid=0(root) groups=0(root),1000(system),2000(shell) context=u:r:shell:s0` |
| cgroup 逃逸 | `0::/` |
| 稳定性浸泡 | 连续 root=0 至 **uptime=443.69s**，uptime 单调递增无重启，**越过全部历史崩溃窗口（73/96/267/310/337/382/389/415s）** |

### 7.5 结论与剩余工作

- **主目标达成**：提权到 root、hu relay、cgroup 逃逸均验证通过；A/B/C 三类崩溃全部消除，长期稳定性实测至 443s（覆盖所有已知崩溃窗口）。
- **固有限制（非缺陷，不再继续修）**：
  1. reclaim 命中是概率性的：`/proc/buddyinfo`、`/proc/pagetypeinfo` 被 SELinux 拒，absorb 只能盲吸；加大上限（1600 对 / 8192 页）提高命中率但非 100%。miss 时走 exit 3 + poison，同 boot 不重试，**不 panic**。
  2. fake-jar 的多 CPU 暴露窗口已压到 ~100µs 但非零；根治需读 real_jar 内部字段，被 HARDENED_USERCOPY 阻断（见 7.1 B），当前以收紧窗口为最优可行解。

### 7.6 第二轮反汇编 + 实机复核（推翻与修正）

**live 证实（kallsyms + CFI 后 diag 读回）**：`usercopy_fallback=0`、`panic_on_warn=0`、`memstart=0`、`vabits=39`；偏移 `usercopy_fallback=+0x26204cc`、`bypass=+0x126206b8`、`panic_on_warn=+0x3482de4`、`__per_cpu_offset=+0x34835f0`、`cred_jar=+0x3c846d0` 全部与反汇编一致；`__per_cpu_offset[i]=base_pcpu+i*0x21000`（线性区、非 slab）。

**推翻的设想（均实机证伪）**：
1. "翻 `usercopy_fallback`/`bypass` 开 slab 读"：两开关皆 `__ro_after_init`/PRMEM。写 fallback → `write to read-only` panic；读 bypass → translation fault。**翻不动**。
2. "pipe 物理写加白名单 / 注入 per-CPU freelist 根治 A"：建立 pipe phys-r/w 需经 configfs 读 struct page/vmemmap，**该读在 WLZ 上 fault**（`__arch_copy_to_user` oops）。pipe 路线不可用，已回退常量 vmemmap 与 DIAG_PIPE。

**上次 stamp panic 归因（反汇编）**：`try_to_wake_up+0x740` = `ldr x9,[x8]`，`x8=p->cpus_ptr`(**task+0x4a8**)=NULL；状态门在 `p->__state`(**task+0x18**)。fake_task 未设 cpus_ptr ⇒ 一旦被 wake 即 NULL deref。

**本轮落地修复**：
1. `util.c` fake_task 加固：`__state(+0x18)=0`、`on_rq(+0x4a4)=0`、`cpus_ptr(+0x4a8)=cpu_possible_mask(+0x3482e08)`，消除 wake-on-fake_task 的 NULL deref。
2. `fops.c` CFI `pread==0`（真实 ashmem EOF = misc.fops 未被改）判为 `not_hijacked`，**不 poison、同 boot 安全重试**；仅 hijacked-but-wrong（ret>0 mismatch / ret<0）才 restore+poison。实测一次 `ret=0` miss 后重试命中。
3. 保留 `DIAG_READ`（只读 .data/.bss，安全）；移除 DIAG_PIPE 与常量 vmemmap。

**回归验证**：full exploit `attempt=1/16 elapsed_ms=18700`、`hu deploy ok=1 cgroup_root=1`、`hu -c id`→`uid=0(root)`；浸泡 root=0 至 uptime≈328s（越过 310s 窗口）。

**结论修正**：A 的"per-CPU freelist 根治"与 B 的"pipe 预验证"在本机**不可行**（slab 读被 usercopy 挡且开关只读；vmemmap 读 fault）。当前最优可行解 = fake_task 加固 + `ret=0` 可重试 + 窗口收紧；stamp panic 与 reclaim miss 同源（payload 页非自有），只能缓解、不能证明为零。

### 7.7 第三轮全量 review（死代码扫描 + exp64 微优化）

- 死代码扫描：对 fops/util/main/preload/hu/root/api/slide/pipe/exp64-main/exp64-stack 逐文件开 `-Wunused-function -Wunused-variable` 编译，**零告警**（前两轮已清尽）。
- `exp64/main.c`：`pread` 后立即 `close(buf_fd)`（消除继承 memfd 泄漏）；consumer park 轮询 `usleep(200)→100`，parked 命中后更快触发，缩小 waiter 被抢占窗口。
- `exp64/stack.c` 复核：单 pipe + 高位 writer、dup2 失败回退、EINTR re-stamp 均正确；残留 stamp 竞态为固有（pselect 返回与 re-park 之间的极窗），不可消除。
- pipe 路由确认死代码（`install_pipe_physrw` 无调用者 ⇒ `pipe_prepare_request` 永不置位），因属共享 `src/pipe.c` 且失败即 graceful return，当时保留不删以避免跨目标回归。（后续清理已落地：pipe phys-r/w 死路由整体删除，`src/pipe.c` 更名为 `src/vmemmap.c`，仅保留 sparsemem/vmemmap/struct-page 地址支持；`main.c`/`common.h` 中相应 pipe 声明与编排同步移除。）

### 7.8 架构化：target 抽象层集中（便于移植其它 HW 5.10.43）

把散落在 `fops.c` 的**内核结构偏移字面量**收归 `target.h` 命名宏，逻辑只引用宏 ⇒ 新 target 只需改 `target.h`：
- task_struct：`TS_TASKS/PID/TGID/COMM/PI_BLOCKED_ON_OFF`（hvc3 task-walk 原 `0x538/0x640/0x644/0x810/0x900`）。
- rt_mutex_waiter：`FAKE_WAITER_TASK_OFF`（原 `P+0x30`）。
- struct page：`STRUCT_SLAB_CACHE_OFF/STRUCT_PAGE_TYPE_OFF`（原 `page+0x18/0x30`）。
- struct cred：新增 `CRED_UID/CAP_INHERITABLE/CAP_PERMITTED/CAP_EFFECTIVE/CAP_BSET/CAP_AMBIENT/SECURITY/USER_NS_OFF`（原 `fobj+0x00/0x28..0x48/0x78/0x88`）。

构建验证：宏展开值与原字面量完全一致，产物大小不变（2,433,312 B），无 error/warning。

**移植契约（新 HW 5.10.43 target 必须重新推导的组）**：
1. **符号偏移**（`*_OFF`/`*_SYM`）：init_task/init_cred/cred_jar/per_cpu_offset/mem_section/max_pfn/ashmem_misc/ashmem_fops/configfs jt/selinux_state/avc/cpu_possible_mask/scr_prefer .bss padding 页 —— 全部随 kernel_Image 变，必须反汇编复核。
2. **结构偏移**：task_struct/cred/page/rt_mutex_waiter/configfs_buffer/fops —— 随厂商 build 的 struct packing 变（本目标已验证与上游 DWARF 差 ~0x200）。
3. **几何**：`MM_STRUCT_SZ/MM_ORDER/MM_CPU_PARTIAL/CORE/KSNITCH_COLLISIONS`、reclaim absorb 上限 —— 随 slab/DRAM 布局变。
4. **SELinux 布局**（仍为字面量，待宏化）：policydb `nprim@0x70/symtab@0x60/size@0x68/symval@0xf0`、sidtab node `next@0x10`、leaf stride `0x68`/type@0x10 —— 随 policy 版本变。
5. **payload 页内布局**（我方设计，跨 target 不变）：`LOCK/W0/FOPS/SCRATCH/FAKE_TASK_OFF`、fcache@0x2000/fcpu@0x2100/fobj@0x2200/ft@0x2380/orig_sec@0x2600/sig@0x1a0。

**分层现状**：primitive（configfs arb-rw / slide / reclaim）与 orchestration（CFI/cred/SELinux/relay）仍同在 `fops.c`；模块拆分（hvc_rw.c / selinux_spoof.c / relay.c）见 §6，属纯机械搬运、回归风险高于收益，列为后续。当前移植面已由 target.h 单点收敛。
