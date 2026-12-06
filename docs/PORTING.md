# ANA-AN00 移植记录：全部偏移的来源与复核方法

目标：HUAWEI P40 **ANA-AN00**，Kirin 990 5G，HarmonyOS **4.2.0.121**
（版本串 `104.2.0.121C00`），kernel `5.10.43`，arm64，`VA_BITS=39`，4K 页。

这份文档是 `src/targets/ANA-AN00/target.h` 的**推导依据**，也是换设备时的操作手册。
规则只有一条：**所有数字必须来自这台机器的内核镜像或运行时实测，不能从 WLZ-AN00
沿用**——同 SoC 也不行（见文末差值表）。

---

## 0. 输入从哪来

| 输入 | 来源 | 说明 |
|---|---|---|
| `kernel.elf` | 从本机固件包里的 `UPDATE.APP` / `boot.img` 解出的内核镜像，手工补符号表 | **必须带符号**；地址以 `_text = 0xffffffc010000000` 为基准 |
| `ana_kallsyms.txt` | `python tools/make_ana_inputs.py kernel.elf` | `<addr> <type> <name>` 三列 |
| `ana_Image.bin` | 同上 | 扁平镜像，`file_off == VA - _text`，供 `ana_lsm_hooks.py` / `ana_gid_hook_sites.py` 直接改字节 |
| `docs/5.10.43-p40.conf` | `zcat /proc/config.gz`（或 ikconfig 提取） | 反汇编时要先知道 `CONFIG_*`，否则会把内联/裁剪读错 |
| IDA 数据库 | `kernel.elf.i64` | 用来**复核**每个偏移的 xref，不只用来找符号 |

`make_ana_inputs.py` 只做两件事：解析 ELF 符号表、把 `PT_LOAD` 段按 VMA 拼成扁平镜像。
`target_generator/generate_target.py` 负责把符号灌进 `target.h` 模板，**但结构偏移
它算不出来**，必须人来定（见 §2）。

---

## 1. 符号偏移（随内核镜像变）

`_text` 基址：`KIMAGE_TEXT_BASE = 0xffffffc010000000`（39-bit VA 的 `__START_KERNEL_map`）。
物理加载：`P0_KERNEL_PHYS_LOAD = 0xa8000000`；KASLR slide 以 **512KB** 对齐。

| 符号 | ANA-AN00 | WLZ-AN00 | Δ |
|---|---|---|---|
| `ashmem_ioctl` | `0x0110f710` | `0x0110f754` | `-0x44` |
| `compat_ashmem_ioctl` | `0x011102cc` | `0x01110310` | `-0x44` |
| `ashmem_mmap` | `0x01110318` | `0x0111035c` | `-0x44` |
| `ashmem_open` | `0x01110544` | `0x01110588` | `-0x44` |
| `ashmem_release` | `0x011105d4` | `0x01110618` | `-0x44` |
| `ashmem_show_fdinfo` | `0x01110740` | `0x01110784` | `-0x44` |
| `configfs_read_file` | `0x0059319c` | `0x005931cc` | `-0x30` |
| `configfs_write_bin_file` | `0x005940a0` | `0x005940d0` | `-0x30` |
| `generic_file_splice_read` | `0x004d92e0` | `0x004d9310` | `-0x30` |
| `noop_llseek` | `0x00466cc0` | `0x00466cf0` | `-0x30` |
| `worker_thread` | `0x001028e0` | `0x00102910` | `-0x30` |
| `rcu_gp_kthread` | `0x001e2944` | `0x001e2974` | `-0x30` |
| `ashmem_fops`（数据） | `0x02ed21d0` | `0x02ed3490` | `-0x12c0` |
| `anon_pipe_buf_ops`（数据） | `0x02e31f88` | `0x02e33248` | `-0x12c0` |
| `ashmem_misc.fops`（数据） | `0x03b02ac8` | `0x03b02ac8` | `0` |
| `init_task` | `0x034947c0` | 同 | 0 |
| `init_cred` | `0x034a46a0` | 同 | 0 |
| `cred_jar` | `0x03c846d0` | 同 | 0 |
| `selinux_state` | `0x03e13ac8` | 同 | 0 |
| `selinux_avc` | `0x03e12280` | 同 | 0 |
| `security_hook_heads` | `0x026209f8` | 同 | 0（长度 `0x6b0`） |
| `__per_cpu_offset` | `0x034835f0` | 同 | 0 |
| `mem_section` | `0x03dfbc38` | 同 | 0 |
| `max_pfn` | `0x03dfbad0` | 同 | 0 |
| `__bss_stop` | `0x042eff58` | `0x042f00f8` | `-0x1a0` |

**读法**：`.data/.bss` 的对象（`ashmem_misc.fops`、`init_cred` 等）在两台机器上同址，
因为内核数据段布局由同一份源码 + 同一 len 的配置决定；**代码段和少数含指针的表**
（`ashmem_fops`、`anon_pipe_buf_ops`）会因编译器/函数增减而整体平移。
所以"text 一律 `-0x30`"是错的——ashmem 族是 `-0x44`，数据表是 `-0x12c0`。**必须逐项取。**

### CFI 跳板（`__cfi_jt`）

华为的 CFI 是**按函数签名的范围检查**：`fops` 槽位必须指向 `.cfi_jt` 里的跳板，指向
真实函数体会被拒绝（`errno=25`）。跳板偏移与函数偏移**不是线性关系**，必须单独取：

| 槽 | ANA-AN00 | WLZ-AN00 | Δ |
|---|---|---|---|
| `ashmem_ioctl` | `0x024285fc` | `0x02428618` | `-0x1c` |
| `compat_ashmem_ioctl` | `0x02428600` | `0x0242861c` | `-0x1c` |
| `ashmem_mmap` | `0x024229bc` | `0x024229c8` | `-0x0c` |
| `ashmem_open` | `0x02428e74` | `0x02428e90` | `-0x1c` |
| `ashmem_release` | `0x02428e78` | `0x02428e94` | `-0x1c` |
| `ashmem_show_fdinfo` | `0x024127d0` | 同 | 0 |
| `ashmem_llseek`（真实表） | `0x024117d0` | 同 | 0 |
| `configfs_read_file` | `0x02420c38` | `0x02420c40` | `-0x08` |
| `configfs_write_bin_file` | `0x02420fbc` | `0x02420fc8` | `-0x0c` |
| `noop_llseek` | `0x02411768` | 同 | 0 |

取法：`llvm-objdump -d` 反汇编 `.cfi_jt` 区（`0x0241xxxx–0x0242xxxx`），每 4 字节一个
`b <target>`；把 target 与 `kallsyms` 对号。**不要**用"函数地址 + 固定偏移"推。

---

## 2. 结构偏移（随厂商 packing 变，必须反汇编确认）

| 宏 | ANA-AN00 | 怎么来的 |
|---|---|---|
| `TS_REAL_CRED_OFF` | `0x07f8` | `proc_pid_status` 里 `Uid:` 那段的 `atomic_load(task+imm)` |
| `TS_CRED_OFF` | `0x0800` | `__arm64_sys_getuid` → `LDR X8,[X8,#imm]` 的 `imm` |
| `CRED_UID_OFF` | `0x00` | **`CONFIG_DEBUG_CREDENTIALS` 未开**，`cred->uid` 在结构头；开了会是 `0x14` |
| `CRED_SECURITY_OFF` | `0x78` | `selinux_task_kill` 里 `LDR X?,[cred,#imm]`（内联的 `cred_sid`） |
| `MM_STRUCT_SZ` | `960`（`0x3c0`） | `mm_cachep` 对象大小；**不是** 6.x 的 `0x500` |
| `STRUCT_PAGE_SIZE` | `0x40` | 39-bit VA + 4K 页的 `struct page` |
| `SELINUX_POLICY_OFF` | `0x50` | `selinux_state.policy` 在 `selinux_state` 内的偏移 |

⚠️ **`CONFIG_DEBUG_CREDENTIALS` 是陷阱**：`huawei_noh-an01_5_10_43`（同为 Kirin 9K /
5.10.43）开了它，`cred->uid` 在 `+0x14`、`cred->security` 在 `+0x90`。ANA-AN00 没开。
抄错这两个会直接 `commit_creds` 崩溃。

结构偏移的复核手段（三选二，不要只用一个）：

1. **反汇编**：找那个结构的典型访问点，读 `LDR/STR` 的立即数。
2. **IDA xref**：`xrefs_to(init_cred)` 若只有读者没有写者，说明 `init_cred.security`
   运行期是 NULL——这决定了我们能不能直接把 `task->cred` 指向 `init_cred`（不能，
   会立刻在 `security_task_*` 里空指针）。
3. **运行时**：`ANA_DIAG=1` / `ANA_TCRED=1` 打印实际读到的值，与预期形态比对。

---

## 3. 几何与竞态参数

| 宏 | ANA-AN00 | 备注 |
|---|---|---|
| `MM_ORDER` | 3 | order-3 页回收/吸收 |
| `MM_CPU_PARTIAL` | 上游值 | `mm_cachep` 的 per-CPU partial 上限 |
| `CORE` | 上游值 | fake-jar 多 CPU freelist 毒化窗口（~100µs） |
| `KSNITCH_COLLISIONS` | 上游值 | futex 哈希侧信道碰撞集 |
| absorb 上限 | 1600 对 / 8192 页 | 上游 R2 调过；ANA 沿用并实测有效 |

这些**不是**按镜像算出来的，是按"跑多少次能稳"调出来的。改设备时先沿用，失败再调。

---

## 4. slide.c 的两根符号

`tracefs` 的 `sched_blocked_reason` 会打印 `worker_thread` / `rcu_gp_kthread` 里的地址，
用它反推 image base。两条符号的**偏移和大小**都要对：

| 符号 | ANA-AN00 偏移 | 大小 | 校验方式 |
|---|---|---|---|
| `worker_thread` | `0x001028e0` | `0x960` | 下一个符号 `worker_enter_idle` 在 `0x103240` |
| `rcu_gp_kthread` | `0x001e2944` | `0x1aa8` | 下一个符号 `dump_blkd_tasks` 在 `0x1e43ec` |

`tools/ana_slide_syms.py` 直接从 `ana_kallsyms.txt` 里取"符号地址 + 与下一个符号的差"，
比手抄可靠。运行时会打印命中 site 与投票结果：

```
slide site[0] worker_thread+0x590 count=10
slide: best base=ffffffdbf4a80000 votes=96 support=3
slide-kaslr-ok source=blocked_reason base=ffffffdbf4a80000 slide=0000001be4a80000
```

`support=3` 表示三个 site 都投给了同一个 base；只有 1–2 个 site 时不要继续。

---

## 5. 移植检查清单（按顺序做，每步都能单独验证）

1. `SLIDE_ONLY=1` → 只验 KASLR。跑 3 次，base 必须稳定且 `support=3`。
2. `DIAG_READ=1` → 只验 CFI 之后的只读原语（`pread` 的返回值语义见 fops.c）。
3. 完整链跑到 `rootsvc: service sid=... installed`。
4. `hu -c id` → `uid=0` 且 `context=u:r:shell:s0`。
5. `ANA_DIAG=1` 复核两端 worker 的 cred/sid（确认不是"读错指针的假成功"）。
6. 浸泡：`uptime` 至少越过上游记录的历史崩溃窗口（73/96/267/310/337/382/389/415s）。

任一步失败，用 `/sys/fs/pstore/console-ramoops-0`（本机可读）归因，别猜。
