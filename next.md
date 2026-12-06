# 进展与变更日志（IonStack-HW / WLZ-AN00）

按轮次记录。详细证据见 OPTIMIZATION.md；架构/移植见 ARCHITECTURE.md。

## R1 基线审查与安全优化
- 逐文件通读 ~10.3k 行；修日志格式串/失败路径误判/资源泄漏；删死代码（util/fops/main 死函数与全局）。
- 新增 `-Wformat=2 -Werror=return-type`；日志改 `/data/local/tmp/exp.log`（重启不丢）。
- exp64 consumer 改 `/proc` S/D 判定再触发（替代固定延迟）。

## R2 崩溃归因与修复（pstore + 反汇编）
- A：fake cred_jar 多 CPU freelist 毒化 → 窗口 5ms→100µs。
- B：freelist-hijack 回归（usercopy_abort）→ 完整回退 fake-jar。
- C：.bss scratch 被懒初始化覆写（~310s）→ 改选孤立 padding 页；浸泡至 443s 越过全部历史窗口。
- reclaim absorb 上限 768→1600 对 / 4096→8192 页。

## R3 反汇编复核 + 实机证伪
- live 确认偏移：usercopy_fallback/bypass/panic_on_warn/__per_cpu_offset/cred_jar/memstart/vabits。
- 证伪"翻 fallback/bypass 开 slab 读"：两开关只读（写 fault / 读 fault）。
- 证伪"pipe 物理写加白名单/per-CPU freelist 根治 A"：vmemmap 经 configfs 读 fault ⇒ pipe 路由不可用，回退。
- stamp panic 归因：`try_to_wake_up+0x740` deref NULL `cpus_ptr`(task+0x4a8)。

## R4 加固与可重试
- fake_task 补 `__state=0/on_rq=0/cpus_ptr=cpu_possible_mask`。
- CFI `pread==0`（misc.fops 未被改）判安全、同 boot 重试；仅 hijacked-but-wrong 才毒化。
- exp64：close 继承 buf_fd；park 轮询 200→100µs。

## R5 架构化与移植面收敛
- 内核结构偏移字面量收归 target.h（TS_*/CRED_*/STRUCT_*/FAKE_WAITER_*）。
- fops.c 拆分：relay.c/.h、hvc_rw.c/.h、selinux_spoof.c/.h（3918→2105 行）；纯机械搬移、token 级一致。
- 目录规范：删空 src/exp32、遗留 su_daemon.c/ROOT_HELPER；pipe.c→vmemmap.c（仅留存活支持）。
- 新增 ARCHITECTURE.md（分层/职责/注释/移植契约）。

## R6 整体 review + 风格/文档重写
- 跨模块审计：无重复全局、无 .c include、头 guard 齐、未定义仅 libc；构建零告警。
- 清死声明 install_embedded_exp32；修 exp32/armeabi-v7a 过期注释。
- 加 .clang-format 并格式化第一方源码（语义不变，仅空白/字符串拼接/宏续行）。
- 重写 README/ARCHITECTURE/OPTIMIZATION/next 四文档。

## 待办
- 设备 adb 离线：上机回归（提权 + hu + cgroup + 浸泡）待接回补跑。逻辑等价性已由
  token 比对 + 构建 + exp64 sha 证明。
- SELinux policydb/sidtab 字面量宏化（移植契约 §4.4）。
# 以下为本 fork（ANA-AN00）

## R7 目标移植（WLZ-AN00 → ANA-AN00）
- 输入：本机 `kernel.elf`（带符号，`_text=0xffffffc010000000`）+ 固件版本
  `104.2.0.121C00`。`tools/make_ana_inputs.py` 生成 `ana_kallsyms.txt` + `ana_Image.bin`。
- 逐符号取偏移，**拒绝线性外推**：text 族分别是 `-0x30`（configfs/slide 符号）、
  `-0x44`（ashmem 族），数据表 `-0x12c0`（`ashmem_fops`、`anon_pipe_buf_ops`），
  `.cfi_jt` 跳板 `-0x08/-0x0c/-0x1c` 各不相同。差值表见 docs/PORTING.md。
- 确认 `.data/.bss` 对象同址（`ashmem_misc.fops`、`init_cred`、`cred_jar`、`selinux_state`、
  `security_hook_heads`、`__per_cpu_offset`、`mem_section`），`__bss_stop` 差 `-0x1a0`。
- 结构偏移按 `CONFIG_DEBUG_CREDENTIALS` **未开**处理（`cred->uid@0x00`、`security@0x78`），
  `MM_STRUCT_SZ=0x3c0`。
- `slide.c` 两根符号重算（`worker_thread 0x1028e0/0x960`、`rcu_gp_kthread 0x1e2944/0x1aa8`）。
- v14 首次跑通完整链（EVIDENCE §1）。

## R8 两处编排修复
- **顺序**：`pshm->perm_ok = 1` 移到 `pshm->svc_go = 1` 之前。旧序下 gid 位永远拿不到。
  （注：日志显示 `gid-hook chain EMPTY`，所以早期"LSM 以 EPERM 否决"的解释不成立，
  机理待查；事实是重排修好了它，见 EVIDENCE §1 的注记。）
- **安全 miss 分类**：`pread==0` ⇒ misc.fops 未被改 ⇒ `not_hijacked`，不毒化、同 boot
  重试；只有 hijacked-but-wrong 才 restore + poison。上一版把 miss 当失败，白烧 attempts。

## R9 设备诊断开关
- 新增 `ANA_DIAG`（两端 worker 的 cred/sid）、`ANA_TCRED`（只读 `task->cred` 指针，
  **不读 cred 内部**——上次读内部把机器读死）、`ANA_SWEEP`（sidtab 扫描）。
- 新增 `SVC_PERM/SVC_HVC3/SVC_PI_CLEAN` 三个逐级关闭开关，用于把失败定位到具体阶段。

## R10 内核模块可行性（否定性实验，见 docs/LIMITS.md §1）
- `KSU_LATE`：父进程写 `sig_enforce` `1→0`，打印 `modules_disabled` 与 lockdown 头。
- 父进程 `finit_module` 全 `EPERM`（capable 未过）→ 把调用移到持 fake cred 的 worker。
- worker：`CapEff=000001ffffffffff`；`finit_module(junk)` → `errno=8 ENOEXEC`（签名已开）；
  真 `.ko` → `errno=2 ENOENT`（Unknown symbol）。
- 结论：本内核 `# CONFIG_KPROBES is not set`，KSU 的 arm64 hook 后端无载体；text 与线性别名
  均只读 ⇒ **LKM 模式不可实现**。

## R11 线性别名探针
- `KSU_ALIAS`：读 `kimage_voffset(0x2620388)` / `memstart_addr(0x2620378)`，按
  `PAGE_OFFSET + (x - kivo) - memstart` 算别名，**读比对通过才写相同字节**。
- v13 被错误守卫（`memstart != 0`）跳过；修正后重跑（v15）在 slide 之后整机中断，
  **结论未取得**（EVIDENCE §4/§5）。

## R12 下游接线研究（docs/INTEGRATION.md）
- Hagisk：模块安装/激活可用；`suu` 是独立于 relay 的第二条 root 通道。
- ReZygisk：需伪造 APatch（`apd 10655`）才肯启动；`state.json` 可确认 zygote 注入成功。
- **注入只到 zygote**：App 子进程 `libzygisk=0`，Zygisk Next 表现相同 ⇒ 瓶颈在华为定制 zygote。
- PlayIntegrityFix：移植到 Hagisk；修掉 `FORCE_DENYLIST_UNMOUNT → setns` 破坏 GMS 网络
  的 bug（二进制补丁 `0x4c00: b4000088→14000004`）。最终仍只有 `BASIC`（设备未认证）。

## 待办
- 浸泡回归（越 73/96/267/310/337/382/389/415s 全部窗口）。
- `cgroup_escape_self()` 在 ANA-AN00 上未验证。
- 别名可写性结论缺失（v15 中断）。
- WLZ-AN00 目标未在本 fork 回归。
- （上游遗留）SELinux policydb/sidtab 字面量宏化（移植契约 §4.4）。
