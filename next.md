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