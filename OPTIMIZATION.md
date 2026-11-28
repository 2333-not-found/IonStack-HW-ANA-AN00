# 审查 / 优化 / 修复记录（IonStack-HW / WLZ-AN00）

目标：最高稳定性 + 最优性能 + 零冗余 + 清晰分层 + 可移植。约束：不改变利用路径语义；
所有内核布局结论以**出厂 kernel_Image 反汇编**为准（Code_Opensource 仅参考），并通过
pstore / 真机复核。设备：WLZ-AN00 / Kirin990 / 5.10.43。

## 1. 方法与基线
- 通读 ~10.3k 行；全仓符号引用计数 + `-Wunused-function/-variable` 扫描（终态零告警）。
- 构建 `make -B preload`（NDK r27）；新增 `-Wformat=2 -Werror=return-type`。
- 反汇编工作流：llvm-objcopy raw→ELF(.text VMA) + llvm-objdump；`file_off = VA - runtime_base`。

## 2. 正确性 / 日志 / 资源
- exp64/stack.c 修 4 处格式串、dup2 失败关 p[0]；main.c 初始化 timespec、检查 pthread_create、有界等待。
- preload.c waitpid 失败不再误判成功；SLIDE_ONLY 不删 payload；新增 elapsed_ms。
- main.c kill/waitpid 去 SYSCHK；VMREADV 管道端修正。
- utils.h 日志改 `/data/local/tmp/exp.log`（tmpfs /dev 重启即丢）+ 记录 pid。
- exp64 close 继承 buf_fd；consumer park 轮询 200→100µs。

## 3. 死代码清理
- util/fops/main 死函数与 14 个死全局；两份 common.h 对应声明。
- 死 pipe phys-r/w + groom（~40 符号）删除；pipe.c→vmemmap.c 仅留存活支持。
- 删空 src/exp32、遗留 su_daemon.c/ROOT_HELPER、死声明 install_embedded_exp32。
- 修过期注释（exp32→exp64、armeabi-v7a→aarch64）。

## 4. 性能
- hvc3_pi_cleanup 先读已知 pi_blocked_on@0x900，未命中才回退扫描。
- exp64/payload.h 统一 16-word 布局；consumer 以 /proc S/D 判定替代固定延迟。
- reclaim absorb 上限 768→1600 对 / 4096→8192 页（盲吸，buddyinfo 被 SELinux 拒）。

## 5. 崩溃归因与修复（pstore + 反汇编）
| 崩溃 | 签名 | 根因 | 修复 |
|---|---|---|---|
| A | kmem_cache_alloc+0x150 ← prepare_creds | fake cred_jar cpu_slab 仅 CORE 有效，它 CPU 踩垃圾 freelist | 窗口 5ms→100µs |
| B | usercopy_abort ← configfs_read | hijack 需读 real_jar 内部，HARDENED_USERCOPY 禁 | 回退 fake-jar |
| C | security_compute_av+0xb4 NULL+0x20 (~310s) | .bss scratch 落在大对象内被懒初始化覆写 | 选孤立 padding 页 |
| stamp | try_to_wake_up+0x740 NULL | fake_task cpus_ptr(+0x4a8)=NULL | 补 state/on_rq/cpus_ptr |
| CFI-fail panic | try_module_get ← misc_open | fail 路径漏恢复已落地假 fops | 链落地即无条件恢复+清 owner |

## 6. 实机证伪（推翻的设想）
- 翻 `usercopy_fallback`(+0x26204cc)/`bypass`(+0x126206b8) 开 slab 读：**只读**（写→write-to-RO panic；读→translation fault）。不可行。
- pipe 物理写加白名单 / per-CPU freelist 根治 A：建立 pipe phys-r/w 需经 configfs 读 vmemmap/struct-page，**该读 fault**。不可行，已删 pipe 路由。
- live 确认：fallback=0、panic_on_warn=0、memstart=0、vabits=39；__per_cpu_offset[i]=base+i*0x21000。

## 7. 可重试与加固
- CFI `pread==0` = 真实 ashmem EOF = misc.fops 未被改 ⇒ not_hijacked，不毒化、同 boot 重试；仅 hijacked-but-wrong 才 restore+poison。实测 miss 后重试命中。
- fake_task：`__state(+0x18)=0`、`on_rq(+0x4a4)=0`、`cpus_ptr(+0x4a8)=cpu_possible_mask(+0x3482e08)`。

## 8. 架构化 / 风格 / 文档
- 偏移字面量收归 target.h（TS_*/CRED_*/STRUCT_*/FAKE_WAITER_*）。
- fops.c 拆 relay/hvc_rw/selinux_spoof（3918→2105 行）；纯机械搬移、token 级一致、try_cfi_stage 字节级相同。
- .clang-format 统一第一方风格（语义不变：仅空白/字符串拼接/宏续行）。
- 重写 README/ARCHITECTURE/OPTIMIZATION/next；ARCHITECTURE 含移植契约。

## 9. 验证数据
- 成功路径：`exploit completed attempt=1/16 elapsed_ms≈15.5–18.7s`；`hu deploy ok=1 cgroup_root=1`；`hu -c id`→`uid=0(root) ... context=u:r:shell:s0`；cgroup `0::/`。
- 浸泡：root=0 至 uptime≈328–443s，越过全部历史崩溃窗口（73/96/267/310/337/382/389/415s）。
- 重构等价性：搬移函数 token 级一致；exp64 sha 不变；构建零 error/warning；无重复/未定义(非 libc)符号。
- 待补：设备 adb 离线期间的最终上机回归（接回后跑）。

## 10. 固有限制（非缺陷，本机不可消除）
1. reclaim 命中概率性（盲吸）；miss 安全重试，不 panic。
2. fake-jar 多 CPU 窗口 ~100µs 非零；根治需读 slab，被 usercopy+只读开关阻断。
3. stamp/trigger 极窗竞态固有；fake_task 加固消除 NULL-cpus_ptr 一类。