# MRX-W19 target 移植说明

## 设备

| 项 | 值 |
|---|---|
| 机型 | MatePad Pro 10.8 麒麟990 **WiFi 版**（`MRX-W19`） |
| 系统 | HarmonyOS 4.2.0.208 / `104.2.0.208C00`（C00E100R1P4） |
| fingerprint | `HUAWEI/MRX-W19/HWMRX:12/HUAWEIMRX-W19/104.2.0.208C00:user/release-keys` |
| 内核 | 5.10.43（构建时间 2024-05-30） |
| SoC | kirin990 |

> 注意：是 **WiFi 版 MRX-W19**，不是 5G 版；同 SoC 但 kernel Image 不同，偏移不可混用。

## 关键偏移（从本机 Image.bin 反汇编 + 真机读数复核）

| 符号 | 偏移 |
|---|---|
| `ashmem_fops` | `0x02eceb38` |
| `ashmem_misc.fops`（miscdevice+0x10） | `0x03b02fc8` |
| `init_task` | `0x034947c0` |
| `root_task_group` | `0x03c86780` |
| `selinux_state` | `0x03e13ae8` |
| `per_cpu__offset` | `0x034835f0` |
| `random_table[4].data`（KASLR boot_id 见证） | `0x03acbe40` |
| `sysctl_bootid` | `0x03e39d1c` |
| `nfulnl_logger` / `loggers[0][1]` | `0x034888c8` / `0x034887f0` |
| `P0_PHYS_OFFSET` / kernel phys load | `0x0` / `0x80000`（delta 0x80000） |

本机 KASLR 粒度实测为 **512KB**（低 21 位不一定为 0，校验用 `0x7ffff`），厂商源码里的 2MB mask 与出货内核不符。

## 与 WLZ-AN00 target 的差异（除 target.h 外）

- `slide.c`：tracefs 投票用的符号基址按本机 Image 修正 ——
  `worker_thread 0x102918`、`rcu_gp_kthread 0x1e28fc`（WLZ 值差 8 / 0x78，不修则 votes=0）。
- `exp64/`：两轮 EDEADLK 窗口 + boot_id 见证（q0 哨兵 / q1 `.read` 槽），peek 页命中可判定；
  每轮独立 `sched_nice=round` 触发、每轮 SIGUSR1 唤醒 park 在 pselect 的 stamp 线程。
- `fops.c`：
  - peek/restore 使用专属 lock 槽（`PEEK_LOCK_OFF 0x1600`，stride 0x50，8 槽），punch 锁 `0x1350` 不被污染
    （否则 `rtmutex.c:677` 的 prerequeue top-waiter 会 rb_entry 到死栈帧 → `rtmutex_common.h:64 BUG_ON`）；
  - 零页 miss 用 ENOTTY 安全重试门兜底（不毒化、不硬停）；
  - round-2 假 jar commit 在本机确定性触发 `cred.c:151 BUG_ON`，已跳过该轮。
- `util.c`：absorb/prefill 提前到 `close(memfd_leak)` 之前（否则泄漏的 mm slab 被 absorb 抢走，载荷页全零 → ENOTTY）。
- `api.c`：嵌入 exp64 的等待窗口 30s（老设备 uptime 长时单轮更慢）。

## 真机验证（2026-11-30）

```
LD_PRELOAD=/data/local/tmp/cve.so EXP_LOG=1 /system/bin/true
/dev/.hagisk_dev/hu -c id
uid=0(root) gid=0(root) groups=0(root),1000(system),2000(shell) context=u:r:shell:s0
```

- `pipe-physrw-summary done=1 root=1 kaslr=1`，整链约 18s；
- policydb permissive 生效（3812 类），`/data/adb`、root-only 目录可读；
- 同一 cve.so 冷启动重复验证：重启后重打一次仍成功（见 evidence/run6.log、exp.log）。

## 已知限制

- 每次重启后需重跑（临时 root，不改分区/BL）；上游 `next.md` 已说明。
- 提权完成后进程不要 `kill -9`（exit 路径会碰悬空 waiter → 重启），要收工就 reboot。
- `MRX_PEEK` 默认关（部分 boot 下 peek walk 会在 `rt_mutex_adjust_prio_chain` 内软锁死），
  零页 miss 由 ENOTTY 重试门兜底。
