# IonStack-HW — CVE-2026-43499 (Huawei / Kirin, Linux 5.10.43)

内核 futex-PI UAF 提权链的华为 5.10.43 移植框架。当前验证目标：**WLZ-AN00**
（nova 6 5G / Kirin 990 / HarmonyOS 4.2 / Linux 5.10.43）。

> 授权范围：仅用于研究者**自有设备**的安全研究 / 红队授权测试。不得用于未授权系统。

## 文档地图

| 文件 | 内容 |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | 分层、模块职责、注释规范、**移植契约** |
| [OPTIMIZATION.md](OPTIMIZATION.md) | 审查/优化/修复全记录 + 真机验证数据 + 崩溃归因 |
| [next.md](next.md) | 进展与变更日志（按轮次） |
| NOTICE / LICENSE | 第三方归属与许可 |

## 能力（真机验证）

- uid 0 + 真实 init 域（sid 73）常驻 relay；`hu -c '<cmd>'` 执行 root 命令。
- cgroup 逃逸到 `0::/`（USB 拔插杀 adbd 子树时 relay 存活）。
- 全 3816 SELinux 类型 permissive（`getenforce` 仍显示 Enforcing）。
- `/data` 读写、`/system` 读、`/dev/block` 读、overlayfs 挂载。
- 稳定性：fake_task 加固 + 安全 miss 重试后，浸泡越过全部历史崩溃窗口。

## 构建

```
make            # 默认 preload(.so) + 嵌入 exp64；NDK r27 aarch64-linux-android35
make hu         # hu 客户端
make clean
```

产物：`build/WLZ-AN00/bin/cve-2026-43499`（= `cve.so`）、`cve-exp64`。
WLZ 强制 `-static`（HarmonyOS 加载器对 `-static-pie` 在 main 前 SIGSEGV）。

## 运行

```
adb push build/WLZ-AN00/bin/cve-2026-43499 /data/local/tmp/cve.so
adb shell 'LD_PRELOAD=/data/local/tmp/cve.so EXP_LOG=1 /system/bin/true'
adb shell '/dev/.hagisk_dev/hu -c id'      # uid=0(root) ... context=u:r:shell:s0
```

环境变量：`EXP_LOG=1`（持久日志 `/data/local/tmp/exp.log`）、`EXPLOIT_ATTEMPTS`、
`DIAG_READ=1`（CFI 后只读诊断）、`SLIDE_ONLY=1`（仅 KASLR）。

## 代码布局

```
src/
  common.h offset.h vmemmap.c      共享支持（sparsemem/struct-page）
  kernelsnitch/                    futex 哈希侧信道（vendored，不改风格）
  targets/WLZ-AN00/
    target.h                       唯一设备相关单点（移植只改这里）
    fops.c                         orchestration：CFI + cred/rootsvc
    relay.c/.h                     root shell relay / pty / hu / cgroup
    selinux_spoof.c/.h             scratch / 假 policydb / permissive / sidtab
    hvc_rw.c/.h                    configfs 16MB 块 arb-rw + owned-page scan
    util.c slide.c api.c root.c main.c preload.c hu.c utils.h common.h
    exp64/                         EL0 stamp/trigger 子进程
```

风格：`.clang-format`（LLVM base, 2-space, 90 col）；仅第一方源码，vendored
kernelsnitch 除外。注释规范见 ARCHITECTURE.md §3。

## 利用链（单 attempt）

KASLR slide → KernelSnitch mm 泄漏 → order-3 页回收/absorb → futex-PI UAF
悬垂 waiter → exp64 pselect6 盖章 → `sched_setattr` 走链 rb_set_parent 写
`ashmem_misc.fops` → configfs arb-rw → CFI 修复/恢复 → cred 两阶段接管 →
hvc3 假 policydb permissive → relay 部署。

## 已知硬约束（本机不可消除，详见 OPTIMIZATION.md）

- slab 对象**读**被 HARDENED_USERCOPY 阻断；`usercopy_fallback`/`bypass` 只读
  （PRMEM），无法开启 slab 读。
- vmemmap/struct-page 经 configfs 读会 fault ⇒ pipe phys-r/w 路由不可用（已删）。
- reclaim 命中概率性；stamp/trigger 存在固有极窗竞态。当前以 fake_task 加固 +
  `ret=0` 安全重试 + 窗口收紧为最优可行解。