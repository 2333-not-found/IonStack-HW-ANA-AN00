
# IonStack-HW — CVE-2026-43499 (Huawei / Kirin, Linux 5.10.43)


华为 5.10.43 futex PI 提权框架。

> 授权范围：仅用于研究者**自有设备**的安全研究 。不得用于未授权系统。 本项目不对使用者产生的任何法律责任和财产损失负责


> 如果这个项目对你有帮助，欢迎通过爱发电支持持续开发：[爱发电](https://ifdian.net/a/aoimi_developer)

> 相关项目 [Hagisk Manager](https://github.com/qwe28256/Hagisk)

## Supported Targets 

| 机型 | 系统 | 内核 | 状态 |
|---|---|---|---|
| [Huawei Nova 6 5G（WLZ-AN00）](https://github.com/qwe28256/IonStack-HW/releases/tag/WLZ-AN00_5G) | HarmonyOS 4.2 | 5.10.43 | OK |
| [Huawei MatePad Pro 10.8 WiFi（MRX-W19）](https://github.com/qwe28256/IonStack-HW/releases/tag/MRX-W19_WiFi) | HarmonyOS 4.2.0.208（104.2.0.208C00） | 5.10.43 | OK |
| [Huawei Mate 40 Pro 5G（NOH-AN00）※](https://github.com/qwe28256/IonStack-HW/releases/tag/NOH-AN00_5G) | HarmonyOS 4.0.0.136 | 5.10.43 | [OK](https://github.com/LuckyEnough-Z/NOH-AN00-temp-root-magisk) |
| [Huawei Mate 30 Pro 4G（LIO-AL00）※](https://github.com/qwe28256/IonStack-HW/releases/tag/LIO-AL00_4G) | HarmonyOS 4.2.0.136 | 5.10.43 | [OK](https://github.com/djakh564/LIO-AL00-Proot) |
| [HONOR 30 Pro（EBG-AN00）※](https://github.com/qwe28256/IonStack-HW/releases/tag/EBG-AN00_5G) | HarmonyOS 4.2.0.121 | 5.10.43 | [OK](https://github.com/WM-BT/IonStack-EBG) |
| [HONOR V30 Pro（OXF-AN10）※](https://github.com/qwe28256/IonStack-HW/releases/tag/OXF-AN10_5G) | HarmonyOS 4.0.0.118 | 5.10.43 | [OK](https://github.com/jacket98/oxf-an10-port) |
| [HUAWEI P40（ANA-AN00）※](https://github.com/2333-not-found/IonStack-HW-ANA-AN00) | HarmonyOS 4.2.0.121（104.2.0.121C00） | 5.10.43 | OK |

- 机型链接到本仓对应 release（`OK` / `Fail` 只表示真机状态）。
- `※`：从下游仓库合并的 target，源码已进 `src/targets/`；状态列链接指向来源仓库
- ANA-AN00 目前只存在于本 fork（尚未并回上游），机型链接因此指向本仓库。


## 文档地图

| 文件 | 内容 |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | 模块职责、规范、**移植契约** |
| [OPTIMIZATION.md](OPTIMIZATION.md) | 记录 /数据 /归因 |
| [next.md](next.md) | 进展与变更日志 |
| NOTICE / LICENSE | 许可 |
| [docs/PORTING.md](docs/PORTING.md) | ANA-AN00 偏移来源、推导命令、与 WLZ-AN00 的逐项差值 |
| [docs/EVIDENCE.md](docs/EVIDENCE.md) | ANA-AN00 实测日志摘录与判读（含失败归因） |
| [docs/LIMITS.md](docs/LIMITS.md) | 三面硬墙：LKM / HKIP / Play Integrity |
| [docs/INTEGRATION.md](docs/INTEGRATION.md) | 下游接线：Hagisk / ReZygisk / PlayIntegrityFix |
| [docs/DELTA.md](docs/DELTA.md) | 本 fork 与上游的逐文件差异 + 合并指南 |
| `docs/logs/` | 原始运行日志（`ion_cve-v1..v15.txt`） |
| `tools/` | 无 make 的构建脚本、一键提权、偏移推导脚本 |

## 能力

- DAC + MAC Full Permissive
- 稳定性：fake_task 加固 + 安全 miss 重试后，浸泡越过全部历史崩溃窗口。

## 构建

```
make            # default
make hu         # hu client
make clean
```

产物：`build/Target/bin/cve-2026-43499`（= `cve.so`）、`cve-exp64`。

Windows（无 GNU make 时；本 fork 的实际构建路径）：

```powershell
powershell -ExecutionPolicy Bypass -File tools\build_ionstack.ps1
# 可选：-NdkRoot <NDK>  -Project ANA-AN00  -Api 31
```

产物：`build/ANA-AN00/bin/cve-2026-43499`、`build/embed/cve_exp64_arm64`、`hu_arm64`。

**每次 push 到设备都要换文件名**（脚本会自动产出 `cve-v<N>.so`）：失败或竞态的 push 会
静默留下上一次的二进制，同名 push 会让一次运行说明不了任何事。

> **可复现性锚点**：本 fork 用 NDK r29 / API 31 独立构建出的 `cve-v1.so` 与
> ANA-AN00 真机最后验证过的 `cve-v15.so` 逐字节相同
> （md5 `3a00a4526c10e1e07898b338dc576e56`，2 337 832 字节），并且是**直接叠在本仓
> 当前上游框架上**构建通过的（不是基于旧快照）。


## 运行

```
adb push build/Target/bin/cve-2026-43499 /data/local/tmp/cve.so
adb shell 'LD_PRELOAD=/data/local/tmp/cve.so EXP_LOG=1 /system/bin/true'
adb shell '/dev/.hagisk_dev/hu -c id'      # uid=0(root) ... context=u:r:shell:s0
```

Windows 可用 `tools\escalate.bat`：多一步设备就绪检查与双边 md5 校验，其余相同。

环境变量：`EXP_LOG=1`（日志 `/data/local/tmp/exp.log`）、`EXPLOIT_ATTEMPTS`、
`DIAG_READ=1`（CFI 后只读诊断）、`SLIDE_ONLY=1`（仅 KASLR）。

机型专属参数（如 NOH-AN00 的 `TWO_REQUEUE=1`、Kirin 990 移植目标的
`HKIP_SAFEFORK=1`）不写在本 README，随对应 release 说明发布，见上方状态列链接。

ANA-AN00 的额外开关（全部**默认关闭**，只用于诊断与否定性实验）：
`ANA_DIAG`、`ANA_TCRED`、`ANA_SWEEP`、`SVC_PERM`、`SVC_HVC3`、`SVC_PI_CLEAN`、
`KSU_LATE`、`KSU_KO`、`KSU_ALIAS`。含义与结论见 [docs/EVIDENCE.md](docs/EVIDENCE.md)
与 [docs/LIMITS.md](docs/LIMITS.md)。

## 代码布局

```
src/
  common.h offset.h vmemmap.c      共享支持（sparsemem/struct-page）
  kernelsnitch/                    futex 哈希侧信道（vendored）
  targets/WLZ-AN00/
    target.h                       Target Offset
    fops.c                         orchestration：CFI + cred/rootsvc
    relay.c/.h                     root shell relay / pty / hu / cgroup
    selinux_spoof.c/.h             scratch /  policydb / permissive / sidtab
    hvc_rw.c/.h                    configfs 16MB  arb-rw + owned-page scan
    util.c slide.c api.c root.c main.c preload.c hu.c utils.h common.h
    exp64/                         EL0 stamp/trigger
  targets/ANA-AN00/                HUAWEI P40（本 fork 新增，与 WLZ-AN00 同构）
tools/                            构建 / 偏移推导 / 一键提权（本 fork 新增）
docs/                             移植记录 / 取证 / 硬约束 / 下游接线
```


## 利用链

```mermaid

flowchart TD
    A[Environment and target validation] --> B[KASLR slide determination]
    B --> C[KernelSnitch MM observation]
    C --> D[Order-3 page reclaim/absorb heap grooming]
    D --> E[Futex-PI UAF triggering]
    E --> F[Dangling waiter management]
    F --> G[exp64 pselect6 primitive encapsulation/stamping]
    G --> H[sched_setattr chained write / rb_set_parent write path]
    H --> I[ashmem_misc.fops target identification]
    I --> J[configfs arbitrary read/write channel]
    J --> K[CFI repair/restoration]
    K --> L[Two-stage cred takeover]
    L --> M[hvc3 policydb permissive transition]
    M --> N[Relay deployment]
    N --> O[Cleanup and state verification]

```

## 已知硬约束（详见 OPTIMIZATION.md）

- slab 对象**读**被 HARDENED_USERCOPY 阻断；`usercopy_fallback`/`bypass` 只读
  （PRMEM），无法开启 slab 读。
- vmemmap/struct-page 经 configfs 读会 fault ⇒ pipe phys-r/w 路由不可用（已删）。
- reclaim 命中概率性；stamp/trigger 存在固有极窗竞态。当前以 fake_task 加固 +
  `ret=0` 安全重试 + 窗口收紧为最优可行解。

ANA-AN00 上另外实测到三面**本机不可绕过**的墙（不是缺陷，详见
[docs/LIMITS.md](docs/LIMITS.md)）：

1. **LKM 模式（KernelSU / APatch）不可实现**：签名闸门可以打开
   （`sig_enforce 1→0`，`finit_module` 能走到 ELF 解析），但这颗内核
   `# CONFIG_KPROBES is not set`，且 text 与线性别名均只读 ⇒ KSU 的 hook 后端没有
   载体。要 KSU 只能解锁刷 boot。
2. **HKIP**：改 SELinux 域会触发 `generic_permission` 里的 `BUG()`；本框架刻意保持
   `u:r:shell:s0`，只做 DAC + MAC permissive。
3. **Play Integrity**：设备无 Google 认证（TEE 内无认证密钥），`DEVICE_INTEGRITY`
   在密码学层面不可达；软件层最高 `BASIC`。

---
