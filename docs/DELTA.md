# 与上游的差异 + 合并指南

上游：[qwe28256/IonStack-HW](https://github.com/qwe28256/IonStack-HW)（本仓库是它的
fork，分支 `main`）。fork 的目的只有一个：**把 ANA-AN00 这个目标加进去，且让上游能干净
地合并回来**。原则是「能不碰上游文件就不碰；必须碰的只改一两行并注明」。

> 本 fork 是在**当前上游框架**上做的：`src/common.h`、`src/offset.h`、`src/vmemmap.c`
> 与 `Makefile` 相对我们最初移植时的快照都已变化，全部保留上游版本未动；
> ANA-AN00 目标在这套新框架上重新构建通过，产物与真机验证过的二进制逐字节相同
> （见 README「可复现性锚点」）。

---

## 1. 新增（与上游零冲突）

```
src/targets/ANA-AN00/          整个目标目录（22 个文件）
docs/PORTING.md                偏移来源、推导命令、与 WLZ-AN00 的逐项差值
docs/EVIDENCE.md               实测日志摘录与判读（含未证实归因的标注）
docs/LIMITS.md                 三面硬墙：LKM / HKIP / Play Integrity
docs/INTEGRATION.md            下游接线：Hagisk / ReZygisk / PlayIntegrityFix
docs/DELTA.md                  本文件
docs/5.10.43-p40.conf          设备内核配置摘要
docs/logs/ion_cve-v*.txt       原始运行日志（15 个）
tools/build_ionstack.ps1       无 GNU make 时的构建（Windows）
tools/escalate.bat             一键 push + 提权 + 通道检查
tools/ana_slide_syms.py        slide.c 符号表推导
tools/ana_check_syms.py        校验 target.h 里的符号偏移
tools/ana_gid_hook_sites.py    解析 gid/uid 安全钩子链（镜像静态分析）
tools/ana_lsm_hooks.py         解析 security_hook_heads 全链
tools/make_ana_inputs.py       kernel.elf → kallsyms.txt + flat image
tools/elf_syms.py              从 ELF 抽符号与 __crc_*
```

## 2. 修改的上游文件（合并时只有这些会冲突）

| 文件 | 改动 | 冲突面 |
|---|---|---|
| `Makefile` | `PROJECT ?= WLZ-AN00` → `ANA-AN00`；`EXP_NOSTATICPIE` 的 `filter` 里加 `ANA-AN00` | 2 行，固定位置 |
| `README.md` | 目标表加 1 行 + 1 条注记；文档地图加 7 行；构建/运行/环境变量/代码布局/硬约束各加若干小节 | 定点插入 |
| `ARCHITECTURE.md` | 末尾追加 §6「ANA-AN00 移植记录」 | 纯追加 |
| `OPTIMIZATION.md` | 末尾追加 §11「本 fork 的增量实验」 | 纯追加 |
| `next.md` | 末尾追加 R7–R12（R1–R6 原文未动） | 纯追加 |
| `NOTICE` | 末尾追加本 fork 的来源说明 | 纯追加 |
| `.gitignore` | 追加 `ver.txt`、`exp.log`、`*.ko`、`junk.bin`、`escalate_*_log.txt` | 纯追加 |

## 3. 未改动的上游文件

```
src/common.h  src/offset.h  src/vmemmap.c  src/kernelsnitch/**
src/targets/{WLZ-AN00, MRX-W19, NOH-AN00, LIO-AL00, EBG-AN00, OXF-AN10}/
target_generator/**  docs/MRX-W19.md  LICENSE  .clang-format
```

`src/targets/ANA-AN00/` 内部保持与 `WLZ-AN00` 相同的**文件名与分层**，只替换常量与
少量编排逻辑：

```
$ git diff --stat WLZ-AN00/ ANA-AN00/
 fops.c   | 421 +++++++++++++++++++--
 slide.c  |  13 +-
 target.h | 46 +--
 3 files changed, 409 insertions(+), 71 deletions(-)
```

**其余 19 个文件与 `WLZ-AN00` 内容完全相同**（本机 `git diff` 只报这 3 个）。

### `fops.c` 的增量（421 行）分四块

| 块 | 内容 | 是否影响主路径 |
|---|---|---|
| 顺序修复 | `perm_ok=1` 挪到 `svc_go=1` 之前（含 9 行说明注释） | **是**，修 bug |
| 安全 miss 分类 | `pread==0` 判 `not_hijacked`（`ENOTTY/EINVAL` 同理），不毒化、同 boot 重试 | **是** |
| 诊断开关 | `ANA_DIAG` / `ANA_TCRED` / `ANA_SWEEP` / `SVC_PERM` / `SVC_HVC3` / `SVC_PI_CLEAN` | 否（默认关） |
| 否定性实验 | `KSU_LATE` / `KSU_KO` / `KSU_ALIAS`：签名闸门、`finit_module`、线性别名探针 | 否（默认关） |

## 4. 合并步骤

```bash
git remote add upstream https://github.com/qwe28256/IonStack-HW
git fetch upstream
git merge upstream/main
# 预期冲突：Makefile（2 行）+ README.md（定点插入）。其余都是追加或新目录。
```

冲突处理建议：

- `Makefile`：`ANA-AN00` **必须**留在 `EXP_NOSTATICPIE` 的 `filter` 里——Kirin 990 的
  loader 在 `-static-pie` 上会在 `main()` 之前 SIGSEGV。默认 `PROJECT` 取哪边都可以。
- `README.md`：保留上游表格与注记，把 ANA-AN00 行重新插回表尾即可。
- 若上游再改 `ARCHITECTURE.md` §4 的移植契约（结构字段、payload 布局），要按契约重算
  `ANA-AN00/target.h`，而不是只做文本合并。

## 5. 回报上游的最小 patch

如果要把 ANA-AN00 贡献回上游，只需要：

1. `src/targets/ANA-AN00/` —— **建议去掉 `KSU_LATE` / `KSU_KO` / `KSU_ALIAS` 三段**
   （那是本机可行性研究，不是框架能力；结论已写进 LIMITS.md）；
2. `Makefile` 的两行；
3. `ARCHITECTURE.md` §6；
4. `docs/PORTING.md`（作为移植范例）。

`docs/` 其余文档、`tools/`、`docs/logs/` 属于取证资产，不建议进上游。
