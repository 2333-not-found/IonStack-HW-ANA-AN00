# 三面硬墙：为什么"越狱模式 / DEVICE 完整性 / 持久 root"在本机做不到

本文只写**被实测数据支撑的否定结论**。每条都给出：需求 → 本机事实 → 为什么绕不过去。
目的不是劝退，而是让后来者不用再把同样的路重走一遍。

---

## 1. KernelSU / APatch 的 LKM 模式（"<LKM> [越狱模式]"）

### 需求

KernelSU 的 LKM 形态要求：一个能在本机内核上**加载**的 `kernelsu.ko`，加载后能
**劫持系统调用**（arm64 上走 kprobe，或改写 syscall 表 / 内核 text）。

### 本机事实（三段式实验，见 EVIDENCE.md §3）

| 关卡 | 事实 | 结论 |
|---|---|---|
| 模块签名 | `sig_enforce` `1→0` 可写；`modules_disabled=0`；`lockdown_head=0` | **可越过** |
| 能力 | worker 持 `CAP_FULL_SET`，`may_init_module()` 通过 | **可越过** |
| 镜像格式 | `finit_module(junk)` → `errno=8 ENOEXEC` | 说明**已走到 ELF 解析**，签名检查确实被跳过 |
| 符号解析 | 真 `.ko` → `errno=2 ENOENT`（Unknown symbol） | **卡住** |
| 劫持载体 | `# CONFIG_KPROBES is not set`；IDB 内无 `register_kprobe` | **不存在** |
| 兜底：改 text | 镜像映射只读；线性别名被 `mark_linear_text_alias_ro()` 置 `PAGE_KERNEL_RO` | **不可写** |

华为把 `module_sig_check()` **内联进了 `load_module()`**（IDA `0x236774`），
`0x2367bc..0x236834` 比对结尾 28 字节 `~Module signature appended~\n`，任何非零
`finit_module` 标志 / 镜像过短 / 缺标记都会跳到 `0x236838` 的"unsigned module"路径，
那里 `LDRB sig_enforce; CBNZ → -129`。**换句话说 flag 技巧无效，`0x3834858` 那个字节是
唯一的门**——而这道门我们确实打开了。

问题在下一道：`resolve_symbol()` 找不到符号就 `ENOENT`。这不是能"清标志"绕过的，
是符号真的不存在。

### 为什么绕不过去

1. 本内核**没有 kprobes**（不是"被禁用"，是没编译），KSU 的 arm64 hook 后端没有载体。
2. 没有 kprobes 就只能手动 patch，而可写面只有 `.data`：
   - 内核 text / rodata 映射只读；
   - 线性映射别名被 `mark_linear_text_alias_ro()` 重映射成 `PAGE_KERNEL_RO`
     （`lm_alias(x) = (x - kimage_voffset - memstart_addr) | 0xFFFFFF8000000000`）；
   - `sys_call_table` 所在的页同属只读。
3. `CONFIG_STATIC_USERMODEHELPER=y`：`call_usermodehelper` 被写死成一个固定路径，
   想借它执行外部程序也不行。

### 结论

**要 KernelSU，唯一路径是把 KSU 编译进内核，也就是解锁 bootloader 刷 boot。**
这恰恰是本项目一开始就放弃的前提。任何"用 `finit_module` 塞 ksu.ko"的方案在本机
都停在 `Unknown symbol` 或 `EPERM`。

> 附带排除的几条：`APatch` 同样依赖内核模块或内核补丁；`Zygisk Next` 的 LKM 模式
> 与 KSU 同源；`DFRoot` 那条链的终点也是"加载自编译内核模块"。

---

## 2. HKIP（华为内核完整性保护）

### 现象

拿到 `uid=0` 之后，如果去**改 SELinux 域**（例如 `u:r:shell:s0 → u:r:su:s0`）或让
`security_*` 判定走非常规路径，会撞上 `generic_permission()` 里的 `BUG()`，机器当场挂。

### 本机的规避方式

**不改域。** 整个框架只做两件事：

1. `cred->uid/euid/suid/fsuid = 0` + `CAP_FULL_SET`，**SID 保持 `shell` / `shell_exec`**；
2. 用**假 policydb**（dense permissive ebitmap）+ AVC flush 把 MAC 判定变 permissive，
   而不是去写真实的 policydb 池。

真实 policydb 池里的页是只读池（`pool-VA` 写会 Oops `9600004f`），所以"就地改策略"
本来也走不通，这条设计同时解决了性能问题（详见 OPTIMIZATION.md）。

### 旁证

- 同族设备（nova6 `WLZ-AN00`，同 5.10.43）的移植把 HKIP 做成了**文件握手**
  （`/data/local/tmp/.cve43499_hkip`），因为 uid-0 `execve` 时 `task->pid` 会被清零，
  必须由父进程代理——HKIP 不是传说。
- 另一份 Kirin 990 5G / 5.10.43 的公开复盘（P40 Pro `ELS-AN00`）记录了
  **SELinux/HKIP 的七条候选路线全部证伪**，最终同样停在"临时 uid=0"。

---

## 3. Play Integrity 的 `DEVICE_INTEGRITY`

### 需求

`MEETS_DEVICE_INTEGRITY` 的判定链里有一环是**硬件密钥认证**：DroidGuard 需要设备 TEE
内由 Google 认证密钥签出的 attestation，Google 拿它去比对「认证设备数据库」。

### 本机事实

- 设备**没有 Google 认证**（国行 HUAWEI，GMS 为侧载），TEE 内没有那把密钥。
- 实测 JSON：`deviceRecognitionVerdict = ["MEETS_BASIC_INTEGRITY"]`，
  `appRecognitionVerdict = PLAY_RECOGNIZED`，`appLicensingVerdict = LICENSED`。
- 软件层做到极致（全局 `resetprop` 伪造 Pixel 6a 指纹 + 更新到当轮 active canary
  `ZP11.261016.008` / `16754936` / 安全补丁 `2026-11-05`）后，**仍然只有 BASIC**。

### 为什么绕不过去

属性伪造改变的是"进程看到的 Build 字段"，而 DEVICE 判定要的是**密码学证明**。
这是密钥的缺失，不是配置的缺失。再叠一层：本机的 zygote 是华为定制的
（`arkinit` 双实例），Zygisk 的 App 子进程注入**拿不到模块**（`libzygisk=0`，
而 zygote 本身 `=3`），所以连"进程内伪造"这条常规路都不通。

### 结论

- 本机可稳定拿到：**BASIC**。
- **DEVICE / STRONG：不可达**（除非有 Google 认证的设备/容器环境）。
- 任何声称"PIF 能过 DEVICE"的教程，隐含前提都是**已认证设备 + 可用 Zygisk**，
  本机两个前提都不成立。

---

## 4. 其它已确认的约束（来自上游，本机复现）

| 约束 | 后果 |
|---|---|
| `HARDENED_USERCOPY` 挡 slab 读；`usercopy_fallback`/`bypass` 只读 | 不能"读 cred 内部"验证，只能读 `task->cred` 指针 |
| `vmemmap` / `struct page` 经 configfs 读 fault | pipe 物理读写路由不可用 |
| reclaim 命中概率性；stamp/trigger 有极窗竞态 | 需要 `EXPLOIT_ATTEMPTS` 重试；失败会整机 spin |
| `PANIC_ON_OOPS=y` | 任何一次 Oops 都直接重启，没有"半死"状态可利用 |
| 重启后 `/dev`（tmpfs）清空 | 每次重启都要重跑提权，通道需重建 |
