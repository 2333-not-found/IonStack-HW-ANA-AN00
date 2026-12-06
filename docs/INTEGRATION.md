# 下游接线：拿到 root 之后跑什么

本框架的交付物是**一次 boot 内的 uid=0 + permissive**。把它变成"能干活"的环境需要
再叠三层外部组件。本文记录这三层在本机的**实测结论**，包括我们修掉的一个上游 bug。

> 这三个组件都不是本仓库的代码，也不随本仓库分发。这里只写"怎么接、接到哪、哪一步会炸"。

---

## 1. 通道约定

提权成功后，框架会在设备上留下：

| 路径 | 作用 |
|---|---|
| `/dev/.hagisk_dev/` | 提权进程与外部之间的桥（tmpfs，重启即失） |
| `/dev/.hagisk_dev/hu` | 客户端：`hu -c '<cmd>'` 以 uid 0 执行命令 |
| `/dev/.hagisk_dev/su.cmd` / `su.out` | 请求/回执文件（轮询式，不依赖 socket 权限） |

`relay` 线程负责把 `su.cmd` 的内容交给 worker 执行，再把输出写回 `su.out`。
**不要用管道接后台守护进程**：管道会占住 relay 的 stdout，`suu` 跟着阻塞，表现为
"root 突然丢了"。要用 `setsid` + 重定向到文件。

---

## 2. Hagisk（SU 管理器）

Hagisk 是基于 Magisk 的 SU daemon 分支，本机可用形态：

```
/dev/.hagisk/hagisk          # 守护进程
suu -c '<cmd>'               # 与 relay 无关的第二条 root 通道
hagisk --install-module <zip>
hagisk --post-fs-data / --service / --boot-complete
hagisk --zygote-restart
hagisk --sqlite '<sql>'
hagisk --denylist <...>
```

要点：

- `hagisk` 的模块系统在本机**可以安装/卸载/激活**（zip 落到 `/data/adb/modules/`），
  这是后面 Zygisk / PIF 的前提。
- **模块的 `post-fs-data` / `service` 阶段只有在有 root 的 boot 里才会跑**；本机是
  临时 root，所以每次重启后必须**先提权，再手动触发**这两个阶段。
- 为此我们做了一个 `HotRestart` 小模块：`action.sh` 只做 `setprop ctl.restart zygote`，
  用于在不重启整机的前提下让 zygote 重新加载模块。模块见 OPTIMIZATION.md §11 的说明。

---

## 3. ReZygisk（Zygisk 注入层）

### 3.1 为什么需要"伪造身份"

ReZygisk 启动时会探测 root 实现，只认 Magisk / APatch / KernelSU 三家的特征：

| 实现 | 探测特征 |
|---|---|
| Magisk | `/sbin/magisk32\|64` 或 `/debug_ramdisk/magisk32\|64`，且 `magisk -V ≥ 26402` |
| APatch | `/data/adb/ap/bin/apd`，`PATH` 含 `/data/adb/ap/bin`，`apd -V` 打印 `apd <ver>` 且 `≥ 10655` |
| KernelSU | `≥ 10940` |

本机三者都没有 → ReZygisk 直接退出：`Unsupported environment: Unknown root implementation`。
**解决办法是伪造 APatch**（最轻）：

```
/data/adb/ap/bin/apd                        # 打印 "apd 10655" 的脚本
/data/adb/apd                               # 同上（PATH 里的那份）
/data/adb/ap/package_config                 # 空文件即可
```

之后 `state.json` 变成：

```json
{"root":"APatch","rezygiskd":{"64":{"state":1,"modules":["playintegrityfix"]},"32":{...}},
 "zygote":{"64":1,"32":1}}
```

### 3.2 启动顺序（缺一步就 `Address already in use`）

```
1. 杀掉旧 monitor，删 /data/adb/rezygisk/{init_monitor,cp64.sock,cp32.sock}
2. setsid ./bin/zygisk-ptrace64 monitor   （必须 detach，否则占住 relay）
3. setprop ctl.restart zygote
4. 读 /data/adb/rezygisk/state.json 确认 zygiskd64/32 = 1、zygote64/32 = 1
```

### 3.3 结论：注入只到 zygote 为止

实测（`childmaps.sh`）：

```
settings pid=24203 ppid=22175 libzygisk=0 module=0     # App 进程
zygote   22175            libzygisk=3 module=3
```

Zygisk Next 与 ReZygisk **表现完全一致**：zygote 里有模块，App 子进程里没有。
`logcat -s PIF` 为 0 行 → 模块代码在 App 进程里**从未执行**。
瓶颈在被注入方（华为定制 zygote64 / 双实例 `arkinit`），不是 Zygisk 实现。

---

## 4. PlayIntegrityFix（PIF）

### 4.1 移植改动（让它在 Hagisk 上跑）

- `ROOT_CLI` / `check_zygisk`：改用 `hagisk --sqlite` 查状态，而不是 `magisk`；
- `DENY_BIN`：`--denylist` 换成 `hagisk --denylist`；
- `PATH += /data/adb/hagisk`，`HAGISKTMP` 指向 Hagisk 的临时目录；
- `module.prop` 去掉 `updateJson`（否则每次启动被上游校验改写 description）。

### 4.2 我们修掉的一个真实 bug

未打补丁时，PIF 会让 GMS 的 Play Integrity 请求直接 `NETWORK_ERROR`。根因：

```
PIF 调用 api->setOption(FORCE_DENYLIST_UNMOUNT)
  → ReZygisk 认为要 DO_REVERT_UNMOUNT
  → update_mnt_ns(Clean, false) → setns(CLONE_NEWNS)
  → GMS 落进一个只有 2 条 /system 挂载的残缺 mount namespace
```

对照数据（GMS 进程的 `/proc/self/mountinfo`）：

| 状态 | 行数 | `/system` 条数 |
|---|---|---|
| 正常 | 762 / 783 | 129 |
| PIF 触发 setns 后 | 530 | 2 |

**修法**：把 `arm64-v8a.so` 里那一句 `cbz x8, <skip>` 改成无条件跳转，
即文件偏移 `0x4c00`：`b4000088` → `14000004`，跳过 `setOption` 调用。
补丁后 mountinfo 回到 762/129，Play Integrity 请求恢复正常。

> 这个补丁是**二进制级**的，只能证明"症状消失"，不是干净修复。上游应该把
> `FORCE_DENYLIST_UNMOUNT` 在"非 Magisk 实现"下改成 no-op。

### 4.3 最终结果

即使全部接通，判定仍只有 `MEETS_BASIC_INTEGRITY`。**原因不在 PIF，在设备没有 Google
认证**（见 LIMITS.md §3）。

另外两条实测数据，供后来者省时间：

- **纯属性伪造**（不注入，直接 `resetprop` 伪造 Pixel 6a 指纹 + canary 构建号，
  然后 force-stop GMS/Vending）：仍然只有 BASIC。→ 证明瓶颈不是"进程内伪造"。
- 指纹数据源：`https://content-flashstation-pa.googleapis.com/v1/builds?product=bluejay_beta&key=...`
  （Referer 需 `https://flash.android.com`；国内需代理，`autopif.sh` 的
  `curl --connect-timeout 10` 会直接失败）。

---

## 5. 一页流程

```
提权（本框架）
  └─ /dev/.hagisk_dev/hu -c id           # 验收 uid=0 + u:r:shell:s0
       └─ 启动 /dev/.hagisk/hagisk       # SU daemon
            ├─ hagisk --install-module rezygisk.zip
            ├─ 伪造 APatch（§3.1，仅首次）
            ├─ setsid zygisk-ptrace64 monitor
            ├─ setprop ctl.restart zygote
            └─ hagisk --install-module playintegrityfix.zip
                 └─ 结果：BASIC（上限，见 LIMITS.md）
```

每一步都能单独失败、单独回滚；**重启后从第一步重来**。
