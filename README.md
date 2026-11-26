# CVE-2026-43499 — WLZ-AN00 (nova 6 5G / Kirin 990, HarmonyOS 4.2, Linux 5.10.43)

IonStack 框架的 WLZ-AN00 移植。本文档为唯一权威记录（合并自原 MEMORY.md /
PORT-WLZ-AN00.md / target_generator/README.md / task-hash.md，旧文档中已被
推翻的结论已剔除，标注 ⚠ 处为本会话反汇编/真机复核修正）。

## 1. 当前能力（全部真机验证）

- uid 0 + **真实 init 域**（sid 73）常驻 relay（`hu` 客户端 socket 通道）
- `/data` 读写、`/system` 读、`/dev/block` 读、overlayfs 挂载 ✓
- 全 3816 类型 permissive（getenforce 仍 Enforcing）✓
- 自定义 context 显示 `u:r:ksu:s0`（symtab 注入）——机制已验证，后备内存
  发现未闭环（§7.1），当前默认安全降级为真实域名
- 稳定性修复后：无新 panic、exp64 子进程零 CPU

运行命令：
```
ROOTSVC=1 SVC_SID=73 SVC_FINAL_INIT=1 SVC_CTX_NAME=ksu EXPLOIT_ATTEMPTS=8 \
  LD_PRELOAD=/data/local/tmp/cve-2026-43499 sh -c "exit" \
  > /data/local/tmp/run.log 2>&1 &
```
adb serial: ADF4C20423011800。`hu -c 'cmd'` 走 relay 执行 root 命令。

## 2. 利用链架构（attempt 循环，单 attempt 时序）

1. **KASLR slide**：pselect blocked_reason 采样 3 站点投票（rcu_gp_kthread
   +0xb0/+0xb40、worker_thread+0x590），自校验。
2. **mm_struct 泄漏**：KernelSnitch futex 哈希侧信道 → slab 对象索引。
3. **页回收**：close 释放 mm slab 页 → order-3 absorb 抽干 free_area[3]
   （683 pairs）→ skb sendmsg 捕获 → 8 pairs 永久持有（stability keeper）。
   page_base = 捕获块线性 VA。
4. **假 fops 落地**：futex PI UAF（CMP_REQUEUE_PI 清错线程）→ waiter 的
   pi_blocked_on 悬垂指向其内核栈 → exp64 线程 pselect6 把 payload 盖章进
   栈帧 → consumer `sched_setattr` 触发 rt_mutex_adjust_prio_chain →
   rb_set_parent 把 fake_fops 写进 `ashmem_misc.fops`（write_target）。
5. **任意读写**：misc_fops==fake_fops 后，/dev/ashmem 的 read/write 走
   configfs 处理器 → configfs_read_once/write_once(fd, va, ...) 即
   copy_{to,from}_user 任意内核 VA（见 §3 边界）。
6. **CFI 阶段**：修复 fake_fops 的 llseek/read 槽 → 恢复 misc_fops →
   还原 boot_id。
7. **cred 交接（fk3 两阶段）**：临时把 cred_jar 指向假 kmem_cache
   （fcache/fcpu/fobj @ page_base+0x2000/2100/2200）→ worker setresuid 让
   prepare_creds 从假缓存取出 fobj → 父进程把 fobj->security 写成页内
   tsec blob（page_base+0x2400，osid=73）→ 恢复真 jar → worker 再
   setresuid 提交 → **活 cred 带真实 init 域**。
8. **hvc3 permissive**：pool 内 policydb 头可读 → 拷到自有页（fake
   policydb @page_base+0x4000）→ 稠密 permissive ebitmap（10 节点×384 位，
   @+0x2900）→ 改 `selinux_state.policy`（.data，SELINUX_POLICY_OFF=0x50，
   可写✓）→ AVC 槽清零（avc+0x08，512 hlist_head）→ 全类型 permissive。

## 3. 数据原语边界（反汇编+真机定案）

| 操作 | 路径 | 限制 |
|---|---|---|
| 写 | pwrite→copy_from_user | slab 可写；NUL 安全 |
| 读 | pread→copy_to_user | **HARDENED_USERCOPY**：task_struct/cred/avc 节点等 slab 对象读 → `usercopy_abort` BUG（pstore 382s 实证）。线性映射/vmalloc/.data/.bss/自有页可读 |
| configfs_write_once | SET_NAME strscpy | NUL 截断，单次短写 |
| SELinux pool | Stage-2 ROWM | 写**静默丢弃**+hhee irq trap；读自由 |
| selinux_state (.data) | 普通写 | ✓ 可改（policy 指针重定向成立） |

## 4. HKIP / HHEE 定案（⚠ 修正旧文档错误）

- `g_hhee_enable` 语义**相反**：bit0==0 = HHEE 激活（Unicorn 仿真实证）。
  旧结论"HHEE off"错误。
- selinux_pool `[0xfffffffeafff0000, 0xffffffeb05d3000)` 受 Stage-2 保护。
- 本 boot 所有 unregister FID（0xC6001033/1043/1051/1041/1031）返回
  SMCCC unknown → **池解锁机制性不可能**，hvc_unregister 路线已废弃删除。
- HVC 约定（仿真+真机验证）：真实 `hvc #0` 在 `__arm_smccc_hvc`；x0=FID,
  x1=base, x2=size, x8=结果槽；ret-chain 入口 `__schedule` epilogue
  saved-LR 可用（SVC_HVC，默认关）。

## 5. exec / 域转换真相（⚠ 修正）

- init 对 toolbox_exec 只有 execute、无 execute_no_trans、无
  type_transition（plat_sepolicy.cil 全库核实）。
- 早期"toybox 在 init 域跑通"是 hu 客户端本地回退假象。
- 现在 execve 成功是因 init permissive；子进程真实转换到 toolbox 域。
- 华为封堵：`security_sid_to_context_core` 把 str 节点替换为
  isids[2]=unlabeled → sidtab 字符串改写路线不可用。

## 6. ksu 自定义 context（symtab 注入，机制已验证）

- 显示层：`sym_val_to_name[SYM_TYPES]`（policydb+0xe8，buffer+0xf0）拷入
  自有块，init/shell/toolbox/su 四项指向 "ksu" 串。
- 往返层：sid→string→sid 是 property service / servicemanager / zygote 的
  硬依赖。改名后字符串必须在 symtab 可解析，否则 EINVAL → init 连自己的
  `init.svc.*` 都写不了（err 0x18）、`service list`=0、app 全灭（本会话
  实证三连）。
- 注入结构（源码+反汇编定案）：`symtab={htable@0,size@8,nel@12,nprim@16}`，
  SYM_TYPES 在 policydb+0x58；`node={key@0,datum@8,next@0x10}`；哈希
  `h=rol32(h,4)^c`，`bucket=h&(size-1)`；**链按 strcmp 升序**
  （search `cmp<0 break`）→ 必须整链有序拷贝，头插会让同桶小名失效。
- 后备内存：必须落在**真持有**的 order-3 块（struct page 校验
  `refcount≥1 && mapcount==-1 && mapping==0`，mm_types.h 偏移
  mapping@0x08/_mapcount@0x18/_refcount@0x1c）。canary 签名单独不可信：
  order3_hold_end 释放的 absorb pile 页内容未变但已回 buddy，读回校验
  "通过"只是写进了别人的可写内存（两次 Oops 实证）。

## 7. 本会话修复史（pstore 证据链）

| 症状 | 根因 | 修复 |
|---|---|---|
| exp 后台 CPU 99% | stack.c 末尾 `for(;;)nop` 硬自旋（park 走不到） | pselect6 超时改 1e8s，线程永久阻塞内核内：栈冻结+零 CPU。验证 TIME=0 |
| 莫名重启 #1 | vtn 数组越界写非持有页→名字指针损坏→`strlen` Oops（pid1,613s） | 逐块校验写+回滚+失败即弃 |
| 框架瘫痪/mt.plus 打不开 | ksu 名不在 symtab→往返 EINVAL | §6 注入；失败则安全降级真实名 |
| 莫名重启 #2 | canary 命中已释放页→桶表被回收→`symtab_search` 链断裂 Oops(674s) | struct page 持有校验 + /proc/iomem RAM 过滤 + 400ms 持久复检 |
| fix9 slab 腐败 | fk3 假 jar 窗口夹了 pr_info+fsync（ms 级）→外来 cred 落入假缓存→freelist 毒化（243s kmem_cache_alloc Oops） | 日志移出窗口；worker 轮询 5ms→100µs |
| fix10 PI 重入 Oops | 悬垂 pi_blocked_on 被二次走链（389s adjust_prio_chain NULL） | 需 EL1 写 task_struct（SVC_HVC 路线）；hvc 路径会触发 usercopy BUG（382s 实证），已门控 |
| CFI 失败后 panic | fail 路径 `if(dirty)` 漏恢复 exp64 已落地的假 fops→HAL 碰 /dev/ashmem 即崩（170s try_module_get） | 链已落地（g_exp64_pid>0）就无条件恢复 ASHMEM_FOPS+清 owner |

### 7.1 遗留问题

1. **vmemmap 发现失败**：`mem_section[]` 根是 kmalloc 的 section 数组指针
   （8B 对齐），pipe.c 的页对齐门全拒；放宽后接受了非 section chunk → 错误
   base → 校准读 fault（已回滚）。需"值级校验"（首项 map 带 PRESENT|HAS_MAP
   且解码落 vmemmap 区间）才能采纳 → ksu 显示当前降级。
2. **pi_blocked_on 清理**：需 EL1 ret-chain（SVC_HVC=1，已验证可注入）写
   task_struct；hvc/configfs 路径因 usercopy 检查不可用。
3. **华为 keystore 证书过期**：出厂预置不随 OTA 轮换，2026 时钟下显示过期
   属正常判定，与本链无关（无 exp 重启亦过期，已自证）。

## 8. 构建与文件

```
make            # 默认 preload+exp64（NDK r27, aarch64-linux-android35）
make hu         # 客户端
make clean
```
- `Makefile`：pick_src（target 覆盖 src/ 根，仅 pipe.c 落回 src/）；
  WLZ 强制 `-static`（HarmonyOS 加载器对 -static-pie 在 main 前 SIGSEGV）。
- `src/targets/WLZ-AN00/`：全部目标代码。fops.c=链主体+rootsvc+hvc3；
  exp64/=EL0 竞态子进程；hu.c=客户端；api.c=嵌入 exp64 安装。
- `src/pipe.c`：共享原语（configfs 读写、slide 校验、vmemmap 发现）。
- `src/kernelsnitch/`：futex 哈希侧信道头。
- `target_generator/`：kallsyms 提取 + target.h 生成（原
  target_generator/README.md 并入此节）。
- 关键内核事实：VA_BITS=39/4K；init_task.tasks@0x538、pid@0x640、
  tgid@0x644、real_cred@0x7f8、cred@0x800、comm@0x810；
  SELINUX_AVC=0x03e12280（threshold@+0, slots@+8）；
  CRED_JAR/PER_CPU_OFFSET 见 target.h。
- 死代码清理记录（本会话）：删除 src/ 根被遮蔽副本（api/fops/main/
  preload/root/slide/util.c、target.h）、exp32 全套、27 个死宏+
  pselect route 死宏族；重建零警告。

## 9. 测试基线（fix13/15 验证）

```
exploit completed attempt=1/8
hvc3: redirect live (nprim=3816 nodes=10 ALL permissive)
hu id → uid=0 context=u:r:init:s0（真实名，ksu 降级）
service list ≈ 301；setprop 正常；mt.plus 可启动
exp64 TIME 稳定不涨；boot.reason 无新 panic
```
