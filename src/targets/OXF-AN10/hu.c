/*
 * hu — unprivileged client for the resident root service (WLZ-AN00).
 *
 * Supports both:
 * 1. Fast, clean Abstract UNIX Domain Socket ("wlz_hu_sock") for transparent,
 *    zero-file PTY terminal interactive sessions & direct command execution.
 * 2. File-based IPC (su.cmd/su.out, hu.*) as backward-compatible fallback.
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define HU_ABSTRACT_SOCK "wlz_hu_v3"

#define CMD_PATH "/dev/.hagisk_dev/su.cmd"
#define OUT_PATH "/dev/.hagisk_dev/su.out"
#define HU_IN "/dev/.hagisk_dev/hu.in"
#define HU_OUT "/dev/.hagisk_dev/hu.out"
#define HU_WIN "/dev/.hagisk_dev/hu.win"
#define HU_CTL "/dev/.hagisk_dev/hu.ctl"
#define HU_EXIT "/dev/.hagisk_dev/hu.exit"

#ifndef TIOCGWINSZ
#define TIOCGWINSZ 0x5413
#endif

static volatile sig_atomic_t g_winch;

static void on_winch(int sig) {
  (void)sig;
  g_winch = 1;
}

static int connect_abstract_sock(void) {
  int fd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) {
    return -1;
  }
  struct sockaddr_un sun;
  memset(&sun, 0, sizeof(sun));
  sun.sun_family = AF_UNIX;
  sun.sun_path[0] = 0;
  const char *name = HU_ABSTRACT_SOCK;
  size_t namelen = strlen(name);
  memcpy(sun.sun_path + 1, name, namelen);
  socklen_t len = (socklen_t)(sizeof(sa_family_t) + 1 + namelen);
  if (connect(fd, (struct sockaddr *)&sun, len) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static int run_socket_tty(int sock_fd) {
  struct termios saved, raw;
  if (tcgetattr(STDIN_FILENO, &saved) != 0) {
    close(sock_fd);
    return 127;
  }
  raw = saved;
  cfmakeraw(&raw);
  raw.c_cc[VMIN] = 1;
  raw.c_cc[VTIME] = 0;
  if (tcsetattr(STDIN_FILENO, TCSANOW, &raw) != 0) {
    close(sock_fd);
    return 127;
  }
  signal(SIGWINCH, on_winch);
  g_winch = 0;

  struct winsize ws;
  memset(&ws, 0, sizeof(ws));
  ws.ws_row = 24;
  ws.ws_col = 80;
  ioctl(STDIN_FILENO, TIOCGWINSZ, &ws);
  if (ws.ws_row == 0)
    ws.ws_row = 24;
  if (ws.ws_col == 0)
    ws.ws_col = 80;

  char hdr[5];
  hdr[0] = 'T';
  uint16_t dims[2] = {(uint16_t)ws.ws_row, (uint16_t)ws.ws_col};
  memcpy(hdr + 1, dims, 4);
  if (write(sock_fd, hdr, 5) != 5) {
    tcsetattr(STDIN_FILENO, TCSANOW, &saved);
    close(sock_fd);
    return 127;
  }

  /* Wait for Ready confirmation 'R' */
  char ready = 0;
  if (read(sock_fd, &ready, 1) != 1 || ready != 'R') {
    tcsetattr(STDIN_FILENO, TCSANOW, &saved);
    close(sock_fd);
    return 127;
  }

  struct pollfd pfds[2];
  pfds[0].fd = STDIN_FILENO;
  pfds[0].events = POLLIN;
  pfds[1].fd = sock_fd;
  pfds[1].events = POLLIN;

  char b[4096];
  for (;;) {
    if (g_winch) {
      g_winch = 0;
    }
    pfds[0].revents = 0;
    pfds[1].revents = 0;
    int pr = poll(pfds, 2, -1);
    if (pr < 0) {
      if (errno == EINTR)
        continue;
      break;
    }
    if (pfds[0].revents & POLLIN) {
      ssize_t r = read(STDIN_FILENO, b, sizeof(b));
      if (r <= 0)
        break;
      ssize_t off = 0;
      while (off < r) {
        ssize_t w = write(sock_fd, b + off, (size_t)(r - off));
        if (w <= 0)
          break;
        off += w;
      }
    }
    if (pfds[1].revents & POLLIN) {
      ssize_t r = read(sock_fd, b, sizeof(b));
      if (r <= 0)
        break;
      ssize_t off = 0;
      while (off < r) {
        ssize_t w = write(STDOUT_FILENO, b + off, (size_t)(r - off));
        if (w <= 0)
          break;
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

  tcsetattr(STDIN_FILENO, TCSANOW, &saved);
  close(sock_fd);
  return 0;
}

static int run_socket_cmd(int sock_fd, const char *cmd) {
  uint32_t len = (uint32_t)strlen(cmd);
  char hdr[5];
  hdr[0] = 'C';
  memcpy(hdr + 1, &len, 4);
  if (write(sock_fd, hdr, 5) != 5) {
    close(sock_fd);
    return 127;
  }
  if (write(sock_fd, cmd, len) != (ssize_t)len) {
    close(sock_fd);
    return 127;
  }
  shutdown(sock_fd, SHUT_WR);

  char buf[4096];
  for (;;) {
    ssize_t r = read(sock_fd, buf, sizeof(buf));
    if (r < 0 && errno == EINTR)
      continue;
    if (r <= 0)
      break;
    write(STDOUT_FILENO, buf, (size_t)r);
  }
  close(sock_fd);
  return 0;
}

/* Fallback file-based helpers */
static int write_file(const char *path, const void *data, size_t len,
                      int truncate_first) {
  int fd = open(path, O_WRONLY | O_CREAT | (truncate_first ? O_TRUNC : O_APPEND), 0666);
  if (fd < 0) {
    return -1;
  }
  ssize_t w = write(fd, data, len);
  close(fd);
  return w == (ssize_t)len ? 0 : -1;
}

static int read_file(const char *path, char *buf, size_t cap) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) {
    return -1;
  }
  ssize_t n = read(fd, buf, cap - 1);
  close(fd);
  if (n < 0) {
    return -1;
  }
  buf[n] = 0;
  return (int)n;
}

static int run_file_tty(void) {
  struct termios saved, raw;
  if (tcgetattr(STDIN_FILENO, &saved) != 0) {
    return 127;
  }
  raw = saved;
  cfmakeraw(&raw);
  raw.c_cc[VMIN] = 1;
  raw.c_cc[VTIME] = 0;
  if (tcsetattr(STDIN_FILENO, TCSANOW, &raw) != 0) {
    return 127;
  }
  signal(SIGWINCH, on_winch);
  g_winch = 0;

  unsigned long long nonce = ((unsigned long long)time(NULL) << 20) ^
                             ((unsigned long long)getpid() << 4) ^ 0x5a5a5ULL;
  struct winsize ws;
  memset(&ws, 0, sizeof(ws));
  ws.ws_row = 24;
  ws.ws_col = 80;
  ioctl(STDIN_FILENO, TIOCGWINSZ, &ws);
  if (ws.ws_row == 0)
    ws.ws_row = 24;
  if (ws.ws_col == 0)
    ws.ws_col = 80;

  /* Crucial bug fix: unlink old output so we NEVER replay past session output */
  unlink(HU_OUT);
  unlink(HU_EXIT);

  char b[4096];
  int n = snprintf(b, sizeof(b), "%d %d\n", ws.ws_row, ws.ws_col);
  write_file(HU_WIN, b, (size_t)n, 1);
  write_file(HU_IN, "", 0, 1);
  n = snprintf(b, sizeof(b), "start %llu %d %d\n", nonce, ws.ws_row, ws.ws_col);
  if (write_file(HU_CTL, b, (size_t)n, 1) != 0) {
    tcsetattr(STDIN_FILENO, TCSANOW, &saved);
    fprintf(stderr, "hu: cannot reach %s\n", HU_CTL);
    return 127;
  }

  int outf = -1;
  int rc = 127;
  int got_output = 0;
  time_t started = time(NULL);
  for (;;) {
    if (g_winch) {
      g_winch = 0;
      if (ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) == 0) {
        int m = snprintf(b, sizeof(b), "%d %d\n", ws.ws_row, ws.ws_col);
        write_file(HU_WIN, b, (size_t)m, 1);
      }
    }
    struct pollfd pf;
    pf.fd = STDIN_FILENO;
    pf.events = POLLIN;
    pf.revents = 0;
    int pr = poll(&pf, 1, 10);
    if (pr > 0 && (pf.revents & POLLIN)) {
      ssize_t r = read(STDIN_FILENO, b, sizeof(b));
      if (r > 0) {
        write_file(HU_IN, b, (size_t)r, 0);
      } else if (r == 0) {
        write_file(HU_CTL, "stop\n", 5, 1);
        break;
      }
    }
    if (outf < 0) {
      outf = open(HU_OUT, O_RDONLY);
    }
    if (outf >= 0) {
      ssize_t r = read(outf, b, sizeof(b));
      if (r > 0) {
        got_output = 1;
        ssize_t off = 0;
        while (off < r) {
          ssize_t w = write(STDOUT_FILENO, b + off, (size_t)(r - off));
          if (w <= 0)
            break;
          off += w;
        }
      }
    }
    char eb[96];
    if (read_file(HU_EXIT, eb, sizeof(eb)) > 0) {
      unsigned long long en = 0;
      int erc = 0;
      if (sscanf(eb, "%llu %d", &en, &erc) == 2 && en == nonce) {
        if (outf >= 0) {
          for (;;) {
            ssize_t r = read(outf, b, sizeof(b));
            if (r <= 0)
              break;
            ssize_t off = 0;
            while (off < r) {
              ssize_t w = write(STDOUT_FILENO, b + off, (size_t)(r - off));
              if (w <= 0)
                break;
              off += w;
            }
          }
        }
        rc = erc;
        break;
      }
    }
    if (!got_output && time(NULL) - started > 8) {
      fprintf(stderr, "hu: no response from root service\n");
      write_file(HU_CTL, "stop\n", 5, 1);
      break;
    }
  }
  tcsetattr(STDIN_FILENO, TCSANOW, &saved);
  return rc;
}

static long file_size(const char *p) {
  struct stat st;
  if (stat(p, &st) != 0) {
    return -1;
  }
  return (long)st.st_size;
}

static int append_cmd(const char *cmd) {
  int fd = open(CMD_PATH, O_WRONLY | O_APPEND | O_CREAT, 0666);
  if (fd < 0) {
    fprintf(stderr, "hu: cannot open %s: %s\n", CMD_PATH, strerror(errno));
    return -1;
  }
  size_t n = strlen(cmd);
  char *line = malloc(n + 2);
  if (!line) {
    close(fd);
    return -1;
  }
  memcpy(line, cmd, n);
  line[n] = '\n';
  line[n + 1] = 0;
  ssize_t w = write(fd, line, n + 1);
  free(line);
  close(fd);
  if (w != (ssize_t)(n + 1)) {
    fprintf(stderr, "hu: write %s failed: %s\n", CMD_PATH, strerror(errno));
    return -1;
  }
  return 0;
}

static int find_rc(const char *acc, size_t len, size_t from, size_t *end_out,
                   int *rc_out) {
  const char *tag = "## rc=";
  size_t taglen = strlen(tag);
  for (size_t i = from; i + taglen <= len; i++) {
    if ((i == 0 || acc[i - 1] == '\n') && memcmp(acc + i, tag, taglen) == 0) {
      size_t j = i + taglen;
      int neg = 0;
      if (j < len && acc[j] == '-') {
        neg = 1;
        j++;
      }
      int val = 0, digits = 0;
      while (j < len && acc[j] >= '0' && acc[j] <= '9') {
        val = val * 10 + (acc[j] - '0');
        digits++;
        j++;
      }
      if (digits && j < len && acc[j] == '\n') {
        *rc_out = neg ? -val : val;
        *end_out = j + 1;
        return 1;
      }
    }
  }
  return 0;
}

static int run_file_cmd(const char *cmd) {
  long start = file_size(OUT_PATH);
  if (start < 0) {
    start = 0;
  }
  if (append_cmd(cmd) != 0) {
    return 127;
  }

  char *acc = NULL;
  size_t acc_len = 0, acc_cap = 0;
  long pos = start;
  int rc = 127;
  int done = 0;
  size_t search_from = 0;
  char chunk[4096];

  for (int i = 0; i < 6000 && !done; i++) {
    long sz = file_size(OUT_PATH);
    while (sz > pos && !done) {
      int fd = open(OUT_PATH, O_RDONLY);
      if (fd < 0)
        break;
      off_t off = lseek(fd, pos, SEEK_SET);
      ssize_t r = (off < 0) ? -1 : read(fd, chunk, sizeof(chunk));
      close(fd);
      if (r <= 0)
        break;
      if (acc_len + (size_t)r + 1 > acc_cap) {
        size_t nc = (acc_len + (size_t)r + 1 + 4095) & ~(size_t)4095;
        char *na = realloc(acc, nc);
        if (!na) {
          free(acc);
          return 127;
        }
        acc = na;
        acc_cap = nc;
      }
      memcpy(acc + acc_len, chunk, (size_t)r);
      size_t old_len = acc_len;
      acc_len += (size_t)r;
      acc[acc_len] = 0;
      pos += r;
      size_t end = 0;
      if (find_rc(acc, acc_len, search_from, &end, &rc)) {
        done = 1;
        acc_len = end;
        acc[end] = 0;
      } else if (old_len > search_from) {
        search_from = old_len > 16 ? old_len - 16 : 0;
      }
    }
    if (!done) {
      usleep(10000);
    }
  }

  if (!done) {
    fprintf(stderr, "hu: timeout waiting for root service\n");
    if (acc)
      fputs(acc, stdout);
    free(acc);
    return 127;
  }
  fputs(acc, stdout);
  free(acc);
  return rc;
}

static int run_tty(void) {
  int sfd = connect_abstract_sock();
  if (sfd >= 0) {
    return run_socket_tty(sfd);
  }
  return run_file_tty();
}

static int run_cmd(const char *cmd) {
  int sfd = connect_abstract_sock();
  if (sfd >= 0) {
    return run_socket_cmd(sfd, cmd);
  }
  return run_file_cmd(cmd);
}

/* 2026-11-29: -f <file> —— 从文件读取整段脚本作为命令执行。
 * 目的：绕开 Windows adb 会丢掉引号的问题（复杂多行命令无法安全地经
 * adb shell 传递）。把脚本 push 到设备后用 hu -f 执行，零引号依赖。 */
static int run_cmd_file(const char *path) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) {
    fprintf(stderr, "hu: open %s: %s\n", path, strerror(errno));
    return 127;
  }
  size_t cap = 65536, n = 0;
  char *buf = malloc(cap);
  if (!buf) {
    close(fd);
    return 127;
  }
  for (;;) {
    if (n + 4096 + 1 > cap) {
      cap *= 2;
      char *nb = realloc(buf, cap);
      if (!nb) {
        free(buf);
        close(fd);
        return 127;
      }
      buf = nb;
    }
    ssize_t r = read(fd, buf + n, cap - n - 1);
    if (r < 0 && errno == EINTR)
      continue;
    if (r <= 0)
      break;
    n += (size_t)r;
  }
  close(fd);
  buf[n] = 0;
  int rc = run_cmd(buf);
  free(buf);
  return rc;
}

int main(int argc, char **argv) {
  if (argc >= 3 && strcmp(argv[1], "-c") == 0) {
    return run_cmd(argv[2]);
  }
  if (argc >= 3 && strcmp(argv[1], "-f") == 0) {
    return run_cmd_file(argv[2]);
  }
  if (argc == 2 && (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0)) {
    printf("usage: hu -c 'command'   run one command as root\n"
           "       hu -f <script>     run a script file (whole content) as root\n"
           "       hu -t              force interactive pty root shell\n"
           "       hu                 interactive root shell (terminal only)\n"
           "       ... | hu           run one root command per stdin line\n");
    return 0;
  }
  if (argc == 2 && strcmp(argv[1], "-t") == 0) {
    return run_tty();
  }
  if (argc == 1 && isatty(STDIN_FILENO)) {
    return run_tty();
  }
  if (argc > 1) {
    size_t n = 0;
    for (int i = 1; i < argc; i++) {
      n += strlen(argv[i]) + 1;
    }
    char *cmd = malloc(n + 1);
    if (!cmd)
      return 127;
    cmd[0] = 0;
    for (int i = 1; i < argc; i++) {
      if (i > 1)
        strcat(cmd, " ");
      strcat(cmd, argv[i]);
    }
    int rc = run_cmd(cmd);
    free(cmd);
    return rc;
  }

  char *line = NULL;
  size_t cap = 0;
  ssize_t r;
  int rc = 0;
  int tty = isatty(STDIN_FILENO);
  if (tty) {
    fprintf(stderr, "hu: interactive root, commands run via resident service\n"
                    "    type 'exit' or Ctrl-D to leave\n");
  }
  for (;;) {
    if (tty) {
      fprintf(stderr, "root@hu # ");
      fflush(stderr);
    }
    r = getline(&line, &cap, stdin);
    if (r < 0) {
      break;
    }
    while (r > 0 && (line[r - 1] == '\n' || line[r - 1] == '\r')) {
      line[--r] = 0;
    }
    if (r == 0) {
      continue;
    }
    if (strcmp(line, "exit") == 0 || strcmp(line, "quit") == 0) {
      break;
    }
    rc = run_cmd(line);
  }
  free(line);
  return rc;
}
