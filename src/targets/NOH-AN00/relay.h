/*
 * relay — root shell relay (blob/run/tty/hu-sock/cgroup).
 * Layer: relay.
 * Target-agnostic logic; all device-specific offsets live in target.h.
 */
#ifndef RELAY_H
#define RELAY_H

#include <stdint.h>
#include <sys/types.h>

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

struct relay_tty {
  int master;
  pid_t child;
  int outfd;
  long in_pos;
  unsigned long long nonce;
  int rows, cols;
  int active;
};

void relay_blob_service(struct relay_blob_shm *b, uint32_t *last, int *bfd);
void relay_run_service(struct relay_blob_shm *b, uint32_t *last);
int hu_sock_init(void);
void hu_sock_pump(int srv_fd);
void tty_pump(struct relay_tty *t);
int cgroup_escape_self(void);

#endif /* RELAY_H */
