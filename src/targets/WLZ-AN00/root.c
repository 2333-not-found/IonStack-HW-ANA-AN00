#include "common.h"

int root_child_done;
uint32_t root_uid_before = 0xffffffff;
uint32_t root_uid_after = 0xffffffff;

int install_android_root(int fd) {
  (void)fd;
  pr_info("root: WLZ-AN00 root is managed via FAKEFORK3 / hu_sock\n");
  return 0;
}
