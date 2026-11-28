/*
 * hvc_rw — configfs arb-rw fast primitive + owned-page scan.
 * Layer: primitive.
 * Target-agnostic logic; all device-specific offsets live in target.h.
 */
#ifndef HVC_RW_H
#define HVC_RW_H

#include <stddef.h>
#include <stdint.h>

/* Fast bulk primitive (used by hvc3_fake_policydb): one SET_NAME forge per
 * 16MB block sets configfs_buffer.page AND .bin_buffer to the block base with
 * bin_buffer_size = 0x0ffffff0, so every subsequent raw pread()/pwrite()
 * inside that block works without re-forging (~1ms vs ~110 ioctls). */
struct hvc_rw {
  int fd;
  uintptr_t blk; /* currently forged block, ~0 = invalid */
};

int hvc_read64(struct hvc_rw *h, uintptr_t va, uint64_t *out);
int hvc_read_at(struct hvc_rw *h, uintptr_t va, void *out, size_t len);
int hvc_write_at(struct hvc_rw *h, uintptr_t va, const void *data, size_t len);
int hvc3_find_owned(struct hvc_rw *h, uintptr_t page_base, uintptr_t out[4],
                    int want);

#endif /* HVC_RW_H */