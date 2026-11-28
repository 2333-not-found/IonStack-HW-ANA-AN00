#pragma once

/*
 * Shared layout for the 16-word stamp payload handed from the 64-bit
 * orchestrator (api.c) to the exp64 stage over an inherited memfd.
 *
 * Both sides must agree on every index: main.c fills the buffer, and
 * exp64/stack.c copies word k onto the parked rt_mutex_waiter at +8*k.
 * Keeping the enum here removes the old cross-file magic indices.
 */

#define EXP_BUFFER_BYTES 128
#define EXP_BUFFER_WORDS (EXP_BUFFER_BYTES / sizeof(uint64_t))

/* Word index -> rt_mutex_waiter field (v5.10 layout, waiter+8*index). */
enum {
  EXP_W_TREE_PC      = 0, /* tree_entry.__rb_parent_color (parent, RED) */
  EXP_W_TREE_RIGHT   = 1, /* tree_entry.rb_right */
  EXP_W_TREE_LEFT    = 2, /* tree_entry.rb_left  = WRITE TARGET */
  EXP_W_PI_TREE_PC   = 3,
  EXP_W_PI_TREE_RIGHT = 4,
  EXP_W_PI_TREE_LEFT = 5,
  EXP_W_TASK         = 6, /* waiter->task */
  EXP_W_LOCK         = 7, /* waiter->lock */
  EXP_W_PI_PRIO      = 8, /* overwritten with task->prio by the chain walk */
  EXP_W_PI_DEADLINE  = 9,
};
