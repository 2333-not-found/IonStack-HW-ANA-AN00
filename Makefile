API ?= 35
PROJECT ?= ANA-AN00
PROJECT_SUFFIX := $(if $(USE_BUILDROOT),-qemu,)
OUTDIR ?= build/$(PROJECT)$(PROJECT_SUFFIX)/bin

TARGET_DIR := src/targets/$(PROJECT)
TARGET_HEADER := $(TARGET_DIR)/target.h

ifeq ($(wildcard $(TARGET_HEADER)),)
$(error unknown PROJECT=$(PROJECT), missing $(TARGET_HEADER))
endif

# pick_src: use target-specific override if it exists, otherwise use src/
define pick_src
$(if $(wildcard $(TARGET_DIR)/$(1)),$(TARGET_DIR)/$(1),src/$(1))
endef

PRELOAD := $(OUTDIR)/cve-2026-43499
HU_BIN := $(OUTDIR)/hu

# ── Embedded 64-bit (arm64-v8a) exploit stage ────────────────────────
# exp64 is used when __arm64_compat_sys_setsockopt is an ENOSYS stub
# kernels.  Stack-stamp uses the native 64-bit setsockopt path instead.
EXP_OUT := $(OUTDIR)/cve-exp64
BLOB_S := $(call pick_src,exp64_blob.S)
CORE_SRCS := \
  $(call pick_src,main.c) \
  $(call pick_src,util.c) \
  $(call pick_src,slide.c) \
  $(call pick_src,fops.c) \
  $(call pick_src,relay.c) \
  $(call pick_src,hvc_rw.c) \
  $(call pick_src,selinux_spoof.c) \
  src/vmemmap.c \
  $(call pick_src,api.c) \
  $(BLOB_S) \
  $(if $(wildcard $(TARGET_DIR)/hu_blob.S),$(TARGET_DIR)/hu_blob.S,) \
  $(call pick_src,root.c)
PRELOAD_SRCS := $(CORE_SRCS) $(call pick_src,preload.c)

# Buildroot cross-compilation toolchain
BUILDROOT_DIR := buildroot-tc
BUILDROOT_TOOLCHAIN := $(BUILDROOT_DIR)/bin
BUILDROOT_CC := $(BUILDROOT_TOOLCHAIN)/aarch64-linux-gcc
BUILDROOT_SYSROOT := $(BUILDROOT_DIR)/aarch64-buildroot-linux-gnu/sysroot

DEFAULT_NDK_ROOT := $(or $(wildcard $(HOME)/Android/Sdk/ndk/27.3.13750724),$(wildcard $(HOME)/Android/Sdk/ndk/27.0.12077973),$(HOME)/android-ndk-cache/android-ndk-r29)
NDK_ROOT ?= $(or $(ANDROID_NDK_HOME),$(ANDROID_NDK_ROOT),$(DEFAULT_NDK_ROOT))
# Host tag / exe suffix: NDK prebuilts ship .cmd wrapper scripts on Windows,
# extensionless ELF-shebang scripts on Linux/macOS.
NDK_HOST_TAG ?= $(if $(filter Windows_NT,$(OS)),windows-x86_64,linux-x86_64)
NDK_EXE := $(if $(filter windows-x86_64,$(NDK_HOST_TAG)),.cmd,)
NDK_TOOLCHAIN ?= $(if $(NDK_ROOT),$(NDK_ROOT)/toolchains/llvm/prebuilt/$(NDK_HOST_TAG))
NDK_CC := $(NDK_TOOLCHAIN)/bin/aarch64-linux-android$(API)-clang$(NDK_EXE)
HOST_CLANG ?= $(NDK_TOOLCHAIN)/bin/clang
SYSROOT ?= $(if $(NDK_TOOLCHAIN),$(NDK_TOOLCHAIN)/sysroot)
CLANG_VER := $(notdir $(firstword $(wildcard $(NDK_TOOLCHAIN)/lib/clang/*)))
RESOURCE_DIR ?= $(if $(NDK_TOOLCHAIN),$(NDK_TOOLCHAIN)/lib/clang/$(CLANG_VER))

HOST_TARGET_FLAGS := \
  --target=aarch64-linux-android$(API) \
  --sysroot=$(SYSROOT) \
  -resource-dir $(RESOURCE_DIR) \
  --rtlib=compiler-rt \
  --unwindlib=none

HOST_COMMON_LDFLAGS := \
  -fuse-ld=lld \
  -Wl,-rpath-link,$(SYSROOT)/usr/lib/aarch64-linux-android/$(API) \
  -L$(SYSROOT)/usr/lib/aarch64-linux-android/$(API) \
  -L$(SYSROOT)/usr/lib/aarch64-linux-android

HOST_PIE_LDFLAGS := \
  $(HOST_COMMON_LDFLAGS) \
  -Wl,-dynamic-linker,/system/bin/linker64

ifneq ($(origin CC),default)
  TARGET_CC := $(CC)
  TARGET_FLAGS :=
  TARGET_COMMON_LDFLAGS :=
  TARGET_PIE_LDFLAGS :=
else ifneq ($(and $(USE_BUILDROOT),$(wildcard $(BUILDROOT_CC))),)
  BUILDROOT_CC_WORKS := $(shell $(BUILDROOT_CC) --version >/dev/null 2>&1 && echo yes)
  ifeq ($(BUILDROOT_CC_WORKS),yes)
    TARGET_CC := $(BUILDROOT_CC)
    TARGET_FLAGS := --sysroot=$(BUILDROOT_SYSROOT)
    TARGET_COMMON_LDFLAGS := -L$(BUILDROOT_SYSROOT)/usr/lib -L$(BUILDROOT_SYSROOT)/lib
    TARGET_PIE_LDFLAGS := $(TARGET_COMMON_LDFLAGS) -Wl,-dynamic-linker,/lib/ld-linux-aarch64.so.1
  else
    TARGET_CC := $(HOST_CLANG)
    TARGET_FLAGS := $(HOST_TARGET_FLAGS)
    TARGET_COMMON_LDFLAGS := $(HOST_COMMON_LDFLAGS)
    TARGET_PIE_LDFLAGS := $(HOST_PIE_LDFLAGS)
  endif
else ifneq ($(wildcard $(NDK_CC)),)
  NDK_CC_WORKS := $(shell $(NDK_CC) --version >/dev/null 2>&1 && echo yes)
  ifeq ($(NDK_CC_WORKS),yes)
    TARGET_CC := $(NDK_CC)
    TARGET_FLAGS :=
    TARGET_COMMON_LDFLAGS :=
    TARGET_PIE_LDFLAGS :=
  else
    TARGET_CC := $(HOST_CLANG)
    TARGET_FLAGS := $(HOST_TARGET_FLAGS)
    TARGET_COMMON_LDFLAGS := $(HOST_COMMON_LDFLAGS)
    TARGET_PIE_LDFLAGS := $(HOST_PIE_LDFLAGS)
  endif
else
  TARGET_CC := $(HOST_CLANG)
  TARGET_FLAGS := $(HOST_TARGET_FLAGS)
  TARGET_COMMON_LDFLAGS := $(HOST_COMMON_LDFLAGS)
  TARGET_PIE_LDFLAGS := $(HOST_PIE_LDFLAGS)
endif

EMBEDDIR ?= build/embed

# The embed dir is shared because exp64_blob.S/hu_blob.S .incbin a fixed path,
# so a PROJECT switch must invalidate the blobs or a build silently embeds the
# other target's exp64/hu.
EMBED_STAMP := $(EMBEDDIR)/.project

EMBED_EXP := $(EMBEDDIR)/cve_exp64_arm64
EMBED_HU := $(EMBEDDIR)/hu_arm64
EXP_SRCS := $(call pick_src,exp64/main.c) $(call pick_src,exp64/stack.c)

API64 ?= $(API)
NDK_CC64 := $(NDK_TOOLCHAIN)/bin/aarch64-linux-android$(API64)-clang$(NDK_EXE)
HOST_CC64 ?= aarch64-linux-android$(API64)-clang

# Some bionic loaders (Kirin 990 / HarmonyOS 4 Android-12 compat layer)
# SIGSEGV before main() on -static-pie executables — plain -static works.
# Standard Android targets keep static-pie. Override: EXP_NOSTATICPIE=0/1.
EXP_NOSTATICPIE ?= $(if $(filter WLZ-AN00 NOH-AN00 LIO-AL00 EBG-AN00 OXF-AN10 ANA-AN00,$(PROJECT)),1,)
ifeq ($(EXP_NOSTATICPIE),1)
  EXP_PIE_CFLAG := -fno-pie
  EXP_PIE_LFLAG := -static
else
  EXP_PIE_CFLAG := -fPIE
  EXP_PIE_LFLAG := -static-pie
endif

ifneq ($(and $(USE_BUILDROOT),$(wildcard $(BUILDROOT_CC))),)
  EXP_CC := $(BUILDROOT_CC)
  EXP_CFLAGS := --sysroot=$(BUILDROOT_SYSROOT) -O2 -g0 -Wall -Isrc -I$(TARGET_DIR) -pthread \
    -Wno-unused-parameter -Wno-unused-function
  EXP_LDFLAGS := -static -pthread
else ifeq ($(shell command -v $(HOST_CC64) >/dev/null 2>&1 && echo yes),yes)
  EXP_CC := $(HOST_CC64)
  EXP_CFLAGS := -O2 -g0 -Wall -Isrc -I$(TARGET_DIR) $(EXP_PIE_LFLAG) -pthread
  EXP_LDFLAGS := $(EXP_PIE_LFLAG) -pthread
else ifneq ($(wildcard $(NDK_CC64)),)
  EXP_CC := $(NDK_CC64)
  EXP_CFLAGS := -O2 -g0 -Wall -Isrc -I$(TARGET_DIR) $(EXP_PIE_CFLAG) -pthread \
    -Wno-unused-parameter -Wno-unused-function
  EXP_LDFLAGS := $(EXP_PIE_LFLAG) -pthread
else
  $(error no 64-bit ARM toolchain: install aarch64-linux-android-gcc or an NDK)
endif

# ── Build flags ────────────────────────────────────────────────────
COMMON_CFLAGS := -O2 -g0 -Wall -Wextra -Isrc
PIE_CFLAGS := -fPIE -pie $(COMMON_CFLAGS)
SO_CFLAGS := -fPIC $(COMMON_CFLAGS)
WARN_CFLAGS := -Wno-unused-parameter -Wno-sign-compare -Wno-unused-function \
  -Wformat=2 -Wno-format-nonliteral -Werror=return-type
TARGET_CFLAGS := -DTARGET_CONFIG_H=\"targets/$(PROJECT)/target.h\" -I$(TARGET_DIR)

.DEFAULT_GOAL := preload

.PHONY: all preload hu info clean list-projects

all: preload hu

preload: $(PRELOAD) $(EXP_OUT)

hu: $(HU_BIN)

$(OUTDIR):
	rm -rf $(OUTDIR)
	mkdir -p $@

$(EMBEDDIR):
	mkdir -p $@

FORCE:
$(EMBED_STAMP): FORCE | $(EMBEDDIR)
	@[ "`cat $@ 2>/dev/null`" = "$(PROJECT)" ] || echo "$(PROJECT)" > $@

# Makefile is a prerequisite on purpose: the static-pie/-static choice lives
# here (EXP_NOSTATICPIE) and a flag change must rebuild the blob.  A stale
# embed cost days of debugging before (MEMORY.md §4.7) and the Kirin 990
# loader SIGSEGVs before main() on -static-pie.
$(EMBED_EXP): $(EXP_SRCS) $(TARGET_DIR)/common.h $(TARGET_HEADER) src/offset.h \
    src/common.h src/kernelsnitch/utils.h Makefile $(EMBED_STAMP) | $(EMBEDDIR)
	$(EXP_CC) $(EXP_CFLAGS) $(EXP_SRCS) $(EXP_LDFLAGS) -o $@
	@file $@
	sha256sum $@

$(EXP_OUT): $(EMBED_EXP) | $(OUTDIR)
	cp $< $@
	sha256sum $@

$(EMBED_HU): $(call pick_src,hu.c) $(TARGET_DIR)/common.h $(TARGET_HEADER) Makefile $(EMBED_STAMP) | $(EMBEDDIR)
	$(TARGET_CC) $(TARGET_FLAGS) $(PIE_CFLAGS) $(WARN_CFLAGS) $(TARGET_CFLAGS) \
	  $< $(TARGET_PIE_LDFLAGS) -o $@
	sha256sum $@

$(HU_BIN): $(call pick_src,hu.c) | $(OUTDIR)
	$(TARGET_CC) $(TARGET_FLAGS) $(PIE_CFLAGS) $(TARGET_CFLAGS) \
	  $< $(TARGET_PIE_LDFLAGS) -o $@
	sha256sum $@

$(PRELOAD): $(PRELOAD_SRCS) $(EMBED_EXP) $(if $(wildcard $(TARGET_DIR)/hu_blob.S),$(EMBED_HU),) $(TARGET_HEADER) src/offset.h src/common.h src/kernelsnitch/*.h | $(OUTDIR)
	$(TARGET_CC) $(TARGET_FLAGS) $(SO_CFLAGS) $(WARN_CFLAGS) $(TARGET_CFLAGS) \
	  $(PRELOAD_SRCS) $(TARGET_COMMON_LDFLAGS) \
	  -shared -o $@ -pthread -ldl
	ln -sf $(notdir $@) $(OUTDIR)/cve.so
	sha256sum $@

info:
	@echo "PROJECT=$(PROJECT)"
	@echo "TARGET_DIR=$(TARGET_DIR)"
	@echo "TARGET_CC=$(TARGET_CC)"
	@echo "TARGET_FLAGS=$(TARGET_FLAGS)"
	@echo "TARGET_COMMON_LDFLAGS=$(TARGET_COMMON_LDFLAGS)"
	@echo "TARGET_PIE_LDFLAGS=$(TARGET_PIE_LDFLAGS)"
	@echo "PRELOAD=$(PRELOAD)"
	@echo "CORE_SRCS=$(CORE_SRCS)"

list-projects:
	@find src/targets -mindepth 2 -maxdepth 2 -name target.h -printf '%h\n' | sed 's#src/targets/##' | sort

clean:
	rm -rf build
