# ydsp-database: block-aligned document store on top of the fde-drive-0
# constructions. Reuses the existing FDE implementation in place via FDE_DIR.
#
#   make            build build/dem_db and build/dem_att
#   make demo       run scripts/demo.sh (ecb vs xts vs xex-blake3)
#   make clean
#
# Override the sibling checkout location if needed:
#   make FDE_DIR=/path/to/fde-drive-0

FDE_DIR_CANDIDATES := ../Research-YDSP/Research-YDSP/fde-drive-0 \
	../Research-YDSP/fde-drive-0
FDE_DIR      ?= $(firstword $(wildcard $(FDE_DIR_CANDIDATES)) \
	../Research-YDSP/Research-YDSP/fde-drive-0)

CC           ?= cc
PKG_CONFIG   ?= pkg-config
OPENSSL_CFLAGS ?= $(shell $(PKG_CONFIG) --cflags openssl 2>/dev/null)
OPENSSL_LIBS   ?= $(shell $(PKG_CONFIG) --libs openssl 2>/dev/null)
ifeq ($(strip $(OPENSSL_LIBS)),)
OPENSSL_LIBS := -lcrypto
endif

# fde_worker_init configures an XEX-HMAC RIPEMD-160 digest for every scheme,
# which OpenSSL's default provider only has from 3.0.13 on. Point
# OPENSSL_PREFIX at a newer install if the system one is older.
ifneq ($(strip $(OPENSSL_PREFIX)),)
OPENSSL_LIBDIR ?= $(firstword $(wildcard $(OPENSSL_PREFIX)/lib64 \
	$(OPENSSL_PREFIX)/lib) $(OPENSSL_PREFIX)/lib)
OPENSSL_CFLAGS := -I$(OPENSSL_PREFIX)/include
OPENSSL_LIBS   := -L$(OPENSSL_LIBDIR) -Wl,-rpath,$(OPENSSL_LIBDIR) -lcrypto
endif

BLAKE3_CPPFLAGS := \
	-DBLAKE3_NO_SSE2 \
	-DBLAKE3_NO_SSE41 \
	-DBLAKE3_NO_AVX2 \
	-DBLAKE3_NO_AVX512

CPPFLAGS += -Iinclude -I$(FDE_DIR)/include -I$(FDE_DIR)/third_party/blake3 \
	-D_POSIX_C_SOURCE=200809L $(BLAKE3_CPPFLAGS) $(OPENSSL_CFLAGS)
CFLAGS   ?= -O2 -g
CFLAGS   += -std=c11 -Wall -Wextra -Wpedantic -MMD -MP
LDLIBS   += $(OPENSSL_LIBS) -lm

OBJ_DIR   := obj
BUILD_DIR := build

DB_OBJS := \
	$(OBJ_DIR)/src/db.o \
	$(OBJ_DIR)/src/ltr.o \
	$(OBJ_DIR)/src/raw.o \
	$(OBJ_DIR)/src/disk.o \
	$(OBJ_DIR)/src/engine.o

# FDE objects are compiled from the sibling tree but land in our obj dir.
BLAKE3_OBJS := \
	$(OBJ_DIR)/fde/blake3.o \
	$(OBJ_DIR)/fde/blake3_dispatch.o \
	$(OBJ_DIR)/fde/blake3_portable.o
FDE_OBJS := $(OBJ_DIR)/fde/fde.o $(BLAKE3_OBJS)

DEPS := $(DB_OBJS:.o=.d) $(FDE_OBJS:.o=.d) \
	$(OBJ_DIR)/src/dem_db.d $(OBJ_DIR)/src/dem_att.d

.PHONY: all demo demo-ltr compare clean help

all: $(BUILD_DIR)/dem_db $(BUILD_DIR)/dem_att

$(BUILD_DIR)/dem_db: $(OBJ_DIR)/src/dem_db.o $(DB_OBJS) $(FDE_OBJS)
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

# The attacker binary deliberately links no crypto: it only knows the image
# layout, like an attacker holding the encrypted volume.
$(BUILD_DIR)/dem_att: $(OBJ_DIR)/src/dem_att.o $(OBJ_DIR)/src/db.o \
	$(OBJ_DIR)/src/raw.o
	@mkdir -p $(@D)
	$(CC) $(LDFLAGS) -o $@ $^

$(OBJ_DIR)/src/%.o: src/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(OBJ_DIR)/fde/fde.o: $(FDE_DIR)/src/fde.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BLAKE3_OBJS): $(OBJ_DIR)/fde/%.o: $(FDE_DIR)/third_party/blake3/%.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

demo: all
	sh scripts/demo.sh

demo-ltr: all
	sh scripts/demo-ltr.sh

compare: all
	sh scripts/compare.sh

clean:
	$(RM) -r $(OBJ_DIR) $(BUILD_DIR) demo-out

help:
	@printf '%s\n' \
		'targets:' \
		'  all      build build/dem_db and build/dem_att' \
		'  demo     run the ECB/XTS/XEX-ratchet attack showcase (rec8)' \
		'  demo-ltr run the ltr80 (CFTC record) attack showcase' \
		'  compare  concise ltr80 demo, trimmed output' \
		'  clean    remove build artifacts and demo output' \
		'' \
		'FDE_DIR=$(FDE_DIR) (override with make FDE_DIR=...)' \
		'OPENSSL_PREFIX=... to build against OpenSSL >= 3.0.13 if the system one is older'

-include $(DEPS)
