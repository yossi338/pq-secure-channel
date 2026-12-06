# pqchannel-c build (GNU make). Targets:
#   make -C c              static + shared library, tests, example (into c/build/)
#   make -C c test         build, run the C known-answer / unit tests, then the Python interop tests
#   make -C c asan         rebuild with clang -fsanitize=address,undefined (c/build-asan/) and run C tests
#   make -C c cortex-m     compile every source for Cortex-M4 (zig cc, freestanding) and print sizes
#   make -C c clean
# Variables: CC, OPT (default -O2), PYTHON (default python3), BUILD (default build)
# SPDX-License-Identifier: Apache-2.0

CC      ?= cc
PYTHON  ?= python3
OPT     ?= -O2
BUILD   ?= build
AR      ?= ar

TP      := third_party
MLKEM   := $(TP)/mlkem-native/mlkem
BEAR    := $(TP)/bearssl

INCLUDES := -Iinclude -Isrc -I$(MLKEM) -I$(BEAR)/inc -I$(BEAR)/src
# our code: strict
CFLAGS_STRICT := -std=c99 -Wall -Wextra -Werror -Wpedantic -Wshadow -Wcast-qual -Wstrict-prototypes
# vendored code (and the unit that #includes mlkem-native): relaxed
CFLAGS_TP     := -std=c99 -Wall -Wno-unused-function
CFLAGS_COMMON := $(OPT) -fPIC -ffunction-sections -fdata-sections $(INCLUDES) $(EXTRA_CFLAGS)

OUR_SRC := src/pqc_util.c src/pqc_kdf.c src/pqc_kem.c src/pqc_hpke.c src/pqc_session.c src/pqc_port_default.c
TP_SRC  := src/pqc_mlkem.c \
           $(BEAR)/src/symcipher/aes_ct.c $(BEAR)/src/symcipher/aes_ct_enc.c $(BEAR)/src/symcipher/aes_ct_ctr.c \
           $(BEAR)/src/hash/ghash_ctmul32.c $(BEAR)/src/hash/sha2small.c $(BEAR)/src/aead/gcm.c \
           $(BEAR)/src/ec/ec_c25519_m31.c $(BEAR)/src/ec/ec_c25519_m15.c \
           $(BEAR)/src/codec/dec32be.c $(BEAR)/src/codec/enc32be.c $(BEAR)/src/codec/dec32le.c \
           $(BEAR)/src/codec/enc32le.c $(BEAR)/src/codec/ccopy.c

OUR_OBJ := $(patsubst %.c,$(BUILD)/obj/%.o,$(OUR_SRC))
TP_OBJ  := $(patsubst %.c,$(BUILD)/obj/%.o,$(TP_SRC))
OBJ     := $(OUR_OBJ) $(TP_OBJ)
HDRS    := include/pqchannel.h include/pqchannel_port.h src/pqc_internal.h

LIB_A   := $(BUILD)/libpqchannel.a
LIB_SO  := $(BUILD)/libpqchannel.so
TESTS   := $(BUILD)/test_kat $(BUILD)/test_unit
EXAMPLE := $(BUILD)/device_demo
KAT_H   := $(BUILD)/kat_vectors.h

.PHONY: all test test-c test-py asan cortex-m clean

all: $(LIB_A) $(LIB_SO) $(TESTS) $(EXAMPLE)

$(OUR_OBJ): $(BUILD)/obj/%.o: %.c $(HDRS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS_STRICT) $(CFLAGS_COMMON) -c $< -o $@

$(TP_OBJ): $(BUILD)/obj/%.o: %.c $(HDRS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS_TP) $(CFLAGS_COMMON) -c $< -o $@

$(LIB_A): $(OBJ)
	rm -f $@
	$(AR) rcs $@ $^

$(LIB_SO): $(OBJ)
	$(CC) -shared $(OPT) -Wl,--no-undefined $(EXTRA_LDFLAGS) -o $@ $^

$(KAT_H): tests/gen_kat_header.py ../tests/kat/pqchannel_session_v1.json ../tests/kat/xwing.json ../tests/kat/hpke_rfc9180_x25519.json ../tests/kat/ml_kem_ek_check.json ../tests/kat/ml_kem_keygen.json $(wildcard tests/kat/*.json)
	@mkdir -p $(BUILD)
	$(PYTHON) tests/gen_kat_header.py ../tests/kat $@

# test programs may use stdio/stdlib; they are not part of the library
TEST_CFLAGS := -std=c99 -Wall -Wextra -Werror -Wno-overlength-strings -Wno-unused-function $(OPT) $(INCLUDES) -I$(BUILD) $(EXTRA_CFLAGS)

$(BUILD)/test_kat: tests/test_kat.c tests/test_util.h $(KAT_H) $(LIB_A)
	$(CC) $(TEST_CFLAGS) $< $(LIB_A) $(EXTRA_LDFLAGS) -o $@

$(BUILD)/test_unit: tests/test_unit.c tests/test_util.h $(LIB_A)
	$(CC) $(TEST_CFLAGS) $< $(LIB_A) $(EXTRA_LDFLAGS) -o $@

$(EXAMPLE): examples/device_demo.c $(LIB_A)
	$(CC) $(TEST_CFLAGS) $< $(LIB_A) $(EXTRA_LDFLAGS) -o $@

test-c: $(TESTS)
	$(BUILD)/test_kat
	$(BUILD)/test_unit

test-py: $(LIB_SO)
	cd .. && PQC_C_LIB=c/$(LIB_SO) $(PYTHON) -m pytest -q c/tests

test: all test-c test-py

asan:
	$(MAKE) BUILD=build-asan CC=clang OPT="-O1 -g -fno-omit-frame-pointer" \
	  EXTRA_CFLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all" \
	  EXTRA_LDFLAGS="-fsanitize=address,undefined" test-c

# ---- freestanding Cortex-M4 compile check (zig cc from PyPI: pip install ziglang) -------------
ZIGCC     ?= $(PYTHON) -m ziglang cc
MCU_FLAGS ?= -target thumb-freestanding-eabi -mcpu=cortex_m4 -Os -ffreestanding -ffunction-sections -fdata-sections
MCU_DEFS  ?= -DPQC_CONFIG_DEVICE_ONLY
MCU_BUILD := $(BUILD)/cortex-m4

cortex-m:
	@mkdir -p $(MCU_BUILD)
	@set -e; for f in $(OUR_SRC); do \
	  o=$(MCU_BUILD)/$$(basename $$f .c).o; \
	  $(ZIGCC) $(MCU_FLAGS) $(MCU_DEFS) $(CFLAGS_STRICT) $(INCLUDES) -c $$f -o $$o; done
	@set -e; for f in $(TP_SRC); do \
	  o=$(MCU_BUILD)/$$(basename $$f .c).o; \
	  $(ZIGCC) $(MCU_FLAGS) $(MCU_DEFS) $(CFLAGS_TP) $(INCLUDES) -c $$f -o $$o; done
	@$(PYTHON) tests/objsize.py $(MCU_BUILD)/*.o

clean:
	rm -rf build build-asan
