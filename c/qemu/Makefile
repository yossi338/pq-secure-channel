# pqchannel-c on emulated Cortex-M4 / Cortex-M3 (QEMU mps2-an386 / mps2-an385), arm-none-eabi-gcc + newlib.
#   make -C c/qemu kat        C known-answer + unit tests (c/tests) on Cortex-M4 and Cortex-M3
#   make -C c/qemu e2e        live session: QEMU device -> UART -> MQTT (Mosquitto) -> Python SessionServer,
#                             then the impostor test (wrong PSK must be rejected)
#   make -C c/qemu all-checks
# Needs: gcc-arm-none-eabi libnewlib-arm-none-eabi qemu-system-arm mosquitto; pip install -e ".[mqtt-demo]"
# SPDX-License-Identifier: Apache-2.0

C       := ..
PYTHON  ?= python3
OPT     ?= -Os
BUILD   := build
CC      := arm-none-eabi-gcc

TP      := $(C)/third_party
BEAR    := $(TP)/bearssl
INCS    := -I$(C)/include -I$(C)/src -I$(TP)/mlkem-native/mlkem -I$(BEAR)/inc -I$(BEAR)/src -I$(C)/build
DEFS    := -DBR_LE_UNALIGNED=0 -DBR_BE_UNALIGNED=0
LIBSRC  := $(addprefix $(C)/,src/pqc_util.c src/pqc_kdf.c src/pqc_kem.c src/pqc_hpke.c src/pqc_session.c \
           src/pqc_port_default.c src/pqc_mlkem.c) \
           $(addprefix $(BEAR)/src/,symcipher/aes_ct.c symcipher/aes_ct_enc.c symcipher/aes_ct_ctr.c \
           hash/ghash_ctmul32.c hash/sha2small.c ec/ec_c25519_m31.c ec/ec_c25519_m15.c codec/dec32be.c \
           codec/enc32be.c codec/dec32le.c codec/enc32le.c codec/ccopy.c)
HDRS    := $(wildcard $(C)/include/*.h $(C)/src/*.h)
KAT_H   := $(C)/build/kat_vectors.h

cpu      = -mcpu=cortex-$(1) -mthumb -mfloat-abi=soft
CFLAGS   = $(call cpu,$(1)) $(OPT) -g -std=c99 -Wall -Wno-unused-function -ffunction-sections -fdata-sections \
           -fno-strict-aliasing $(DEFS) $(INCS)
LDQEMU   = $(call cpu,$(1)) -T mps2.ld -nostartfiles --specs=rdimon.specs -Wl,--gc-sections -Wl,-Map=$@.map

.PHONY: kat kat-m4 kat-m3 e2e all-checks clean

$(KAT_H):
	$(MAKE) -C $(C) build/kat_vectors.h

define ARCH_RULES
$(BUILD)/$(1)/test_kat.elf: $(C)/tests/test_kat.c startup.c mps2.ld $(LIBSRC) $(HDRS) $(KAT_H)
	@mkdir -p $$(@D)
	$(CC) $$(call CFLAGS,$(1)) -Wno-overlength-strings startup.c $$< $(LIBSRC) $$(call LDQEMU,$(1)) -o $$@
$(BUILD)/$(1)/test_unit.elf: $(C)/tests/test_unit.c startup.c mps2.ld $(LIBSRC) $(HDRS)
	@mkdir -p $$(@D)
	$(CC) $$(call CFLAGS,$(1)) startup.c $$< $(LIBSRC) $$(call LDQEMU,$(1)) -o $$@
$(BUILD)/$(1)/device.elf: device_main.c startup.c uart.c mps2.ld $(LIBSRC) $(HDRS)
	@mkdir -p $$(@D)
	$(CC) $$(call CFLAGS,$(1)) -DPQC_CONFIG_DEVICE_ONLY startup.c uart.c device_main.c $(LIBSRC) $$(call LDQEMU,$(1)) -o $$@
endef
$(eval $(call ARCH_RULES,m4))
$(eval $(call ARCH_RULES,m3))

# QEMU's semihosting exit status is unreliable on AArch32, so run.sh checks the tests' own summary line.
kat-m4: $(BUILD)/m4/test_kat.elf $(BUILD)/m4/test_unit.elf
	sh run.sh mps2-an386 $(BUILD)/m4/test_kat.elf
	sh run.sh mps2-an386 $(BUILD)/m4/test_unit.elf
kat-m3: $(BUILD)/m3/test_kat.elf $(BUILD)/m3/test_unit.elf
	sh run.sh mps2-an385 $(BUILD)/m3/test_kat.elf
	sh run.sh mps2-an385 $(BUILD)/m3/test_unit.elf
kat: kat-m4 kat-m3

e2e: $(BUILD)/m4/device.elf $(BUILD)/m3/device.elf
	$(PYTHON) -I e2e_mqtt.py --repo ../.. --machine mps2-an386 --elf $(BUILD)/m4/device.elf
	$(PYTHON) -I e2e_mqtt.py --repo ../.. --machine mps2-an385 --elf $(BUILD)/m3/device.elf
	$(PYTHON) -I e2e_mqtt.py --repo ../.. --machine mps2-an386 --elf $(BUILD)/m4/device.elf --bad-psk

all-checks: kat e2e

clean:
	rm -rf $(BUILD)
