# pqchannel session device port: host build + Cortex-M4 (QEMU mps2-an386) build.
TP      := third_party
MLK     := $(TP)/mlkem-native/mlkem
MBED    := $(TP)/mbedtls
MONO    := $(TP)/Monocypher/src
KATDIR  ?= ../tests/kat

DEFS    := -DMLK_CONFIG_PARAMETER_SET=768 -DMLK_CONFIG_NAMESPACE_PREFIX=mlkem -DMLK_CONFIG_SERIAL_FIPS202_ONLY \
           -DMLK_CONFIG_NO_RANDOMIZED_API -DMBEDTLS_CONFIG_FILE='"mbedtls_config_pq.h"'
INCS    := -Iport -I$(MLK) -I$(MBED)/include -I$(MONO)
MBEDSRC := $(addprefix $(MBED)/library/,aes.c gcm.c sha256.c md.c cipher.c cipher_wrap.c platform_util.c constant_time.c block_cipher.c)
LIBSRC  := port/pqs.c $(MLK)/mlkem_native.c $(MONO)/monocypher.c $(MBEDSRC)

# ---- host (x86-64) ----
build/host/kat: fw/kat_main.c $(LIBSRC) port/*.h
	@mkdir -p $(@D)
	gcc -O2 -Wall $(DEFS) $(INCS) fw/kat_main.c $(LIBSRC) -o $@

# ---- Cortex-M4 under QEMU (mps2-an386), newlib + semihosting ----
CC      := arm-none-eabi-gcc
OPT     ?= -Os
CPU     := -mcpu=cortex-m4 -mthumb -mfloat-abi=soft
CFLAGS  := $(CPU) $(OPT) -g -Wall -ffunction-sections -fdata-sections $(DEFS) $(INCS)
LDQEMU   = $(CPU) -T fw/mps2_an386.ld -nostartfiles --specs=rdimon.specs -Wl,--gc-sections -Wl,-Map=$@.map

build/m4/kat.elf: fw/kat_main.c fw/startup.c $(LIBSRC) port/*.h fw/mps2_an386.ld
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) fw/startup.c fw/kat_main.c $(LIBSRC) $(LDQEMU) -o $@

build/m4/bench.elf: fw/bench_main.c fw/startup.c $(LIBSRC) port/*.h fw/mps2_an386.ld
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) fw/startup.c fw/bench_main.c $(LIBSRC) $(LDQEMU) -o $@

build/m4/device.elf: fw/device_main.c fw/startup.c fw/uart.c $(LIBSRC) port/*.h fw/mps2_an386.ld
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) fw/startup.c fw/uart.c fw/device_main.c $(LIBSRC) $(LDQEMU) -o $@

# size-only image: what a real device links (connect + seal + open), no libc stdio, no server-side code
build/m4/size_app.elf: fw/size_app.c fw/startup.c $(LIBSRC) port/*.h fw/mps2_an386.ld
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -DNO_SEMIHOST fw/startup.c fw/size_app.c $(LIBSRC) $(CPU) -T fw/mps2_an386.ld -nostartfiles \
	  --specs=nano.specs --specs=nosys.specs -Wl,--gc-sections -Wl,-Map=$@.map -o $@

build/kat.txt: harness/kat_export.py
	@mkdir -p $(@D)
	python3 -I harness/kat_export.py $(KATDIR) > $@

QEMU    := qemu-system-arm -M mps2-an386 -nographic -monitor none -serial none
host-kat: build/host/kat build/kat.txt
	build/host/kat build/kat.txt
qemu-kat: build/m4/kat.elf build/kat.txt
	$(QEMU) -semihosting-config enable=on,target=native,arg=kat,arg=build/kat.txt -kernel build/m4/kat.elf

clean:
	rm -rf build
.PHONY: host-kat qemu-kat clean

# same KAT on a Cortex-M3 (QEMU mps2-an385; same memory map as an386)
build/m3/kat.elf: fw/kat_main.c fw/startup.c $(LIBSRC) port/*.h fw/mps2_an386.ld
	@mkdir -p $(@D)
	$(CC) $(subst cortex-m4,cortex-m3,$(CFLAGS)) fw/startup.c fw/kat_main.c $(LIBSRC) $(subst cortex-m4,cortex-m3,$(LDQEMU)) -o $@
qemu-kat-m3: build/m3/kat.elf build/kat.txt
	qemu-system-arm -M mps2-an385 -nographic -monitor none -serial none -semihosting-config enable=on,target=native,arg=kat,arg=build/kat.txt -kernel build/m3/kat.elf
tools/qemu-plugin/libinsncount.so: tools/qemu-plugin/insncount.c
	gcc -shared -fPIC -O2 -Itools/qemu-plugin $$(pkg-config --cflags glib-2.0) $< -o $@
bench: build/m4/bench.elf tools/qemu-plugin/libinsncount.so
	python3 -I harness/bench.py build/m4/bench.elf
size:
	sh harness/size_report.sh
e2e: build/m4/device.elf
	python3 -I harness/e2e_mqtt.py --repo $(dir $(KATDIR))..
	python3 -I harness/e2e_mqtt.py --repo $(dir $(KATDIR)).. --bad-psk
all-checks: host-kat qemu-kat qemu-kat-m3 bench size e2e
.PHONY: qemu-kat-m3 bench size e2e all-checks
