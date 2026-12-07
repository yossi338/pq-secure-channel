#!/bin/sh
# Link the size probe from per-library objects and report flash/RAM per component (after --gc-sections).
set -e
cd "$(dirname "$0")/.."
OPT="${OPT:--Os}"
O=build/m4/obj; mkdir -p $O
CF="-mcpu=cortex-m4 -mthumb -mfloat-abi=soft $OPT -ffunction-sections -fdata-sections -DNO_SEMIHOST \
 -DMLK_CONFIG_PARAMETER_SET=768 -DMLK_CONFIG_NAMESPACE_PREFIX=mlkem -DMLK_CONFIG_SERIAL_FIPS202_ONLY -DMLK_CONFIG_NO_RANDOMIZED_API \
 -DMBEDTLS_CONFIG_FILE=\"mbedtls_config_pq.h\" -Iport -Ithird_party/mlkem-native/mlkem -Ithird_party/mbedtls/include -Ithird_party/Monocypher/src"
objs=""
for s in fw/startup.c fw/size_app.c port/pqs.c third_party/mlkem-native/mlkem/mlkem_native.c third_party/Monocypher/src/monocypher.c \
         third_party/mbedtls/library/aes.c third_party/mbedtls/library/gcm.c third_party/mbedtls/library/sha256.c \
         third_party/mbedtls/library/md.c third_party/mbedtls/library/cipher.c third_party/mbedtls/library/cipher_wrap.c \
         third_party/mbedtls/library/platform_util.c third_party/mbedtls/library/constant_time.c third_party/mbedtls/library/block_cipher.c; do
  o=$O/$(basename $s .c).o; arm-none-eabi-gcc $CF -c $s -o $o; objs="$objs $o"; done
arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -T fw/mps2_an386.ld -nostartfiles --specs=nano.specs --specs=nosys.specs \
  -Wl,--gc-sections -Wl,-Map=build/m4/size_app_split.map $objs -o build/m4/size_app_split.elf
arm-none-eabi-size build/m4/size_app_split.elf
python3 -I harness/map_sizes.py build/m4/size_app_split.map
