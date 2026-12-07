#!/bin/sh
# Fetch the pinned third-party sources the device port builds on, and check their commits.
# Run from firmware/:  sh fetch_deps.sh
set -eu
mkdir -p third_party tools/qemu-plugin
fetch() {  # name url tag commit
  if [ ! -d "third_party/$1" ]; then git -c advice.detachedHead=false clone -q -b "$3" --depth 1 "$2" "third_party/$1"; fi
  got=$(git -C "third_party/$1" rev-parse HEAD)
  [ "$got" = "$4" ] || { echo "third_party/$1: expected $4, got $got" >&2; exit 1; }
  echo "third_party/$1 $3 $4 ok"
}
fetch mlkem-native https://github.com/pq-code-package/mlkem-native v2.1.0 4d69d6b0358e678e3a694ea1bb8404a41770f68e
fetch Monocypher   https://github.com/LoupVaillant/Monocypher       4.0.2  0d85f98c9d9b0227e42cf795cb527dff372b40a4
fetch mbedtls      https://github.com/Mbed-TLS/mbedtls              mbedtls-3.6.2 107ea89daaefb9867ea9121002fbbdf926780e98
# QEMU's plugin API header (GPL-2.0-or-later), only for the instruction-counting benchmark plugin
[ -f tools/qemu-plugin/qemu-plugin.h ] || curl -sSfL -o tools/qemu-plugin/qemu-plugin.h \
  https://raw.githubusercontent.com/qemu/qemu/v8.2.2/include/qemu/qemu-plugin.h
