#!/bin/sh
# Run one test image under QEMU and pass only if it printed the tests' summary line with 0 failures
# (QEMU's AArch32 semihosting exit status does not carry the program's exit code reliably).
#   sh run.sh <machine> <elf>
# SPDX-License-Identifier: Apache-2.0
set -u
machine=$1
elf=$2
out=$(timeout 600 qemu-system-arm -M "$machine" -nographic -monitor none -serial none \
      -semihosting-config enable=on,target=native -kernel "$elf" 2>&1)
status=$?
printf '%s\n' "$out"
if [ $status -ne 0 ]; then echo "FAIL: qemu exited with $status ($machine $elf)" >&2; exit 1; fi
if ! printf '%s\n' "$out" | grep -Eq '^test_[a-z]+: [1-9][0-9]* checks, 0 failures$'; then echo "FAIL: no clean summary ($machine $elf)" >&2; exit 1; fi
echo "PASS: $machine $elf"
