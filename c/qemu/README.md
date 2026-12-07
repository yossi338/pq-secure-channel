# pqchannel-c on emulated Cortex-M4 / Cortex-M3 (QEMU)

Runs the C device SDK in [`c/`](../README.md) as bare-metal firmware on two emulated Arm boards and
talks to the repository's unmodified Python `SessionServer` through a real MQTT broker.

| check | what it shows |
|---|---|
| `make kat` | `c/tests/test_kat.c` (991 checks: session v1, device hellos, X-Wing, RFC 9180, ML-KEM ACVP) and `c/tests/test_unit.c` (20 079 checks) pass on **Cortex-M4** (QEMU `mps2-an386`) and **Cortex-M3** (`mps2-an385`), i.e. with 32-bit `size_t`, a 32-bit ARMv7-M core and newlib |
| `make e2e` | live session on both cores: QEMU device -> UART -> bridge -> Mosquitto -> Python `SessionServer` with PSK device authentication; 3 readings up, a command down, its replay rejected by the device, an ack up; a spy subscribed to `#` sees no plaintext; then an **impostor** with a wrong PSK is rejected (`hello rejected`) |

The device image (`device_main.c`) is built with `-DPQC_CONFIG_DEVICE_ONLY`, as a real device
would be. It reports the stack high-water mark of `pqc_session_connect` (X-Wing + PSK, about 16 KB
including startup), measured by stack painting.

The linker script caps RAM at 256 KB to keep the budget honest for a mid-range MCU. QEMU has no
TRNG; the host sends 256 bytes of entropy over the UART, and the device's RNG callback fails closed
when the pool runs out. A real device must use its hardware TRNG.

Instruction counts and per-operation stack are measured by [`bench/`](../../bench/README.md)
(Unicorn); the flash size by `make -C c cortex-m-link`.

## Run (Ubuntu 24.04)

```sh
sudo apt-get install -y gcc-arm-none-eabi libnewlib-arm-none-eabi qemu-system-arm mosquitto
pip install -e ".[mqtt-demo]"      # from the repository root: the server role imports ../../src
make -C c/qemu all-checks          # = kat + e2e
```

CI runs the same in the job "pqchannel-c on QEMU".

## Files

| file | |
|---|---|
| `Makefile` | builds `test_kat`, `test_unit` and `device` images for M4 and M3 from `c/src` and `c/third_party` |
| `run.sh` | runs one test image under QEMU and passes only on the tests' own `N checks, 0 failures` line |
| `device_main.c`, `uart.c` | emulated smart meter speaking a line protocol on UART0 (CMSDK APB UART) |
| `startup.c`, `mps2.ld` | bare-metal startup (vector table, stack painting, semihosting argv), linker script |
| `e2e_mqtt.py` | orchestrates Mosquitto, the Python server, QEMU and the UART<->MQTT bridge, plus the spy |

The startup code, UART driver, linker script and MQTT harness are adapted from the independent device
port in [`firmware/`](../../firmware/README.md) (pull request #4). Both run in CI, so the two C
implementations are checked on the same emulated boards against the same server.

## Limits

Emulation checks correctness on the instruction set and memory model; it says nothing about timing,
power or side channels on silicon. Measurements on a real board are still open.
