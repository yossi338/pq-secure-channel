/* QEMU TCG plugin: counts guest instructions executed between calls to two marker functions.
 *   -plugin ./libinsncount.so,start=0x<addr of bench_start>,stop=0x<addr of bench_stop>,out=<file>
 * Writes one line "<n>" per start/stop pair (n = instructions executed in between), plus "total <n>".
 * Instruction counts, not cycles: QEMU is not cycle accurate. Built against QEMU 8.2's qemu-plugin.h. */
#include <glib.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "qemu-plugin.h"

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;
static uint64_t count, mark, start_addr, stop_addr;
static FILE *out;

static void on_start(unsigned int vcpu, void *u) { mark = count; }
static void on_stop(unsigned int vcpu, void *u) { fprintf(out, "%" PRIu64 "\n", count - mark); fflush(out); }

static void tb_trans(qemu_plugin_id_t id, struct qemu_plugin_tb *tb) {
    size_t n = qemu_plugin_tb_n_insns(tb);
    for (size_t i = 0; i < n; i++) {
        struct qemu_plugin_insn *insn = qemu_plugin_tb_get_insn(tb, i);
        uint64_t a = qemu_plugin_insn_vaddr(insn);
        qemu_plugin_register_vcpu_insn_exec_inline(insn, QEMU_PLUGIN_INLINE_ADD_U64, &count, 1);
        if (a == start_addr) qemu_plugin_register_vcpu_insn_exec_cb(insn, on_start, QEMU_PLUGIN_CB_NO_REGS, NULL);
        if (a == stop_addr) qemu_plugin_register_vcpu_insn_exec_cb(insn, on_stop, QEMU_PLUGIN_CB_NO_REGS, NULL);
    }
}
static void at_exit(qemu_plugin_id_t id, void *p) { fprintf(out, "total %" PRIu64 "\n", count); fclose(out); }

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info, int argc, char **argv) {
    const char *path = "insncount.txt";
    for (int i = 0; i < argc; i++) {
        if (!strncmp(argv[i], "start=", 6)) start_addr = strtoull(argv[i] + 6, NULL, 0) & ~1ULL;
        else if (!strncmp(argv[i], "stop=", 5)) stop_addr = strtoull(argv[i] + 5, NULL, 0) & ~1ULL;
        else if (!strncmp(argv[i], "out=", 4)) path = argv[i] + 4;
    }
    out = fopen(path, "w");
    if (!out) return -1;
    qemu_plugin_register_vcpu_tb_trans_cb(id, tb_trans);
    qemu_plugin_register_atexit_cb(id, at_exit, NULL);
    return 0;
}
