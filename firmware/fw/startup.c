/* Minimal Cortex-M startup for QEMU mps2-an386: vector table, .data/.bss init, stack painting, main(). */
#include <stdint.h>
#include <stdlib.h>
extern uint32_t _sidata, _sdata, _edata, _sbss, _ebss, _estack, _stack_limit;
int main(int, char **);
#ifndef NO_SEMIHOST
extern void initialise_monitor_handles(void);
#endif

#define STACK_PAINT 0xA5A5A5A5u
/* Paint the unused stack so stack_high_water() can tell how deep it went. */
void stack_paint(void) {
    uint32_t *p = &_stack_limit, *sp;
    __asm volatile("mov %0, sp" : "=r"(sp));
    while (p < sp - 16) *p++ = STACK_PAINT;
}
/* Bytes of stack ever used below the top (since the last stack_paint). */
uint32_t stack_high_water(void) {
    uint32_t *p = &_stack_limit;
    while (p < &_estack && *p == STACK_PAINT) p++;
    return (uint32_t)((uint8_t *)&_estack - (uint8_t *)p);
}

void Reset_Handler(void) {
    uint32_t *s = &_sidata, *d = &_sdata;
    while (d < &_edata) *d++ = *s++;
    for (d = &_sbss; d < &_ebss;) *d++ = 0;
    stack_paint();
#ifndef NO_SEMIHOST
    initialise_monitor_handles();
#endif
    extern void __libc_init_array(void);
    __libc_init_array();
#ifndef NO_SEMIHOST
    /* fetch the command line through semihosting (SYS_GET_CMDLINE) */
    static char cmd[256];
    static char *argv[8];
    int argc = 0;
    struct { char *buf; int len; } blk = {cmd, sizeof cmd - 1};
    register int r0 __asm("r0") = 0x15;
    register void *r1 __asm("r1") = &blk;
    __asm volatile("bkpt 0xab" : "+r"(r0) : "r"(r1) : "memory");
    if (r0 == 0) {
        char *p = cmd;
        cmd[blk.len] = 0;
        while (*p && argc < 7) {
            while (*p == ' ') *p++ = 0;
            if (!*p) break;
            argv[argc++] = p;
            while (*p && *p != ' ') p++;
        }
    }
    exit(main(argc, argv));
#else
    main(0, 0);
    for (;;) {}
#endif
}
static void Default_Handler(void) { for (;;) {} }
__attribute__((section(".isr_vector"), used)) static const void *vectors[16] = {
    &_estack, Reset_Handler, Default_Handler, Default_Handler, Default_Handler, Default_Handler, Default_Handler,
    0, 0, 0, 0, Default_Handler, Default_Handler, 0, Default_Handler, Default_Handler};
void _init(void) {}
void _fini(void) {}
