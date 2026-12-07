/* CMSDK APB UART0 on MPS2 (QEMU mps2-an386: base 0x40004000, mapped to QEMU's first -serial). Polling. */
#include <stddef.h>
#include <stdint.h>
#define UART0 ((volatile uint32_t *)0x40004000u)
enum { DATA = 0, STATE = 1, CTRL = 2, BAUDDIV = 4 };
void uart_init(void) { UART0[BAUDDIV] = 217; /* 25 MHz / 115200 */ UART0[CTRL] = 3; /* TX + RX enable */ }
void uart_putc(char c) { while (UART0[STATE] & 1) {} UART0[DATA] = (uint8_t)c; }
void uart_puts(const char *s) { while (*s) uart_putc(*s++); }
int uart_getc(void) { while (!(UART0[STATE] & 2)) {} return (int)(UART0[DATA] & 0xff); }
/* read one '\n'-terminated line (without the newline); returns its length */
size_t uart_getline(char *buf, size_t cap) {
    size_t n = 0;
    for (;;) {
        int c = uart_getc();
        if (c == '\n') break;
        if (c != '\r' && n + 1 < cap) buf[n++] = (char)c;
    }
    buf[n] = 0;
    return n;
}
