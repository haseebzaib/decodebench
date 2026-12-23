/*
 * fault_report.c - print a Cortex-M fault report that can be decoded later.
 *
 * Works on Armv7-M and Armv8-M Mainline: Cortex-M3, M4, M7, M33, M55.
 * Cortex-M0/M0+/M23 have no CFSR or HFSR, so this file does not support them.
 *
 * 1. Add this file to your project.
 * 2. Implement fault_putc() with a blocking, polled UART write. Do not use
 *    interrupts, DMA, or an RTOS call in it.
 * 3. Remove any existing HardFault_Handler from your project.
 *
 * SPDX-License-Identifier: MIT
 */
#include <stdint.h>

extern void fault_putc(char c);

#define REG32(addr) (*(volatile uint32_t *)(addr))
#define SCB_CFSR    REG32(0xE000ED28u)
#define SCB_HFSR    REG32(0xE000ED2Cu)
#define SCB_MMFAR   REG32(0xE000ED34u)
#define SCB_BFAR    REG32(0xE000ED38u)

/* MSTKERR, STKERR, STKOF: the CPU could not save the registers. */
#define FRAME_NOT_SAVED ((1u << 4) | (1u << 12) | (1u << 20))

static void put_reg(const char *name, uint32_t value)
{
    static const char digits[] = "0123456789abcdef";

    while (*name) {
        fault_putc(*name++);
    }
    fault_putc(':');
    fault_putc(' ');
    fault_putc('0');
    fault_putc('x');
    for (int shift = 28; shift >= 0; shift -= 4) {
        fault_putc(digits[(value >> shift) & 0xFu]);
    }
    fault_putc('\r');
    fault_putc('\n');
}

__attribute__((used)) void fault_report(const uint32_t *frame, uint32_t exc_return)
{
    /* Read the address registers before anything else can fault. */
    const uint32_t mmfar = SCB_MMFAR;
    const uint32_t bfar = SCB_BFAR;
    const uint32_t cfsr = SCB_CFSR;

    put_reg("CFSR", cfsr);
    put_reg("HFSR", SCB_HFSR);
    put_reg("MMFAR", mmfar);
    put_reg("BFAR", bfar);
    put_reg("EXC_RETURN", exc_return);
    put_reg("SP", (uint32_t)(uintptr_t)frame);

    if ((cfsr & FRAME_NOT_SAVED) == 0u) {
        put_reg("R0", frame[0]);
        put_reg("R1", frame[1]);
        put_reg("R2", frame[2]);
        put_reg("R3", frame[3]);
        put_reg("R12", frame[4]);
        put_reg("LR", frame[5]);
        put_reg("PC", frame[6]);
        put_reg("xPSR", frame[7]);
    }

    for (;;) {
        /* Stay here for the debugger, or call NVIC_SystemReset(). */
    }
}

__attribute__((naked)) void HardFault_Handler(void)
{
    __asm volatile(
#if defined(__ARM_ARCH_8M_MAIN__) || defined(__ARM_ARCH_8_1M_MAIN__)
        /* After a stack overflow this handler would hit the limit again and
         * lock up the core. Remove the limit so the report can be printed.
         * It may overwrite RAM below the stack, so do not resume from here. */
        "movs  r0, #0          \n"
        "msr   msplim, r0      \n"
#endif
        "tst   lr, #4          \n" /* EXC_RETURN bit 2: which stack? */
        "ite   eq              \n"
        "mrseq r0, msp         \n"
        "mrsne r0, psp         \n"
        "mov   r1, lr          \n"
        "b     fault_report    \n");
}
