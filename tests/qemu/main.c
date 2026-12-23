/* Test firmware: triggers one real fault per build (-DCASE=n) in QEMU. */
#include <stdint.h>
#define R(a) (*(volatile uint32_t *)(a))
#ifndef UART
#define UART 0x40004000u
#endif
extern uint32_t _estack; void HardFault_Handler(void); int main(void);
void fault_putc(char c){ while (R(UART+4)&1){} R(UART)=c; if(c=='\n'){static int n; (void)n;} }
void Reset_Handler(void){ R(UART+16)=16; R(UART+8)=1; main(); for(;;){} }
__attribute__((section(".vec"),used)) void *const vec[16]={&_estack,Reset_Handler,HardFault_Handler,HardFault_Handler,HardFault_Handler,HardFault_Handler,HardFault_Handler,HardFault_Handler,0,0,0,HardFault_Handler,HardFault_Handler,0,HardFault_Handler,HardFault_Handler};
volatile int zero=0;
__attribute__((noinline)) int trigger(void){
#if CASE==1  /* divide by zero */
 R(0xE000ED14)|=1u<<4; return 10/zero;
#elif CASE==2 /* undefined instruction */
 __asm volatile("udf #0"); return 0;
#elif CASE==3 /* call through NULL-ish pointer without Thumb bit */
 void (*volatile f)(void)=(void(*)(void))0x20000100; f(); return 1;
#elif CASE==4 /* read from an unmapped address */
 return *(volatile int*)0x5F000000;
#elif CASE==5 /* unaligned with trap */
 R(0xE000ED14)|=1u<<3; return *(volatile int*)0x20000101;
#elif CASE==6 /* FPU use while disabled */
 __asm volatile(".fpu fpv4-sp-d16\n vmov.f32 s0,#1.0"); return 0;
#elif CASE==7 /* MPU: read-only region write */
 R(0xE000ED98)=0; R(0xE000ED9C)=0x20001000; R(0xE000EDA0)=(6u<<24)|(9u<<1)|1u; R(0xE000ED94)=5; __asm volatile("dsb\nisb");
 *(volatile int*)0x20001010=1; return 0;
#elif CASE==8 /* jump to execute-never */
 void (*volatile f)(void)=(void(*)(void))0x40000001; f(); return 1;
#elif CASE==9 /* stack limit overflow (v8-M) */
 __asm volatile("mov r0,sp\n sub r0,#64\n msr msplim,r0\n sub sp,#128\n push {r0-r3}"); return 0;
#elif CASE==10 /* divide by zero, UsageFault enabled so no escalation, on PSP */
 R(0xE000ED24)|=7u<<16; R(0xE000ED14)|=1u<<4; __asm volatile("ldr r0,=0x20003000\n msr psp,r0\n mov r0,#2\n msr control,r0\n isb":::"r0"); return 10/zero;
#endif
}
int main(void){ volatile int x=trigger(); return x; }
