#include <zephyr/kernel.h>
#include <zephyr/arch/cpu.h>
struct dev { int pad[5]; int value; };
static volatile int zero;
__attribute__((noinline)) int trigger(void)
{
#if CASE == 1
	struct dev *volatile d = NULL; d->value = 3; return 0;
#elif CASE == 2
	return *(volatile int *)0x5F000000;
#elif CASE == 3
	SCB->CCR |= SCB_CCR_DIV_0_TRP_Msk; return 10 / zero;
#elif CASE == 4
	__asm__ volatile("udf #1"); return 0;
#elif CASE == 5
	void (*volatile f)(void) = (void (*)(void))0x20000100; f(); return 1;
#elif CASE == 6
	k_panic(); return 0;
#elif CASE == 7
	k_oops(); return 0;
#elif CASE == 8
	volatile char big[64]; big[0] = 1; extern int trigger(void); return trigger() + big[0];
#elif CASE == 9
	void (*volatile f)(void) = (void (*)(void))0x40000001; f(); return 1;
#elif CASE == 10
	SCB->CCR |= SCB_CCR_UNALIGN_TRP_Msk; return *(volatile int *)((char *)&zero + 1);
#endif
}
void worker(void *a, void *b, void *c) { trigger(); }
K_THREAD_DEFINE(sensor, 1024, worker, NULL, NULL, NULL, 5, 0, 100);
int main(void) { return 0; }
