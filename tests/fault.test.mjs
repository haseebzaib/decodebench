import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync, readdirSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { CFSR, HFSR, SFSR, ZEPHYR_CODE, decodeFault, parseFault, decodeExcReturn, describeAddress } from '../public/js/fault.js';
const here = new URL('.', import.meta.url);
const first = (t, o) => decodeFault(t, o).causes[0].key;

test('bit positions match Arm CMSIS', () => {
  const src = readFileSync(new URL('ref/cmsis_fault_bits.txt', here), 'utf8');
  const base = { MEMFAULTSR: 0, BUSFAULTSR: 8, USGFAULTSR: 16 };
  const seen = { CFSR: {}, HFSR: {}, SFSR: {} };
  for (const l of src.split('\n')) {
    let m = l.match(/SCB_CFSR_(\w+)_Pos \(SCB_CFSR_(\w+)_Pos \+ (\d+)U/); if (m) seen.CFSR[m[1]] = base[m[2]] + +m[3];
    m = l.match(/SCB_HFSR_(\w+)_Pos (\d+)U/); if (m) seen.HFSR[m[1]] = +m[2];
    m = l.match(/SAU_SFSR_(\w+)_Pos (\d+)U/); if (m) seen.SFSR[m[1]] = +m[2];
  }
  const ours = t => Object.fromEntries(t.map(b => [b.name, b.bit]));
  assert.deepEqual(ours(CFSR), Object.fromEntries(Object.entries(seen.CFSR).sort((a, b) => a[1] - b[1])));
  assert.deepEqual(ours(HFSR), Object.fromEntries(Object.entries(seen.HFSR).sort((a, b) => a[1] - b[1])));
  assert.deepEqual(ours(SFSR), Object.fromEntries(Object.entries(seen.SFSR).sort((a, b) => a[1] - b[1])));
});

const expected = { 1: 'DIVBYZERO', 2: 'UNDEFINSTR', 3: 'INVSTATE', 4: 'PRECISERR', 5: 'UNALIGNED', 6: 'NOCP', 7: 'DACCVIOL', 8: 'IACCVIOL', 9: 'STKOF', 10: 'DIVBYZERO' };
const runs = { 'cortex-m3': [1, 2, 3, 4, 5, 7, 8, 10], 'cortex-m4': [1, 4, 6], 'cortex-m33': [1, 2, 3, 9] };
for (const [cpu, cases] of Object.entries(runs)) for (const n of cases) test(`real fault on emulated ${cpu}: ${expected[n]}`, () => {
  const r = decodeFault(readFileSync(new URL(`logs/${cpu}-${n}.txt`, here), 'utf8'));
  assert.equal(r.causes.length, 1); assert.equal(r.causes[0].key, expected[n]);
  if (n === 9) assert.equal(r.lookups.length, 0);
  const elf = new URL(`qemu/build/${cpu}-${n}.elf`, here).pathname;
  if (existsSync(elf)) for (const l of r.lookups) {
    if (l.addr >= 0x20000000) continue; // jumped into RAM on purpose
    const fn = execFileSync('arm-none-eabi-addr2line', ['-f', '-e', elf, l.addr.toString(16)], { encoding: 'utf8' }).split('\n')[0];
    assert.ok(l.what.startsWith('where') ? fn === 'trigger' : /trigger|main/.test(fn), `${l.what}: ${fn}`);
  }
});

const zephyr = `[00:00:00.263,000] <err> os: ***** MPU FAULT *****
[00:00:00.263,000] <err> os:   Data Access Violation
[00:00:00.263,000] <err> os:   MMFAR Address: 0x14
[00:00:00.263,000] <err> os: r0/a1:  0x00000000  r1/a2:  0x00000001  r2/a3:  0x20000a30
[00:00:00.263,000] <err> os: r3/a4:  0x00000003 r12/ip:  0x00000000 r14/lr:  0x000032f5
[00:00:00.263,000] <err> os:  xpsr:  0x61000000
[00:00:00.263,000] <err> os: Faulting instruction address (r15/pc): 0x000004ec
[00:00:00.263,000] <err> os: >>> ZEPHYR FATAL ERROR 19: Unknown error on CPU 0
[00:00:00.263,000] <err> os: Current thread: 0x20000560 (sensor)`;
test('Zephyr text log', () => {
  const r = decodeFault(zephyr);
  assert.equal(r.cfsr, 0x82); assert.equal(r.causes[0].key, 'DACCVIOL');
  assert.match(r.causes[0].why, /offset 20/); assert.equal(r.regs.PC, 0x4ec); assert.equal(r.regs.R12, 0); assert.equal(r.regs.LR, 0x32f5);
  assert.deepEqual(r.context[0], ['Zephyr thread', 'sensor']);
});
test('every Zephyr message in fault.c maps to its bit', () => {
  const t = (sec, line) => parseFault(`***** ${sec} FAULT *****\n  ${line}\n`).regs.CFSR;
  const bit = n => (1 << CFSR.find(b => b.name === n).bit) >>> 0;
  for (const [s, l, b] of [['MPU', 'Stacking error (context area might be not valid)', 'MSTKERR'], ['MPU', 'Unstacking error', 'MUNSTKERR'], ['MPU', 'Data Access Violation', 'DACCVIOL'], ['MPU', 'Instruction Access Violation', 'IACCVIOL'], ['MPU', 'Floating-point lazy state preservation error', 'MLSPERR'],
    ['BUS', 'Stacking error', 'STKERR'], ['BUS', 'Unstacking error', 'UNSTKERR'], ['BUS', 'Precise data bus error', 'PRECISERR'], ['BUS', 'Imprecise data bus error', 'IMPRECISERR'], ['BUS', 'Instruction bus error', 'IBUSERR'], ['BUS', 'Floating-point lazy state preservation error', 'LSPERR'],
    ['USAGE', 'Division by zero', 'DIVBYZERO'], ['USAGE', 'Unaligned memory access', 'UNALIGNED'], ['USAGE', 'Stack overflow (context area not valid)', 'STKOF'], ['USAGE', 'No coprocessor instructions', 'NOCP'], ['USAGE', 'Illegal load of EXC_RETURN into PC', 'INVPC'], ['USAGE', 'Illegal use of the EPSR', 'INVSTATE'], ['USAGE', 'Attempt to execute undefined instruction', 'UNDEFINSTR']])
    assert.equal(t(s, l), bit(b), `${s}: ${l}`);
});
test('Zephyr short form', () => { assert.equal(first('Fault! EXC #3\nMMFSR: 0x0, BFSR: 0x82, UFSR: 0x0'), 'PRECISERR'); });
test('Zephyr panic is not called a CPU fault', () => { assert.equal(first('r0/a1:  0x00000004\n>>> ZEPHYR FATAL ERROR 4: Kernel panic on CPU 0'), 'PANIC'); });
test('other formats', () => {
  assert.equal(decodeFault('(gdb) x/4xw 0xe000ed28\n0xe000ed28:\t0x00020000\t0x40000000\t0x00000000\t0xe000ed34').regs.HFSR, 0x40000000);
  assert.equal(first('0x00000400'), 'IMPRECISERR'); assert.equal(first('02000000'), 'DIVBYZERO');
  assert.equal(first('SCB->CFSR = 0x00008200\nSCB->BFAR = 0x50000000'), 'PRECISERR');
  assert.equal(decodeFault('HFSR: 0x40000000\nCFSR: 0x00000400\nMMAR: 0xE000ED34\nBFAR: 0xE000ED38\nLR : 0x0800051B\nPC : 0x080004DC\nPSR: 0x61000000').regs.XPSR, 0x61000000);
  assert.ok(decodeFault('CFSR 0x100\npc             0x8000400           0x8000400 <HardFault_Handler>').info.gdbRegs);
});
test('NULL function pointer', () => { assert.match(decodeFault('CFSR: 0x00020000\nPC: 0x00000000\nLR: 0x08000123\nxPSR: 0x40000000').causes[0].title, /NULL function pointer/); });
test('stale address registers are ignored', () => { const r = decodeFault('CFSR: 0x02000000\nBFAR: 0x12345678'); assert.ok(r.notes.some(n => /ignored/.test(n))); assert.doesNotMatch(r.causes[0].why, /12345678/); });
test('EXC_RETURN', () => {
  assert.match(decodeExcReturn(0xfffffffd).text, /thread.*PSP.*no floating/); assert.match(decodeExcReturn(0xffffffe9).text, /thread.*MSP.*includes/);
  assert.match(decodeExcReturn(0xfffffff1).text, /handler.*MSP/); assert.match(decodeExcReturn(0xffffffbc).text, /Non-secure/); assert.equal(decodeExcReturn(0x08000100).valid, false);
});
test('text in a pointer', () => { assert.match(describeAddress(0x64636261), /"abcd"/); });
test('nothing useful', () => { assert.equal(decodeFault('hello world').ok, false); assert.equal(decodeFault('').ok, false); });

// Logs from real Zephyr builds that were made to crash in QEMU (tests/zephyr)
const Z = { 2: 'PRECISERR', 3: 'DIVBYZERO', 4: 'UNDEFINSTR', 5: 'INVSTATE', 6: 'PANIC', 7: 'OOPS', 8: 'ZSTACK', 9: 'IACCVIOL', 10: 'UNALIGNED' };
for (const f of readdirSync(new URL('logs/zephyr/', here)).sort()) test(`real Zephyr crash ${f}`, () => {
  const text = readFileSync(new URL('logs/zephyr/' + f, here), 'utf8'), n = +f.match(/-(\d+)/)[1], r = decodeFault(text);
  const want = f === 'm33x-8.txt' ? 'STKOF' : Z[n]; assert.equal(r.causes[0].key, want); assert.equal(r.info.thread, 'sensor');
  if (n === 8) assert.equal(r.lookups.length, 0); else assert.ok(r.lookups.length > 0 || n === 5);
  if (n === 2) assert.match(r.causes[0].why, /0x5f000000/);
});
test('Zephyr error numbers match arch.h', () => {
  const names = readFileSync(new URL('ref/zephyr_arm_errors.txt', here), 'utf8').trim().split('\n'); // enum order, from K_ERR_ARCH_START
  const map = { STACKING: ['MSTKERR', 'STKERR'], UNSTACKING: ['MUNSTKERR', 'UNSTKERR'], DATA_ACCESS: ['DACCVIOL'], INSTRUCTION_ACCESS: ['IACCVIOL'], FP_LAZY_STATE_PRESERVATION: ['MLSPERR', 'LSPERR'], PRECISE_DATA_BUS: ['PRECISERR'], IMPRECISE_DATA_BUS: ['IMPRECISERR'], INSTRUCTION_BUS: ['IBUSERR'], DIV_0: ['DIVBYZERO'], UNALIGNED_ACCESS: ['UNALIGNED'], STACK_OVERFLOW: ['STKOF'], NO_COPROCESSOR: ['NOCP'], ILLEGAL_EXC_RETURN: ['INVPC'], ILLEGAL_EPSR: ['INVSTATE'], UNDEFINED_INSTRUCTION: ['UNDEFINSTR'] };
  for (const [code, bit] of Object.entries(ZEPHYR_CODE)) { const n = names[code - 16], [, grp, rest] = n.match(/^(MEM|BUS|USAGE)_(.*)$/); assert.ok(map[rest].includes(bit), `${code} ${n} ${bit}`); const reg = CFSR.find(b => b.name === bit).reg; assert.equal(reg, { MEM: 'MMFSR', BUS: 'BFSR', USAGE: 'UFSR' }[grp]); }
});
test('every single CFSR bit alone gives its own cause', () => { for (const b of CFSR) { const r = decodeFault('CFSR: 0x' + ((1 << b.bit) >>> 0).toString(16)); if (/VALID/.test(b.name)) assert.equal(r.causes[0].key, 'FLAGONLY', b.name); else { assert.equal(r.causes.length, 1); assert.equal(r.causes[0].key, b.name); } } });
test('secure fault text', () => { const r = decodeFault('***** SECURE FAULT *****\n  Address: 0x30001000\n  Attribution unit violation\n'); assert.equal(r.sfsr, 0x48); assert.match(r.causes[0].why, /0x30001000/); });
// Formats that engineers posted in public forums
test('ST forum: SCB-> names, PC in RAM', () => { const r = decodeFault('SCB->HFSR = 0x40000000\nSCB->CFSR = 0x00008200\nSCB->BFAR = 0x20020ae8\nSCB->MMFAR = 0x20020ae8\nMSP = 0x2001fdc0\nPSP = 0x00000000\nR0 = 0x00000000\nLR = 0xfffffff9\nPC = 0x20000adc\nPSR = 0x00000001'); assert.equal(r.causes[0].key, 'PRECISERR'); assert.match(r.causes[0].why, /0x20020ae8/); assert.match(JSON.stringify(r.context), /interrupt handler was running/); });
test('FreeRTOS forum: names with explanations', () => { const r = decodeFault('Link Reg Value (Lockup Addr): 0xFFFFFFED\nHFSR (HardFault Status):          0x00000000\nCFSR (Configurable Fault Status): 0x00000082\nMMFAR (MemManage Fault Addr):     0x00000000\nR2 : 0xDEADBEEF\nStacked PC:  0x900441A2\nStacked PSR: 0x41000000\nStacked LR: 0x900442DD'); assert.equal(r.regs.PC, 0x900441a2); assert.equal(r.regs.LR, 0x900442dd); assert.equal(r.regs.EXC_RETURN, 0xffffffed); assert.match(r.causes[0].why, /NULL/); });
test('Eclipse variables view', () => { const r = decodeFault('lr volatile uint32_t 0x12f89 (Hex)\npc volatile uint32_t 0x0 (Hex)\npsr volatile uint32_t 0x0 (Hex)\nCFSR volatile uint32_t 0x20000 (Hex)\nHFSR volatile uint32_t 0x40000000 (Hex)\nMMFAR volatile uint32_t 0xe000edf8 (Hex)'); assert.match(r.causes[0].title, /NULL function pointer/); assert.equal(r.info.gdbRegs, false); assert.equal(r.lookups[0].addr, 0x12f86); });
test('older Zephyr prefix and minimal log prefix', () => { assert.equal(decodeFault('[00:00:00.014,709] <err> os: bus_fault: ***** BUS FAULT *****\n[00:00:00.021,484] <err> os: bus_fault:   Stacking error\n').causes[0].key, 'STKERR'); assert.equal(decodeFault('E: ***** BUS FAULT *****\nE:   Precise data bus error\nE:   BFAR Address: 0x8e2f4eb6').regs.BFAR, 0x8e2f4eb6); });
test('two causes in one log (Zephyr issue 124919)', () => { assert.deepEqual(decodeFault('***** HARD FAULT *****\n  Fault escalation (see below)\n***** BUS FAULT *****\n  Precise data bus error\n  BFAR Address: 0x3114f8d0\n  Instruction bus error').causes.map(c => c.key), ['PRECISERR', 'IBUSERR']); });
test('other CPU types are refused', () => { for (const t of ["Guru Meditation Error: Core  0 panic'ed (LoadProhibited). Exception was unhandled.\nPC      : 0x400d1234  PS      : 0x00060030\nEXCVADDR: 0x00000000", '<err> os:  mcause: 5, Load access fault\n<err> os:   mtval: 0\n<err> os: >>> ZEPHYR FATAL ERROR 0: CPU exception on CPU 0', 'ESR_ELn: 0x96000046\n>>> ZEPHYR FATAL ERROR 0: CPU exception on CPU 0']) { const r = decodeFault(t); assert.equal(r.ok, false); assert.match(r.message, /another CPU/); } });
test('random input never throws', () => { let x = 3; const rnd = n => (x = (x * 1103515245 + 12345) % 2147483648) % n; const w = ['CFSR', 'HFSR', 'PC', 'LR', ':', '=', '0x', 'ffffffff', '82', '\n', '***** MPU FAULT *****', 'Stacking error', 'SFSR', 'EXC_RETURN', 'ZEPHYR FATAL ERROR 25: x on CPU 0', 'r14/lr', ' ', '0xe000ed28:']; for (let i = 0; i < 20000; i++) assert.doesNotMatch(JSON.stringify(decodeFault(Array.from({ length: rnd(25) }, () => w[rnd(w.length)]).join(' '))), /undefined|NaN/); });
