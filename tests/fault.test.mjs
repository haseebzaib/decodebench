import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { CFSR, HFSR, SFSR, decodeFault, parseFault, decodeExcReturn, describeAddress } from '../public/js/fault.js';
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
