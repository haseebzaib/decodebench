// Cortex-M fault decoder. No DOM in here, so the tests can import it.
// Bit positions: CMSIS core_cm33.h / core_cm4.h. tests/fault.test.mjs checks them.

export const CFSR = [
  { bit: 0, name: 'IACCVIOL', reg: 'MMFSR', text: 'Instruction fetch from a location the MPU or default memory map does not allow' },
  { bit: 1, name: 'DACCVIOL', reg: 'MMFSR', text: 'Data read or write the MPU does not allow' },
  { bit: 3, name: 'MUNSTKERR', reg: 'MMFSR', text: 'MPU violation while restoring registers on exception return' },
  { bit: 4, name: 'MSTKERR', reg: 'MMFSR', text: 'MPU violation while saving registers on exception entry' },
  { bit: 5, name: 'MLSPERR', reg: 'MMFSR', text: 'MPU violation during lazy saving of floating-point registers' },
  { bit: 7, name: 'MMARVALID', reg: 'MMFSR', text: 'MMFAR holds the address that caused the fault' },
  { bit: 8, name: 'IBUSERR', reg: 'BFSR', text: 'Bus error on an instruction fetch' },
  { bit: 9, name: 'PRECISERR', reg: 'BFSR', text: 'Bus error on a data access; the stacked PC points to the instruction' },
  { bit: 10, name: 'IMPRECISERR', reg: 'BFSR', text: 'Bus error on a data access; the stacked PC is not the instruction that caused it' },
  { bit: 11, name: 'UNSTKERR', reg: 'BFSR', text: 'Bus error while restoring registers on exception return' },
  { bit: 12, name: 'STKERR', reg: 'BFSR', text: 'Bus error while saving registers on exception entry' },
  { bit: 13, name: 'LSPERR', reg: 'BFSR', text: 'Bus error during lazy saving of floating-point registers' },
  { bit: 15, name: 'BFARVALID', reg: 'BFSR', text: 'BFAR holds the address that caused the fault' },
  { bit: 16, name: 'UNDEFINSTR', reg: 'UFSR', text: 'The CPU tried to run an undefined instruction' },
  { bit: 17, name: 'INVSTATE', reg: 'UFSR', text: 'The CPU tried to run code with the Thumb bit clear' },
  { bit: 18, name: 'INVPC', reg: 'UFSR', text: 'Exception return with an invalid EXC_RETURN value' },
  { bit: 19, name: 'NOCP', reg: 'UFSR', text: 'Coprocessor or FPU instruction while that unit is disabled or absent' },
  { bit: 20, name: 'STKOF', reg: 'UFSR', text: 'Stack pointer went below its limit register (Armv8-M only)' },
  { bit: 24, name: 'UNALIGNED', reg: 'UFSR', text: 'Unaligned memory access' },
  { bit: 25, name: 'DIVBYZERO', reg: 'UFSR', text: 'SDIV or UDIV with a divisor of zero' },
];
export const HFSR = [
  { bit: 1, name: 'VECTTBL', text: 'Bus error while reading the vector table' },
  { bit: 30, name: 'FORCED', text: 'Another fault was escalated to HardFault' },
  { bit: 31, name: 'DEBUGEVT', text: 'Debug event (usually BKPT) with no debugger attached' },
];
export const SFSR = [
  { bit: 0, name: 'INVEP', text: 'Non-secure code entered Secure code at an address without an SG instruction' },
  { bit: 1, name: 'INVIS', text: 'Integrity signature missing in the Secure stack frame' },
  { bit: 2, name: 'INVER', text: 'Invalid exception return between security states' },
  { bit: 3, name: 'AUVIOL', text: 'Non-secure access to a Secure address' },
  { bit: 4, name: 'INVTRAN', text: 'Branch from Secure to Non-secure that was not marked as such' },
  { bit: 5, name: 'LSPERR', text: 'Security violation during lazy floating-point save' },
  { bit: 6, name: 'SFARVALID', text: 'SFAR holds the address that caused the fault' },
  { bit: 7, name: 'LSERR', text: 'Error during lazy floating-point state activation or deactivation' },
];

const C = Object.fromEntries(CFSR.map(b => [b.name, (1 << b.bit) >>> 0]));
const H = Object.fromEntries(HFSR.map(b => [b.name, (1 << b.bit) >>> 0]));
const S = Object.fromEntries(SFSR.map(b => [b.name, (1 << b.bit) >>> 0]));

export const hex = v => '0x' + (v >>> 0).toString(16).padStart(8, '0');
export const bitsOf = (value, table) => table.filter(b => (value >>> b.bit) & 1);

const SCS = { 0xe000ed28: 'CFSR', 0xe000ed2c: 'HFSR', 0xe000ed30: 'DFSR', 0xe000ed34: 'MMFAR',
  0xe000ed38: 'BFAR', 0xe000ed3c: 'AFSR', 0xe000ede4: 'SFSR', 0xe000ede8: 'SFAR' };
const ALIAS = { MMAR: 'MMFAR', PSR: 'XPSR', IP: 'R12', R13: 'SP', R14: 'LR', R15: 'PC', EXCRETURN: 'EXC_RETURN' };

// Zephyr prints words instead of CFSR when CONFIG_EXTRA_EXCEPTION_INFO is off.
const ZEPHYR = {
  mpu: [[/^\s*Stacking error/i, 'MSTKERR'], [/^\s*Unstacking error/i, 'MUNSTKERR'], [/Data Access Violation/i, 'DACCVIOL'],
    [/Instruction Access Violation/i, 'IACCVIOL'], [/Floating-point lazy state/i, 'MLSPERR']],
  bus: [[/^\s*Stacking error/i, 'STKERR'], [/^\s*Unstacking error/i, 'UNSTKERR'], [/Precise data bus error/i, 'PRECISERR'],
    [/Imprecise data bus error/i, 'IMPRECISERR'], [/Instruction bus error/i, 'IBUSERR'], [/Floating-point lazy state/i, 'LSPERR']],
  usage: [[/Division by zero/i, 'DIVBYZERO'], [/Unaligned memory access/i, 'UNALIGNED'], [/Stack overflow/i, 'STKOF'],
    [/No coprocessor instructions/i, 'NOCP'], [/Illegal load of EXC_RETURN/i, 'INVPC'], [/Illegal use of the EPSR/i, 'INVSTATE'],
    [/undefined instruction/i, 'UNDEFINSTR']],
};
const ZEPHYR_SECURE = [[/Invalid entry point/i, 'INVEP'], [/Invalid integrity signature/i, 'INVIS'], [/Invalid exception return/i, 'INVER'],
  [/Attribution unit violation/i, 'AUVIOL'], [/Invalid transition/i, 'INVTRAN'], [/Lazy state preservation/i, 'LSPERR'], [/Lazy state error/i, 'LSERR']];
// Zephyr clears CFSR before it prints the short log, so use its own error number.
// Order: include/zephyr/arch/arm/arch.h, starting at K_ERR_ARCH_START (16).
export const ZEPHYR_CODE = { 17: 'MSTKERR', 18: 'MUNSTKERR', 19: 'DACCVIOL', 20: 'IACCVIOL', 21: 'MLSPERR', 23: 'STKERR', 24: 'UNSTKERR', 25: 'PRECISERR',
  26: 'IMPRECISERR', 27: 'IBUSERR', 28: 'LSPERR', 30: 'DIVBYZERO', 31: 'UNALIGNED', 32: 'STKOF', 33: 'NOCP', 34: 'INVPC', 35: 'INVSTATE', 36: 'UNDEFINSTR' };
const OTHER_CPU = /Guru Meditation|\bEXCVADDR\b|\bEXCCAUSE\b|\bmcause\b|\bmtval\b|\bMEPC\b|\bESR_EL|\bELR_EL|\bprefetch abort\b|\bdata abort\b/i;

export function parseFault(input) {
  const text = input.replace(/\x1b\[[0-9;]*[A-Za-z]/g, '').replace(/\[[01](?:;\d+)?m/g, '');
  const regs = {};
  const info = { source: null, reports: 0, gdbRegs: false, fromText: false };
  const set = (name, v) => { if (!(name in regs)) regs[name] = v >>> 0; };
  let m;

  const lone = text.trim().match(/^(?:0x)?([0-9a-f]{1,8})$/i);
  if (lone && (/^\s*0x/i.test(text) || lone[1].length === 8)) {
    set('CFSR', parseInt(lone[1], 16));
    info.source = 'single value, read as CFSR';
    return { regs, info };
  }

  // GDB memory dump: "0xe000ed28:  0x00020000  0x40000000"
  const dump = /\b(0xe000ed[0-9a-f]{2})\b[^:\n]*:((?:\s+0x[0-9a-f]+)+)/gi;
  while ((m = dump.exec(text))) {
    let addr = parseInt(m[1], 16);
    const words = m[2].trim().split(/\s+/);
    if (words.some(w => w.length > 10)) continue;
    for (const w of words) { if (SCS[addr]) set(SCS[addr], parseInt(w, 16)); addr += 4; }
  }

  const pair = /(?<![\w.])(?:SCB(?:->|\.|_))?(CFSR|HFSR|DFSR|AFSR|MMFAR|MMAR|BFAR|SFSR|SFAR|MMFSR|BFSR|UFSR|EXC_?RETURN|xPSR|PSR|MSP|PSP|SP|LR|PC|IP|R1[0-5]|R[0-9])(?![\w])(?:\/(?:lr|pc|ip|sp|[av][1-8]))?(?:\s*\([^)\n]*\))?\)?(?:\s+Address)?(\s*[:=]\s*|\s+)(?:\((?:unsigned|uint32_t)[^)]*\)\s*)?((?:const\s+)?(?:volatile\s+)?uint32_t\s+)?(0x[0-9a-f]{1,8}|[0-9a-f]{8})\b/gi;
  while ((m = pair.exec(text))) {
    let name = m[1].toUpperCase().replace('EXCRETURN', 'EXC_RETURN');
    name = ALIAS[name] || name;
    if (!/[:=]/.test(m[2])) {
      if (!/^0x/i.test(m[4])) continue;
      if (!m[3] && /^(R\d+|SP|LR|PC|XPSR)$/.test(name)) info.gdbRegs = true;
    }
    set(name, parseInt(m[4], 16));
  }
  if ((m = text.match(/Link Reg[^:\n]*:\s*(0xff[0-9a-f]{6})\b/i))) set('EXC_RETURN', parseInt(m[1], 16));
  if ((m = text.match(/Faulting instruction address[^:=\n]*[:=]\s*(0x[0-9a-f]+)/i))) regs.PC = parseInt(m[1], 16) >>> 0;

  // Separate byte/halfword status registers
  if (!('CFSR' in regs) && ('MMFSR' in regs || 'BFSR' in regs || 'UFSR' in regs)) {
    regs.CFSR = (((regs.UFSR || 0) << 16) | ((regs.BFSR || 0) << 8) | (regs.MMFSR || 0)) >>> 0;
  }

  // Zephyr text
  let section = null, cf = 0, hf = 0, sf = 0, sawText = false;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/^.*?<\w+>\s*[\w.]+:\s?/, '').replace(/^[EWID]: /, '').replace(/^\w+: (?= |\*)/, '');
    if (/\*{5}\s*HARD FAULT/i.test(line)) { section = 'hard'; sawText = true; }
    else if (/\*{5}\s*MPU FAULT/i.test(line)) { section = 'mpu'; sawText = true; }
    else if (/\*{5}\s*BUS FAULT/i.test(line)) { section = 'bus'; sawText = true; }
    else if (/\*{5}\s*USAGE FAULT/i.test(line)) { section = 'usage'; sawText = true; }
    else if (/\*{5}\s*SECURE FAULT/i.test(line)) { section = 'secure'; sawText = true; }
    else if (/\*{5}/.test(line)) section = null;
    else if (section === 'hard') {
      if (/Fault escalation/i.test(line)) hf |= H.FORCED;
      if (/vector table read/i.test(line)) hf |= H.VECTTBL;
      if (/Debug event/i.test(line)) hf |= H.DEBUGEVT;
    } else if (section === 'secure') {
      for (const [re, bit] of ZEPHYR_SECURE) if (re.test(line)) sf |= S[bit];
      const a = line.match(/^\s*Address:\s*(0x[0-9a-f]+)/i); if (a) { sf |= S.SFARVALID; set('SFAR', parseInt(a[1], 16)); }
    } else if (section) {
      for (const [re, bit] of ZEPHYR[section]) if (re.test(line)) cf |= C[bit];
      if (section === 'mpu' && /MMFAR Address:\s*0x/i.test(line)) cf |= C.MMARVALID;
      if (section === 'bus' && /BFAR Address:\s*0x/i.test(line)) cf |= C.BFARVALID;
    }
    if (/ZEPHYR FATAL ERROR/i.test(line)) { if (sawText) section = null; }
    if ((sawText && /ZEPHYR FATAL ERROR/i.test(line))) break; // first report only
  }
  // "Imprecise data bus error" also contains "precise data bus error"
  if ((cf & C.IMPRECISERR) && !/(^|[^m])Precise data bus error/m.test(text)) cf &= ~C.PRECISERR;
  if (sawText) {
    if (!('CFSR' in regs) && cf) { regs.CFSR = cf >>> 0; info.fromText = true; }
    if (!('HFSR' in regs) && hf) regs.HFSR = hf >>> 0;
    if (!('SFSR' in regs) && sf) regs.SFSR = sf >>> 0;
  }
  if ((m = text.match(/ZEPHYR FATAL ERROR (\d+): (.*?) on CPU/i))) {
    info.zephyr = { code: +m[1], reason: m[2] };
    const bit = ZEPHYR_CODE[m[1]];
    if (bit && !regs.CFSR && !regs.SFSR && /r14\/lr/i.test(text)) {
      regs.CFSR = (C[bit] | (/MMFAR Address:\s*0x/i.test(text) ? C.MMARVALID : 0) | (/BFAR Address:\s*0x/i.test(text) ? C.BFARVALID : 0)) >>> 0;
      info.fromCode = true;
    }
  }
  if ((m = text.match(/Current thread:\s*(0x[0-9a-f]+)\s*\(([^)]*)\)/i))) info.thread = m[2];

  info.reports = Math.max((text.match(/\bCFSR\b\s*[:=]/gi) || []).length, (text.match(/ZEPHYR FATAL ERROR/gi) || []).length);
  info.source = sawText || info.zephyr ? 'Zephyr log' : 'register values';
  return { regs, info };
}

const REGIONS = [
  [0x00000000, 'code (flash)'], [0x20000000, 'SRAM'], [0x40000000, 'peripherals'], [0x60000000, 'external RAM'],
  [0xa0000000, 'external device'], [0xe0000000, 'core peripherals (NVIC, SCB, SysTick)'], [0xe0100000, 'vendor system area'],
];
export function region(addr) {
  let r = REGIONS[0][1];
  for (const [start, name] of REGIONS) if (addr >= start) r = name;
  return r;
}

const EXC = { 1: 'Reset', 2: 'NMI', 3: 'HardFault', 4: 'MemManage', 5: 'BusFault', 6: 'UsageFault', 7: 'SecureFault', 11: 'SVCall', 12: 'DebugMonitor', 14: 'PendSV', 15: 'SysTick' };
export function excName(n) {
  if (n === 0) return 'thread code (not an interrupt)';
  if (n >= 16) return `the interrupt handler for IRQ ${n - 16}`;
  return EXC[n] ? `the ${EXC[n]} handler` : `reserved exception ${n}`;
}

const V7_EXC_RETURN = [0xfffffff1, 0xfffffff9, 0xfffffffd, 0xffffffe1, 0xffffffe9, 0xffffffed];
export function decodeExcReturn(v, arch) {
  if ((v >>> 24) !== 0xff) return { valid: false, text: 'Not an EXC_RETURN value. These start with 0xff.' };
  const thread = !!(v & 8), psp = !!(v & 4), fp = !(v & 16);
  const parts = [`${thread ? 'thread' : 'handler'} code was interrupted`, `registers were saved on ${psp ? 'PSP' : 'MSP'}`,
    fp ? 'the frame includes floating-point registers' : 'the frame has no floating-point registers'];
  if (arch === 'v8' || !V7_EXC_RETURN.includes(v >>> 0)) parts.push(`${v & 64 ? 'Secure' : 'Non-secure'} stack`);
  return { valid: true, thread, psp, fp, text: parts.join('; ') };
}

const FILL = { 0xa5a5a5a5: 'the pattern FreeRTOS fills unused task stacks with', 0xaaaaaaaa: 'the pattern Zephyr fills stacks with when CONFIG_INIT_STACKS is on',
  0xdeadbeef: 'a common marker for unused or freed memory', 0xcccccccc: 'a common fill pattern for unused memory', 0xcdcdcdcd: 'a common fill pattern for unused memory' };
export function describeAddress(a) {
  a >>>= 0;
  if (FILL[a]) return `This is ${FILL[a]}, so the pointer was probably read from uninitialised or overwritten memory.`;
  if (a === 0) return 'Address 0 means a NULL pointer.';
  if (a < 0x400) return `A small address like this is usually a NULL struct pointer: the member at offset ${a} (0x${a.toString(16)}) was accessed.`;
  const bytes = [a & 255, (a >>> 8) & 255, (a >>> 16) & 255, a >>> 24];
  if (bytes.every(b => (b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122))) {
    return `The bytes spell "${String.fromCharCode(...bytes)}" in memory. Text may have overwritten a pointer, so look for a buffer overflow.`;
  }
  return `It lies in the ${region(a)} range of the standard Cortex-M memory map.`;
}

export function decodeFault(input, opts = {}) {
  const { regs, info } = parseFault(input);
  if (OTHER_CPU.test(input) && !/\bCFSR\b/i.test(input)) return { ok: false, regs, info, message: 'This looks like a crash log from another CPU type, such as ESP32, RISC-V or Cortex-A. This tool decodes only Arm Cortex-M faults.' };
  const has = r => r in regs;
  const known = has('CFSR') || has('HFSR') || has('SFSR') || info.zephyr;
  if (!known) return { ok: false, regs, info, message: Object.keys(regs).length
    ? 'Found CPU registers but no CFSR or HFSR. Add those two: they hold the reason for the fault.'
    : 'No fault registers found. Paste a log that contains CFSR, or a Zephyr fatal error.' };

  const cfsr = regs.CFSR || 0, hfsr = regs.HFSR || 0, sfsr = regs.SFSR || 0;
  let arch = opts.arch || 'auto';
  if (arch === 'auto') arch = (cfsr & C.STKOF) || has('SFSR') ? 'v8' : 'unknown';
  const on = n => (cfsr & C[n]) !== 0;
  const causes = [];
  const add = (key, title, why, checks) => causes.push({ key, title, why, checks });

  if (info.zephyr && info.zephyr.code === 2 && !on('STKOF')) add('ZSTACK', 'Stack overflow', `Zephyr found that ${info.thread ? `thread "${info.thread}"` : 'the running thread'} went past the end of its stack.`,
    ['Make the stack of that thread larger.', 'Look for large local arrays, deep recursion and printf-style calls.', 'Turn on CONFIG_THREAD_ANALYZER to see how much each thread uses.']);
  const zstack = causes.length > 0;
  const frameLost = zstack || on('STKOF') || on('MSTKERR') || on('STKERR');
  const pcKnown = has('PC') && !frameLost && !info.gdbRegs;
  const pc = (regs.PC || 0) >>> 0, lr = (regs.LR || 0) >>> 0;
  const mmAddr = on('MMARVALID') && has('MMFAR') ? regs.MMFAR : null;
  const bfAddr = on('BFARVALID') && has('BFAR') ? regs.BFAR : null;

  if (on('STKOF')) add('STKOF', 'Stack overflow',
    'The stack pointer went below its limit register (MSPLIM or PSPLIM). The hardware stopped the code before it could corrupt more memory.',
    ['Make the stack of the running task, or the main stack, larger.', 'Look for large local arrays, deep recursion and printf-style calls.', 'The registers were not saved, so any PC and LR in this log are not from the fault.']);
  if (on('MSTKERR') || on('STKERR')) add(on('MSTKERR') ? 'MSTKERR' : 'STKERR', 'The CPU could not save registers to the stack',
    'An exception started, but writing the registers to the stack failed. The usual reason is a stack overflow. A corrupted stack pointer looks the same.',
    ['Check the stack size of the task or interrupt that was running.', 'Compare SP, MSP or PSP with the stack range in your map file.', 'The saved registers are not reliable, so ignore PC and LR in this log.']);
  if (on('DIVBYZERO')) add('DIVBYZERO', 'Division by zero',
    'An SDIV or UDIV instruction had a divisor of zero. This traps only because DIV_0_TRP is set in SCB->CCR. Without it, the result is silently 0.',
    ['Look up the PC to find the division.', 'Check the divisor before dividing, especially if it comes from a sensor, a config value or a timer count.']);
  if (on('UNALIGNED')) add('UNALIGNED', 'Unaligned memory access',
    'A load or store used an address that is not a multiple of its size. LDM, STM, LDRD and STRD always need alignment. Other loads and stores trap only if UNALIGN_TRP is set in SCB->CCR.',
    ['Look for a byte buffer cast to uint32_t*, float* or a struct pointer.', 'Copy with memcpy() instead of casting.', 'Check packed structs whose members are accessed through a pointer.']);
  if (on('NOCP')) add('NOCP', 'FPU or coprocessor used while disabled',
    'The code ran a floating-point or coprocessor instruction, but that unit is disabled in SCB->CPACR or does not exist on this chip.',
    ['Enable the FPU before the first float: SCB->CPACR |= (0xFu << 20); __DSB(); __ISB();', 'If the chip has no FPU, build with -mfloat-abi=soft.', 'Check that startup code or a bootloader does not run float code earlier.']);
  if (on('INVSTATE')) {
    const nullCall = pcKnown && (pc & ~1) === 0;
    add('INVSTATE', nullCall ? 'Call through a NULL function pointer' : 'Jump to an address without the Thumb bit',
      nullCall ? 'The PC is 0 and the CPU was not in Thumb state. The code called a function pointer that was never set.'
        : 'Cortex-M code addresses must have bit 0 set when used in a jump. The CPU jumped to an even address, which usually means a bad function pointer or a corrupted return address.',
      [nullCall ? 'Look up LR: it points just after the call.' : 'Look up LR first: the caller is often there.', 'Check callback and handler pointers that may not be initialised.', 'If a bootloader jumps to an app, check that it loads the reset vector from the right address.', 'If LR also looks wrong, suspect a stack buffer overflow.']);
  }
  if (on('UNDEFINSTR')) add('UNDEFINSTR', 'Undefined instruction',
    'The CPU fetched something that is not a valid instruction for this core.',
    ['Look at the PC in the disassembly. A UDF instruction there is a deliberate trap, for example from __builtin_trap().', 'If the PC is outside your code, a pointer or return address was corrupted.', 'Check that -mcpu matches the chip.', 'Check that flash was programmed completely.']);
  if (on('INVPC')) add('INVPC', 'Invalid exception return',
    'An interrupt handler tried to return with a bad EXC_RETURN value. The saved LR was probably overwritten.',
    ['Check for a buffer overflow in the interrupt handler that was running.', 'Check hand-written assembly and context-switch code.', 'Check that the interrupt stack is large enough.']);
  if (on('DACCVIOL')) add('DACCVIOL', 'Memory access blocked by the MPU',
    (mmAddr !== null ? `The code read or wrote ${hex(mmAddr)}. ${describeAddress(mmAddr)}` : 'The code read or wrote memory that the MPU does not allow it to use. MMFAR is not valid, so the address is unknown.'),
    ['Look up the PC to find the access.', 'Check for a NULL or stale pointer.', 'In an RTOS with stack guards, this can also be a stack overflow into the guard region.', 'Check whether the task has permission for that region.']);
  if (on('IACCVIOL')) add('IACCVIOL', 'Jump into memory that cannot run code',
    'The CPU tried to run code from a region marked execute-never. Peripheral and system addresses are always execute-never, even with the MPU off.' + (pcKnown ? ` The PC is ${hex(pc)}. ${describeAddress(pc)}` : ''),
    ['Look up LR: the bad call is often just before it.', 'Check function pointers and return addresses for corruption.', 'If you run code from RAM on purpose, check the MPU region attributes.']);
  if (on('PRECISERR')) add('PRECISERR', 'Access to an invalid address',
    (bfAddr !== null ? `The code read or wrote ${hex(bfAddr)} and the bus returned an error. ${describeAddress(bfAddr)}` : 'A read or write returned a bus error. BFAR is not valid, so the address is unknown.'),
    ['Look up the PC: it points to the instruction that failed.', 'If the address is a peripheral, check that its clock and power are on. Some chips return a bus error when they are off.', 'If the address is not in the datasheet memory map, the pointer is corrupted.']);
  if (on('IMPRECISERR')) add('IMPRECISERR', 'Bus error from an earlier write',
    'A buffered write failed after the CPU had already moved on. The PC is close to the cause, but it is not the exact instruction.',
    ['On Cortex-M3 and M4, set SCnSCB->ACTLR |= SCnSCB_ACTLR_DISDEFWBUF_Msk while debugging. The fault then becomes precise.', 'Otherwise, look at the writes shortly before the PC.', 'Check writes to peripherals whose clock is off, and writes through bad pointers.']);
  if (on('IBUSERR')) add('IBUSERR', 'Bus error while fetching code',
    'The CPU tried to run code from an address that does not respond.' + (pcKnown ? ` The PC is ${hex(pc)}. ${describeAddress(pc)}` : ''),
    ['Check for a corrupted function pointer or return address.', 'Look up LR to find the caller.', 'If code runs from external flash, check that the interface is still set up.']);
  if (on('MUNSTKERR') || on('UNSTKERR')) add(on('MUNSTKERR') ? 'MUNSTKERR' : 'UNSTKERR', 'The CPU could not restore registers from the stack',
    'Returning from an exception failed while reading the stack. The stack pointer was probably changed or corrupted during the handler.',
    ['Check context-switch code and anything that writes PSP or MSP.', 'Check that the task stack still exists and is in range.']);
  if (on('MLSPERR') || on('LSPERR')) add(on('MLSPERR') ? 'MLSPERR' : 'LSPERR', 'Saving the floating-point registers failed',
    'The CPU delays saving FPU registers until they are needed. When it did, the reserved stack space was not writable.',
    ['Check the stack size of tasks that use float. They need extra space for the FPU registers.', 'Check that the RTOS port handles the FPU context.']);

  if (hfsr & H.VECTTBL) add('VECTTBL', 'Vector table could not be read',
    'An exception occurred, but reading its handler address from the vector table failed.',
    ['Check SCB->VTOR. After a bootloader jump it must point to the application vector table.', 'Check that VTOR is aligned as your core requires.']);
  if (hfsr & H.DEBUGEVT) add('DEBUGEVT', 'Breakpoint without a debugger',
    'The code reached a BKPT instruction while no debugger was connected.',
    ['Look for an assert that uses __BKPT().', 'Semihosting printf also uses BKPT. Remove it from builds that run without a debugger.']);
  for (const b of bitsOf(sfsr, SFSR)) if (b.name !== 'SFARVALID') add('SFSR.' + b.name, 'TrustZone violation: ' + b.name,
    b.text + '.' + ((sfsr & S.SFARVALID) && has('SFAR') ? ` The address was ${hex(regs.SFAR)}.` : ''),
    ['Check the SAU and IDAU setup for that address.', 'Check that Secure functions called from Non-secure code are entry functions (cmse_nonsecure_entry).']);

  if (!causes.length) {
    const z = info.zephyr;
    if (z && z.code === 3) add('OOPS', 'The software stopped itself (k_oops)', 'This is not a CPU fault. Kernel or application code called k_oops().', ['Read the lines just before this one. An assert usually prints its file and line there.', 'Look up the PC and LR.']);
    else if (z && z.code === 4) add('PANIC', 'The software stopped itself (k_panic)', 'This is not a CPU fault. Kernel or application code called k_panic(), often through a failed assert.', ['Read the lines just before this one. An assert usually prints its file and line there.', 'Look up the PC and LR.']);
    else if (z && z.code === 1) add('SPURIOUS', 'Interrupt with no handler', 'An interrupt fired that nothing had registered for.', ['Check IRQ_CONNECT() for the IRQ number in the log.', 'Check that a peripheral interrupt is not enabled too early.']);
    else if (hfsr & H.FORCED) add('FORCEDONLY', 'Escalated fault with no reason recorded', 'HFSR says another exception was escalated, but CFSR is 0 or missing from the log.', has('CFSR') ? ['An SVC call from a handler of the same or higher priority, or with interrupts masked, can cause this.', 'Check that nothing clears CFSR before it is printed.', 'On a chip with TrustZone, read SFSR too.'] : ['Add CFSR to your log. It holds the actual reason.']);
    else if (z) add('ZOTHER', `Zephyr fatal error ${z.code}`, `Zephyr reported "${z.reason}". The log has no fault details to decode.`, ['Turn on CONFIG_EXCEPTION_DEBUG to print them.', 'Look up the PC and LR.']);
    else add('NONE', 'No fault is recorded', 'All fault bits are 0.', ['Something may have cleared the registers before they were printed.', 'If the core is a Cortex-M0, M0+ or M23, these registers do not exist and read as 0.', 'You may be in a default handler for an ordinary interrupt. Check IPSR.']);
  }

  const notes = [];
  if (zstack && causes.length > 1) notes.push('The other entries are how the CPU noticed the overflow. Fix the stack first.');
  else if (causes.length > 1 && has('CFSR')) notes.push('More than one reason is set. CFSR bits stay set until software clears them, so one may be left over from an earlier fault.');
  if (hfsr & H.FORCED) notes.push('It arrived as a HardFault because the specific fault handler was off, or could not run at that priority. That is normal and not a second problem.');
  if (info.reports > 1) notes.push(`This log has ${info.reports} reports. Only the first is decoded, because later ones are often a result of it.`);
  if (info.gdbRegs) notes.push('The CPU registers look like GDB output. If you stopped inside the fault handler, PC and LR belong to the handler. Read the saved ones from the stack frame instead.');
  if (frameLost && (has('PC') || has('LR'))) notes.push('PC and LR are not used here, because the CPU could not save them correctly.');
  if (on('IACCVIOL') && !on('DACCVIOL') && has('MMFAR') && !on('MMARVALID')) notes.push('MMFAR is not valid for this fault, so its value is ignored.');
  else if (has('BFAR') && !on('BFARVALID') && regs.BFAR !== 0) notes.push('BFARVALID is 0, so the BFAR value is left over and is ignored.');
  else if (has('MMFAR') && !on('MMARVALID') && regs.MMFAR !== 0) notes.push('MMARVALID is 0, so the MMFAR value is left over and is ignored.');
  if (arch === 'v7' && on('STKOF')) notes.push('STKOF exists only on Armv8-M. Check the core selection, or the CFSR value.');

  const context = [];
  if (info.thread) context.push(['Zephyr thread', info.thread]);
  if (has('XPSR') && !frameLost && !info.gdbRegs) context.push(['Running code', excName(regs.XPSR & 0x1ff)]);
  if (has('EXC_RETURN')) context.push(['EXC_RETURN', `${hex(regs.EXC_RETURN)}: ${decodeExcReturn(regs.EXC_RETURN, arch).text}`]);
  if (pcKnown) context.push(['PC', `${hex(pc)}, ${region(pc)}`]);
  if (has('LR') && !frameLost && !info.gdbRegs) context.push(['LR', (lr >>> 24) === 0xff ? `${hex(lr)}: an EXC_RETURN value, so an interrupt handler was running` : `${hex(lr)}, ${region(lr)}`]);

  // LR is the return address, so step back into the call itself.
  const lookups = [];
  const isCode = a => a > 1 && a < 0xe0000000;
  if (pcKnown && isCode(pc)) lookups.push({ what: on('IMPRECISERR') ? 'near the fault' : 'where it faulted', addr: (pc & ~1) >>> 0 });
  if (has('LR') && !frameLost && !info.gdbRegs && isCode(lr) && (lr & 1)) lookups.push({ what: 'the last call that set LR', addr: ((lr & ~1) - 2) >>> 0 });

  return { ok: true, regs, info, arch, causes, notes, context, lookups, cfsr: has('CFSR') ? cfsr : null, hfsr: has('HFSR') ? hfsr : null, sfsr: has('SFSR') ? sfsr : null };
}
