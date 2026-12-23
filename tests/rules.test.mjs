// The rules behind the review findings, checked on many inputs instead of one each.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, writeFileSync, mkdtempSync } from 'node:fs';
import { execFileSync, spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decodeFault, decodeExcReturn, splitReports, CFSR } from '../public/js/fault.js';
import { decodeModem } from '../public/js/modem.js';
import { analyse, parseInput, toPem, toC, cName } from '../public/js/x509.js';
import { detect } from '../public/js/detect.js';
import { quote } from '../public/js/ui.js';
import { FAULT, MODEM, CERT } from '../public/js/samples.js';
const here = new URL('.', import.meta.url), read = f => readFileSync(new URL(f, here), 'utf8');
const logs = [...readdirSync(new URL('logs/', here)).filter(f => f.endsWith('.txt')).map(f => 'logs/' + f), ...readdirSync(new URL('logs/zephyr/', here)).map(f => 'logs/zephyr/' + f)].map(read).concat(FAULT.zephyr);
const hexed = s => '0x' + (s >>> 0).toString(16);
const core = r => ({ causes: r.causes, regs: r.regs, lookups: r.lookups, context: r.context });

test('each real log is one report', () => { for (const l of logs) assert.equal(splitReports(l).length, 1, l); });
test('any two logs pasted together decode as each one alone', () => {
  for (const a of logs) for (const b of logs) {
    const both = a + '\n' + b; assert.equal(decodeFault(both).info.reports, 2);
    assert.deepEqual(core(decodeFault(both)), core(decodeFault(a))); assert.deepEqual(core(decodeFault(both, { report: 1 })), core(decodeFault(b)));
  }
});
test('a debugger dump after a named register is a separate report', () => {
  const r = decodeFault('CFSR=0x02000000\n0xe000ed28:\t0x00008200\t0x40000000\t0x00000000\t0x00000000\t0x40001234'); assert.equal(r.causes[0].key, 'DIVBYZERO'); assert.ok(!('BFAR' in r.regs)); assert.equal(r.info.reports, 2);
});
test('registers printed before CFSR stay with their crash', () => { const t = 'PC: 0x08000100\nCFSR: 0x02000000\nPC: 0x08000200\nCFSR: 0x00010000\n'; assert.equal(decodeFault(t).regs.PC, 0x08000100); assert.equal(decodeFault(t, { report: 1 }).regs.PC, 0x08000200); assert.equal(decodeFault(t, { report: 1 }).causes[0].key, 'UNDEFINSTR'); });
test('two PC values before CFSR: neither is used', () => { const r = decodeFault('PC: 0x08000100\nPC: 0x08000200\nCFSR: 0x02000000'); assert.ok(!('PC' in r.regs)); assert.match(r.notes.join(), /different values/); });
test('the saved LR wins over the handler LR', () => { const r = decodeFault('CFSR: 0x02000000\nLR: 0xfffffff9\nLR: 0x08000123'); assert.equal(r.regs.LR, 0x08000123); assert.equal(r.regs.EXC_RETURN, 0xfffffff9); });
test('values that do not fit are never used', () => {
  for (const [n, v] of [['MMFSR', '0x100'], ['MMFSR', '0x200'], ['BFSR', '0x20000'], ['UFSR', '0x10000'], ['CFSR', '0x102000000'], ['HFSR', '0x140000000']]) { const r = decodeFault(`${n}=${v}`); assert.equal(r.ok, false, n); assert.match(r.message, /has only/); }
  for (const [n, v, k] of [['MMFSR', '0x82', 'DACCVIOL'], ['BFSR', '0x82', 'PRECISERR'], ['UFSR', '0x200', 'DIVBYZERO'], ['UFSR', '0x00000200', 'DIVBYZERO']]) assert.equal(decodeFault(`${n}=${v}`).causes[0].key, k);
  const mixed = decodeFault('UFSR=0x200 BFSR=0x20000 PC=0x108001234'); assert.deepEqual(mixed.causes.map(c => c.key), ['DIVBYZERO']); assert.equal(mixed.lookups.length, 0); assert.equal(mixed.notes.filter(n => /ignored/.test(n)).length, 2);
  assert.equal(decodeFault('CFSR=0x0000000002000000').causes[0].key, 'DIVBYZERO');
});
test('three states of an address register', () => {
  for (const [bits, reg] of [[0x8200, 'BFAR'], [0x82, 'MMFAR']]) { const why = t => decodeFault(t).causes[0].why; assert.match(why(`CFSR=${hexed(bits)}`), new RegExp(`${reg} is not in this log`)); assert.match(why(`CFSR=${hexed(bits & ~0x8080)} ${reg}=0x1234`), /is 0, so the address is not known/); assert.match(why(`CFSR=${hexed(bits)} ${reg}=0x0`), /NULL/); }
});
test('EXC_RETURN: exactly the defined values are accepted', () => {
  const v7 = [0xf1, 0xf9, 0xfd, 0xe1, 0xe9, 0xed].map(x => (0xffffff00 | x) >>> 0); const got = []; for (let i = 0; i < 256; i++) if (decodeExcReturn((0xffffff00 | i) >>> 0, 'v7').valid) got.push((0xffffff00 | i) >>> 0); assert.deepEqual(got.sort(), v7.sort());
  for (const v of [0xffffffbc, 0xfffffffd, 0xffffffb8, 0xffffffed, 0xffffffb0]) assert.ok(decodeExcReturn(v, 'v8').valid, hexed(v)); for (const v of [0xff123456, 0xffffff7d, 0xfffffffe, 0xfffffff5, 0x08000001]) assert.ok(!decodeExcReturn(v, 'v8').valid, hexed(v));
  const c = JSON.stringify(decodeFault('CFSR=0x02000000 EXC_RETURN=0xff123456 LR=0xff123456', { arch: 'v7' }).context); assert.doesNotMatch(c, /PSP|Secure|handler was running/); assert.match(c, /damaged/);
});
test('STKOF depends on the core', () => {
  const t = 'CFSR=0x00100000 PC=0x08001234'; const a = decodeFault(t, { arch: 'v7' }); assert.equal(a.causes[0].key, 'MISMATCH'); assert.equal(a.regs.PC, 0x08001234); assert.equal(a.lookups.length, 1);
  assert.equal(decodeFault(t, { arch: 'v8' }).causes[0].key, 'STKOF'); assert.equal(decodeFault('CFSR=0x02100000 PC=0x08001234', { arch: 'v7' }).causes[0].key, 'DIVBYZERO');
});
test('status values without a cause', () => { const k = t => decodeFault(t).causes[0]; assert.equal(k('CFSR=0x0').key, 'NONE'); assert.equal(k('CFSR=0x8080').key, 'FLAGONLY'); assert.equal(k('CFSR=0x40').key, 'UNKNOWNBITS'); assert.equal(k('HFSR=0x4').key, 'UNKNOWNBITS'); assert.match(k('HFSR=0x0').why, /CFSR is not in the log/); });
test('INVSTATE and the saved Thumb bit', () => { const k = t => decodeFault('CFSR=0x20000 PC=0x0' + t).causes[0]; assert.match(k(' xPSR=0x01000000').why, /do not agree/); assert.match(k(' xPSR=0x40000000').why, /Thumb bit is clear/); assert.doesNotMatch(k('').why, /Thumb/); for (const x of ['', ' xPSR=0x40000000']) assert.match(k(x).title, /^Probably/); });
test('bus errors in any order and any case', () => { const k = t => decodeFault('***** BUS FAULT *****\n' + t).causes.map(c => c.key); const P = 'Precise data bus error', I = 'Imprecise data bus error'; for (const f of [x => x, x => x.toLowerCase(), x => x.toUpperCase()]) { assert.deepEqual(k(f(P + '\n' + I)), ['PRECISERR', 'IMPRECISERR']); assert.deepEqual(k(f(I + '\n' + P)), ['PRECISERR', 'IMPRECISERR']); assert.deepEqual(k(f(I)), ['IMPRECISERR']); assert.deepEqual(k(f(P)), ['PRECISERR']); } });

const titles = t => decodeModem(t).summary.map(s => s.title), facts = t => decodeModem(t).rows.flatMap(r => r.facts).join(' | ');
const before = ['+CEREG: 3,,,,0,11', '+CEREG: 1,"002F","0012BEEF",7,,,"00000101","00100001"', '+CME ERROR: 11', '+CPIN: SIM PIN', '+CEREG: 90', '+CFUN: 4', '+CEDRXP: 4,"0010","0010","0001"', '+CEREG: 2', 'AT+CFUN=4\nOK', ''];
test('the last status always decides, whatever came before', () => {
  for (const a of before) for (const b of before) { const p = a + '\n' + b + '\n';
    assert.match(titles(p + '+CEREG: 5,1')[0], /^Connected/, p); assert.ok(!titles(p + '+CEREG: 5,1').some(t => /Reject|SIM|radio is off/.test(t)), p);
    assert.ok(titles(p + '+CEREG: 90').includes('SIM failure') || /SIM/.test(titles(p + '+CEREG: 90')[0]), p); assert.ok(!titles(p + '+CEREG: 90').some(t => /Connected|PLMN|granted/.test(t)), p);
    for (const off of ['+CFUN: 4', '+CFUN: 0', 'AT+CFUN=4\nOK']) { const t = titles(p + off); assert.ok(t.includes('The radio is off'), p); assert.ok(!t.some(x => /Connected|granted|Rejected|weak/.test(x)), p + off + t); }
    assert.ok(!titles(p + '+CEREG: 0').some(x => /granted|Connected/.test(x)), p);
  }
});
test('recovered, then searching', () => { assert.equal(titles('+CEREG: 3,,,,0,11\n+CEREG: 1\n+CEREG: 2')[0], 'Still searching for a network'); assert.match(decodeModem('+CEREG: 3,,,,0,11\n+CEREG: 1').summary[0].text, /recovered/); });
test('commands count only after OK', () => {
  const ask = 'AT+CPSMS=1,,,"00100001","00000101"\n'; assert.ok(titles(ask + 'OK').includes('PSM requested, grant not shown')); assert.ok(titles(ask).includes('PSM requested, result not shown')); for (const e of ['ERROR', '+CME ERROR: 50']) assert.ok(!titles(ask + e).some(t => /^PSM/.test(t)), e);
  assert.ok(titles('+CEREG: 1\nAT+CFUN=4\nERROR')[0].startsWith('Connected')); assert.match(titles('+CEREG: 1\nAT+CFUN=1,1\nOK')[0], /Not connected now/); assert.match(titles('+CEREG: 1\nAT+COPS=2\nOK')[0], /Not connected now/); assert.match(titles('+CEREG: 1\nAT+COPS=2\n+CME ERROR: 3')[0], /^Connected/);
});
test('SIM state', () => {
  assert.ok(!titles('+CME ERROR: 11\n+CPIN: READY').some(t => /SIM/.test(t))); assert.ok(titles('+CME ERROR: 50\n+CPIN: READY').some(t => /incorrect parameters/.test(t))); assert.match(titles('+CEREG: 1\n+CPIN: nonsense')[0], /^Connected/); assert.equal(decodeModem('+CEREG: 1\n+CPIN: nonsense').unknown, 1);
  assert.match(titles('+CEREG: 1\n+CME ERROR: 10')[0], /SIM not inserted/); assert.match(titles('+CEREG: 1\n+CPIN: SIM PIN2')[0], /^Connected/); assert.match(titles('+CME ERROR: SIM not inserted')[0], /SIM problem/);
});
test('+CEREG tails: every shortened form of both layouts', () => {
  const g = '+CEREG: 1,"002F","0012BEEF",7'; const std = [',', ',', ',"00000101"', ',"00100001"'], rac = [',', ',', ',', ',"00000101"', ',"00100001"'];
  assert.match(facts(g + std.slice(0, 3).join('')), /T3324\): 10 s/); assert.match(facts(g + std.join('')), /10 s.*1 h/); assert.match(facts(g + rac.join('')), /10 s.*1 h/); assert.match(facts(g + ',"00","0"'.replace('"0"', '0') + ',,"00000101","00100001"'), /10 s.*1 h/); assert.match(facts(g + ',"00000101","00100001"'), /10 s.*1 h/);
  assert.doesNotMatch(facts(g + ',,'), /T3324|cause|layout/); assert.match(facts(g + ',x,y,z'), /not match a known layout/); assert.match(facts('+CEREG: 3,,,,0,11'), /cause 11/); assert.match(facts('+CEREG: 3,,,,,0,11'), /cause 11/);
});
test('reporting mode is checked for each command', () => { for (const [n, max] of [['+CREG', 3], ['+CGREG', 5], ['+CEREG', 5]]) for (let i = 0; i < 100; i++) assert.equal(decodeModem(`${n}: ${i},1`).ok, i <= max, `${n} ${i}`); });
test('eDRX fields: missing, damaged and valid are different', () => { const f = x => facts('+CEDRXRDP: 4,"0010"' + x); assert.match(f(',"","0001"'), /has not granted/); assert.match(f(''), /does not contain a granted/); assert.match(f(',"bad","0001"'), /not a valid 4-bit/); assert.doesNotMatch(f(',"bad","0001"') + f(''), /has not granted/); assert.match(f(',"0011","0001"'), /Granted cycle: 40\.96/); });
test('addresses in any slot', () => { assert.match(facts('+CGPADDR: 1,,"2001:db8::1"'), /address 2001:db8::1/); assert.match(facts('+CGPADDR: 1,"10.0.0.2","2001:db8::1"'), /10\.0\.0\.2 and 2001/); for (const x of ['', ',""', ',"0.0.0.0"', ',"",""']) assert.match(facts('+CGPADDR: 1' + x), /no address/); });

const pem = read('certs/revoked.pem'), T = d => ({ now: new Date(d) }), F = async (s, d = '2026-06-01') => (await analyse(s, T(d))).findings.map(f => f.title);
const [leaf, ca, crl] = parseInput(pem).items;
test('"revoked" needs a proven list for this certificate and date', async () => {
  assert.ok((await F(pem)).includes('Certificate is revoked')); const no = async (s, d) => { const f = await F(s, d); assert.ok(!f.includes('Certificate is revoked'), f.join()); assert.ok(f.includes('Revocation status is not known'), f.join()); };
  await no(toPem(leaf) + toPem(crl)); await no(pem, '2026-02-28'); await no(pem, '2026-03-01T12:30:14Z'); assert.ok((await F(pem, '2026-03-01T12:30:15Z')).includes('Certificate is revoked'));
  const der = Uint8Array.from(crl.der); der[der.length - 1] ^= 1; await no(toPem(leaf) + toPem(ca) + toPem({ ...crl, der })); assert.ok((await F(pem, '2028-01-01')).includes('Listed as revoked, but the list is out of date'));
});
for (const [f, want] of [['crl_no_right', 'CA may not sign revocation lists'], ['crl_ca_only', 'Revocation status is not known'], ['crl_unknown_critical', 'Revocation status is not known'], ['crl_other_issuer', null], ['crl_same_name', 'Revocation status is not known'], ['crl_hold', 'Certificate is on hold'], ['crl_scope_ok', 'Certificate is revoked']])
  test(`CRL case ${f}`, async () => { const t = await F(read(`certs/${f}.pem`)); if (want) assert.ok(t.includes(want), t.join()); if (f !== 'crl_scope_ok') assert.ok(!t.includes('Certificate is revoked'), t.join()); });
test('a partly read input never looks clean', async () => {
  const good = read('certs/good_chain.pem'); assert.ok(!(await F(good)).includes('Only part of the input was read'));
  for (const extra of ['-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n', '-----BEGIN CERTIFICATE-----\nMIIB', '-----BEGIN DH PARAMETERS-----\nAAAA\n-----END DH PARAMETERS-----\n']) assert.equal((await F(good + extra))[0], 'Only part of the input was read');
});
test('serial numbers', async () => { for (const [f, w] of [['serial_zero', 'zero'], ['good_sec1', null]]) { const r = await analyse(read(`certs/${f}.pem`), T('2026-06-01')); const x = r.findings.find(y => /Serial/.test(y.title)); w ? assert.match(x.text, new RegExp(w)) : assert.equal(x, undefined); } });
test('exports compile as C and C++, also with reserved names', { skip: spawnSync('gcc', ['--version']).error ? 'needs gcc' : false }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'db-')), names = 'int class linux unix errno main template bool register auto NULL true _Static __x ___ device_cert 1st my-cert ü nullptr typeof asm'.split(' '), seen = new Set(); let src = '#include <errno.h>\n#include <stddef.h>\n';
  for (const n of names) for (const f of ['pem', 'der']) { const c = cName(n + ''); assert.match(c, /^[A-Za-z_]\w*$/); if (seen.has(c + f)) continue; seen.add(c + f); src += toC([leaf], f === 'pem' ? n : n, f).replaceAll(f === 'der' ? new RegExp(`\\b${c}(_len)?\\b`, 'g') : /$^/g, (_, l = '') => `${c}_d${l}`); src += f === 'pem' ? '' : ''; }
  src += toC([leaf, ca], 'int', 'der'); for (const [cc, file] of [['gcc', 'x.c'], ['g++', 'x.cpp']]) { writeFileSync(join(dir, file), src); execFileSync(cc, ['-fsyntax-only', join(dir, file)]); }
  writeFileSync(join(dir, 'y.c'), toC([leaf], 'int', 'pem')); execFileSync('gcc', ['-fsyntax-only', join(dir, 'y.c')]);
});
test('home page recognises what each decoder accepts', () => {
  for (const l of [...logs, 'SFSR=0x8', '0x02000000', '02000000', 'BFSR=0x20000', 'Guru Meditation Error: Core 0', '0xe000ed28:\t0x00020000']) assert.deepEqual(detect(l), ['fault'], l); for (const m of Object.values(MODEM)) assert.deepEqual(detect(m), ['modem']); for (const c of Object.values(CERT)) assert.deepEqual(detect(c), ['cert']);
  assert.deepEqual(detect(FAULT.zephyr + '\n' + MODEM.psm), ['fault', 'modem']); assert.deepEqual(detect('hello world'), []);
});
test('file names reach the shell as one argument', () => { for (const n of ['firmware.elf', 'build dir/app.elf', "it's.elf", 'a$HOME.elf', 'C:\\build dir\\app.elf', 'x;ls.elf', 'a"b.elf', '`id`.elf', 'end\\']) assert.equal(execFileSync('sh', ['-c', `printf %s ${quote(n)}`], { encoding: 'utf8' }), n, n); });
