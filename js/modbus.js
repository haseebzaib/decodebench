// Modbus RTU, ASCII and TCP frames. No DOM in here, so the tests can import it.
// Sources: MODBUS Application Protocol V1.1b3, MODBUS over Serial Line V1.02, MODBUS Messaging on TCP/IP V1.0b.
import { hexRun, dumpLine, withoutStamps, show, hex2, hex4 } from './bytes.js';
import { findSunSpec } from './sunspec.js';

export function crc16(b) { let c = 0xffff; for (const x of b) { c ^= x; for (let i = 0; i < 8; i++) c = c & 1 ? (c >> 1) ^ 0xa001 : c >> 1; } return c; }
export const lrc = b => -b.reduce((a, x) => a + x, 0) & 255;
// name, what it reads or writes
export const FUNCTIONS = {
  1: 'Read Coils', 2: 'Read Discrete Inputs', 3: 'Read Holding Registers', 4: 'Read Input Registers', 5: 'Write Single Coil', 6: 'Write Single Register',
  7: 'Read Exception Status', 8: 'Diagnostics', 11: 'Get Comm Event Counter', 12: 'Get Comm Event Log', 15: 'Write Multiple Coils', 16: 'Write Multiple Registers', 17: 'Report Server ID',
  20: 'Read File Record', 21: 'Write File Record', 22: 'Mask Write Register', 23: 'Read/Write Multiple Registers', 24: 'Read FIFO Queue', 43: 'Read Device Identification',
};
export const EXCEPTIONS = {
  1: ['Illegal function', 'The device does not support this function code, or not in its current state.', ['Try the other read function: many devices offer their values only as input registers (04) or only as holding registers (03).', 'For a write, check that the device allows this kind of write: 06 and 16 are not both supported everywhere.']],
  2: ['Illegal data address', 'At least one requested register does not exist in the device.', ['Check the off-by-one: register 40001 in a manual is address 0 in the frame.', 'Read fewer registers. If the block runs past the last register, the whole request is refused.', 'Check that the unit ID is the one that owns this register.']],
  3: ['Illegal data value', 'The device refused a value in the request, often the number of registers.', ['Lower the number of registers. The standard allows 125 for a read, and many devices allow less.', 'If you read 32-bit values, start on the first register of a value and read an even number.']],
  4: ['Server device failure', 'The device failed while it carried out the request.', ['Look at the device itself: a fault, a sensor that does not answer, or a value that cannot be written now.']],
  5: ['Acknowledge', 'The device accepted the request but needs a long time. This is not a failure.', ['Wait, then ask again. Do not send the same command again immediately.']],
  6: ['Server device busy', 'The device is working on a long command.', ['Send the request again later.']],
  8: ['Memory parity error', 'The device found an error in its extended memory.', ['Try again. If it stays, the device may need service.']],
  10: ['Gateway path unavailable', 'The gateway could not open a path to the device. It is usually set up wrongly or overloaded.', ['Check the port settings and the routing of unit IDs in the gateway.']],
  11: ['Gateway target device failed to respond', 'The gateway is working, but the device behind it did not answer.', ['Check that the unit ID exists on the serial side.', 'Check baud rate, parity, wiring and power of the device behind the gateway.']],
};
const DIAG = { 0: 'Return Query Data', 1: 'Restart Communications', 2: 'Return Diagnostic Register', 3: 'Change ASCII Input Delimiter', 4: 'Force Listen Only Mode', 10: 'Clear Counters', 11: 'Bus Message Count', 12: 'Bus Communication Error Count', 13: 'Bus Exception Error Count', 14: 'Server Message Count', 15: 'Server No Response Count', 16: 'Server NAK Count', 17: 'Server Busy Count', 18: 'Bus Character Overrun Count', 20: 'Clear Overrun Counter' };
const u16 = (b, i) => (b[i] << 8) | b[i + 1];
const words = b => Array.from({ length: b.length >> 1 }, (_, i) => u16(b, i * 2));
const bitsOf = (b, n) => Array.from({ length: Math.min(n ?? b.length * 8, b.length * 8) }, (_, i) => (b[i >> 3] >> (i & 7)) & 1);
const LIMIT = { 1: 2000, 2: 2000, 3: 125, 4: 125, 15: 1968, 16: 123 };
export const isRead = f => f >= 1 && f <= 4;

// Every way a PDU (function code and data) fits the standard, as a request and as a response
export function shapes(p) {
  const f = p[0], n = p.length, out = [], add = (dir, x) => out.push({ dir, fn: f, ...x });
  if (f & 128) { if (n === 2) add('res', { fn: f & 127, exception: p[1] }); return out; }
  if (isRead(f)) {
    if (n === 5) add('req', { addr: u16(p, 1), qty: u16(p, 3) });
    if (n >= 2 && p[1] === n - 2 && (f < 3 || p[1] % 2 === 0)) add('res', f < 3 ? { data: p.slice(2) } : { data: p.slice(2), regs: words(p.slice(2)) });
  } else if (f === 5 || f === 6) { if (n === 5) for (const d of ['req', 'res']) add(d, { addr: u16(p, 1), value: u16(p, 3) }); }
  else if (f === 15 || f === 16) {
    if (n === 5) add('res', { addr: u16(p, 1), qty: u16(p, 3) });
    if (n >= 7 && p[5] === n - 6) add('req', { addr: u16(p, 1), qty: u16(p, 3), count: p[5], data: p.slice(6), ...(f === 16 ? { regs: words(p.slice(6)) } : {}) });
  } else if (f === 22) { if (n === 7) for (const d of ['req', 'res']) add(d, { addr: u16(p, 1), and: u16(p, 3), or: u16(p, 5) }); }
  else if (f === 23) {
    if (n >= 10 && p[9] === n - 10) add('req', { addr: u16(p, 1), qty: u16(p, 3), waddr: u16(p, 5), wqty: u16(p, 7), count: p[9], data: p.slice(10), regs: words(p.slice(10)) });
    if (n >= 2 && p[1] === n - 2 && p[1] % 2 === 0) add('res', { data: p.slice(2), regs: words(p.slice(2)) });
  } else if (f === 24) { if (n === 3) add('req', { addr: u16(p, 1) }); if (n >= 5 && u16(p, 1) === n - 3 && u16(p, 3) * 2 === n - 5) add('res', { regs: words(p.slice(5)), data: p.slice(5) }); }
  else if (f === 8) { if (n >= 5) for (const d of ['req', 'res']) add(d, { sub: u16(p, 1), value: u16(p, 3) }); }
  else if (f === 7 || f === 11 || f === 12 || f === 17) { if (n === 1) add('req', {}); else if (f === 7 ? n === 2 : f === 11 ? n === 5 : p[1] === n - 2) add('res', { data: p.slice(f === 7 || f === 11 ? 1 : 2) }); }
  else if (f === 20 || f === 21) { if (n >= 3 && p[1] === n - 2) for (const d of ['req', 'res']) add(d, { data: p.slice(2) }); }
  else if (f === 43 && p[1] === 14) {
    if (n === 4) add('req', { code: p[2], object: p[3] });
    else if (n >= 7) { const objs = []; let i = 7; while (i + 2 <= n && i + 2 + p[i + 1] <= n) { objs.push([p[i], new TextDecoder('latin1').decode(p.slice(i + 2, i + 2 + p[i + 1]))]); i += 2 + p[i + 1]; } if (i === n && objs.length === p[6]) add('res', { code: p[2], objects: objs, more: p[4] === 255 }); }
  }
  return out;
}
const known = p => p.length > 0 && shapes(p).length > 0;

// RTU frames in a run of bytes. A frame counts only if its CRC is right.
function rtuAt(b, i) {
  const good = n => i + n <= b.length && n >= 4 && crc16(b.subarray(i, i + n - 2)) === (b[i + n - 2] | (b[i + n - 1] << 8));
  const max = Math.min(256, b.length - i); let odd = 0;
  for (let n = 4; n <= max; n++) if (good(n)) { if (known(b.subarray(i + 1, i + n - 2))) return n; if (!odd && i === 0 && n === b.length) odd = n; }
  return odd;
}
const frame = (kind, unit, pdu, raw, extra = {}) => ({ kind, unit, pdu, raw, fits: shapes(pdu), ...extra });
function splitRtu(b) {
  const frames = [], junk = []; let i = 0, from = 0; const flush = to => { if (to > from) junk.push({ at: from, bytes: b.slice(from, to), next: frames.length }); };
  while (i < b.length) { const n = rtuAt(b, i); if (n) { flush(i); frames.push(frame('RTU', b[i], b.slice(i + 1, i + n - 2), b.slice(i, i + n))); i += n; from = i; } else i++; }
  if (frames.length) flush(b.length);
  return { frames, junk };
}
function splitTcp(b) {
  const frames = []; let i = 0;
  while (i + 8 <= b.length) { const len = u16(b, i + 4); if (u16(b, i + 2) !== 0 || len < 2 || len > 254 || i + 6 + len > b.length) return null; frames.push(frame('TCP', b[i + 6], b.slice(i + 7, i + 6 + len), b.slice(i, i + 6 + len), { tid: u16(b, i) })); i += 6 + len; }
  return i === b.length && frames.length && frames.every(f => f.fits.length) ? frames : null;
}
// Explains bytes that contain no valid frame
function diagnose(b) {
  const n = b.length, body = b.subarray(0, n - 2), want = n > 3 ? crc16(body) : null, got = n > 3 ? b[n - 2] | (b[n - 1] << 8) : null, crcText = c => `${hex2(c & 255)} ${hex2(c >> 8)}`;
  if (n > 3 && ((want >> 8) | ((want & 255) << 8)) === got) return { level: 'bad', title: 'The two CRC bytes are swapped', text: `This frame ends with ${crcText(got)}, but it must end with ${crcText(want)}. Modbus sends the low byte of the CRC first.`, checks: ['Swap the two bytes in your CRC code. The rest of the frame is right.'] };
  const fits = n > 3 && shapes(body.subarray(1)).length > 0, whole = n >= 3 && known(b.subarray(1));
  if (fits) return { level: 'bad', title: 'Wrong CRC', text: `The frame has the right length, but its CRC is ${crcText(got)} and should be ${crcText(want)}. At least one byte is wrong, or the CRC was calculated differently.`, checks: ['If you built the frame yourself: Modbus uses CRC-16 with start value 0xFFFF and polynomial 0xA001 (reflected), over every byte before the CRC.', 'If you received it: check baud rate, parity, termination and the ground connection.'], guess: frame('RTU', b[0], b.slice(1, n - 2), b, { badCrc: true }) };
  if (whole) return { level: 'bad', title: 'The CRC is missing', text: `These bytes are a complete frame without its CRC. It should end with ${crcText(crc16(b))}.`, checks: ['Add the two CRC bytes, low byte first. Without them, a device ignores the frame.'], guess: frame('RTU', b[0], b.slice(1), b, { badCrc: true }) };
  if (n >= 8 && u16(b, 2) === 0 && b[7] && FUNCTIONS[b[7] & 127] && u16(b, 4) >= 2 && u16(b, 4) <= 254) { const len = u16(b, 4), have = n - 6; if (len !== have) return { level: 'bad', title: 'Modbus TCP frame with a wrong length', text: `The length field says ${len} bytes follow, but there are ${have}.`, checks: [have < len ? 'The frame may be cut off. TCP can deliver one frame in several parts, so read until the length is reached.' : 'Check for two frames in one TCP segment, or a wrong length field.'] }; }
  if (n >= 3 && isRead(b[1]) && b[2] + 5 > n && b[2] > 0 && (b[1] < 3 || b[2] % 2 === 0)) return { level: 'bad', title: 'The response is cut off', text: `The byte count promises ${b[2]} data bytes, so the frame should have ${b[2] + 5} bytes. There are only ${n}.`, checks: ['Check that the receive buffer is large enough and that the timeout between characters is not too short.', 'On RS-485, check that the sender does not switch its driver off before the last byte is out.'] };
  return { level: 'info', title: 'No valid Modbus frame', text: `No part of these ${n} bytes has a correct Modbus checksum.`, checks: ['Check that all bytes of the frame are in the log.', 'Wrong serial settings also look like this. The UART decoder can test for that.'] };
}

// Two registers as one 32-bit value. A, B are the bytes of the first register, C, D those of the second.
const four = new DataView(new ArrayBuffer(4));
export const ORDERS = { 'A B C D': [0, 1, 2, 3], 'C D A B': [2, 3, 0, 1], 'B A D C': [1, 0, 3, 2], 'D C B A': [3, 2, 1, 0] };
export function as32(a, b) { const raw = [a >> 8, a & 255, b >> 8, b & 255]; return Object.entries(ORDERS).map(([name, o]) => { o.forEach((k, i) => four.setUint8(i, raw[k])); return { name, u32: four.getUint32(0), s32: four.getInt32(0), f32: four.getFloat32(0) }; }); }

export function describe(x) {
  const F = [], span = (a, n) => (n < 1 ? `starting at address ${a}` : n === 1 ? `address ${a}` : `addresses ${a} to ${a + n - 1}`), f = x.fn;
  if (x.exception !== undefined) { const e = EXCEPTIONS[x.exception]; F.push(`Exception ${x.exception}: ${e ? e[0] : 'not in the standard, see the manual of the device'}`); return F; }
  if (isRead(f) && x.dir === 'req') F.push(`Asks for ${x.qty} ${f === 1 ? 'coil' : f === 2 ? 'input' : 'register'}${x.qty === 1 ? '' : 's'}: ${span(x.addr, x.qty)}`);
  else if (isRead(f)) F.push(f < 3 ? `Returns ${x.data.length} byte${x.data.length === 1 ? '' : 's'} of bits` : `Returns ${x.regs.length} register${x.regs.length === 1 ? '' : 's'}`);
  else if (f === 5) F.push(`${x.dir === 'req' ? 'Switches' : 'Confirms'} coil at address ${x.addr} ${x.value === 0xff00 ? 'on' : x.value === 0 ? 'off' : `with ${hex4(x.value)}, which is not allowed`}`);
  else if (f === 6) F.push(`${x.dir === 'req' ? 'Writes' : 'Confirms'} ${x.value} (0x${hex4(x.value)}) at address ${x.addr}`);
  else if (f === 15 || f === 16) F.push(`${x.dir === 'req' ? 'Writes' : 'Confirms'} ${x.qty} ${f === 15 ? 'coil' : 'register'}${x.qty === 1 ? '' : 's'}: ${span(x.addr, x.qty)}`);
  else if (f === 22) F.push(`${x.dir === 'req' ? 'Changes' : 'Confirms'} address ${x.addr} with AND mask 0x${hex4(x.and)} and OR mask 0x${hex4(x.or)}`);
  else if (f === 23) F.push(x.dir === 'req' ? `Writes ${x.wqty} registers from address ${x.waddr}, then reads ${x.qty} from address ${x.addr}` : `Returns ${x.regs.length} registers`);
  else if (f === 24) F.push(x.dir === 'req' ? `Reads the queue at address ${x.addr}` : `Returns ${x.regs.length} queued values`);
  else if (f === 8) F.push(`Test ${x.sub}: ${DIAG[x.sub] || 'reserved'}, data 0x${hex4(x.value)}`);
  else if (f === 43) F.push(x.dir === 'req' ? `Asks for identification, ${({ 1: 'basic', 2: 'regular', 3: 'extended', 4: 'one object' })[x.code] || `code ${x.code}`}, from object ${x.object}` : `Returns ${x.objects.length} text${x.objects.length === 1 ? '' : 's'}: ${x.objects.map(([i, t]) => `${({ 0: 'vendor', 1: 'product code', 2: 'version', 3: 'vendor URL', 4: 'product', 5: 'model', 6: 'application' })[i] || `object ${i}`} "${t}"`).join(', ')}`);
  else F.push(x.data && x.data.length ? `Data: ${show(x.data)}` : 'No data');
  return F;
}
// Breaks of the rules inside a frame that has a right checksum
function rules(fr, x) {
  const P = [];
  if (fr.kind !== 'TCP') { if (fr.unit > 247) P.push(`Address ${fr.unit} is reserved. Devices use 1 to 247.`); if (fr.unit === 0 && x.dir === 'req' && ![5, 6, 15, 16, 22].includes(x.fn)) P.push('Address 0 is a broadcast. No device answers it, so nothing can be read this way.'); if (fr.unit === 0 && x.dir === 'res') P.push('It comes from address 0, which is only for broadcasts. A device answers with its own address, 1 to 247.'); }
  if (x.qty !== undefined && LIMIT[x.fn] && (x.qty < 1 || x.qty > LIMIT[x.fn])) P.push(`${x.qty} is not a valid quantity. The standard allows 1 to ${LIMIT[x.fn]} here.`);
  if (x.dir === 'req' && x.fn === 23 && (x.qty < 1 || x.qty > 125 || x.wqty < 1 || x.wqty > 121)) P.push('The quantity is not valid. The standard allows 1 to 125 for the read and 1 to 121 for the write.');
  if (x.dir === 'res' && x.exception === undefined && (isRead(x.fn) || x.fn === 23) && (x.data.length < 1 || x.data.length > 250)) P.push(`The answer has ${x.data.length} data bytes. The standard allows 1 to 250 here.`);
  if (x.fn === 24 && x.regs && x.regs.length > 31) P.push(`The queue has ${x.regs.length} values. The standard allows 31.`);
  if (x.qty && x.addr + x.qty > 65536) P.push(`The block${x.fn === 23 ? ' to read' : ''} runs past the last address, 65535.`);
  if (x.wqty && x.waddr + x.wqty > 65536) P.push('The block to write runs past the last address, 65535.');
  // Unused bits in the last byte must be 0. In an answer, only the request tells how many are used.
  const bits = x.fn === 15 && x.dir === 'req' ? x.qty : fr.answer && !fr.problem && x.fn < 3 && x.data ? fr.answer.x.qty : 0;
  if (bits % 8 && x.data.length === Math.ceil(bits / 8) && x.data[x.data.length - 1] >> (bits % 8)) P.push(`Only ${bits} bit${bits === 1 ? ' is' : 's are'} used, but unused bits in the last byte (${hex2(x.data[x.data.length - 1])}) are not 0.`);
  if (x.dir === 'req' && x.fn === 15 && x.count !== Math.ceil(x.qty / 8)) P.push(`The byte count is ${x.count}, but ${x.qty} coils need ${Math.ceil(x.qty / 8)}.`);
  if (x.dir === 'req' && x.fn === 16 && x.count !== x.qty * 2) P.push(`The byte count is ${x.count}, but ${x.qty} registers need ${x.qty * 2}.`);
  if (x.dir === 'req' && x.fn === 23 && x.count !== x.wqty * 2) P.push(`The byte count is ${x.count}, but ${x.wqty} registers need ${x.wqty * 2}.`);
  if (x.fn === 5 && x.value !== undefined && x.value !== 0 && x.value !== 0xff00) P.push(`The coil value is 0x${hex4(x.value)}. Only 0xFF00 (on) and 0x0000 (off) are allowed.`);
  return P;
}
// Does this response answer that request? Returns a problem text, '' if it fits, or null if it is no answer to it
function answers(q, r) {
  const a = q.x, b = r.x; if (a.fn !== b.fn || (q.unit !== r.unit)) return null;
  if (b.exception !== undefined) return '';
  if (isRead(a.fn)) { const need = a.fn < 3 ? Math.ceil(a.qty / 8) : a.qty * 2; return b.data.length === need ? '' : `The request asked for ${a.qty} ${a.fn < 3 ? 'bits' : 'registers'} (${need} bytes), but the answer has ${b.data.length} bytes.`; }
  if (a.fn === 23) return b.data.length === a.qty * 2 ? '' : `The request asked for ${a.qty} registers, but the answer has ${b.data.length / 2}.`;
  if ([5, 6].includes(a.fn)) return a.addr === b.addr && a.value === b.value ? '' : 'The answer does not repeat the address and value of the request.';
  if (a.fn === 22) return a.addr === b.addr && a.and === b.and && a.or === b.or ? '' : 'The answer does not repeat the request.';
  if (a.fn === 8) return a.sub !== b.sub ? null : a.sub === 0 && a.value !== b.value ? 'The answer does not return the data of the request.' : '';
  if (a.fn === 21) return show(a.data) === show(b.data) ? '' : 'The answer does not repeat the request.';
  if ([15, 16].includes(a.fn)) return a.addr === b.addr && a.qty === b.qty ? '' : 'The answer confirms a different address or quantity.';
  return '';
}
const REQ = /\b(tx|send|sent|sending|request|req|query|poll|write)\b|-->|(^|\s)(>>?|->)(\s|$)/i, RES = /\b(rx|recv|received?|receiving|response|resp|res|reply|answer|read)\b|<--|(^|\s)(<<?|<-)(\s|$)/i;

export function decodeModbus(input) {
  const rows = [], text = input.replace(/\x1b\[[0-9;]*[A-Za-z]/g, ''), regs = new Map(), lists = [];
  let dump = null;
  text.split(/\r\n|\r|\n/).forEach((raw, i) => {
    const line = raw.trim(); if (!line) return; const row = { line: i + 1, raw: line, frames: [], facts: [], kind: 'plain' }; rows.push(row);
    // mbpoll and similar tools: [40001]: 21365  or  40001 = 0x5375
    let m = line.match(/^\[?\s*(\d{1,5})\s*\]?\s*[:=]\s*(0x[0-9a-f]{1,4}|-?\d{1,5})(?:\s*\(-?\d+\))?\s*$/i);
    if (m && +m[1] < 65536) { const v = /^0x/i.test(m[2]) ? parseInt(m[2], 16) : +m[2]; if (v >= -32768 && v <= 65535) { row.reg = [+m[1], v & 65535]; return; } }
    m = line.match(/(?:^|[\s"'\]>)])(?::|0?>):?([0-9a-f]{6,512})\s*(?:\\r\\n|<CR><LF>|["'])*\s*$/i) || line.match(/(?:^|[^0-9a-f]):([0-9a-f]{6,512})\s*(?:\\r\\n|<CR><LF>|["'])*\s*$/i);
    if (m && m[1].length % 2 === 0) { const b = Uint8Array.from(m[1].match(/../g), x => parseInt(x, 16)), body = b.slice(0, -1), sum = lrc(body); const f = frame('ASCII', b[0], b.slice(1, -1), b); if (sum === b[b.length - 1] || f.fits.length) { if (sum !== b[b.length - 1]) { f.badCrc = true; row.found = { level: 'bad', title: 'Wrong LRC', text: `This Modbus ASCII frame ends with ${hex2(b[b.length - 1])}, but it should end with ${hex2(sum)}.`, checks: ['The LRC is the negative sum of all bytes after the colon, calculated on the bytes and not on the characters.'] }; } row.frames.push(f); return; } }
    const d = dumpLine(line, dump ? dump.bytes.length : null), off = d && d.offset !== null, tokens = n => ({ tokens: n, digits: '', before: '', bytes: d.bytes });
    const run = d && (off || d.column) ? tokens([]) : hexRun(line); if (!run) return;
    row.hint = REQ.test(withoutStamps(line).slice(0, line.length - run.digits.length)) && !RES.test(run.before) ? 'req' : RES.test(run.before) && !REQ.test(run.before) ? 'res' : null;
    if (off && dump && d.offset === dump.bytes.length && dump.bytes.length) { dump.bytes = Uint8Array.from([...dump.bytes, ...run.bytes]); row.joined = dump; return; }
    if (run.tokens.length > 1 && run.tokens.every(t => t.length === 4)) row.words = run.tokens.map(t => parseInt(t, 16));
    row.bytes = run.bytes; dump = off && d.offset === 0 ? row : null;
  });
  // "01 03 00 00 00 02 C4 0B" is a normal RTU request, but its bytes also fit the TCP header. So a right CRC wins,
  // and a TCP frame without data does not count if the same bytes have the shape of an RTU frame.
  const solve = b => {
    const s = splitRtu(b); if (s.frames.length && !s.junk.length) return s;
    const t = splitTcp(b); if (t && !(t.length === 1 && t[0].pdu.length === 1 && known(b.subarray(1, -2)))) return { frames: t, junk: [] };
    return s;
  };
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i]; if (!r.bytes) continue;
    let s = solve(r.bytes);
    // A frame that is spread over several lines
    if (!s.frames.length && !r.words) { let b = [...r.bytes]; for (let k = i + 1; k < Math.min(rows.length, i + 20) && rows[k].bytes && !solve(rows[k].bytes).frames.length; k++) { b = b.concat([...rows[k].bytes]); const t = solve(Uint8Array.from(b)); if (t.frames.length && !t.junk.length) { s = t; for (let j = i + 1; j <= k; j++) { rows[j].bytes = null; rows[j].joined = r; } break; } } }
    if (s.frames.length) { r.words = null; r.frames = s.frames; r.junk = s.junk; } else if (r.words) lists.push(...r.words); else { r.found = diagnose(r.bytes); if (r.found.guess) r.frames = [r.found.guess]; }
  }
  // Pair requests with answers, from top to bottom. RTU, ASCII and TCP are different connections, so each has its own open requests.
  // A damaged frame proves nothing: it neither answers a request nor opens one.
  const all = rows.flatMap(r => r.frames.map(f => Object.assign(f, { row: r }))), pairs = []; let open = [];
  const close = (q, why) => { if (!q.answered && !q.badCrc) { q.silent = why; } };
  for (const f of all) {
    const req = f.fits.find(x => x.dir === 'req'), res = f.fits.find(x => x.dir === 'res'); f.x = null; let match = null;
    const mine = open.filter(q => q.kind === f.kind), others = open.filter(q => q.kind !== f.kind), cand = f.kind === 'TCP' ? mine.filter(q => q.tid === f.tid).reverse() : mine.slice(-1);
    if (f.badCrc) {
      const q = mine[mine.length - 1], isAnswer = !req || f.row.hint === 'res' || (res && f.row.hint !== 'req' && q && answers(q, { unit: f.unit, x: res }) !== null);
      f.x = (isAnswer ? res : req) || req || res || null; if (isAnswer) { if (q) q.damaged = true; } else { for (const p of mine) close(p, true); open = others; } continue;
    }
    if (res) for (const q of cand) { const p = answers(q, { unit: f.unit, x: res }); if (p !== null) { match = { q, p }; break; } }
    const asRes = match && !(req && f.row.hint === 'req') && (!req || match.p === '' || f.row.hint === 'res');
    if (asRes) { f.x = res; f.answer = match.q; match.q.answered = f; f.problem = match.p; pairs.push([match.q, f]); open = open.filter(q => q !== match.q); }
    else {
      f.x = req && f.row.hint !== 'res' ? req : res || req || null; if (!f.x) continue; f.orphan = f.x.dir === 'res';
      if (f.kind !== 'TCP') { for (const q of mine) close(q, true); open = others; }
      if (!f.orphan && (f.kind === 'TCP' || f.unit !== 0)) open.push(f); // nobody answers a broadcast on a serial line
    }
  }
  // Registers whose address is known: from answered reads and from writes
  const units = new Map(), store = (u, a, list, how) => { const k = `${u}/${how}`; if (!units.has(k)) units.set(k, { unit: u, table: how, map: new Map() }); list.forEach((v, i) => units.get(k).map.set(a + i, v)); };
  for (const f of all) {
    if (!f.x || f.badCrc) continue;
    if (f.answer && !f.problem && f.x.regs && (f.x.fn === 3 || f.x.fn === 4)) store(f.unit, f.answer.x.addr, f.x.regs, f.x.fn === 3 ? 'holding' : 'input');
    if (f.answer && !f.problem && f.x.fn === 23 && f.x.regs) store(f.unit, f.answer.x.addr, f.x.regs, 'holding');
  }
  for (const r of rows) if (r.reg) regs.set(...r.reg);
  const blocks = [...units.values()]; if (regs.size) blocks.push({ unit: null, table: 'list', map: regs }); if (lists.length) blocks.push({ unit: null, table: 'words', map: new Map(lists.map((v, i) => [i, v])) });
  // Answers without a request: the values are known, but not their addresses
  for (const f of all) if (f.x && f.orphan && f.x.regs && !f.badCrc) blocks.push({ unit: f.unit, table: 'unknown', line: f.row.line, map: new Map(f.x.regs.map((v, i) => [i, v])) });
  const sun = blocks.map(b => ({ block: b, found: findSunSpec(b.map) })).filter(s => s.found);
  for (const r of rows) {
    for (const f of r.frames) {
      const name = f.x ? FUNCTIONS[f.x.fn] || `Function ${f.x.fn}` : `Function ${f.pdu[0]}`;
      r.facts.push(`${f.kind}${f.tid !== undefined ? ` transaction ${f.tid}` : ''}, ${f.kind === 'TCP' ? 'unit' : 'device'} ${f.unit}, ${f.x ? (f.x.dir === 'req' ? 'request' : 'answer') : 'frame'}: ${name}`);
      if (f.x) { r.facts.push(...describe(f.x)); f.rules = rules(f, f.x); r.facts.push(...f.rules); if (f.answer && !f.problem && f.x.data && f.x.fn < 3) { const on = bitsOf(f.x.data, f.answer.x.qty).flatMap((b, i) => (b ? [f.answer.x.addr + i] : [])); r.facts.push(on.length ? `On: address ${on.join(', ')}. The others are off.` : 'All are off'); } if (f.problem) r.facts.push(f.problem); } else r.facts.push(`${FUNCTIONS[f.pdu[0]] ? 'The data does not fit this function' : 'Not a function of the standard'}: ${show(f.pdu.slice(1))}`);
      r.kind = f.badCrc || f.problem || f.rules?.length ? 'bad' : f.x?.exception !== undefined && f.x.exception !== 5 ? 'bad' : r.kind === 'bad' ? 'bad' : f.x ? 'good' : 'info';
    }
    for (const j of r.junk || []) r.facts.push(`${j.bytes.length} byte${j.bytes.length === 1 ? '' : 's'} outside a frame: ${show(j.bytes)}`);
    if (r.found) { r.facts.unshift(r.found.title); r.kind = r.found.level === 'info' ? 'info' : 'bad'; }
    if (r.joined) r.facts.push('Continues the line above'); if (r.words) r.facts.push(`${r.words.length} register values`); if (r.reg) r.facts.push(`Register ${r.reg[0]}: ${r.reg[1]} (0x${hex4(r.reg[1])})`);
  }
  const useful = rows.some(r => r.frames.length || r.found || r.reg || r.words);
  if (!useful) return { ok: false, rows, message: 'No Modbus data found. Paste the bytes of a frame as hex, such as 01 03 00 00 00 02 C4 0B, or a list of registers.' };
  return { ok: true, rows, frames: all, pairs, blocks, sun, summary: summarise(rows, all, pairs, blocks, sun) };
}

function summarise(rows, all, pairs, blocks, sun) {
  const out = [], add = (level, title, text, checks = []) => out.push({ level, title, text, checks }), at = f => `line ${f.row.line}`;
  const groups = new Map();
  for (const f of all) if (f.x?.exception !== undefined && !f.badCrc) { const q = f.answer?.x, k = `${f.x.exception}/${f.x.fn}/${f.unit}/${q ? q.addr : ''}`; if (!groups.has(k)) groups.set(k, []); groups.get(k).push(f); }
  for (const list of groups.values()) {
    const f = list[0], e = EXCEPTIONS[f.x.exception], q = f.answer?.x;
    const ctx = q ? ` The request was ${FUNCTIONS[q.fn] || `function ${q.fn}`}${q.addr !== undefined ? `, address ${q.addr}${q.qty > 1 ? ` to ${q.addr + q.qty - 1}` : ''}` : ''}.` : ` It answers ${FUNCTIONS[f.x.fn] || `function ${f.x.fn}`}. The request is not in the log.`;
    add(f.x.exception === 5 ? 'info' : 'bad', e ? `Exception ${f.x.exception}: ${e[0]}` : `Exception ${f.x.exception} is not in the standard`, `${e ? e[1] : 'Look it up in the manual of the device.'}${ctx}${list.length > 1 ? ` This happened ${list.length} times.` : ''}`, e ? e[2] : []);
  }
  const seen = new Set(); for (const r of rows) if (r.found && !seen.has(r.found.title + r.found.text)) { seen.add(r.found.title + r.found.text); add(r.found.level, r.found.title, `Line ${r.line}: ${r.found.text}`, r.found.checks); }
  for (const f of all) if (f.problem) add('bad', 'The answer does not fit the request', `Lines ${f.answer.row.line} and ${f.row.line}: ${f.problem}`, ['The answer may belong to an earlier request that timed out. Wait long enough before the next request, and clear the receive buffer.']);
  for (const f of all) if (f.rules?.length && !f.badCrc) add('bad', 'The frame breaks a rule of the standard', `${at(f)[0].toUpperCase()}${at(f).slice(1)}: ${f.rules.join(' ')}`);
  const lead = all.filter(f => f.kind === 'RTU' && f.row.junk?.some(j => j.at === 0 && j.bytes.length <= 3)); if (lead.length) add('warn', 'Extra bytes before the frame', `Line ${lead[0].row.line} has ${show(lead[0].row.junk[0].bytes)} before a valid frame.`, ['On RS-485 this often comes from switching the driver. Add bias resistors, or ignore the byte that appears when the direction changes.', 'A device that times gaps strictly may reject such a frame.']);
  const silent = all.filter(f => f.silent && !f.damaged), wrong = silent.filter(q => { const n = all[all.indexOf(q) + 1]; return n && n.x?.dir === 'res' && n.kind === q.kind; });
  if (silent.length) add('bad', silent.length === 1 ? 'A request got no answer' : `${silent.length} requests got no answer`, `${silent.length === 1 ? 'The request' : 'The first one is'} on ${at(silent[0])}, to ${silent[0].kind === 'TCP' ? 'unit' : 'device'} ${silent[0].unit}${silent.length === 1 ? ',' : ', and'} is followed by ${wrong.length ? 'an answer that does not belong to it' : 'another request'}.`, ['Check the address of the device, then baud rate and parity.', 'On RS-485, try swapping A and B: manufacturers do not agree on the names.', 'A device also stays silent when it receives a frame with a wrong CRC.']);
  for (const s of sun) sunSummary(s, add);
  const ok = pairs.filter(([, r]) => !r.problem && r.x.exception === undefined);
  if (!out.some(o => o.level === 'bad') && all.length && !sun.length) {
    const f = ok[0]?.[1] || all.find(x => x.x) || all[0];
    if (ok.length) add('good', ok.length === 1 ? 'Request and answer are valid' : `${ok.length} requests were answered`, `${f.x.fn in FUNCTIONS ? FUNCTIONS[f.x.fn] : 'The function'} on ${f.kind === 'TCP' ? 'unit' : 'device'} ${f.unit}. ${describe(f.answer.x)[0]}. The checksums are right.`.replace(f.kind === 'TCP' ? ' The checksums are right.' : /$^/, ''));
    else if (f.x) add('good', `Valid Modbus ${f.kind} ${f.x.dir === 'req' ? 'request' : 'answer'}`, `${FUNCTIONS[f.x.fn] || `Function ${f.x.fn}`}, ${f.kind === 'TCP' ? 'unit' : 'device'} ${f.unit}. ${describe(f.x)[0]}.`, f.x.dir === 'res' && f.x.regs ? ['Paste the request too, and the registers get their addresses.'] : f.fits.length > 1 && !f.answer && f.row.hint === null ? ['A request and an answer look the same for this function.'] : []);
    else add('info', 'Valid checksum, unknown content', `The checksum is right, but function ${f.pdu[0]} ${FUNCTIONS[f.pdu[0]] ? 'has data that does not fit the standard' : 'is not part of the standard'}.`, ['Look it up in the manual of the device.']);
  }
  if (!out.length) add('info', 'Register values', 'These values have no Modbus frame around them. The table shows how they can be read.');
  return out;
}
const STATE = { OFF: 'off', SLEEPING: 'sleeping', STARTING: 'starting', MPPT: 'producing power (MPPT)', THROTTLED: 'limited (throttled)', SHUTTING_DOWN: 'shutting down', FAULT: 'in fault', STANDBY: 'in standby' };
function sunSummary({ block, found: s }, add) {
  if (s.swapped !== undefined) { add('bad', 'SunSpec data with swapped bytes', `The marker at address ${s.swapped} reads 7553 536E instead of 5375 6E53, so the two bytes of every register are in the wrong order.`, ['Read each register with the high byte first.']); return; }
  const v = (id, n) => { const m = s.models.find(x => x.id === id && x.whole), p = m?.points.find(x => x.name === n); return p && !p.none ? p : null; }, list = s.models.filter(m => m.id !== 1).map(m => (m.label ? `${m.id} ${m.label}` : `${m.id} (${m.vendor ? 'vendor specific' : 'not in the standard list'})`));
  const who = [v(1, 'Mn'), v(1, 'Md')].filter(Boolean).map(p => p.text).join(' '), inv = s.models.find(m => m.whole && [101, 102, 103, 111, 112, 113].includes(m.id));
  const st = inv?.points.find(p => p.name === 'St' && !p.none);
  add('good', who ? `SunSpec device: ${who}` : 'SunSpec data found', `${v(1, 'SN') ? `Serial number ${v(1, 'SN').text}. ` : ''}${v(1, 'Vr') ? `Version ${v(1, 'Vr').text}. ` : ''}${list.length ? `Models: ${list.join(', ')}. ` : ''}${st ? `The inverter is ${STATE[st.names[0]] || st.names[0]}. ` : ''}${s.base !== undefined && !s.models.length ? `The marker is at address ${s.base}. ` : ''}${s.base === undefined ? 'The start of the SunSpec block is not in the log. The models were recognised by their number and length.' : ''}`.trim());
  for (const m of s.models) {
    for (const p of m.points) if (!p.none && p.names?.length && /^bitfield/.test(p.type) && /^(Evt|DCEvt|Alrm|Evt1)$/.test(p.name.split('.').pop())) add('bad', `Active event: ${p.names.join(', ')}`, `Model ${m.id}${m.label ? ` (${m.label})` : ''} reports it in ${p.name}.`, ['Look up the event in the manual of the device.']);
    const bad = m.points.filter(p => p.badScale !== undefined); if (bad.length) add('bad', 'A scale factor is not valid', `Model ${m.id}: ${[...new Set(bad.map(p => `${p.noScale} is ${p.badScale}`))].join(', ')}. The standard allows -10 to 10, so the values that use it are shown raw.`);
    if (m.whole && m.problems.length) add('warn', `Model ${m.id} does not have its standard length`, `${m.problems[0]}.`, ['Check the length register of the model, or the version of the definition the device uses.']);
  }
  const part = s.models.filter(m => !m.whole); if (part.length) add('info', 'Some models are not complete in this log', `${part.map(m => `Model ${m.id}: ${m.problems[0].toLowerCase()}`).join('. ')}.`);
  if (s.base !== undefined && block.table === 'holding' && ![0, 40000, 50000].includes(s.base)) add('warn', `The SunSpec block starts at address ${s.base}`, 'The standard allows only 0, 40000 and 50000, so other software may not find it.');
  if (s.badEnd) add('bad', 'The end of the SunSpec block is not valid', `At address ${s.badEnd.at} the end marker FFFF has the length ${s.badEnd.len}. The standard allows only FFFF 0000.`, ['Other software may keep reading after this address, or refuse the device. The models before it are not affected.']);
  if (s.openEnd !== undefined) add('info', 'The end marker is not complete in the log', `Address ${s.openEnd} has the end marker FFFF, but the register after it is missing. It must be 0.`);
  if (s.stopped && s.base !== undefined) add('info', 'The end of the SunSpec block is not in the log', s.stopped.len === 0 ? `At address ${s.stopped.at} there is model ${s.stopped.id} with length 0, so the list cannot be followed further.` : `The next model starts at address ${s.stopped.at}. Read from there until the model number is 0xFFFF.`);
}
