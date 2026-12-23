// Reads the input of the UART page and puts the result into words
import { FORMATS, guess } from './uart.js';
import { fromEdges, nearest } from './uart-edges.js';
import { decodeModbus } from './modbus.js';
import { readHex } from './bytes.js';
// Characters that Windows shows for the bytes 80 to 9F
const CP1252 = '\u20ac\u0081\u201a\u0192\u201e\u2026\u2020\u2021\u02c6\u2030\u0160\u2039\u0152\u008d\u017d\u008f\u0090\u2018\u2019\u201c\u201d\u2022\u2013\u2014\u02dc\u2122\u0161\u203a\u0153\u009d\u017e\u0178';
const UNIT = { n: 1e-9, u: 1e-6, '\u00b5': 1e-6, '\u03bc': 1e-6, m: 1e-3 };
// as: 'hex' or 'text' if the user chose it, otherwise it is recognised
export function readInput(input, as = 'auto') {
  if (input instanceof Uint8Array) return { bytes: input, how: 'file' };
  const t = input.trim(); if (!t) return { error: 'Nothing to decode.' };
  if (as !== 'text') {
  const lines = t.split(/\r\n|\r|\n/), ev = lines.map(l => l.match(/^\s*(-?\d+(?:\.\d+)?(?:e-?\d+)?)\s*[,;\t ]\s*([01])\s*$/i)).filter(Boolean);
  if (ev.length >= 3 && ev.length >= lines.length - 3 && ev.some(m => /[.e]/i.test(m[1]))) return { edges: ev.map(m => [+m[1], +m[2]]) };
  const one = t.match(/^(\d+(?:\.\d+)?)\s*(ns|us|\u00b5s|\u03bcs|ms)$/i); if (one && +one[1] > 0) return { pulse: +one[1] * UNIT[one[2][0].toLowerCase()] };
    const h = readHex(input);
    if (h?.bytes) return { bytes: h.bytes, how: 'hex', left: h.left, gap: h.gap };
    if (h?.bad || as === 'hex') return { error: h?.bad || 'This is not a list of hex bytes.', hex: true };
  }
  if (t.includes('\ufffd')) return { error: 'This text contains the replacement character \ufffd. The terminal has already lost the original bytes, so nothing can be worked out from it.', lost: true };
  const b = []; for (const ch of input) { const c = ch.codePointAt(0), k = CP1252.indexOf(ch); if (c < 256) b.push(c); else if (k >= 0) b.push(128 + k); else return { error: `The character "${ch}" is not a single byte, so the original bytes are not known.`, lost: true }; }
  return { bytes: Uint8Array.from(b), how: 'text' };
}
const n = b => String(b).replace(/\B(?=(\d{3})+$)/g, '\u00a0'), or = l => l.join(' or '), PARITY = { N: 'no', E: 'even', O: 'odd' };
const settings = f => `${FORMATS[f][0]} data bits, ${PARITY[FORMATS[f][1]]} parity, 1 stop bit`;
const HEX = 'Copy the bytes as hex instead. Many terminals have a hex view, for example RealTerm, CoolTerm and HTerm.';
const CRYSTALS = [8, 12, 16, 20, 24, 25, 26, 40];
export function decodeUart(input, rate = 115200, rx = '8N1', as = 'auto') {
  const src = readInput(input, as), summary = [], add = (level, title, text, checks = []) => summary.push({ level, title, text, checks });
  if (src.error) return { ok: false, message: src.error, checks: src.lost ? [HEX] : src.hex ? ['Correct it, or copy the bytes again.', 'If this is text and not hex, choose "Text" as the input.'] : [] };
  if (src.pulse !== undefined) {
    const baud = 1 / src.pulse, near = nearest(baud), off = Math.abs(baud / near - 1) * 100;
    add('info', off < 4 ? `Probably ${n(near)} baud` : `${n(Math.round(baud))} baud is not a usual rate`, `If one bit lasts ${+(src.pulse * 1e6).toPrecision(4)} \u00b5s, the rate is ${n(Math.round(baud))} baud. The nearest usual rate is ${n(near)}, ${off.toFixed(1)}% away.`, ['Use the shortest pulse of a longer message. Any other pulse can be several bits long.', 'A capital "U" (0x55) changes the level on every bit, so it is the best character to send for this.']);
    return { ok: true, summary, kind: 'pulse' };
  }
  if (src.edges) return edgeReport(fromEdges(src.edges), summary, add);
  const b = src.bytes, base = { ok: true, summary, bytes: b, how: src.how, kind: 'bytes' };
  base.note = src.how === 'hex' ? `Read as ${b.length} hex byte${b.length === 1 ? '' : 's'}.${src.left?.length ? ` Not part of the data: ${src.left.join(', ')}.` : ''}${src.gap ? ` The addresses jump at line ${src.gap}, so bytes may be missing there.` : ''}` : src.how === 'text' ? `Read as ${b.length} characters of text.` : `Read as ${b.length} bytes from a file.`;
  if (b.every(x => x === b[0]) && b.length > 1) { add('info', `Every byte is ${b[0].toString(16).toUpperCase().padStart(2, '0')}`, b[0] === 0 ? 'The line is held low, or the sender is much slower than your setting.' : b[0] === 255 ? 'The line is high almost all the time. That is often noise on an open input, or a sender much faster than your setting.' : 'One repeated value says nothing about the settings.', b[0] === 0 ? ['Check that TX goes to RX, and that both sides share ground.', 'Try a slower rate, such as 9600.'] : b[0] === 255 ? ['Check that TX goes to RX, and that both sides share ground.', 'Try a faster rate.'] : ['Paste a longer message with different characters.']); return base; }
  if (b.length < 6) { add('info', 'Too few bytes', `${b.length} byte${b.length === 1 ? ' is' : 's are'} not enough to work out the settings. Paste at least 10, better 30.`); return base; }
  // A right checksum proves the settings, whatever the content is
  if (rx[0] === '8') { const m = decodeModbus(Array.from(b, x => x.toString(16).padStart(2, '0')).join(' ')); if (m.ok && m.frames.some(f => f.kind === 'RTU' && !f.badCrc && f.fits.length)) { add("good", "Your settings are right", "The bytes contain a Modbus RTU frame with a right checksum. With a wrong baud rate or parity, that is practically impossible.", ['Paste the same bytes into the Modbus decoder to read the frame.']); return base; } }
  if (b.length < 12 && b.every(v => (v >= 32 && v < 127) || v === 10 || v === 13 || v === 9)) { add('info', 'Readable, but too short to be sure', `All ${b.length} bytes are readable characters at ${n(rate)} baud, ${rx}, so your settings are probably right. With so few bytes it can also be chance.`, ['Paste at least 12 bytes, better 30.']); return base; }
  // At the right rate, nothing has to be searched: either the bytes are text, or they are text plus a parity bit
  if (rx[0] === '8' && b.length >= 12) {
    const plain = v => (v >= 32 && v < 127) || v === 10 || v === 13 || v === 9 || v === 27, few = l => l.filter(x => !x).length <= l.length / 40, ones = v => { let k = 0; while (v) { k ^= v & 1; v >>= 1; } return k; }, all = [...b];
    if (few(all.map(plain))) { add('good', 'Your settings are right', `The bytes are readable text at ${n(rate)} baud, ${rx}.${rx === '8N1' ? ' 8E1 or 8O1 would give the same bytes, but then your UART would report framing errors.' : ''}`); return { ...base, good: true }; }
    for (const [f, want] of [['7E1', 0], ['7O1', 1]]) if (few(all.map(v => plain(v & 127) && ones(v) === want))) { add('bad', `The sender uses ${f}`, 'The baud rate is right, but the data has only 7 bits. The top bit of every byte you see is the parity bit.', [`Set your receiver to ${settings(f)}.`]); return { ...base, good: true, text: String.fromCharCode(...all.map(v => v & 127)) }; }
  }
  const g = guess(b, rate, rx), a = g.groups[0], fits = x => x.cost < 6.6 && x.noise < .08, good = !!a && a.p > .95 && g.chance < .001 && fits(a), slow = good && a.baud < rate * .45; Object.assign(base, { guess: g, good });
  if (good && a.baud === rate && !a.inverted) {
    if (a.formats.includes(rx)) { const rest = a.formats.filter(f => f !== rx); add('good', 'Your settings are right', `The bytes are readable text at ${n(rate)} baud, ${rx}.${rest.length ? ` ${or(rest)} would give the same bytes, but then your UART would report framing errors.` : ''}`); }
    else if (a.formats[0][0] === '7' && rx[0] === '8') add('bad', `The sender uses ${or(a.formats)}`, 'The baud rate is right, but the data has only 7 bits. The top bit of every byte you see is the parity bit.', [`Set your receiver to ${settings(a.formats[0])}.`]);
    else add('bad', `The sender uses ${or(a.formats)}`, `The baud rate is right, but you are reading with ${rx}.`, [`Set your receiver to ${settings(a.formats[0])}.`]);
  } else if (good) {
    if (g.odd) {
      const q = a.baud / rate, k = CRYSTALS.flatMap(x => CRYSTALS.map(y => [x, y])).filter(([x, y]) => x !== y && Math.abs(x / y / q - 1) < .025)[0];
      add('bad', `The sender runs at about ${n(+a.baud.toPrecision(2))} baud`, `This is not a usual rate, so the clock of the sender is probably set up wrongly.${k ? ` If the sender should use ${n(rate)}, the ratio fits a ${k[0]} MHz crystal where the firmware expects ${k[1]} MHz.` : ''}`, ['Check the crystal frequency in the firmware: HSE_VALUE on STM32, F_CPU on AVR, or the clock node in the devicetree.', 'Check the clock source of the UART and the PLL settings.']);
    } else if (a.baud !== rate) add('bad', `The sender probably uses ${n(a.baud)} baud`, `You are reading at ${n(rate)}.${slow ? ' The difference is too large to be sure about the data format.' : ` The format is ${or(a.formats)}.`}${a.inverted ? ' The signal is also inverted.' : ''}`, [`Set your receiver to ${n(a.baud)} baud, ${slow || a.formats.includes('8N1') ? '8N1' : a.formats[0]}.${slow ? ' If the text is still wrong, paste the new bytes here.' : ''}`, ...(a.inverted ? ['Use an inverting adapter, or turn on RX inversion.'] : [])]);
    else add('bad', 'The signal is inverted', `The baud rate ${n(rate)} is right, but high and low are exchanged.`, ['An RS-232 line on a logic-level input looks like this. RS-232 voltages can also damage the input, so use a level converter such as a MAX3232.', 'If the levels are safe, turn on RX inversion in your UART or USB adapter.']);
    if (g.dropped) summary[0].text += ' Your program seems to drop bytes that have a framing error.';
    if (a.sure > .75) base.text = a.text;
  } else {
    const list = g.chance < .01 ? g.groups.filter(x => x.p > .05 && fits(x)).slice(0, 3) : [];
    if (list.length > 1) add('info', 'More than one setting fits', `These fit about equally well: ${list.map(x => `${n(x.baud)} baud${x.inverted ? ', inverted' : ''}`).join('; ')}.`, ['Paste more bytes.', 'Or try these settings one after another.']);
    else add('info', 'The settings cannot be worked out from these bytes', 'They do not fit readable text at any setting that was tested. The sender may be faster than your setting, or it may send binary data.', ['Set your terminal to a faster rate, first 115200 and then 921600, and paste the new bytes. Reading too fast keeps most of the signal. Reading too slowly loses it.', 'For binary data such as Modbus, paste the bytes into the Modbus decoder. A right checksum proves that the settings are right.', 'With a logic analyser, export the edges as CSV and paste them here. Then the rate is measured.']);
  }
  return base;
}
function edgeReport(m, summary, add) {
  if (m.error) return { ok: false, message: m.error, checks: [] };
  const base = { ok: true, summary, kind: 'edges', edges: m, how: 'edges' }, us = +(m.bit * 1e6).toPrecision(4);
  if (m.jitter > .12) { add('info', 'This does not look like a UART signal', `The pulses are not multiples of one bit time. The shortest are about ${us} \u00b5s long.`, ['Check that the right channel was exported.', 'Record with at least 4 samples per bit, better 10.']); return base; }
  const off = Math.abs(m.off * 100), usual = off < 3, f = m.fit, name = or(f.map(x => x.name)), rate = usual ? m.near : Math.round(m.baud);
  add(f.length && usual ? 'good' : 'info', `${n(rate)} baud${f.length ? `, ${name}` : ''}${m.inverted ? ', inverted' : ''}`, `One bit lasts ${us} \u00b5s. That is ${n(Math.round(m.baud))} baud${usual ? `, ${off.toFixed(1)}% from ${n(m.near)}` : ', which is not a usual rate'}.${f.length ? ` All ${f[0].bytes.length} characters have a valid frame.` : ''}`, [...(!usual ? ['Check the clock settings of the sender. A wrong crystal value in the firmware gives rates like this.'] : off > 2 ? ['An error above 2% is risky. As a rule of thumb, both sides together should stay below 4%.'] : []), ...(m.inverted ? ['The line is low between characters. A normal UART line is high.'] : [])]);
  if (!f.length) add('bad', 'No data format fits without errors', 'In every format that was tried, some characters have a wrong stop bit or parity bit.', ['Check that the recording does not start in the middle of a character, and that only one device drives the line.']);
  if (f.length) base.bytes = Uint8Array.from(f[0].bytes); return base;
}
