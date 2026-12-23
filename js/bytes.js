// Finds hex bytes in log lines. Shared by the Modbus and UART pages.
const TOKEN = /(?:0x|\\x)?([0-9a-f]{2,})/gi;
// Time stamps and counters look like hex, so they are removed first
export const withoutStamps = s => s.replace(/\d{4}-\d\d-\d\d[T ]?/g, ' ').replace(/(?<![:\da-f])\d\d?:\d\d:\d\d(?:[.,]\d{1,9})?Z?(?![:\da-f])/gi, ' ').replace(/[[(]\s*\d+(?:\.\d+)?\s*(?:m?s)?\s*[\])](?=.*[0-9a-f]{2}[\s,][0-9a-f]{2})/gi, m => (/^[[(]\s*\d\d\s*[\])]$/.test(m) ? m : ' '));
// The longest run of hex bytes in one line, or null
export function hexRun(line) {
  const s = withoutStamps(line); let best = null;
  for (const m of s.matchAll(/(?<![\w.])(?:(?:0x|\\x)?[0-9a-f]{2,}(?:[\s,;:[\]<>{}|-]+|(?=\\x)|$))+/gi)) {
    if (/\w/.test(s[m.index + m[0].length] || '') && !/[\s,;:[\]<>{}|-]$/.test(m[0])) continue;
    const t = [...m[0].matchAll(TOKEN)].map(x => x[1]); if (t.some(x => x.length % 2)) continue;
    const digits = t.join(''), single = t.length === 1 && t[0].length < 6; if (single && !/^\s*(0x|\\x)/i.test(m[0])) continue;
    if (!best || digits.length > best.digits.length) best = { digits, tokens: t, before: s.slice(0, m.index), after: s.slice(m.index + m[0].length) };
  }
  if (!best) return null;
  return { ...best, bytes: Uint8Array.from(best.digits.match(/../g), x => parseInt(x, 16)) };
}
export const hex2 = v => v.toString(16).toUpperCase().padStart(2, '0');
export const hex4 = v => v.toString(16).toUpperCase().padStart(4, '0');
export const show = b => Array.from(b, hex2).join(' ');

/* ---------- hex dumps ---------- */
// Nothing in here drops input silently. An address or a text column is left out only after it was recognised:
// the text column must show the same characters as the bytes before it.
const SEP = /[\s,;:[\]<>{}"'()-]+/;
const list = s => s.replace(/0x|\\x/gi, ' $&').split(SEP).filter(Boolean);
function digitsOf(token) { const m = token.match(/^(0x|\\x)?([0-9a-f]+)$/i); if (!m) return null; const d = m[1] && m[2].length === 1 ? '0' + m[2] : m[2]; return d.length % 2 ? null : d; }
function pure(s) { const t = list(s), d = t.map(digitsOf); return t.length && !d.includes(null) ? Uint8Array.from(d.join('').match(/../g), x => parseInt(x, 16)) : null; }
function columnFits(raw, b) {
  const same = (c, framed) => {
    c = c.trimEnd(); if (c.length === b.length + 1 && c[8] === ' ') c = c.slice(0, 8) + c.slice(9); if ((!c && !framed) || c.length > b.length) return false; // some tools leave a gap after 8
    return b.every((v, i) => { const ch = c[i] ?? ' '; return v > 32 && v < 127 ? ch === String.fromCharCode(v) : v === 32 ? ch === ' ' || ch === '.' : !/[0-9a-z]/i.test(ch); });
  };
  const pipe = raw.match(/^\s*\|(.*?)\|?\s*$/) || raw.match(/^\s*>(.*)<\s*$/); if (pipe && same(pipe[1], true)) return true;
  for (let k = 1; k <= raw.length && /\s/.test(raw[k - 1]); k++) if (same(raw.slice(k))) return true;
  return false;
}
function body(s, sure) {
  const all = pure(s);
  for (let i = 2; i < s.length && i < 400; i++) { if (/[\s|]/.test(s[i - 1]) || !/^(\s\s|\s*[|>])/.test(s.slice(i, i + 9))) continue; const b = pure(s.slice(0, i)); if (b && (!all || sure || b.length >= 8) && columnFits(s.slice(i), b)) return { bytes: b, column: true }; }
  return all && { bytes: all, column: false };
}
// One line of a dump: { offset, bytes, column }, or null if it is not only hex. next: the address that would continue the dump
export function dumpLine(s, next = null) {
  const m = s.match(/^\s*(?:0x)?([0-9a-f]{4,16})(:?)\s+(?=\S)/i);
  if (m) { const at = parseInt(m[1], 16), r = body(s.slice(m[0].length), true); if (r && (m[2] || r.column || at === 0 || at === next)) return { offset: at, ...r }; }
  const r = body(s, false); return r && { offset: null, ...r };
}
// A whole text: { bytes, left } if it is hex, { bad } if it is meant to be hex but has a mistake, or null if it is something else
export function readHex(text) {
  const lines = text.split(/\r\n|\r|\n/).map((raw, i) => ({ raw, n: i + 1 })).filter(l => l.raw.trim()), out = [], left = new Set(); let next = null, ok = lines.length > 0, first = null, gap = null;
  const tidy = s => withoutStamps(s).replace(/^\s*(?:rx|tx|recv|received|send|sent|<+|>+)\s*[:>]?\s+/i, '');
  for (const [i, l] of lines.entries()) {
    if (l.raw.trim() === '*') return { bad: `Line ${l.n} is a "*". The dump leaves out repeated lines there. Create it again without that, for example with hexdump -v.` };
    if (i && i === lines.length - 1 && next !== null && /^\s*[0-9a-f]{4,16}\s*$/i.test(l.raw) && parseInt(l.raw, 16) === next) continue; // hexdump ends with the total length
    let d = dumpLine(l.raw, next); if (!d) { const t = tidy(l.raw); d = t !== l.raw ? dumpLine(t, next) : null; if (d) left.add('time stamps and labels'); }
    if (!d) { ok = false; break; }
    if (d.offset !== null) { left.add('addresses'); if (next !== null && d.offset !== next && !gap) gap = l.n; if (first === null) first = d.offset; next = d.offset + d.bytes.length; } else next = null;
    if (d.column) left.add('text column'); out.push(...d.bytes);
  }
  if (ok) { const one = lines.length === 1 && list(lines[0].raw); if (one && one.length === 1 && !left.size && !/^(0x|\\x)/i.test(one[0]) && one[0].length < 7) return null; return { bytes: Uint8Array.from(out), left: [...left], gap }; }
  // Mostly bytes, but not all: say where the mistake is instead of taking it for text
  const all = lines.flatMap(l => list(tidy(l.raw)).map((t, i) => ({ t, i: i + 1, n: l.n }))), good = all.filter(x => /^(0x|\\x)?[0-9a-f]{2}$/i.test(x.t)).length, wrong = all.find(x => !digitsOf(x.t));
  if (wrong && good >= 4 && good >= all.length * .6) return { bad: `"${wrong.t.slice(0, 20)}" is not a hex byte (line ${wrong.n}, item ${wrong.i}).` };
  if (all.length === 1 && /^[0-9a-f]{7,}$/i.test(all[0].t) && /\d/.test(all[0].t) && /[a-f]/i.test(all[0].t)) return { bad: `This has ${all[0].t.length} hex digits. A byte needs two, so one is missing or too many.` };
  return null;
}
/* ---------- files ---------- */
export function isText(d) { try { const t = new TextDecoder('utf-8', { fatal: true }).decode(d); return !/[\0-\x08\x0e-\x1a\x1c-\x1f]/.test(t); } catch { return false; } }
// A DER file: one SEQUENCE with a length that fits the file
export function isDer(d) {
  if (d.length < 4 || d[0] !== 0x30 || isText(d)) return false; if (d[1] < 0x80) return d[1] + 2 <= d.length; if (d[1] === 0x80) return true;
  const n = d[1] & 0x7f; if (n > 4 || d.length < 2 + n) return false; let len = 0; for (let i = 0; i < n; i++) len = len * 256 + d[2 + i]; return 2 + n + len <= d.length;
}
