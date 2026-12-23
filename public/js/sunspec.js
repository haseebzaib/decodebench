// SunSpec Modbus: finds the "SunS" marker in register values and decodes the models after it.
// The model definitions are the official ones. See sunspec-models.js.
import { MODELS } from './sunspec-models.js';
export const END = 0xffff, BASES = [0, 40000, 50000];
const big = (r, a, n) => { let v = 0n; for (let i = 0; i < n; i++) v = (v << 16n) | BigInt(r[a + i]); return v; };
const signed = (v, bits) => (v >> BigInt(bits - 1) ? v - (1n << BigInt(bits)) : v);
const dv = new DataView(new ArrayBuffer(8));
export function float32(hi, lo) { dv.setUint16(0, hi); dv.setUint16(2, lo); return dv.getFloat32(0); }
export function float64(a, b, c, d) { [a, b, c, d].forEach((x, i) => dv.setUint16(i * 2, x)); return dv.getFloat64(0); }
export const shortFloat = v => (Number.isFinite(v) ? String(+v.toPrecision(7)) : String(v));
export function text(regs) { const b = []; for (const r of regs) b.push(r >> 8, r & 255); let n = b.length; while (n && !b[n - 1]) n--; return new TextDecoder().decode(Uint8Array.from(b.slice(0, n))).replace(/[\u0000-\u001f\u007f\ufffd]/g, '\u00b7'); }
// raw * 10^sf without rounding
export function scaled(raw, sf) {
  let s = (raw < 0n ? -raw : raw).toString(); const sign = raw < 0n ? '-' : '';
  if (sf >= 0) return sign + (raw === 0n ? '0' : s + '0'.repeat(sf));
  s = s.padStart(-sf + 1, '0'); const i = s.length + sf; return `${sign}${s.slice(0, i)}.${s.slice(i)}`;
}
const NONE = { int16: 0x8000n, uint16: 0xffffn, enum16: 0xffffn, bitfield16: 0xffffn, count: 0xffffn, sunssf: 0x8000n, acc16: 0n, int32: 0x80000000n, uint32: 0xffffffffn, enum32: 0xffffffffn, bitfield32: 0xffffffffn, acc32: 0n, ipaddr: 0n, int64: 1n << 63n, uint64: (1n << 64n) - 1n, acc64: 0n, ipv6addr: 0n };
// One point: { raw } plus none (not implemented), names (enum or bits), text, number
function read(p, r, a) {
  const [, type, size, , , , symbols] = p, v = big(r, a, size), bits = size * 16;
  if (type === 'string') { const t = text(r.slice(a, a + size)); return { text: t, none: !t }; }
  if (type === 'float32' || type === 'float64') { const f = type === 'float32' ? float32(r[a], r[a + 1]) : float64(...r.slice(a, a + 4)); return { raw: v, none: Number.isNaN(f), float: f }; }
  if (type === 'eui48') { const h = v.toString(16).padStart(16, '0').slice(4); return { raw: v, none: h === 'f'.repeat(12) || /^0+$/.test(h), text: h.match(/../g).join(':').toUpperCase() }; }
  if (type === 'ipaddr') return { raw: v, none: v === 0n, text: [r[a] >> 8, r[a] & 255, r[a + 1] >> 8, r[a + 1] & 255].join('.') };
  if (type === 'ipv6addr') return { raw: v, none: v === 0n, text: v.toString(16).padStart(32, '0').match(/.{4}/g).join(':') };
  const out = { raw: /^(int|sunssf)/.test(type) ? signed(v, bits) : v, none: v === NONE[type] };
  if (/^enum/.test(type) && symbols) out.names = [(symbols || []).find(s => BigInt(s[0]) === v)?.[1] ?? 'not in the model'];
  if (/^bitfield/.test(type)) { out.names = []; for (let i = 0; i < bits; i++) if (v >> BigInt(i) & 1n) out.names.push((symbols || []).find(s => s[0] === i)?.[1] ?? `bit ${i}`); }
  return out;
}
const sizeOf = g => g[2].reduce((n, p) => n + p[2], 0);
const fixedSize = g => { if ((g[3] || []).some(x => typeof x[1] !== 'number' || x[1] === 0)) return null; let n = sizeOf(g); for (const x of g[3] || []) { const s = fixedSize(x); if (s === null) return null; n += s * x[1]; } return n; };
// Decodes the registers of one model, header included
export function decodeModel(id, regs) {
  const def = MODELS[id], points = [], problems = [], end = regs.length; if (!def) return { id, label: null, points, problems };
  function group(g, at, scope, path) {
    const mine = {}, chain = [mine, ...scope], start = points.length;
    for (const p of g[2]) {
      if (at + p[2] > end) { if (p[1] !== 'pad') problems.push(`The model ends before ${path}${p[0]}`); return null; }
      const x = { name: path + p[0], label: p[3] || p[0], type: p[1], size: p[2], units: p[4] || '', offset: at, sfName: p[5], hex: regs.slice(at, at + p[2]), ...read(p, regs, at) };
      mine[p[0]] = x; at += p[2]; if (p[1] !== 'pad') points.push(x);
    }
    for (const x of points.slice(start)) scale(x, chain);
    for (const [i, sub] of (g[3] || []).entries()) {
      let n = sub[1]; const dyn = typeof n === 'string';
      if (dyn) { const c = chain.map(s => s[n]).find(Boolean); n = !c || c.none ? 0 : Number(c.raw); }
      else if (n === 0) { const s = fixedSize(sub), left = end - at; if (!s) { problems.push('The size of a repeating block is not known'); return null; } n = Math.floor(left / s); }
      for (let k = 0; k < n; k++) { const many = dyn || sub[1] !== 1, next = group(sub, at, chain, `${path}${sub[0]}${many ? `[${k + 1}]` : ''}.`); if (next === null) return null; at = next; }
    }
    return at;
  }
  const done = group(def[1], 0, [], ''), left = done === null ? 0 : end - done;
  if (left > 0) problems.push(`${left} register${left === 1 ? '' : 's'} at the end ${left === 1 ? 'is' : 'are'} not part of the standard model`);
  return { id, label: def[0], points, problems };
}
function scale(x, chain) {
  if (x.sfName === undefined || x.sfName === null || x.raw === undefined || x.float !== undefined) return;
  let sf = x.sfName;
  if (typeof sf === 'string') { const s = chain.map(c => c[sf]).find(Boolean); if (!s || s.none) { x.noScale = x.sfName; return; } sf = Number(s.raw); if (sf < -10 || sf > 10) { x.noScale = x.sfName; x.badScale = sf; return; } }
  x.sf = sf; x.value = scaled(x.raw, sf);
}
export const valueText = x => {
  if (x.none) return 'not implemented';
  if (x.names) return x.type.startsWith('enum') ? `${x.names[0]} (${x.raw})` : x.names.length ? x.names.join(', ') : 'no bit set';
  if (x.text !== undefined) return x.text;
  const n = x.float !== undefined ? shortFloat(x.float) : x.value ?? x.raw.toString();
  return `${n}${x.units ? ` ${x.units}` : ''}${x.noScale ? ` (raw: ${x.badScale !== undefined ? `scale factor ${x.noScale} is ${x.badScale}, outside -10 to 10` : `scale factor ${x.noScale} is not available`})` : ''}`;
};
// map: register address -> value. Returns null if there is no SunSpec data in it.
export function findSunSpec(map) {
  const addrs = [...map.keys()].sort((a, b) => a - b), has = (a, n) => { for (let i = 0; i < n; i++) if (!map.has(a + i)) return false; return true; }, get = (a, n) => Array.from({ length: n }, (_, i) => map.get(a + i));
  const base = addrs.find(a => map.get(a) === 0x5375 && map.get(a + 1) === 0x6e53), models = [], seen = new Set(); let ended = false, stopped = null, badEnd = null, openEnd;
  const swapped = addrs.find(a => map.get(a) === 0x7553 && map.get(a + 1) === 0x536e);
  const chain = (a, sure) => { while (has(a, 2)) {
    const id = map.get(a), len = map.get(a + 1); if (id === END) { if (len === 0) ended = true; else if (sure) badEnd = { at: a, len }; return; }
    if (seen.has(a)) return; if (!sure && !fits(id, len)) return; if (id === 0 || len === 0) { stopped = { at: a, id, len }; return; }
    let n = 0; while (n < len + 2 && map.has(a + n)) n++;
    const whole = n === len + 2, m = whole ? decodeModel(id, get(a, n)) : { id, label: MODELS[id]?.[0] ?? null, points: [], problems: [`Only ${n} of ${len + 2} registers are in the log`], partial: true };
    seen.add(a); models.push({ ...m, address: a, length: len, whole, vendor: id >= 64000 }); a += len + 2;
  } if (map.get(a) === END) openEnd = a; else if (sure) stopped = { at: a }; };
  if (base !== undefined) chain(base + 2, true);
  // A log often starts in the middle. A block that begins with a model number and exactly its length is enough.
  else for (const a of addrs) if (!map.has(a - 1) && has(a, 2) && !seen.has(a) && fits(map.get(a), map.get(a + 1))) chain(a, false);
  if (base === undefined && !models.length) return swapped !== undefined ? { swapped, models } : null;
  return { base, models, ended, stopped, badEnd, openEnd };
}
function fits(id, len) {
  const d = MODELS[id]; if (!d || !len) return false; if (id === 1) return len === 65 || len === 66;
  const s = fixedSize(d[1]); if (s !== null) return len === s - 2;
  const rep = (d[1][3] || []); if (rep.length !== 1 || rep[0][1] !== 0) return false; const one = fixedSize(rep[0]), rest = len + 2 - sizeOf(d[1]); return !!one && rest > 0 && rest % one === 0;
}
