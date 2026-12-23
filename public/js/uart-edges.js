// Measures a UART signal from logic analyser edges: [[seconds, level], ...].
// The bit time is measured, and the frame format is the one without errors. Nothing is assumed about the content.
import { RATES } from './uart.js';
const odd = v => { let n = 0; while (v) { n ^= v & 1; v >>= 1; } return n; };
export const nearest = baud => RATES.reduce((a, b) => (Math.abs(b / baud - 1) < Math.abs(a / baud - 1) ? b : a));
export function fromEdges(ev) {
  const e = ev.filter((x, i) => i === 0 || x[1] !== ev[i - 1][1]); if (e.length < 8) return { error: 'There are too few edges. At least a few characters are needed.' };
  const w = e.slice(1).map((x, i) => x[0] - e[i][0]); if (w.some(x => !(x > 0))) return { error: 'The times do not increase from line to line.' };
  let bit = [...w].sort((a, b) => a - b)[Math.floor(w.length * .05)];
  // Refine with every pulse up to 10 bits long. Long pulses measure the bit time more exactly.
  for (let n = 0; n < 6; n++) { let a = 0, b = 0; for (const x of w) { const k = Math.round(x / bit); if (k >= 1 && k <= 10 && (n < 2 || Math.abs(x / bit - k) < .2)) { a += x * k; b += k * k; } } bit = a / b; }
  const errs = w.filter(x => x < bit * 10.4).map(x => Math.abs(x / bit - Math.round(x / bit))), jitter = errs.sort((a, b) => a - b)[errs.length >> 1]; // half of the pulses are better than this, so pauses do not matter
  const rest = [0, 0]; w.forEach((x, i) => { if (x > bit * 10.5) rest[e[i][1]]++; });
  const inverted = rest[0] !== rest[1] ? rest[0] > rest[1] : e[0][1] === 0;
  const lv = e.map(([t, v]) => [t, inverted ? v ^ 1 : v]);
  const at = t => { if (t < lv[0][0]) return 1; let a = 0, b = lv.length - 1; while (a < b) { const m = (a + b + 1) >> 1; if (lv[m][0] <= t) a = m; else b = m - 1; } return lv[a][1]; };
  const frames = (bits, par) => {
    const out = []; let i = 1, bad = 0;
    while (i < lv.length) {
      if (lv[i][1] !== 0) { i++; continue; }
      const t0 = lv[i][0], s = k => at(t0 + (k + .5) * bit); let v = 0, end = bits + 1, wrong = false; for (let k = 0; k < bits; k++) v |= s(k + 1) << k;
      if (par !== 'N') { if (s(end) !== (odd(v) ^ (par === 'E' ? 0 : 1))) wrong = true; end++; }
      if (!s(end)) wrong = true; if (wrong) bad++; out.push(v);
      const stop = t0 + (end + .5) * bit; while (i < lv.length && lv[i][0] < stop) i++;
    }
    return { bytes: out, bad };
  };
  const all = [[8, 'N'], [7, 'E'], [7, 'O'], [7, 'N'], [8, 'E'], [8, 'O']].map(([bits, par]) => ({ name: `${bits}${par}1`, bits, par, ...frames(bits, par) })), clean = all.filter(f => !f.bad && f.bytes.length), is = n => clean.find(f => f.name === n);
  // 7E1 data also reads as 8N1 without an error, with the parity as top bit. A parity that is right on many different characters is no accident.
  const proven = f => f && f.bytes.length >= 8 && new Set(f.bytes).size > 4; let fit;
  const seven = [is('7E1'), is('7O1')].filter(Boolean), eight = [is('8E1'), is('8O1')].filter(Boolean);
  if (seven.length === 1 && proven(seven[0])) fit = seven; else if (is('8N1')) fit = [is('8N1'), ...seven]; else if (eight.length === 1 && proven(eight[0])) fit = eight; else fit = clean;
  const baud = 1 / bit, near = nearest(baud);
  return { baud, near, off: baud / near - 1, bit, jitter, inverted, fit, all };
}
