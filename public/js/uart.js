// Works out which UART settings the sender used. No DOM in here, so the tests can import it.
//
// From received bytes: for every possible sender setting, how likely is it that readable text sent that way
// arrives as exactly these bytes? The receiver is simulated bit by bit, with its framing errors. The score is
// compared with plain chance, so binary data or too few bytes give "not known" and not a wrong answer.
// From edge times: the bit time is measured, and the frame format is the one without errors.
export const RATES = [300, 600, 1200, 2400, 4800, 9600, 14400, 19200, 28800, 31250, 38400, 57600, 74880, 76800, 100000, 115200, 125000, 230400, 250000, 256000, 460800, 500000, 921600, 1000000, 1500000, 2000000, 3000000];
const USUAL = { 9600: 6, 115200: 8, 19200: 3, 38400: 3, 57600: 3, 4800: 2, 2400: 1.5, 1200: 1, 230400: 1.5, 460800: 1.5, 921600: 2, 74880: 1 };
export const FORMATS = { '8N1': [8, 'N'], '7E1': [7, 'E'], '7O1': [7, 'O'], '8E1': [8, 'E'], '8O1': [8, 'O'] };
export const NAMES = ['NUL', 'SOH', 'STX', 'ETX', 'EOT', 'ENQ', 'ACK', 'BEL', 'BS', 'TAB', 'LF', 'VT', 'FF', 'CR', 'SO', 'SI', 'DLE', 'DC1 (XON)', 'DC2', 'DC3 (XOFF)', 'DC4', 'NAK', 'SYN', 'ETB', 'CAN', 'EM', 'SUB', 'ESC', 'FS', 'GS', 'RS', 'US'];
export const charName = b => (b < 32 ? NAMES[b] : b === 32 ? 'space' : b === 127 ? 'DEL' : b < 127 ? String.fromCharCode(b) : 'not ASCII');

// How often each character appears, roughly: in firmware logs, and in output that is mostly numbers
const LOG = new Float64Array(128), NUMBERS = new Float64Array(128); {
  const into = P => (s, total, w) => { const v = [...s].map((c, i) => (w ? w[i] : 1)), sum = v.reduce((a, b) => a + b, 0); [...s].forEach((c, i) => { P[c.charCodeAt(0)] += total * v[i] / sum; }); };
  let put = into(LOG);
  put('etaoinsrhldcumfpgwybvkxjqz', .5, [12, 9, 8, 7.5, 7, 6.7, 6.3, 6, 5, 4.5, 4, 3, 2.8, 2.6, 2.3, 2, 2, 1.8, 1.8, 1.5, 1, .8, .4, .3, .2, .2]);
  put('ABCDEFGHIJKLMNOPQRSTUVWXYZ', .1); put('0123456789', .13, [3, 2, 1.5, 1, 1, 1, 1, 1, 1, 1]); put(' ', .12); put('\r\n', .05); put(':=.,-_[]()/%"\'<>+*#', .09); put('!$&;?@\\^`{|}~\t\x1b', .01);
  put = into(NUMBERS); put('0123456789', .62, [2, 1, 1, 1, 1, 1, 1, 1, 1, 1]); put('.,', .14); put('+-: ;=\t', .1); put('\r\n', .1); put('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ', .035); put('!"#$%&\'()*/<>?@[\\]^_`{|}~', .005);
}
const log2 = Math.log2, odd = v => { let n = 0; while (v) { n ^= v & 1; v >>= 1; } return n; };
// mass[depth][prefix]: how likely the first bits of a character are. Impossible beginnings are dropped early.
const TEXTS = [LOG, NUMBERS].map(P => ({ P, MASS: Array.from({ length: 9 }, (_, d) => { const m = new Float64Array(1 << d); for (let c = 0; c < 128; c++) m[c & ((1 << d) - 1)] += P[c]; return m; }) }));

// One bit of the sender passes the receiver. Times are in bits of the sender, 0 is the start of this bit.
// A state is { s: start of the frame or null while waiting, f: when waiting began, k: next sample, d: frame will be dropped, i: bytes so far, w: weight, fe: framing error seen }
// mode is what the receiver does after a framing error: 0 waits for the next edge, 1 takes the low level as a new start bit, 2 drops the byte
const mk = (s, f, k, d, i, w, fe) => ({ s, f, k, d, i, w, fe });
function advance(st, prev, lv, cfg, bytes, out) {
  const { r, bits, last, mode } = cfg, todo = [st];
  while (todo.length) {
    const c = todo.pop();
    if (c.s === null) {
      if (prev === 1 && lv === 0 && c.f <= 0) { if (mode === 2) todo.push(mk(0, 0, 0, 1, c.i, c.w, c.fe)); todo.push(mk(0, 0, 0, 0, c.i, c.w, c.fe)); } else { c.f = c.f > 1 ? c.f - 1 : 0; out.push(c); }
      continue;
    }
    const t = c.s + (c.k + .5) * r, slack = Math.min(.25, r * .06 + (t - c.s) * .015);
    if (t >= 1 - slack && t >= slack) { c.s -= 1; out.push(c); continue; }
    const both = t < slack && prev !== lv && c.k > 0;
    for (const v of both ? [0, 1] : [lv]) {
      const w = both ? c.w * .5 : c.w, f = both && v === prev ? 0 : Math.max(t, 0);
      if (c.k === 0) todo.push(v ? mk(null, f, 0, c.d, c.i, w, c.fe) : mk(c.s, 0, 1, c.d, c.i, w, c.fe));
      else if (c.k <= bits) { if (c.d || ((bytes[c.i] >> (c.k - 1)) & 1) === v) todo.push(mk(c.s, 0, c.k + 1, c.d, c.i, w, c.fe)); }
      else if (c.k < last) todo.push(mk(c.s, 0, c.k + 1, c.d, c.i, w, c.fe));
      else if (c.d) { if (!v) todo.push(mk(null, f, 0, 0, c.i, w, c.fe)); }
      else if (v || mode !== 2) {
        const n = mk(null, f, 0, 0, c.i + 1, w, c.fe); if (!v) { n.fe = 1; if (mode === 1) { n.s = t - .5 * r; n.k = 1; } }
        (n.i === bytes.length ? out : todo).push(n);
      }
    }
  }
}
// Probability (log2) that text with this setting arrives as these bytes, and the most likely text
export function score(bytes, tx, rx, limit = -Infinity) {
  const { P, MASS } = TEXTS[tx.kind || 0], r = tx.ratio, inv = tx.inverted ? 1 : 0, idle = 1 - inv, [tb, tp] = FORMATS[tx.format], [bits, par] = FORMATS[rx], N = bytes.length;
  const cfg = { r, bits, last: bits + (par === 'N' ? 1 : 2), mode: tx.mode || 0 }, pause = Math.ceil(12 * r) + 1;
  const run = (list, prev, lv) => { const out = []; for (const x of list) { if (x.i === N) out.push(x); else advance(mk(x.s, x.f, x.k, x.d, x.i, x.w, x.fe), prev, lv, cfg, bytes, out); } return out; };
  const key = c => (c.s === null ? c.i * 64 : c.i * 64 + 1 + c.k * 2 + c.d + Math.round((c.s + 400) * 32) / 1e6);
  let layer = [{ s: null, f: 0, k: 0, d: 0, i: 0, w: 1, fe: 0, back: null }], scale = 0, total = 0, best = null, framing = false;
  const steps = Math.ceil(N * Math.max(1, r) * 1.6) + 8;
  for (let n = 0; n < steps && layer.length; n++) {
    const next = new Map(), put = (c, from, ch) => {
      if (c.fe) framing = true;
      if (c.i === N) { const w = c.w * 2 ** scale; total += w; if (!best || w > best.w) best = { w, back: from, ch, top: 1, second: 0 }; return; }
      const k = key(c), o = next.get(k);
      if (!o) next.set(k, { s: c.s, f: c.f, k: c.k, d: c.d, i: c.i, fe: 0, w: c.w, top: c.w, second: 0, back: from, ch });
      else { o.w += c.w; if (c.w > o.top) { if (o.back === from && o.ch !== ch) o.second = o.top; else if (o.back !== from) o.second = 0; o.top = c.w; o.back = from; o.ch = ch; } else if (o.back === from && o.ch !== ch) o.second = Math.max(o.second, c.w); }
    };
    for (const st of layer) {
      put(mk(null, 0, 0, 0, st.i + 1, st.w * .001 / 256, 0), st, -2); // one disturbed byte
      const leaf = (list, prev, c) => {
        list = run(list, prev, idle); if (!list.length) return; for (const x of list) x.w *= P[c];
        const done = list.filter(x => x.i === N || (x.s === null && !inv)), open = list.filter(x => !done.includes(x)); for (const x of done) put(x, st, c);
        if (!open.length) return;
        for (const x of open) put(mk(x.s, x.f, x.k, x.d, x.i, x.w * .65, x.fe), st, c);
        for (const x of run(open, idle, idle)) put(mk(x.s, x.f, x.k, x.d, x.i, x.w * .05, x.fe), st, c);
        let q = open; for (let j = 0; j < pause && q.length; j++) q = run(q, idle, idle); for (const x of q) put(mk(null, 0, 0, 0, x.i, x.w * .3, x.fe), st, c);
      };
      const walk = (list, prev, depth, code) => {
        if (depth === tb) { if (tp === 'N') return leaf(list, prev, code); const p = (tp === 'E' ? odd(code) : odd(code) ^ 1) ^ inv; const l = run(list, prev, p); if (l.length) leaf(l, p, code); return; }
        for (const b of [0, 1]) { const c = code | (b << depth); if (!MASS[depth + 1][c]) continue; const l = run(list, prev, b ^ inv); if (l.length) walk(l, b ^ inv, depth + 1, c); }
      };
      const l = run([mk(st.s, st.f, st.k, st.d, st.i, st.w, 0)], idle, inv); if (l.length) walk(l, inv, 0, 0);
    }
    let list = [...next.values()]; if (!list.length) break;
    // Candidates that explained more bytes have paid more, so compare them per byte
    const gain = x => log2(x.w) + 8 * x.i; if (list.length > 24) list = list.map(x => [gain(x), x]).sort((a, b) => b[0] - a[0]).slice(0, 24).map(x => x[1]);
    let top = 0, far = 0, lead = -Infinity; for (const x of list) { if (x.w > top) top = x.w; if (x.i > far) far = x.i; const g = gain(x); if (g > lead) lead = g; } lead += scale;
    const e = Math.floor(log2(top)); scale += e; for (const x of list) { x.w *= 2 ** -e; x.top *= 2 ** -e; x.second *= 2 ** -e; }
    if (!total && (scale < limit || (far >= 8 && lead < (cfg.mode === 2 ? -45 : -14)))) return { bits: -Infinity, framing };
    if (scale < -1000) break;
    layer = list;
  }
  if (!total) return { bits: -Infinity, framing };
  const text = []; let sure = 0, cost = 0, noise = 0;
  for (let b = best; b && b.back; b = b.back) { if (b.ch < 0) { noise++; text.push('\ufffd'); continue; } const ok = b.second <= b.top * .2; if (ok) sure++; cost -= log2(P[b.ch]); text.push(ok ? String.fromCharCode(b.ch) : '?'); }
  const n = text.length - noise; return { bits: log2(total), text: text.reverse().join(''), sure: n ? sure / n : 0, cost: n ? cost / n : 99, noise: noise / text.length, framing };
}

// Reading much faster than the sender loses most of each character, and then the bytes cannot prove an inverted signal
const BLIND = .45, tag = h => `${h.baud}/${h.ratio >= BLIND && h.inverted ? 1 : 0}`;
// Every setting that was tried, best first. Each entry has the share of the total probability.
function rank(bytes, rate, rx, list, null_) {
  const seen = []; let best = -Infinity;
  for (const h of list) for (const kind of [0, 1]) for (const mode of h.modes || [0, 1]) {
    if (mode === 1 && !h.framing) break;
    const s = score(bytes, { ...h, ratio: h.baud / rate, mode, kind }, rx, Math.max(best - 60, null_ - 40)); if (mode !== 1) h.framing = s.framing;
    const v = s.bits + h.prior - (mode ? 1 : 0) - (kind ? 2 : 0); if (v === -Infinity) continue; if (v > best) best = v;
    seen.push({ ...h, ratio: h.baud / rate, mode, bits: v, text: s.text, sure: s.sure, cost: s.cost - (kind ? 1.2 : 0), noise: s.noise });
  }
  return seen.sort((a, b) => b.bits - a.bits);
}
function share(seen, null_) {
  const top = Math.max(null_, seen[0]?.bits ?? -Infinity), sum = 2 ** (null_ - top) + seen.reduce((a, h) => a + 2 ** (h.bits - top), 0), groups = new Map();
  for (const h of seen) { const g = groups.get(tag(h)) || { baud: h.baud, inverted: h.ratio >= BLIND ? h.inverted : null, p: 0, formats: new Map(), text: h.text, sure: h.sure, cost: h.cost, noise: h.noise, bits: h.bits }; const p = 2 ** (h.bits - top) / sum; g.p += p; g.formats.set(h.format, (g.formats.get(h.format) || 0) + p); groups.set(tag(h), g); }
  const out = [...groups.values()].sort((a, b) => b.p - a.p); for (const g of out) g.formats = [...g.formats].filter(([, p]) => p > g.p * .03).sort((a, b) => b[1] - a[1]).map(x => x[0]);
  return { groups: out, chance: 2 ** (null_ - top) / sum };
}
// What the same bytes cost if they are just data. Binary data repeats some values often, so a coder that learns the
// frequencies is a fairer rival than pure chance.
export function asData(bytes, width) {
  const count = new Map(); let bits = 0, n = 0; for (const b of bytes) { bits += log2((n + 2 ** width * .04) / ((count.get(b) || 0) + .04)); count.set(b, (count.get(b) || 0) + 1); n++; }
  return -Math.min(bits, width * bytes.length) - 1;
}
export function guess(all, rate, rx) {
  // The later steps are for rare cases. They are left out when the search already took long; the answer is then "not known".
  const began = Date.now(), quick = () => Date.now() - began < 5000;
  const bytes = all.slice(0, 90), width = FORMATS[rx][0], data = n => asData(bytes.slice(0, n), width), unknown = data(bytes.length);
  const prior = b => log2((USUAL[b] || .4) / 45), list = [];
  for (const baud of [rate, ...RATES.filter(b => b !== rate)]) { if (baud > rate * 2.2) continue; for (const f of baud > rate * 1.2 ? ['8N1'] : Object.keys(FORMATS)) for (const inverted of [false, true]) list.push({ baud, format: f, inverted, prior: prior(baud) + (baud === rate ? 1 : 0) + (f === '8N1' ? -.4 : -4.5) + (inverted ? -5 : 0) }); }
  // First a short look at all settings, then the whole text for the good ones
  const head = bytes.slice(0, 28), first = rank(head, rate, rx, list, data(head.length)), keep = first.filter(h => h.bits > first[0].bits - 25).slice(0, 24);
  let seen = head.length === bytes.length ? first : rank(bytes, rate, rx, keep.map(h => ({ baud: h.baud, format: h.format, inverted: h.inverted, prior: h.prior })), unknown), r = share(seen, unknown), odd = false, dropped = false;
  // A usual rate fits, but perhaps a rate a few percent beside it fits much better. Then the clock of the sender is off.
  if (r.chance < .001 && r.groups[0].p > .95 && r.groups[0].baud < rate * .97 && bytes.length >= 40) {
    const g = r.groups[0], b0 = seen.find(h => h.baud === g.baud), side = [-.06, -.045, -.03, .03, .045, .06].map(d => ({ baud: Math.round(g.baud * (1 + d)), format: b0.format, inverted: b0.inverted, prior: b0.prior })), s4 = rank(bytes, rate, rx, side, unknown);
    // Dropped bytes can look like a slightly wrong clock, so the usual rate gets that chance too before anything is claimed
    const own = s4.length && s4[0].bits > b0.bits + 14 ? Math.max(b0.bits, ...rank(bytes, rate, rx, [{ baud: g.baud, format: b0.format, inverted: b0.inverted, prior: b0.prior, modes: [2] }], unknown).map(h => h.bits)) : Infinity;
    if (s4.length && s4[0].bits > own + 14) { const w = s4.filter(h => h.bits > s4[0].bits - 6), z = w.map(h => 2 ** (h.bits - s4[0].bits)), mean = w.reduce((a, h, i) => a + h.baud * z[i], 0) / z.reduce((a, c) => a + c, 0), b = s4[0]; odd = true; r = { groups: [{ ...g, baud: Math.round(mean), formats: [b.format], text: b.text, sure: b.sure, cost: b.cost, noise: b.noise }], chance: r.chance }; }
  }
  // Nothing fits: perhaps the receiving program throws away bytes with a framing error
  if ((r.chance > .02 || !r.groups.length) && quick()) { const s3 = rank(bytes.slice(0, 48), rate, rx, Object.keys(USUAL).map(Number).filter(b => b < rate * .95 && b > rate / 14).map(baud => ({ baud, format: '8N1', inverted: false, prior: prior(baud) - 2, modes: [2] })), data(48)), r3 = share(s3, data(48)); if (r3.chance < .001) { r = r3; dropped = true; } }
  // No usual rate fits: the sender's clock may be wrong, so try every rate
  if ((r.chance > .02 || !r.groups.length) && bytes.length >= 24 && quick()) {
    const sweep = []; for (let x = .07; x < 1.2; x *= 1.025) if (!RATES.some(b => Math.abs(b / rate / x - 1) < .015)) sweep.push({ baud: Math.round(rate * x), format: '8N1', inverted: false, prior: -10, modes: [0] });
    const part = bytes.slice(0, 48), none = data(48), s2 = rank(part, rate, rx, sweep, none).filter(h => h.bits > none + 14), r2 = share(s2, none);
    if (s2.length && r2.chance < .001) { const b = s2[0], near = s2.filter(h => Math.abs(h.baud / b.baud - 1) < .08), w = near.map(h => 2 ** (h.bits - b.bits)), sum = w.reduce((a, c) => a + c, 0); const p = r2.groups.filter(g => near.some(h => h.baud === g.baud)).reduce((a, g) => a + g.p, 0); if (p > .9) { odd = true; r = { groups: [{ baud: Math.round(near.reduce((a, h, i) => a + h.baud * w[i], 0) / sum), inverted: null, p, formats: ['8N1'], text: b.text, sure: b.sure, cost: b.cost, noise: b.noise }], chance: r2.chance }; } }
  }
  return { ...r, odd, dropped, used: bytes.length };
}
