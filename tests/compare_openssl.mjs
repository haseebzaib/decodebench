// Reads base64 DER lines on stdin, writes what the decoder says as JSON. Used by compare_openssl.py.
import { createInterface } from 'node:readline';
import { analyse, describe, describeText, tree, toHex } from '../public/js/x509.js';
const now = new Date('2026-06-01T00:00:00Z');
for await (const line of createInterface({ input: process.stdin })) {
  const o = {};
  try {
    const r = await analyse(Uint8Array.from(Buffer.from(line, 'base64')), { now }); o.errors = r.errors; const c = r.items[0]; o.n = r.items.length;
    if (c) { const t = describeText(c, now); o.bad = /undefined|NaN|\[object/.test(t); o.text = t; if (c.kind !== 'key') { const k = tree(c.der); o.tree = k.map(n => `${n.offset} ${n.header} ${n.length} ${n.depth}`); o.time = k.filter(n => /Time$/.test(n.type)).map(n => n.value); o.treeBad = /undefined|NaN/.test(JSON.stringify(k)); }
      o.kind = c.kind; o.kinds = r.items.map(i => i.kind); o.ext = Object.fromEntries((c.ext ? c.ext.list : []).map(e => [e.oid, { lines: e.lines, critical: e.critical, error: e.error, undecoded: !!e.undecoded }]));
      const rows = {}; for (const g of describe(c, now)) for (const x of g.rows || []) rows[`${g.title}|${x[0]}`] = x[1]; o.rows = rows;
      o.key = c.key && { n: c.key.n && toHex(c.key.n), id: c.key.id, inconsistent: c.key.inconsistent || null, derived: !!c.key.derived }; o.sig = c.sig && toHex(c.sig); o.sigOk = c.sigOk; o.titles = r.findings.map(f => f.title);
      if (c.revoked) o.revoked = c.revoked.map(x => [x.serial, x.date.toISOString().slice(0, 19), x.reason ?? null]); }
  } catch (e) { o.crash = e.stack; }
  console.log(JSON.stringify(o));
}
