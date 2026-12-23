// Certificate, CSR and key decoder (RFC 5280, 2986, 5958, 8017, 5915). No DOM in here.
import { OID } from './oids.js';
import { curve, onCurve, publicFromPrivate, decompress, roca, closePrimes, rsaPrivateProblems, md5 } from './keycheck.js';
// Signatures are checked with the browser's own Web Crypto. Nothing is sent anywhere.

/* ---------- DER ---------- */
function read(buf, pos, end) {
  if (pos + 2 > end) throw new Error('data ends too early');
  const tag = buf[pos];
  let p = pos + 1;
  if ((tag & 31) === 31) { while (p < end && buf[p] & 128) p++; p++; if (p >= end) throw new Error('data ends too early'); } // tag number in the next bytes
  let len = buf[p++];
  if (len === 128) throw new Error('indefinite length is not allowed in DER');
  if (len > 128) {
    let n = len & 127; if (n > 4 || p + n > end) throw new Error('bad ASN.1 length');
    len = 0; while (n--) len = len * 256 + buf[p++];
  }
  if (p + len > end) throw new Error('data ends too early');
  const node = { tag, start: pos, body: p, end: p + len, buf };
  if (tag & 32) {
    try { node.kids = []; let q = p; while (q < node.end) { const k = read(buf, q, node.end); node.kids.push(k); q = k.end; } }
    catch (e) { if (tag === 48 || tag === 49) throw e; delete node.kids; } // unusual element: keep it as plain bytes
  }
  return node;
}
const parse = buf => { const n = read(buf, 0, buf.length); if (n.end !== buf.length) throw new Error('extra bytes after the end of the data'); return n; };
const content = n => n.buf.subarray(n.body, n.end);
const whole = n => n.buf.subarray(n.start, n.end);
const need = (ok, what) => { if (!ok) throw new Error(what); };
export const toHex = (b, sep = '') => Array.from(b, x => x.toString(16).padStart(2, '0')).join(sep);
function oid(n) {
  const b = content(n), out = []; let v = 0n, first = true;
  for (const x of b) { v = (v << 7n) | BigInt(x & 127); if (!(x & 128)) { if (first) { const a = v < 80n ? v / 40n : 2n; out.push(a, v - a * 40n); first = false; } else out.push(v); v = 0n; } }
  return out.join('.');
}
const uint = n => { let b = content(n); while (b.length > 1 && b[0] === 0) b = b.subarray(1); return b; };
const small = n => uint(n).reduce((a, x) => a * 256 + x, 0);
const bitString = n => { need(n.tag === 3, 'expected a bit string'); return { unused: n.buf[n.body], bytes: n.buf.subarray(n.body + 1, n.end) }; };
const bitLen = b => b.length ? b.length * 8 - Math.clz32(b[0]) + 24 : 0;
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

function str(n) {
  const b = content(n), t = n.tag & 31;
  if (t === 30) { let s = ''; for (let i = 0; i + 1 < b.length; i += 2) s += String.fromCharCode(b[i] * 256 + b[i + 1]); return s; }
  if (t === 28) { let s = ''; for (let i = 0; i + 3 < b.length; i += 4) s += String.fromCodePoint(((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0); return s; }
  if (t === 12) return new TextDecoder().decode(b);
  if (t !== 20 && b.some(c => c > 127)) { try { return new TextDecoder('utf-8', { fatal: true }).decode(b); } catch { /* not UTF-8 either */ } } // some CAs do this
  if ([18, 19, 20, 22, 26].includes(t)) return Array.from(b, c => String.fromCharCode(c)).join('');
  return '#' + toHex(whole(n));
}
function time(n) {
  const s = str({ ...n, tag: 22 });
  const m = n.tag === 23 ? s.match(/^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?Z$/) : s.match(/^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)?Z$/);
  need((n.tag === 23 || n.tag === 24) && m, `date "${s}" is not in the format certificates require`);
  let y = +m[1]; if (n.tag === 23) y += y < 50 ? 2000 : 1900;
  const d = new Date(0); d.setUTCFullYear(y, +m[2] - 1, +m[3]); d.setUTCHours(+m[4], +m[5], +(m[6] || 0)); return d;
}

const TAGS = { 1: 'BOOLEAN', 2: 'INTEGER', 3: 'BIT STRING', 4: 'OCTET STRING', 5: 'NULL', 6: 'OBJECT IDENTIFIER', 10: 'ENUMERATED', 12: 'UTF8String', 18: 'NumericString', 19: 'PrintableString', 20: 'T61String', 22: 'IA5String', 23: 'UTCTime', 24: 'GeneralizedTime', 26: 'VisibleString', 28: 'UniversalString', 30: 'BMPString', 48: 'SEQUENCE', 49: 'SET' };
const named = id => (OID[id] ? `${OID[id]} (${id})` : id);
/* ---------- names ---------- */
const DN_SHORT = { '2.5.4.3': 'CN', '2.5.4.4': 'SN', '2.5.4.5': 'serialNumber', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST', '2.5.4.9': 'street', '2.5.4.10': 'O',
  '2.5.4.11': 'OU', '2.5.4.12': 'title', '2.5.4.17': 'postalCode', '2.5.4.42': 'GN', '2.5.4.46': 'dnQualifier', '2.5.4.97': 'organizationIdentifier', '1.2.840.113549.1.9.1': 'emailAddress',
  '0.9.2342.19200300.100.1.25': 'DC', '0.9.2342.19200300.100.1.1': 'UID', '2.5.4.15': 'businessCategory', '1.3.6.1.4.1.311.60.2.1.3': 'jurisdictionC', '1.3.6.1.4.1.311.60.2.1.2': 'jurisdictionST', '1.3.6.1.4.1.311.60.2.1.1': 'jurisdictionL' };
function name(n) {
  need(n.tag === 48, 'expected a name');
  const parts = n.kids.flatMap(rdn => rdn.kids.map(a => ({ type: DN_SHORT[oid(a.kids[0])] || OID[oid(a.kids[0])] || oid(a.kids[0]), oid: oid(a.kids[0]), long: OID[oid(a.kids[0])] || null, value: str(a.kids[1]), form: TAGS[a.kids[1].tag] || `tag ${a.kids[1].tag}` })));
  return { parts, der: whole(n), cn: parts.filter(p => p.type === 'CN').map(p => p.value).pop() || null, text: parts.map(p => `${p.type}=${p.value}`).join(', ') || '(empty)' };
}
function ip(b) {
  if (b.length === 4) return b.join('.');
  if (b.length !== 16) return toHex(b);
  const w = []; for (let i = 0; i < 16; i += 2) w.push(((b[i] << 8) | b[i + 1]).toString(16));
  let best = [0, 0];
  for (let i = 0; i < 8; i++) { let j = i; while (j < 8 && w[j] === '0') j++; if (j - i > best[1]) best = [i, j - i]; }
  if (best[1] < 2) return w.join(':');
  return w.slice(0, best[0]).join(':') + '::' + w.slice(best[0] + best[1]).join(':');
}
function general(n) {
  const t = n.tag & 31;
  if (t === 1) return { type: 'email', value: str({ ...n, tag: 22 }) };
  if (t === 2) return { type: 'DNS', value: str({ ...n, tag: 22 }) };
  if (t === 4) { const d = name(n.kids[0]); return { type: 'name', value: d.text, parts: d.parts }; }
  if (t === 6) return { type: 'URI', value: str({ ...n, tag: 22 }) };
  if (t === 7) return { type: 'IP', value: ip(content(n)) };
  if (t === 8) return { type: 'ID', value: oid(n) };
  if (t === 0) { const v = n.kids[1] && n.kids[1].kids && n.kids[1].kids[0]; return { type: 'other', value: `${named(oid(n.kids[0]))}${v ? ': ' + (v.kids ? toHex(whole(v), ':') : str(v)) : ''}` }; }
  return { type: 'other', value: toHex(content(n)) };
}

/* ---------- keys and algorithms ---------- */
const CURVE = { '1.2.840.10045.3.1.7': ['P-256', 256], '1.3.132.0.34': ['P-384', 384], '1.3.132.0.35': ['P-521', 521], '1.3.132.0.10': ['secp256k1', 256], '1.3.132.0.33': ['P-224', 224], '1.2.840.10045.3.1.1': ['P-192', 192],
  '1.3.36.3.3.2.8.1.1.7': ['brainpoolP256r1', 256], '1.3.36.3.3.2.8.1.1.11': ['brainpoolP384r1', 384], '1.3.36.3.3.2.8.1.1.13': ['brainpoolP512r1', 512] };
const EDX = { '1.3.101.110': 'X25519', '1.3.101.111': 'X448', '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448' };
const SIG = { '1.2.840.113549.1.1.4': ['RSA with MD5', 'rsa', 'MD5'], '1.2.840.113549.1.1.5': ['RSA with SHA-1', 'rsa', 'SHA-1'], '1.2.840.113549.1.1.11': ['RSA with SHA-256', 'rsa', 'SHA-256'], '1.2.840.113549.1.1.12': ['RSA with SHA-384', 'rsa', 'SHA-384'],
  '1.2.840.113549.1.1.13': ['RSA with SHA-512', 'rsa', 'SHA-512'], '1.2.840.113549.1.1.14': ['RSA with SHA-224', 'rsa', 'SHA-224'], '1.2.840.113549.1.1.2': ['RSA with MD2', 'rsa', 'MD2'], '1.2.840.113549.1.1.10': ['RSA-PSS', 'pss', null],
  '1.2.840.10045.4.1': ['ECDSA with SHA-1', 'ecdsa', 'SHA-1'], '1.2.840.10045.4.3.1': ['ECDSA with SHA-224', 'ecdsa', 'SHA-224'], '1.2.840.10045.4.3.2': ['ECDSA with SHA-256', 'ecdsa', 'SHA-256'], '1.2.840.10045.4.3.3': ['ECDSA with SHA-384', 'ecdsa', 'SHA-384'], '1.2.840.10045.4.3.4': ['ECDSA with SHA-512', 'ecdsa', 'SHA-512'],
  '1.3.101.112': ['Ed25519', 'ed25519', null], '1.3.101.113': ['Ed448', 'ed448', null] };
const HASH = { '1.3.14.3.2.26': 'SHA-1', '2.16.840.1.101.3.4.2.1': 'SHA-256', '2.16.840.1.101.3.4.2.2': 'SHA-384', '2.16.840.1.101.3.4.2.3': 'SHA-512', '2.16.840.1.101.3.4.2.4': 'SHA-224' };
function sigAlg(n) {
  const id = oid(n.kids[0]), a = SIG[id];
  const out = { oid: id, name: a ? a[0] : `unknown (${id})`, kind: a ? a[1] : null, hash: a ? a[2] : null, der: whole(n) };
  if (out.kind === 'pss') {
    out.hash = 'SHA-1'; out.salt = 20;
    for (const k of (n.kids[1] && n.kids[1].kids) || []) { if (k.tag === 160) out.hash = HASH[oid(k.kids[0].kids[0])] || null; if (k.tag === 162) out.salt = small(k.kids[0]); }
    out.name = `RSA-PSS with ${out.hash}`;
  }
  return out;
}
function rsaPub(n) { const m = uint(n.kids[0]), e = uint(n.kids[1]); return { type: 'RSA', bits: bitLen(m), exponent: e.length <= 6 ? small(n.kids[1]) : toHex(e), n: m, e, id: 'rsa:' + toHex(m) + ':' + toHex(e), label: `RSA ${bitLen(m)} bit` }; }
function ecPub(curveOid, point) {
  const c = CURVE[curveOid] || [curveOid, null];
  return { type: 'EC', curve: c[0], curveOid, point, bits: c[1], compressed: point[0] === 2 || point[0] === 3, id: `ec:${curveOid}:${toHex(point)}`, label: `EC ${c[0]}` };
}
function spki(n) {
  const alg = n.kids[0], id = oid(alg.kids[0]), key = bitString(n.kids[1]).bytes; let k;
  if (id === '1.2.840.113549.1.1.1' || id === '1.2.840.113549.1.1.10') k = rsaPub(parse(key));
  else if (id === '1.2.840.10045.2.1') k = alg.kids[1].tag === 6 ? ecPub(oid(alg.kids[1]), key) : { type: 'EC', curve: 'explicit parameters', bits: null, id: 'ecx:' + toHex(key), label: 'EC with explicit parameters' };
  else if (EDX[id]) k = { type: EDX[id], bits: null, id: `${EDX[id]}:${toHex(key)}`, label: EDX[id] };
  else k = { type: 'unknown', bits: null, id: `${id}:${toHex(key)}`, label: `unknown key type (${id})` };
  k.der = whole(n); k.raw = key; k.algOid = id; return k;
}

/* ---------- extensions ---------- */
const EKU = { '1.3.6.1.5.5.7.3.1': 'TLS server', '1.3.6.1.5.5.7.3.2': 'TLS client', '1.3.6.1.5.5.7.3.3': 'code signing', '1.3.6.1.5.5.7.3.4': 'email', '1.3.6.1.5.5.7.3.8': 'time stamping', '1.3.6.1.5.5.7.3.9': 'OCSP signing', '2.5.29.37.0': 'any' };
const KU = ['digital signature', 'non-repudiation', 'key encipherment', 'data encipherment', 'key agreement', 'certificate signing', 'CRL signing', 'encipher only', 'decipher only'];
const EXT = { '2.5.29.14': 'Subject key ID', '2.5.29.15': 'Key usage', '2.5.29.17': 'Subject alternative names', '2.5.29.18': 'Issuer alternative names', '2.5.29.19': 'Basic constraints', '2.5.29.30': 'Name constraints', '2.5.29.31': 'CRL locations', '2.5.29.32': 'Certificate policies', '2.5.29.35': 'Authority key ID', '2.5.29.36': 'Policy constraints', '2.5.29.37': 'Extended key usage', '2.5.29.54': 'Inhibit any policy', '1.3.6.1.5.5.7.1.1': 'Authority information', '1.3.6.1.5.5.7.1.24': 'TLS feature', '1.3.6.1.4.1.11129.2.4.2': 'Certificate transparency', '2.16.840.1.113730.1.1': 'Netscape certificate type', '2.16.840.1.113730.1.13': 'Netscape comment' };
const uri = n => str({ ...n, tag: 22 });
const names = n => n.kids.map(general).map(g => `${g.type}: ${g.value}`);
function points(v) { // CRLDistributionPoints
  return v.kids.map(p => { const out = [];
    for (const k of p.kids) {
      if (k.tag === 160) { const d = k.kids[0]; out.push(...(d.tag === 160 ? names(d) : [`relative name: ${d.kids.map(a => `${named(oid(a.kids[0]))}=${str(a.kids[1])}`).join(', ')}`])); }
      else if (k.tag === 129) out.push(`reasons: ${flags({ ...k, tag: 3 }, ['unused', 'key compromise', 'CA compromise', 'affiliation changed', 'superseded', 'cessation of operation', 'certificate hold', 'privilege withdrawn', 'AA compromise']).join(', ')}`);
      else if (k.tag === 162) out.push(...names(k).map(x => `CRL issuer: ${x}`));
    } return out.join('; '); });
}
function flags(n, list) { const b = bitString(n).bytes; return list.filter((_, i) => b[i >> 3] !== undefined && (b[i >> 3] >> (7 - (i & 7))) & 1); }
function scts(v) {
  const d = content(v), u16 = i => d[i] * 256 + d[i + 1], out = []; let p = 2; const end = 2 + u16(0); need(end === d.length, 'bad length');
  while (p < end) {
    const len = u16(p), q = p + 2; p = q + len; need(p <= end && len > 47, 'bad length'); if (d[q] !== 0) { out.push(`version ${d[q] + 1}, not decoded`); continue; }
    let ms = 0; for (let i = 0; i < 8; i++) ms = ms * 256 + d[q + 33 + i];
    const x = q + 43 + u16(q + 41);
    out.push(`${new Date(ms).toISOString()}, log ID ${toHex(d.subarray(q + 1, q + 33), ':')}, ${{ 1: 'RSA', 2: 'DSA', 3: 'ECDSA' }[d[x + 1]] || 'signature type ' + d[x + 1]} with ${{ 2: 'SHA-1', 4: 'SHA-256', 5: 'SHA-384', 6: 'SHA-512' }[d[x]] || 'hash ' + d[x]}`);
  } return out;
}
const REASON = { 0: 'unspecified', 1: 'key compromise', 2: 'CA compromise', 3: 'affiliation changed', 4: 'superseded', 5: 'cessation of operation', 6: 'certificate hold', 8: 'remove from CRL', 9: 'privilege withdrawn', 10: 'AA compromise' };
const intText = n => { const h = toHex(content(n)); return content(n).length <= 6 && !(content(n)[0] & 128) ? String(small(n)) : h.replace(/..(?=.)/g, '$&:'); };
// Each entry returns the lines to show, and may also store values that the checks use.
const DECODE = {
  '2.5.29.19': (v, x) => { const ca = v.kids[0] && v.kids[0].tag === 1 && v.buf[v.kids[0].body] !== 0, pl = v.kids.find(k => k.tag === 2); x.basic = { ca: !!ca, path: pl ? small(pl) : null }; return [ca ? 'CA' : 'not a CA', pl ? `path length ${small(pl)} (${small(pl) === 0 ? 'may sign only end certificates' : `up to ${small(pl)} CAs below it`})` : ca ? 'no path length limit' : null]; },
  '2.5.29.15': (v, x) => { x.ku = flags(v, KU); return [x.ku.join(', ') || 'none']; },
  '2.5.29.37': (v, x) => { x.eku = v.kids.map(k => EKU[oid(k)] || OID[oid(k)] || oid(k)); return v.kids.map((k, i) => `${x.eku[i]} (${oid(k)})`); },
  '2.5.29.17': (v, x) => { x.san = v.kids.map(general); return x.san.map(g => `${g.type}: ${g.value}`); },
  '2.5.29.18': v => names(v),
  '2.5.29.14': (v, x) => { x.ski = toHex(content(v)); return [toHex(content(v), ':')]; },
  '2.5.29.35': (v, x) => { const k = v.kids.find(q => q.tag === 128), i = v.kids.find(q => q.tag === 161), n = v.kids.find(q => q.tag === 130); if (k) x.aki = toHex(content(k)); return [k && `key ID ${toHex(content(k), ':')}`, i && `issuer ${names(i).join(', ')}`, n && `serial ${toHex(content(n), ':')}`]; },
  '2.5.29.31': points, '2.5.29.46': points,
  '1.3.6.1.5.5.7.1.1': v => v.kids.map(k => { const g = general(k.kids[1]); return `${{ '1.3.6.1.5.5.7.48.1': 'OCSP', '1.3.6.1.5.5.7.48.2': 'issuer certificate' }[oid(k.kids[0])] || named(oid(k.kids[0]))}: ${g.value}`; }),
  '1.3.6.1.5.5.7.1.11': v => v.kids.map(k => `${named(oid(k.kids[0]))}: ${general(k.kids[1]).value}`),
  '2.5.29.32': v => v.kids.flatMap(k => [named(oid(k.kids[0])), ...((k.kids[1] && k.kids[1].kids) || []).map(q => { const id = oid(q.kids[0]), c = q.kids[1]; if (id === '1.3.6.1.5.5.7.2.1') return `CPS: ${str(c)}`; if (id === '1.3.6.1.5.5.7.2.2') return `notice: ${(c.kids || []).map(n => (n.kids ? `${str(n.kids[0])}, number ${n.kids[1].kids.map(small).join(', ')}` : str(n))).join('; ')}`; return named(id); })]),
  '2.5.29.33': v => v.kids.map(k => `${named(oid(k.kids[0]))} equals ${named(oid(k.kids[1]))}`),
  '2.5.29.36': v => v.kids.map(k => `${k.tag === 128 ? 'explicit policy required after' : 'policy mapping blocked after'} ${small(k)} certificates`),
  '2.5.29.54': v => [`after ${small(v)} certificates`],
  '2.5.29.30': v => v.kids.flatMap(k => k.kids.map(s => { const b = s.kids[0]; let g; if (b.tag === 135) { const c = content(b), h = c.length / 2; g = `IP: ${ip(c.subarray(0, h))}, mask ${ip(c.subarray(h))}`; } else { const q = general(b); g = `${q.type}: ${q.value || '(empty)'}`; } return `${k.tag === 160 ? 'allowed' : 'forbidden'} ${g}`; })),
  '2.5.29.16': v => v.kids.map(k => `${k.tag === 128 ? 'from' : 'until'} ${iso(time({ ...k, tag: 24 }))}`),
  '1.3.6.1.5.5.7.1.24': v => v.kids.map(k => (small(k) === 5 ? 'OCSP must-staple (status_request)' : `TLS extension ${small(k)}`)),
  '1.3.6.1.5.5.7.48.1.5': () => ['this OCSP signing certificate is not checked for revocation'],
  '1.3.6.1.4.1.11129.2.4.2': scts, '1.3.6.1.4.1.11129.2.4.3': () => ['precertificate, not for use in TLS'],
  '2.16.840.1.113730.1.1': v => [flags(v, ['SSL client', 'SSL server', 'S/MIME', 'object signing', 'reserved', 'SSL CA', 'S/MIME CA', 'object signing CA']).join(', ')],
  '1.3.6.1.4.1.311.21.7': v => [`template ${named(oid(v.kids[0]))}`, v.kids[1] && `version ${intText(v.kids[1])}${v.kids[2] ? '.' + intText(v.kids[2]) : ''}`],
  '2.5.29.20': v => [intText(v)], '2.5.29.27': v => [`changes since CRL ${intText(v)}`], '2.5.29.21': v => [REASON[small(v)] || `reason ${small(v)}`], '2.5.29.24': v => [iso(time(v))],
  '2.5.29.28': (v, x) => (x.scope = v.kids.filter(k => k.tag !== 160 && k.tag !== 131 && content(k)[0]).map(k => k.tag), v.kids).map(k => { const w = { 160: 'distribution point', 129: 'only user certificates', 130: 'only CA certificates', 131: 'only some reasons', 132: 'indirect CRL', 133: 'only attribute certificates' }[k.tag] || `field ${k.tag & 31}`; return k.tag === 160 && k.kids[0] && k.kids[0].tag === 160 ? `${w}: ${names(k.kids[0]).join(', ')}` : w; }),
};
const KNOWN_CRITICAL = ['2.5.29.14', '2.5.29.15', '2.5.29.17', '2.5.29.19', '2.5.29.30', '2.5.29.32', '2.5.29.33', '2.5.29.36', '2.5.29.37', '2.5.29.54'];
function extensions(seq) {
  const x = { list: [], unknownCritical: [], duplicates: [] };
  for (const e of seq.kids) {
    const id = oid(e.kids[0]), crit = e.kids.length > 2 && e.kids[1].tag === 1 && e.kids[1].buf[e.kids[1].body] !== 0, val = content(e.kids[e.kids.length - 1]);
    const item = { oid: id, name: EXT[id] || (OID[id] ? OID[id].replace(/^X509v3 /, '') : id), critical: crit, lines: [], raw: val };
    try {
      const v = parse(val); need((v.tag & 31) !== 31, 'unusual tag');
      if (DECODE[id]) item.lines = DECODE[id](v, x).filter(l => l !== null && l !== undefined && l !== false && l !== '');
      else if ([12, 18, 19, 20, 22, 26, 30].includes(v.tag)) item.lines = [str(v)];
      else if (v.tag === 2) item.lines = [intText(v)];
      else item.undecoded = true;
      if (DECODE[id] && !item.lines.length) item.lines = ['(empty)'];
    } catch (err) { item.error = err.message; item.undecoded = true; }
    item.text = item.lines.join(', ') || toHex(val, ':');
    if (x.list.some(o => o.oid === id)) x.duplicates.push(item.name);
    if (crit && !KNOWN_CRITICAL.includes(id)) x.unknownCritical.push(item.name);
    x.list.push(item);
  }
  return x;
}

/* ---------- objects ---------- */
function certificate(der) {
  const c = parse(der); need(c.tag === 48 && c.kids && c.kids.length === 3 && c.kids[0].tag === 48, 'this is not a certificate');
  const t = c.kids[0].kids; let i = 0, version = 1;
  if (t[0].tag === 160) { version = small(t[0].kids[0]) + 1; i = 1; }
  const serial = content(t[i]);
  const o = { kind: 'cert', der, version, serial: toHex(serial.length > 1 && serial[0] === 0 ? serial.subarray(1) : serial, ':'), serialLength: serial.length, serialNegative: (serial[0] & 128) !== 0, serialZero: serial.every(x => x === 0),
    serialRaw: serial, forms: [TAGS[t[i + 3].kids[0].tag], TAGS[t[i + 3].kids[1].tag]], innerAlg: whole(t[i + 1]), issuer: name(t[i + 2]), notBefore: time(t[i + 3].kids[0]), notAfter: time(t[i + 3].kids[1]), subject: name(t[i + 4]), key: spki(t[i + 5]), sigAlg: sigAlg(c.kids[1]), sig: bitString(c.kids[2]).bytes, tbs: whole(c.kids[0]), ext: { list: [], unknownCritical: [] } };
  const e = t.slice(i + 6).find(k => k.tag === 163); if (e) o.ext = extensions(e.kids[0]);
  o.selfIssued = same(o.issuer.der, o.subject.der); return o;
}
function request(der) {
  const c = parse(der); need(c.tag === 48 && c.kids && c.kids.length === 3, 'this is not a certificate request');
  const t = c.kids[0].kids, o = { kind: 'csr', der, version: small(t[0]) + 1, subject: name(t[1]), key: spki(t[2]), sigAlg: sigAlg(c.kids[1]), sig: bitString(c.kids[2]).bytes, tbs: whole(c.kids[0]), ext: { list: [], unknownCritical: [] } };
  const at = t.find(k => k.tag === 160);
  o.attributes = [];
  for (const a of (at && at.kids) || []) { const id = oid(a.kids[0]); if (id === '1.2.840.113549.1.9.14' && a.kids[1] && a.kids[1].kids && a.kids[1].kids[0]) o.ext = extensions(a.kids[1].kids[0]); else o.attributes.push([named(id), id === '1.2.840.113549.1.9.7' ? 'present (hidden here, because it is a password)' : ((a.kids[1] && a.kids[1].kids) || []).map(v => (v.kids ? toHex(whole(v), ':') : str(v))).join(', ') || '(empty)']); }
  return o;
}
function crl(der) {
  const c = parse(der); need(c.tag === 48 && c.kids && c.kids.length === 3 && c.kids[0].tag === 48, 'this is not a CRL');
  const t = c.kids[0].kids; let i = 0, version = 1; if (t[0].tag === 2) { version = small(t[0]) + 1; i = 1; }
  const o = { kind: 'crl', der, version, innerAlg: whole(t[i]), issuer: name(t[i + 1]), thisUpdate: time(t[i + 2]), nextUpdate: null, revoked: [], sigAlg: sigAlg(c.kids[1]), sig: bitString(c.kids[2]).bytes, tbs: whole(c.kids[0]), ext: { list: [], unknownCritical: [], duplicates: [] } };
  i += 3; if (t[i] && (t[i].tag === 23 || t[i].tag === 24)) o.nextUpdate = time(t[i++]);
  let other = false; // in an indirect CRL, an entry keeps the issuer named by the entry before it
  if (t[i] && t[i].tag === 48) for (const r of t[i++].kids) { const x = r.kids[2] ? extensions(r.kids[2]) : null; o.revoked.push({ serial: serialHex(content(r.kids[0])), date: time(r.kids[1]), reason: x ? (x.list.find(e => e.oid === '2.5.29.21') || {}).text : undefined, otherIssuer: (other ||= !!x && x.list.some(e => e.oid === '2.5.29.29')), unknown: x ? x.list.filter(e => e.critical && !['2.5.29.21', '2.5.29.24', '2.5.29.29'].includes(e.oid)).map(e => e.name) : [] }); }
  if (t[i] && t[i].tag === 160) o.ext = extensions(t[i].kids[0]);
  return o;
}
// PKCS#7 / CMS: take out the certificates and CRLs it carries
function bundle(der) {
  const c = parse(der); need(c.tag === 48 && c.kids && c.kids[0].tag === 6 && oid(c.kids[0]) === '1.2.840.113549.1.7.2', c.kids && c.kids[0] && c.kids[0].tag === 6 ? `this is CMS of type ${named(oid(c.kids[0]))}, which holds no certificates to show` : 'this is not PKCS#7');
  const items = []; for (const k of c.kids[1].kids[0].kids) { if (k.tag === 160) for (const x of k.kids) items.push(certificate(Uint8Array.from(whole(x)))); if (k.tag === 161) for (const x of k.kids) items.push(crl(Uint8Array.from(whole(x)))); }
  need(items.length, 'this PKCS#7 file contains no certificates'); return items;
}
const serialHex = b => toHex(b.length > 1 && b[0] === 0 ? b.subarray(1) : b, ':');
function ecPrivate(n, curveOid) {
  const p = n.kids.find(k => k.tag === 160), q = n.kids.find(k => k.tag === 161), c = p ? oid(p.kids[0]) : curveOid;
  need(c, 'the EC key does not say which curve it uses');
  const k = q ? ecPub(c, bitString(q.kids[0]).bytes) : { type: 'EC', curve: (CURVE[c] || [c])[0], bits: (CURVE[c] || [])[1], id: null, label: `EC ${(CURVE[c] || [c])[0]}` };
  const cv = curve(c), d = content(n.kids[1]);
  if (cv) { const pub = publicFromPrivate(cv, d); if (!q) { Object.assign(k, ecPub(c, pub)); k.derived = true; } else if (!same(pub, bitString(q.kids[0]).bytes[0] === 4 ? bitString(q.kids[0]).bytes : decompress(cv, bitString(q.kids[0]).bytes) || pub)) k.inconsistent = 'the private number and the public point inside this key file do not belong together'; }
  return k;
}
function privateKey(der, label) {
  const n = parse(der); need(n.tag === 48 && n.kids[0] && n.kids[0].tag === 2, 'this is not a private key'); let key;
  const rsa = k => { const o = rsaPub({ kids: k.slice(1, 3) }); o.inconsistent = rsaPrivateProblems(k.slice(1, 9).map(uint)); return o; };
  if (label === 'RSA PRIVATE KEY') key = rsa(n.kids);
  else if (label === 'EC PRIVATE KEY') key = ecPrivate(n, null);
  else {
    const id = oid(n.kids[1].kids[0]), inner = content(n.kids[2]);
    if (id === '1.2.840.113549.1.1.1') key = rsa(parse(inner).kids);
    else if (id === '1.2.840.10045.2.1') key = ecPrivate(parse(inner), oid(n.kids[1].kids[1]));
    else if (EDX[id]) { key = { type: EDX[id], bits: null, id: null, label: EDX[id] }; key.pending = { pkcs8: der }; }
    else key = { type: 'unknown', id: null, label: `unknown key type (${id})` };
  }
  return { kind: 'key', der, key, label };
}

/* ---------- input ---------- */
const b64 = s => { const clean = s.replace(/[^A-Za-z0-9+/=]/g, ''); need(/^[A-Za-z0-9+/]*={0,2}$/.test(clean) && clean.length > 0, 'the base64 text is damaged'); let bin; try { bin = atob(clean); } catch { throw new Error('the base64 text is damaged or incomplete'); } return Uint8Array.from(bin, c => c.charCodeAt(0)); };
function guess(der) { for (const [f, l] of [[certificate], [crl], [request], [d => privateKey(d, 'PRIVATE KEY')], [d => privateKey(d, 'EC PRIVATE KEY')], [d => privateKey(d, 'RSA PRIVATE KEY')]]) { try { return f(der, l); } catch { /* try the next type */ } } throw new Error('this is not a certificate, request or key'); }
export function parseInput(input) {
  const items = [], errors = [];
  const p12 = der => { try { const n = parse(der); return n.kids[0].tag === 2 && small(n.kids[0]) === 3 && n.kids[1].kids[0].tag === 6 && /^1\.2\.840\.113549\.1\.7\./.test(oid(n.kids[1].kids[0])); } catch { return false; } };
  const binary = der => { if (p12(der)) throw new Error('this is a PKCS#12 file (.p12 or .pfx), which is encrypted. Convert it first: openssl pkcs12 -in file.p12 -out file.pem'); try { return bundle(der); } catch (e) { if (!/not PKCS#7/.test(e.message) && der[0] === 48) { try { return [guess(der)]; } catch { throw e; } } return [guess(der)]; } };
  if (input instanceof Uint8Array) {
    if (input[0] === 48) { try { return { items: binary(input), errors }; } catch (e) { return { items, errors: [e.message[0].toUpperCase() + e.message.slice(1) + '.'] }; } }
    input = new TextDecoder().decode(input);
  }
  // Accept PEM inside C strings or JSON: "....\n"
  const text = input.replace(/\\r/g, '').replace(/\\n/g, '\n').replace(/^[ \t]*"|"[ \t]*[,;\\]?[ \t]*$/gm, '');
  const re = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g; let m, n = 0;
  while ((m = re.exec(text))) {
    n++; const label = m[1];
    try {
      if (label === 'ENCRYPTED PRIVATE KEY' || /Proc-Type:.*ENCRYPTED/.test(m[2])) { items.push({ kind: 'locked', label }); continue; }
      const der = b64(m[2]);
      if (label === 'CERTIFICATE' || label === 'X509 CERTIFICATE' || label === 'TRUSTED CERTIFICATE') items.push(certificate(der));
      else if (label === 'CERTIFICATE REQUEST' || label === 'NEW CERTIFICATE REQUEST') items.push(request(der));
      else if (/^(RSA |EC )?PRIVATE KEY$/.test(label)) items.push(privateKey(der, label));
      else if (label === 'X509 CRL') items.push(crl(der));
      else if (label === 'PKCS7' || label === 'CMS') items.push(...bundle(der));
      else if (label === 'PUBLIC KEY') items.push({ kind: 'public', der, key: spki(parse(der)), label });
      else if (label === 'EC PARAMETERS') continue;
      else errors.push(`Block ${n} (${label}) is a type this tool does not decode.`);
    } catch (e) { errors.push(`Block ${n} (${label}): ${e.message}.`); }
  }
  const begins = (text.match(/-----BEGIN /g) || []).length;
  if (begins > n) errors.push(`${begins - n} block has no matching END line. Check that the whole text was copied.`);
  if (!n && !begins && text.trim()) {
    const t = text.trim();
    try {
      const h = t.replace(/0x|[\s,:{};]/gi, '');
      const der = /^30[0-9a-f]+$/i.test(h) && h.length % 2 === 0 && h.length > 100 ? Uint8Array.from(h.match(/../g), x => parseInt(x, 16)) : /^MI[A-Za-z0-9+/=\s]{80,}$/.test(t) ? b64(t) : null;
      if (der) items.push(...binary(der)); else errors.push('No certificate, request or key found. Paste PEM text that starts with -----BEGIN, or load a file.');
    } catch (e) { errors.push(e.message + '.'); }
  }
  return { items, errors };
}

/* ---------- crypto ---------- */
const subtle = () => globalThis.crypto && globalThis.crypto.subtle;
function ecRaw(sig, size) { const n = parse(sig), out = new Uint8Array(size * 2); [0, 1].forEach(i => { const b = uint(n.kids[i]); need(b.length <= size, 'bad signature'); out.set(b, size * (i + 1) - b.length); }); return out; }
// true, false, or null when this browser cannot check it
export async function verify(signed, key) {
  const a = signed.sigAlg, s = subtle(); if (!s) return null;
  const fits = { rsa: 'RSA', pss: 'RSA', ecdsa: 'EC', ed25519: 'Ed25519' }[a.kind];
  if (!fits) return null; if (key.type !== fits) return false;
  let imp, ver, sig = signed.sig;
  if (a.kind === 'rsa') { imp = { name: 'RSASSA-PKCS1-v1_5', hash: a.hash }; ver = imp; }
  else if (a.kind === 'pss') { imp = { name: 'RSA-PSS', hash: a.hash }; ver = { name: 'RSA-PSS', saltLength: a.salt }; }
  else if (a.kind === 'ecdsa') { const size = { 'P-256': 32, 'P-384': 48, 'P-521': 66 }[key.curve]; if (!size || key.compressed) return null; imp = { name: 'ECDSA', namedCurve: key.curve }; ver = { name: 'ECDSA', hash: a.hash }; try { sig = ecRaw(sig, size); } catch { return false; } }
  else { imp = { name: 'Ed25519' }; ver = imp; }
  let k; try { k = await s.importKey('spki', key.der, imp, false, ['verify']); } catch { return null; }
  try { return await s.verify(ver, k, sig, signed.tbs); } catch { return null; }
}
const canon = n => { // the form OpenSSL hashes for its /etc/ssl/certs file names
  const tlv = (tag, b) => { const l = b.length; return [tag, ...(l < 128 ? [l] : l < 256 ? [129, l] : [130, l >> 8, l & 255]), ...b]; };
  return n.kids.flatMap(rdn => tlv(49, rdn.kids.map(a => tlv(48, [...whole(a.kids[0]), ...([12, 19, 20, 22, 26, 28, 30].includes(a.kids[1].tag) ? tlv(12, new TextEncoder().encode(str(a.kids[1]).replace(/^[ \t\n\v\f\r]+|[ \t\n\v\f\r]+$/g, '').replace(/[ \t\n\v\f\r]+/g, ' ').replace(/[A-Z]/g, c => c.toLowerCase()))) : whole(a.kids[1]))])).sort((p, q) => { for (let i = 0; i < Math.min(p.length, q.length); i++) if (p[i] !== q[i]) return p[i] - q[i]; return p.length - q.length; }).flat()));
};
async function nameHash(der) { const s = subtle(); if (!s) return null; const h = new Uint8Array(await s.digest('SHA-1', Uint8Array.from(canon(parse(der))))); return toHex([h[3], h[2], h[1], h[0]]); }
export async function digest(alg, der) { const s = subtle(); return s ? toHex(new Uint8Array(await s.digest(alg, der)), ':').toUpperCase() : null; }
async function completeKey(item) {
  const p = item.key.pending; if (!p || !subtle()) return;
  try {
    const url = b => Uint8Array.from(atob(b.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
    if (p.pkcs8) {
      const j = await subtle().exportKey('jwk', await subtle().importKey('pkcs8', p.pkcs8, { name: item.key.type }, true, item.key.type === 'Ed25519' ? ['sign'] : ['deriveBits']));
      item.key.id = `${item.key.type}:${toHex(url(j.x))}`;
    }
  } catch { /* the page says that it cannot compare this key */ }
}

/* ---------- checks ---------- */
const DAY = 86400000;
export const iso = d => (Number.isNaN(d.getTime()) ? 'invalid date' : d.toISOString().replace('.000', ''));
export const date = d => d.toISOString().slice(0, 10);
export async function analyse(input, opts = {}) {
  const now = opts.now || new Date(), role = opts.role || 'client';
  const { items, errors } = parseInput(input), findings = [];
  const add = (level, title, text, item) => findings.push({ level, title, text, item: item ? items.indexOf(item) : null });
  for (const k of items.filter(i => i.kind === 'key')) await completeKey(k);
  const certs = items.filter(i => i.kind === 'cert'), csrs = items.filter(i => i.kind === 'csr'), keys = items.filter(i => i.kind === 'key'), locked = items.filter(i => i.kind === 'locked');
  const crls = items.filter(i => i.kind === 'crl');
  for (const c of [...certs, ...csrs, ...crls]) { c.sha512 = await digest('SHA-512', c.der); c.md5 = toHex(md5(c.der), ':').toUpperCase(); if (c.key && c.key.der) { c.key.pin = await digest('SHA-256', c.key.der); c.key.keyId = await digest('SHA-1', c.key.raw); } if (c.subject) c.subjectHash = await nameHash(c.subject.der); if (c.issuer) c.issuerHash = await nameHash(c.issuer.der); c.sha256 = await digest('SHA-256', c.der); c.sha1 = await digest('SHA-1', c.der); }

  // Find each issuer by name, then prove it with the signature.
  for (const c of certs) {
    c.issuerIndex = null; c.sigOk = null; const named = certs.filter(o => same(o.subject.der, c.issuer.der));
    let results = [];
    for (const o of named) { const ok = await verify(c, o.key); results.push(ok); if (ok) { c.issuerIndex = items.indexOf(o); c.sigOk = true; break; } if (ok === null && c.issuerIndex === null) c.issuerIndex = items.indexOf(o); }
    if (c.sigOk !== true && results.length && results.every(r => r === false)) { c.sigOk = false; c.issuerIndex = null; }
    c.selfSigned = c.issuerIndex === items.indexOf(c);
  }
  const signs = i => certs.some(c => c.issuerIndex === i && items.indexOf(c) !== i);
  let leaf = certs.find(c => keys.some(k => k.key.id && k.key.id === c.key.id) && !(c.ext.basic && c.ext.basic.ca)) || certs.find(c => !signs(items.indexOf(c)) && !(c.ext.basic && c.ext.basic.ca)) || certs.find(c => !signs(items.indexOf(c))) || certs[0] || null;
  const chain = []; for (let c = leaf; c && !chain.includes(c);) { chain.push(c); c = c.issuerIndex === null || c.selfSigned ? null : items[c.issuerIndex]; }
  const label = c => c.subject.cn || c.subject.text;

  // Keys
  for (const k of [...certs, ...csrs, ...keys, ...items.filter(i => i.kind === 'public')]) {
    const key = k.key, what = k.subject ? `The key in "${label(k)}"` : 'This key';
    if (key.inconsistent) add('bad', 'Private key is damaged', `${key.inconsistent[0].toUpperCase()}${key.inconsistent.slice(1)}.`, k);
    if (key.type === 'EC' && key.point) { const cv = curve(key.curveOid); if (cv && onCurve(cv, key.point) === false) add('bad', 'Public key is not on its curve', `${what} is damaged, or it names the wrong curve.`, k); }
    if (key.type === 'RSA') {
      if (key.e.length === 1 && key.e[0] === 1 || !(key.e[key.e.length - 1] & 1)) add('bad', 'RSA exponent is not valid', `${what} has the exponent ${key.exponent}. It must be odd and larger than 1.`, k);
      if (roca(key.n)) add('bad', 'Key has the ROCA weakness', `${what} matches the pattern of keys made by faulty Infineon chips (CVE-2017-15361). The private key can be calculated. Create a new key.`, k);
      else if (closePrimes(key.n)) add('bad', 'RSA key can be broken', `${what} was made from two primes that are too close together. The private key can be calculated. Create a new key.`, k);
    }
  }
  for (const k of keys) {
    const users = [...certs, ...csrs].filter(c => k.key.id && c.key.id === k.key.id);
    if (users.length) add('good', 'Private key matches', `It belongs to "${label(users[0])}".`, k);
    else if (!certs.length && !csrs.length) add('info', 'Private key decoded', `${k.key.label}. Paste the certificate too, to check that they match.`, k);
    else if (!k.key.id) add('info', 'Private key could not be compared', 'This key does not contain its public part, and this browser cannot work it out.', k);
    else add('bad', 'Private key does not match', `It does not belong to any certificate or request pasted here. The TLS handshake will fail with this pair.`, k);
  }
  for (const l of locked) add('info', 'Private key is encrypted', 'It is protected by a password, so it was not checked. Most devices need an unencrypted key or a secure element.', l);

  for (const c of certs) {
    const who = `"${label(c)}"`, days = Math.floor((c.notAfter - now) / DAY);
    if (now < c.notBefore) add('bad', 'Not valid yet', `${who} starts on ${date(c.notBefore)}, after the checked date ${date(now)}. A device with a wrong clock sees the same error.`, c);
    else if (now > c.notAfter) add('bad', 'Expired', `${who} ended on ${date(c.notAfter)}.`, c);
    else if (days < 30) add('warn', 'Expires soon', `${who} ends on ${date(c.notAfter)}, ${days} days after the checked date.`, c);
    if (c.sigOk === false) add('bad', 'Signature does not match', `${who} names an issuer that is pasted here, but that issuer's key did not sign it. The CA was probably re-created with the same name.`, c);
    if (!c.selfSigned && /MD5|MD2|SHA-1$/.test(c.sigAlg.name)) add('bad', 'Outdated signature', `${who} is signed using ${c.sigAlg.name}. Current TLS libraries reject it.`, c);
    if (c.key.type === 'RSA' && c.key.bits < 2048) add('bad', 'RSA key too short', `${who} has a ${c.key.bits} bit key. Use at least 2048 bits, or EC P-256.`, c);
    if (c.serialLength > 20 || c.serialNegative || c.serialZero) add('warn', 'Serial number breaks the standard', `The serial number of ${who} is ${c.serialZero ? 'zero' : c.serialNegative ? 'negative' : `${c.serialLength} bytes long`}. RFC 5280 requires a positive number of up to 20 bytes. Some TLS libraries reject others.`, c);
    for (const e of c.ext.list) if (e.error && DECODE[e.oid]) add('warn', 'An extension could not be read', `"${e.name}" in ${who} is damaged (${e.error}). Checks that need it were skipped.`, c);
    if (!same(c.innerAlg, c.sigAlg.der)) add('bad', 'Signature algorithm fields differ', `The two algorithm fields in ${who} must be identical.`, c);
    if (c.ext.unknownCritical.length) add('warn', 'Unusual critical extension', `${who} marks ${c.ext.unknownCritical.join(', ')} as critical. A TLS library that does not know it must reject the certificate.`, c);
    if (signs(items.indexOf(c))) {
      if (c.version < 3 || !c.ext.basic) add(c.selfSigned ? 'warn' : 'bad', 'Issuer is not marked as a CA', `${who} signs other certificates but has no "CA" basic constraint. Many TLS libraries reject this chain.`, c);
      else if (!c.ext.basic.ca) add('bad', 'Issuer is not a CA', `${who} signs other certificates but is marked "not a CA". The chain will be rejected.`, c);
      if (c.ext.ku && !c.ext.ku.includes('certificate signing')) add('bad', 'Issuer may not sign certificates', `The key usage of ${who} does not include certificate signing.`, c);
    }
    if (c.notAfter.getTime() > 2147483647000 && c.notAfter.getUTCFullYear() < 9999) c.after2038 = true;
  }
  for (const c of [...certs, ...csrs]) {
    if (c.ext.duplicates && c.ext.duplicates.length) add('bad', 'Repeated extension', `"${label(c)}" contains ${c.ext.duplicates.join(', ')} more than once, which RFC 5280 does not allow.`, c);
    if (c.key.type === 'EC' && c.ext.ku && c.ext.ku.some(u => u === 'key encipherment' || u === 'data encipherment')) add('info', 'Key usage does not fit an EC key', `"${label(c)}" allows key encipherment, which works only with RSA. RFC 8813 says that EC certificates must not list it. Most TLS libraries ignore this.`, c);
    for (const p of c.subject.parts) if (p.oid === '2.5.4.6' && !/^[A-Za-z]{2}$/.test(p.value)) add('warn', 'Country code is not two letters', `"${label(c)}" has the country "${p.value}".`, c);
    if (c.subject.cn && c.subject.cn.length > 64) add('warn', 'Common name is too long', `It has ${c.subject.cn.length} characters. RFC 5280 allows 64.`, c);
  }
  for (const c of certs) {
    if ((c.notBefore.getUTCFullYear() < 2050 && c.forms[0] !== 'UTCTime') || (c.notAfter.getUTCFullYear() < 2050 && c.forms[1] !== 'UTCTime')) add('warn', 'Date is stored in the wrong format', `RFC 5280 requires UTCTime for dates before 2050. "${label(c)}" uses GeneralizedTime. Some strict libraries reject it.`, c);
    const up = c.issuerIndex !== null && !c.selfSigned ? items[c.issuerIndex] : null;
    if (up && c.ext.aki && up.ext.ski && c.ext.aki !== up.ext.ski) add('warn', 'Key IDs do not match', `The authority key ID in "${label(c)}" differs from the subject key ID of its issuer. Some libraries then fail to build the chain.`, c);
    if (up && c.notAfter > up.notAfter) add('info', 'Outlives its issuer', `"${label(c)}" ends on ${date(c.notAfter)}, but its issuer ends on ${date(up.notAfter)}. It stops working with the issuer.`, c);
  }
  for (const l of crls) {
    const by = certs.filter(c => same(c.subject.der, l.issuer.der)), who = `the list from "${l.issuer.cn || l.issuer.text}"`; l.sigOk = null; l.signer = null;
    for (const c of by) { const ok = await verify(l, c.key); if (ok) { l.sigOk = true; l.signer = c; break; } if (ok === false && l.sigOk === null) l.sigOk = false; }
    const mayNot = l.signer && l.signer.ext.ku && !l.signer.ext.ku.includes('CRL signing');
    if (l.sigOk === true) add('good', 'CRL signature is valid', `The CA pasted here signed ${who}.`, l); else if (l.sigOk === false) add('bad', 'CRL signature is not valid', `The CA pasted here did not sign ${who}, or the list was changed.`, l);
    if (mayNot) add('bad', 'CA may not sign revocation lists', `The key usage of "${label(l.signer)}" does not include CRL signing.`, l.signer);
    if (now < l.thisUpdate) add('warn', 'CRL is newer than the checked date', `It was issued at ${iso(l.thisUpdate)}. It cannot show what was revoked on ${date(now)}.`, l);
    if (l.nextUpdate && now > l.nextUpdate) add('warn', 'CRL is out of date', `A newer list was due on ${date(l.nextUpdate)}.`, l);
    if (!by.length) add('info', 'CRL decoded', `It lists ${l.revoked.length} revoked ${l.revoked.length === 1 ? 'certificate' : 'certificates'}. Paste the CA certificate to check its signature.`, l);
    for (const c of certs) {
      if (!same(c.issuer.der, l.issuer.der)) continue;
      const hit = l.revoked.find(r => r.serial === c.serial && !r.otherIssuer); if (!hit || hit.reason === 'remove from CRL') continue;
      // RFC 5280, 6.3.3: say "revoked" only if the list is proven, applies to this certificate, and covers this date
      const isCa = !!(c.ext.basic && c.ext.basic.ca), scope = l.ext.scope || [], unknown = [...l.ext.list.filter(e => e.critical && !['2.5.29.20', '2.5.29.27', '2.5.29.28', '2.5.29.35'].includes(e.oid)).map(e => e.name), ...hit.unknown];
      const doubt = l.sigOk === null ? 'the signature of the list was not checked. Paste the CA certificate that signed it' : l.sigOk === false ? 'the signature of the list is not valid' : mayNot ? 'the CA is not allowed to sign revocation lists'
        : c.sigOk !== true ? 'it is not proven that this CA issued the certificate' : items[c.issuerIndex].key.id !== l.signer.key.id ? 'the list was signed with another key than the certificate'
        : unknown.length ? `the list has a critical extension that this tool does not know (${unknown.join(', ')})` : (scope.includes(129) && isCa) || (scope.includes(130) && !isCa) || scope.includes(133) ? 'the list does not cover this type of certificate'
        : now < l.thisUpdate ? `the list was issued at ${iso(l.thisUpdate)}, after the checked date` : now < hit.date ? `the entry starts at ${iso(hit.date)}, after the checked date` : null;
      const entry = `The serial number of "${label(c)}" is on this list, dated ${iso(hit.date)}${hit.reason ? ` (${hit.reason})` : ''}.`;
      if (doubt) add('warn', 'Revocation status is not known', `${entry} But ${doubt}.`, c);
      else if (hit.reason === 'certificate hold') add('bad', 'Certificate is on hold', `${entry} A hold can be lifted again.`, c);
      else if (l.nextUpdate && now > l.nextUpdate) add('bad', 'Listed as revoked, but the list is out of date', `${entry} A revocation is normally permanent. Get the current list to be sure.`, c);
      else add('bad', 'Certificate is revoked', `"${label(c)}" was revoked on ${date(hit.date)}${hit.reason ? ` (${hit.reason})` : ''}.`, c);
    }
  }
  chain.forEach((c, i) => { // pathLen counts the non-self-issued CAs between this CA and the leaf
    if (i > 0 && c.ext.basic && c.ext.basic.path !== null) { const below = chain.slice(1, i).filter(x => !x.selfIssued).length; if (below > c.ext.basic.path) add('bad', 'Too many CAs in the chain', `"${label(c)}" allows ${c.ext.basic.path} CA below it, but the chain has ${below}.`, c); }
  });
  if (leaf && !(leaf.ext.basic && leaf.ext.basic.ca)) {
    const who = `"${label(leaf)}"`, eku = leaf.ext.eku, want = role === 'server' ? 'TLS server' : 'TLS client';
    if (eku && !eku.includes(want) && !eku.includes('any')) add('bad', `Not allowed as a ${want}`, `The extended key usage of ${who} is: ${eku.join(', ')}.`, leaf);
    if (leaf.ext.ku && !leaf.ext.ku.includes('digital signature')) add('bad', 'Key usage does not allow signing', `${who} lacks "digital signature". TLS 1.3 needs it, and so do client certificates in TLS 1.2.`, leaf);
    if (role === 'server' && !(leaf.ext.san || []).some(s => s.type === 'DNS' || s.type === 'IP')) add('bad', 'No host name', `${who} has no DNS name or IP address in its subject alternative names. Most clients ignore the CN and will reject it.`, leaf);
  }
  if (chain.length) {
    const top = chain[chain.length - 1], order = certs.length > 1 && chain.length > 1 && chain.every((c, i) => certs.indexOf(c) === i);
    if (chain.length > 1 && chain.every(c => c.sigOk === true || c === top)) add('good', 'Signatures are valid', chain.map(label).join(', signed by ') + '.', leaf);
    if (certs.length > 1 && chain.length > 1 && !order && chain.length === certs.length) add('warn', 'Wrong order', 'TLS expects the device or server certificate first, then each issuer. Some servers and libraries reject any other order.', null);
    if (certs.length > chain.length) add('warn', 'Extra certificates', `${certs.length - chain.length} pasted ${certs.length - chain.length === 1 ? 'certificate is' : 'certificates are'} not part of the chain of "${label(leaf)}".`, null);
    if (!top.selfSigned && top.sigOk !== false) add('info', 'Chain is not complete here', `The issuer "${top.issuer.cn || top.issuer.text}" was not pasted. That is fine if the other side already has it.`, top);
    if (chain.some(c => c.issuerIndex !== null && c.sigOk === null)) add('info', 'A signature was not checked', 'This browser cannot verify that key type or hash.', null);
  }
  for (const r of csrs) {
    r.sigOk = await verify(r, r.key);
    if (r.sigOk === true) add('good', 'Request signature is valid', `"${label(r)}" was signed by its own key.`, r);
    else if (r.sigOk === false) add('bad', 'Request signature is not valid', 'The request was changed after it was signed, or it is damaged.', r);
    if (r.key.type === 'RSA' && r.key.bits < 2048) add('bad', 'RSA key too short', `The request uses a ${r.key.bits} bit key. Most CAs refuse it.`, r);
  }
  if (chain.length) {
    const sigs = new Set(), size = Math.max(...chain.map(c => c.der.length));
    for (const c of chain) if (!c.selfSigned) { const k = c.issuerIndex === null ? null : items[c.issuerIndex].key; sigs.add(c.sigAlg.name + (k ? ` (${k.label})` : '')); }
    if (sigs.size) add('info', 'What a TLS library needs for this chain', `To check signatures: ${[...sigs].join(', ')}. For the ${role === 'server' ? 'server' : 'device'} key: ${leaf.key.label}. The largest certificate is ${size} bytes as DER, and all ${chain.length} together are ${chain.reduce((a, c) => a + c.der.length, 0)} bytes.`, null);
  }
  if (certs.some(c => c.after2038)) add('info', 'Valid past January 2038', 'Firmware that stores time in a signed 32-bit time_t cannot represent this end date.', null);
  if (errors.length && items.length) findings.push({ level: 'warn', first: true, title: 'Only part of the input was read', text: `${errors.length} ${errors.length === 1 ? 'problem' : 'problems'} while reading the input. The results below cover only the ${items.length} ${items.length === 1 ? 'item' : 'items'} that could be read.`, item: null });
  const rank = { bad: 0, warn: 1, good: 2, info: 3 }; findings.sort((a, b) => (b.first === true) - (a.first === true) || rank[a.level] - rank[b.level]);
  return { items, errors, findings, chain: chain.map(c => items.indexOf(c)), leaf: leaf ? items.indexOf(leaf) : null, now, role };
}

/* ---------- C export ---------- */
export function toPem(item) {
  const label = { cert: 'CERTIFICATE', crl: 'X509 CRL', csr: 'CERTIFICATE REQUEST', public: 'PUBLIC KEY' }[item.kind] || item.label;
  let s = ''; for (const b of item.der) s += String.fromCharCode(b);
  return `-----BEGIN ${label}-----\n${btoa(s).match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;
}
// Words that cannot name a variable in C or C++, and macros that some compilers and headers define
const RESERVED = new Set(('auto break case char const continue default do double else enum extern float for goto if inline int long register restrict return short signed sizeof static struct switch typedef union unsigned void volatile while '
  + 'alignas alignof bool constexpr false nullptr static_assert thread_local true typeof typeof_unqual asm fortran and and_eq bitand bitor catch char8_t char16_t char32_t class co_await co_return co_yield compl concept consteval constinit const_cast '
  + 'decltype delete dynamic_cast explicit export friend mutable namespace new noexcept not not_eq operator or or_eq private protected public reinterpret_cast requires static_cast template this throw try typeid typename using virtual wchar_t xor xor_eq '
  + 'main errno NULL linux unix').split(' '));
export function cName(name) { const id = (name || 'device_cert').replace(/[^A-Za-z0-9_]/g, '_').replace(/^(\d)/, '_$1'); return RESERVED.has(id) || /^(_[A-Z_]|_+$)/.test(id) ? `cert_${id.replace(/^_+/, '') || 'data'}` : id; }
export function toC(list, varName, format) {
  const id = cName(varName);
  if (format === 'der') return list.map((it, i) => { const v = list.length > 1 ? `${id}_${i + 1}` : id; const rows = []; for (let p = 0; p < it.der.length; p += 12) rows.push('    ' + Array.from(it.der.subarray(p, p + 12), b => '0x' + b.toString(16).padStart(2, '0')).join(', ')); return `/* DER, ${it.der.length} bytes */\nconst unsigned char ${v}[] = {\n${rows.join(',\n')}\n};\nconst unsigned int ${v}_len = sizeof(${v});\n`; }).join('\n');
  const lines = list.map(toPem).join('').trimEnd().split('\n');
  return `/* PEM. sizeof(${id}) includes the final NUL, which mbedTLS needs. */\nconst char ${id}[] =\n${lines.map(l => `    "${l}\\n"`).join('\n')};\n`;
}

/* ---------- full description ---------- */
const colon = b => toHex(b, ':');
const base64 = b => { let t = ''; for (const x of b) t += String.fromCharCode(x); return btoa(t); };
const STRENGTH = { 'P-192': 96, 'P-224': 112, 'P-256': 128, 'P-384': 192, 'P-521': 256, secp256k1: 128, brainpoolP256r1: 128, brainpoolP384r1: 192, brainpoolP512r1: 256, Ed25519: 128, Ed448: 224 };
const ALIAS = { 'P-256': 'NIST P-256, also called prime256v1 or secp256r1', 'P-384': 'NIST P-384, also called secp384r1', 'P-521': 'NIST P-521, also called secp521r1', 'P-224': 'NIST P-224, also called secp224r1', 'P-192': 'NIST P-192, also called prime192v1 or secp192r1' };
function span(ms) { const d = Math.round(Math.abs(ms) / DAY); return `${d} ${d === 1 ? 'day' : 'days'}${d > 730 ? ` (about ${(d / 365.25).toFixed(1)} years)` : ''}`; }
const nameRows = n => n.parts.length ? n.parts.map(p => [`${p.long && p.long !== p.type ? `${p.long} (${p.type})` : p.type}`, p.value, `${p.oid}, ${p.form}`]) : [['', '(empty)']];
function keyRows(k) {
  const rows = [['Type', k.label + (k.algOid ? `, ${named(k.algOid)}` : '')]];
  if (k.type === 'RSA') rows.push(['Size', `${k.bits} bits`], ['Security level', k.bits >= 3072 ? 'at least 128 bits' : k.bits >= 2048 ? 'about 112 bits' : 'below 112 bits, too weak today'], ['Exponent', `${k.exponent}${typeof k.exponent === 'number' ? ` (0x${k.exponent.toString(16)})` : ''}`], ['Modulus', colon(k.n)]);
  else if (k.type === 'EC' && k.point) {
    rows.push(['Curve', `${ALIAS[k.curve] || k.curve} (${k.curveOid})`], ['Security level', STRENGTH[k.curve] ? `about ${STRENGTH[k.curve]} bits` : null], ['Point format', k.compressed ? 'compressed' : 'uncompressed']);
    if (k.compressed) rows.push(['Point', colon(k.point)]); else { const h = (k.point.length - 1) / 2; rows.push(['X', colon(k.point.subarray(1, 1 + h))], ['Y', colon(k.point.subarray(1 + h))]); }
  } else if (k.raw) rows.push(['Security level', STRENGTH[k.type] ? `about ${STRENGTH[k.type]} bits` : null], ['Public value', colon(k.raw)]);
  if (k.derived) rows.push(['Public part', 'not in the file, calculated from the private number']);
  if (k.keyId) rows.push(['Key ID (SHA-1 of the key bits)', k.keyId.toLowerCase()]);
  if (k.pin) rows.push(['SHA-256 of the public key', k.pin.toLowerCase()], ['Pin (base64), for certificate pinning', base64(Uint8Array.from(k.pin.split(':'), x => parseInt(x, 16)))]);
  return rows;
}
function sigRows(o) {
  const a = o.sigAlg, rows = [['Algorithm', `${a.name} (${a.oid})`]]; if (a.kind === 'pss') rows.push(['Hash', a.hash], ['Salt length', `${a.salt} bytes`]);
  if (a.kind === 'ecdsa') { try { const n = parse(o.sig); rows.push(['r', colon(uint(n.kids[0]))], ['s', colon(uint(n.kids[1]))]); } catch { /* shown as raw bytes below */ } }
  rows.push(['Value', colon(o.sig)]);
  if (o.sigOk !== undefined) rows.push(['Checked', o.sigOk === true ? 'valid' : o.sigOk === false ? 'not valid' : o.kind === 'cert' && o.issuerIndex === null ? 'not possible, the issuer was not pasted' : 'not checked']); return rows;
}
const extGroups = x => x.list.map(e => ({ title: e.name, note: `${e.oid}${e.critical ? ', critical' : ''}`, lines: e.lines, raw: e.undecoded ? `${e.error ? `Could not be read (${e.error}). ` : ''}Raw bytes: ${colon(e.raw)}` : null }));
const decimal = b => { let v = 0n; for (const x of b) v = v * 256n + BigInt(x); return v.toString(); };
// Everything the file contains, as groups of [label, value, small print]
export function describe(o, now = new Date()) {
  const g = [], group = (title, rows, note) => g.push({ title, note, rows: rows.filter(r => r[1] !== null && r[1] !== undefined && r[1] !== '') });
  if (o.kind === 'cert') {
    group('Subject', nameRows(o.subject)); group('Issuer', o.selfIssued ? [['Same as subject', o.issuer.text]] : nameRows(o.issuer));
    group('Validity', [['Not before', iso(o.notBefore), o.forms[0]], ['Not after', iso(o.notAfter), o.forms[1]], ['Length', span(o.notAfter - o.notBefore)], ['On the checked date', now < o.notBefore ? `starts in ${span(o.notBefore - now)}` : now > o.notAfter ? `ended ${span(now - o.notAfter)} ago` : `${span(o.notAfter - now)} left`]]);
    group('Certificate', [['Version', String(o.version)], ['Serial number', o.serial], ['Serial number (decimal)', (o.serialNegative ? '(negative) ' : '') + decimal(o.serialRaw)], ['Self-signed', o.selfSigned ? 'yes' : o.selfIssued ? 'subject and issuer are the same, signature not confirmed' : 'no'], ['OpenSSL subject hash', o.subjectHash], ['OpenSSL issuer hash', o.issuerHash]]);
    group('Public key', keyRows(o.key));
  } else if (o.kind === 'csr') { group('Subject', nameRows(o.subject)); group('Request', [['Version', String(o.version)], ...(o.attributes || [])]); group('Public key', keyRows(o.key)); }
  else if (o.kind === 'crl') {
    group('Issuer', nameRows(o.issuer)); group('List', [['Version', String(o.version)], ['This update', iso(o.thisUpdate)], ['Next update', o.nextUpdate ? iso(o.nextUpdate) : 'not given'], ['Revoked certificates', String(o.revoked.length)]]);
    if (o.revoked.length) group('Revoked', o.revoked.slice(0, 500).map(r => [r.serial, iso(r.date), r.reason]), o.revoked.length > 500 ? 'first 500 shown' : null);
  } else if (o.kind === 'key' || o.kind === 'public') { group(o.kind === 'key' ? 'Private key' : 'Public key', keyRows(o.key), o.kind === 'key' ? 'only the public part is shown' : null); return g; }
  else return g;
  if (o.ext.list.length) g.push({ title: 'Extensions', note: `${o.ext.list.length}`, ext: extGroups(o.ext) }); else group('Extensions', [['', 'none']]);
  group('Signature', sigRows(o));
  group('Fingerprints', [['SHA-256', o.sha256], ['SHA-1', o.sha1], ['SHA-512', o.sha512], ['MD5', o.md5]]);
  group('Size', [['DER', `${o.der.length} bytes`], ['PEM', `${toPem(o).length} bytes, or ${toPem(o).length + 1} with the final NUL`]]);
  return g;
}
export function describeText(o, now) {
  return describe(o, now).map(s => `${s.title}\n${s.ext ? s.ext.map(e => `    ${e.title} (${e.note})\n${[...e.lines, e.raw].filter(Boolean).map(l => `        ${l}`).join('\n')}`).join('\n') : s.rows.map(([k, v, n]) => `    ${k ? k + ': ' : ''}${v}${n ? ` [${n}]` : ''}`).join('\n')}`).join('\n') + '\n';
}
// The ASN.1 tree, one line per element: offset, header length, content length, type, value
export function tree(der) {
  const out = [];
  const walk = (n, depth) => {
    const cls = n.tag >> 6, num = n.tag & 31, type = cls === 2 ? `[${num}]` : cls === 1 ? `[APPLICATION ${num}]` : cls === 3 ? `[PRIVATE ${num}]` : TAGS[n.tag] || `tag ${n.tag}`; let v = '', inner = null; const b = content(n);
    if (!n.kids) {
      if (n.tag === 6) v = named(oid(n)); else if (n.tag === 1) v = b[0] ? 'TRUE' : 'FALSE'; else if (n.tag === 2 || n.tag === 10) v = b.length <= 6 && !(b[0] & 128) ? String(small(n)) : toHex(b);
      else if (n.tag === 23 || n.tag === 24) v = uri(n); else if ([12, 18, 19, 20, 22, 26, 28, 30].includes(n.tag)) v = str(n); else if (n.tag !== 5) v = b.length > 40 ? `${toHex(b.subarray(0, 40))}... (${b.length} bytes)` : cls === 2 && b.length && b.every(c => c > 31 && c < 127) ? str({ ...n, tag: 22 }) : toHex(b);
      if ((n.tag === 4 && b.length > 1) || (n.tag === 3 && b[0] === 0 && b.length > 2)) { try { const at = n.tag === 3 ? n.body + 1 : n.body, k = read(n.buf, at, n.end); if (k.end === n.end && [2, 3, 4, 5, 6, 12, 19, 22, 48, 49].includes(k.tag) && (k.kids ? k.kids.length : k.tag !== 4 || b.length === 22 || b.length === 34)) { inner = k; v = 'contains:'; } } catch { /* plain bytes */ } }
    }
    out.push({ offset: n.start, header: n.body - n.start, length: n.end - n.body, depth, type, value: v }); (n.kids || (inner ? [inner] : [])).forEach(k => walk(k, depth + 1));
  };
  walk(parse(der), 0); return out;
}
