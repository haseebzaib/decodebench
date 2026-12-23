// Certificate, CSR and key decoder (RFC 5280, 2986, 5958, 8017, 5915). No DOM in here.
// Signatures are checked with the browser's own Web Crypto. Nothing is sent anywhere.

/* ---------- DER ---------- */
function read(buf, pos, end) {
  if (pos + 2 > end) throw new Error('data ends too early');
  const tag = buf[pos];
  if ((tag & 31) === 31) throw new Error('unsupported ASN.1 tag');
  let p = pos + 1, len = buf[p++];
  if (len === 128) throw new Error('indefinite length is not allowed in DER');
  if (len > 128) {
    let n = len & 127; if (n > 4 || p + n > end) throw new Error('bad ASN.1 length');
    len = 0; while (n--) len = len * 256 + buf[p++];
  }
  if (p + len > end) throw new Error('data ends too early');
  const node = { tag, start: pos, body: p, end: p + len, buf };
  if (tag & 32) { node.kids = []; let q = p; while (q < node.end) { const k = read(buf, q, node.end); node.kids.push(k); q = k.end; } }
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

/* ---------- names ---------- */
const DN = { '2.5.4.3': 'CN', '2.5.4.4': 'SN', '2.5.4.5': 'serialNumber', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST', '2.5.4.9': 'street', '2.5.4.10': 'O',
  '2.5.4.11': 'OU', '2.5.4.12': 'title', '2.5.4.17': 'postalCode', '2.5.4.42': 'GN', '2.5.4.46': 'dnQualifier', '2.5.4.97': 'organizationIdentifier', '1.2.840.113549.1.9.1': 'emailAddress',
  '0.9.2342.19200300.100.1.25': 'DC', '0.9.2342.19200300.100.1.1': 'UID', '2.5.4.15': 'businessCategory', '1.3.6.1.4.1.311.60.2.1.3': 'jurisdictionC', '1.3.6.1.4.1.311.60.2.1.2': 'jurisdictionST', '1.3.6.1.4.1.311.60.2.1.1': 'jurisdictionL' };
function name(n) {
  need(n.tag === 48, 'expected a name');
  const parts = n.kids.flatMap(rdn => rdn.kids.map(a => ({ type: DN[oid(a.kids[0])] || oid(a.kids[0]), value: str(a.kids[1]) })));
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
  if (t === 0) return { type: 'other', value: oid(n.kids[0]) };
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
function rsaPub(n) { const m = uint(n.kids[0]), e = uint(n.kids[1]); return { type: 'RSA', bits: bitLen(m), exponent: e.length <= 6 ? small(n.kids[1]) : toHex(e), id: 'rsa:' + toHex(m) + ':' + toHex(e), label: `RSA ${bitLen(m)} bit` }; }
function ecPub(curveOid, point) {
  const c = CURVE[curveOid] || [curveOid, null];
  return { type: 'EC', curve: c[0], bits: c[1], compressed: point[0] === 2 || point[0] === 3, id: `ec:${curveOid}:${toHex(point)}`, label: `EC ${c[0]}` };
}
function spki(n) {
  const alg = n.kids[0], id = oid(alg.kids[0]), key = bitString(n.kids[1]).bytes; let k;
  if (id === '1.2.840.113549.1.1.1' || id === '1.2.840.113549.1.1.10') k = rsaPub(parse(key));
  else if (id === '1.2.840.10045.2.1') k = alg.kids[1].tag === 6 ? ecPub(oid(alg.kids[1]), key) : { type: 'EC', curve: 'explicit parameters', bits: null, id: 'ecx:' + toHex(key), label: 'EC with explicit parameters' };
  else if (EDX[id]) k = { type: EDX[id], bits: null, id: `${EDX[id]}:${toHex(key)}`, label: EDX[id] };
  else k = { type: 'unknown', bits: null, id: `${id}:${toHex(key)}`, label: `unknown key type (${id})` };
  k.der = whole(n); k.raw = key; return k;
}

/* ---------- extensions ---------- */
const EKU = { '1.3.6.1.5.5.7.3.1': 'TLS server', '1.3.6.1.5.5.7.3.2': 'TLS client', '1.3.6.1.5.5.7.3.3': 'code signing', '1.3.6.1.5.5.7.3.4': 'email', '1.3.6.1.5.5.7.3.8': 'time stamping', '1.3.6.1.5.5.7.3.9': 'OCSP signing', '2.5.29.37.0': 'any' };
const KU = ['digital signature', 'non-repudiation', 'key encipherment', 'data encipherment', 'key agreement', 'certificate signing', 'CRL signing', 'encipher only', 'decipher only'];
const EXT = { '2.5.29.14': 'Subject key ID', '2.5.29.15': 'Key usage', '2.5.29.17': 'Subject alternative names', '2.5.29.18': 'Issuer alternative names', '2.5.29.19': 'Basic constraints', '2.5.29.30': 'Name constraints', '2.5.29.31': 'CRL locations', '2.5.29.32': 'Certificate policies', '2.5.29.35': 'Authority key ID', '2.5.29.36': 'Policy constraints', '2.5.29.37': 'Extended key usage', '2.5.29.54': 'Inhibit any policy', '1.3.6.1.5.5.7.1.1': 'Authority information', '1.3.6.1.5.5.7.1.24': 'TLS feature', '1.3.6.1.4.1.11129.2.4.2': 'Certificate transparency', '2.16.840.1.113730.1.1': 'Netscape certificate type', '2.16.840.1.113730.1.13': 'Netscape comment' };
function extensions(seq) {
  const x = { list: [], unknownCritical: [] };
  for (const e of seq.kids) {
    const id = oid(e.kids[0]), crit = e.kids.length > 2 && e.kids[1].tag === 1 && e.kids[1].buf[e.kids[1].body] !== 0, val = content(e.kids[e.kids.length - 1]);
    const item = { oid: id, name: EXT[id] || id, critical: crit, text: null };
    try {
      const v = EXT[id] ? parse(val) : null;
      if (id === '2.5.29.19') { const ca = v.kids[0] && v.kids[0].tag === 1 && v.buf[v.kids[0].body] !== 0; const pl = v.kids.find(k => k.tag === 2); x.basic = { ca: !!ca, path: pl ? small(pl) : null }; item.text = ca ? `CA${pl ? `, up to ${small(pl)} intermediate CAs below it` : ''}` : 'not a CA'; }
      else if (id === '2.5.29.15') { const b = bitString(v).bytes; x.ku = KU.filter((_, i) => b[i >> 3] !== undefined && (b[i >> 3] >> (7 - (i & 7))) & 1); item.text = x.ku.join(', '); }
      else if (id === '2.5.29.37') { x.eku = v.kids.map(k => EKU[oid(k)] || oid(k)); item.text = x.eku.join(', '); }
      else if (id === '2.5.29.17') { x.san = v.kids.map(general); item.text = x.san.map(s => `${s.type}: ${s.value}`).join(', '); }
      else if (id === '2.5.29.14') { x.ski = toHex(content(v)); item.text = toHex(content(v), ':'); }
      else if (id === '2.5.29.35') { const k = v.kids.find(q => q.tag === 128); if (k) x.aki = toHex(content(k)); item.text = k ? toHex(content(k), ':') : 'issuer name and serial'; }
      else if (id === '2.5.29.31') { const u = []; const walk = n => { if (n.tag === 134) u.push(str({ ...n, tag: 22 })); else (n.kids || []).forEach(walk); }; walk(v); item.text = u.join(', '); }
      else if (id === '1.3.6.1.5.5.7.1.1') item.text = v.kids.map(k => `${{ '1.3.6.1.5.5.7.48.1': 'OCSP', '1.3.6.1.5.5.7.48.2': 'issuer certificate' }[oid(k.kids[0])] || oid(k.kids[0])}: ${general(k.kids[1]).value}`).join(', ');
      else if (id === '2.5.29.32') item.text = v.kids.map(k => oid(k.kids[0])).join(', ');
    } catch (err) { item.error = err.message; }
    if (item.text === null) item.text = item.error ? `could not be read: ${item.error}` : `${val.length} bytes, not decoded`;
    if (crit && !['2.5.29.14', '2.5.29.15', '2.5.29.17', '2.5.29.19', '2.5.29.30', '2.5.29.32', '2.5.29.36', '2.5.29.37', '2.5.29.54'].includes(id)) x.unknownCritical.push(item.name);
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
  const o = { kind: 'cert', der, version, serial: toHex(serial.length > 1 && serial[0] === 0 ? serial.subarray(1) : serial, ':'), serialLength: serial.length, serialNegative: (serial[0] & 128) !== 0,
    innerAlg: whole(t[i + 1]), issuer: name(t[i + 2]), notBefore: time(t[i + 3].kids[0]), notAfter: time(t[i + 3].kids[1]), subject: name(t[i + 4]), key: spki(t[i + 5]), sigAlg: sigAlg(c.kids[1]), sig: bitString(c.kids[2]).bytes, tbs: whole(c.kids[0]), ext: { list: [], unknownCritical: [] } };
  const e = t.slice(i + 6).find(k => k.tag === 163); if (e) o.ext = extensions(e.kids[0]);
  o.selfIssued = same(o.issuer.der, o.subject.der); return o;
}
function request(der) {
  const c = parse(der); need(c.tag === 48 && c.kids && c.kids.length === 3, 'this is not a certificate request');
  const t = c.kids[0].kids, o = { kind: 'csr', der, version: small(t[0]) + 1, subject: name(t[1]), key: spki(t[2]), sigAlg: sigAlg(c.kids[1]), sig: bitString(c.kids[2]).bytes, tbs: whole(c.kids[0]), ext: { list: [], unknownCritical: [] } };
  const at = t.find(k => k.tag === 160);
  for (const a of (at && at.kids) || []) if (oid(a.kids[0]) === '1.2.840.113549.1.9.14') o.ext = extensions(a.kids[1].kids[0]);
  return o;
}
function ecPrivate(n, curveOid) {
  const p = n.kids.find(k => k.tag === 160), q = n.kids.find(k => k.tag === 161), c = p ? oid(p.kids[0]) : curveOid;
  need(c, 'the EC key does not say which curve it uses');
  const k = q ? ecPub(c, bitString(q.kids[0]).bytes) : { type: 'EC', curve: (CURVE[c] || [c])[0], bits: (CURVE[c] || [])[1], id: null, label: `EC ${(CURVE[c] || [c])[0]}` };
  if (!q) k.pending = { d: content(n.kids[1]), curveOid: c }; return k;
}
function privateKey(der, label) {
  const n = parse(der); need(n.tag === 48, 'this is not a private key'); let key;
  if (label === 'RSA PRIVATE KEY') key = rsaPub({ kids: n.kids.slice(1, 3) });
  else if (label === 'EC PRIVATE KEY') key = ecPrivate(n, null);
  else {
    const id = oid(n.kids[1].kids[0]), inner = content(n.kids[2]);
    if (id === '1.2.840.113549.1.1.1') key = rsaPub({ kids: parse(inner).kids.slice(1, 3) });
    else if (id === '1.2.840.10045.2.1') key = ecPrivate(parse(inner), oid(n.kids[1].kids[1]));
    else if (EDX[id]) { key = { type: EDX[id], bits: null, id: null, label: EDX[id] }; key.pending = { pkcs8: der }; }
    else key = { type: 'unknown', id: null, label: `unknown key type (${id})` };
  }
  return { kind: 'key', der, key, label };
}

/* ---------- input ---------- */
const b64 = s => { const clean = s.replace(/[^A-Za-z0-9+/=]/g, ''); need(/^[A-Za-z0-9+/]*={0,2}$/.test(clean) && clean.length > 0, 'the base64 text is damaged'); let bin; try { bin = atob(clean); } catch { throw new Error('the base64 text is damaged or incomplete'); } return Uint8Array.from(bin, c => c.charCodeAt(0)); };
function guess(der) { for (const [f, l] of [[certificate], [request], [d => privateKey(d, 'PRIVATE KEY')], [d => privateKey(d, 'EC PRIVATE KEY')], [d => privateKey(d, 'RSA PRIVATE KEY')]]) { try { return f(der, l); } catch { /* try the next type */ } } throw new Error('this is not a certificate, request or key'); }
export function parseInput(input) {
  const items = [], errors = [];
  if (input instanceof Uint8Array) {
    if (input[0] === 48) { try { return { items: [guess(input)], errors }; } catch (e) { return { items, errors: [e.message] }; } }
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
      if (der) items.push(guess(der)); else errors.push('No certificate, request or key found. Paste PEM text that starts with -----BEGIN, or load a file.');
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
export const date = d => d.toISOString().slice(0, 10);
export async function analyse(input, opts = {}) {
  const now = opts.now || new Date(), role = opts.role || 'client';
  const { items, errors } = parseInput(input), findings = [];
  const add = (level, title, text, item) => findings.push({ level, title, text, item: item ? items.indexOf(item) : null });
  for (const k of items.filter(i => i.kind === 'key')) await completeKey(k);
  const certs = items.filter(i => i.kind === 'cert'), csrs = items.filter(i => i.kind === 'csr'), keys = items.filter(i => i.kind === 'key'), locked = items.filter(i => i.kind === 'locked');
  for (const c of [...certs, ...csrs]) { c.sha256 = await digest('SHA-256', c.der); c.sha1 = await digest('SHA-1', c.der); }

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
    if (c.serialLength > 20 || c.serialNegative) add('warn', 'Serial number breaks the standard', `RFC 5280 allows positive serial numbers of up to 20 bytes. Some TLS libraries reject others.`, c);
    if (!same(c.innerAlg, c.sigAlg.der)) add('bad', 'Signature algorithm fields differ', `The two algorithm fields in ${who} must be identical.`, c);
    if (c.ext.unknownCritical.length) add('warn', 'Unusual critical extension', `${who} marks ${c.ext.unknownCritical.join(', ')} as critical. A TLS library that does not know it must reject the certificate.`, c);
    if (signs(items.indexOf(c))) {
      if (c.version < 3 || !c.ext.basic) add(c.selfSigned ? 'warn' : 'bad', 'Issuer is not marked as a CA', `${who} signs other certificates but has no "CA" basic constraint. Many TLS libraries reject this chain.`, c);
      else if (!c.ext.basic.ca) add('bad', 'Issuer is not a CA', `${who} signs other certificates but is marked "not a CA". The chain will be rejected.`, c);
      if (c.ext.ku && !c.ext.ku.includes('certificate signing')) add('bad', 'Issuer may not sign certificates', `The key usage of ${who} does not include certificate signing.`, c);
    }
    if (c.notAfter.getTime() > 2147483647000 && c.notAfter.getUTCFullYear() < 9999) c.after2038 = true;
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
  if (certs.some(c => c.after2038)) add('info', 'Valid past January 2038', 'Firmware that stores time in a signed 32-bit time_t cannot represent this end date.', null);
  const rank = { bad: 0, warn: 1, good: 2, info: 3 }; findings.sort((a, b) => rank[a.level] - rank[b.level]);
  return { items, errors, findings, chain: chain.map(c => items.indexOf(c)), leaf: leaf ? items.indexOf(leaf) : null, now, role };
}

/* ---------- C export ---------- */
export function toPem(item) {
  const label = { cert: 'CERTIFICATE', csr: 'CERTIFICATE REQUEST', public: 'PUBLIC KEY' }[item.kind] || item.label;
  let s = ''; for (const b of item.der) s += String.fromCharCode(b);
  return `-----BEGIN ${label}-----\n${btoa(s).match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;
}
export function toC(list, varName, format) {
  const id = (varName || 'device_cert').replace(/[^A-Za-z0-9_]/g, '_').replace(/^(\d)/, '_$1');
  if (format === 'der') return list.map((it, i) => { const v = list.length > 1 ? `${id}_${i + 1}` : id; const rows = []; for (let p = 0; p < it.der.length; p += 12) rows.push('    ' + Array.from(it.der.subarray(p, p + 12), b => '0x' + b.toString(16).padStart(2, '0')).join(', ')); return `/* DER, ${it.der.length} bytes */\nconst unsigned char ${v}[] = {\n${rows.join(',\n')}\n};\nconst unsigned int ${v}_len = sizeof(${v});\n`; }).join('\n');
  const lines = list.map(toPem).join('').trimEnd().split('\n');
  return `/* PEM. sizeof(${id}) includes the final NUL, which mbedTLS needs. */\nconst char ${id}[] =\n${lines.map(l => `    "${l}\\n"`).join('\n')};\n`;
}
