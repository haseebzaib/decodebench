import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseInput, analyse, verify, toC, toPem, describe, describeText, tree } from '../public/js/x509.js';
const load = n => readFileSync(new URL('certs/' + n, import.meta.url), 'utf8');
const now = new Date('2026-06-01T00:00:00Z');
const titles = async (n, o = {}) => (await analyse(load(n + '.pem'), { now, ...o })).findings.map(f => `${f.level}:${f.title}`);

test('all fields match OpenSSL on every certificate', async () => {
  const list = JSON.parse(load('expected.json')); let selfOk = 0, selfNull = 0;
  for (const e of list) {
    const { items: [c], errors } = parseInput(e.pem); assert.deepEqual(errors, []); const iso = d => d.toISOString().slice(0, 19);
    assert.equal(c.serial, e.serial); assert.equal(iso(c.notBefore), e.nb); assert.equal(iso(c.notAfter), e.na);
    assert.deepEqual(c.subject.parts.map(p => p.value), e.subject); assert.deepEqual(c.issuer.parts.map(p => p.value), e.issuer);
    assert.equal(c.key.type, e.key[0]); assert.equal(c.key.bits, e.key[1]); assert.equal(c.sigAlg.oid, e.sig);
    if (e.hash) assert.equal(c.sigAlg.hash.replace('-', '').toLowerCase(), e.hash);
    assert.equal(c.ext.basic ? c.ext.basic.ca : null, e.ca); assert.equal(c.ext.basic ? c.ext.basic.path : null, e.path);
    assert.equal(c.ext.ski ?? null, e.ski); assert.equal(c.ext.aki ?? null, e.aki); assert.equal(c.ext.list.length, e.next); assert.equal(c.selfIssued, e.selfissued);
    assert.deepEqual(c.ext.san ? c.ext.san.map(s => (s.parts ? s.parts.map(p => p.value).join('|') : s.value)) : null, e.san);
    assert.equal(c.ext.ku ? c.ext.ku.includes('certificate signing') : null, e.sign); assert.equal(c.ext.ku ? c.ext.ku.includes('digital signature') : null, e.ds);
    const a = await analyse(e.pem, { now }); assert.equal(a.items[0].sha256, e.sha256);
    if (e.selfissued && e.ca) { const v = await verify(c, c.key); assert.notEqual(v, false, c.subject.text); v ? selfOk++ : selfNull++; }
    assert.equal(toPem(c), e.pem);
  }
  assert.ok(selfOk > 100, `verified ${selfOk}, unsupported ${selfNull}`);
});
test('good chain', async () => { const r = await analyse(load('good_chain.pem'), { now }); assert.deepEqual(r.findings.filter(f => f.level === 'bad' || f.level === 'warn'), []); assert.equal(r.chain.length, 3); assert.ok(r.findings.some(f => f.title === 'Private key matches')); assert.ok(r.findings.some(f => f.title === 'Signatures are valid')); });
for (const [file, want, opts] of [['wrong_key', 'bad:Private key does not match'], ['wrong_order', 'warn:Wrong order'], ['fake_issuer', 'bad:Signature does not match'], ['expired', 'bad:Expired'], ['future', 'bad:Not valid yet'],
  ['server_only', 'bad:Not allowed as a TLS client'], ['no_san', 'bad:No host name', { role: 'server' }], ['not_ca', 'bad:Issuer is not a CA'], ['path_len', 'bad:Too many CAs in the chain'], ['no_sign_ku', 'bad:Key usage does not allow signing'],
  ['rsa1024', 'bad:RSA key too short'], ['encrypted', 'info:Private key is encrypted'], ['csr', 'good:Request signature is valid'], ['csr', 'good:Private key matches'], ['good_sec1', 'good:Private key matches'], ['rsa', 'good:Private key matches'], ['p521', 'good:Private key matches'], ['ed25519', 'good:Private key matches'], ['pss', 'good:Signatures are valid']])
  test(`${file}: ${want}`, async () => { const t = await titles(file, opts); assert.ok(t.includes(want), t.join('; ')); });
test('server role accepts a proper server certificate', async () => { assert.ok(!(await titles('server_only', { role: 'server' })).some(t => t.startsWith('bad'))); });
test('damaged signature is caught', async () => { const p = parseInput(load('good_chain.pem')); const [d, i] = p.items; const t = Uint8Array.from(d.tbs); t[60] ^= 1; assert.equal(await verify({ ...d, tbs: t }, i.key), false); });
test('C export round trip', () => { const { items } = parseInput(load('good_chain.pem')); for (const f of ['pem', 'der']) { const src = toC([items[0]], 'my-cert', f); assert.match(src, /my_cert\[\]/); const body = f === 'pem' ? src : src.match(/\{([^}]*)\}/)[1]; assert.deepEqual([...parseInput(body).items[0].der], [...items[0].der]); } });
test('damaged input never throws', async () => {
  const good = load('good_chain.pem'); for (const t of ['', 'hello', '-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----', good.slice(0, 300), '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----']) { const r = await analyse(t, { now }); assert.ok(r.items.length === 0); if (t) assert.ok(r.errors.length, t); }
  const der = parseInput(good).items[0].der; for (let i = 0; i < der.length; i++) { const d = Uint8Array.from(der); d[i] ^= 0xff; await analyse(d, { now }); }
});

const bytes = n => new Uint8Array(readFileSync(new URL('certs/' + n, import.meta.url)));
test('CRL marks the pasted certificate as revoked', async () => { const r = await analyse(load('revoked.pem'), { now }); assert.ok(r.findings.some(f => f.title === 'Certificate is revoked' && /key compromise/.test(f.text))); assert.ok(r.findings.some(f => f.title === 'CRL signature is valid')); assert.equal(r.items[2].revoked.length, 2); });
test('PKCS#7 bundles', () => { assert.equal(parseInput(load('bundle.pem')).items.length, 2); assert.equal(parseInput(bytes('bundle.p7b')).items.length, 2); });
test('PKCS#12 gets a useful message', () => { assert.match(parseInput(bytes('keystore.p12')).errors[0], /openssl pkcs12/); });
test('EC key with key encipherment', async () => { assert.ok((await titles('ec_key_enc')).includes('info:Key usage does not fit an EC key')); });
test('full description has every part', async () => {
  const r = await analyse(load('good_chain.pem'), { now }), c = r.items[0], g = describe(c, now);
  assert.deepEqual(g.map(x => x.title), ['Subject', 'Issuer', 'Validity', 'Certificate', 'Public key', 'Extensions', 'Signature', 'Fingerprints', 'Size']);
  const t = describeText(c, now); assert.match(t, /organizationName \(O\): Müller Geräte/); assert.match(t, /prime256v1/); assert.match(t, /Checked: valid/); assert.doesNotMatch(t, /undefined|NaN/); assert.ok(tree(c.der).length > 40);
});
test('private values are never shown', async () => { const r = await analyse(load('good_sec1.pem'), { now }), k = r.items[1]; const d = load('good_sec1.pem').split('-----')[6]; const raw = Buffer.from(d.replace(/\s/g, ''), 'base64').toString('hex'); const secret = raw.slice(raw.indexOf('0420') + 4, raw.indexOf('0420') + 68); assert.equal(secret.length, 64); assert.ok(!describeText(k, now).replace(/:/g, '').includes(secret)); });
