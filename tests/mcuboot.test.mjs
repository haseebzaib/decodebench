// Compares the MCUboot checker with the official imgtool. The files come from tests/mcuboot/make.sh
import test from 'node:test'; import assert from 'node:assert/strict'; import { readFileSync, readdirSync } from 'node:fs';
import { decodeImage, readKey, TLVS } from '../public/js/mcuboot.js'; import { EXAMPLES } from '../public/js/mcuboot-keys.js';
const dir = new URL('mcuboot/', import.meta.url), file = f => (f.endsWith('.hex') ? readFileSync(new URL(f, dir), 'utf8') : new Uint8Array(readFileSync(new URL(f, dir)))), text = f => readFileSync(new URL(f, dir), 'utf8');
const pem = n => { const e = EXAMPLES.find(x => x[0].replace('-pkcs8', '') === n + '.pem'); return `-----BEGIN PUBLIC KEY-----\n${e[1]}\n-----END PUBLIC KEY-----`; }, titles = async (f, k) => (await decodeImage(typeof f === 'string' ? file(f) : f, k)).summary.map(s => s.title);
test('same verdict as imgtool verify for every file and key', async () => {
  let n = 0;
  for (const l of text('manifest.txt').trim().split('\n')) {
    const [f, k, said] = l.split('|'); if (['merged.bin', 'plain.bin', 'cut.bin', 'cut_tlv.bin', 'notlv.bin'].includes(f)) continue; // checked below
    const r = await decodeImage(file(f), k === 'none' ? '' : pem(k)), o = r.images[0], valid = said.startsWith('Image was correctly validated'); n++;
    if (f === 'encrypted.bin') { assert.equal(o.hash, null); assert.match(said, /invalid hash|Key type|No signature/); continue; }
    if (k === 'none') { assert.equal(o.hash, valid, f); if (valid) { assert.ok(said.includes(`Image version: ${o.version} `), f); if (said.includes('digest')) assert.ok(said.includes(Buffer.from(o.digest).toString('hex')), f); } }
    else assert.equal(o.hash !== false && o.signature === true, valid, `${f} ${k}: ${said}`);
  }
  assert.ok(n > 120, String(n));
});
test('own keys, as PEM and as C array', async () => {
  for (const t of ['rsa-2048', 'rsa-3072', 'ecdsa-p256', 'ecdsa-p384', 'ed25519']) { const r = await decodeImage(file(`own_${t}.bin`), text(`own_${t}.pem`)); assert.equal(r.images[0].signature, true, t); assert.equal(r.summary[0].level, 'good'); assert.ok(!r.images[0].example); }
  for (const [f, k] of [['own_fullkey.bin', 'ecdsa-p256'], ['own_pure.bin', 'ed25519'], ['own_ed512.bin', 'ed25519']]) { const r = await decodeImage(file(f), text(`own_${k}.pem`)); assert.equal(typeof r.images[0].signature, 'boolean', f); }
  assert.equal((await decodeImage(file('own_fullkey.bin'), text('own_c.txt'))).images[0].hdr, 512); assert.equal(readKey(text('own_c.txt')).kind, 'P-256'); assert.equal((await decodeImage(file('own_fullkey.bin'), text('own_c.txt'))).images[0].signature, true);
  assert.ok((await titles('own_ed25519.bin', text('own_ecdsa-p256.pem'))).includes('Signed with a different key'));
});
test('example keys are always reported', async () => { for (const f of readdirSync(dir).filter(x => x.startsWith('ex_'))) { const r = await decodeImage(file(f)); assert.ok(r.summary.some(s => s.title === 'Signed with a public example key'), f); assert.equal(r.images[0].signature, true, f); assert.match(r.images[0].example, new RegExp(f.slice(3, -4))); } });
test('damaged files', async () => {
  for (const [f, t] of [['changed.bin', 'The hash is wrong'], ['badsig.bin', 'The signature is wrong'], ['cut.bin', 'The image is cut off'], ['cut_tlv.bin', 'The records after the firmware are cut off'], ['notlv.bin', 'The records after the firmware are cut off'], ['plain.bin', 'This firmware has no MCUboot header'], ['unsigned.bin', 'The image is not signed']]) { const x = await titles(f); assert.ok(x.includes(t), f + ': ' + x); if (f !== 'unsigned.bin') assert.ok(!x.some(y => /intact|complete/.test(y)), f); }
  const good = file('own_ecdsa-p256.bin'), key = text('own_ecdsa-p256.pem'); for (let i = 0; i < good.length; i += 13) { const b = good.slice(); b[i] ^= 0x40; const r = await decodeImage(b, key); assert.ok(!r.summary.some(s => s.level === 'good'), `byte ${i}: ${r.summary.map(s => s.title)}`); }
  for (let n = 0; n < good.length; n += 37) assert.notEqual((await decodeImage(good.slice(0, n), key)).summary?.[0].level, 'good', `first ${n} bytes`);
});
test('records, slot trailer, HEX and several images in one file', async () => {
  const p = (await decodeImage(file('protected.bin'))).images[0]; assert.deepEqual(p.tlvs.filter(t => t.prot).map(t => t.type).sort((a, b) => a - b), [0x40, 0x50, 0xa5]);
  assert.ok((await titles('confirm.bin')).includes('The image is marked as confirmed')); assert.ok((await titles('confirm32.bin')).includes('The image is marked as confirmed')); assert.ok((await titles('pad.bin')).includes('The image is marked for a test start'));
  const h = await decodeImage(file('signed.hex')); assert.equal(h.images[0].address, 0x10000); assert.equal(h.images[0].hash, true); assert.deepEqual(h.images[0].vector, { sp: 0x20008000, pc: 0xc5e1 });
  const bad = file('signed.hex').replace(/^(:.{20})(.)/m, (m, a, c) => a + (c === '0' ? '1' : '0')); assert.match((await decodeImage(bad)).message, /wrong checksum/);
  const m = await decodeImage(file('merged.bin')); assert.deepEqual(m.images.map(i => [i.at, i.hash]), [[4096, true], [8192, true]]);
});
test('a private key is refused, and never used', async () => { const r = await decodeImage(file('own_ed25519.bin'), '-----BEGIN PRIVATE KEY-----\nMC4CAQ\n-----END PRIVATE KEY-----'); assert.ok(r.summary.some(s => /private key/.test(s.text))); assert.equal(r.images[0].signature, undefined); });
test('record types match image.h', () => { const src = { KEYHASH: 1, PUBKEY: 2, SHA256: 0x10, SHA384: 0x11, SHA512: 0x12, RSA2048_PSS: 0x20, ECDSA224: 0x21, ECDSA_SIG: 0x22, RSA3072_PSS: 0x23, ED25519: 0x24, SIG_PURE: 0x25, ENC_RSA2048: 0x30, ENC_KW: 0x31, ENC_EC256: 0x32, ENC_X25519: 0x33, ENC_X25519_SHA512: 0x34, DEPENDENCY: 0x40, SEC_CNT: 0x50, BOOT_RECORD: 0x60, DECOMP_SIZE: 0x70, DECOMP_SHA: 0x71, DECOMP_SIGNATURE: 0x72, COMP_DEC_SIZE: 0x73, UUID_VID: 0x74, UUID_CID: 0x75 }; assert.deepEqual(Object.fromEntries(Object.entries(TLVS).map(([k, v]) => [v[0], +k])), src); });
