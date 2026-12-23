// MCUboot firmware images: header, TLV records, hash, signature and slot trailer. No DOM in here.
// Source: docs/design.md, boot/bootutil/include/bootutil/image.h and scripts/imgtool of the MCUboot project.
import { EXAMPLES } from './mcuboot-keys.js';
import { readHex } from './bytes.js';
export const MAGIC = 0x96f3b83d;
export const FLAGS = { 0x1: 'position independent (not supported)', 0x4: 'encrypted with AES-128', 0x8: 'encrypted with AES-256', 0x10: 'not bootable on its own', 0x20: 'copied to RAM before it runs', 0x100: 'built for a fixed flash address', 0x200: 'compressed with LZMA1', 0x400: 'compressed with LZMA2', 0x800: 'compressed with the Arm Thumb filter' };
export const TLVS = {
  0x01: ['KEYHASH', 'Hash of the public key'], 0x02: ['PUBKEY', 'Public key'], 0x10: ['SHA256', 'SHA-256 of the image'], 0x11: ['SHA384', 'SHA-384 of the image'], 0x12: ['SHA512', 'SHA-512 of the image'],
  0x20: ['RSA2048_PSS', 'RSA-2048 signature'], 0x21: ['ECDSA224', 'ECDSA P-224 signature, no longer supported'], 0x22: ['ECDSA_SIG', 'ECDSA signature'], 0x23: ['RSA3072_PSS', 'RSA-3072 signature'], 0x24: ['ED25519', 'Ed25519 signature'], 0x25: ['SIG_PURE', 'The signature covers the image itself, not its hash'],
  0x30: ['ENC_RSA2048', 'Encryption key, locked with RSA-2048'], 0x31: ['ENC_KW', 'Encryption key, locked with AES key wrap'], 0x32: ['ENC_EC256', 'Encryption key, locked with ECIES P-256'], 0x33: ['ENC_X25519', 'Encryption key, locked with ECIES X25519'], 0x34: ['ENC_X25519_SHA512', 'Encryption key, locked with ECIES X25519 and SHA-512'],
  0x40: ['DEPENDENCY', 'Needs another image'], 0x50: ['SEC_CNT', 'Security counter'], 0x60: ['BOOT_RECORD', 'Record for measured boot'], 0x70: ['DECOMP_SIZE', 'Size after decompression'], 0x71: ['DECOMP_SHA', 'Hash after decompression'], 0x72: ['DECOMP_SIGNATURE', 'Signature of the decompressed image'], 0x73: ['COMP_DEC_SIZE', 'Size of the compressed image after decryption'], 0x74: ['UUID_VID', 'Vendor ID'], 0x75: ['UUID_CID', 'Device class ID'],
};
const HASH = { 0x10: ['SHA-256', 32], 0x11: ['SHA-384', 48], 0x12: ['SHA-512', 64] }, SIGS = [0x20, 0x21, 0x22, 0x23, 0x24];
const view = b => new DataView(b.buffer, b.byteOffset, b.byteLength), hex = b => Array.from(b, x => x.toString(16).padStart(2, '0')).join(''), h32 = v => '0x' + (v >>> 0).toString(16).toUpperCase().padStart(8, '0');
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]), subtle = () => globalThis.crypto && globalThis.crypto.subtle, sha = async (alg, b) => new Uint8Array(await subtle().digest(alg, b));
const versionAt = (d, i) => `${d.getUint8(i)}.${d.getUint8(i + 1)}.${d.getUint16(i + 2, true)}+${d.getUint32(i + 4, true)}`;
export const size = n => (n < 1024 ? `${n} bytes` : `${(n / 1024).toFixed(1)} KB (${n} bytes)`);

/* ---------- files ---------- */
// Intel HEX to pieces of memory. A HEX file decides where bytes are written, so every record must follow the format.
const SHAPE = { 1: ['end', 0], 2: ['extended segment address', 2], 3: ['start segment address', 4], 4: ['extended linear address', 2], 5: ['start linear address', 4] };
export function fromHex(text) {
  const recs = []; let base = 0, segment = false, n = 0, end = 0;
  for (const raw of text.split(/\r\n|\r|\n/)) {
    n++; const l = raw.trim(), bad = why => { throw new Error(`Line ${n} of the HEX file ${why}.`); }; if (!l) continue;
    if (end) bad(`comes after the end record on line ${end}. Two HEX files may have been joined; use a merge tool such as mergehex or srec_cat instead`);
    if (!/^:[0-9a-f]{10,}$/i.test(l) || l.length % 2 === 0) bad('is not a record of the Intel HEX format');
    const b = Uint8Array.from(l.slice(1).match(/../g), x => parseInt(x, 16)); if (b.length !== b[0] + 5) bad('has a wrong length'); if (b.reduce((a, x) => a + x, 0) & 255) bad('has a wrong checksum, so the file is damaged');
    const a = (b[1] << 8) | b[2], data = b.subarray(4, -1), type = b[3];
    if (type === 0) {
      if (segment && a + data.length > 65536) { const k = 65536 - a; recs.push({ at: base + a, data: data.subarray(0, k), n }, { at: base, data: data.subarray(k), n }); } // wraps inside its segment
      else { if (base + a + data.length > 2 ** 32) bad('goes past the last 32-bit address'); if (data.length) recs.push({ at: base + a, data, n }); }
      continue;
    }
    const s = SHAPE[type]; if (!s) bad(`has the unknown record type ${b[3].toString(16).toUpperCase().padStart(2, '0')}`);
    if (data.length !== s[1]) bad(`is an ${s[0]} record with ${data.length} data byte${data.length === 1 ? '' : 's'} instead of ${s[1]}`); if (a !== 0) bad(`is an ${s[0]} record with an address that is not 0`);
    if (type === 1) end = n; else if (type === 2) { base = ((data[0] << 8) | data[1]) * 16; segment = true; } else if (type === 4) { base = ((data[0] << 8) | data[1]) * 65536; segment = false; }
  }
  if (!end) throw new Error('The HEX file has no end record, so it is cut off.');
  const out = []; for (const r of [...recs].sort((x, y) => x.at - y.at)) { const last = out[out.length - 1], stop = r.at + r.data.length; if (last && r.at <= last.end) last.end = Math.max(last.end, stop); else out.push({ start: r.at, end: stop }); }
  for (const p of out) { p.bytes = new Uint8Array(p.end - p.start); p.line = new Uint32Array(p.end - p.start); }
  for (const r of recs) {
    let lo = 0, hi = out.length - 1; while (lo < hi) { const m = (lo + hi + 1) >> 1; if (out[m].start <= r.at) lo = m; else hi = m - 1; } const p = out[lo], o = r.at - p.start;
    for (let i = 0; i < r.data.length; i++) { if (p.line[o + i] && p.bytes[o + i] !== r.data[i]) throw new Error(`Lines ${p.line[o + i]} and ${r.n} of the HEX file write different bytes to the same address, ${h32(r.at + i)} (${hex([p.bytes[o + i]])} and ${hex([r.data[i]])}). It is not clear which one is meant.`); p.bytes[o + i] = r.data[i]; p.line[o + i] = r.n; }
  }
  return out.map(p => ({ start: p.start, bytes: p.bytes }));
}
export const hasMagic = b => b.length >= 4 && view(b).getUint32(0, true) === MAGIC;
// Says what a file is if it has no MCUboot image in it
function whatIsIt(b) {
  const d = b.length >= 8 ? view(b) : null, first = d ? d.getUint32(0, true) : 0;
  if (!d) return ['The file is too short', 'An MCUboot image has a header of at least 32 bytes.', []];
  if (first === 0x96f3b83c) return ['This is an image for a very old MCUboot', 'It has the header of version 1, which current versions do not accept.', ['Sign the firmware again with a current imgtool.']];
  if (d.getUint32(0) === MAGIC) return ['The image is big-endian', 'The header is stored with the high byte first. This tool reads little-endian images only.', ['If this is a dump of 32-bit words, for example from nrfjprog, read the memory again byte by byte.']];
  if (b[0] === 0x50 && b[1] === 0x4b) return ['This is a ZIP file', 'Update packages such as dfu_application.zip contain the image.', ['Unpack it, then load the .bin file from inside.']];
  if (b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) return ['This is an ELF file', 'It is the output of the linker, not a signed image.', ['Load the signed file, for example zephyr.signed.bin.']];
  if (b.every(x => x === 255)) return ['The memory is erased', 'Every byte is FF, so there is no image in it.', []];
  if (d.getUint32(0, true) >>> 28 === 2 && d.getUint32(4, true) & 1) return ['This firmware has no MCUboot header', 'It starts with the vector table of a Cortex-M, so it was not signed with imgtool. MCUboot will not start it.', ['Load the signed file, for example zephyr.signed.bin.', 'In Zephyr, set CONFIG_BOOTLOADER_MCUBOOT=y so that the build signs the image.']];
  return ['No MCUboot image found', 'The magic number 3D B8 F3 96 is not in this file.', ['Load the signed .bin or .hex file that the build creates.']];
}

/* ---------- keys ---------- */
const der = (tag, ...parts) => { const b = parts.flatMap(p => [...p]), n = b.length; return Uint8Array.from([tag, ...(n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255]), ...b]); };
const RSA_ID = [0x30, 0x0d, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1, 5, 0];
const fromB64 = s => Uint8Array.from(atob(s.replace(/\s/g, '')), c => c.charCodeAt(0));
// MCUboot hashes RSA keys in their short form (PKCS#1), and all others as SubjectPublicKeyInfo
function keyOf(spki, name) {
  const s = hex(spki.subarray(0, 40)), n = spki.length; let kind = null, core = spki;
  if (s.includes('2a864886f70d010101')) { const i = s.indexOf('0500') / 2 + 2, l = spki[i + 1] & 128 ? 2 + (spki[i + 1] & 127) : 2; core = spki.subarray(i + l + 1); kind = n > 380 ? (n < 450 ? 'RSA-3072' : 'RSA') : n > 280 && n < 310 ? 'RSA-2048' : 'RSA'; }
  else if (s.includes('2a8648ce3d030107')) kind = 'P-256'; else if (s.includes('2b81040022')) kind = 'P-384'; else if (s.startsWith('302a300506032b6570')) kind = 'Ed25519';
  return kind ? { spki, core, kind, name } : null;
}
export function readKey(text) {
  const t = text.trim(); if (!t) return null;
  const m = t.match(/-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/); if (/PRIVATE KEY/.test(m ? m[1] : t)) return { error: 'This is a private key. Do not paste it into websites. Create the public key with: imgtool getpub -k key.pem -e pem' };
  if (!m) { const h = t.replace(/\/\*[\s\S]*?\*\//g, '').match(/0x[0-9a-f]{2}\b/gi); if (h && h.length > 40) { const b = Uint8Array.from(h, x => parseInt(x, 16)), k = keyOf(b) || keyOf(der(0x30, RSA_ID, der(3, [0], b))); if (k) return k; } return { error: 'This is not a public key. Paste PEM text that starts with -----BEGIN PUBLIC KEY-----, or the C array from imgtool getpub.' }; }
  try { const b = fromB64(m[2]), k = m[1] === 'RSA PUBLIC KEY' ? keyOf(der(0x30, RSA_ID, der(3, [0], b))) : m[1] === 'PUBLIC KEY' ? keyOf(b) : null; return k || { error: `MCUboot does not use this kind of key (${m[1].toLowerCase()}).` }; } catch { return { error: 'The text of the public key is damaged.' }; }
}
const examples = EXAMPLES.map(([name, b]) => keyOf(fromB64(b), name.replace('-pkcs8', '').replace('-pub', '')));
function rawEc(sig, n) { // DER signature to r and s
  const out = new Uint8Array(n * 2); if (sig[0] !== 0x30) return null; let i = 2; for (const k of [0, 1]) { if (sig[i] !== 2) return null; let l = sig[i + 1], v = sig.subarray(i + 2, i + 2 + l); while (v.length > n && v[0] === 0) v = v.subarray(1); if (v.length > n) return null; out.set(v, n * (k + 1) - v.length); i += 2 + l; } return out;
}
const FITS = { 'RSA-2048': 0x20, 'RSA-3072': 0x23, 'P-256': 0x22, 'P-384': 0x22, Ed25519: 0x24 };
// true, false, or null when this browser cannot check it
async function check(key, sig, img) {
  const s = subtle(); if (!s) return null; let imp, alg, data = img.covered, v = sig;
  if (key.kind.startsWith('RSA')) { imp = { name: 'RSA-PSS', hash: 'SHA-256' }; alg = { name: 'RSA-PSS', saltLength: 32 }; }
  else if (key.kind.startsWith('P-')) { imp = { name: 'ECDSA', namedCurve: key.kind }; alg = { name: 'ECDSA', hash: key.kind === 'P-384' ? 'SHA-384' : 'SHA-256' }; v = rawEc(sig, key.kind === 'P-384' ? 48 : 32); if (!v) return false; }
  else { imp = alg = { name: 'Ed25519' }; if (!img.pure) { if (!img.digest) return null; data = img.digest; } }
  let k; try { k = await s.importKey('spki', key.spki, imp, false, ['verify']); } catch { return null; } try { return await s.verify(alg, k, v, data); } catch { return null; }
}

/* ---------- one image ---------- */
export async function readImage(b, at, base, key) {
  const d = view(b), o = { at, address: base === null ? null : base + at, tlvs: [], problems: [] }, u32 = i => d.getUint32(at + i, true), u16 = i => d.getUint16(at + i, true), add = (level, title, text, checks = []) => o.problems.push({ level, title, text, checks });
  Object.assign(o, { load: u32(4), hdr: u16(8), prot: u16(10), img: u32(12), flags: u32(16), version: versionAt(d, at + 20) });
  o.encrypted = !!(o.flags & 0xc); o.compressed = !!(o.flags & 0xe00); const start = at + o.hdr, end = start + o.img;
  if (o.hdr < 32) { add('bad', 'The header size is not valid', `It says ${o.hdr} bytes, but a header has at least 32.`); return o; }
  if (end > b.length) { add('bad', 'The image is cut off', `The header announces ${size(o.img)} of firmware, but the file ends ${size(end - b.length)} too early.`, ['Copy or download the file again.', 'If it comes from an update over the air, the transfer was not complete.']); return o; }
  if (!o.encrypted && !o.compressed && o.img >= 8) { const sp = d.getUint32(start, true), pc = d.getUint32(start + 4, true); if (sp >>> 28 === 2 || sp >>> 28 === 3) if (pc & 1) o.vector = { sp, pc }; if (!o.vector && o.img >= 8 && b.subarray(start, start + 8).every(x => x === 0 || x === 255)) add('warn', 'The firmware starts with empty bytes', `There is no code directly after the ${o.hdr}-byte header.`, ['The header size given to imgtool must match the space the linker leaves in front of the vector table. In Zephyr this is CONFIG_ROM_START_OFFSET.']); }
  let p = end; const area = prot => {
    if (p + 4 > b.length) return 'cut'; const magic = d.getUint16(p, true), total = d.getUint16(p + 2, true); if (magic !== (prot ? 0x6908 : 0x6907)) return 'magic';
    const stop = p + total; if (total < 4 || stop > b.length) return 'cut'; let i = p + 4;
    while (i < stop) { if (i + 4 > stop) return 'broken'; const type = d.getUint16(i, true), len = d.getUint16(i + 2, true); if (i + 4 + len > stop) return 'broken'; o.tlvs.push({ type, len, prot, at: i - at, data: b.subarray(i + 4, i + 4 + len) }); i += 4 + len; } p = stop; return null;
  };
  const why = { cut: ['The records after the firmware are cut off', 'The hash and signature are missing or not complete.', ['Copy or download the file again.']], magic: ['The records after the firmware are missing', 'After the firmware there must be a list with the hash and the signature. Something else is in its place.', ['The file may be cut, or its size was changed after signing.']], broken: ['The records after the firmware are damaged', 'A record is longer than the list it is in.', ['Copy or download the file again.']] };
  if (o.prot) { const e = area(true); if (e) { add('bad', ...why[e]); return o; } if (p - end !== o.prot) { add('bad', 'The size of the protected records is wrong', `The header says ${o.prot} bytes, but the list has ${p - end}.`); } }
  else if (p + 2 <= b.length && d.getUint16(p, true) === 0x6908) { add('bad', 'The header hides the protected records', 'There is a list of protected records, but the header gives its size as 0. MCUboot refuses such an image.'); return o; }
  o.covered = b.subarray(at, p); const e = area(false); if (e) { add('bad', ...why[e]); return o; }
  o.end = p; o.total = p - at; const get = t => o.tlvs.find(x => x.type === t); o.pure = !!get(0x25);
  // Hash
  const h = o.tlvs.find(x => HASH[x.type]); if (h) o.hashName = HASH[h.type][0];
  if (!h) { if (!o.pure) add('bad', 'The image has no hash', 'MCUboot cannot check the image without it.', ['Sign the image again with imgtool.']); }
  else if (h.len !== HASH[h.type][1]) add('bad', 'The hash has a wrong length', `It has ${h.len} bytes instead of ${HASH[h.type][1]}.`);
  else if (o.encrypted) o.hash = null; else if (subtle()) { o.digest = await sha(HASH[h.type][0], o.covered); o.hash = same(o.digest, h.data); if (!o.hash) add('bad', 'The hash is wrong', 'The firmware or its header was changed after signing, or the file is damaged. MCUboot will refuse this image.', ['Do not edit a signed file. Change the firmware first, then sign it.', 'Copy or download the file again and compare the sizes.']); }
  // Signature
  o.sigs = o.tlvs.filter(x => SIGS.includes(x.type)); const kh = get(0x01), pk = get(0x02), belongs = async k => { if (pk) return same(pk.data, k.core); if (!kh) return null; for (const [alg, n] of Object.values(HASH)) if (n === kh.len && same(await sha(alg, k.core), kh.data)) return true; return false; };
  if (!o.sigs.length) add('warn', 'The image is not signed', `It has ${h ? 'a hash but no signature' : 'no signature'}. Anyone can create such an image.`, ['Give imgtool a key with -k. In Zephyr, set CONFIG_MCUBOOT_SIGNATURE_KEY_FILE.', 'Check that the bootloader requires a signature. If it accepts this image, it accepts any firmware.']);
  else if (subtle()) {
    for (const k of examples) if (await belongs(k)) o.example = k.name; if (o.example) add('bad', 'Signed with a public example key', `The image is signed with ${o.example} from the MCUboot project. Its private key is on the internet, so anyone can sign firmware for a device that trusts it.`, ['Create your own key with imgtool keygen, keep it secret, and build bootloader and firmware with it.', 'This is fine for development boards, but not for products.']);
    if (key && !key.error) {
      const match = await belongs(key), sig = o.sigs.find(x => x.type === FITS[key.kind]);
      if (match === false) { o.signature = false; add('bad', 'Signed with a different key', 'The image names another public key than the one you gave.', ['Check which key the build used, and which one is in the bootloader.']); }
      else if (!sig) { o.signature = false; add('bad', 'The key has the wrong type', `Your key is ${key.kind}, but the image has ${o.sigs.map(x => TLVS[x.type][1]).join(', ')}.`); }
      else if (o.encrypted) add('info', 'The signature cannot be checked', 'The firmware is encrypted, and the signature covers the firmware before encryption.');
      else { o.signature = await check(key, sig.data, o); if (o.signature === false) add('bad', 'The signature is wrong', 'It was not made with your key for this firmware.', ['Sign the image again with the right key.']); else if (o.signature === null) add('info', 'This browser cannot check the signature', `It does not support ${key.kind}. The hash was still checked.`, ['Use imgtool verify -k key.pem, or another browser.']); }
    } else if (o.example && !o.encrypted) { const k = examples.find(x => x.name === o.example), sig = o.sigs.find(x => x.type === FITS[k.kind]); if (sig) o.signature = await check(k, sig.data, o); if (o.signature === false) add('bad', 'The signature is wrong', 'It names the example key but was not made with it for this firmware.'); }
  }
  if (o.encrypted && !o.tlvs.some(x => x.type >= 0x30 && x.type <= 0x34)) add('bad', 'The encryption key is missing', 'The header says that the firmware is encrypted, but there is no record with the key.');
  if (!o.encrypted && o.tlvs.some(x => x.type >= 0x30 && x.type <= 0x34)) add('info', 'Readable firmware with an encryption key', 'The image has the record for encryption, but the firmware itself is not encrypted. This is right for the first slot, not for an update file.');
  if (o.version === '0.0.0+0') add('info', 'The version is 0.0.0', 'All images look equally old, so protection against downgrades cannot work.', ['Give imgtool a version with -v. In Zephyr, use a VERSION file or CONFIG_MCUBOOT_IMGTOOL_SIGN_VERSION.']);
  return o;
}
export function tlvText(t) {
  const d = view(t.data);
  if (t.type === 0x40 && t.len >= 12) return `Image ${d.getUint8(0)}, version ${versionAt(d, 4)} or newer`;
  if ((t.type === 0x50 || t.type === 0x70 || t.type === 0x73) && t.len === 4) return String(d.getUint32(0, true));
  if ((t.type === 0x74 || t.type === 0x75) && t.len === 16) return hex(t.data).replace(/(.{8})(.{4})(.{4})(.{4})(.{12})/, '$1-$2-$3-$4-$5');
  return hex(t.data);
}
export const tlvName = t => TLVS[t.type]?.[0] || ((t.type & 255) >= 0xa0 && t.type < 0xffff ? 'Vendor' : 'Unknown'), flagList = v => { const out = []; for (let i = 0; i < 32; i++) if ((v >>> i) & 1) out.push(FLAGS[2 ** i] || `unknown bit ${i}`); return out; };

// The end of a slot tells MCUboot what to do with the image
const TAIL = '2de15d29410b8d77679c110f1f8a', TAIL8 = '77c295f360d2ef7f3552500f2cb67980';
export function readTrailer(b) {
  if (b.length < 48) return null; const m = hex(b.subarray(-16)); let align = null; if (m === TAIL8) align = 8; else if (m.slice(4) === TAIL) align = b[b.length - 16] | (b[b.length - 15] << 8); if (!align || align > 1024) return null;
  const magic = Math.ceil(16 / align) * align, ok = b[b.length - magic - align], copy = b[b.length - magic - 2 * align]; return { align, ok: ok === 1, copy: copy === 1 };
}

export async function decodeImage(input, keyText = '') {
  const key = readKey(keyText), summary = []; let parts, kind = 'bin';
  if (typeof input === 'string') {
    const t = input.trim();
    if (/^:[0-9a-f]{8}/i.test(t)) { try { parts = fromHex(t); kind = 'hex'; } catch (e) { return { ok: false, message: e.message }; } }
    else {
      const h = readHex(t); if (h?.bad) return { ok: false, message: h.bad }; if (!h?.bytes || h.bytes.length < 4) return { ok: false, message: 'Load the signed .bin or .hex file, or paste a hex dump of its beginning.' };
      if (h.gap) return { ok: false, message: `The addresses of the dump jump at line ${h.gap}, so a part is missing. Paste the dump without gaps.` }; parts = [{ start: null, bytes: h.bytes }]; kind = 'dump';
    }
  } else if (input[0] === 58 && /^:[0-9a-f]{8}/i.test(new TextDecoder().decode(input.subarray(0, 12)))) { try { parts = fromHex(new TextDecoder().decode(input)); kind = 'hex'; } catch (e) { return { ok: false, message: e.message }; } }
  else parts = [{ start: null, bytes: input }];
  const images = [], trailers = [];
  for (const { start, bytes } of parts) {
    let i = 0; while (i + 32 <= bytes.length) { if (bytes[i] === 0x3d && view(bytes).getUint32(i, true) === MAGIC && (i === 0 || (view(bytes).getUint16(i + 8, true) >= 32 && view(bytes).getUint32(i + 28, true) === 0))) { const o = await readImage(bytes, i, start, key); images.push(o); i += Math.max(4, o.total ? (o.total + 3) & ~3 : 4); } else i += 4; }
    const t = readTrailer(bytes); if (t) trailers.push(t);
  }
  // The beginning of an image, with less than a header after it
  const piece = parts.find(({ bytes: b }) => { for (let i = Math.max(0, (b.length - 28) & ~3); i + 4 <= b.length; i += 4) if (view(b).getUint32(i, true) === MAGIC && b.length - i < 32) return true; return false; });
  if (piece && !images.length) { const b = piece.bytes, i = [...b.keys()].find(k => k % 4 === 0 && k + 4 <= b.length && view(b).getUint32(k, true) === MAGIC); summary.push({ level: 'bad', title: 'The header is cut off', text: `The magic number of MCUboot is there, but only ${b.length - i} bytes follow from its start. A header has at least 32 bytes.`, checks: ['Load the whole signed file.'] }); }
  if (key?.error) summary.push({ level: 'warn', title: 'The public key was not used', text: key.error, checks: [] });
  if (!images.length && piece) return { ok: true, images, trailers, summary, kind };
  if (!images.length) { const [title, text, checks] = whatIsIt(parts[0]?.bytes || new Uint8Array()); return { ok: true, images, trailers, summary: [{ level: 'bad', title, text, checks }, ...summary], kind }; }
  for (const [n, o] of images.entries()) {
    const bad = o.problems.some(x => x.level === 'bad' && x.title !== 'Signed with a public example key'), who = images.length > 1 ? `Image ${n + 1}: ` : '', sig = o.signature === true ? (key && !key.error ? 'The signature is valid for your key.' : 'The signature is valid.') : o.sigs?.length && o.signature === undefined && !o.encrypted ? 'The signature was not checked, because that needs your public key.' : '';
    if (!bad) { const plain = o.signature === true || o.hash === true; summary.push({ level: plain ? 'good' : 'info', title: `${who}${plain ? 'The image is intact' : 'The image is complete'}, version ${o.version.replace(/\+0$/, '')}`, text: `${o.hash ? 'The hash is right.' : o.encrypted ? 'The firmware is encrypted, so its hash cannot be checked without the key.' : ''} ${sig}`.trim(), checks: [] }); }
    for (const x of o.problems) summary.push({ ...x, title: who + x.title });
  }
  const t = trailers[0]; if (t && images.length) summary.push({ level: 'info', title: t.ok ? 'The image is marked as confirmed' : 'The image is marked for a test start', text: t.ok ? 'MCUboot will keep it and not go back to the old firmware.' : 'After the swap, MCUboot starts it once. If the firmware does not confirm itself, the next reset brings back the old one.', checks: [] });
  const order = { bad: 0, good: 1, warn: 2, info: 3 }; return { ok: true, images, trailers, kind, key: key && !key.error ? key.kind : null, summary: summary.map((x, i) => [x, i]).sort((a, b) => order[a[0].level] - order[b[0].level] || a[1] - b[1]).map(x => x[0]) };
}
