// Decides which decoder a pasted text belongs to. One text can match several: a full device
// log often contains both a crash and modem traffic, and a bare number can be a register or an error code.
import { looksLikeFault } from './fault.js';
import { decodeModbus } from './modbus.js';
import { decodeTls, mbed, ESP } from './tls.js';
import { hasMagic } from './mcuboot.js';
import { isDer } from './bytes.js';
const TLS = /mbedtls|esp[-_]tls|openssl|\bSSL\b|\bTLS|x509|\bPSA_ERROR_|\bverify[ _](?:error|return code|result)|\bcertificate verif/im;
// A number without any other text. Mbed TLS codes are negative, but many logs print them without the sign.
export const bare = t => typeof t === 'string' && /^\s*-?(?:0x[0-9a-f]+|\d+)\s*$/i.test(t);
function tlsNumber(t) {
  const s = t.trim(), neg = s[0] === '-', v = parseInt(s.replace('-', ''), /0x/i.test(s) ? 16 : 10); if (!v || v > 0xffff) return false;
  if (!neg) return /0x/i.test(s) && (ESP.some(e => e[0] === v) || (v >= 0x1000 && v < 0x8000 && !!mbed(v)?.high.length && !mbed(v).partial));
  const r = decodeTls(t); return r.ok && !r.unknown;
}
export function detect(t) {
  if (t instanceof Uint8Array) return !hasMagic(t) && isDer(t) ? ['cert'] : ['mcuboot'];
  if (/-----BEGIN /.test(t) || /^\s*MI[A-Za-z0-9+/=\s]{100,}$/.test(t)) return ['cert'];
  if (/^\s*:[0-9a-f]{8}[0-9a-f]*\s*\n\s*:[0-9a-f]{8}/i.test(t) && /^:[0-9a-f]{6}01[0-9a-f]*\s*$/im.test(t)) return ['mcuboot'];
  if (/^\s*(?:(?:0x)?[0-9a-f]{4,16}:?\s+)?3d\s?b8\s?f3\s?96/i.test(t)) return ['mcuboot'];
  const kinds = [];
  if (looksLikeFault(t)) kinds.push('fault');
  if (bare(t)) { if (tlsNumber(t)) kinds.push('tls'); return kinds; }
  if (/(^|[\s>\]])[+%][A-Z][A-Z0-9 ]+:|\bAT[+%][A-Z]/m.test(t)) kinds.push('modem');
  if (TLS.test(t) && decodeTls(t).ok) kinds.push('tls');
  if (!kinds.length) { const m = decodeModbus(t); if (m.ok && (m.frames.length || m.sun.length || m.rows.some(r => r.reg || r.found?.level === 'bad'))) kinds.push('modbus'); }
  return kinds;
}
