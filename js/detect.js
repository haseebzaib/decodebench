// Decides which decoder a pasted text belongs to. One text can match several: a full device
// log often contains both a crash and modem traffic.
import { looksLikeFault } from './fault.js';
import { decodeModbus } from './modbus.js';
import { decodeTls } from './tls.js';
import { hasMagic } from './mcuboot.js';
export function detect(t) {
  if (t instanceof Uint8Array) return hasMagic(t) || t[0] === 58 ? ['mcuboot'] : t[0] === 48 ? ['cert'] : ['mcuboot'];
  if (/-----BEGIN /.test(t) || /^\s*MI[A-Za-z0-9+/=\s]{100,}$/.test(t)) return ['cert'];
  if (/^\s*:[0-9a-f]{8}[0-9a-f]*\s*\n\s*:[0-9a-f]{8}/i.test(t) && /^:00000001ff\s*$/im.test(t)) return ['mcuboot'];
  const kinds = [];
  if (looksLikeFault(t)) kinds.push('fault');
  if (/(^|[\s>\]])[+%][A-Z][A-Z0-9 ]+:|\bAT[+%][A-Z]/m.test(t)) kinds.push('modem');
  if (/mbedtls|esp-tls|\bSSL\b|\bTLS\b|x509|verify error|^\s*-0x[2-7][0-9a-f]{3}\s*$/im.test(t) && decodeTls(t).ok) kinds.push('tls');
  if (!kinds.length) { const m = decodeModbus(t); if (m.ok && (m.frames.length || m.sun.length || m.rows.some(r => r.reg || r.found?.level === 'bad'))) kinds.push('modbus'); }
  return kinds;
}
