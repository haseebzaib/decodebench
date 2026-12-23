// Decides which decoder a pasted text belongs to. One text can match two: a full device
// log often contains both a crash and modem traffic.
import { looksLikeFault } from './fault.js';
export function detect(t) {
  if (t instanceof Uint8Array || /-----BEGIN /.test(t) || /^\s*MI[A-Za-z0-9+/=\s]{100,}$/.test(t)) return ['cert'];
  const kinds = [];
  if (looksLikeFault(t)) kinds.push('fault');
  if (/(^|[\s>\]])[+%][A-Z][A-Z0-9 ]+:|\bAT[+%][A-Z]/m.test(t)) kinds.push('modem');
  return kinds;
}
