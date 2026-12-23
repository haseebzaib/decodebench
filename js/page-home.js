import { decodeFault } from './fault.js';
import { decodeModem } from './modem.js';
import { analyse } from './x509.js';
import { $, h, finding, setup } from './ui.js';
import { FAULT, MODEM, CERT } from './samples.js';
const out = $('#out'); let turn = 0;
export function detect(t) {
  if (t instanceof Uint8Array || /-----BEGIN /.test(t) || /^\s*MI[A-Za-z0-9+/=\s]{100,}$/.test(t)) return 'cert';
  if (/\b(CFSR|HFSR|MMFSR|UFSR|BFSR)\b|ZEPHYR FATAL ERROR|\*{5} \w+ FAULT|0xe000ed2/i.test(t)) return 'fault';
  if (/(^|\s)[+%][A-Z][A-Z0-9 ]+:|\bAT[+%][A-Z]/m.test(t)) return 'modem';
  return null;
}
async function show(input, message) {
  const mine = ++turn;
  if (message) { out.replaceChildren(h('p', { class: 'err' }, message)); return; }
  if (typeof input === 'string' && !input.trim()) { out.replaceChildren(h('p', { class: 'empty' }, 'The answer appears here.')); return; }
  const kind = detect(input); let list = [], page, name;
  if (kind === 'fault') { const r = decodeFault(input); page = 'hardfault-decoder'; name = 'HardFault decoder'; list = r.ok ? r.causes.map(c => ({ level: c.key === 'NONE' ? 'info' : 'bad', title: c.title, text: c.why })) : [{ level: 'info', title: 'More data needed', text: r.message }]; }
  else if (kind === 'modem') { const r = decodeModem(input); page = 'at-command-decoder'; name = 'AT command decoder'; list = r.ok ? r.summary : [{ level: 'info', title: 'Nothing decoded', text: r.message }]; }
  else if (kind === 'cert') { const r = await analyse(input); page = 'certificate-checker'; name = 'certificate checker'; list = r.findings.length ? r.findings : r.items.length ? [{ level: 'good', title: 'No problems found', text: 'The certificate was read correctly.' }] : r.errors.map(e => ({ level: 'bad', title: 'Could not be read', text: e })); }
  if (mine !== turn) return;
  if (!kind) { out.replaceChildren(h('p', { class: 'err' }, 'This does not look like a crash log, a modem log or a certificate. If it is one, open its decoder below and paste it there.')); return; }
  const go = h('a', { href: `./${page}/` }, `Open in the ${name}`);
  go.addEventListener('click', () => { if (typeof input === 'string') try { sessionStorage.setItem(kind, input); } catch { /* the page opens empty */ } });
  out.replaceChildren(...list.slice(0, 3).map((f, i) => finding(f, i === 0)), h('p', null, go, ' for every register, field and check.'));
}
setup({ samples: { fault: FAULT.zephyr, modem: MODEM.rejected, cert: CERT.mismatch }, onChange: show, binary: true });
