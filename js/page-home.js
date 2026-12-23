import { decodeFault } from './fault.js';
import { decodeModem } from './modem.js';
import { analyse } from './x509.js';
import { $, h, finding, setup } from './ui.js';
import { detect } from './detect.js';
import { FAULT, MODEM, CERT } from './samples.js';
const out = $('#out'); let turn = 0;
async function show(input) {
  const mine = ++turn;
  if (input === null) return;
  const kinds = detect(input), parts = [];
  for (const kind of kinds) {
    let list, page, name;
    if (kind === 'fault') { const r = decodeFault(input); page = 'hardfault-decoder'; name = 'HardFault decoder'; list = r.ok ? r.causes.map(c => ({ level: c.level, title: c.title, text: c.why })) : [{ level: 'info', title: 'More data needed', text: r.message }]; }
    else if (kind === 'modem') { const r = decodeModem(input); page = 'at-command-decoder'; name = 'AT command decoder'; list = r.ok ? r.summary : [{ level: 'info', title: 'Nothing decoded', text: r.message }]; }
    else { const r = await analyse(input); page = 'certificate-checker'; name = 'certificate checker'; list = r.findings.length ? r.findings : r.items.length ? [{ level: 'good', title: 'No problems found', text: 'The certificate was read correctly.' }] : r.errors.map(e => ({ level: 'bad', title: 'Could not be read', text: e })); }
    const go = h('a', { href: `./${page}/` }, `Open in the ${name}`);
    go.addEventListener('click', () => { if (typeof input === 'string') try { sessionStorage.setItem(kind, input); } catch { /* the page opens empty */ } });
    parts.push(...list.slice(0, 3).map((f, i) => finding(f, i === 0)), h('p', null, go, ' for every register, field and check.'));
  }
  if (mine !== turn) return;
  if (kinds.length > 1) parts.unshift(h('p', null, 'This log contains both a crash and modem messages.'));
  out.replaceChildren(...(kinds.length ? parts : [h('p', { class: 'err' }, 'This does not look like a crash log, a modem log or a certificate. If it is one, open its decoder below and paste it there.')]));
}
setup({ samples: { fault: FAULT.zephyr, modem: MODEM.rejected, cert: CERT.mismatch }, onChange: show, binary: true });
