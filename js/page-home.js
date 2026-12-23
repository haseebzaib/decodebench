import { decodeFault } from './fault.js';
import { decodeModem } from './modem.js';
import { decodeModbus } from './modbus.js';
import { decodeTls } from './tls.js';
import { decodeImage } from './mcuboot.js';
import { analyse } from './x509.js';
import { $, h, finding, setup } from './ui.js';
import { detect, bare } from './detect.js';
import { isText } from './bytes.js';
import { FAULT, MODEM, CERT, MODBUS, TLS } from './samples.js';
const out = $('#out'); let turn = 0;
const list = r => (r.ok ? r.summary : [{ level: 'info', title: 'Nothing decoded', text: r.message }]);
const KINDS = {
  fault: ['hardfault-decoder', 'HardFault decoder', t => { const r = decodeFault(t); return r.ok ? r.causes.map(c => ({ level: c.level, title: c.title, text: c.why })) : [{ level: 'info', title: 'More data needed', text: r.message }]; }],
  modem: ['at-command-decoder', 'AT command decoder', t => list(decodeModem(t))],
  tls: ['tls-error-decoder', 'TLS error decoder', t => list(decodeTls(t))],
  modbus: ['modbus-decoder', 'Modbus decoder', t => list(decodeModbus(t))],
  mcuboot: ['mcuboot-image-checker', 'MCUboot image checker', async t => list(await decodeImage(t))],
  cert: ['certificate-checker', 'certificate checker', async t => { const r = await analyse(t); return r.findings.length ? r.findings : r.items.length ? [{ level: 'good', title: 'No problems found', text: 'The certificate was read correctly.' }] : r.errors.map(e => ({ level: 'bad', title: 'Could not be read', text: e })); }],
};
const ASSUME = { fault: 'If it is the CFSR register of a Cortex-M:', tls: 'If it is an error code from TLS:' };
async function show(input) {
  const mine = ++turn;
  if (input === null) return;
  const kinds = detect(input), parts = [];
  for (const kind of kinds) {
    const [page, name, decode] = KINDS[kind], found = await decode(input), go = h('a', { href: `./${page}/` }, `Open in the ${name}`);
    go.addEventListener('click', () => { if (typeof input === 'string') try { sessionStorage.setItem(kind, input); } catch { /* the page opens empty */ } });
    if (kinds.length > 1 && bare(input)) parts.push(h('p', null, h('strong', null, ASSUME[kind])));
    parts.push(...found.slice(0, 3).map((f, i) => finding(f, i === 0)), h('p', null, go, typeof input === 'string' ? ' for all details.' : ' and load the file there for all details.'));
  }
  if (mine !== turn) return;
  if (kinds.length > 1) parts.unshift(h('p', null, bare(input) ? 'This number has more than one meaning. It depends on where it comes from.' : `This log has something for ${kinds.length} decoders.`));
  out.replaceChildren(...(kinds.length ? parts : [h('p', { class: 'err' }, 'The type of this text was not recognised. Choose a decoder from the list below and paste it there. Unreadable serial output belongs in the UART decoder.')]));
}
setup({ samples: { fault: FAULT.zephyr, modem: MODEM.rejected, cert: CERT.mismatch, modbus: MODBUS.exception, tls: TLS.untrusted }, onChange: show, binary: d => !isText(d), max: 1.6e7 });
