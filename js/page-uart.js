import { charName } from './uart.js';
import { $, h, finding, copyButton, setup } from './ui.js';
import { UART } from './samples.js';
import { isText } from './bytes.js';
const out = $('#out'), baud = $('#baud'), format = $('#format'), as = $('#as'), worker = new Worker(new URL('./uart-worker.js', import.meta.url), { type: 'module' }); let id = 0, last = null, wait;
const hex2 = v => v.toString(16).toUpperCase().padStart(2, '0');
worker.onmessage = e => { if (e.data.id === id) { clearTimeout(wait); render(e.data.result); } };
worker.onerror = () => { clearTimeout(wait); out.replaceChildren(h('p', { class: 'err' }, 'The decoder could not start in this browser. Please update it, or try another one.')); };
function show(input) {
  id++; clearTimeout(wait); last = input; if (input === null) return;
  const rate = +baud.value.replace(/[\s.,_]/g, ''); if (!(rate >= 50 && rate <= 2e7)) { out.replaceChildren(h('p', { class: 'err' }, 'Enter the baud rate of your terminal as a number, for example 115200.')); return; }
  wait = setTimeout(() => out.replaceChildren(h('p', { class: 'empty' }, 'Trying every setting. This can take a few seconds.')), 250);
  worker.postMessage({ id, input, rate, rx: format.value, as: as.value });
}
function render(r) {
  if (!r.ok) { out.replaceChildren(finding({ level: 'bad', title: 'These bytes cannot be used', text: r.message, checks: r.checks }, true)); return; }
  const b = r.bytes ? [...r.bytes] : [], rows = b.slice(0, 256).map((v, i) => h('tr', null, h('td', { class: 'num' }, String(i + 1)), h('td', null, h('code', null, hex2(v))), h('td', null, String(v)), h('td', null, h('code', null, v.toString(2).padStart(8, '0'))), h('td', null, charName(v)))), readable = b.length && b.every(v => (v >= 32 && v < 127) || v === 10 || v === 13 || v === 9);
  out.replaceChildren(...r.summary.map((s, i) => finding(s, i === 0)), r.note ? h('p', { class: 'small' }, r.note) : '',
    ...(r.text ? [h('h2', null, 'What was probably sent'), h('pre', null, r.text), h('p', { class: 'small' }, 'Worked out from your bytes. A question mark is a character that several texts could explain.')] : readable ? [h('h2', null, 'As text'), h('pre', null, String.fromCharCode(...b))] : []),
    ...(b.length ? [h('details', b.length <= 24 ? { open: '' } : null, h('summary', null, `${r.how === 'edges' ? 'Decoded characters' : 'The bytes you pasted'} (${b.length})`), h('div', { class: 'tablewrap' }, h('table', null, h('thead', null, h('tr', null, ['No.', 'Hex', 'Decimal', 'Binary', 'ASCII'].map(t => h('th', { scope: 'col' }, t)))), h('tbody', null, rows))), b.length > 256 ? h('p', { class: 'small' }, 'Only the first 256 are listed.') : null)] : []),
    copyButton('Copy result as text', () => r.summary.map(s => `${s.title}\n${s.text}${s.checks.map(c => '\n- ' + c).join('')}`).join('\n\n') + (r.text ? `\n\n${r.text}` : '') + '\n'));
}
for (const e of [baud, format, as]) e.addEventListener('change', () => { if (last !== null) show(last); });
// The examples were recorded with the usual setting
document.addEventListener('click', e => { if (e.target.closest('[data-sample]')) { baud.value = '115200'; format.value = '8N1'; as.value = 'auto'; } }, true);
setup({ samples: UART, onChange: show, key: 'uart', binary: d => !isText(d) });
