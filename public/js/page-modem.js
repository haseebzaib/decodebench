import { decodeModem } from './modem.js';
import { $, h, finding, copyButton, setup } from './ui.js';
import { MODEM } from './samples.js';
const out = $('#out');
function show(text, message) {
  if (message) { out.replaceChildren(h('p', { class: 'err' }, message)); return; }
  if (!text.trim()) { out.replaceChildren(h('p', { class: 'empty' }, 'The connection status appears here once you paste a log.')); return; }
  const r = decodeModem(text);
  if (!r.ok) { out.replaceChildren(h('p', { class: 'err' }, r.message)); return; }
  const rows = r.rows.filter(x => x.facts.length || x.kind === 'unknown');
  const plain = () => r.summary.map(s => `${s.title}\n${s.text}${s.checks.map(c => '\n- ' + c).join('')}`).join('\n\n') + '\n\n' + rows.filter(x => x.facts.length).map(x => `${x.raw}\n${x.facts.map(f => '    ' + f).join('\n')}`).join('\n') + '\n';
  out.replaceChildren(...r.summary.map((s, i) => finding(s, i === 0)), h('h2', null, 'Line by line'),
    h('table', { class: 'log' }, h('thead', null, h('tr', null, ['Line', 'Log', 'Meaning'].map(t => h('th', { scope: 'col' }, t)))),
      h('tbody', null, rows.map(x => h('tr', { class: x.kind }, h('td', { class: 'num' }, String(x.line)), h('td', null, h('code', null, x.raw)), h('td', null, x.facts.length > 1 ? h('ul', null, x.facts.map(f => h('li', null, f))) : x.facts[0] || 'Not decoded by this tool'))))),
    copyButton('Copy result as text', plain));
}
setup({ samples: MODEM, onChange: show, key: 'modem' });
