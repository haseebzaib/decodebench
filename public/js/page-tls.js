import { decodeTls } from './tls.js';
import { $, h, finding, copyButton, setup } from './ui.js';
import { TLS } from './samples.js';
const out = $('#out');
function show(text) {
  if (text === null) return;
  const r = decodeTls(text); if (!r.ok) { out.replaceChildren(h('p', { class: 'err' }, r.message)); return; }
  const rows = r.rows.filter(x => x.facts.length), plain = () => r.summary.map(s => `${s.title}\n${s.text}${s.checks.map(c => '\n- ' + c).join('')}`).join('\n\n') + '\n\n' + rows.map(x => `${x.raw}\n${x.facts.map(f => '    ' + f).join('\n')}`).join('\n') + '\n';
  out.replaceChildren(...r.summary.map((s, i) => finding(s, i === 0)), h('h2', null, 'Codes in this text'),
    h('table', { class: 'log' }, h('thead', null, h('tr', null, ['Line', 'Log', 'Meaning'].map(t => h('th', { scope: 'col' }, t)))),
      h('tbody', null, rows.map(x => h('tr', { class: x.kind === 'plain' ? '' : x.kind }, h('td', { class: 'num' }, String(x.line)), h('td', null, h('code', null, x.raw)), h('td', null, x.facts.length > 1 ? h('ul', null, x.facts.map(f => h('li', null, f))) : x.facts[0]))))),
    copyButton('Copy result as text', plain));
}
setup({ samples: TLS, onChange: show, key: 'tls' });
