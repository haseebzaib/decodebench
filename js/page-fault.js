import { decodeFault, bitsOf, hex, CFSR, HFSR, SFSR } from './fault.js';
import { $, h, finding, kv, copyButton, setup, quote } from './ui.js';
import { FAULT } from './samples.js';
const out = $('#out'); let shown = '', pick = 0;
function register(name, value, table) {
  const cells = [];
  for (let i = 31; i >= 0; i--) { const b = table.find(x => x.bit === i), on = (value >>> i) & 1; cells.push(h('div', { class: on ? 'on' : b ? '' : 'none', title: b ? b.name : 'reserved' }, String(i), h('span', null, String(on)))); }
  const set = bitsOf(value, table);
  return h('div', { class: 'reg' }, h('code', null, h('b', null, name), ` = ${hex(value)}`), h('div', { class: 'bits', role: 'img', 'aria-label': `${name} bits set: ${set.map(b => b.name).join(', ') || 'none'}` }, cells),
    h('ul', { class: 'setbits' }, set.length ? set.map(b => h('li', null, h('code', null, b.name), ` bit ${b.bit}. ${b.text}.`)) : h('li', null, 'No fault bits are set.')));
}
const elf = () => quote($('#elf').value.trim() || 'firmware.elf');
function show(text) {
  if (text === null) return;
  if (text !== shown) { shown = text; pick = 0; }
  const r = decodeFault(text, { arch: $('#arch').value, report: pick });
  const choose = r.info.reports > 1 ? h('p', { class: 'reports' }, `${r.info.reports} crash reports in this log: `, Array.from({ length: Math.min(r.info.reports, 20) }, (_, i) => h('button', { type: 'button', 'aria-pressed': String(i === r.info.report), onclick: () => { pick = i; show(text); } }, String(i + 1)))) : '';
  if (!r.ok) { out.replaceChildren(choose, h('p', { class: 'err' }, r.message)); return; }
  const cmd = r.lookups.map(l => `# ${l.what}\narm-none-eabi-addr2line -e ${elf()} -f -C -i ${hex(l.addr)}`).join('\n\n');
  const plain = () => [...r.causes.map(c => `${c.title} (${c.key})\n${c.why}\n${c.checks.map(x => '- ' + x).join('\n')}`), ['CFSR', 'HFSR', 'SFSR', 'MMFAR', 'BFAR', 'PC', 'LR', 'XPSR'].filter(k => k in r.regs).map(k => `${k}: ${hex(r.regs[k])}`).join('\n'), cmd].filter(Boolean).join('\n\n') + '\n';
  out.replaceChildren(choose,
    ...r.causes.map((c, i) => finding({ level: c.level, title: c.title, text: c.why, checks: c.checks }, i === 0)),
    r.notes.length ? h('ul', { class: 'notes' }, r.notes.map(n => h('li', null, n))) : '',
    ...(cmd ? [h('div', { class: 'copyrow' }, h('h2', null, 'Find the source line'), copyButton('Copy commands', () => cmd + '\n')), h('pre', null, cmd)] : []),
    ...(r.context.length ? [h('h2', null, 'Where it happened'), kv(r.context)] : []),
    h('h2', null, 'Registers'), r.info.fromText ? h('p', { class: 'notes' }, 'These values were rebuilt from the text in the Zephyr log.') : r.info.fromCode ? h('p', { class: 'notes' }, `Zephyr cleared CFSR before printing. This value comes from its error number, ${r.info.zephyr.code}.`) : '',
    r.cfsr !== null ? register('CFSR', r.cfsr, CFSR) : '', r.hfsr !== null ? register('HFSR', r.hfsr, HFSR) : '', r.sfsr !== null ? register('SFSR', r.sfsr, SFSR) : '',
    copyButton('Copy result as text', plain));
}
const run = setup({ samples: FAULT, onChange: show, key: 'fault' });
$('#arch').addEventListener('change', run); $('#elf').addEventListener('input', run);
