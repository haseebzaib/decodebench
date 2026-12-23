import { decodeModbus, as32 } from './modbus.js';
import { valueText, shortFloat } from './sunspec.js';
import { hex4 } from './bytes.js';
import { $, h, finding, copyButton, setup } from './ui.js';
import { MODBUS } from './samples.js';
const out = $('#out'), th = l => h('thead', null, h('tr', null, l.map(t => h('th', { scope: 'col' }, t))));
const table = (head, rows, cls) => h('div', { class: 'tablewrap' }, h('table', cls ? { class: cls } : null, th(head), h('tbody', null, rows.map(r => h('tr', null, r.map(c => h('td', null, c)))))));
const text = regs => { const c = regs.flatMap(r => [r >> 8, r & 255]); return c.filter(x => x >= 32 && x < 127).length >= 4 && c.every(x => x === 0 || (x >= 32 && x < 127)) ? String.fromCharCode(...c.filter(Boolean)) : null; };
function registers(b) {
  const list = [...b.map.entries()].sort((x, y) => x[0] - y[0]), known = b.table === 'holding' || b.table === 'input', base = { holding: 40001, input: 30001 }[b.table], unit = b.unit === null ? '' : ` of device ${b.unit}`;
  const title = b.table === 'unknown' ? `Registers from line ${b.line}, addresses not known` : b.table === 'list' || b.table === 'words' ? 'Registers' : `${b.table === 'holding' ? 'Holding' : 'Input'} registers${unit}`;
  const first = known && list.every(([a]) => a < 9999) ? 'Address (in manuals)' : b.table === 'unknown' || b.table === 'words' ? 'Position' : 'Address';
  const rows = list.map(([a, v]) => [known && first !== 'Address' ? `${a} (${base + a})` : String(a), h('code', null, hex4(v)), String(v), String(v > 32767 ? v - 65536 : v)]);
  const pairs = []; for (let i = 0; i + 1 < list.length; i += 2) if (list[i + 1][0] === list[i][0] + 1) pairs.push([list[i][0], list[i][1], list[i + 1][1]]); else i--;
  const t = text(list.map(x => x[1]));
  return h('details', list.length <= 24 ? { open: '' } : null, h('summary', null, `${title} (${list.length})`), t && h('p', null, 'As text: ', h('code', null, t)), table([first, 'Hex', 'Unsigned', 'Signed'], rows),
    pairs.length ? h('details', { class: 'sub' }, h('summary', null, 'Read two registers as one 32-bit value'), h('p', null, 'A and B are the bytes of the first register, C and D of the second. The standard does not define the order, so look for the row with a sensible value.'),
      table(['Registers', 'Order', 'Float', 'Unsigned', 'Signed'], pairs.slice(0, 64).flatMap(([a, x, y]) => as32(x, y).map((v, i) => [i ? '' : `${a}, ${a + 1}`, h('code', null, v.name), shortFloat(v.f32), String(v.u32), String(v.s32)])))) : null);
}
const model = (m, i) => h('details', m.id !== 1 && i < 2 && m.points.length < 70 ? { open: '' } : null, h('summary', null, `Model ${m.id}${m.label ? `: ${m.label}` : ''}`), h('p', { class: 'small' }, `Address ${m.address}, ${m.length} registers${m.problems.length ? `. ${m.problems.join('. ')}` : ''}.`),
  m.points.length ? table(['Point', 'Value', 'Address', 'Raw'], m.points.filter(p => !['ID', 'L'].includes(p.name)).map(p => [[p.label, p.label !== p.name && h('span', { class: 'small' }, p.name)], p.none ? h('span', { class: 'small' }, 'not implemented') : valueText(p), String(m.address + p.offset), h('code', null, p.hex.length > 4 ? `${p.hex.slice(0, 4).map(hex4).join(' ')} \u2026` : p.hex.map(hex4).join(' '))])) : null);
function show(input) {
  if (input === null) return;
  const r = decodeModbus(input); if (!r.ok) { out.replaceChildren(h('p', { class: 'err' }, r.message)); return; }
  const rows = r.rows.filter(x => x.facts.length && !x.reg), models = r.sun.flatMap(s => s.found.models), used = new Set(r.sun.map(s => s.block)), blocks = r.blocks.filter(b => !used.has(b) || !models.length);
  const plain = () => r.summary.map(s => `${s.title}\n${s.text}${s.checks.map(c => '\n- ' + c).join('')}`).join('\n\n') + '\n\n' + rows.map(x => `${x.raw}\n${x.facts.map(f => '    ' + f).join('\n')}`).join('\n') + models.map(m => `\n\nModel ${m.id} ${m.label || ''}\n${m.points.map(p => `${p.name}: ${valueText(p)}`).join('\n')}`).join('') + '\n';
  out.replaceChildren(...r.summary.map((s, i) => finding(s, i === 0)), models.length ? h('h2', null, 'SunSpec models') : '', ...models.map(model), blocks.length ? h('h2', null, 'Register values') : '', ...blocks.map(registers),
    rows.length ? h('h2', null, 'Line by line') : '', rows.length ? h('table', { class: 'log' }, th(['Line', 'Log', 'Meaning']), h('tbody', null, rows.map(x => h('tr', { class: x.kind }, h('td', { class: 'num' }, String(x.line)), h('td', null, h('code', null, x.raw)), h('td', null, x.facts.length > 1 ? h('ul', null, x.facts.map(f => h('li', null, f))) : x.facts[0]))))) : '', copyButton('Copy result as text', plain));
}
setup({ samples: MODBUS, onChange: show, key: 'modbus' });
