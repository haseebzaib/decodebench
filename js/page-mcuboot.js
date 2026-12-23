import { decodeImage, tlvName, tlvText, TLVS, flagList, size } from './mcuboot.js';
import { $, h, finding, kv, copyButton, setup } from './ui.js';
import { MCUBOOT } from './samples.js';
import { isText } from './bytes.js';
const out = $('#out'), key = $('#key'); let turn = 0, last = null;
const h32 = v => '0x' + (v >>> 0).toString(16).toUpperCase().padStart(8, '0');
const cut = s => (s.length > 72 ? [h('code', { class: 'hex' }, s.slice(0, 64) + '\u2026')] : h('code', { class: 'hex' }, s));
const yes = (v, a, b, c) => (v === true ? a : v === false ? b : c);
async function show(input) {
  const mine = ++turn; last = input; if (input === null) return;
  const r = await decodeImage(input, key.value); if (mine !== turn) return;
  if (!r.ok) { out.replaceChildren(h('p', { class: 'err' }, r.message)); return; }
  const parts = r.images.flatMap((o, n) => [h('h2', null, r.images.length > 1 ? `Image ${n + 1}` : 'Header'), kv([
    ['Version', o.version], ['Firmware size', size(o.img)], ['Header size', `${o.hdr} bytes`], ['Whole image', o.total ? size(o.total) : null], ['Position in the file', o.at ? `byte ${o.at}` : null], ['Address', o.address === null ? null : h32(o.address)],
    ['Flags', flagList(o.flags).join(', ') || 'none'], ['Load address', o.load ? h32(o.load) : null], ['Vector table', o.vector ? `stack ${h32(o.vector.sp)}, reset handler ${h32(o.vector.pc)}` : null],
    ['Hash', o.hashName ? `${o.hashName}, ${yes(o.hash, 'right', 'wrong', 'not checked')}` : null], ['Signature', o.sigs?.length ? `${o.sigs.map(s => TLVS[s.type][1]).join(', ')}, ${yes(o.signature, 'valid', 'not valid', 'not checked')}` : o.end ? 'none' : null]]),
  o.tlvs.length ? h('h3', null, 'Records after the firmware') : '', o.tlvs.length ? h('div', { class: 'tablewrap' }, h('table', null, h('thead', null, h('tr', null, ['Type', 'Content', 'Size'].map(t => h('th', { scope: 'col' }, t)))), h('tbody', null, o.tlvs.map(t => h('tr', null, h('td', null, h('code', null, `0x${t.type.toString(16).padStart(2, '0')}`), ` ${tlvName(t)}`, t.prot && h('span', { class: 'small' }, 'protected')), h('td', null, TLVS[t.type]?.[1] || (tlvName(t) === 'Vendor' ? 'Defined by the maker of the firmware' : 'Not defined by MCUboot'), h('span', { class: 'small' }, cut(tlvText(t)))), h('td', null, String(t.len))))))) : '']);
  const plain = () => r.summary.map(s => `${s.title}\n${s.text}${s.checks.map(c => '\n- ' + c).join('')}`).join('\n\n') + r.images.map(o => `\n\nVersion ${o.version}, firmware ${o.img} bytes, header ${o.hdr} bytes, flags ${h32(o.flags)}\n${o.tlvs.map(t => `0x${t.type.toString(16)} ${tlvName(t)} (${t.len}): ${tlvText(t)}`).join('\n')}`).join('') + '\n';
  out.replaceChildren(...r.summary.map((s, i) => finding(s, i === 0)), ...parts, copyButton('Copy result as text', plain));
}
let t; key.addEventListener('input', () => { clearTimeout(t); t = setTimeout(() => { if (last !== null) show(last); }, 200); });
setup({ samples: MCUBOOT, onChange: show, key: 'mcuboot', binary: d => !isText(d), max: 1.6e7 });
