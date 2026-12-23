import { isDer } from './bytes.js';
import { analyse, date, toC, toPem, toHex, describe, describeText, tree } from './x509.js';
import { $, h, finding, copyButton, setup } from './ui.js';
import { CERT } from './samples.js';
const out = $('#out'); let turn = 0, exp = { name: 'device_cert', format: 'pem', what: 'leaf' };
const KIND = { cert: 'Certificate', csr: 'Certificate request', crl: 'Revocation list', key: 'Private key', locked: 'Encrypted private key', public: 'Public key' };
const isHex = v => /^([0-9a-f]{2}:){7,}[0-9a-f]{2}$/i.test(v);
const cell = v => (isHex(v) ? h('code', { class: 'hex' }, v) : v);
const small = t => (t ? h('span', { class: 'small' }, t) : null);
function details(it, i, r) {
  const title = it.subject ? it.subject.cn || it.subject.text : it.issuer ? it.issuer.cn || it.issuer.text : it.key ? it.key.label : it.label;
  const groups = describe(it, r.now).map(g => [h('h3', null, g.title, g.note && !g.ext ? small(g.note) : null),
    g.ext ? h('table', { class: 'kv' }, h('tbody', null, g.ext.map(e => h('tr', null, h('th', { scope: 'row' }, e.title, small(e.note)), h('td', null, e.lines.length > 1 ? h('ul', { class: 'plain' }, e.lines.map(l => h('li', null, cell(l)))) : e.lines.map(cell), e.raw ? h('code', { class: 'hex' }, e.raw) : null)))))
      : h('table', { class: 'kv' }, h('tbody', null, g.rows.map(([k, v, n]) => h('tr', null, h('th', { scope: 'row' }, isHex(k) ? cell(k) : k), h('td', null, cell(v), small(n))))))]);
  const lazy = (label, make) => { const d = h('details', { class: 'sub' }, h('summary', null, label)); d.addEventListener('toggle', () => { if (d.open && d.childNodes.length === 1) d.append(make()); }); return d; };
  const extra = it.der && it.kind !== 'key' ? [
    lazy('ASN.1 structure', () => h('pre', null, 'offset  hdr  length\n' + tree(it.der).map(n => `${String(n.offset).padStart(6)}  ${String(n.header).padStart(3)}  ${String(n.length).padStart(6)}  ${'  '.repeat(n.depth)}${n.type}${n.value ? ' ' + n.value : ''}`).join('\n'))),
    lazy('Raw bytes', () => h('pre', null, toHex(it.der).match(/.{1,32}/g).map((l, k) => `${(k * 16).toString(16).padStart(4, '0')}  ${l.match(/../g).join(' ')}`).join('\n'))),
    lazy('PEM', () => h('pre', null, toPem(it)))] : [];
  return h('details', i === r.leaf || r.items.length === 1 ? { open: '' } : null, h('summary', null, `${i + 1}. ${KIND[it.kind]}: ${title}`), it.kind === 'locked' ? h('p', null, 'It needs its password to be read.') : [copyButton('Copy everything as text', () => `${KIND[it.kind]}: ${title}\n${describeText(it, r.now)}`), groups, h('h3', null, 'Raw data'), extra.length ? extra : h('p', { class: 'notes' }, 'Hidden for private keys.')]);
}
function exporter(r) {
  const chain = r.chain.map(i => r.items[i]), leaf = r.leaf !== null ? [r.items[r.leaf]] : [], key = r.items.filter(i => i.kind === 'key'), csr = r.items.filter(i => i.kind === 'csr');
  const sets = [['leaf', 'Device or server certificate', leaf], ['chain', 'Whole chain, in order', chain.length > 1 ? chain : []], ['root', 'Last certificate in the chain', chain.length > 1 ? chain.slice(-1) : []], ['csr', 'Certificate request', csr.slice(0, 1)], ['key', 'Private key', key.slice(0, 1)]].filter(s => s[2].length);
  if (!sets.length) return [];
  if (!sets.some(s => s[0] === exp.what)) exp.what = sets[0][0];
  const what = h('select', { id: 'x-what' }, sets.map(s => h('option', { value: s[0], selected: s[0] === exp.what ? '' : null }, s[1])));
  const fmt = h('select', { id: 'x-fmt' }, h('option', { value: 'pem', selected: exp.format === 'pem' ? '' : null }, 'PEM string'), h('option', { value: 'der', selected: exp.format === 'der' ? '' : null }, 'DER bytes'));
  const name = h('input', { type: 'text', id: 'x-name', value: exp.name, spellcheck: 'false' }), pre = h('pre'), warn = h('p', { class: 'notes' });
  const draw = () => { exp = { what: what.value, format: fmt.value, name: name.value }; pre.textContent = toC(sets.find(s => s[0] === exp.what)[2], exp.name, exp.format); warn.textContent = exp.what === 'key' ? 'A key compiled into firmware is the same on every device and can be read from the image. Use this for tests only.' : ''; };
  [what, fmt].forEach(e => e.addEventListener('change', draw)); name.addEventListener('input', draw); draw();
  return [h('div', { class: 'copyrow' }, h('h2', null, 'Export for firmware'), copyButton('Copy C code', () => pre.textContent)), h('div', { class: 'opts' }, h('label', null, 'Export', what), h('label', null, 'Format', fmt), h('label', null, 'Variable name', name)), h('br'), warn, pre];
}
async function show(input) {
  const mine = ++turn;
  if (input === null) return;
  const d = $('#when').value, r = await analyse(input, { now: d ? new Date(d + 'T12:00:00Z') : new Date(), role: $('#role').value });
  if (mine !== turn) return;
  const errs = r.errors.map(e => h('p', { class: 'err' }, e));
  if (!r.items.length) { out.replaceChildren(...errs); return; }
  const certs = r.items.some(i => i.kind === 'cert'), problem = r.findings.some(f => f.level === 'bad' || f.level === 'warn');
  const head = certs && !problem ? [finding({ level: 'good', title: 'No problems found', text: `Checked for use as a TLS ${r.role} on ${date(r.now)}.` }, true)] : [];
  out.replaceChildren(...errs, ...head, ...r.findings.map((f, i) => finding(f, !head.length && i === 0)), h('h2', null, 'What you pasted'), ...r.items.map((it, i) => details(it, i, r)), ...exporter(r));
}
const run = setup({ samples: CERT, onChange: show, binary: isDer, key: 'cert' });
$('#role').addEventListener('change', run); $('#when').addEventListener('change', run);
