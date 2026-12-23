import { analyse, date, toC } from './x509.js';
import { $, h, finding, kv, copyButton, setup } from './ui.js';
import { CERT } from './samples.js';
const out = $('#out'); let turn = 0, exp = { name: 'device_cert', format: 'pem', what: 'leaf' };
const KIND = { cert: 'Certificate', csr: 'Certificate request', key: 'Private key', locked: 'Encrypted private key', public: 'Public key' };
function details(it, i, r) {
  const title = it.subject ? it.subject.cn || it.subject.text : it.key ? it.key.label : it.label;
  const rows = [['Subject', it.subject && it.subject.text], ['Issuer', it.issuer && it.issuer.text], ['Valid', it.notBefore && `${it.notBefore.toISOString().replace('.000', '')} to ${it.notAfter.toISOString().replace('.000', '')}`],
    ['Key', it.key && it.key.label + (it.key.exponent ? `, exponent ${it.key.exponent}` : '')], ['Signature', it.sigAlg && it.sigAlg.name], ['Serial number', it.serial], ['Version', it.version && String(it.version)],
    ...((it.ext && it.ext.list) || []).map(e => [e.name + (e.critical ? ' (critical)' : ''), e.text]), ['SHA-256 fingerprint', it.sha256], ['SHA-1 fingerprint', it.sha1], ['Size', it.der && `${it.der.length} bytes as DER`]];
  return h('details', i === r.leaf || r.items.length === 1 ? { open: '' } : null, h('summary', null, `${i + 1}. ${KIND[it.kind]}: ${title}`), kv(rows));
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
async function show(input, message) {
  const mine = ++turn;
  if (message) { out.replaceChildren(h('p', { class: 'err' }, message)); return; }
  if (typeof input === 'string' && !input.trim()) { out.replaceChildren(h('p', { class: 'empty' }, 'The checks appear here once you paste a certificate.')); return; }
  const d = $('#when').value, r = await analyse(input, { now: d ? new Date(d + 'T12:00:00Z') : new Date(), role: $('#role').value });
  if (mine !== turn) return;
  const errs = r.errors.map(e => h('p', { class: 'err' }, e));
  if (!r.items.length) { out.replaceChildren(...errs); return; }
  const certs = r.items.some(i => i.kind === 'cert'), problem = r.findings.some(f => f.level === 'bad' || f.level === 'warn');
  const head = certs && !problem ? [finding({ level: 'good', title: 'No problems found', text: `Checked for use as a TLS ${r.role} on ${date(r.now)}.` }, true)] : [];
  out.replaceChildren(...errs, ...head, ...r.findings.map((f, i) => finding(f, !head.length && i === 0)), h('h2', null, 'What you pasted'), ...r.items.map((it, i) => details(it, i, r)), ...exporter(r));
}
const run = setup({ samples: CERT, onChange: show, binary: true, key: 'cert' });
$('#role').addEventListener('change', run); $('#when').addEventListener('change', run);
