// Small DOM helpers. Text always goes in through text nodes, never as HTML,
// because logs and certificates can contain anything.
export const $ = s => document.querySelector(s);
export function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) { if (k === 'onclick') e.addEventListener('click', v); else if (v !== null && v !== undefined && v !== false) e.setAttribute(k, v); }
  for (const k of kids.flat(Infinity)) if (k !== null && k !== undefined && k !== false) e.append(k);
  return e;
}
export function finding(f, first) {
  return h('section', { class: `finding ${f.level || 'bad'}${first ? ' first' : ''}` }, h('h3', null, f.title), f.text && h('p', null, f.text), f.checks && f.checks.length ? h('ul', null, f.checks.map(c => h('li', null, c))) : null);
}
export const kv = rows => h('table', { class: 'kv' }, h('tbody', null, rows.filter(r => r[1] !== null && r[1] !== undefined && r[1] !== '').map(([k, v]) => h('tr', null, h('th', { scope: 'row' }, k), h('td', null, v)))));
export function copyButton(label, getText) {
  const b = h('button', { type: 'button' }, label);
  b.addEventListener('click', async () => { try { await navigator.clipboard.writeText(getText()); b.textContent = 'Copied'; } catch { b.textContent = 'Copying is blocked. Select the text instead.'; } setTimeout(() => { b.textContent = label; }, 1800); });
  return b;
}
export function handOff(key) { try { const v = sessionStorage.getItem(key); if (v) sessionStorage.removeItem(key); return v; } catch { return null; } }
// Input box, example buttons, file loading and drag and drop
export function setup({ samples = {}, onChange, binary, key }) {
  const box = $('#input'); let bytes = null, timer;
  const run = () => onChange(bytes || box.value);
  box.addEventListener('input', () => { bytes = null; clearTimeout(timer); timer = setTimeout(run, 150); });
  document.querySelectorAll('[data-sample]').forEach(b => b.addEventListener('click', () => { bytes = null; box.value = samples[b.dataset.sample]; run(); }));
  $('#clear')?.addEventListener('click', () => { bytes = null; box.value = ''; run(); box.focus(); });
  const load = async file => {
    if (!file) return;
    if (file.size > 5e6) { box.value = ''; bytes = null; onChange('', 'This file is larger than 5 MB. Paste only the part around the fault.'); return; }
    const data = new Uint8Array(await file.arrayBuffer());
    if (binary && data[0] === 48) { bytes = data; box.value = `(${file.name}, ${data.length} bytes of binary DER)`; } else { bytes = null; box.value = new TextDecoder().decode(data); }
    run();
  };
  $('#file')?.addEventListener('change', e => { load(e.target.files[0]); e.target.value = ''; });
  box.addEventListener('dragover', e => { e.preventDefault(); box.classList.add('over'); });
  box.addEventListener('dragleave', () => box.classList.remove('over'));
  box.addEventListener('drop', e => { box.classList.remove('over'); if (e.dataTransfer.files.length) { e.preventDefault(); load(e.dataTransfer.files[0]); } });
  const passed = key && handOff(key); if (passed) box.value = passed;
  if (box.value) run();
  return run;
}
