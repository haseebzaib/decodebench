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
// One argument for a shell. Double quotes also work in cmd.exe and PowerShell.
export const quote = a => (/^[\w@%+=:,./-]+$/.test(a) ? a : /["$`!\\]$|["$`!]/.test(a) ? `'${a.replace(/'/g, "'\\''")}'` : `"${a}"`);
export function handOff(key) { try { const v = sessionStorage.getItem(key); if (v) sessionStorage.removeItem(key); return v; } catch { return null; } }
// Input box, examples, files, and the browser's Back button.
// A page has a start view and a result view. Opening an example or pasting text adds one
// history entry, so Back always returns to the start view.
// samples: text, or { bytes, name } for a binary file. binary(data) says whether a file is kept as bytes.
export function setup({ samples = {}, onChange, binary, key, max = 5e6 }) {
  const box = $('#input'), out = $('#out'), bar = $('#bar'), start = [...out.childNodes]; let bytes = null, timer, kept = null, pushed = false;
  const names = {}; document.querySelectorAll('[data-sample]').forEach(b => { names[b.dataset.sample] ??= b.dataset.name || b.textContent.trim(); });
  const inResult = () => location.hash.length > 1 && (location.hash === '#log' || location.hash.startsWith('#example-'));
  const run = () => { if (bytes || box.value.trim()) onChange(bytes || box.value); };
  const showStart = () => { bytes = null; box.value = ''; bar.hidden = true; onChange(null); out.replaceChildren(...start); };
  const showResult = title => { bar.hidden = false; $('#bar-title').textContent = title; run(); if (matchMedia('(max-width: 959px)').matches) bar.scrollIntoView({ block: 'start' }); };
  const enter = hash => { if (inResult()) history.replaceState(null, '', hash); else { history.pushState(null, '', hash); pushed = true; } };
  const label = (name, n) => `(${name}, ${n} bytes, binary)`;
  const example = k => { const s = samples[k]; if (typeof s === 'string') { bytes = null; box.value = s; } else { bytes = s.bytes; box.value = label(s.name, s.bytes.length); } showResult(`Example: ${names[k]}`); };
  const typed = () => { kept = { bytes, text: box.value }; if (location.hash !== '#log') { enter('#log'); showResult('Result'); } else run(); };
  const reset = () => { if (inResult() && pushed) history.back(); else { history.replaceState(null, '', location.pathname + location.search); showStart(); } };
  const follow = () => {
    const k = location.hash.replace('#example-', '');
    if (location.hash.startsWith('#example-') && samples[k]) example(k);
    else if (location.hash === '#log' && kept) { bytes = kept.bytes; box.value = kept.text; showResult('Result'); }
    else { if (location.hash === '#log') history.replaceState(null, '', location.pathname); if (box.value || !bar.hidden) showStart(); }
  };
  addEventListener('popstate', () => { clearTimeout(timer); follow(); });
  box.addEventListener('input', () => { bytes = null; clearTimeout(timer); timer = setTimeout(() => { if (box.value.trim()) typed(); else reset(); }, 150); });
  document.addEventListener('click', e => { const b = e.target.closest('[data-sample]'); if (b) { enter(`#example-${b.dataset.sample}`); example(b.dataset.sample); } });
  document.querySelectorAll('.reset').forEach(b => b.addEventListener('click', reset));
  const load = async file => {
    if (!file) return;
    // Never leave the result of the previous input next to a file that was not read
    const refuse = why => { clearTimeout(timer); bytes = null; box.value = ''; bar.hidden = false; $('#bar-title').textContent = file.name; onChange(null); out.replaceChildren(h('p', { class: 'err' }, why)); };
    if (file.size > max) { refuse(`This file is larger than ${max / 1e6} MB. Load only the part you need.`); return; }
    const data = new Uint8Array(await file.arrayBuffer());
    const wide = (data[0] === 0xff && data[1] === 0xfe) || (data[0] === 0xfe && data[1] === 0xff) ? data.filter(x => !x).length > data.length * .4 : false; // text saved by PowerShell
    if (data.length && !wide && binary && binary(data)) { bytes = data; box.value = label(file.name, data.length); } else { bytes = null; box.value = new TextDecoder(!wide ? 'utf-8' : data[0] === 0xff ? 'utf-16le' : 'utf-16be').decode(data); }
    if (!bytes && !box.value.trim()) { refuse('This file is empty.'); return; }
    typed();
  };
  $('#file')?.addEventListener('change', e => { load(e.target.files[0]); e.target.value = ''; });
  box.addEventListener('dragover', e => { e.preventDefault(); box.classList.add('over'); });
  box.addEventListener('dragleave', () => box.classList.remove('over'));
  box.addEventListener('drop', e => { box.classList.remove('over'); if (e.dataTransfer.files.length) { e.preventDefault(); load(e.dataTransfer.files[0]); } });
  const passed = key && handOff(key);
  if (passed) { box.value = passed; typed(); } else { if (!inResult()) box.value = ''; follow(); }
  return run;
}
