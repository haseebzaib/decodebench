// Builds the HTML in public/ from pages/. No dependencies.
//   node tools/build.mjs                              local or preview build
//   SITE_URL=https://example.com node tools/build.mjs adds canonical links and a sitemap
import { readFileSync, writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { CFSR, HFSR } from '../public/js/fault.js';
import { STAT, EMM } from '../public/js/modem.js';
const root = new URL('..', import.meta.url), site = (process.env.SITE_URL || '').replace(/\/$/, '');
const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');
const table = (head, rows) => `<div class="tablewrap"><table><thead><tr>${head.map(t => `<th scope="col">${t}</th>`).join('')}</tr></thead><tbody>\n${rows.map(r => `<tr>${r.map(c => `<td>${c}</td>`).join('')}</tr>`).join('\n')}\n</tbody></table></div>`;
const hex = b => '0x' + ((1 << b) >>> 0).toString(16).padStart(8, '0');
const parts = {
  'cfsr-table': table(['Bit', 'Name', 'CFSR value', 'Meaning'], CFSR.map(b => [b.bit, `<code>${b.name}</code>`, `<code>${hex(b.bit)}</code>`, esc(b.text)])),
  'hfsr-table': table(['Bit', 'Name', 'HFSR value', 'Meaning'], HFSR.map(b => [b.bit, `<code>${b.name}</code>`, `<code>${hex(b.bit)}</code>`, esc(b.text)])),
  'stat-table': table(['Status', 'Meaning'], Object.entries(STAT).map(([k, v]) => [k, esc(v)])),
  'emm-table': table(['Cause', 'Name in the standard', 'What it means', 'What to try'], Object.entries(EMM).map(([k, v]) => [k, ...v.map(esc)])),
};
const nav = [['hardfault-decoder/', 'HardFault'], ['at-command-decoder/', 'Modem log'], ['certificate-checker/', 'Certificate'], ['about/', 'About']];
const mark = '<svg viewBox="0 0 58 14" aria-hidden="true">' + [...'11011011'].map((b, i) => `<rect x="${i * 7 + (i > 3 ? 2 : 0) + .5}" y=".5" width="5" height="13" fill="${b === '1' ? '#ffe14d' : '#fff'}" stroke="#18222d"/>`).join('') + '</svg>';
const urls = [];
for (const file of ['index', 'hardfault-decoder', 'at-command-decoder', 'certificate-checker', 'about', '404']) {
  const src = readFileSync(new URL(`pages/${file}.html`, root), 'utf8'), [, front, body] = src.match(/^---\n([\s\S]*?)\n---\n([\s\S]*)$/);
  const meta = Object.fromEntries(front.split('\n').map(l => [l.slice(0, l.indexOf(':')), l.slice(l.indexOf(':') + 1).trim()]));
  const flat = file === 'index' || file === '404', up = file === '404' ? (site ? '/' : './') : flat ? './' : '../';
  const home = up;
  const content = body.replace(/\{\{([\w-]+)\}\}/g, (m, k) => (k === 'root' ? home : parts[k] ?? m));
  if (/\{\{/.test(content)) throw new Error(`unknown placeholder in ${file}`);
  if (!flat || file === 'index') urls.push(meta.path);
  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'none'">
<title>${esc(meta.title)}</title>
<meta name="description" content="${esc(meta.description)}">
${file === '404' ? '<meta name="robots" content="noindex">\n' : site ? `<link rel="canonical" href="${site}/${meta.path}">\n<meta property="og:url" content="${site}/${meta.path}">\n` : ''}<meta property="og:title" content="${esc(meta.title)}">
<meta property="og:description" content="${esc(meta.description)}">
<meta property="og:type" content="website">
<link rel="icon" href="${home}favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="${home}css/site.css">
${meta.script ? `<script type="module" src="${home}js/${meta.script}"></script>\n` : ''}</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top"><div class="wrap">
<a class="brand" href="${home}">${mark}DecodeBench</a>
<nav aria-label="Main">${nav.map(([p, t]) => `<a href="${home}${p}"${meta.nav === t ? ' aria-current="page"' : ''}>${t}</a>`).join(' ')}</nav>
</div></header>
<main id="main"><div class="wrap">
${content.trim()}
${meta.script ? '<noscript><p class="err">The decoders need JavaScript, because they run in your browser and not on a server.</p></noscript>\n' : ''}</div></main>
<footer><div class="wrap">
<p>Found a wrong result or a missing feature? Email <a href="mailto:hzaib76@gmail.com?subject=DecodeBench">hzaib76@gmail.com</a>.</p>
<p>Not affiliated with Arm, Nordic Semiconductor, Quectel or the Zephyr Project.</p>
</div></footer>
</body>
</html>
`;
  const out = new URL(flat ? `public/${file}.html` : `public/${file}/index.html`, root); mkdirSync(new URL('.', out), { recursive: true }); writeFileSync(out, html);
}
writeFileSync(new URL('public/favicon.svg', root), '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" fill="#18222d"/>' + [...'11011011'].map((b, i) => `<rect x="${4 + (i % 4) * 6.3}" y="${i < 4 ? 4 : 17}" width="5" height="11" fill="${b === '1' ? '#ffe14d' : '#55626f'}"/>`).join('') + '</svg>\n');
writeFileSync(new URL('public/robots.txt', root), `User-agent: *\nAllow: /\n${site ? `Sitemap: ${site}/sitemap.xml\n` : ''}`);
if (site) writeFileSync(new URL('public/sitemap.xml', root), `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.map(u => `  <url><loc>${site}/${u}</loc></url>`).join('\n')}\n</urlset>\n`);
else rmSync(new URL('public/sitemap.xml', root), { force: true });
console.log(`Built ${urls.length + 1} pages${site ? ` for ${site}` : ' (preview: no canonical links or sitemap)'}`);
