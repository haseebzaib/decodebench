// Finds hex bytes in log lines. Shared by the Modbus and UART pages.
const TOKEN = /(?:0x|\\x)?([0-9a-f]{2,})/gi;
// Time stamps and counters look like hex, so they are removed first
export const withoutStamps = s => s.replace(/\d{4}-\d\d-\d\d[T ]?/g, ' ').replace(/(?<![:\da-f])\d\d?:\d\d:\d\d(?:[.,]\d{1,9})?Z?(?![:\da-f])/gi, ' ').replace(/[[(]\s*\d+(?:\.\d+)?\s*(?:m?s)?\s*[\])](?=.*[0-9a-f]{2}[\s,][0-9a-f]{2})/gi, m => (/^[[(]\s*\d\d\s*[\])]$/.test(m) ? m : ' '));
// The longest run of hex bytes in one line, or null
export function hexRun(line) {
  const s = withoutStamps(line); let best = null;
  for (const m of s.matchAll(/(?<![\w.])(?:(?:0x|\\x)?[0-9a-f]{2,}(?:[\s,;:[\]<>{}|-]+|(?=\\x)|$))+/gi)) {
    if (/\w/.test(s[m.index + m[0].length] || '') && !/[\s,;:[\]<>{}|-]$/.test(m[0])) continue;
    const t = [...m[0].matchAll(TOKEN)].map(x => x[1]); if (t.some(x => x.length % 2)) continue;
    const digits = t.join(''), single = t.length === 1 && t[0].length < 6; if (single && !/^\s*(0x|\\x)/i.test(m[0])) continue;
    if (!best || digits.length > best.digits.length) best = { digits, tokens: t, before: s.slice(0, m.index), after: s.slice(m.index + m[0].length) };
  }
  if (!best) return null;
  return { ...best, bytes: Uint8Array.from(best.digits.match(/../g), x => parseInt(x, 16)) };
}
export const hex2 = v => v.toString(16).toUpperCase().padStart(2, '0');
export const hex4 = v => v.toString(16).toUpperCase().padStart(4, '0');
export const show = b => Array.from(b, hex2).join(' ');
