// Cellular modem AT log decoder. No DOM in here, so the tests can import it.
// Sources: 3GPP TS 27.007 (commands), TS 24.008 (timers, eDRX), TS 24.301 Annex A (EMM causes),
// and the Nordic nRF91 AT command reference for %XMONITOR and %CESQ.

export const STAT = {
  0: 'not registered, not searching', 1: 'registered, home network', 2: 'not registered, searching',
  3: 'registration denied', 4: 'unknown, for example out of coverage', 5: 'registered, roaming',
  6: 'registered for SMS only, home network', 7: 'registered for SMS only, roaming', 8: 'attached for emergency services only',
  9: 'registered, voice fallback not preferred, home network', 10: 'registered, voice fallback not preferred, roaming',
  90: 'not registered because of a SIM failure (Nordic)',
};
export const ACT = {
  0: 'GSM', 1: 'GSM Compact', 2: '3G (UTRAN)', 3: 'EDGE', 4: '3G with HSDPA', 5: '3G with HSUPA', 6: '3G with HSPA',
  7: 'LTE / LTE-M', 8: 'LTE-M on Quectel modules (EC-GSM-IoT in the 3GPP list)', 9: 'NB-IoT',
};

// [name, plain meaning, what to do]
export const EMM = {
  2: ['IMSI unknown in HSS', 'The operator does not know this SIM.', 'Check with the SIM provider that the SIM is activated.'],
  3: ['Illegal UE', 'The network refused the SIM. Authentication failed or the SIM is blocked.', 'Check the SIM status with the provider, and try the SIM in another device.'],
  5: ['IMEI not accepted', 'The network does not accept this device identity.', 'Check that the modem has a valid IMEI, and ask the operator if it must be registered.'],
  6: ['Illegal ME', 'The network blocked this device, not the SIM.', 'Ask the operator whether the IMEI is blocked or needs approval.'],
  7: ['EPS services not allowed', 'The SIM plan does not allow LTE data service.', 'Ask the provider whether LTE-M or NB-IoT is enabled on the plan.'],
  8: ['EPS services and non-EPS services not allowed', 'The SIM is not allowed to use any service on this network.', 'Ask the provider to check the subscription.'],
  9: ['UE identity cannot be derived by the network', 'The network lost the temporary identity of this device.', 'The modem normally attaches again by itself.'],
  10: ['Implicitly detached', 'The network dropped the device, usually after it was silent for too long.', 'The modem normally attaches again by itself. If it keeps happening, compare your sleep time with the periodic TAU.'],
  11: ['PLMN not allowed', 'This SIM may not use this operator.', 'Check the roaming agreement. If you force an operator with AT+COPS=1, go back to AT+COPS=0.'],
  12: ['Tracking Area not allowed', 'The SIM may not be used in this area.', 'Ask the provider about regional restrictions.'],
  13: ['Roaming not allowed in this tracking area', 'Roaming is blocked here for this SIM.', 'Check that roaming is enabled and that the provider covers this operator.'],
  14: ['EPS services not allowed in this PLMN', 'The SIM may not use LTE data on this operator.', 'Ask the provider whether it has LTE-M or NB-IoT roaming with this operator.'],
  15: ['No Suitable Cells In tracking area', 'The network wants the device to look elsewhere. This is common when the plan or roaming agreement does not include LTE-M or NB-IoT.', 'Try the other radio mode, then ask the provider which modes the SIM supports in this country.'],
  16: ['MSC temporarily not reachable', 'A voice and SMS part of the network is unavailable.', 'Try again later.'],
  17: ['Network failure', 'The network had an internal problem.', 'Wait, then try again. If it continues, contact the provider.'],
  18: ['CS domain not available', 'Voice and SMS service is not available.', 'Data may still work. Request a data-only attach if the modem supports it.'],
  19: ['ESM failure', 'The data connection was refused during attach.', 'Check the APN, the PDN type (IP, IPV6, IPV4V6) and any username or password.'],
  20: ['MAC failure', 'The SIM rejected the authentication from the network.', 'Try again. If it continues, the SIM may be faulty.'],
  21: ['Synch failure', 'The authentication counters of SIM and network do not match.', 'The modem normally recovers. If not, contact the provider.'],
  22: ['Congestion', 'The network is overloaded.', 'Wait before trying again, and add a random delay so that a fleet does not retry together.'],
  23: ['UE security capabilities mismatch', 'Device and network disagree about security settings.', 'Update the modem firmware.'],
  24: ['Security mode rejected, unspecified', 'Security setup failed.', 'Try again, then update the modem firmware.'],
  25: ['Not authorized for this CSG', 'The cell is private and this SIM is not a member.', 'Move to another cell or ask the operator.'],
  26: ['Non-EPS authentication unacceptable', 'The SIM type cannot authenticate on LTE.', 'Use a USIM instead of an old 2G SIM.'],
  31: ['Redirection to 5GCN required', 'The network wants the device to use its 5G core.', 'Ask the operator whether LTE-M or NB-IoT is supported here.'],
  35: ['Requested service option not authorized in this PLMN', 'The requested service is not allowed on this operator.', 'Ask the provider what the plan allows on this operator.'],
  39: ['CS service temporarily not available', 'Voice and SMS service is temporarily unavailable.', 'Try again later.'],
  40: ['No EPS bearer context activated', 'The network has no active data connection for this device.', 'Attach again and check the APN.'],
  42: ['Severe network failure', 'The network had a serious problem.', 'Wait, then try again.'],
  78: ['PLMN not allowed to operate at the present UE location', 'The operator may not serve this location.', 'Try another operator.'],
  95: ['Semantically incorrect message', 'The network did not accept a message from the modem.', 'Update the modem firmware.'],
  96: ['Invalid mandatory information', 'The network did not accept a message from the modem.', 'Update the modem firmware.'],
  97: ['Message type non-existent or not implemented', 'The network did not understand a message from the modem.', 'Update the modem firmware.'],
  98: ['Message type not compatible with the protocol state', 'Modem and network are out of step.', 'Restart the modem.'],
  99: ['Information element non-existent or not implemented', 'The network did not understand part of a message.', 'Check requested options such as PSM and eDRX, then update the modem firmware.'],
  100: ['Conditional IE error', 'The network did not accept part of a message.', 'Update the modem firmware.'],
  101: ['Message not compatible with the protocol state', 'Modem and network are out of step.', 'Restart the modem.'],
  111: ['Protocol error, unspecified', 'The network reported a general protocol error.', 'Try again. If it continues, contact the provider.'],
};

export const CME = {
  0: 'phone failure', 1: 'no connection to phone', 2: 'phone adapter link reserved', 3: 'operation not allowed', 4: 'operation not supported',
  5: 'PH-SIM PIN required', 6: 'PH-FSIM PIN required', 7: 'PH-FSIM PUK required', 10: 'SIM not inserted', 11: 'SIM PIN required', 12: 'SIM PUK required',
  13: 'SIM failure', 14: 'SIM busy', 15: 'SIM wrong', 16: 'incorrect password', 17: 'SIM PIN2 required', 18: 'SIM PUK2 required', 20: 'memory full',
  21: 'invalid index', 22: 'not found', 23: 'memory failure', 24: 'text string too long', 25: 'invalid characters in text string', 26: 'dial string too long',
  27: 'invalid characters in dial string', 30: 'no network service', 31: 'network timeout', 32: 'network not allowed, emergency calls only',
  40: 'network personalisation PIN required', 41: 'network personalisation PUK required', 50: 'incorrect parameters', 51: 'command implemented but currently disabled',
  52: 'command aborted by user', 53: 'not attached because of restrictions', 54: 'modem not allowed, emergency calls only', 55: 'operation not allowed because of restrictions',
  57: 'temporarily out of service', 60: 'system failure', 100: 'unknown error', 103: 'illegal MS or UE', 106: 'illegal ME', 107: 'packet service not allowed',
  111: 'PLMN not allowed', 112: 'location or tracking area not allowed', 113: 'roaming not allowed in this area', 132: 'service option not supported',
  133: 'requested service option not subscribed', 134: 'service option temporarily out of order', 148: 'unspecified GPRS error', 149: 'PDP authentication failure', 150: 'invalid mobile class',
};
const CME_TIP = {
  3: 'The command is known but not allowed now. Many settings need AT+CFUN=0 or AT+CFUN=4 first.', 4: 'This modem or firmware does not support the command.',
  10: 'Check the SIM contacts, the SIM voltage and the card-detect pin.', 11: 'Enter the PIN with AT+CPIN, or remove the PIN from the SIM.', 13: 'Check the SIM wiring and power, and try another SIM.',
  14: 'Wait a few seconds after power-on, then try again.', 30: 'The modem has no network. Check registration with AT+CEREG?.', 50: 'Check the number, order and quotes of the parameters.', 149: 'Check the APN username, password and authentication type.',
};

export function splitFields(s) {
  const out = []; let cur = '', quoted = false, q = false;
  for (const ch of s) {
    if (ch === '"') { q = !q; quoted = true; }
    else if (ch === ',' && !q) { out.push({ v: quoted ? cur : cur.trim(), quoted }); cur = ''; quoted = false; }
    else if (!quoted || q) cur += ch;
  }
  out.push({ v: quoted ? cur : cur.trim(), quoted });
  return out;
}

const bin8 = s => /^[01]{8}$/.test(s || '');
const bin4 = s => /^[01]{4}$/.test(s || '');
export function duration(sec) {
  if (sec === 0) return '0 s';
  const parts = []; let r = sec;
  for (const [u, n] of [['d', 86400], ['h', 3600], ['min', 60]]) { const k = Math.floor(r / n); if (k) { parts.push(`${k} ${u}`); r -= k * n; } }
  if (r > 0) parts.push(`${+r.toFixed(2)} s`);
  return parts.join(' ');
}
// GPRS timer 2 (T3324 active time) and GPRS timer (T3412)
export function timer2(bits) {
  if (!bin8(bits)) return null;
  const unit = parseInt(bits.slice(0, 3), 2), n = parseInt(bits.slice(3), 2);
  if (unit === 7) return { off: true, text: 'deactivated' };
  const s = n * ({ 0: 2, 1: 60, 2: 360 }[unit] ?? 60);
  return { off: false, seconds: s, text: duration(s) };
}
// GPRS timer 3 (T3412 extended, periodic TAU)
export function timer3(bits) {
  if (!bin8(bits)) return null;
  const unit = parseInt(bits.slice(0, 3), 2), n = parseInt(bits.slice(3), 2);
  if (unit === 7) return { off: true, text: 'deactivated' };
  const s = n * [600, 3600, 36000, 2, 30, 60, 1152000][unit];
  return { off: false, seconds: s, text: duration(s) };
}
const EDRX = [5.12, 10.24, 20.48, 40.96, 61.44, 81.92, 102.4, 122.88, 143.36, 163.84, 327.68, 655.36, 1310.72, 2621.44, 5242.88, 10485.76];
export function edrx(bits, act) {
  if (!bin4(bits)) return null;
  let i = parseInt(bits, 2), note = '';
  if (act === 5 || act === 6) {
    if (i === 0 || i === 1) return { seconds: null, text: 'not valid for NB-IoT, treated as if eDRX was not requested' };
    if ([4, 6, 7, 8].includes(i)) { i = 2; note = ' (this code is read as 20.48 s on NB-IoT)'; }
  } else if (act === 4 && i > 13) { i = 13; note = ' (this code is read as 2621.44 s on LTE-M)'; }
  return { seconds: EDRX[i], text: `${EDRX[i]} s${note}` };
}
export function ptw(bits, act) {
  if (!bin4(bits) || ![4, 5, 6].includes(act)) return null;
  const s = +((parseInt(bits, 2) + 1) * (act === 4 ? 1.28 : 2.56)).toFixed(2);
  return { seconds: s, text: `${s} s` };
}
export function rsrp(i) {
  if (i === 255) return null;
  if (i < 0 || i > 97) return null;
  if (i === 0) return { dbm: -141, text: 'below -140 dBm' };
  if (i === 97) return { dbm: -44, text: '-44 dBm or better' };
  return { dbm: i - 141, text: `${i - 141} to ${i - 140} dBm` };
}
export function rsrq(i) {
  if (i < 0 || i > 34) return null;
  if (i === 0) return { db: -20, text: 'below -19.5 dB' };
  if (i === 34) return { db: -3, text: '-3 dB or better' };
  return { db: (i - 40) / 2, text: `${(i - 40) / 2} to ${(i - 39) / 2} dB` };
}
export function csq(i) {
  if (i === 99) return null;
  if (i === 0) return { text: '-113 dBm or less' };
  if (i === 31) return { text: '-51 dBm or more' };
  if (i > 0 && i < 31) return { text: `${-113 + 2 * i} dBm` };
  return null;
}
const strength = d => d >= -80 ? 'very strong' : d >= -90 ? 'good' : d >= -100 ? 'fair' : d >= -110 ? 'weak' : 'very weak';
const mccmnc = p => /^\d{5,6}$/.test(p) ? `MCC ${p.slice(0, 3)}, MNC ${p.slice(3)}` : p;
const num = f => f && !f.quoted && /^-?\d+$/.test(f.v) ? +f.v : null;
const val = f => (f && f.v !== '' ? f.v : null);

// The log is read from top to bottom, and the state always describes "now". A connection,
// a rejection and the granted timers belong to one session and end together with it.
const UP = [1, 5, 9, 10], RADIO_OFF = [0, 4], SIM_CODES = [10, 11, 12, 13, 14, 15];
const newState = () => ({ dom: {}, unknown: 0, sim: null, simError: null, cme: null, failed: null, radioOff: false, pending: null, psmAsked: null, psmGot: null, psmOff: null, edrx: null, rsrp: null, doubt: null, dereg: false });
function endSession(st, why) {
  for (const d of Object.values(st.dom)) { if (d.last && !d.ended) d.ended = why; d.rejected = null; }
  st.psmGot = st.psmOff = st.edrx = st.rsrp = st.doubt = null; st.attached = undefined;
}
function setRadio(st, mode) { if (RADIO_OFF.includes(mode)) { endSession(st, 'the radio was turned off'); st.radioOff = true; st.cfun = mode; } else if (mode === 1) { st.radioOff = false; st.cfun = 1; } }
function registered(st, group, r) {
  const d = (st.dom[group] ||= { last: null, rejected: null, ended: null, history: null }), up = UP.includes(r.stat), was = d.last && !d.ended && UP.includes(d.last.stat);
  if (up) { // working registration: earlier problems are history
    if (d.rejected) d.history = d.rejected; d.rejected = null; st.sim = st.simError = st.doubt = null; st.radioOff = st.dereg = false; if (!was) st.attached = undefined;
    if (group !== 'lte' && st.dom.lte?.last?.stat === 90) delete st.dom.lte; // the SIM works again
  } else {
    if (r.stat === 90) { endSession(st, 'the SIM stopped being usable'); d.history = null; }
    if (r.cause !== undefined) d.rejected = r; else if (r.stat === 90) d.rejected = null;
    if (group === 'lte') st.psmGot = st.psmOff = st.edrx = null;
    if (r.stat === 2 || r.stat === 3) st.radioOff = false;
  }
  d.last = r; d.ended = null; st.current = group;
}
function deregister(st, why) { endSession(st, why); st.dereg = true; }
// Evidence against a registration that is still on record. It is not proof that the registration ended.
function doubt(st, line, by, text) { st.doubt = { line, by, text }; }
function setSignal(st, now, line) {
  const old = st.rsrp;
  st.rsrp = now ? { ...now, line } : old ? { unknown: line, before: old.before || old } : null;
}
function psmSwitchedOff(st, line) { if (st.psmGot) st.psmOff = { line, granted: st.psmGot.line }; st.psmGot = null; }
// Effects of a command count only after OK. Without a result they stay unconfirmed.
function settle(st, result) {
  const p = st.pending; st.pending = null; if (!p) return;
  if (result === 'ok') p.apply(true);
  else if (result === 'error') p.row.facts.push('This command failed, so it changed nothing');
  else { p.row.facts.push('The log does not show whether this command worked'); if (p.unconfirmed) p.apply(false); }
}

export function decodeModem(input) {
  const text = input.replace(/\x1b\[[0-9;]*[A-Za-z]/g, '').replace(/[\u201c\u201d]/g, '"').replace(/\\"/g, '"');
  const rows = [], st = newState();
  let lastCmd = '';
  text.split(/\r\n|\r|\n|\\r\\n/).forEach((raw, i) => {
    const row = { line: i + 1, raw: raw.trim(), kind: 'info', facts: [] };
    if (!row.raw) return;
    rows.push(row);
    let m = row.raw.match(/\bAT([+%#^$][A-Z0-9_]+)(\?|=\?|=(.*))?\s*$/i);
    if (m && !/^[^A]*[+%][A-Z0-9]+:/.test(row.raw)) {
      settle(st, 'unknown');
      lastCmd = m[1].toUpperCase(); row.kind = 'cmd';
      if (m[3] !== undefined && m[2] !== '=?') command(lastCmd, splitFields(m[3]), row, st);
      return;
    }
    if (/^\W*AT([A-Z&][A-Z0-9&]*)?$/i.test(row.raw)) { settle(st, 'unknown'); lastCmd = ''; row.kind = 'plain'; return; } // AT, ATE0, ATI: the next OK belongs to this one
    m = row.raw.match(/([+%][A-Z][A-Z0-9_ ]*?):\s*(.*)$/);
    if (m) {
      const name = m[1].toUpperCase();
      if (/^\+CM[ES] ERROR$/.test(name)) { settle(st, 'error'); st.errorCmd = lastCmd; lastCmd = ''; }
      if (!response(name, m[2], row, st)) { row.kind = 'unknown'; row.facts = []; st.unknown++; }
      return;
    }
    if (/(^|\s)ERROR\s*$/.test(row.raw)) {
      settle(st, 'error'); row.kind = 'bad'; row.facts.push(`${lastCmd ? 'AT' + lastCmd : 'The command'} failed. Send AT+CMEE=1 to get an error number next time.`);
      st.failed = { cmd: lastCmd }; lastCmd = ''; return;
    }
    row.kind = 'plain';
    if (/(^|\s)OK\s*$/.test(row.raw)) {
      settle(st, 'ok');
      if (lastCmd && st.failed?.cmd === lastCmd) st.failed = null; // a repeat worked
      if (lastCmd && st.cme?.cmd === lastCmd) st.cme = null;
      lastCmd = '';
    }
  });
  settle(st, 'unknown');
  const useful = rows.filter(r => r.facts.length);
  const damaged = rows.find(r => r.note);
  if (!useful.length && damaged) return { ok: false, rows, message: `Line ${damaged.line}: ${damaged.note}.` };
  if (!useful.length) return { ok: false, rows, message: 'No modem responses found that this tool can decode. Paste lines such as +CEREG, +CESQ, +CPSMS or +CME ERROR.' };
  return { ok: true, rows, state: st, summary: summarise(st), unknown: st.unknown };
}

function command(name, f, row, st) {
  const later = (apply, unconfirmed = false) => { st.pending = { row, apply, unconfirmed }; };
  if (name === '+CPSMS') { const ask = psms(f, row); if (ask !== undefined) later(ok => {
    st.psmAsked = ask && { ...ask, confirmed: ok };
    if (!ask) psmSwitchedOff(st, row.line); else { st.psmOff = null; if (st.psmGot) st.psmGot.askedAgain = row.line; }
  }, ask !== null); }
  else if (name === '+CEDRXS') {
    const mode = num(f[0]), act = num(f[1]);
    if (mode === 0 || mode === 3) { row.facts.push('Turns eDRX off'); later(() => { st.edrx = null; }); }
    else { const e = field4(f[2]); row.facts.push(`Requests eDRX${radioName(act)}${e.state === 'ok' ? `: ${edrx(e.v, act).text}` : e.state === 'bad' ? `, but "${e.v}" is not a valid 4-bit value` : ''}`); later(() => {}); }
  } else if (name === '+CFUN') {
    const c = num(f[0]); if (c === null) return;
    const reset = num(f[1]) === 1; row.facts.push(cfun(c) + (reset ? ', with a restart of the modem' : ''));
    later(() => { if (reset) endSession(st, 'the modem was restarted'); setRadio(st, c); });
  } else if (name === '+COPS' && num(f[0]) === 2) { row.facts.push('Disconnects from the network'); later(() => deregister(st, 'the device was told to disconnect')); }
  else if (name === '+COPS' && [0, 1, 4].includes(num(f[0]))) { row.facts.push(num(f[0]) === 0 ? 'Selects an operator automatically' : 'Selects an operator manually'); later(() => { st.dereg = false; }); }
  else if (name === '+CGATT' && [0, 1].includes(num(f[0]))) { const on = num(f[0]) === 1; row.facts.push(on ? 'Attaches to packet data' : 'Detaches from packet data'); later(() => { st.attached = on; }); }
  else if (name === '+CGDCONT') { apn(f, row); later(() => {}); }
}
const radioName = a => (a === 4 ? ' for LTE-M' : a === 5 ? ' for NB-IoT' : a === 6 ? ' for satellite NB-IoT' : '');
// Tell apart: not sent, sent but damaged, and valid
const field4 = f => (!f || f.v === '' ? { state: 'none' } : bin4(f.v) ? { state: 'ok', v: f.v } : { state: 'bad', v: f.v });
const badTimer = (f, name) => (f && f.v !== '' && !bin8(f.v) ? `${name} "${f.v}" is not a valid 8-bit value, so it is ignored` : null);
function cfun(c) { return { 0: 'Minimum functionality: radio and SIM off', 1: 'Full functionality: radio on', 4: 'Flight mode: radio off' }[c] || `Mode ${c}: see the modem manual, this value is vendor specific`; }
// Returns the request, null if PSM is off, or undefined if the line is not usable
function psms(f, row) {
  const mode = num(f[0]);
  if (mode === 0 || mode === 2) { row.facts.push('PSM is not requested'); return null; }
  if (mode !== 1) return undefined;
  const tau = timer3(val(f[3])), act = timer2(val(f[4]));
  row.facts.push('Requests PSM');
  if (tau) row.facts.push(`Requested periodic TAU (T3412): ${tau.text}`);
  if (act) row.facts.push(`Requested active time (T3324): ${act.text}`);
  row.facts.push(...[badTimer(f[3], 'Periodic TAU'), badTimer(f[4], 'Active time')].filter(Boolean));
  if (act && !(f[3] && f[3].v)) row.facts.push('No periodic TAU requested, so the network or modem default applies');
  return { tau, act };
}
function apn(f, row) {
  const cid = num(f[0]); if (cid === null) return;
  const a = val(f[2]);
  row.facts.push(`Data context ${cid}: ${val(f[1]) || 'type not given'}, APN ${a ? `"${a}"` : 'empty (the network picks a default)'}`);
  if (val(f[3]) && !/^0\.0\.0\.0$/.test(f[3].v)) row.facts.push(`IP address: ${f[3].v}`);
}
// The fields after <AcT> in +CEREG differ between modems. Use a layout only if every field fits it.
const FITS = {
  type: f => f.v === '' || (!f.quoted && /^[01]$/.test(f.v)), cause: f => f.v === '' || (!f.quoted && /^\d{1,3}$/.test(f.v)),
  timer: f => f.v === '' || (f.quoted && bin8(f.v)), rac: f => f.v === '' || (f.quoted && /^[0-9a-f]{1,2}$/i.test(f.v)),
};
const LAYOUTS = [['type', 'cause', 'timer', 'timer'], ['rac', 'type', 'cause', 'timer', 'timer'], ['timer', 'timer']]; // 3GPP, Quectel NB-IoT, cause left out
function tail(t) {
  if (!t.some(f => f.v !== '')) return {};
  const layout = LAYOUTS.find(l => t.length <= l.length && t.every((f, i) => FITS[l[i]](f))); if (!layout) return null;
  const at = (kind, n = 0) => { const i = layout.map((k, x) => (k === kind ? x : -1)).filter(x => x >= 0)[n]; return i === undefined ? undefined : t[i]; };
  return { type: num(at('type')), cause: num(at('cause')), active: at('timer'), tau: at('timer', 1) };
}
// Area and cell are hex text, normally in quotes. A short number without quotes is something else.
const area = f => f.v === '' || (f.quoted ? /^[0-9a-f]{1,9}$/i.test(f.v) : /^[0-9a-f]{4,9}$/i.test(f.v));
const place = f => f.length === 0 || (f.length === 1 && (f[0].v === '' || f[0].quoted) && area(f[0])) || (f.length > 1 && area(f[0]) && area(f[1]) && (!f[2] || f[2].v === '' || (num(f[2]) !== null && /^\d{1,2}$/.test(f[2].v))));
const isStat = f => num(f) !== null && f.v.length <= 2 && num(f) in STAT;
const isRead = (f, name) => f.length > 1 && num(f[0]) !== null && num(f[0]) >= 0 && num(f[0]) <= MODES[name] && isStat(f[1]) && place(f.slice(2));
const isReport = f => isStat(f[0]) && place(f.slice(1));
const MODES = { '+CREG': 3, '+CGREG': 5, '+CEREG': 5 }; // highest <n> in TS 27.007
function response(name, body, row, st) {
  const f = splitFields(body), F = row.facts;
  switch (name) {
    case '+CREG': case '+CGREG': case '+CEREG': {
      // Read form is <n>,<stat>,...; the unsolicited form starts with <stat>.
      // Each form must fit as a whole. A line that fits neither says nothing about the registration.
      const read = isRead(f, name);
      if (!read && !isReport(f)) { row.note = `Not a valid ${name} message, so it is ignored`; return false; }
      const p = read ? f.slice(1) : f;
      const stat = num(p[0]); if (stat === null || !(stat in STAT)) return false;
      const r = { domain: name, stat, line: row.line };
      F.push(`${name === '+CEREG' ? 'LTE' : name === '+CGREG' ? '2G/3G data' : '2G/3G voice'} registration: ${STAT[stat]}`);
      row.kind = UP.includes(stat) ? 'good' : stat === 3 || stat === 90 ? 'bad' : 'info';
      if (val(p[1]) && val(p[2])) {
        F.push(`${name === '+CEREG' ? 'Tracking' : 'Location'} area ${p[1].v}, cell ${p[2].v}`);
        if (/^[0-9a-f]{1,8}$/i.test(p[2].v) && name === '+CEREG') { const c = parseInt(p[2].v, 16); if (c < 2 ** 28 && c > 255) F.push(`eNodeB ${Math.floor(c / 256)}, sector ${c % 256}`); }
      }
      const act = num(p[3]); if (act !== null) { r.act = act; F.push(`Radio: ${ACT[act] || `type ${act}`}`); }
      let got = null;
      if (name === '+CEREG' && p.length > 4) {
        const t = tail(p.slice(4));
        if (!t) F.push('The last fields do not match a known layout, so they are not decoded');
        else {
          if (t.cause) cause(t.cause, t.type, r, row); // 0 means that there was no reject
          const at = timer2(val(t.active)), ta = timer3(val(t.tau));
          if (at) F.push(`Granted active time (T3324): ${at.text}`);
          if (ta) F.push(`Granted periodic TAU (T3412 extended): ${ta.text}`);
          if (at || ta) got = { act: at, tau: ta };
        }
      } else if (name === '+CREG' && p.length > 5 && FITS.type(p[4]) && FITS.cause(p[5]) && num(p[5])) cause(num(p[5]), num(p[4]), r, row, true);
      registered(st, name === '+CEREG' ? 'lte' : name, r);
      if (got && UP.includes(stat)) { st.psmGot = { ...got, line: row.line }; st.psmOff = null; }
      else if (name === '+CEREG' && p.length >= 8) st.psmGot = null; // a full message without timers: nothing is granted now
      return true;
    }
    case '+CPSMS': { const ask = psms(f, row); if (ask !== undefined) { st.psmAsked = ask && { ...ask, confirmed: true }; if (ask) st.psmOff = null; else psmSwitchedOff(st, row.line); } return F.length > 0; }
    case '+CEDRXS': { const a = num(f[0]), e = edrx(val(f[1]), a); if (!e) return false; F.push(`Requested eDRX${a === 4 ? ' on LTE-M' : a === 5 ? ' on NB-IoT' : ''}: ${e.text}`); return true; }
    case '+CEDRXP': case '+CEDRXRDP': {
      const a = num(f[0]); if (a === null) return false;
      if (a === 0) { F.push('This cell is not using eDRX'); st.edrx = null; return true; }
      F.push(`eDRX for ${a === 4 ? 'LTE-M' : a === 5 ? 'NB-IoT' : a === 6 ? 'satellite NB-IoT' : `access type ${a}`}`);
      const Q = field4(f[1]), G = field4(f[2]), W = field4(f[3]);
      const q = Q.state === 'ok' ? edrx(Q.v, a) : null, g = G.state === 'ok' ? edrx(G.v, a) : null, w = W.state === 'ok' ? ptw(W.v, a) : null;
      if (q) F.push(`Requested cycle: ${q.text}`);
      if (g) F.push(`Granted cycle: ${g.text}`);
      else if (G.state === 'none') F.push(f.length > 2 ? 'The granted cycle is empty, so the network has not granted eDRX' : 'This reply does not contain a granted cycle');
      if (w) F.push(`Paging time window: ${w.text}`);
      for (const [x, n] of [[Q, 'Requested cycle'], [G, 'Granted cycle'], [W, 'Paging time window']]) if (x.state === 'bad') F.push(`${n} "${x.v}" is not a valid 4-bit value, so it is ignored`);
      st.edrx = g ? { q, g, w } : null; return true;
    }
    case '+CESQ': {
      if (f.length < 6) return false;
      const q = num(f[4]), p = num(f[5]); signal(p, q, row, st); return F.length > 0;
    }
    case '%CESQ': { const p = num(f[0]), q = num(f[2]); if (p === null) return false; signal(p, q, row, st); return F.length > 0; }
    case '+CSQ': {
      const i = num(f[0]); if (i === null) return false; const c = csq(i);
      F.push(c ? `Signal (RSSI): ${c.text}` : 'Signal not known or not detectable');
      if (!c && i !== 99) return (F.length = 0, false); return true;
    }
    case '+QCSQ': {
      const mode = val(f[0]); if (!mode) return false;
      if (/NOSERVICE/i.test(mode)) { F.push('No service'); doubt(st, row.line, name, 'the modem reports no service'); setSignal(st, null, row.line); return true; }
      if (/^GSM$/i.test(mode)) { if (num(f[1]) === null) return false; F.push(`GSM signal (RSSI): ${f[1].v} dBm`); if (st.doubt?.by === name) st.doubt = null; return true; }
      if (!/^(CAT-?M1?|EMTC|CAT-?NB\d?|NB-?IOT|LTE)$/i.test(mode) || f.length < 5) return false;
      const p = num(f[2]), s = num(f[3]), q = num(f[4]);
      F.push(`Mode: ${mode}`); if (st.doubt?.by === name) st.doubt = null;
      if (p !== null && p < 0) { F.push(`RSRP: ${p} dBm, ${strength(p)}`); setSignal(st, { dbm: p, text: `${p} dBm` }, row.line); } else { F.push('RSRP: no valid value'); setSignal(st, null, row.line); }
      if (s !== null && s >= 0 && s <= 250) F.push(`SINR: ${+(s / 5 - 20).toFixed(1)} dB (BG95/BG96 scale; other Quectel families may differ)`);
      if (q !== null && q < 0) F.push(`RSRQ: ${q} dB`);
      return true;
    }
    case '%XMONITOR': return xmonitor(f, row, st);
    case '+COPS': {
      if (body.trim().startsWith('(')) return false;
      const mode = num(f[0]), how = { 0: 'automatic', 1: 'manual', 2: 'deregistered', 3: 'format setting only', 4: 'manual, then automatic' }[mode];
      if (mode === null || !how) return false;
      F.push(`Operator selection: ${how}`);
      if (val(f[2])) F.push(`Operator: ${num(f[1]) === 2 ? mccmnc(f[2].v) : f[2].v}`); else F.push('No operator selected');
      if (num(f[3]) !== null) F.push(`Radio: ${ACT[num(f[3])] || `type ${f[3].v}`}`);
      if (mode === 2) deregister(st, 'the modem deregistered from the network');
      else if (mode !== 3) { st.dereg = false; if (val(f[2])) st.doubt = null; else doubt(st, row.line, name, 'no operator is selected'); }
      return true;
    }
    case '+CGDCONT': if (body.trim().startsWith('(')) return false; apn(f, row, st); return F.length > 0;
    case '+CGATT': { const a = num(f[0]); if (a !== 0 && a !== 1) return false; F.push(a ? 'Attached to packet data' : 'Not attached to packet data'); st.attached = a === 1; return true; }
    case '+CFUN': { const c = num(f[0]); if (c === null) return false; F.push(cfun(c)); setRadio(st, c); return true; }
    case '+CSCON': { const c = num(f[f.length > 1 && num(f[1]) !== null ? 1 : 0]); if (c !== 0 && c !== 1) return false; F.push(c ? 'Radio connection active' : 'Radio connection idle'); return true; }
    case '+CPIN': {
      const v = body.trim().toUpperCase();
      const t = { READY: 'SIM is ready', 'SIM PIN': 'The SIM needs its PIN', 'SIM PUK': 'The SIM is locked and needs its PUK', 'NOT INSERTED': 'No SIM detected', 'NOT READY': 'The SIM is not ready',
        'SIM PIN2': 'The SIM asks for PIN2, which is needed only for special functions', 'SIM PUK2': 'PIN2 is locked, which affects only special functions', 'PH-SIM PIN': 'The modem is locked to another SIM', 'PH-NET PIN': 'The modem is locked to one operator' }[v];
      if (!t) return false; // unknown text says nothing about the SIM
      F.push(t); row.kind = v === 'READY' ? 'good' : /2$/.test(v) ? 'info' : 'bad';
      if (v === 'READY') st.sim = st.simError = null; else if (!/2$/.test(v)) { st.sim = v; endSession(st, 'the SIM stopped being usable'); }
      return true;
    }
    case '+CGPADDR': {
      if (num(f[0]) === null) return false;
      const list = f.slice(1).map(x => x.v).filter(v => v && !/^[0.:]+$/.test(v));
      F.push(list.length ? `Context ${f[0].v} has address ${list.join(' and ')}` : `Context ${f[0].v} has no address`); return true;
    }
    case '+QNWINFO': { if (f.length < 4) return false; F.push(`Network ${mccmnc(f[1].v)}, ${f[0].v}, ${f[2].v}, channel ${f[3].v}`); return true; }
    case '+CMS ERROR': { const n = body.trim(); row.kind = 'bad'; F.push(`SMS error ${n}: see 3GPP TS 27.005 or your modem manual`); st.cme = { n: null, text: `SMS error ${n}`, cmd: st.errorCmd }; return true; }
    case '+CME ERROR': {
      const said = body.trim(), byName = Object.keys(CME).find(k => CME[k].toLowerCase() === said.toLowerCase());
      const n = /^\d+$/.test(said) ? +said : byName !== undefined ? +byName : null; row.kind = 'bad';
      F.push(n === null ? `Error: ${said}` : CME[n] ? `Error ${n}: ${CME[n]}` : `Error ${n}: not in the common list. Look it up in your modem manual.`);
      if (CME_TIP[n]) F.push(CME_TIP[n]);
      const e = { n, text: n === null ? said : CME[n] || `error ${n}`, tip: CME_TIP[n], cmd: st.errorCmd };
      if (SIM_CODES.includes(n)) { st.simError = e; if (n !== 14) endSession(st, 'the SIM stopped being usable'); } else { st.cme = e; if (n === 30) doubt(st, row.line, name, 'the modem reports no network service'); }
      return true;
    }
  }
  return false;
}
function cause(rc, type, r, row, notEmm) {
  r.cause = rc; r.causeType = type;
  if (type === 1) { row.facts.push(`Reject cause ${rc}: vendor specific, see the modem manual`); return; }
  const e = !notEmm && EMM[rc];
  if (e) { r.emm = e; row.facts.push(`Reject cause ${rc}: ${e[0]}`); } else row.facts.push(`Reject cause ${rc}: see ${notEmm ? '3GPP TS 24.008' : '3GPP TS 24.301 Annex A'}`);
}
function signal(p, q, row, st) {
  if (p === null) return;
  if (p !== 255 && !rsrp(p)) { row.facts.push(`RSRP value ${p} is outside the standard range, so it is ignored`); return; }
  const a = rsrp(p), b = q === null ? null : rsrq(q);
  row.facts.push(a ? `RSRP: ${a.text}, ${strength(a.dbm)}` : 'RSRP: not known or not detectable');
  if (q !== null) row.facts.push(b ? `RSRQ: ${b.text}` : 'RSRQ: not known or not detectable');
  setSignal(st, a, row.line);
}
function xmonitor(f, row, st) {
  const F = row.facts, stat = num(f[0]); if (stat === null || !(stat in STAT)) return false;
  F.push(`Registration: ${STAT[stat]}`); row.kind = UP.includes(stat) ? 'good' : stat === 3 || stat === 90 ? 'bad' : 'info';
  registered(st, 'lte', { domain: '%XMONITOR', stat, line: row.line, act: num(f[5]) ?? undefined });
  if (f.length < 12) return true;
  F.push(`Operator: ${[val(f[1]), val(f[3]) && mccmnc(f[3].v)].filter(Boolean).join(', ') || 'not reported'}`);
  if (num(f[5]) !== null) F.push(`Radio: ${num(f[5]) === 7 ? 'LTE-M' : ACT[num(f[5])] || f[5].v}, band ${f[6].v}`);
  if (val(f[4])) F.push(`Tracking area ${f[4].v}, cell ${f[7].v}`);
  if (num(f[10]) !== null) signal(num(f[10]), null, row, st);
  const s = num(f[11]);
  if (s !== null) F.push(s === 127 ? 'SNR: not known' : s === 0 ? 'SNR: below -24 dB' : s >= 49 ? 'SNR: 24 dB or better' : `SNR: ${s - 25} to ${s - 24} dB`);
  const a = num(f[5]) === 9 ? 5 : 4, e = edrx(val(f[12]), a); if (e) F.push(`Network eDRX cycle: ${e.text}`);
  const at = timer2(val(f[13])), ta = timer3(val(f[14])), t = timer2(val(f[15]));
  if (at) F.push(`Granted active time (T3324): ${at.text}`);
  if (ta) F.push(`Granted periodic TAU (T3412 extended): ${ta.text}`);
  if (t) F.push(`Periodic TAU (T3412): ${t.text}`);
  if ((at || ta) && UP.includes(stat)) { st.psmGot = { act: at, tau: ta && !ta.off ? ta : t, line: row.line }; st.psmOff = null; }
  return true;
}

const SERVICE = { lte: 'LTE', '+CGREG': '2G/3G packet data', '+CREG': 'voice and SMS' };
// LTE, 2G/3G data and voice register separately. A record that still holds comes before one that ended,
// a working data registration before one that does not work, and voice alone never hides the state of LTE.
function mainRecord(st) {
  const { lte, '+CGREG': ps, '+CREG': cs } = st.dom, now = d => d && !d.ended, up = d => now(d) && UP.includes(d.last.stat);
  const key = up(lte) ? 'lte' : up(ps) ? '+CGREG' : now(lte) ? 'lte' : up(cs) ? '+CREG' : lte ? 'lte' : now(st.dom[st.current]) ? st.current : now(ps) ? '+CGREG' : now(cs) ? '+CREG' : ps ? '+CGREG' : '+CREG';
  return [key, st.dom[key]];
}
function summarise(st) {
  const out = [];
  const add = (level, title, text, checks = []) => out.push({ level, title, text, checks });
  const [key, d] = mainRecord(st), other = key !== 'lte', last = d && !d.ended ? d.last : null, rejected = d && !d.ended ? d.rejected : null;
  const earlier = d && d.ended && UP.includes(d.last.stat) ? ` It was registered earlier in this log, before ${d.ended}.` : '';
  const text = { 'SIM PIN': 'It is waiting for its PIN.', 'SIM PUK': 'It is locked and needs the PUK.', 'NOT INSERTED': 'The modem does not detect a SIM.', 'NOT READY': 'It has not finished starting, or it failed.', 'PH-SIM PIN': 'The modem accepts only another SIM.', 'PH-NET PIN': 'The modem accepts only SIMs of one operator.' };
  if (st.sim) add('bad', 'The SIM is not usable', text[st.sim] + earlier, ['Fix this first. The modem cannot register without a working SIM.']);
  else if (st.simError) add(st.simError.n === 14 ? 'info' : 'bad', `SIM problem: ${st.simError.text}`, (st.simError.tip || '') + earlier, st.simError.n === 14 ? [] : ['Fix this first. The modem cannot register without a working SIM.']);
  if (st.radioOff) add('bad', 'The radio is off', `The modem is in ${st.cfun === 4 ? 'flight mode' : 'minimum functionality mode'}.${st.sim || st.simError ? '' : earlier}`, ['Send AT+CFUN=1 to turn it on.']);
  else if (((d && d.ended) || (st.dereg && !d)) && !st.sim && !st.simError) add('info', 'Not connected now', d ? `The last registration in this log ended because ${d.ended}.` : 'The modem is deregistered from the network.', [st.dereg ? 'Send AT+COPS=0 to let the modem register again.' : 'Send AT+CEREG? to see the current status.']);
  if (!d && st.doubt && !st.radioOff && !st.dereg && !st.sim && !st.simError && st.doubt.by === '+QCSQ') add('info', 'No service', 'The modem reports no service. The log has no registration status.', ['Send AT+CEREG? to see the registration.', 'Check the antenna and the enabled bands.']);
  if (last && !(st.radioOff && [0, 4].includes(last.stat))) {
    const now = ` The last status is "${STAT[last.stat]}".`;
    if (UP.includes(last.stat)) {
      const roam = last.stat === 5 || last.stat === 10 ? ' (roaming)' : '', lte = st.dom.lte, detached = st.attached === false && key !== '+CREG';
      const said = `The last status is "${STAT[last.stat]}"${last.act !== undefined ? ` over ${ACT[last.act] || last.act}` : ''}.${d.history ? ' It was rejected earlier in this log, so it recovered.' : ''}`;
      const rest = !other ? '' : ` This comes from ${key}${key === '+CREG' ? ' and says nothing about data' : ' and does not show an IP connection'}.${!lte ? '' : lte.ended ? ` The earlier LTE registration ended because ${lte.ended}.` : ` LTE is not registered: "${STAT[lte.last.stat]}"${lte.rejected ? `, reject cause ${lte.rejected.cause}${lte.rejected.emm ? ` (${lte.rejected.emm[0]})` : ''}` : ''}.`}`;
      if (st.doubt) add('info', 'Registration needs a new check', `Line ${last.line} shows "${STAT[last.stat]}", but on line ${st.doubt.line} ${st.doubt.text}. The registration may have ended since.${rest}`, [`Send AT${other ? key : '+CEREG'}? to see the current status.`, 'Check the antenna and the signal.']);
      else if (detached) add('info', `Registered${roam}, but packet data is not attached`, said + rest, ['Check the APN, then send AT+CGATT=1.']);
      else add('good', other ? `Registered for ${SERVICE[key]}${roam}` : `Connected to the network${roam}`, said + rest);
    }
    else if (last.stat === 90) add('bad', 'SIM failure', 'The modem could not use the SIM.', ['Check the SIM contacts, power and wiring.']);
    else if (rejected && rejected.emm) add('bad', `Rejected: ${rejected.emm[0]} (cause ${rejected.cause})`, rejected.emm[1] + (last === rejected || last.stat === 3 ? '' : now), [rejected.emm[2]].concat([3, 6, 7, 8].includes(rejected.cause) ? ['After this cause, the modem may stop trying until it is restarted or the SIM is reinserted.'] : []));
    else if (rejected) add('bad', `Rejected with cause ${rejected.cause}`, `${rejected.causeType === 1 ? 'This is a vendor-specific cause.' : 'This cause is not in the list of this tool.'}${last.stat === 3 ? '' : now}`, [rejected.causeType === 1 ? 'Look it up in the manual of your modem.' : other ? 'Look it up in 3GPP TS 24.008.' : 'Look it up in 3GPP TS 24.301, Annex A.']);
    else if (last.stat === 3) add('bad', 'The network rejected the device', 'The log does not say why.', ['Send AT+CEREG=5, then attach again. Many modems then report the reject cause.', 'Check that the SIM is active and that roaming is allowed.']);
    else if (last.stat === 2) add('info', 'Still searching for a network', 'The modem has not found a network it can use yet.', ['A first search can take several minutes, especially on NB-IoT.', 'Check the antenna and the enabled bands.', 'Check that the area has LTE-M or NB-IoT, whichever the modem is set to use.']);
    else if (last.stat === 0) add('info', 'Not registered and not searching', 'The modem is not trying to connect.', ['Check that the radio is on with AT+CFUN?. It should be 1.', 'Check operator selection with AT+COPS?. Use AT+COPS=0 for automatic.']);
    else if (last.stat >= 6 && last.stat <= 8) add('info', 'Limited service', `The status is "${STAT[last.stat]}". Normal data is not available.`, ['Ask the provider whether the SIM allows LTE data on this network.']);
    else if (last.stat === 4) add('info', 'Registration status unknown', 'The modem is probably out of coverage.', ['Check the signal with AT+CESQ and check the antenna.']);
  }
  if (st.cme) add('bad', `Command error: ${st.cme.text}`, `${st.cme.cmd ? `AT${st.cme.cmd} failed.` : 'A command in this log failed.'}${st.cme.tip ? ' ' + st.cme.tip : ''}`);
  else if (st.failed) add('bad', `Command failed${st.failed.cmd ? `: AT${st.failed.cmd}` : ''}`, 'The modem answered only ERROR, without a reason.', ['Send AT+CMEE=1 once, then repeat the command to get an error number.']);
  if (st.rsrp && st.rsrp.unknown && st.rsrp.before.dbm < -110) add('info', 'The current signal is not known', `Line ${st.rsrp.unknown} has no signal value. An earlier reading on line ${st.rsrp.before.line} was weak: ${st.rsrp.before.text}.`, ['Read the signal again with AT+CESQ.']);
  else if (st.rsrp && st.rsrp.dbm < -110) add('info', 'The signal is weak', `RSRP is ${st.rsrp.text}. It may still work, but messages take longer and use more battery.`, ['Check the antenna connection and placement.']);
  const g = st.psmGot, a = st.psmAsked;
  if (g) {
    if (g.act && !g.act.off && g.tau && !g.tau.off) {
      const sleep = g.tau.seconds - g.act.seconds;
      const diff = a && ((a.tau && a.tau.seconds !== g.tau.seconds) || (a.act && a.act.seconds !== g.act.seconds));
      if (sleep > 0) add('good', 'PSM is granted', `After going idle, the device stays reachable for ${g.act.text}, then can sleep for up to ${duration(sleep)}.${!diff ? '' : g.askedAgain ? ` These values are from line ${g.line}. Line ${g.askedAgain} requests different ones, and the log does not show a new grant.` : ' The network changed the values you requested.'}`);
      else add('info', 'PSM timers leave no time to sleep', `Active time (${g.act.text}) is not shorter than the periodic TAU (${g.tau.text}).`, ['Request a longer TAU or a shorter active time.']);
    } else if (g.act && g.act.off) add(a ? 'bad' : 'info', 'PSM is not active', `The network returned a deactivated active time${a ? ', although the device requested PSM' : ''}.`, a ? ['Ask the operator whether PSM is supported for this SIM and roaming network.'] : []);
  } else if (st.psmOff) add('info', 'PSM is switched off in the modem', `Line ${st.psmOff.granted} shows that the network granted PSM earlier, but line ${st.psmOff.line} shows that the modem does not request it now. Do not rely on the earlier sleep time.`, ['Send AT+CEREG=4, then AT+CEREG?, to see what the network grants now.']);
  else if (a) add('info', a.confirmed ? 'PSM requested, grant not shown' : 'PSM requested, result not shown', a.confirmed ? 'The log shows a request but not what the network allowed.' : 'The log does not show whether the modem accepted the request, or what the network allowed.', ['Send AT+CEREG=4, then AT+CEREG?. The answer includes the granted timers.']);
  if (st.edrx && st.edrx.g && st.edrx.g.seconds) {
    const d = st.edrx, changed = d.q && d.q.seconds !== d.g.seconds;
    add('good', 'eDRX is granted', `The device listens for paging every ${d.g.text}${d.w ? `, for a window of ${d.w.text}` : ''}.${changed ? ` You requested ${d.q.text}.` : ''}`);
  }
  if (!out.length) add('info', 'Values decoded', 'The log has no registration status, so there is no overall result. See the lines below.');
  return out;
}
