import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as M from '../public/js/modem.js';
const ref = n => readFileSync(new URL('ref/' + n, import.meta.url), 'utf8').trim().split('\n').map(l => [+l.split(' ')[0], l.slice(l.indexOf(' ') + 1)]);
const one = s => M.decodeModem(s).rows[0].facts.join(' | ');

test('EMM cause names match the 3GPP table in Wireshark', () => { const t = Object.fromEntries(ref('emm_causes.txt')); for (const [k, v] of Object.entries(M.EMM)) assert.equal(v[0], t[k], k); });
test('CME numbers exist in ModemManager with a matching name', () => {
  const t = Object.fromEntries(ref('cme_errors.txt'));
  const words = { 3: 'NOT_ALLOWED', 4: 'NOT_SUPPORTED', 10: 'SIM_NOT_INSERTED', 11: 'SIM_PIN', 12: 'SIM_PUK', 13: 'SIM_FAILURE', 14: 'SIM_BUSY', 15: 'SIM_WRONG', 16: 'INCORRECT_PASSWORD', 17: 'SIM_PIN2', 18: 'SIM_PUK2', 20: 'MEMORY_FULL', 21: 'INVALID_INDEX', 22: 'NOT_FOUND', 23: 'MEMORY_FAILURE', 30: 'NO_NETWORK', 31: 'NETWORK_TIMEOUT', 50: 'INCORRECT_PARAMETERS', 51: 'COMMAND_DISABLED', 52: 'COMMAND_ABORTED', 57: 'TEMPORARILY_OUT_OF_SERVICE', 60: 'SYSTEM_FAILURE', 100: 'UNKNOWN', 132: 'SERVICE_OPTION_NOT_SUPPORTED', 133: 'SERVICE_OPTION_NOT_SUBSCRIBED', 148: 'GPRS_UNKNOWN', 149: 'PDP_AUTH_FAILURE' };
  for (const k of Object.keys(M.CME)) assert.ok(k in t, k); for (const [k, v] of Object.entries(words)) assert.equal(t[k], v, k);
});
test('Nordic documentation examples', () => {
  assert.match(one('+CESQ: 99,99,255,255,31,62'), /-79 to -78 dBm.*-4\.5 to -4 dB/);
  assert.match(one('%XMONITOR: 5,"EDAV","EDAV","26295","00B7",7,4,"00011B07",7,2300,95,47,"","11100000","11100000","01001001"'), /MCC 262, MNC 95.*band 4.*-46 to -45 dBm.*22 to 23 dB.*deactivated/);
});
test('timers', () => {
  assert.equal(M.timer3('00100001').seconds, 3600); assert.equal(M.timer3('00000110').seconds, 3600); assert.equal(M.timer3('01000010').seconds, 72000);
  assert.equal(M.timer3('01100101').seconds, 10); assert.equal(M.timer3('10000010').seconds, 60); assert.equal(M.timer3('10101111').seconds, 900); assert.equal(M.timer3('11000001').seconds, 1152000); assert.ok(M.timer3('11100000').off);
  assert.equal(M.timer2('00000101').seconds, 10); assert.equal(M.timer2('00100001').seconds, 60); assert.equal(M.timer2('01000001').seconds, 360); assert.ok(M.timer2('11100000').off); assert.equal(M.timer2('0010'), null);
});
test('eDRX and paging window', () => {
  assert.equal(M.edrx('0101', 4).seconds, 81.92); assert.equal(M.edrx('1111', 5).seconds, 10485.76); assert.equal(M.edrx('1111', 4).seconds, 2621.44); assert.equal(M.edrx('0100', 5).seconds, 20.48); assert.equal(M.edrx('0000', 5).seconds, null);
  assert.equal(M.ptw('0000', 4).seconds, 1.28); assert.equal(M.ptw('0000', 5).seconds, 2.56); assert.equal(M.ptw('0111', 5).seconds, 20.48); assert.equal(M.ptw('1111', 4).seconds, 20.48);
});
test('signal edges', () => { assert.equal(M.csq(0).text, '-113 dBm or less'); assert.equal(M.csq(15).text, '-83 dBm'); assert.equal(M.csq(30).text, '-53 dBm'); assert.equal(M.csq(31).text, '-51 dBm or more'); assert.equal(M.csq(99), null); assert.equal(M.rsrp(255), null); assert.equal(M.rsrp(1).text, '-140 to -139 dBm'); assert.equal(M.rsrq(1).text, '-19.5 to -19 dB'); assert.equal(M.rsrq(33).text, '-3.5 to -3 dB'); });
test('read and unsolicited CEREG forms', () => {
  assert.match(one('+CEREG: 5,1,"002F","0012BEEF",7'), /home network/); assert.match(one('+CEREG: 1,"002F","0012BEEF",7,,,"00000101","00100001"'), /home network.*T3324\): 10 s.*1 h/);
  assert.match(one('+CEREG: 2'), /searching/); assert.match(one('+CEREG: 0,3'), /denied/);
  assert.match(one('+CEREG: 5,5,"3558","02BDF917",7,,,"11100000","11100000"'), /roaming.*deactivated/);
  assert.match(one('+CEREG: 5,"BBA4","1402F03",8,"00000000","01100000"'), /roaming.*Quectel.*T3324\): 0 s/);
  assert.match(one('+CEREG: 5,3,,,,0,15'), /denied.*cause 15: No Suitable Cells/);
});
test('reject cause summary', () => { const s = M.decodeModem('AT+CEREG?\r\n+CEREG: 5,3,"1A2B","01234567",7,0,11\r\nOK').summary[0]; assert.match(s.title, /PLMN not allowed \(cause 11\)/); });
test('recovered log is reported as connected', () => { const s = M.decodeModem('+CEREG: 3,,,,0,22\n+CEREG: 5,"1A2B","01234567",9').summary[0]; assert.equal(s.level, 'good'); assert.match(s.text, /recovered/); });
test('PSM changed by the network', () => {
  const s = M.decodeModem('AT+CPSMS=1,"","","00100001","00000101"\nOK\n+CEREG: 5,1,"002F","0012BEEF",9,,,"00000101","01000001"').summary; const p = s.find(x => /PSM/.test(x.title));
  assert.match(p.text, /9 h 59 min 50 s/); assert.match(p.text, /changed/);
});
test('PSM refused', () => { assert.ok(M.decodeModem('AT+CPSMS=1,,,"00100001","00000101"\n+CEREG: 5,1,"002F","0012BEEF",7,,,"11100000","11100000"').summary.some(x => x.level === 'bad' && /PSM is not active/.test(x.title))); });
test('eDRX response', () => { assert.match(one('+CEDRXP: 5,"1001","1001","0011"'), /NB-IoT.*163\.84 s.*163\.84 s.*10\.24 s/); });
test('timestamps, CME and unknown lines', () => {
  assert.match(one('[12:01:33.120] <inf> modem: +CME ERROR: 10'), /SIM not inserted/); assert.match(one('+CME ERROR: 513'), /modem manual/);
  const r = M.decodeModem('+CSQ: 20,99\n+QFOO: 1,2'); assert.equal(r.unknown, 1); assert.match(r.rows[0].facts[0], /-73 dBm/);
  assert.match(one('+QCSQ: "CAT-M1",-52,-81,195,-10'), /RSRP: -81 dBm.*SINR: 19 dB.*RSRQ: -10/);
});
test('nothing useful', () => { assert.equal(M.decodeModem('hello').ok, false); assert.equal(M.decodeModem('').ok, false); });
test('SIM error comes first', () => { assert.match(M.decodeModem('+CME ERROR: 10\n+CEREG: 5,0').summary[0].title, /SIM problem/); });
