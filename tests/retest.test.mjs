import test from 'node:test'
import assert from 'node:assert/strict'
import { decodeModem } from '../public/js/modem.js'
const titles = s => (decodeModem(s).summary || []).map(x => x.title).join('\n')
const grant = '+CEREG: 1,"002F","0012BEEF",7,,,"00000101","00100001"'
const weak = '+CESQ: 99,99,255,255,5,10'
test('AT11 deregistered', () => assert.doesNotMatch(titles('+CEREG: 1\n+COPS: 2'), /^Connected/m))
test('AT12 invalid read', () => assert.doesNotMatch(titles('AT+CEREG?\n+CEREG: 5,999\nOK'), /^Connected/m))
test('AT13 fallback registration', () => {
 const t = titles('+CEREG: 1\n+CFUN: 4\n+CFUN: 1\n+CGREG: 1')
 assert.doesNotMatch(t, /^Not connected now/m)
 assert.match(t, /connected|registered/i)
})
test('AT14 service conflict', () => assert.doesNotMatch(titles('+CEREG: 1\n+QCSQ: "NOSERVICE"'), /^Connected to the network$/m))
test('AT15 old grant', () => assert.doesNotMatch(titles(grant+'\n+CPSMS: 0'), /^PSM is granted$/m))
test('AT16 stale signal', () => assert.doesNotMatch(titles(weak+'\n+CESQ: 99,99,255,255,255,255'), /^The signal is weak$/m))
test('valid registration', () => assert.match(titles('AT+CEREG?\n+CEREG: 5,1\nOK'), /^Connected/))
test('confirmed deregistration', () => assert.doesNotMatch(titles('+CEREG: 1\nAT+COPS=2\nOK'), /^Connected/m))
test('valid grant', () => assert.match(titles(grant), /PSM is granted/))
test('weak measurement', () => assert.match(titles(weak), /signal is weak/))
