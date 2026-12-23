// Accuracy review of 23 December 2026. Each test is one finding from that report.
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { decodeFault as fault, decodeExcReturn } from '../public/js/fault.js'
import { decodeModem } from '../public/js/modem.js'
import { analyse, parseInput, toPem } from '../public/js/x509.js'

const top = s => decodeModem(s).summary?.[0]?.title || ''
const facts = s => decodeModem(s).rows.flatMap(r => r.facts).join(' ')
const keys = s => fault(s).causes?.map(c => c.key) || []
test('HF01 isolate reports', () => {
  const r = fault('CFSR=0x8200\nCFSR=0x02000000 BFAR=0x40001234 PC=0x08009998')
  assert.ok(!r.regs.BFAR && !r.regs.PC)
})
test('HF02 reject oversized byte', () => assert.ok(!keys('BFSR=0x20000').includes('DIVBYZERO')))
test('HF03 missing address', () => assert.doesNotMatch(fault('CFSR=0x8200').causes[0].why, /BFAR is not valid/i))
test('HF04 invalid return', () => assert.equal(decodeExcReturn(0xff123456,'v7').valid, false))
test('HF05 v7 reserved bit', () => assert.ok(!fault('CFSR=0x100000',{arch:'v7'}).causes?.some(c => c.key==='STKOF')))
test('HF06 preserve unknown status', () => assert.doesNotMatch(fault('CFSR=0x80').causes[0].why,/all fault bits are 0/i))
test('HF07 no PC wrap', () => assert.notEqual(fault('CFSR=0x2000000\nFaulting instruction address (r15/pc): 0x108001234').regs.PC,0x08001234))
test('HF08 respect T bit', () => assert.doesNotMatch(fault('CFSR=0x20000 PC=0x0 xPSR=0x01000000').causes[0].why,/was not in Thumb state/i))
test('HF09 both bus errors', () => assert.ok(keys('***** BUS FAULT *****\nprecise data bus error\nimprecise data bus error').includes('PRECISERR')))
test('AT01 recovered rejection', () => assert.doesNotMatch(top('+CEREG: 3,,,,0,11\n+CEREG: 1\n+CEREG: 90'),/PLMN/))
test('AT02 flight mode', () => assert.doesNotMatch(top('+CEREG: 1\n+CFUN: 4'),/^Connected/))
test('AT03 ready SIM', () => assert.doesNotMatch(top('+CME ERROR: 11\n+CPIN: READY'),/^SIM problem/))
test('AT04 bad CPIN', () => assert.doesNotMatch(top('+CEREG: 1\n+CPIN: nonsense'),/SIM is not usable/))
test('AT05 incomplete timers', () => assert.match(facts('+CEREG: 1,"002F","0012BEEF",7,,,"00000101"'),/10 s/))
test('AT06 invalid mode', () => assert.doesNotMatch(top('+CEREG: 99,1'),/^Connected/))
test('AT07 malformed eDRX', () => assert.doesNotMatch(facts('+CEDRXRDP: 4,"0010","bad","0001"'),/has not granted/))
test('AT08 second address', () => assert.doesNotMatch(facts('+CGPADDR: 1,,"2001:db8::1"'),/has no address/))
test('AT09 failed request', () => assert.doesNotMatch(top('AT+CPSMS=1,,,"00100001","00000101"\nERROR'),/^PSM requested/))
test('AT10 stale grant', () => {
  const r = decodeModem('+CEREG: 1,"002F","0012BEEF",7,,,"00000101","00100001"\n+CEREG: 0')
  assert.ok(!r.summary.some(s => s.title==='PSM is granted'))
})
const pem = readFileSync(new URL('certs/revoked.pem', import.meta.url),'utf8')
const revoked = async (s, date) => (await analyse(s,{now:new Date(date)})).findings.some(x => x.title==='Certificate is revoked')
test('X01 missing issuer', async () => {
  const [leaf,,crl] = parseInput(pem).items
  assert.equal(await revoked(toPem(leaf)+toPem(crl),'2026-06-01'),false)
})
test('X02 future CRL', async () => assert.equal(await revoked(pem,'2026-02-28'),false))
test('Control valid CRL still works', async () => assert.equal(await revoked(pem,'2026-06-01'),true))
