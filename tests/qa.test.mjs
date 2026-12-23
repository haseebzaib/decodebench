import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {decodeModbus as mb} from '../public/js/modbus.js'
import {decodeTls as tls} from '../public/js/tls.js'
import {decodeUart as uart, readInput} from '../public/js/uart-report.js'
import {decodeImage as image} from '../public/js/mcuboot.js'
import {detect} from '../public/js/detect.js'
const titles = r => (r.summary || []).map(x=>x.title).join(' ')
const facts = s => tls(s).rows.flatMap(x=>x.facts).join(' ')
const flagged = s => {
  const r = mb(s)
  assert.ok(!r.ok || r.summary.some(x=>['warn','bad'].includes(x.level)),titles(r))
}
const q='01 03 00 00 00 01 84 0A', a='01 03 02 00 01 79 84'
const tcp='00 01 00 00 00 06 01 03 00 00 00 01'
const map='5375 6e53 0001 0041 '+'0000 '.repeat(65)+'ffff '
test('MB01 FC23 write range',()=>flagged('01 17 00 00 00 01 FF FF 00 02 04 00 01 00 02 ED BE'))
test('MB02 FC16 reply quantities',()=> {
 for(const s of ['01 10 00 00 00 00 C0 09','01 10 00 00 00 7C C1 E8']) flagged(s)
})
test('MB03 serial broadcast response',()=>flagged('00 03 02 00 01 44 44'))
test('MB04 FC01 nonzero unused bits',()=>flagged('01 01 00 00 00 01 FD CA\n01 01 01 FF 11 C8'))
test('MB05 mixed framing',()=> {
 for(const s of [tcp+'\n'+a,q+'\n:0103020001F9']) assert.equal(mb(s).pairs.length,0)
})
test('MB06 damaged response must not consume the request',()=>{
 const r=mb([q,'01 03 02 00 01 79 85',a].join('\n'))
 assert.ok(!r.pairs.some(([,b])=>b.badCrc))
 assert.ok(r.blocks.some(b=>b.table==='holding' && b.map.get(0)===1))
})
test('SS01 nonzero end length',()=>flagged(map+'0005'))
test('UA01 whitespace preserves bytes',()=>assert.deepEqual([...readInput('41 42 43   44 45 46').bytes],[65,66,67,68,69,70]))
test('UA02 malformed hex needs clarification',()=>{
 const r=uart('41 42 43 44 45 GG 47 48 49')
 assert.ok(!r.ok || !r.summary.some(x=>x.level==='good'))
})
test('UA03 dump with ASCII column',()=>{
 const r=readInput('00000000: 41 42 43 44 45 46 47 48  49 4A 4B 4C 4D 4E 4F 50  ABCDEFGHIJKLMNOP')
 assert.equal(Buffer.from(r.bytes).toString(),'ABCDEFGHIJKLMNOP')
})
test('TL01 description wins over alert level',()=>assert.match(facts('TLS alert level: 2, description: 48'),/unknown_ca|alert 48/i))
test('TL02 OpenSSL code is not a bitmask',()=>{
 const s=facts('OpenSSL verify result: 20 (unable to get local issuer certificate)')
 assert.doesNotMatch(s,/Flag 0x/i)
 assert.match(s,/unable to get local issuer/i)
})
test('TL03 sent close_notify',()=>{
 const s='send alert level=1 message=0'
 assert.doesNotMatch(titles(tls(s)),/other side closed/i)
 assert.match(facts(s),/close_notify/i)
})
test('TL04 consume whole decimal tokens',()=>{
 assert.doesNotMatch(facts('Verify return code: 0001'),/check passed/i)
 assert.doesNotMatch(facts('SSL alert number 0048'),/alert 4:/i)
})
test('TL05 missing space after colon',()=>assert.match(facts('TLS error:-9984'),/X509_CERT_VERIFY_FAILED/))
const hex=readFileSync(new URL('./mcuboot/signed.hex',import.meta.url),'utf8')
const broken=async s=>{
 const r=await image(s)
 assert.ok(!r.ok || r.summary.some(x=>/overlap|record|address|end of file|EOF|conflict|HEX file/i.test(x.title)), titles(r))
}
test('MC01 extended address width',()=>broken(hex.replace(':020000040001F9',':0100000401FA')))
test('MC02 EOF payload',()=>broken(hex.replace(':00000001FF',':0100000100FE')))
test('MC03 conflicting address',()=>broken(hex.replace(':00000001FF',':0100000000FF\n:00000001FF')))
test('MC04 short header with correct magic',async()=>{
 const r=await image(':020000040001F9\n:100000003DB8F3960000010000020000E405000086\n:00000001FF')
 assert.match([r.message,...(r.summary||[]).flatMap(x=>[x.title,x.text])].join(' '),/short|truncat|cut off|incomplete|partial|too few/i)
})
test('HM01 TLS routing',()=>{
 for(const s of ['Verify return code: 20 (unable to get local issuer certificate)','PSA_ERROR_INVALID_ARGUMENT','-9984','0x801a']) assert.ok(detect(s).includes('tls'),s)
})
test('control RTU',()=>assert.equal(mb(q+'\n'+a).blocks[0].map.get(0),1))
test('control ASCII',()=>assert.equal(mb(':010300000001FB\n:0103020001F9').pairs.length,1))
test('control TCP',()=>assert.equal(mb(tcp+'\n00 01 00 00 00 05 01 03 02 00 01').pairs.length,1))
test('control SunSpec',()=>assert.ok(mb(map+'0000').sun[0].found.ended))
test('control pulse',()=>assert.match(titles(uart('8.68us')).replace(/\s/g,''),/115200/))
test('control TLS',()=>assert.match(facts('SSL alert number 48'),/unknown_ca/i))
test('control valid HEX',async()=>assert.equal((await image(hex)).images[0].address,65536))
test('control damaged checksum',async()=>assert.equal((await image(hex.replace(':020000040001F9',':020000040001F8'))).ok,false))
test('control text routing',()=>assert.ok(detect('01 03 00 00 00 02 C4 0B').includes('modbus')))
// Minimal DOM for the actual home page drop handler. No browser dependencies.
test('HM02 dropping an ASCII frame on home routes to Modbus',async t=>{
 const controls={}, links=[]
 const element=()=>({value:'',hidden:true,childNodes:[],classList:{remove(){}},
   setAttribute(k,v){if(k==='href')links.push(v)},append(){},replaceChildren(){},
   addEventListener(k,v){this[k]=v}})
 const env={document:{querySelector:k=>controls[k]??=element(),querySelectorAll:()=>[],
   addEventListener(){},createElement:element},location:{hash:''},history:{pushState(){}},
   matchMedia:()=>({matches:false}),addEventListener(){}}
 for(const [k,v] of Object.entries(env)){
   const old=Object.getOwnPropertyDescriptor(globalThis,k)
   t.after(()=>{if(old) Object.defineProperty(globalThis,k,old);else delete globalThis[k]})
   globalThis[k]=v
 }
 await import('../public/js/page-home.js')
 const file=new File(['01 03 00 00 00 02 C4 0B'],'log.txt')
 controls['#input'].drop({preventDefault(){},dataTransfer:{files:[file]}})
 await new Promise(resolve=>setTimeout(resolve,150))
 assert.ok(links.some(x=>x.includes('modbus-decoder')),JSON.stringify(links))
})
