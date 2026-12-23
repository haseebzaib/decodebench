"""Creates frames.json with pymodbus and sunspec.json with the library of the SunSpec Alliance (pysunspec2).
python3 make.py <sunspec/models>"""
import json,random,struct,glob,os,sys
os.chdir(os.path.dirname(os.path.abspath(__file__)))
from pymodbus.framer.rtu import FramerRTU
from pymodbus.framer.ascii import FramerAscii
from pymodbus.pdu import DecodePDU
import pymodbus.pdu.register_message as R, pymodbus.pdu.bit_message as B
from pymodbus.pdu import ExceptionResponse
from pymodbus.framer.socket import FramerSocket
random.seed(5); out=[]
rt=FramerRTU(DecodePDU(False)); so=FramerSocket(DecodePDU(False)); asc=FramerAscii(DecodePDU(False))
def enc(pdu,u,tid):
    pdu.dev_id=u; pdu.transaction_id=tid; return pdu
for i in range(1500):
    u=random.randrange(1,248); a=random.randrange(0,65000) if i%5 else random.randrange(0,4); fn=random.choice([1,2,3,4,5,6,15,16,22,23]); q=random.randrange(1,60) if i%3 else random.randrange(1,4)
    regs=[random.randrange(65536) for _ in range(q)]; bits=[random.random()<.5 for _ in range(q)]
    exc=random.random()<.15
    if fn in(1,2):
        rq=[B.ReadCoilsRequest,B.ReadDiscreteInputsRequest][fn-1](address=a,count=q); rs=[B.ReadCoilsResponse,B.ReadDiscreteInputsResponse][fn-1](bits=bits); v=regs=None
    elif fn in(3,4):
        rq=[R.ReadHoldingRegistersRequest,R.ReadInputRegistersRequest][fn-3](address=a,count=q); rs=[R.ReadHoldingRegistersResponse,R.ReadInputRegistersResponse][fn-3](registers=regs)
    elif fn==5: rq=B.WriteSingleCoilRequest(address=a,bits=[bits[0]]); rs=B.WriteSingleCoilResponse(address=a,bits=[bits[0]]); regs=None
    elif fn==6: rq=R.WriteSingleRegisterRequest(address=a,registers=[regs[0]]); rs=R.WriteSingleRegisterResponse(address=a,registers=[regs[0]]); regs=None
    elif fn==15: rq=B.WriteMultipleCoilsRequest(address=a,bits=bits); rs=B.WriteMultipleCoilsResponse(address=a,count=q); regs=None
    elif fn==16: rq=R.WriteMultipleRegistersRequest(address=a,registers=regs); rs=R.WriteMultipleRegistersResponse(address=a,count=q); regs=None
    elif fn==22: rq=R.MaskWriteRegisterRequest(address=a,and_mask=1,or_mask=2); rs=R.MaskWriteRegisterResponse(address=a,and_mask=1,or_mask=2); regs=None
    else: rq=R.ReadWriteMultipleRegistersRequest(read_address=a,read_count=q,write_address=5,write_registers=[1,2]); rs=R.ReadWriteMultipleRegistersResponse(registers=regs)
    code=0
    if exc: code=random.choice([1,2,3,4,5,6,8,10,11]); rs=ExceptionResponse(fn,code); regs=None
    k=random.choice(['RTU','TCP','ASCII']); fr={'RTU':rt,'TCP':so,'ASCII':asc}[k]; tid=random.randrange(1,65535) if k=='TCP' else 0
    f=[fr.buildFrame(enc(x,u,tid)) for x in(rq,rs)]
    out.append(dict(k=k,u=u,fn=fn,a=a,q=q,exc=code,regs=regs,f=[x.decode().strip() if k=='ASCII' else x.hex(' ') for x in f]))
json.dump(out,open('frames.json','w'),separators=(',',':'))
# SunSpec: random data for every model
import sunspec2.device as D, sunspec2.mb as mb
ss=[]
def flat(g,path,res):
    for n,p in g.points.items():
        if p.pdef['type']=='pad': continue
        try: cv=p.cvalue
        except Exception as e: cv='ERR'
        res.append([path+n,p.pdef['type'],None if p.value is None else (p.value if not isinstance(p.value,(bytes,)) else p.value.hex()),bool(p.is_impl()) if p.value is not None else False,cv])
    for n,x in g.groups.items():
        for i,y in enumerate(x if isinstance(x,list) else [x]): flat(y,f"{path}{n}{'['+str(i+1)+']' if isinstance(x,list) else ''}.",res)
def pointlen(g): return sum(p['size'] for p in g.get('points',[]))
def build(g,scope,rng,n0,mid,L):
    regs=[]; mine={}
    for p in g['points']:
        t=p['type']; s=p['size']; unimpl=rng.random()<.12
        if p['name']=='ID' and 'value' in p: v=[mid]
        elif p['name']=='L' and not scope: v=[0]
        elif t=='sunssf': v=[0x8000] if unimpl else [rng.randrange(-4,5)&0xffff]
        elif t=='count' or p['name'] in('NPt','NCrv','NPrt','NMod','NStr','NCtl','NCrvSet','NProf','IVLen') : v=[rng.randrange(1,4)]
        elif t=='string':
            b=bytes(rng.choice(b'ABCdef0123 -') for _ in range(rng.randrange(1,s*2))) if not unimpl else b''; b=b.ljust(s*2,b'\0'); v=list(struct.unpack('>%dH'%s,b))
        elif t=='float32': v=list(struct.unpack('>2H',struct.pack('>f',rng.uniform(-1e4,1e4)))) if not unimpl else [0x7fc0,0]
        elif t=='eui48': v=[0]+[rng.randrange(65536) for _ in range(s-1)]
        elif unimpl: x={'int16':0x8000,'uint16':0xffff,'enum16':0xffff,'bitfield16':0xffff}.get(t); v=[x] if x else ([0x8000]+[0]*(s-1) if t.startswith('int') else [0]*s if t.startswith('acc') or t.startswith('ip') else [0xffff]*s)
        else: v=[rng.randrange(65536) for _ in range(s)]
        mine[p['name']]=v[0]; regs+=v
    for sub in g.get('groups',[]):
        c=sub.get('count')
        if c is None: c=1
        elif c==0: c=n0
        elif isinstance(c,str): c=mine.get(c,scope.get(c))
        for _ in range(c): regs+=build(sub,{**scope,**mine,'_':1},rng,n0,mid,L)
    return regs
for f in sorted(glob.glob(sys.argv[1]+'/json/model_*.json')):
    d=json.load(open(f)); mid=d['id']
    for k in range(2):
        regs=build(d['group'],{},random,random.randrange(1,5),mid,0); regs[1]=len(regs)-2
        try:
            m=D.Model(mid,model_len=regs[1],data=struct.pack('>%dH'%len(regs),*regs)); r=[]; flat(m,'',r)
        except Exception as e: print(mid,type(e).__name__,str(e)[:100]); continue
        if m.error_info: print(mid,m.error_info.strip()[:100])
        ss.append(dict(id=mid,regs=regs,pts=r))
json.dump(ss,open('sunspec.json','w'),separators=(',',':')); print(len(out),len(ss))
