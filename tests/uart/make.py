"""Sends text through a simulated UART: a sender with clock error, pauses and any format, and a receiver that
samples 16 times per bit like real hardware. Creates cases.json. Shares no code with the decoder."""
import random, json, os
os.chdir(os.path.dirname(os.path.abspath(__file__)))
random.seed(11)
T=["Hello world\r\n","Booting Zephyr OS build v3.7.0\r\n[00:00:00.251] <inf> main: start\r\n","temp=23.4 C, hum=41 %\r\ntemp=23.5 C, hum=41 %\r\n","I (312) cpu_start: Starting scheduler.\r\nI (320) wifi: init\r\n","U-Boot 2023.04 (Jan 10 2024)\n\nDRAM:  512 MiB\n","AT+CGMI\r\r\nQuectel\r\n\r\nOK\r\n","ERROR: sensor timeout after 500 ms\r\n","> help\r\ncommands: led, adc, reboot\r\n>"]
RATES=[1200,2400,4800,9600,19200,38400,57600,74880,115200,230400,460800,921600]
def wave(text,B,fmt,inv,err,gapmode):
    # list of (time, level) changes; time in seconds
    tb=1/(B*(1+err)); t=0; lv=1; ev=[]; 
    def put(b):
        nonlocal t,lv
        if b!=lv: ev.append((t,b)); lv=b
        t+=tb
    t=30*tb
    for ch in text:
        c=ord(ch); n=int(fmt[0]); bits=[(c>>i)&1 for i in range(n)]
        p=sum(bits)&1; fr=[0]+bits+([p] if fmt[1]=='E' else [1-p] if fmt[1]=='O' else [])+[1]
        for b in fr: put(b)
        if gapmode==1 and random.random()<.2: t+=random.uniform(0,30)*tb
        if gapmode==2: t+=tb
    end=t+40*tb
    return ev,end,inv
def level(ev,i,t):
    while i<len(ev) and ev[i][0]<=t: i+=1
    return i
def recv(w,R,err,mode,fmt='8N1'):
    ev,end,inv=w; dt=1/(R*(1+err)*16); t=random.random()*dt; i=0; cur=1; out=[]
    L=lambda: (ev[i-1][1] if i else 1)^(1 if inv else 0)
    n=int(fmt[0]); par=fmt[1]!='N'; prev=L(); forced=False
    def at(tt):
        nonlocal i
        i=level(ev,i,tt); return L()
    while t<end:
        v=at(t)
        if (prev==1 and v==0) or forced:
            if not forced:
                t+=8*dt
                if at(t): prev=1; t+=dt; continue
            forced=False; b=0
            for k in range(n): t+=16*dt; b|=at(t)<<k
            if par: t+=16*dt; at(t)
            t+=16*dt; s=at(t)
            if s or mode!='drop': out.append(b)
            if not s and mode=='16550' and not(b==0): forced=True; continue
            prev=s; t+=dt; continue
        prev=v; t+=dt
    return out
cases=[]
for k in range(150):
    text=random.choice(T); B=random.choice(RATES); R=random.choice([9600,19200,57600,115200,115200,115200,230400,921600]); 
    if B>R*4 or R/B>40: continue
    fmt=random.choices(['8N1','7E1','8E1','8O1','7O1'],[7,1,1,1,1])[0]; inv=random.random()<.1; mode=random.choice(['wait','wait','16550','drop'])
    o=recv(wave(text,B,fmt,inv,random.uniform(-.012,.012),random.choice([0,0,1,2])),R,random.uniform(-.012,.012),mode)
    cases.append(dict(text=text,B=B,R=R,fmt=fmt,inv=inv,mode=mode,b=o))
json.dump(cases,open('cases.json','w'),separators=(',',':'))
