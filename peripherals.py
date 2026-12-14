"""Scenario-driven PIXEL peripherals. Never opens a port or accesses a device."""
from core import require
B,I,L,F=17,2,3,4
SPECIAL={
 3333:([L,B,I,B],[L,I]),3334:([L,B,B],[B]),3336:([],[I]),
 2055:([B,B]+[I]*10,[B]),2056:([B,B,I,I],[]),
 2176:([I]*6+[L,L],[I,L,F,B,B]),2186:([B]*16,[I,I,B]),
 2816:([B,I,B,I],[I]*4+[L]*3+[I]*3),2817:([],[I,B,B,I,I]),
 2819:([],[I]*4),2825:([],[I]*4),3335:([B,I],[I]),
 2832:([B,B],[]),3584:([B,B,B],[B]),2820:([I,I,I,L,I,L],[B,L])}
# Output positions which accept simulated readings, indexed from the first output.
DRIVEN={3336:(0,),2816:range(10),2817:(0,1,3),2819:range(4),2825:range(4),2820:(0,1)}
CODES=(45,*range(48,58),46,256,512,6144,6400)

def overrides(ops):
    return {f'{i}:{len(a)+k}':SPECIAL[c][1][k] for i,(c,a) in ops.items()
            for k in DRIVEN.get(c,())}

def number(s,i,a):
    code,n,x,y=a[1:5]
    active,text,result=s['edit'].get(i,(False,'',(0,0,0.0)))
    sync=False
    if code in (13,256):
        if active:
            try:
                v=float(text or '0')
                result=(int(v),int(v),v)
                sync=True
            except ValueError:result=(0,0,0.0)
        active=not active
        text=''
    elif active and code in (27,512):
        active=False
        text=''
    elif active and code in (8,127):text=text[:-1]
    elif active and code in CODES[:12] and len(text)<n:text+=chr(code)
    if active or (i in s['edit'] and s['edit'][i][0]):
        require(0<=x<20 and 0<=y<4 and 1<=n<=20-x,'INPUT number outside 20x4')
        line=s['lcd'][y]
        s['lcd'][y]=line[:x]+((text+'_')[:n] if active else '').ljust(n)+line[x+n:]
    s['edit'][i]=(active,text,result)
    return (*result,sync,not active)

def evaluate(s,i,c,a,old):
    d=s['device']
    def port(k):return f'{i}:{len(a)+k}'
    def get(k,default=0):return d.get(port(k),default)
    if c==3336:return (get(0),)
    if c==2817:return (get(0),get(1),s['first'],get(3,s['tick']),s['tick'])
    if c in (2819,2825):return tuple(get(k) for k in range(4))
    if c==2816:
        for k in range(10):
            if a[0 if k<4 else 2]:d[port(k)]=0
        return tuple(get(k) for k in range(10))
    if c==2820:
        errors=get(1)
        return (get(0,errors>=a[3] if a[3]>0 else False),errors)
    if c==3335:
        if a[0]:
            require(1<=a[1]<=10000,'Invalid SetTick interval')
            s['next_tick']=a[1]
        return (s['next_tick'],)
    if c==2832:
        s['readonly']=a[0]
        return ()
    if c==3584:
        if a[0] and not a[1] and not old:s['breaks'].append(str(i))
        return (a[0] and not a[1],)
    if c==2186:
        pressed=[v for v,on in zip(CODES,a) if on]
        require(len(pressed)<=1,'Multiple simultaneous ASCII keys')
        key=pressed[0] if pressed else 0
        return (key,key if key!=old else 0,bool(key and key!=old))
    if c==2176:return number(s,i,a)
    if c==2055:
        if a[0]:
            require(1<=a[2]<=8 and all(0<=v<=31 for v in a[4:]),'Invalid 5x8 symbol')
            s['symbols'][str(a[2])]=a[4:]
        return (a[0],)
    if c==2056:
        if a[0]:
            point=tuple(a[2:])
            require(all(0<=v<1024 for v in point),'Pixel outside virtual canvas')
            if a[1]:s['pixels'].add(point)
            else:s['pixels'].discard(point)
            require(len(s['pixels'])<=4096,'Virtual pixel budget exceeded')
        return ()
    raise ValueError(f'Unknown peripheral {c}')
