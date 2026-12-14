"""Additional numeric, bitwise, routing, memory and calendar operations."""
import math,operator
from functools import reduce
from core import require
B,I,L,F=17,2,3,4
UNARY={640:math.acos,641:math.asin,646:math.cosh,647:math.exp,649:math.floor,
       653:math.log,654:math.log10,658:math.sinh,659:math.sqrt,660:math.tan,661:math.tanh}
DELAYS=(1536,1537,1538,1539)
ARRAYS=(3072,3073,3074)
MEM=(2560,2561,2562)
EDGES=(1283,1284,1285)
COUNTS=(1472,1473,1474,1475)
REGS=(1280,1281,1282,34048,34049,34050)
SCREENS=(2049,2050,2051,2057)
INTEGRALS=(1801,1804,1807)
DERIVATIVES=(1810,1812,1814)
DMUX=(33669,902,903,904)
BITOPS=(256,257,258,259,260,261,262,384,385,386,387,388,389,390)
CONV={1025:(B,L),1026:(B,F),1027:(I,B),1028:(I,L),1029:(I,F),1030:(L,B),1031:(L,I),
      1032:(L,F),1033:(F,B),1035:(F,L)}
def register(reg):
    for t in (B,I,L,F):reg(-100-t,[t],[t])
    for c in UNARY:reg(c,[F],[F])
    for c,(t,z) in CONV.items():reg(c,[t],[z])
    for c in (260,261,262,388,389,390):
        t=I if c<384 else L
        reg(c,[t,t],[t])
    for c in range(1408,1412):reg(c,[I,I],[I])
    for c,t in zip((1280,1281,1282),(B,I,L)):reg(c,[B,B,t],[t,t],2 if t==B else 1)
    for c,t in zip(EDGES,(B,I,L)):reg(c,[B,B,B,t],[t,t],2 if t==B else 1)
    for c,t in zip(DELAYS,(B,I,L,F)):reg(c,[I,I,I,t],[I,t])
    for c,t in zip(INTEGRALS,(I,L,F)):reg(c,[I,I,t],[t])
    for c,t in zip(DERIVATIVES,(I,L,F)):reg(c,[I,I,t,t],[t])
    for c,t in zip(DMUX,(B,I,L,F)):reg(c,[B,I,I,I]+([] if t==B else [t]),[t,t])
    for c,t in ((1037,I),(1038,L)):reg(c,[I,t,t],[B])
    for c,t in ((2560,B),(2562,L)):
        buf=I if t==B else t
        reg(c,[B,L,L,L,L,B,B,B,B,buf,buf,t,I,I,I,I,L,B],[B,I,t,8192+t],3)
    for c,t in zip(ARRAYS,(B,I,L)):
        reg(c,[B,B,B,B,I if t==B else t,I,t,I,I,I,I,L,B,B,B],[B,t,I,8192+t],2)
    reg(1286,[B,B,B,B,B,B,I,B,I],[I,B])
    reg(2050,[B,L,I,I,8],[L],0)
    reg(1474,[B]*4+[I],[I,B,B])
    reg(1475,[B]*4+[I],[I,B,B,B,B])
    reg(531,[L],[L])
    reg(2304,[],[I,I,I]);reg(4096,[B],[I,I,I]);reg(2306,[],[L,I])
    for c in (2305,4097):reg(c,[B,B,I,I,I],[])

def layout(c,pins,spec):
    types,n,k=spec[c]
    ni=sum(q['direction']=='in' for q in pins)
    no=len(pins)-ni
    if c==2817 and no==6 and pins[-1]['label']=='Version':return types+[L],0,6
    if c in EDGES+REGS and pins[-1]['type_code']==F and c in (1282,1285):
        types=[F if x==L else x for x in types]
    if c==34050 and pins[-1]['type_code']==L:
        types=[L if x==F else x for x in types]
    if c==3074 and len(pins)==19 and pins[6]['type_code']==F:
        types=types[:]
        for j in (4,6,16):types[j]=F
        types[18]=8192+F
    if c in MEM and len(pins)==17:
        t=pins[6]['type_code']
        require(t in {2560:(B,),2561:(I,),2562:(L,F)}[c],'Wrong EEPROM data type')
        buf=I if t==B else t
        return [B,B,B,B,buf,buf,t,I,I,I,I,L,B,B,t,I,8192+t],13,2
    if c==2562 and len(pins)>11 and pins[11]['type_code']==F:
        types=types[:]
        for j in (9,10,11,20):types[j]=F
        types[21]=8192+F
    if c in DELAYS and 2<=no<=257:return types[:5]+[types[-1]]*(no-1),4,no
    if c in DMUX+(1037,1038) and 1<=no<=256:
        require(c not in (1037,1038) or no<=(16 if c==1037 else 32),'Bit count out of range')
        return types[:n]+[types[-1]]*no,n,no
    if c in (896,897,898,899) and 3<=ni<=258:return [I,I]+[types[-1]]*(ni-1),ni,1
    if c in (1024,1025) and 1<=ni<=(16 if c==1024 else 32):return [B]*ni+[types[-1]],ni,1
    if c in (1,2,3,5,6,7)+tuple(range(518,530))+BITOPS and c not in (259,387) and 2<=ni<=256:
        return [types[0]]*(ni+1),ni,1
    return types,n,k

def signed(v,bits):
    mask=1<<(bits-1)
    return ((v+mask)%(2*mask))-mask

def calculate(c,args,nout,q,clock):
    if c==2304:return (clock.hour,clock.minute,clock.second)
    if c==2306:return (clock.toordinal()-1,clock.weekday())
    if c==4096:return (clock.day,clock.month,clock.year) if args[0] else (q or (0,0,0))
    x=args[0]
    if c<0:return (x,)
    if c in UNARY:return (UNARY[c](x),)
    if c==531:return (abs(x),)
    if c in (1024,1025):return (signed(sum(int(v)<<k for k,v in enumerate(args)),16 if c==1024 else 32),)
    if c in CONV:return ({I:int,L:int,B:bool,F:float}[CONV[c][1]](x),)
    if c in (1037,1038):return tuple(bool(args[1]&(1<<j)) for j in range(nout))
    if c in range(1408,1412):
        v=args[1]&65535
        require(x>=0,'Negative shift')
        r=x%16
        z=((v<<min(16,x)),v>>min(16,x),(v<<r)|(v>>(16-r)),(v>>r)|(v<<(16-r)))[c-1408]
        return (signed(z,16),)
    if c in DMUX:
        index=args[2]%nout
        return tuple((True if c==33669 else args[4]) if x and j==index else 0 for j in range(nout))
    if c in (896,897,898,899):
        return (args[2+args[1]] if 0<=args[1]<len(args)-2 else q,)
    if c in BITOPS or 1<=c<=7:
        op=c-1 if c<8 else c%128
        if op==3:return (not x if c<8 else ~x,)
        v=reduce((operator.and_,operator.or_,operator.xor)[op%4],args)
        if op>=4:v=not v if c<8 else ~v
        return (v,)
    if 518<=c<=529:
        op=(c-518)//3
        if op==3:
            for v in args[1:]:x=x/v if c==529 else math.trunc(x/v)
            return (x,)
        return (reduce((operator.add,operator.mul,operator.sub)[op],args),)
    raise ValueError('Unknown operation '+str(c))
