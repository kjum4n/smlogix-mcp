"""Read-only, deterministic FBD model. No native code from a project is executed."""
import graphlib, json, math, re, struct, uuid, threading, time
from pathlib import Path
from core import U,H,require,read,digest
from library import local
from sheet import rootgraph,check
import pixel,flow,peripherals
from datetime import datetime,timedelta
from collections import deque
from moreblocks import ARRAYS,signed,register,layout,calculate,REGS,EDGES,COUNTS,DELAYS,MEM,SCREENS,INTEGRALS,DERIVATIVES
from macroexpand import expand

SCOPE='Approximate offline FBD model, not Segnetics firmware. Registers commit at scan end, counters and EEPROM are idealized. No plant, network or hardware.'
KEYS={'OK':256,'ENTER':256,'ESC':512,'UP':6144,'DOWN':6400,'LEFT':45,'RIGHT':46}
FMT={17:'?',2:'h',3:'i',4:'f'}
B,I,L,F=17,2,3,4
# Pin types in file order, input count, number of observable outputs.
spec={}
def reg(c,ins,outs,visible=None):
    spec[c]=(ins+outs,len(ins),len(outs) if visible is None else visible)
for c in range(1,8):reg(c,[B]*(1 if c==4 else 2),[B])
for c in (8,9,10):reg(c,[B,B],[B,B])
for t,base in [(I,256),(L,384)]:
    for j in range(4):reg(base+j,[t]*(1 if j==3 else 2),[t])
for j,t in enumerate([I,L,F]):
    for base in (518,521,524,527):reg(base+j,[t,t],[t])
    reg(768+j,[t,t],[B]*6)
    reg(771+j,[t]*3,[B,t,B])
for j,t in enumerate([B,I,L,F]):reg(896+j,[I,I,t,t],[t])
for c,t in [(34048,B),(34049,I),(34050,F)]:reg(c,[B,B,t],[t,t],2 if t==B else 1)
reg(1287,[B,B],[B,B])
for c in COUNTS:reg(c,[B]*4+[I],[I,B,B])
for c,t,z in [(1024,B,I),(1029,I,F),(1034,F,I),(530,I,I),(648,F,F),(662,F,I),(1816,I,I),(642,F,F),(645,F,F),(657,F,F)]:reg(c,[t],[z])
reg(656,[F,F],[F])
reg(2185,[I,I],[L,I,B])
reg(2561,[B,L,L,L,L,B,B,B,B,I,I,I,I,I,I,I,L,B],[B,I,I,8194],3)
for c,t in [(2049,I),(2051,F),(2057,I)]:reg(c,[B,t,I,I,8200 if c==2057 else 8],[L],0)
reg(1536,[I,I,I,B],[I,B,B,B])

register(reg)
for code,(ins,outs) in peripherals.SPECIAL.items():reg(code,ins,outs)

def cast(t,v):
    if t==B:
        require(v in (0,1),'Boolean input expected')
        return bool(v)
    if t==F:
        require(type(v) in (int,float) and math.isfinite(v),'Invalid real')
        return struct.unpack('<f',struct.pack('<f',v))[0]
    bits={I:16,L:32}[t]
    require(type(v)==int and -(1<<(bits-1))<=v<(1<<(bits-1)),f'Integer overflow: {v}')
    return v

def text_value(b,p):
    i=p['offset']+54
    if p['type_code']==8200:
        require(U(b,i)==1,'Only single-entry SCREEN text supported')
        i+=4
    n=H(b,i)
    require(n<=512,'Oversize screen string')
    s=b[i+2:i+2+2*n].decode('utf-16le')
    if s.lstrip().startswith('{"'):
        obj=json.loads(s)
        require(isinstance(obj,dict) and isinstance(obj.get('ru'),str),'Unsupported screen localization')
        s=obj['ru']
    return s

def load_model(path,tick_ms=None):
    p,b=read(local(path))
    require(p.suffix.lower()=='.psl','Expected PSL')
    ver=U(b,32)
    report=dict(path=str(p),sha256=digest(b),format=ver,blocks=U(b,40),links=U(b,44),scope=SCOPE)
    try:
        require(ver in (210,225),'Unsupported PSL version')
        require(0<U(b,40)<=5000 and U(b,44)<=15000,'Empty or oversized graph')
        bs,ws=rootgraph(b)
        require(not check(b,bs,ws)['warnings'],'Unresolved, duplicated or incompatible connections')
        tick=U(b,56) if tick_ms is None else tick_ms
        require(type(tick)==int and 1<=tick<=10000,'Specify tick_ms in 1..10000')
        report['tick_ms']=tick
        if any(v['code']==65535 for v in bs):
            bs,ws,instances=expand(b,bs,ws)
            report.update(macro_count=len(instances),instances=instances[:100],expanded_blocks=sum(bool(v['offset']) for v in bs),expanded_links=len(ws))
        nodes={v['index']:v for v in bs if v['offset']}
        unsupported={};layouts={}
        for i,v in nodes.items():
            c=v['code']
            if c in spec:layouts[i]=layout(c,v['pins'],spec)
            if c not in spec or [q['type_code'] for q in v['pins']]!=layouts[i][0] or any(
                    q['direction']!=('in' if j<layouts[i][1] else 'out') for j,q in enumerate(v['pins'])):
                unsupported.setdefault((c,v['name']),[]).append(i)
        if unsupported:
            report['unsupported']=[dict(code=c,name=n,count=len(ids),indices=ids[:10]) for (c,n),ids in list(unsupported.items())[:50]]
            raise ValueError('Unsupported block types or pin layouts')
        require(all(w['kind'] in (0,1) for w in ws),'Unknown link kind')
        report['named_links']=sum(w['kind'] for w in ws)
        ports={}
        if ver==225 and b[599:621]==Path(pixel.__file__).with_name('pixel12.blank').read_bytes()[599:621]:
            ports={q['id']:q for q in pixel.channels(b)}
        for v in bs:
            if not v['offset']:
                for q in v['pins']:ports.setdefault(q['id'],dict(q,channel='ext_'+q['id']))
        inputs={};outputs={};labels={};watch={};owners={};signals={}
        for uid,q in ports.items():
            name=q['channel'];t=q['type_code']
            require(t in FMT and name not in inputs and name not in outputs,'Duplicate or unknown terminal')
            labels[uid]=name
            if q['direction']=='out':inputs[name]=t;signals[uid]=name
            else:outputs[name]=uid
        require(len(inputs)<=256 and len(outputs)<=256,'Too many external channels')
        for i,v in nodes.items():
            c=v['code'];_,start,n=layouts[i]
            for j,q in enumerate(v['pins'][start:start+n],start):
                if c in MEM and j==19:continue
                name=f'{i}:{j}';owners[name]=i;signals[q['id']]=name
                watch[name]=f"{v['name']}.{q['label']}"
        src={w['target']:signals[w['source']] for w in ws}
        out={name:src.get(uid) for name,uid in outputs.items()}
        deps={};ops={};editable={};screens={}
        for i,v in nodes.items():
            c=v['code'];a=[];deps[i]=set()
            for j,q in enumerate(v['pins'][:layouts[i][1]]):
                t=q['type_code'];u=q['id']
                if u in src:
                    value=src[u]
                    if value in owners and c not in REGS+EDGES+MEM+SCREENS+ARRAYS+(1286,1287,2305,4097) and not (c in COUNTS and j!=1) and not (c in DELAYS and j!=1):
                        deps[i].add(owners[value])
                elif t in FMT:
                    value=cast(t,struct.unpack_from('<'+FMT[t],b,q['offset']+54)[0])
                    if c not in MEM+DELAYS+(2185,8,9,10) and not (c in (896,897,898,899) and j==0):
                        if c not in ARRAYS or j in (0,2,5,6,8):editable[f'{i}:{j}']=(t,value,q['label'])
                else:
                    s=text_value(b,q)
                    if c!=2057:require(re.fullmatch(r'%[+ ]?0?[1-9]?'+(r'd' if c in (2049,2050) else r'(?:\.[0-6])?f'),s),'Unsafe or unsupported screen format')
                    screens[i]=s;value=None
                a.append(value)
            if c in ARRAYS:require(type(a[9])==int and 0<=a[9]<=32767,'Invalid array length')
            if c in MEM:
                short=len(a)==13
                wr,rd,data,offset,depth=(0,2,6,8,9) if short else (5,7,11,14,15)
                require(a[depth]==1 and a[offset]==0 and all(not isinstance(a[j],str) for j in set(range(len(a)))-{wr,rd,data}),'Only one-cell EEPROM supported')
                a=[a[wr],a[data]]
            if c==2057:require(a[1]==0,'Unsupported SCREEN selector')
            ops[i]=(c,a)
        order,regions=flow.schedule(nodes,ops,deps,owners)
        report.update(device_inputs=peripherals.overrides(ops),control_regions=len(regions),
                      virtual_blocks=[str(i) for i,(c,_) in ops.items() if c in peripherals.SPECIAL][:100])
        for i,(code,_) in ops.items():
            if code==2817 and layouts[i][2]==6:report['device_inputs'][f'{i}:5']=L
        report.update(supported=True,inputs=inputs,outputs=out,keyboard=KEYS if any(c==2185 for c,a in ops.values()) else {},watch_count=len(watch),constants=len(editable))
        return report,Model(report,ops,order,screens,watch,editable,nodes,layouts,regions)
    except (ValueError,KeyError,IndexError,TypeError,struct.error,OverflowError,RecursionError,UnicodeError) as e:
        report.update(supported=False,reason=str(e)[:450])
        return report,None

class Model:
    def __init__(self,report,ops,order,screens,watch,editable,nodes,layouts,regions=None):
        self.report,self.ops,self.order,self.screens=report,ops,order,screens
        self.watch,self.editable,self.nodes=watch,editable,nodes
        self.layouts=layouts
        self.regions=regions or {}
        self.tick=report['tick_ms']
        self.state=dict(inputs={k:cast(t,0) for k,t in report['inputs'].items()},constants={},ee={},arrays={})
        self.reset()

    def reset(self,first=True):
        self.state.update(device={},edit={},first=first,elapsed=0,tick=self.tick,next_tick=self.tick,
                          breaks=[],readonly=False,pixels=set(),symbols={})
        self.state.update(ram={},lcd=[' '*20]*4,values={},cycles=0,prev_key=0,clock=datetime(2000,1,1))

    def scan(self,key):
        state=self.state
        ram,ee=state['ram'],state['ee']
        vals=dict(state['inputs']);pending={}
        if self.regions:
            vals.update(state['values'])
            vals.update(state['inputs'])
            for k in self.watch:vals.setdefault(k,0)
        state['breaks']=[]
        i=None
        a=None
        const=state['constants']
        def arg(j):
            x=a[j]
            return vals[x] if isinstance(x,str) else const.get(f'{i}:{j}',x)
        def execute(order):
            nonlocal i,a
            next_ram={}
            for node in order:
                self.budget-=1
                require(self.budget>=0,'Expanded execution budget exceeded')
                i=node
                if i in self.regions:
                    end,is_if,body=self.regions[i]
                    a=self.ops[i][1]
                    n=(1 if is_if else arg(2)) if arg(1) else 0
                    require(0<=n<=10000,'For count must be 0..10000')
                    vals[f'{node}:4']=0
                    vals[f'{node}:5']=0
                    vals[f'{end}:3']=False
                    for k in range(n):
                        self.budget-=1
                        require(self.budget>=0,'Loop budget exceeded')
                        if k%256==0:require(time.monotonic()<self.deadline,'Loop timeout')
                        vals[f'{node}:5']=k
                        execute(body)
                        i=end
                        a=self.ops[i][1]
                        if not is_if and arg(2):break
                    continue
                c,a=self.ops[i];q=ram.get(i,0)
                types,first,count=self.layouts[i]
                if c in peripherals.SPECIAL:
                    z=peripherals.evaluate(state,i,c,[arg(j) for j in range(len(a))],q)
                    if c==2817 and count==6:z+= (state['device'].get(f'{i}:5',0),)
                    if c in (2186,3584):next_ram[i]=z[0]
                elif c in REGS+(1287,):z=(q,not q)
                elif c in EDGES:
                    v=ram.get(i,(False,0))[1];z=(v,not v)
                elif c in (2305,4097):continue
                elif c==1286:z=ram.get(i,(False,0,False))[1:]
                elif c in ARRAYS:
                    data=state['arrays'].get(i,{})
                    z=(bool(a[9] and state['cycles']),data.get(0,0) if a[9]==1 else ram.get(i,(False,False,0))[2])
                elif c in MEM:
                    value=ee.get(str(i),0)
                    z=(state['cycles']>0,value) if count==2 else (state['cycles']>0,0,value)
                elif c in self.screen_codes:continue
                elif c==2185:z=(state['prev_key'],key,bool(key))
                elif c in COUNTS:
                    z=(q,q==32767 and not arg(1),q==0 and not arg(1),ram.get((i,'up'),False),ram.get((i,'down'),False))
                elif c in DELAYS:
                    history=ram.get(i,());n=arg(1)
                    require(1<=n<=10000,'Delay outside 1..10000')
                    z=(count-1,)+tuple(history[-k*n] if len(history)>=k*n else 0 for k in range(1,count))
                elif c in INTEGRALS+DERIVATIVES:
                    period=arg(0);value=arg(2)
                    require(period>0,'Invalid sampling interval')
                    age,last,res=ram.get(i,(0,0,0))
                    if age+1>=period:
                        res=res+value if c in INTEGRALS else value-last
                        age,last=-1,value
                    next_ram[i]=(age+1,last,res);z=(res,)
                else:
                    x=arg(0) if a else None;y=arg(1) if len(a)>1 else None
                    if c in (8,9,10):z=(x and not q,not x and bool(q))
                    elif c in (768,769,770):z=(x<y,x<=y,x==y,x!=y,x>=y,x>y)
                    elif c in (771,772,773):
                        lo=arg(2);require(lo<=x,'Reversed bounds')
                        z=(y>x,min(x,max(y,lo)),y<lo)
                    elif c==1816:z=(math.ceil(x*1000/state['tick']),)
                    elif c==656:z=(math.pow(x,y),)
                    elif c in (1034,530,648,662,642,645,657):
                        z=({1034:math.trunc,530:abs,648:abs,662:round,642:math.atan,645:math.cos,657:math.sin}[c](x),)
                    else:z=calculate(c,[arg(j) for j in range(len(a))],count,q,state['clock'])
                    if 896<=c<=899:next_ram[i]=z[0]
                    if c==4096:next_ram[i]=z
                for j,value in enumerate(z[:count],first):
                    vals[f'{i}:{j}']=cast(types[j],value)
            for i in order:
                c,a=self.ops[i]
                q=ram.get(i,0)
                if c in (8,9,10):next_ram[i]=arg(0)
                elif c==1287:next_ram[i]=False if arg(1) else bool(arg(0) or q)
                elif c in EDGES:
                    prev,value=ram.get(i,(False,0))
                    next_ram[i]=(arg(0),0 if arg(2) else arg(3) if arg(0) and not prev else value)
                elif c in (2305,4097):
                    next_ram[i]=arg(0)
                    if arg(0) and not q:
                        fields=('hour','minute','second') if c==2305 else ('day','month','year')
                        state['clock']=state['clock'].replace(**{k:arg(j) for j,k in enumerate(fields,2)})
                elif c in REGS:next_ram[i]=0 if arg(1) else arg(2) if arg(0) else q
                elif c in COUNTS:
                    next_ram[i]=0 if arg(0) else arg(4) if arg(1) else min(32767,max(0,q+int(arg(2))-int(arg(3))))
                    if c==1475:
                        next_ram[i,'up']=bool(q==32767 and arg(2) and not arg(3) and not arg(0) and not arg(1))
                        next_ram[i,'down']=bool(q==0 and arg(3) and not arg(2) and not arg(0) and not arg(1))
                elif c in DELAYS:
                    history=ram.get(i)
                    if history is None:
                        interval=10000 if isinstance(a[1],str) else arg(1)
                        history=deque(maxlen=(self.layouts[i][2]-1)*interval)
                    history.append(arg(3))
                    next_ram[i]=history
                elif c==1286:
                    prev,word,bit=ram.get(i,(False,0,False))
                    if arg(2):
                        if arg(3):word,bit=0,False
                        elif arg(4):word,bit=arg(8),False
                        elif arg(0) and not prev:
                            require(0<=arg(6)<=16,'Shift outside 0..16')
                            for _ in range(arg(6)):
                                u=word&65535
                                if arg(5):bit,word=bool(u&1),signed((u>>1)|(arg(7)<<15),16)
                                else:bit,word=bool(u&32768),signed((u<<1)|arg(7),16)
                    next_ram[i]=(arg(0),word,bit)
                elif c in ARRAYS and a[9]:
                    data=state['arrays'].setdefault(i,{})
                    wr,rd,value=ram.get(i,(False,False,0))
                    if arg(0) and not wr:
                        require(0<=arg(5)<a[9],'Array write outside bounds')
                        data[arg(5)]=arg(6)
                    if arg(2) and not rd:
                        require(0<=arg(8)<a[9],'Array read outside bounds')
                        value=data.get(arg(8),0)
                    next_ram[i]=(arg(0),arg(2),value)
                elif c in MEM:
                    next_ram[i]=arg(0)
                    if arg(0) and not q:pending[str(i)]=arg(1)
                elif c in self.screen_codes and arg(0):
                    x,y=arg(2),arg(3)
                    require(0<=x<20 and 0<=y<4,'Screen outside 20x4')
                    text=self.screens[i] if c==2057 else self.screens[i]%arg(1)
                    line=state['lcd'][y]
                    state['lcd'][y]=(line[:x]+text+line[x+len(text):])[:20]
            ram.update(next_ram)
        try:
            execute(self.order)
            state['clock']+=timedelta(milliseconds=state['tick'])
            state['elapsed']+=state['tick']
            state['tick']=state['next_tick']
            state['first']=False
            ee.update(pending)
            state.update(values=vals,ram=ram,prev_key=key,cycles=state['cycles']+1)
        except (ValueError,ArithmeticError,KeyError,TypeError,struct.error) as e:
            raise ValueError(f"Scan {state['cycles']+1}, block {i} {self.nodes[i]['name']}: {e}") from e

    screen_codes=SCREENS

    def snapshot(self,watch):
        s=self.state;values=s['values']
        return dict(rtc=s['clock'].isoformat(),cycles=s['cycles'],ms=s['elapsed'],tick_ms=s['tick'],
            breakpoints=list(s['breaks']),sysmenu_readonly=s['readonly'],symbols=dict(s['symbols']),
            pixels=sorted(s['pixels'])[:128],pixel_count=len(s['pixels']),inputs=dict(s['inputs']),
            outputs={k:values.get(v) for k,v in self.report['outputs'].items()},
            lcd=list(s['lcd']),eeprom=dict(s['ee']),watch={k:values.get(k) for k in watch},
            constants=dict(s['constants']))

    def run(self,steps,watch):
        import copy
        require(len(watch)<=64 and all(k in self.watch for k in watch),'Use listed watch IDs, max 64')
        require(1<=len(steps)<=100,'Use 1..100 steps')
        require(all(isinstance(row,dict) and type(row.get('cycles',1))==int and row.get('cycles',1)>0 for row in steps),'Expected step objects with positive cycles')
        total=sum(row.get('cycles',1) for row in steps)
        require(total<=100000 and total*len(self.ops)<=2000000,'Scenario too long, split into smaller runs')
        self.budget=2000000
        before=self.state
        self.state=copy.deepcopy(before)
        results=[];failures=[];deadline=self.deadline=time.monotonic()+20
        try:
            for num,row in enumerate(steps):
                require(set(row)<={'inputs','constants','cycles','key','reset','expect','rtc','device'},'Unknown step field')
                reset=row.get('reset')
                require(reset in (None,'power','cold'),'Unknown reset')
                if reset:
                    if reset=='cold':
                        self.state['ee'].clear()
                        self.state['arrays'].clear()
                    self.reset(first=reset=='cold')
                if 'rtc' in row:
                    stamp=datetime.fromisoformat(row['rtc'])
                    require(stamp.tzinfo is None,'Use a local ISO datetime without timezone')
                    self.state['clock']=stamp
                for name,types in [('device',self.report.get('device_inputs',{})),('inputs',self.report['inputs']),('constants',self.editable)]:
                    changes=row.get(name,{})
                    require(isinstance(changes,dict),'Expected object')
                    for k,v in changes.items():
                        require(k in types,f'Unknown {name}: {k}')
                        self.state[name][k]=cast(types[k] if name!='constants' else types[k][0],v)
                key=row.get('key',0)
                if isinstance(key,str):key=KEYS[key.upper()]
                require(type(key)==int and -32768<=key<=32767 and (not key or self.report['keyboard']),'Invalid key or missing keyboard')
                n=row.get('cycles',1)
                require(type(n)==int and n>0,'Positive cycle count required')
                for j in range(n):
                    if j%16==0:require(time.monotonic()<deadline,'Simulation time budget exceeded')
                    self.scan(key if j==0 else 0)
                    if self.state['breaks']:break
                snap=self.snapshot(watch)
                expect=row.get('expect',{})
                require(isinstance(expect,dict),'Expected assertion object')
                fields={**snap['outputs'],**snap['watch'],**{'lcd'+str(k):v for k,v in enumerate(snap['lcd'])}}
                for k,v in expect.items():
                    require(k in fields and fields[k] is not None,'Unknown or unconnected assertion: '+k)
                    actual=fields[k]
                    if isinstance(v,list):
                        require(len(v)==2 and all(type(x) in (float,int) for x in v),'Expected inclusive range')
                        ok=v[0]<=actual<=v[1]
                    elif isinstance(v,str) and k.startswith('lcd'):ok=v in actual
                    else:ok=actual==v
                    if not ok:failures.append(dict(step=num,field=k,expected=v,actual=actual))
                results.append(snap)
                if snap['breakpoints']:break
        except Exception:
            self.state=before
            raise
        count=sum(len(s.get('expect',{})) for s in steps[:len(results)])
        return dict(scope=SCOPE,sha256=self.report['sha256'],steps=results,assertions=count,
                    interrupted=bool(self.state['breaks']),passed=False if failures else (True if count and len(results)==len(steps) and not self.state['breaks'] else None),failures=failures)

sessions={}
lock=threading.RLock()
def session(sid):
    require(sid in sessions,'Unknown session. Open the PSL again.')
    return sessions[sid]

def open_project(path,tick_ms):
    r,m=load_model(path,tick_ms)
    if not m:return r
    with lock:
        require(len(sessions)<8,'Close an unused session first (8 max)')
        sid=uuid.uuid4().hex
        sessions[sid]=m
        return dict(r,session=sid)

def signals(sid,query,offset,limit):
    with lock:
        m=session(sid)
        require(offset>=0 and 1<=limit<=250,'Check pagination')
        rows=[]
        for i,v in m.nodes.items():
            for j,p in enumerate(v['pins']):
                key=f'{i}:{j}'
                if key not in m.watch and key not in m.editable:continue
                if query.casefold() not in (key+' '+v['name']+' '+p['label']).casefold():continue
                row=dict(id=key,block=v['name'],offset=v['offset'],pin=p['label'],type_code=p['type_code'])
                if key in m.watch:
                    row.update(device_input=key in m.report['device_inputs'],kind='watch',value=m.state['values'].get(key))
                else:row.update(kind='constant',value=m.state['constants'].get(key,m.editable[key][1]))
                rows.append(row)
        return dict(total=len(rows),items=rows[offset:offset+limit])

def run_session(sid,steps,watch):
    with lock:
        m=session(sid)
        require(digest(read(local(m.report['path']))[1])==m.report['sha256'],'PSL changed. Reopen before continuing.')
        return m.run(steps,watch)

def close(sid):
    with lock:
        session(sid)
        del sessions[sid]
        return dict(closed=True)
