"""Offline PIXEL12xx v225. Hardware exemplars exported by the native #DIN etc. converter."""
import json, re, struct, uuid
from functools import lru_cache
from pathlib import Path
from core import require, U, H, put, digest

CHANNELS=json.loads(Path(__file__).with_name('pixel12.json').read_text())
# code: local HVAC offset, length, externally accessible pin indices
SPECIAL={2304:(6607253,508,[0,1,2]),4096:(16264695,631,[0,1,2,3]),
         2305:(0,738,[0,2,3,4]),4097:(0,742,[0,2,3,4]),
         1536:(16165648,1094,[1,3,4,5,6,7]),1816:(5585006,422,[0,1]),
         2561:(16274068,2779,[5,7,11,14,18,20]),2185:(5982792,741,[3,4]),
         2057:(16320003,935,[0,1,2,3]),2049:(16320938,907,[0,1,2,3]),2051:(4812084,915,[0,1,2,3])}
DISPLAYS={2057,2049,2051}

@lru_cache(maxsize=1)
def pool(stamp):
    from vendor import runtime
    from sheet import rootgraph
    b=(runtime()/'data_b.csl').read_bytes()
    require(digest(b)=='2a2a2e3826292dd19e28be40bcb11cbb79cc844c378c0c329b08f2e06da45b18','Unsupported HVAC library revision')
    data={}
    for code,(a,n,keys) in SPECIAL.items():
        if not a:continue
        raw=b[a:a+n]
        h=bytearray(b[:64]+raw)
        put(h,40,1);put(h,44,0);put(h,152,0)
        v=rootgraph(h)[0][0]
        require(v['code']==code and len(v['pins'])>max(keys) and raw[-20:-16]==b'\x09\0\0\0','Invalid exemplar')
        data[code]=(raw,v)
    return data

@lru_cache(maxsize=1)
def clock_records():
    """Get v225 setters from the installed HVAC library on demand, never from user files."""
    from vendor import runtime,run_engine
    from sheet import rootgraph
    import tempfile
    exe=runtime()/'SMLogix.exe'
    lib=runtime()/'Lib'/'datetime_matrix.msl'
    require(digest(exe.read_bytes())=='4ee7db5fd143823f29e85e2a1f87f2d827fa81c760e17238bfe05448a82f2926','Revalidate HVAC engine')
    require(digest(lib.read_bytes())=='c1f560602225f59df9e18ac6d451026dba0e9c2be29c17f947409ebc1f51a527','Revalidate RTC library')
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        src,cmd,dst=d/'source.psl',d/'task.txt',d/'converted.psl'
        build_fbd(str(src),[dict(alias='gate',code=1,x=100000,y=100000)],[])
        cmd.write_bytes(('-c"AND""'+str(lib)+'"\r\n').encode('cp1251'))
        run_engine(exe,d,src,cmd,dst)
        buf=dst.read_bytes()
    result={}
    for code,name in [(4097,'SetDate'),(2305,'SetRealTime')]:
        tag=struct.pack('<HH',code,len(name))+name.encode('utf-16le')
        start=buf.index(tag)-92
        n=SPECIAL[code][1]
        raw=buf[start:start+n]
        require(raw[:5]==bytes([0,9,0,0,0]) and U(raw,n-20)==9,'Unexpected clock record')
        h=bytearray(buf[:64]+raw)
        put(h,40,1);put(h,44,0);put(h,152,0)
        v=rootgraph(h)[0][0]
        require(v['code']==code and [p['type_code'] for p in v['pins']]==[17,17,2,2,2],'Unexpected RTC pins')
        result[code]=raw,v
    return result

def special_record(code):
    return (clock_records() if code in (4097,2305) else records())[code]

def records():
    from vendor import runtime
    st=(runtime()/'data_b.csl').stat()
    return pool((st.st_size,st.st_mtime_ns))

def catalog():
    return dict(channels=list(CHANNELS),rtc_writers={2305:'SetRealTime',4097:'SetDate'},rtc_pins=[0,2,3,4],blocks=[dict(code=c,name=v['name'],record_hash=digest(r),
        pins=[dict(key=str(k),label=p['label'],direction=p['direction'],type_code=p['type_code'])
              for k,p in enumerate(v['pins']) if k in SPECIAL[c][2]]) for c,(r,v) in records().items()])

def port(name,x,y):
    require(name in CHANNELS,'Unknown channel')
    require(type(x)==type(y)==int,'Integer coordinates required')
    rec=bytearray.fromhex(CHANNELS[name])
    j=195+2*(len(name)-4)
    require(U(rec,j) in (36,38) and H(rec,j+52) in (2,17),'Channel layout')
    dx=x-U(rec,j-76);dy=y-U(rec,j-72)
    for a in (30,46,j-76,j-60,j+4,j+32):
        for k,d in enumerate((dx,dy,dx,dy)):
            i=a+4*k;z=U(rec,i)+d
            require(0<z<200000,'Channel coordinate range')
            put(rec,i,z)
    uid=uuid.uuid4().bytes_le
    rec[j-26:j-10]=uid
    return rec,dict(id=uid.hex(),direction='in' if rec[j]==36 else 'out',type_code=H(rec,j+52),label=name,offset=j)

def channels(b):
    require(len(b)>640 and U(b,32)==225 and b[599:621]==Path(__file__).with_name('pixel12.blank').read_bytes()[599:621],'Expected PIXEL12xx template')
    start=623;out=[]
    require(H(b,621)<=64,'Unsupported channel count')
    for _ in range(H(b,621)):
        kind=U(b,start+85);idx=H(b,start+67)
        if kind==6:
            # PIXEL12 maps LED0 and LED1 to discrete output indices 3 and 4.
            require(idx in (3,4),'Unknown PIXEL12 LED index')
            name='LED'+str(idx-3)
        else:
            require(kind<4,'Unknown hardware kind')
            name=('DIN','DOUT','AIN','AOUT')[kind]+str(idx)
        require(name in CHANNELS and b[start+91:start+91+len(name)*2]==name.encode('utf-16le'),'Unexpected channel label')
        j=start+195+2*(len(name)-4)
        require(U(b,j)==(36 if kind in (1,3,6) else 38) and H(b,j+52)==(17 if kind in (0,1,6) else 2),'Unexpected terminal')
        out.append(dict(channel=name,id=b[j-26:j-10].hex(),direction='in' if b[j]==36 else 'out',
                        type_code=H(b,j+52),x=U(b,j-76),y=U(b,j-72),offset=j))
        start+=len(CHANNELS[name])//2
    require(b[start+2:start+16]=='Pixel12'.encode('utf-16le'),'Missing PIXEL12 header')
    return out

def screen(rec,v,op,idx):
    c=v['code']
    require(c in DISPLAYS,'Expected screen block')
    p=v['pins'][4]['offset']-10+(4 if c==2057 else 0)
    text=op.get('text') if c==2057 else op.get('format','%d' if c==2049 else '%.1f')
    if c==2057:
        require(isinstance(text,str) and 1<=len(text)<=20 and text.isprintable() and all(ord(x)<65536 for x in text),'Use 1..20 printable characters')
    else:
        require(re.fullmatch(r'%[+ ]?0?[1-9]?' + (r'd' if c==2049 else r'(?:\.[0-6])?f'),text),'Invalid numeric format')
    try:text.encode('cp1251')
    except UnicodeEncodeError:raise ValueError('Use CP1251 display characters') from None
    val=json.dumps(dict(id=idx+1,ru=text),ensure_ascii=False,separators=(',',':')).encode('utf-16le')
    rec[p:p+2+2*H(rec,p)]=struct.pack('<H',len(val)//2)+val
    return rec

def inspect(path):
    from sheet import load,check
    _,b,bs,ws=load(path)
    return describe(b,bs,ws)

def describe(b,bs,ws):
    from sheet import check
    ports=channels(b);rows=[]
    for port in ports:
        port['connections']=sum(port['id'] in (w['source'],w['target']) for w in ws)
    for v in bs:
        c=v['code']
        if c not in SPECIAL:continue
        row=dict(index=v['index'],name=v['name'],values={})
        for k,p in enumerate(v['pins']):
            a=p['offset']+54
            if k in SPECIAL[c][2] and p['direction']=='in':
                row['values'][p['label']]=struct.unpack_from('<'+{17:'?',2:'h',4:'f'}[p['type_code']],b,a)[0]
            if c in DISPLAYS and k==4:
                a+=4 if c==2057 else 0
                row['text_or_format']=json.loads(b[a+2:a+2+H(b,a)*2].decode('utf-16le'))['ru']
        rows.append(row)
    return dict(graph=check(b,bs,ws),channels=ports,functions=rows)

def build_fbd(destination,blocks,links):
    """Compact recipe, expanded to existing checked batch operations."""
    from donors import records as ordinary
    from sheet import batch
    require(all(isinstance(item,dict) for item in blocks+links),'Expected objects')
    require(0<len(blocks)<=1400 and len(links)<=2400,'Invalid recipe size')
    ops=[];wires=[];timer_outputs={}
    def insert(name,code,x,y,values,**opts):
        raw,_=special_record(code) if code in SPECIAL else ordinary()[code]
        ops.append(dict(op='insert',alias=name,code=code,x=x,y=y,values=values,record_hash=digest(raw),**opts))
    def wire(source,target):
        wires.append(dict(op='connect',source=source,target=target))
    for item in blocks:
        x,y=item['x'],item['y']
        require(type(x)==type(y)==int,'Integer coordinates required')
        if 'channel' in item:
            require(set(item)=={'channel','x','y'},'Channel requires only channel,x,y')
            ops.append(dict(op='io',**item))
            continue
        name=item['alias']
        require(re.fullmatch(r'[A-Za-z]\w{0,23}',name) and name not in CHANNELS,'Invalid or reserved alias')
        if 'timer' in item:
            require(set(item)=={'timer','alias','x','y','source','seconds'},'Invalid timer fields')
            seconds=item['seconds']
            require(item['timer'] in ('TON','TOF') and type(seconds)==int and 1<=seconds<=300,'Use TON/TOF 1..300 s')
            source=item['source']
            if item['timer']=='TOF':
                insert(name+'_inv',4,x-175,y,{});wire(source,name+'_inv:0');source=name+'_inv:1'
            insert(name+'_edge',8,x,y,{'0':False})
            insert(name+'_tick',1816,x,y+160,{'0':seconds})
            insert(name+'_ctd',1473,x+210,y,{'0':False,'1':False,'2':False,'3':True,'4':0})
            insert(name+'_and',1,x+420,y,{'0':False,'1':False})
            wire(source,name+'_edge:0');wire(source,name+'_and:0')
            wire(name+'_edge:2',name+'_ctd:1');wire(name+'_tick:1',name+'_ctd:4')
            wire(name+'_ctd:7',name+'_and:1')
            result=name+'_and:2'
            if item['timer']=='TOF':
                insert(name+'_out',4,x+610,y,{});wire(result,name+'_out:0');result=name+'_out:1'
            require(name+':Q' not in timer_outputs,'Duplicate timer')
            timer_outputs[name+':Q']=result
            continue
        code=item['code']
        allowed={'alias','code','values','x','y'}
        if code in DISPLAYS:allowed.add('text' if code==2057 else 'format')
        require(set(item)<=allowed,'Unknown block option')
        vals=item.get('values',{})
        require(isinstance(vals,dict),'Expected values object')
        insert(name,code,x,y,vals,**{k:item[k] for k in ('text','format') if k in item})
    for link in links:wire(link['source'],link['target'])
    for w in wires:w['source']=timer_outputs.get(w['source'],w['source'])
    result=batch(None,None,ops+wires,destination=destination)
    result['timer_outputs']=timer_outputs
    return result
