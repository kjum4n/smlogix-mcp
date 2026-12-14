"""Top-level SMLogix graph, including named links and nested macro instances."""
import re,collections,struct,html,json
from core import U,H,read,graph,digest,require
from library import local
from pathlib import Path

def rootgraph(b,*,first_sheet=False):
    version=U(b,32)
    if version not in (210,225) or b[19:20]!=b'P':return graph(b)
    count,total=U(b,40),U(b,44)
    require(count<=100000 and total<=400000,'Unsupported header counts')
    if not count:return [],[]
    delta=4 if version==225 else 0
    pattern=rb'\x01[\x01\x09]\x00{3}.{16}'+(rb'\x00{4}' if delta else b'')+rb'..\x00{2}...\x00'
    seq=[]
    for m in re.finditer(pattern,b,re.S):
        i=m.start()+29+delta
        j=i+H(b,i-2)*2
        if j+36>len(b) or U(b,j)!=1:continue
        idx=U(b,i-8)
        if idx==0:seq=[]
        if idx!=len(seq):continue
        seq.append(dict(offset=i,index=idx,code=H(b,i-4),name=b[i:j].decode('utf-16le','replace'),x=U(b,j+4),y=U(b,j+8),pins=[]))
        if len(seq)==count:
            result=seq[:]
            if first_sheet:break
    require('result' in locals(),'Cannot isolate main sheet. Use read_fbd for raw candidates')
    wires=[]
    if total:
        for m in re.compile(rb'(?=\x09\0\0\0.......)',re.S).finditer(b,result[-1]['offset']):
            a=m.start()+12
            if a+40>len(b) or U(b,a-4)!=len(wires):continue
            if U(b,a-16) not in (0,1):continue
            # A trailing 9 and a zero route delta can mimic record index 9.
            if wires and not wires[-1]['kind']:
                prev=wires[-1]['offset']
                boundary=prev+44+4*U(b,prev+36)
                if boundary<=len(b) and U(b,boundary-4)==9 and a-16<boundary:continue
            if not wires and total>1 and b.find(b'\x09\0\0\0',a+32,a+4096)<0:continue
            if len(set(b[a:a+16]))<6 or len(set(b[a+16:a+32]))<6:continue
            wires.append(dict(offset=a,source=b[a:a+16].hex(),target=b[a+16:a+32].hex(),kind=U(b,a-16)))
            if len(wires)==total:break
        require(len(wires)==total,'Wire table not fully recognized')
    end=wires[0]['offset']-16 if wires else len(b)
    pins={};external=dict(offset=0,index=-1,name='[external pins]',code=-1,pins=[])
    blocks=[external]+result
    wanted={w[k] for w in wires for k in ('source','target')}
    rx=re.compile(rb'[\x24\x26]\x00{3}.{16}[\x08\x09]\x00{3}.{24}\x25\x00{3}',re.S)
    for k,block in enumerate(blocks):
        first=block['offset'] or max(0,result[0]['offset']-2000000)
        stop=blocks[k+1]['offset']-91-delta if k+1<len(blocks) else end
        for m in rx.finditer(b,first,stop):
            j=m.start()
            if j+54>stop:continue
            for n in range(min(255,(j-first-26)//2)+1):
                a=j-2*n
                if H(b,a-2)!=n or U(b,a-10)>1 or U(b,a-6)>65535:continue
                uid=b[a-26:a-10].hex()
                if not k and uid not in wanted:continue
                label=b[a:j].decode('utf-16le','replace')
                if not label.isprintable():continue
                pin=dict(id=uid,label=label,direction='in' if b[j]==36 else 'out',type_code=H(b,j+52),offset=j)
                block['pins'].append(pin);pins[uid]=(block['offset'],pin)
                break
    if not external['pins']:blocks.pop(0)
    elif version==225 and b[599:621]==bytes.fromhex('03000600020001000400140020000200000000000000'):
        from pixel import channels
        try:names={c['id']:c['channel'] for c in channels(b)}
        except (ValueError,struct.error):names={}
        for item in external['pins']:
            if item['id'] in names:item['label']=names[item['id']]
    for w in wires:
        for side in ('source','target'):
            w[side+'_block']=pins.get(w[side],(None,None))[0]
    return blocks,wires

def load(path):
    p,b=read(local(path));require(p.suffix.lower() in ('.msl','.psl'),'Expected MSL or PSL')
    bs,ws=rootgraph(b)
    return p,b,bs,ws

def summary(b,bs,ws):
    return dict(sha256=digest(b),format_code=U(b,32),blocks=sum(bool(v['offset']) for v in bs),links=len(ws),
                unresolved=sum(w.get('source_block') is None or w.get('target_block') is None for w in ws),
                scope='main sheet' if b[19:20]==b'P' and U(b,32) in (210,225) else 'raw candidates, legacy links may be unavailable')

def matches(v,query):
    return query.casefold() in ' '.join([v['name']]+[p['label'] for p in v['pins']]).casefold()

def context(bs,ws):
    owners={p['id']:(v,p) for v in bs for p in v['pins']}
    def label(uid):
        if uid not in owners:return '?'+uid
        v,p=owners[uid]
        return str(v['index'])+' '+v['name']+'.'+p['label']
    return owners,label

def trace(path,block,direction,depth,limit):
    _,b,bs,ws=load(path)
    require(direction in ['up','down','both'] and 1<=depth<=30 and 1<=limit<=500,'Bad trace bounds')
    require(any(v['offset']==block for v in bs),'Unknown block offset')
    _,label=context(bs,ws);seen={block};front={block};edges={}
    for step in range(depth):
        new=set()
        for w in ws:
            a,z=w['source_block'],w['target_block']
            if (a in front and direction!='up') or (z in front and direction!='down'):
                edges[w['offset']]=dict(hop=step+1,output=label(w['source']),input=label(w['target']),**w)
                new.update([a,z])
                if len(edges)>=limit:break
        front=new-seen-{None,0};seen.update(front)
        if not front or len(edges)>=limit:break
    return dict(**summary(b,bs,ws),routes=list(edges.values()),limit_reached=len(edges)>=limit)

def check(b,bs,ws):
    owners,label=context(bs,ws);used=set();issues=[]
    for w in ws:
        a,z=w['source'],w['target']
        if a not in owners or z not in owners:issues.append(['unknown endpoint',w['offset']]);continue
        x,y=owners[a][1],owners[z][1]
        if x['direction']!='out' or y['direction']!='in':issues.append(['direction',label(a),label(z)])
        if x['type_code']!=y['type_code']:issues.append(['type codes differ',label(a),label(z)])
        if z in used:issues.append(['multiple sources',label(z)])
        used.add(z)
    if len(owners)!=sum(len(v['pins']) for v in bs):issues.append(['duplicate pin IDs'])
    return dict(**summary(b,bs,ws),warnings=len(issues),examples=issues[:60],validation='Structural only. No compiler or PLC.')

def batch(path,sha256,operations,new_name=None,*,destination=None):
    from core import shift,put,save,check_link
    import uuid
    creating=destination is not None
    if creating:
        p=local(destination)
        require(p.suffix.lower()=='.psl' and p.parent.is_dir() and not p.exists(),'Expected new absolute PSL path')
        b=Path(__file__).with_name('pixel12.blank').read_bytes()
        sha256='2bf3d905e766978c7e2ec1754d480a40c13349986b104710fafa119ed2da2036'
        bs,ws=[],[]
        new_name=p.stem
        require(len(operations)<=4000 and all(o['op'] in ('insert','connect','io') for o in operations),'Only insert/connect/io supported')
        if not operations:
            require(digest(b)==sha256,'Unknown PIXEL template')
            return save(p,b,new_name)
        from vendor import profiles,catalog
        supported={(int(x['guid']),x['name']) for x in catalog(profiles()['block_pixel12'])['blocks'] if str(x['guid']).isdigit()}
    else:
        p,b,bs,ws=load(path)
    require(p.suffix.lower()=='.psl' and U(b,32) in (210,225) and digest(b)==sha256,'Expected current SHA256 and PSL 210/225')
    require(0<len(operations)<=(4000 if creating else 600) and (creating or ws) and not check(b,bs,ws)['warnings'],'Need a recognized graph with wires')
    require(all(not w['kind'] and U(b,w['offset']+32)==1 for w in ws),'Named wires are read-only')
    nodes=[v for v in bs if v['offset']]
    extra=4 if U(b,32)==225 else 0
    starts=[v['offset']-92-extra for v in nodes]+[3885 if creating else ws[0]['offset']-16]
    require(all(b[a]==0 and U(b,a+1)==9 and v['code']<0xf000 for a,v in zip(starts,nodes)),'Only flat standard blocks supported')
    head=bytearray(b[:starts[0]])
    records={v['offset']:bytearray(b[starts[k]:starts[k+1]]) for k,v in enumerate(nodes)}
    owners,_=context(bs,ws);pins={u:t[1] for u,t in owners.items()}
    wires=[]
    for k,w in enumerate(ws):
        a=w['offset'];end=a+44+4*U(b,a+36)
        require(U(b,end-4)==9 and (k+1==len(ws) or end==ws[k+1]['offset']-16),'Unsupported wire layout')
        wires.append(bytearray(b[a-16:end]))
    template=next((x for x in wires if len(x)==68),None)
    if creating:
        end=3885
        template=struct.pack('<4I32x5I',0,9,0,0,1,2,30,2,9)
    clones={};removed=set()
    if creating:
        import pixel
        ports={}
        for op in operations:
            if op['op']!='io':continue
            name=op['channel']
            require(name not in ports,'Duplicate channel')
            rec,pt=pixel.port(name,op['x'],op['y'])
            ports[name]=rec;clones[name]={'0':pt['id']};pins[pt['id']]=pt
        head[621:623]=struct.pack('<H',len(ports))+b''.join(ports.values())
    def pin(s):
        if ':' not in s:return s
        alias,uid=s.split(':',1)
        return clones[alias][uid]
    for op in operations:
        kind=op['op']
        if creating and kind=='io':continue
        if creating and kind=='insert':
            require(type(op['x'])==type(op['y'])==int,'Use integer coordinates')
            if 'text' in op:require(op['code']==2057,'Text requires SCREEN (str)')
            if 'format' in op:require(op['code'] in (2049,2051),'Numeric SCREEN required')
        if kind in ('move','clone','remove'):
            off=op['block'];require(off in records and isinstance(off,int),'Use original offset once per removal')
            v=next(x for x in nodes if x['offset']==off)
            if kind=='remove':
                removed.update(x['id'] for x in v['pins']);del records[off]
                wires=[x for x in wires if not {x[16:32].hex(),x[32:48].hex()}&removed]
                continue
            require(op['dx'] or op['dy'],'Use nonzero shift')
            start=off-92-extra
            rec=bytearray(records[off])
            shifted=bytearray(b[:64])+rec
            temp=dict(v,offset=off-start+64,pins=[dict(x,offset=x['offset']-start+64) for x in v['pins']])
            shift(shifted,shifted,temp,op);rec=shifted[64:]
            if kind=='move':records[off]=rec;continue
        if kind=='insert':
            import donors
            require(extra==4,'Insert only supports v225 PSL')
            special=creating and op['code'] in pixel.SPECIAL
            raw,v=pixel.special_record(op['code']) if special else donors.records()[op['code']]
            require(digest(raw)==op['record_hash'],'Refresh insertable_blocks')
            buf=bytearray(b[:64]+raw)
            shift(buf,buf,v,dict(dx=op['x']-v['x'],dy=op['y']-v['y']))
            rec=buf[64:]
            if creating:
                require((op['code'],v['name']) in supported,'Unknown PIXEL block')
                for key,value in op.get('values',{}).items():
                    k=int(key)
                    require(0<=k<len(v['pins']),'Invalid pin key')
                    if special:
                        require(k in pixel.SPECIAL[v['code']][2],'Reserved pin')
                        if v['code']==1816:require(k==0 and 1<=value<=300,'Seconds range 1..300')
                        if v['code']==1536 and k==1:require(1<=value<=32767,'Delay range')
                        if v['code']==2561 and k==14:require(value==0,'One EEPROM slot only')
                        if v['code'] in pixel.DISPLAYS:
                            if k==2:require(0<=value<20,'Column range 0..19')
                            if k==3:require(0<=value<4,'Row range 0..3')
                            if v['code']==2057 and k==1:require(value==0,'Single text entry')
                    pin_data=v['pins'][k]
                    require(pin_data['direction']=='in','Only input constants supported')
                    fmt={17:'?',2:'h',3:'i',4:'f'}[pin_data['type_code']]
                    if fmt=='?':require(type(value)==bool,'Boolean required')
                    elif fmt=='f':require(type(value) in (int,float) and abs(value)<3.4e38,'Finite real required')
                    else:require(type(value)==int and -2**(8*struct.calcsize(fmt)-1)<=value<2**(8*struct.calcsize(fmt)-1),'Integer out of range')
                    struct.pack_into('<'+fmt,rec,pin_data['offset']-64+54,value)
        if kind in ('clone','insert'):
            alias=op['alias'];require(re.fullmatch(r'[A-Za-z]\w{0,31}',alias) and alias not in clones,'Use unique clone alias')
            clones[alias]={}
            for uid in [rec[68:84].hex(),rec[-16:].hex()]+[x['id'] for x in v['pins']]:
                raw=bytes.fromhex(uid);require(len(set(raw))>6 and rec.count(raw)==1,'Unknown UUID layout')
                fresh=uuid.uuid4().bytes_le;rec=rec.replace(raw,fresh)
                orig=next((x for x in v['pins'] if x['id']==uid),None)
                if orig:
                    clones[alias][uid]=fresh.hex();pins[fresh.hex()]=dict(orig,id=fresh.hex())
            if kind=='insert':
                clones[alias]={str(k):clones[alias][x['id']] for k,x in enumerate(v['pins'])}
            if kind=='insert' and special:
                clones[alias]={k:u for k,u in clones[alias].items() if int(k) in pixel.SPECIAL[v['code']][2]}
                if v['code'] in pixel.DISPLAYS:rec=pixel.screen(rec,v,op,len(records))
            records[alias]=rec
        elif kind in ('connect','disconnect','redirect'):
            t=pin(op['target']);found=[x for x in wires if x[32:48].hex()==t]
            require(len(found)==(0 if kind=='connect' else 1),'Input occupied or missing')
            if kind=='disconnect':wires.remove(found[0]);continue
            s=pin(op['source']);require(not {s,t}&removed,'Removed endpoint')
            if kind=='connect':
                require(template is not None,'No simple routing template')
                line=bytearray(template);wires.append(line)
            else:line=found[0]
            line[16:48]=check_link(pins,s,t)
        else:raise ValueError('Unknown operation')
    require((records or (creating and ports and not wires)) and (creating or wires) and sum(map(len,records.values()))+sum(map(len,wires))+len(head)+len(b)-end<=64*1024**2,'Keep at least one block and wire within 64 MiB')
    put(head,40,len(records));put(head,44,len(wires))
    for i,rec in enumerate(records.values()):put(rec,84+extra,i)
    for i,line in enumerate(wires):put(line,12,i)
    out=bytes(head)+b''.join(records.values())+b''.join(wires)+b[end:]
    nb,nw=rootgraph(out);result=check(out,nb,nw)
    require(not result['warnings'] and [(w['source'],w['target']) for w in nw]==[(x[16:32].hex(),x[32:48].hex()) for x in wires],'Graph verification failed')
    if creating:
        result['channels']=pixel.channels(out)
        require([c['channel'] for c in result['channels']]==list(ports),'Channel mismatch')
    result.pop('sha256')
    result.update(preview=new_name is None,aliases=clones if new_name else list(clones))
    if new_name is not None:result.update(save(p,out,new_name))
    return result

def semantic(before,after):
    def sig(path):
        _,b,bs,ws=load(path)
        owners,_=context(bs,ws)
        def pin(uid):
            if uid not in owners:return '?'+uid
            v,p=owners[uid]
            return v['name']+'.'+p['label']
        return (summary(b,bs,ws),collections.Counter((v['name'],v['code']) for v in bs if v['offset']),
            collections.Counter((pin(w['source']),pin(w['target'])) for w in ws),
            {(w['source'],w['target']) for w in ws})
    a,x,y,g=sig(before);z,u,v,h=sig(after)
    return dict(before=a,after=z,removed=list((x-u).elements())[:150],added=list((u-x).elements())[:150],
        disconnected=list((y-v).elements())[:150],connected=list((v-y).elements())[:150],
        removed_id_pairs=len(g-h),added_id_pairs=len(h-g),note='Names can repeat. ID changes may also arise after regeneration.')

def export(path,destination):
    p,b,bs,ws=load(path);dest=local(destination)
    require(dest.suffix.lower() in ('.json','.html'),'Use a fresh .html or .json filename')
    payload=dict(name=p.name,summary=check(b,bs,ws),blocks=bs,wires=ws)
    data=json.dumps(payload,ensure_ascii=False,separators=(',',':'))
    if dest.suffix.lower()=='.html':
        data=Path(__file__).with_name('explorer.html').read_text(encoding='utf8').replace('__PAYLOAD__',data.replace('<',r'\u003c'))
    raw=data.encode('utf8')
    with dest.open('xb') as f:f.write(raw)
    require(dest.read_bytes()==raw,'Export failed')
    return dict(path=str(dest),bytes=len(raw),summary=payload['summary'])
