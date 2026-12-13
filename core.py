from pathlib import Path
import re,struct,hashlib,os,uuid,collections,configparser
U=lambda b,i:struct.unpack_from("<I",b,i)[0]
H=lambda b,i:struct.unpack_from("<H",b,i)[0]
def put(b,i,x): struct.pack_into("<I",b,i,x)
def require(ok,msg):
    if not ok: raise ValueError(msg)

def read(path):
    p=Path(path)
    require(p.is_absolute() and p.drive.endswith(":") and ":" not in str(p)[2:], "Absolute local path required")
    p=p.resolve(strict=True)
    require(p.is_file() and p.suffix.lower() in (".psl",".msl",".map") and p.stat().st_size<=64*1024**2,"Expected PSL, MSL or MAP up to 64 MiB")
    b=p.read_bytes()
    if p.suffix.lower()!=".map":
        require(len(b)>=64 and b[:32]==b"@S M   L o g i x   "+(b"F B D p r o g" if p.suffix.lower()==".msl" else b"P r o j e c t"),"Unknown SMLogix header")
    return p,b

def digest(b):return hashlib.sha256(b).hexdigest()

def save(p,b,name):
    require(re.fullmatch(r"[\w -]{1,100}",name) and not os.path.isreserved(name),"Use a fresh base name without extension")
    dest=p.with_name(name+p.suffix)
    with dest.open("xb") as f:f.write(b)
    require(dest.read_bytes()==b,"Verification failed")
    return {"path":str(dest),"sha256":digest(b),"validation":"Binary readback only. Verify in SMLogix before use."}

def legacy_blocks(b):
    """Only CP1251 label and bounding box candidates, no legacy wire decoding."""
    rows=[]
    for m in re.finditer(rb'\x01\0\0\0\x01\0\0\0.{42}\x01(?:\x01|\x09)\0\0\0',b,re.S):
        i=m.start()+63
        if i+2>=len(b):continue
        n=H(b,i-2);j=i+n
        if not 0<n<=255 or j+36>len(b) or U(b,j)!=1:continue
        s=b[i:j].decode('cp1251','replace')
        if s.isprintable():
            rows.append(dict(offset=i,index=U(b,i-8),code=H(b,i-4),name=s,x=U(b,j+4),y=U(b,j+8),pins=[]))
    return rows,[]


def graph(b):
    if U(b,32)<200:return legacy_blocks(b)
    blocks=[]; pins={}; wires=[]
    for m in re.finditer(rb"\x09\x00\x00\x00....\x00{4}\x01\x00{3}\x01\x00{3}\xff{4}",b,re.S):
        i=m.start()+91+(4 if U(b,32)==225 else 0)
        if i>=len(b):continue
        j=i+H(b,i-2)*2
        if j+80>len(b) or U(b,j)!=1 or j-i>1024:continue
        name=b[i:j].decode("utf-16le","replace")
        if not name.isprintable():continue
        blocks.append(dict(offset=i,index=U(b,i-8),code=H(b,i-4),name=name,x=U(b,j+4),y=U(b,j+8),pins=[]))
    if blocks and b[19:20]==b"P":
        blocks.insert(0,dict(offset=0,index=-1,code=-1,name="[external pins]",pins=[]))
    for k,block in enumerate(blocks):
        i=block["offset"]; end=blocks[k+1]["offset"]-(95 if U(b,32)==225 else 91) if k+1<len(blocks) else len(b)
        for m in re.compile(rb"[\x24\x26]\x00{3}.{16}\x09\x00{3}.{4}\xff{4}.{16}\x25\x00{3}",re.S).finditer(b,i,end):
            j=m.start()
            if j+56>end:continue
            # Length-prefixed UTF-16 label follows the pin GUID and two fields.
            for n in range(min(128,(j-i-26)//2)+1):
                a=j-2*n
                if H(b,a-2)!=n or U(b,a-10)>1 or U(b,a-6)>65535:continue
                label=b[a:j].decode("utf-16le","replace")
                if not label.isprintable():continue
                uid=b[a-26:a-10]
                pin=dict(id=uid.hex(),label=label,direction="in" if b[j]==36 else "out",type_code=H(b,j+52),offset=j)
                block["pins"].append(pin)
                pins[uid]=(block,pin) if uid not in pins else None
                break
    if blocks and not blocks[0]["pins"] and not blocks[0]["offset"]:blocks.pop(0)
    for m in re.finditer(rb"\x01\0\0\0[\x00-\x40]\0\0\0",b):
        a=m.start()-32
        if a<0:continue
        src=pins.get(b[a:a+16]);dst=pins.get(b[a+16:a+32])
        if src and dst and src[1]["direction"]=="out" and dst[1]["direction"]=="in":
            wires.append(dict(offset=a,source=src[1]["id"],target=dst[1]["id"],source_block=src[0]["offset"],target_block=dst[0]["offset"]))
    return blocks,wires


def endpoints(bs):
    flat=[p for v in bs for p in v["pins"]]
    d={p["id"]:p for p in flat}
    require(len(d)==len(flat),"Ambiguous pin IDs")
    return d

def check_link(d,s,t):
    require(s in d and t in d and d[s]["direction"]=="out" and d[t]["direction"]=="in","Expected source output and target input")
    require(d[s]["type_code"]==d[t]["type_code"],"Different pin types")
    return bytes.fromhex(s+t)

def edit(p,b,name,changes):
    bs,ws=graph(b);d=endpoints(bs);out=bytearray(b)
    if p.suffix.lower()==".psl":
        require(len([v for v in bs if v["offset"]])==U(b,40) and len(ws)==U(b,44),"Incomplete or nested graph is read-only")
    require(0<len(changes)<=1000,"Supply 1..1000 operations")
    expected={w['target']:w['source'] for w in ws}
    for c in changes:
        if set(c)=={"target","source"}:
            s,t=c["source"],c["target"]
            a,=[w["offset"] for w in ws if w["target"]==t]
            out[a:a+32]=check_link(d,s,t);expected[t]=s
        elif set(c)=={"block","dx","dy"}:
            v,=[v for v in bs if v["offset"]==c["block"] and v["offset"]]
            shift(out,b,v,c)
        else:raise ValueError("Expected {target,source} or {block,dx,dy}")
    nb,nw=graph(bytes(out))
    require(len(nb)==len(bs) and len(nw)==len(ws) and endpoints(nb)==d and {w["target"]:w["source"] for w in nw}==expected,"Graph mismatch")
    return save(p,out,name)

def create(p,b,name,keep,links):
    bs,ws=graph(b)
    require(p.suffix.lower()==".msl" and U(b,32)==210 and bs and ws and len(bs)==U(b,36) and len(ws)==U(b,40),"Need a fully recognized v210 MSL template with wires")
    start=bs[0]["offset"]-92;end=ws[0]["offset"]-16
    require(start==512+70*(U(b,84)+U(b,88)) and ws[-1]["offset"]+52==len(b),"Unsupported macro layout")
    require([v["index"] for v in bs]==list(range(len(bs))) and all(w["offset"]==end+16+68*k for k,w in enumerate(ws)),"Nonstandard record order")
    head=bytearray(b[:start]);body=bytearray();chosen=[];remap={}
    for k,v in enumerate(bs):
        i=v["offset"]-92
        if v["code"]!=65520 and v["offset"] not in keep:continue
        require(b[i] in (0,2),"Unsupported block")
        remap[k]=len(chosen);chosen.append(v)
        record=bytearray(b[i:bs[k+1]["offset"]-92 if k+1<len(bs) else end])
        put(record,84,remap[k]);body.extend(record)
    require(set(keep)<={v["offset"] for v in chosen} and links and len(links)<=len(ws),"Unknown block or too many wires")
    for a in range(578,start,70):
        v=bs[U(b,a)]
        require(v["code"]==65520,"Unsupported interface")
        put(head,a,remap[v["index"]])
    require(0<len(name.encode("utf-16le"))<=62,"Macro name too long")
    head[174:238]=name.encode("utf-16le").ljust(64,b"\0")
    put(head,36,len(chosen));put(head,40,len(links))
    d=endpoints(chosen);seen=set()
    for k,link in enumerate(links):
        s,t=link["source"],link["target"]
        require(t not in seen,"Duplicate target");seen.add(t)
        a=ws[k]["offset"]
        body.extend(b[a-16:a]+check_link(d,s,t)+b[a+32:a+52])
    out=bytes(head+body);nb,nw=graph(out)
    require([v["name"] for v in nb]==[v["name"] for v in chosen] and [(w["source"],w["target"]) for w in nw]==[(w["source"],w["target"]) for w in links],"Graph mismatch")
    return save(p,out,name)

def shift(out,b,v,c):
    i=v["offset"];j=i+2*H(b,i-2)
    extra=4 if U(b,32)==225 else 0
    for start in [i-61-extra,i-45-extra,j+4,j+20]+[pin["offset"]+delta for pin in v["pins"] for delta in (4,32)]:
        for pos,delta in enumerate([c["dx"],c["dy"]]*2):
            a=start+4*pos;val=U(out,a)+delta
            require(0<val<200000,"Coordinate outside supported range")
            put(out,a,val)

def extend_project(p,b,name,clone,dx,dy,links):
    bs,ws=graph(b);blocks=[v for v in bs if v["offset"]]
    require(p.suffix.lower()==".psl" and U(b,32) in (210,225) and blocks and ws,"Expected v210/v225 PSL with blocks and wires")
    require(len(blocks)==U(b,40) and len(ws)==U(b,44) and [v["index"] for v in blocks]==list(range(len(blocks))),"Incomplete project graph")
    require(all(U(b,w["offset"]-4)==i for i,w in enumerate(ws)),"Wire indices differ")
    start=ws[0]["offset"]-16
    end=ws[-1]["offset"]+44+4*U(b,ws[-1]["offset"]+36)
    require(U(b,end-4)==9 and all(w["offset"]+60+4*U(b,w["offset"]+36)==n["offset"] for w,n in zip(ws,ws[1:])),"Unsupported wire layout")
    out=bytearray(b[:start]);mapping={}
    if clone:
        k,=[k for k,v in enumerate(blocks) if v["offset"]==clone]
        extra=4 if U(b,32)==225 else 0
        v=blocks[k];a=clone-92-extra;z=blocks[k+1]["offset"]-92-extra if k+1<len(blocks) else start
        require(b[a]==0 and v["code"]<0xf000 and v["pins"] and (dx or dy),"Choose a standard block and a nonzero shift")
        temp=bytearray(b);shift(temp,b,v,dict(dx=dx,dy=dy))
        record=temp[a:z];put(record,84+extra,len(blocks))
        for u in [b[clone-24-extra:clone-8-extra],b[z-16:z]]+[bytes.fromhex(pin["id"]) for pin in v["pins"]]:
            require(len(set(u))>6 and record.count(u)==1,"Unexpected UUID layout")
            new=uuid.uuid4().bytes_le;record=record.replace(u,new);mapping[u.hex()]=new.hex()
        out.extend(record);put(out,40,len(blocks)+1)
    out.extend(b[start:end])
    d=endpoints(graph(bytes(out))[0]);used={w["target"] for w in ws}
    require((clone or links) and len(links)<=100,"Choose clone or 1..100 links")
    for k,link in enumerate(links):
        def resolve(s):return mapping[s[4:]] if s.startswith("new:") else s
        s,t=resolve(link["source"]),resolve(link["target"])
        require(t not in used,"Input already wired");used.add(t)
        a=next(w["offset"] for w in ws if U(b,w["offset"]+36)==2)
        wire=bytearray(b[a-16:a+52]);put(wire,12,len(ws)+k)
        wire[16:48]=check_link(d,s,t);out.extend(wire)
    put(out,44,len(ws)+len(links));out.extend(b[end:])
    nb,nw=graph(bytes(out))
    require(len(nb)==len(bs)+bool(clone) and len(nw)==len(ws)+len(links) and {w["target"] for w in nw}==used,"Reparse mismatch")
    return save(p,out,name)

