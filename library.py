"""Offline SMLogix library operations. No registry writes or application launch."""
import collections
import json
import os
from pathlib import Path

import zipfile
from core import read, digest, graph, require, H, U

MAX_BYTES=256*1024**2
MAX_FILES=5000
MAGIC=b"@S M   L o g i x   F B D p r o g"

def local(path):
    p=Path(path)
    require(p.is_absolute() and len(p.drive)==2 and p.drive[1]==":" and ":" not in str(p)[2:], "Absolute local path required")
    for parent in (p,*p.parents):
        require(not parent.is_symlink() and not parent.is_junction(),"Links and junctions not supported")
    return p

def valid(rel):
    parts=rel.split("/")
    require(rel and len(rel)<1024 and all(x and x not in (".","..") and "\\" not in x and not os.path.isreserved(x) for x in parts) and rel.lower().endswith(".msl"),"Invalid relative macro path")
    return rel

def fixed(b,i):
    return b[i:i+64].decode("utf-16le","replace").split("\0")[0]

def describe(b):
    info=dict(format_code=U(b,32),sha256=digest(b),size=len(b),status="unrecognized layout")
    if len(b)<512:return info
    wide=U(b,32)>=200
    size=70 if wide else 38
    def label(i):
        if wide:return fixed(b,i)
        return b[i:i+32].split(b"\0")[0].decode("cp1251","replace")
    ni,no=U(b,84),U(b,88)
    if ni+no>1024 or U(b,80)!=size*(ni+no) or 512+U(b,80)>len(b):return info
    ports=[]
    for k in range(ni+no):
        i=512+size*k
        ports.append(dict(name=label(i),direction="in" if k<ni else "out",type_code=H(b,i+size-6),index=U(b,i+size-4)))
    return dict(info,status="header only",name=label(174 if wide else 48),ports=ports,blocks=U(b,36),links=U(b,40))

def scan(root):
    root=local(root)
    require(root.is_dir() and root.parent!=root,"Select a library folder")
    rows={};skipped=[];size=0;count=0
    def fail(e):raise e
    for base,dirs,files in os.walk(root,onerror=fail):
        count+=len(dirs)+len(files)
        require(count<=50000,"Narrow the library scope")
        for d in dirs:
            local(Path(base)/d)
        for f in files:
            if not f.lower().endswith(".msl"):continue
            p=local(Path(base)/f)
            rel=valid(p.relative_to(root).as_posix())
            size+=p.stat().st_size
            require(len(rows)+len(skipped)<MAX_FILES and size<=MAX_BYTES,"Library exceeds 5000 files or 256 MiB")
            with p.open("rb") as stream:
                if stream.read(32)!=MAGIC or p.stat().st_size<64:
                    skipped.append(rel);continue
            _,b=read(p)
            rows[rel]=describe(b)
    return rows,skipped

def snapshot(rows):
    return digest(json.dumps({k:v["sha256"] for k,v in rows.items()},sort_keys=True).encode())

def page(items,offset,limit):
    require(offset>=0 and 1<=limit<=100,"Bad page")
    return dict(total=len(items),items=items[offset:offset+limit])

def catalog(root,query,offset,limit):
    rows,skip=scan(root)
    hashes=collections.defaultdict(list);names=collections.defaultdict(set);hits=[]
    for rel,r in sorted(rows.items()):
        hashes[r["sha256"]].append(rel)
        if r.get("name"):names[r["name"].casefold()].add(r["sha256"])
        fields=[rel,r.get("name","")]+[v["name"] for v in r.get("ports",[])]
        if query.casefold() in " ".join(fields).casefold():
            hits.append(dict(path=rel,**{k:v for k,v in r.items() if k!="ports"},port_names=fields[2:34]))
    return dict(snapshot=snapshot(rows),recognized_files=len(rows),skipped_count=len(skip),skipped=skip[:30],
                duplicates=[v[:30] for v in hashes.values() if len(v)>1][:30],
                name_conflicts=[k for k,v in names.items() if len(v)>1][:50],**page(hits,offset,limit))

def audit(path):
    p,b=read(local(path));require(p.suffix.lower()==".msl","Expected MSL")
    info=describe(b);bs,ws=graph(b)
    if U(b,32)<200:
        return dict(info,scope="Legacy CP1251 interface and block candidates only. Wires not decoded.",recognized_blocks=len(bs),recognized_links=None)
    issues=[];idx={v["index"]:v for v in bs}
    if len(bs)!=info.get("blocks") or len(ws)!=info.get("links"):issues.append("Unrecognized layout or record count mismatch")
    for port in info.get("ports",[]):
        v=idx.get(port["index"])
        if not v or v["code"]!=65520 or v["name"]!=port["name"]:issues.append("Check interface "+port["name"])
    pins={x["id"]:x for v in bs for x in v["pins"]}
    if len(pins)!=sum(len(v["pins"]) for v in bs):issues.append("Repeated pin ID")
    used=set()
    for w in ws:
        if w["target"] in used:issues.append("Repeated target "+w["target"])
        used.add(w["target"])
        if pins[w["source"]]["type_code"]!=pins[w["target"]]["type_code"]:issues.append("Type mismatch at "+str(w["offset"]))
    info.update(status="offline structural check only",issues=issues[:100],recognized_links=len(ws),recognized_blocks=len(bs),
                functions=dict(collections.Counter(v["name"] for v in bs if v["code"]!=65520)))
    return info

def compare(left,right,offset,limit):
    a,sa=scan(left);b,sb=scan(right);items=[]
    for rel in sorted(a.keys()|b.keys()):
        x,y=a.get(rel,{}),b.get(rel,{})
        if x.get("sha256")==y.get("sha256"):continue
        items.append(dict(path=rel,change="added" if not x else "removed" if not y else "modified",
                          before=x.get("sha256"),after=y.get("sha256")))
    return dict(before=snapshot(a),after=snapshot(b),skipped=[len(sa),len(sb)],**page(items,offset,limit))

def select(root,stamp,exclude):
    rows,skip=scan(root)
    require(snapshot(rows)==stamp,"Library changed. Refresh the catalog")
    for rel in exclude:
        require(rel and any(x==rel or x.startswith(rel+"/") for x in rows),"Unknown exclusion "+rel)
        rows={x:r for x,r in rows.items() if x!=rel and not x.startswith(rel+"/")}
    return {rel:(Path(root)/rel,r["sha256"]) for rel,r in rows.items()},skip

def content(p,h):
    _,b=read(local(p));require(digest(b)==h,"File changed during copy")
    return b

def write_folder(dest,files):
    require(files,"No macros selected")
    dest=local(dest)
    require(len(files)==len({x.casefold() for x in files}),"Case collision")
    dest.mkdir()
    for rel,get in files.items():
        p=dest/valid(rel);p.parent.mkdir(parents=True,exist_ok=True)
        local(p);b=get()
        with p.open("xb") as stream:stream.write(b)
        require(p.read_bytes()==b,"Readback failed")
    return dict(folder=str(dest),verified=len(files))

def build(root,stamp,dest,exclude,imports):
    for source in [root]+[x["root"] for x in imports]:
        require(not local(dest).resolve().is_relative_to(local(source).resolve()),"Choose a destination outside source trees")
    files,skip=select(root,stamp,exclude)
    for entry in imports:
        alias=entry["folder"]
        require("/" not in alias and alias,"Expected a single folder name")
        valid(alias+"/test.msl")
        more,other=select(entry["root"],entry["snapshot"],[])
        skip.extend(other)
        for rel,pair in more.items():
            key=alias+"/"+rel
            require(key not in files,"Duplicate destination")
            files[key]=pair
    require(len(files)<=MAX_FILES and sum(p.stat().st_size for p,h in files.values())<=MAX_BYTES,"Combined library too large")
    return dict(skipped=len(skip),**write_folder(dest,{k:lambda pair=v:content(*pair) for k,v in files.items()}))

def backup(root,stamp,dest):
    files,skip=select(root,stamp,[])
    dest=local(dest)
    require(dest.suffix.lower()==".zip" and files,"Choose a new ZIP and a nonempty library")
    with zipfile.ZipFile(dest,"x",zipfile.ZIP_DEFLATED) as z:
        for rel,pair in files.items():z.writestr(rel,content(*pair))
        z.writestr("manifest.json",json.dumps({k:v[1] for k,v in files.items()},ensure_ascii=False,sort_keys=True))
    with zipfile.ZipFile(dest) as z:
        require(z.testzip() is None and all(digest(z.read(k))==v[1] for k,v in files.items()),"Archive verification failed")
    return dict(path=str(dest),verified=len(files),snapshot=stamp,skipped=len(skip))

def restore(path,stamp,dest):
    p=local(path)
    require(p.suffix.lower()==".zip" and p.stat().st_size<=MAX_BYTES+10*1024**2,"Expected MCP library ZIP")
    with zipfile.ZipFile(p) as z:
        names=z.namelist()
        require(len(names)<=MAX_FILES+1 and len(set(names))==len(names) and "manifest.json" in names and z.getinfo("manifest.json").file_size<8*1024**2,"Invalid manifest")
        manifest=json.loads(z.read("manifest.json"))
        require(isinstance(manifest,dict) and set(manifest)==set(names)-{"manifest.json"} and digest(json.dumps(manifest,sort_keys=True).encode())==stamp,"Manifest mismatch")
        require(sum(z.getinfo(k).file_size for k in manifest)<=MAX_BYTES,"Archive too large")
        def verified(k):
            b=z.read(k)
            require(64<=len(b)<=64*1024**2 and b.startswith(MAGIC) and digest(b)==manifest[k],"Corrupt macro")
            return b
        for k in manifest:valid(k);verified(k)
        return write_folder(dest,{k:lambda key=k:verified(key) for k in manifest})

def registry():
    import winreg as reg
    result=[];errors=[]
    for prefix,hive in [("HKCU",reg.HKEY_CURRENT_USER),("HKLM",reg.HKEY_LOCAL_MACHINE)]:
        for bits,flag in [(32,reg.KEY_WOW64_32KEY),(64,reg.KEY_WOW64_64KEY)]:
            todo=[r"Software\SMLogix\Macros",r"Software\SMLogix\MacrosLib"];seen=0
            while todo and seen<2000:
                path=todo.pop();seen+=1
                try:
                    with reg.OpenKey(hive,path,0,reg.KEY_READ|flag) as key:
                        n,m,_=reg.QueryInfoKey(key)
                        entry=dict(hive=prefix,view=bits,key=path,subkeys=n,value_count=m,macro_paths=[],value_names=[])
                        for i in range(min(m,500)):
                            name,value,_=reg.EnumValue(key,i)
                            entry["value_names"].append(name[:128])
                            if isinstance(value,str) and value.lower().endswith(".msl"):entry["macro_paths"].append(value[:512])
                        result.append(entry)
                        todo.extend(path+"\\"+reg.EnumKey(key,i) for i in range(min(n,2000)))
                except FileNotFoundError:pass
                except OSError as e:errors.append(str(e))
    return dict(keys_seen=len(result),entries=result[:50],errors=errors[:10],note="MacrosLib and legacy Macros. Windows views may overlap. No writes.")


