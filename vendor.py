"""Local Segnetics reference data and isolated native constructor."""
import os,shutil,tempfile,subprocess,re,collections,json,hashlib
from pathlib import Path
from functools import lru_cache
from core import digest,require,U
from library import local,page
from installed import setting
from sheet import rootgraph,check

def runtime():
    return setting(r'SMLogix\Constructor\HVAC','PATH_INSTALL')

def decode(raw):
    if raw.startswith((b'\xff\xfe',b'\xfe\xff')):return raw.decode('utf16')
    if raw[1:2]==b'\0':return raw.decode('utf-16le')
    try:return raw.decode('utf-8-sig')
    except UnicodeError:return raw.decode('cp1251','replace')

def profiles():
    d=setting('SMLogix','PATH_INI')
    return {p.stem:p for p in sorted(d.glob('block*.ini'))}

def catalog(p):
    sections={};s={}
    for line in decode(p.read_bytes()).splitlines():
        line=line.split(';',1)[0].strip()
        if line.startswith('[') and ']' in line:
            s=sections.setdefault(line[1:line.index(']')].strip(),{})
        elif '=' in line:
            k,v=line.split('=',1);s[k.strip().lower()]=v.strip()
    groups={v:s.get('name','') for g,s in sections.items() if g.lower().startswith('group') for k,v in s.items() if k.startswith('type')}
    rows=[]
    for name,r in sections.items():
        if name not in groups and not any(re.fullmatch('(in|out)[0-9]+',key) for key in r):continue
        pins={key:val for key,val in r.items() if re.fullmatch('(in|out)[0-9]+',key)}
        rows.append(dict(name=name,group=groups.get(name),guid=r.get('guid'),pins=pins))
    return dict(version=sections.get('Version',{}),ports=[v for k,v in sections.items() if re.fullmatch('PORT[0-9]+',k)],blocks=rows)

def lookup(profile,query,offset,limit):
    paths=profiles()
    if not profile:
        return dict(profiles=[dict(profile=k,count=len(v['blocks']),version=v['version'],ports=v['ports']) for k,p in paths.items() for v in [catalog(p)]])
    require(profile in paths,'Use an exact profile from list')
    data=catalog(paths[profile])
    return dict(profile=profile,**page([r for r in data['blocks'] if query.casefold() in (r['name']+' '+str(r['group'])+' '+str(r['guid'])).casefold()],offset,limit))

def dbrows(source):
    tables={'controllers':'Контроллеры','modules':'tblModules','devices':'Устройства','rules':'Команды','rules_aux':'Команды1'}
    require(source in tables,'Unknown constructor table')
    import pyodbc
    with tempfile.TemporaryDirectory() as tmp:
        p=Path(tmp)/'catalog.mdb'
        shutil.copyfile(runtime()/'SMConstructor.mdb',p)
        cn=pyodbc.connect('Driver={Microsoft Access Driver (*.mdb, *.accdb)};DBQ='+str(p)+';ReadOnly=1;',autocommit=True)
        try:
            cur=cn.execute('SELECT * FROM ['+tables[source]+']')
            keys=[x[0] for x in cur.description]
            return [dict(zip(keys,row)) for row in cur.fetchall()]
        finally:cn.close()

def hvac(source,query,offset,limit):
    r=runtime()
    if source=='signals':
        lines=decode((r/'name.lst').read_bytes()).splitlines()
        keys=['signal','hardware','short','description','nc','no','default','type_list','operation','target']
        rows=[dict(zip(keys,line.split('\t'))) for line in lines[1:] if line.strip()]
    elif source=='map':
        rows=[];group=''
        for line in decode((r/'data2.csl').read_bytes()).splitlines():
            if line.startswith('['):group=line.strip('[]')
            elif line.lower().startswith('var') and '=' in line:
                rows.append(dict(request=group,key=line.split('=')[0],fields=line.split('=',1)[1].split('#')))
    elif source=='template':
        b=(r/'data_b.csl').read_bytes();bs,ws=rootgraph(b)
        rows=[dict(index=x['index'],name=x['name'],code=x['code'],pins=len(x['pins'])) for x in bs if x['offset']]
    else:rows=dbrows(source)
    return dict(source=source,**page([row for row in rows if query.casefold() in str(row).casefold()],offset,limit))

def generate(exclude,destination,plan_hash):
    r=runtime();exe=local(r/'SMLogix.exe')
    base=local(r/'data_b.csl').read_bytes()
    require(U(base,32)==225,'Unverified template version')
    bs,ws=rootgraph(base)
    counts=collections.Counter(v['name'] for v in bs if v['offset'])
    require(0<len(exclude)<=200 and len(set(exclude))==len(exclude),'Use 1..200 distinct block names')
    for x in exclude:
        require(counts[x]==1 and x.isprintable() and not set(x)&set('"@&|<>\\\r\n') and x.strip()==x and x,'Only unique plain template names allowed: '+x)
    commands=''.join('-r"'+x+'"\r\n' for x in exclude).encode('cp1251')
    expected=counts.copy()
    for x in exclude:del expected[x]
    plan=digest(hashlib.sha256(base).digest()+commands)
    affected={v['offset'] for v in bs if v['name'] in exclude}
    remaining=sum(not {w['source_block'],w['target_block']}&affected for w in ws)
    report=dict(plan_hash=plan,excluded=exclude,expected_blocks=sum(expected.values()),expected_links=remaining,template_sha256=digest(base),scope='Template variant only. No automatic I/O mapping, compilation, deployment or control.')
    if not destination:return dict(preview=True,**report)
    require(plan_hash==plan,'Preview first. Exact plan_hash required')
    require(digest(exe.read_bytes())=='4ee7db5fd143823f29e85e2a1f87f2d827fa81c760e17238bfe05448a82f2926','HVAC executable has changed. Revalidate before execution.')
    out=local(destination);require(out.suffix.lower()=='.psl' and not out.exists() and out.parent.is_dir(),'Choose a fresh .psl path')
    with tempfile.TemporaryDirectory(prefix='smhvac_') as tmp:
        d=Path(tmp);src=d/'base.csl';cmd=d/'commands.txt';dst=d/'project.psl'
        src.write_bytes(base);cmd.write_bytes(commands)
        run_engine(exe,d,src,cmd,dst)
        data=dst.read_bytes()
        require(data[:36]==base[:36] and U(data,40)==sum(expected.values()),'Unexpected output format or block count')
        nb,nw=rootgraph(data)
        require(collections.Counter(v['name'] for v in nb if v['offset'])==expected,'Unexpected changes to block names')
        status=check(data,nb,nw)
        require(not status['warnings'] and len(nw)==remaining,'Unexpected output connections')
        kept={(w["source"],w["target"]) for w in ws if not {w["source_block"],w["target_block"]}&affected}
        require(kept=={(w["source"],w["target"]) for w in nw},"Unrequested rewiring detected")
        with out.open("xb") as f:f.write(data)
        require(out.read_bytes()==data,'Readback failed')
    return dict(preview=False,path=str(out),verified=status,**report)



def run_engine(exe,d,src,cmd,dst):
    startup=subprocess.STARTUPINFO();startup.dwFlags|=1;startup.wShowWindow=0
    args=f'"{exe}" "{src}" "&{cmd}" "{dst}" -CONSTRUCT"Constructor\\HVAC"'
    proc=subprocess.run(args,executable=str(exe),cwd=d,startupinfo=startup,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=90)
    require(proc.returncode==0 and dst.is_file(),'Constructor failed to produce a PSL')

def roundtrip(path,sha256,new_name):
    from core import read,save
    p,b=read(local(path))
    require(p.suffix.lower()=='.psl' and digest(b)==sha256 and U(b,32) in (210,225),'Expected trusted 210/225 project and current SHA256')
    exe=local(runtime()/'SMLogix.exe')
    require(digest(exe.read_bytes())=='4ee7db5fd143823f29e85e2a1f87f2d827fa81c760e17238bfe05448a82f2926','Revalidate changed HVAC engine')
    bs,ws=rootgraph(b)
    with tempfile.TemporaryDirectory(prefix='smverify_') as tmp:
        d=Path(tmp);src=d/'base.csl';cmd=d/'commands.txt';dst=d/'project.psl'
        src.write_bytes(b);cmd.write_bytes(b'\r\n')
        run_engine(exe,d,src,cmd,dst)
        data=dst.read_bytes()
    require(data[:32]==b[:32] and U(data,32)==225,'Unsupported engine output')
    nb,nw=rootgraph(data)
    def signature(blocks):
        return collections.Counter((v['name'],v['code'],v.get('x'),v.get('y'),tuple(sorted((x['id'],x['type_code'],x['direction']) for x in v['pins']))) for v in blocks)
    def pairs(wires):
        return collections.Counter((w['source'],w['target']) for w in wires)
    status=check(data,nb,nw)
    result=dict(engine='SMLogix HVAC 3.35.0187',original=check(b,bs,ws),reloaded=status,blocks_preserved=signature(bs)==signature(nb),wires_preserved=pairs(ws)==pairs(nw),note='Native open/save only. Parameters, screens, compilation and operation are not verified.')
    result['passed']=result['blocks_preserved'] and result['wires_preserved'] and status['warnings']==0 and not result['original']['warnings']
    if b[599:621]==bytes.fromhex('03000600020001000400140020000200000000000000') and b[623:627] in (b'\x09\0\0\0',b'\x07\0P\0'):
        from pixel import describe
        def pixel_signature(buf,blocks,links):
            diag=describe(buf,blocks,links)
            hw=sorted((c['id'],c['channel'],c['x'],c['y'],c['connections']) for c in diag['channels'])
            ids={v['index']:v['pins'][0]['id'] for v in blocks if v['pins']}
            values={ids[f['index']]:(f['name'],f['values'],f.get('text_or_format')) for f in diag['functions']}
            return hw,values
        left=pixel_signature(b,bs,ws);right=pixel_signature(data,nb,nw)
        result.update(channels_preserved=left[0]==right[0],pixel_values_preserved=left[1]==right[1])
        result['passed']=result['passed'] and left==right
        result['note']='Checked graph, PIXEL channel IDs, positions and supported special block constants and display strings. Runtime not tested.'
    if new_name and result['passed']:result['copy']=save(p,data,new_name)
    return result
