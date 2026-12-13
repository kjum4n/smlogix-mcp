"""Installed Segnetics libraries and HVAC constructor metadata (read only)."""
from pathlib import Path
import winreg
from library import scan, page, snapshot, registry, local
from core import U, require
import collections

def setting(key,value):
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER,"Software\\"+key) as reg:
        folder=local(winreg.QueryValueEx(reg,value)[0])
        require(folder.is_dir(),"Missing installed folder")
        return folder

def roots():
    return {'SMLogix':setting('SMLogix','PATH_INSTALL')/'LIB',
            'HVAC':setting('SMLogix Constructor (HVAC)','InstPath'),
            'HVAC_runtime':setting(r'SMLogix\Constructor\HVAC','PATH_INSTALL')/'Lib'}

def installed():
    paths=roots();result={}
    for name,path in paths.items():
        rows,skip=scan(path)
        result[name]=dict(root=str(path),macros=len(rows),skipped=len(skip),snapshot=snapshot(rows),
            interfaces=sum('ports' in r for r in rows.values()),
            formats=dict(collections.Counter(str(r['format_code']) for r in rows.values())))
    hvac=paths['HVAC']
    expected={Path(x) for x in (hvac/'macrolist.lst').read_text(encoding='utf-8-sig').splitlines() if x.strip()}
    registered={Path(v) for item in registry()['entries'] if item['hive']=='HKCU' and '\\MacrosLib\\' in item['key'] for v in item['macro_paths']}
    present=set(hvac.rglob('*.msl'))
    projects=[]
    for p in hvac.rglob('*.psl'):
        with p.open('rb') as f:b=f.read(64)
        if len(b)==64:projects.append(dict(path=str(p),format_code=U(b,32),header_blocks=U(b,40),header_links=U(b,44)))
    return dict(libraries=result,constructor=(hvac/'SMConstr.cfg').read_text(encoding='cp1251').splitlines()[0],
        projects=projects,listed=len(expected),registered_hvac=len(present&registered),
        missing_listed=sorted(map(str,expected-present))[:50],unregistered=sorted(map(str,present-registered))[:50],
        editor=str(paths['SMLogix'].parent/'SMLogix.exe'),constructor_editor=str(paths['HVAC_runtime'].parent/'SMLogix.exe'))

def find(query,source,offset,limit):
    paths=roots();require(source in ('all',*paths),'Unknown library')
    hits=[]
    for name,path in paths.items():
        if source not in ('all',name):continue
        rows,_=scan(path)
        for rel,item in sorted(rows.items()):
            ports=item.get('ports',[])
            if query.casefold() not in ' '.join([rel,item.get('name','')]+[p['name'] for p in ports]).casefold():continue
            hits.append(dict(source=name,path=str(path/rel),name=item.get('name'),sha256=item['sha256'],
                format_code=item['format_code'],inputs=sum(x['direction']=='in' for x in ports),
                outputs=sum(x['direction']=='out' for x in ports)))
    return page(hits,offset,limit)
