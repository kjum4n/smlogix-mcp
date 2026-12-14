"""Local standard FBD block exemplars for format 225, only bounded records."""
import collections,re
from core import U,H,graph,require,digest
from vendor import runtime,profiles,catalog
from library import page
from functools import lru_cache

@lru_cache(maxsize=1)
def pool(stamp):
    raw=(runtime()/'data_b.csl').read_bytes()
    require(U(raw,32)==225,'Unsupported HVAC template')
    known={int(r['guid']):r for r in catalog(profiles()['block_s4'])['blocks'] if str(r['guid']).isdigit()}
    allowed=re.compile(r'^(?:AND|OR|NOT|XOR|AND-NOT|OR-NOT|XOR-NOT|Raise|Fall|Fronts|RS|SR|D|T|CTU|CTD|CMP|MUX|ADD|SUB|MUL|DIV|ABS|MIN MAX|ROUND|COS|SIN|SQRT|POW|ATAN|bool->int|int->real|real->int|TON|TOF|TP|REG)(?: \([a-z0-9]+\))?$')
    rx=rb"\x09\x00\x00\x00....\x00{4}\x01\x00{3}\x01\x00{3}\xff{4}"
    found=collections.defaultdict(list)
    anchors=[m.start()-1 for m in re.finditer(rx,raw,re.S)]
    for start,end in zip(anchors,anchors[1:]):
        if not 270<end-start<2600 or raw[start]!=0 or raw[end] not in (0,2):continue
        code=H(raw,start+92);ref=known.get(code)
        if not ref or not allowed.fullmatch(ref['name']) or len(found[code])>=5:continue
        i=start+96
        if raw[i:i+2*H(raw,i-2)]!=ref['name'].encode('utf-16le'):continue
        record=raw[start:end]
        if record[-20:-16]!=b'\x09\0\0\0' or len(set(record[-16:]))<8:continue
        if U(raw,end+88)!=U(raw,start+88)+1:continue
        bs,_=graph(raw[:64]+record)
        if len(bs)!=1:continue
        v=bs[0];pins=v['pins']
        if len(pins)!=len(ref['pins']) or len(pins)<2:continue
        if any(pin['direction']!=('in' if key.startswith('in') else 'out') for key,pin in zip(ref['pins'],pins)):continue
        if not 82<=len(record)-(pins[-1]['offset']-64)<=105:continue
        if any(not 85<=z['offset']-a['offset']<=160 for a,z in zip(pins,pins[1:])):continue
        if any(len(set(bytes.fromhex(q['id'])))<8 for q in pins):continue
        found[code].append((record,v))
    return {code:min(group,key=lambda r:len(r[0])) for code,group in found.items()}

def records():
    st=(runtime()/'data_b.csl').stat()
    return pool((st.st_size,st.st_mtime_ns))

def list_blocks(query,offset,limit):
    rows=[]
    for code,(rec,v) in sorted(records().items()):
        if query.casefold() not in v['name'].casefold():continue
        rows.append(dict(name=v['name'],code=code,record_hash=digest(rec),pins=[dict(key=str(k),label=x['label'],direction=x['direction'],type_code=x['type_code']) for k,x in enumerate(v['pins'])]))
    return page(rows,offset,limit)
