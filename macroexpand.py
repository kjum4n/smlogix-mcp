"""Resolve embedded v225 MSL references by table index, never by display name."""
import re
from core import require,U,H,put
from sheet import rootgraph,check
from library import MAGIC

def expand(b,blocks,wires):
    count=U(b,60)
    require(U(b,32)==225 and 0<count<=5000,'Expected v225 embedded macro table')
    starts=[m.start() for m in re.finditer(re.escape(MAGIC),b)]
    require(len(starts)==count and starts[0]==517,'Ambiguous embedded MSL table')
    starts.append(min(v['offset'] for v in blocks if v['offset']))
    output=[];connections=[];instances=[];cache={}
    def definition(n):
        if n in cache:return cache[n]
        a,end=starts[n:n+2]
        require(512<=end-a<=16000000 and U(b,a+32)==225,'Invalid embedded MSL length/version')
        ni,no=U(b,a+84),U(b,a+88)
        require(ni+no<=512 and U(b,a+80)==70*(ni+no),'Unsupported MSL interface layout')
        h=bytearray(b[a:end])
        require(0<U(h,36)<=5000 and U(h,40)<=15000,'Macro too large or empty')
        h[19]=80;put(h,44,U(h,40));put(h,40,U(h,36))
        vs,ws=rootgraph(h,first_sheet=True)
        require(not check(h,vs,ws)['warnings'] and all(v['offset'] for v in vs),'Invalid inner connections')
        ports={}
        for j in range(ni+no):
            off=512+70*j
            name=h[off:off+64].decode('utf-16le','replace').split('\0')[0]
            idx=U(h,off+66)
            require(idx<len(vs) and idx not in ports,'Bad MSL port index')
            v=vs[idx];t=H(h,off+64)
            require(v['code']==65520 and len(v['pins'])==2 and all(q['type_code']==t for q in v['pins']),'Unexpected macro port')
            ports[idx]=(j,name,t,'in' if j<ni else 'out')
        cache[n]=(a,vs,ws,ports)
        return cache[n]
    def walk(vs,ws,base,prefix,ancestors,iface=None):
        require(len(ancestors)<=24,'Macro depth exceeds 24')
        def pin(q):return dict(q,id=prefix+q['id'],offset=base+q['offset'])
        for wire in ws:
            connections.append(dict(wire,source=prefix+wire['source'],target=prefix+wire['target'],offset=base+wire['offset']))
        if iface and any(v['code'] in (3333,3334) for v in vs):
            # Library wrappers may list their input terminals after the control marker.
            ports=iface[0]
            vs=sorted(vs,key=lambda v:0 if v['index'] not in ports else
                      (-1 if ports[v['index']][3]=='in' else 1))
        for v in vs:
            require(len(output)+len(instances)<5000 and len(connections)<=15000,'Expanded model exceeds budget')
            idx=v['index'];i=prefix+str(idx) if prefix else idx
            node=dict(v,index=i,offset=base+v['offset'],pins=[pin(q) for q in v['pins']])
            if iface and idx in iface[0]:
                j,label,t,direction=iface[0][idx]
                parent=iface[1]
                q=parent['pins'][j]
                require(q['type_code']==t and q['direction']==direction and q['label']==label,
                        f"{i}: interface mismatch at {parent['name']}.{label}")
                require(t in (17,2,3,4),'Non-scalar macro port')
                pair=node['pins']
                require([p['direction'] for p in pair]==['in','out'],'Invalid port direction')
                pair[0 if direction=='in' else 1]=q
                node.update(code=-100-t,name=parent['name']+'.'+label)
                output.append(node)
            elif v['code']==65535:
                off=node['offset']
                # Variable-length annotation immediately precedes the position rectangles.
                refs=[]
                for pos in range(off-99,max(-1,off-8292),-2):
                    if U(b,pos+4)==9 and pos+99+2*H(b,pos+28)==off and U(b,pos)<count:
                        refs.append(U(b,pos))
                require(len(refs)==1,f'{i}: missing or ambiguous reference for '+v['name'])
                n=refs[0]
                require(n not in ancestors,f'{i}: recursive macro reference')
                a,children,links,ports=definition(n)
                require(len(ports)==len(node['pins']),f'{i}: wrong macro interface size')
                instances.append(dict(path=str(i),name=v['name'],definition=n))
                walk(children,links,a,str(i)+'/',ancestors+(n,),(ports,node))
            else:output.append(node)
    walk(blocks,wires,0,'',())
    require(not check(b,output,connections)['warnings'],'Broken expanded connections')
    return output,connections,instances
