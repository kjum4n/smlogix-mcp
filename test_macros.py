"""Offline regression. Requires the installed, trusted HVAC library and engine."""
import asyncio,json,sys,tempfile
from pathlib import Path
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client
from core import digest,put,U
from library import MAGIC
from sheet import rootgraph
from simulator import Model,spec,load_model
from moreblocks import calculate
import vendor,pixel

def fixtures(d):
    exe=vendor.runtime()/'SMLogix.exe'
    assert digest(exe.read_bytes())=='4ee7db5fd143823f29e85e2a1f87f2d827fa81c760e17238bfe05448a82f2926'
    for label,macro in [('nested','normalize_int'),('twins','fronts (bool)'),('named','normalize_bipolar_int')]:
        src=d/(label+'_src.psl')
        blocks=[dict(alias='gate',code=1,x=100000,y=100000)]
        links=[]
        names=['AND']
        if label=='twins':
            blocks.append(dict(alias='inv',code=4,x=100400,y=100000))
            links.append(dict(source='gate:2',target='inv:0'))
            names.append('NOT')
        pixel.build_fbd(str(src),blocks,links)
        cmd=d/(label+'.txt')
        lib=exe.parent/'Lib'/(macro+'.msl')
        assert lib.is_file()
        cmd.write_bytes(''.join(f'-c"{n}""{lib}"\r\n' for n in names).encode('cp1251'))
        vendor.run_engine(exe,d,src,cmd,d/(label+'.psl'))

def units():
    def calc(code,*a):return calculate(code,a,1,0,None)[0]
    assert calc(1029,45)==45.0 and calc(1024,True,False,True)==5
    assert calc(1408,1,16384)==-32768 and calc(1411,1,1)==-32768
    assert calc(659,36)==6 and calc(518,1,2,3)==6
    assert calc(897,2,1,14,23,40)==23
    def model(code,values):
        types,n,k=spec[code]
        args=[values.get(j,0) for j in range(n)]
        return Model(dict(sha256='mock',tick_ms=100,inputs={},outputs={}),{0:(code,args)},[0],{},
            {f'0:{n+j}':'out' for j in range(k)},{f'0:{j}':(types[j],v,'') for j,v in enumerate(args)},
            {0:{'name':str(code)}},{0:spec[code]})
    m=model(3073,{0:True,5:2,6:72,9:3})
    m.run([{}],[])
    assert m.run([dict(reset='power',constants={'0:0':False,'0:2':True,'0:8':2},cycles=2,expect={'0:16':72}),
                  dict(reset='cold',cycles=2,expect={'0:16':0})],['0:16'])['passed']
    m=model(1286,{2:True,4:True,6:1,8:5})
    assert m.run([{},dict(constants={'0:4':False,'0:0':True},cycles=2,expect={'0:9':10})],['0:9'])['passed']
    assert model(2304,{}).run([dict(rtc='2026-01-01T23:59:59.900',cycles=2,expect={'0:0':0})],['0:0'])['passed']

async def main(d):
    units()
    # Force the nested call to point back to its enclosing definition.
    raw=bytearray((d/'nested.psl').read_bytes())
    start=raw.index(MAGIC)
    body=raw[start:raw.index(MAGIC,start+1)]
    body[19]=80
    put(body,44,U(body,40))
    put(body,40,U(body,36))
    callsite=next(v['offset'] for v in rootgraph(body,first_sheet=True)[0] if v['code']==65535)
    ref=start+callsite-113
    assert U(raw,ref)==1
    put(raw,ref,0)
    bad=d/'recursive.psl'
    bad.write_bytes(raw)
    report,model=load_model(bad)
    assert model is None and 'recursive macro' in report['reason'],report.get('reason')
    files={p.stem:digest(p.read_bytes()) for p in d.glob('*.psl')}
    server=Path(__file__).resolve().with_name('server.py')
    async with stdio_client(StdioServerParameters(command=sys.executable,args=[str(server)])) as streams:
        async with ClientSession(*streams) as client:
            info=await client.initialize()
            async def call(name,**args):
                r=await client.call_tool(name,args)
                assert not r.is_error,str(r.content)[:220]
                return json.loads(r.content[0].text)
            catalog=await call('sim_catalog',limit=1)
            print(info.server_info.version,catalog['implemented'],catalog['total'])
            a=await call('sim_open',path=str(d/'nested.psl'))
            assert a['supported'] and a['macro_count']==2,a.get('reason')
            sid=a['session']
            assert (await call('sim_signals',session=sid,query='0/3/12:1'))['total']==1
            result=await call('sim_step',session=sid,watch=['0/11:1','0/3/12:1'],steps=[
                dict(constants={'0/6:0':25,'0/7:0':0,'0/8:0':100,'0/9:0':1000},expect={'0/11:1':750,'0/3/12:1':250})])
            assert result['passed'],result['steps'][0]['watch']
            await call('sim_close',session=sid)
            result=await call('sim_test',path=str(d/'twins.psl'),watch=['0/3:1','1/3:1'],
                steps=[dict(constants={'0/2:0':bool(x)},expect={'0/3:1':bool(y),'1/3:1':bool(z)})
                    for x,y,z in [(0,0,0),(1,1,1),(0,1,0),(0,0,1)]])
            assert result['passed']
            a=await call('sim_open',path=str(d/'named.psl'))
            assert a['supported'] and a['named_links']==6
            await call('sim_close',session=a['session'])
            assert all(digest((d/(k+'.psl')).read_bytes())==v for k,v in files.items())
            print('Macros, named links, memory, shift, RTC and hashes OK')

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        fixtures(d)
        asyncio.run(main(d))
