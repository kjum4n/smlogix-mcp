"""Offline-only synthetic parser fixtures. Never pass these files to the vendor engine."""
import asyncio,json,sys,tempfile,uuid,struct
from pathlib import Path
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client
from core import put,digest
import vendor
from simulator import load_model

def fixture(path,names,links,wrapped=False):
    catalog={x['name']:x for x in vendor.catalog(vendor.profiles()['block_pixel12'])['blocks']}
    raw=bytearray(Path(__file__).with_name('pixel12.blank').read_bytes()[:550])
    if wrapped:
        from library import MAGIC
        from core import U,H
        data=(vendor.runtime()/'data_b.csl').read_bytes()
        raw=raw[:517]
        put(raw,60,2)
        for idx,name in enumerate(('For {','} EndFor')):
            pattern=struct.pack('<HH',3333+idx,len(name))+name.encode('utf-16le')
            offset=-1
            while True:
                offset=data.index(pattern,offset+1)
                start=data.rindex(MAGIC,0,offset)
                if U(data,start+80)==70*(3-idx) and U(data,start+84)==2 and U(data,start+32)==225 and U(data,start+36)==4-idx and offset-start<1100:break
            assert U(data,start+36)==4-idx
            raw+=data[start:data.index(MAGIC,start+1)]
            pins={}
            for j in range(3-idx):
                pos=start+512+70*j
                label=data[pos:pos+64].decode('utf-16le','replace').split(chr(0))[0]
                t={17:'bln',2:'int',3:'lng'}[H(data,pos+64)]
                pins[('in' if j<2 else 'out')+str(j)]=label+':u:s:v:'+t
            catalog[name]=dict(guid=65535,pins=pins)
    put(raw,40,len(names));put(raw,44,len(links))
    ids={}
    for i,name in enumerate(names):
        block=catalog[name]
        raw+=bytes(120)+struct.pack('<BI16sIIHH',1,1,uuid.uuid4().bytes,0,i,int(block['guid']),len(name))
        if int(block['guid'])==65535:
            put(raw,len(raw)-99,int(name=='} EndFor'))
            put(raw,len(raw)-95,9)
        raw+=name.encode('utf-16le')+struct.pack('<I',1)+bytes(40)
        for j,(key,fmt) in enumerate(block['pins'].items()):
            fields=fmt.split(':')
            label=fields[0]
            t={'bln':17,'int':2,'lng':3,'flt':4}[fields[4]]
            uid=ids[i,j]=uuid.uuid4().bytes
            raw+=uid+struct.pack('<IIH',1,j,len(label))+label.encode('utf-16le')
            raw+=struct.pack('<I16xI24xIH4x',36 if key.startswith('in') else 38,8,37,t)
    raw+=bytes(120)
    for n,(a,b) in enumerate(links):
        raw+=struct.pack('<IIII16s16s12x',0,9,0,n,ids[a],ids[b])
    path.write_bytes(raw)
    report,m=load_model(path)
    assert m,report
    return digest(raw)

async def main():
    with tempfile.TemporaryDirectory() as tmp:
        p=Path(tmp)/'parser-only.psl'
        names=['For {','If {','ADD (int)','} EndIf','} EndFor','ReserveTime','USER_SYMBOL',
               'KEY to ASCII++','INPUT number','PutPixel','DEVICE (Link)','DEVICE (Kernel)',
               'DEVICE (Hardware)','PIXEL (RealBat)','SetTick','ReadOnlySysMenu','BreakPoint','Slave (Link)']
        links=[((0,4),(4,0)),((1,4),(3,0)),((0,5),(2,0)),((7,17),(8,1))]
        fixture(p,['For {','ADD (int)','} EndFor'],[((0,2),(2,0))],wrapped=True)
        report,m=load_model(p)
        assert report['macro_count']==2 and report['control_regions']==1
        assert m.run([dict(constants={'0/1:0':True,'0/2:0':4,'1:0':3},expect={'0/0:5':3,'1:2':3})],['0/0:5','1:2'])['passed']
        original=fixture(p,names,links)
        server=Path(__file__).resolve().with_name('server.py')
        async with stdio_client(StdioServerParameters(command=sys.executable,args=[str(server)])) as streams:
            async with ClientSession(*streams) as client:
                info=await client.initialize()
                async def call(name,fail=False,**args):
                    r=await client.call_tool(name,args)
                    assert r.is_error==fail,str(r.content)[:240]
                    if not fail:return json.loads(r.content[0].text)
                cat=await call('sim_catalog',limit=200)
                print(info.server_info.version,cat['implemented'],cat['total'])
                assert cat['implemented']==cat['total']==146
                result=await call('sim_open',path=str(p),tick_ms=100)
                sid=result['session']
                assert result['control_regions']==2
                async def step(changes=None,expect=None,fail=False,**kw):
                    row=dict(constants=changes or {},expect=expect or {},**kw)
                    r=await call('sim_step',session=sid,steps=[row],watch=list(expect or {}),fail=fail)
                    if not fail:
                        assert not r['failures'],r['failures']
                        return r['steps'][0]
                args={'0:1':True,'0:2':5,'1:1':True,'2:1':10,'6:0':True,'6:2':1,'6:4':31,
                      '7:12':True,'8:2':6,'9:0':True,'9:1':True,'9:2':20,'9:3':5,
                      '14:0':True,'14:1':20,'15:0':True,'17:3':3}
                d={'5:0':35,'10:4':12,'10:8':500,'11:0':123,'12:0':3000,'13:3':27,'17:7':4}
                snap=await step(args,{'2:2':14,'5:0':35,'6:12':True,'7:17':256,'8:12':False,'10:4':12,
                  '10:8':500,'11:0':123,'11:2':True,'12:0':3000,'13:3':27,'14:2':20,'17:6':True},device=d)
                assert snap['ms']==100 and snap['pixels']==[[20,5]] and snap['symbols']['1'][0]==31 and snap['sysmenu_readonly']
                snap=await step({'1:1':False,'2:1':20,'7:12':False,'7:3':True,'10:0':True,'9:1':False},
                          {'2:2':14,'10:4':0,'10:8':500,'11:2':False,'11:4':20})
                assert not snap['pixels'] and snap['ms']==120
                await step({'7:3':False,'7:6':True,'1:1':True,'4:2':True},{'2:2':20})
                await step({'7:6':False,'7:12':True},{'8:8':25,'8:10':25.0,'8:11':True,'8:12':True})
                await step({'0:2':-1},fail=True)
                await step(device={'2:2':1},fail=True)
                snap=await step({'16:0':True},cycles=10)
                assert snap['breakpoints']==['16'] and snap['cycles']==5
                assert (await step({'16:1':True},cycles=3))['cycles']==8
                await call('sim_close',session=sid)
                assert original==digest(p.read_bytes())
                print('17 entries: nested regions, keyboard, display, diagnostics, tick, break, rollback and hash OK')
if __name__=='__main__':asyncio.run(main())
