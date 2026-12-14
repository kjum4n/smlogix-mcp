"""Exercise the actual MCP transport on disposable, disconnected projects."""
import asyncio,sys,json,tempfile,hashlib
from pathlib import Path
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client

async def main():
 root=Path(__file__).resolve().parent
 with tempfile.TemporaryDirectory() as temp:
  async with stdio_client(StdioServerParameters(command=sys.executable,args=[str(root/'server.py')])) as streams:
   async with ClientSession(*streams) as client:
    info=await client.initialize()
    print(info.server_info.version,len((await client.list_tools()).tools))
    async def call(name,fail=False,**kw):
     result=await client.call_tool(name,kw)
     assert result.is_error==fail,(name,str(result.content)[:400])
     if not fail:return json.loads(result.content[0].text)
    p=Path(temp)/'logic.psl'
    args=dict(destination=str(p),blocks=[
      dict(channel='DIN1',x=99700,y=99900),dict(channel='DOUT1',x=100300,y=99900),
      dict(alias='gate',code=1,x=100000,y=99900,values={'1':True})],
      links=[dict(source='DIN1:0',target='gate:0'),dict(source='gate:2',target='DOUT1:0')])
    await call('create_pixel12_fbd',**args)
    raw=p.read_bytes()
    a=await call('sim_open',path=str(p))
    assert a['supported']
    sid=a['session']
    assert (await call('sim_signals',session=sid,query='AND'))['total']==2
    r=await call('sim_step',session=sid,watch=['0:2'],steps=[dict(inputs={'DIN1':True},cycles=4,expect={'DOUT1':True,'0:2':True})])
    assert r['passed']
    await call('sim_step',session=sid,steps=[dict(inputs={'DIN1':False}),dict(inputs={'bad':1})],fail=True)
    r=await call('sim_step',session=sid,steps=[dict(expect={'DOUT1':True}),dict(constants={'0:1':False},expect={'DOUT1':False})])
    assert r['passed'] and r['steps'][0]['cycles']==5
    assert (await call('sim_test',path=str(p),steps=[dict(expect={'DOUT1':True})]))['passed']==False
    assert (await call('sim_test',path=str(p),steps=[{}]))['passed'] is None
    assert p.read_bytes()==raw
    p.write_bytes(raw+b'changed')
    await call('sim_step',session=sid,steps=[{}],fail=True)
    await call('sim_close',session=sid)
    await call('sim_signals',session=sid,fail=True)
    bench=Path(temp)/'bench.psl'
    await call('create_pixel12_fbd',destination=str(bench),**json.loads((root/'pixel12_demo.json').read_text(encoding='utf8')))
    result=await call('sim_test',path=str(bench),steps=[dict(inputs={'DIN0':True,'AIN0':320},cycles=60,expect={'DOUT0':False,'AOUT0':0,'lcd0':'ПИКСЕЛЬ'})])
    assert result['passed'],result
    print('Transport, I/O, overrides, rollback, isolation, source guard, bench OK')
    if len(sys.argv)>1:
     src=Path(sys.argv[1]).resolve()
     copy=Path(temp)/'alone.psl';copy.write_bytes(src.read_bytes())
     scenario=json.loads(src.with_suffix('.scenario.json').read_text(encoding='utf-8-sig'))
     result=await call('sim_test',path=str(copy),**scenario)
     assert result['passed'] and result['sha256']==hashlib.sha256(src.read_bytes()).hexdigest()
     print('Scenario OK',result['assertions'],result['steps'][-1]['ms'])
     src.with_suffix('.simulation.json').write_text(json.dumps(result,indent=2,ensure_ascii=False),encoding='utf8')
if __name__=='__main__':asyncio.run(main())
