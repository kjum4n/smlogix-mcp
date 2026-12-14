"""Build and simulate a PIXEL clock-only graph, without writing to hardware."""
from pathlib import Path
import tempfile
from pixel import build_fbd
from simulator import load_model
from vendor import roundtrip

def test():
    blocks=[]
    for j,(code,values) in enumerate([
        (4097,{'0':True,'2':29,'3':2,'4':2028}),
        (2305,{'0':True,'2':23,'3':59,'4':59}),
        (4096,{'0':True}),(2304,{})]):
        blocks.append(dict(alias=f'b{j}',code=code,x=100000+300*j,y=100000,values=values))
    with tempfile.TemporaryDirectory() as tmp:
        p=Path(tmp)/'calendar.psl'
        result=build_fbd(str(p),blocks,[])
        assert roundtrip(str(p),result['sha256'],'')['passed']
        info,model=load_model(p,100)
        assert model,info
        watch=['2:1','2:2','2:3','3:0','3:1','3:2']
        before=dict(zip(watch,[29,2,2028,23,59,59]))
        after=dict(zip(watch,[1,3,2028,0,0,0]))
        result=model.run([dict(cycles=2,expect=before),dict(cycles=9,expect=after)],watch)
        assert result['passed'],result['failures']
        print('Calendar roundtrip, leap day and midnight OK')

if __name__=='__main__':test()
