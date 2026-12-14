"""Offline integration test on a new disposable PIXEL12 project."""
from pathlib import Path
import json,tempfile,zipfile,sys
from server import commands
from core import digest
from pixel import inspect,channels
from sheet import load

def test(folder):
    recipe=json.loads(Path(__file__).with_name('pixel12_demo.json').read_text(encoding='utf8'))
    p=folder/'PIXEL12_bench.psl'
    result=commands['create_pixel12_fbd'](str(p),**recipe)
    sha=result['sha256']
    initial=inspect(p)
    assert len(initial['channels'])==17 and not initial['graph']['warnings']
    def signature(path):
        _,b,bs,ws=load(path)
        ports=sorted((c['channel'],c['id'],c['x'],c['y'],c['connections']) for c in inspect(path)['channels'])
        values=sorted(json.dumps({k:v for k,v in f.items() if k!='index'},sort_keys=True) for f in inspect(path)['functions'])
        return ports,values
    with tempfile.TemporaryDirectory() as temp:
        q=Path(temp)/'input.psl';q.write_bytes(p.read_bytes())
        rt=commands['native_roundtrip'](str(q),sha,'checked')
        assert rt['passed'],rt
        actual=signature(rt['copy']['path'])
        assert signature(p)==actual,(signature(p),actual)
        del rt['copy']
        archive=Path(temp)/'artifacts.zip'
        report=commands['compile_psl'](str(p),sha,str(archive))
        assert report['passed'],report
        with zipfile.ZipFile(archive) as z:
            strings=z.read('load_files.tss').decode('cp1251')
            assert 'ПИКСЕЛЬ  СТЕНД' in strings and '%.1f' in strings
            assert len(z.read('load_files.eep'))==4
        del report['archive']
        for blocks,links in [([recipe['blocks'][0]]*2,[]),
            (recipe['blocks'],[dict(source='DIN0:0',target='zero:0')]),
            ([dict(code=2049,x=99900,y=99900,alias='bad',format='%n')],[]),
            ([dict(channel='AIN9',x=100000,y=100000)],[]),
            ([dict(code=2561,x=99900,y=99900,alias='bad',values={'15':3})],[])]:
            dst=Path(temp)/'invalid.psl'
            try:commands['create_pixel12_fbd'](str(dst),blocks,links)
            except Exception:assert not dst.exists()
            else:raise AssertionError('Invalid input accepted')
        try:commands['create_pixel12_fbd'](str(p),**recipe)
        except Exception:assert digest(p.read_bytes())==sha
        else:raise AssertionError('Existing project overwritten')
    print(initial['graph'],report['sizes'],strings)
    p.with_suffix('.json').write_text(json.dumps(dict(inspection=initial,roundtrip=rt,build=report,strings=strings),ensure_ascii=False,indent=2),encoding='utf8')

if __name__=='__main__':
    if len(sys.argv)>1:test(Path(sys.argv[1]).resolve())
    else:
        with tempfile.TemporaryDirectory() as d:test(Path(d))
