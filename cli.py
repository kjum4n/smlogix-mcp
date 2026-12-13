"""Single offline tool invocation. No arbitrary Python or shell command evaluation."""
import json,sys
from server import commands

if __name__=='__main__':
    sys.stdout.reconfigure(encoding='utf-8')
    try:
        if len(sys.argv)==1:
            result={k:fn.__doc__ for k,fn in commands.items()}
        else:
            tool=sys.argv[1]
            if tool not in commands:raise ValueError('Unknown tool')
            params=json.loads(sys.stdin.buffer.read().decode('utf-8-sig') or '{}')
            result=commands[tool](**params)
        print(json.dumps(result,ensure_ascii=False,indent=2))
    except Exception as exc:
        print(json.dumps({'error':str(exc)},ensure_ascii=False))
        sys.exit(1)
