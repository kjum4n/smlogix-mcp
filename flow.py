"""Bounded control regions for the offline interpreter."""
from graphlib import TopologicalSorter
from core import require

START,END=3333,3334

def schedule(nodes,ops,deps,owners):
    """Collapse each pair to a single task, then sort dependencies per region."""
    if not any(c in (START,END) for c,_ in ops.values()):
        return list(TopologicalSorter(deps).static_order()),{}
    stack=[]
    groups={None:[]}
    regions={}
    paths={}
    for i,(c,a) in ops.items():
        paths[i]=tuple(stack)+(i,)
        parent=stack[-1] if stack else None
        if c==END:
            link=a[0]
            seen=set()
            while link in owners and ops[owners[link]][0]<0:
                require(link not in seen,'Cyclic control terminal')
                seen.add(link)
                link=ops[owners[link]][1][0]
            require(stack and link==f'{parent}:4',f'{i}: unmatched EndFor/EndIf or missing from -> to')
            is_if=nodes[parent]['pins'][1]['label'].casefold()=='condition'
            require(('endif' if is_if else 'endfor') in nodes[i]['name'].casefold().replace(' ',''),
                    f'{i}: unknown or mismatched end marker')
            regions[parent]=(i,is_if)
            stack.pop()
        else:
            groups[parent].append(i)
            if c==START:
                require(len(stack)<24,'Excessive control depth')
                require(nodes[i]['pins'][1]['label'].casefold() in ('condition','en'),'Unknown opener')
                stack.append(i)
                groups[i]=[]
    require(not stack,'Unclosed control region')
    graphs={g:{i:set() for i in members} for g,members in groups.items()}
    for i,(c,a) in ops.items():
        for value in a:
            if value not in owners:continue
            source=owners[value]
            left,right=paths[source],paths[i]
            j=0
            while j<min(len(left),len(right)) and left[j]==right[j]:j+=1
            if j==len(left):
                require(source!=i or source not in deps[i],'Self-dependent signal')
                continue
            require(j<len(right),'Control condition depends on its own body')
            group=left[j-1] if j else None
            graph=graphs[group]
            if right[j] not in graph:continue  # closing marker executes after its body
            if source in deps[i] or len(left)!=len(right) or left[:-1]!=right[:-1]:
                graph[right[j]].add(left[j])
    orders={g:list(TopologicalSorter(graph).static_order()) for g,graph in graphs.items()}
    return orders[None],{i:(end,is_if,orders[i]) for i,(end,is_if) in regions.items()}
