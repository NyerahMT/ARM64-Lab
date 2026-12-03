"""Link multiple existing AOT translation units into one native dispatcher.

No guest bytes are embedded in this tool. Callers supply a byte-verified
instruction map. Generated game derivatives belong in a private build only.
"""
from collections import defaultdict
from pathlib import Path
import hashlib,json,re
import mxb_demo_auto_translate as auto

SYMBOL=re.compile(r"\bmxb_auto_(?:step|run)(?:_[0-9]+)?\b")
def generate(ins,output,*,group_nodes=32768,shard_nodes=2048):
    if not 1<=group_nodes<=auto.MAX_NODES or not 1<=shard_nodes<=auto.MAX_SHARD_NODES:
        raise ValueError("AOT group geometry")
    root=Path(output)
    root.mkdir(mode=0o700,parents=True,exist_ok=False)
    ordered=sorted(ins)
    if not ordered:raise ValueError("empty verified instruction inventory")
    pages=defaultdict(list);files=[];accepted=set();rejected=0
    for group in range(0,len(ordered),group_nodes):
        rows={p:ins[p] for p in ordered[group:group+group_nodes]}
        selected,deferred,report=auto.plan(rows,max_nodes=group_nodes)
        if deferred:raise RuntimeError("unexpected deferred translation")
        rejected+=len(rows)-len(selected)
        if not selected:continue
        unit=len({u for ranges in pages.values() for _,u in ranges})
        prefix=f"mxb_unit_{unit:03d}_"
        shards,dispatch=auto.generate_shards(rows,selected,shard_nodes)
        for i,source in enumerate([*shards,dispatch]):
            path=root/f"unit-{unit:03d}-{i:04d}.c"
            path.write_text(SYMBOL.sub(lambda m:prefix+m.group(0),source),encoding="utf-8")
            files.append(path)
        if accepted & selected:raise RuntimeError("duplicate module ownership")
        accepted.update(selected)
        last={}
        for pc in sorted(selected):last[pc>>12]=pc
        for page,pc in last.items():pages[page].append((pc,unit))
    if not accepted:raise RuntimeError("no supported original instructions")
    units=sorted({u for ranges in pages.values() for _,u in ranges})
    out=['#include "mxb_observed_runtime.h"\n']
    out.extend(f"extern int mxb_unit_{u:03d}_mxb_auto_step(mxb_observed_cpu*);\n" for u in units)
    out.append("int mxb_auto_step(mxb_observed_cpu*s){if(!s)return -1;switch(s->rip>>12){\n")
    for page,ranges in sorted(pages.items()):
        out.append(f"case UINT64_C({page}):\n")
        for last,u in ranges[:-1]:
            out.append(f"if(s->rip<=UINT64_C({last}))return mxb_unit_{u:03d}_mxb_auto_step(s);\n")
        out.append(f"return mxb_unit_{ranges[-1][1]:03d}_mxb_auto_step(s);\n")
    out.append("default:return 2;}}\n")
    path=root/"dispatch-all.c";path.write_text("".join(out),encoding="utf-8");files.append(path)
    report=dict(schema=1,decoded_pcs=len(ins),translated_candidates=len(accepted),
        unsupported_candidates=rejected,modules=len(units),translation_units=len(files),
        source_sha256={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in files},
        actual_game_executed=False)
    (root/"plan.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    return report,accepted
