"""Separate numerical integrity from bead-quality evidence.
Read Windows smoke log; audit deep fixture geometry. Thresholds below are
engineering screening targets, NOT qualified weld acceptance criteria."""
import json, math, re, sys
from pathlib import Path
def audit(text):
    out=[]
    pattern=r"WELD DEEP PROFILE pass=(\d+) capture=([\d.eE+-]+) deposited mm3=([\d.eE+-]+) section=\(([^)]*)\) samples mm=\[([^]]*)\]"
    for m in re.finditer(pattern,text):
        n,capture,volume=int(m[1]),float(m[2]),float(m[3])
        section=[float(x) for x in m[4].split(",")]
        h=[float(x) for x in m[5].split(",")]
        assert len(h)==69 and len(section)==4 and all(math.isfinite(v) for v in h+section)
        mid=len(h)//2
        # Excess above local neighbor mean, not a cap height specification.
        center_excess=h[mid]-(h[mid-1]+h[mid+1])/2
        out.append(dict(pass_index=n,capture=capture,volume_mm3=volume,
            added_area_mm2=section[0],remaining_area_mm2=section[1],
            erosion_mm=section[3],center_cell_excess_mm=center_excess,
            capture_screen=capture>=.85,erosion_screen=section[3]<=.25,
            center_cell_screen=abs(center_excess)<=.15))
    if len(out)!=2:
        raise ValueError("expected two deep-groove profiles")
    return out
if __name__=="__main__":
    result=audit(Path(sys.argv[1]).read_text(encoding="utf-8-sig",errors="replace"))
    print(json.dumps(result,indent=2))
    print("WELD QUALITY AUDIT", "PASS" if all(p[k] for p in result for k in ("capture_screen","erosion_screen","center_cell_screen")) else "FAIL - existing model not release-quality")
    # Report-only until reference solver is integrated; do not confuse
    # packaging success with geometric fidelity.
