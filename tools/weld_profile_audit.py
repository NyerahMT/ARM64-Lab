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
        center_span={str(k):h[mid]-(h[mid-k]+h[mid+k])/2 for k in (1,2,3,4)}
        out.append(dict(pass_index=n,capture=capture,volume_mm3=volume,
            added_area_mm2=section[0],remaining_area_mm2=section[1],
            erosion_mm=section[3],center_cell_excess_mm=center_excess,center_span_excess_mm=center_span,
            capture_screen=capture>=.85,erosion_screen=section[3]<=.25,
            center_cell_screen=abs(center_excess)<=.15))
    if len(out)!=2:
        raise ValueError("expected two deep-groove profiles")
    return out
def decode_log(raw):
    """Windows PowerShell Tee-Object writes UTF-16LE with a BOM;
    PowerShell Core and Linux normally write UTF-8."""
    if raw.startswith((b"\xff\xfe",b"\xfe\xff")):
        return raw.decode("utf-16")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig")
    if b"\x00" in raw[:4096]:
        encoding="utf-16-le" if raw[1:4096:2].count(0)>raw[:4096:2].count(0) else "utf-16-be"
        return raw.decode(encoding)
    return raw.decode("utf-8")

def self_test():
    samples=",".join(["0.0"]*69)
    fixture="\r\n".join(
        f"WELD DEEP PROFILE pass={n} capture={c} deposited mm3=10.0 section=(1.0, 2.0, 0.0, 0.3) samples mm=[{samples}]"
        for n,c in ((1,.939),(2,.583))
    )
    for encoding in ("utf-8","utf-8-sig","utf-16","utf-16-le","utf-16-be"):
        result=audit(decode_log(fixture.encode(encoding)))
        assert len(result)==2 and result[0]["capture_screen"] and not result[1]["capture_screen"]
        assert not result[0]["erosion_screen"]
    print("WELD AUDIT READER PASS UTF-8/UTF-16 with and without BOM")

if __name__=="__main__":
    self_test()
    result=audit(decode_log(Path(sys.argv[1]).read_bytes()))
    print(json.dumps(result,indent=2))
    print("WELD QUALITY AUDIT", "PASS" if all(p[k] for p in result for k in ("capture_screen","erosion_screen","center_cell_screen")) else "FAIL - existing model not release-quality")
    # Report-only until reference solver is integrated; do not confuse
    # packaging success with geometric fidelity.
