"""Generate only the synthetic AOT acceptance fixture for Apple builds.

Production game-derived C is intentionally excluded from public CI and source
control. This fixture exercises the existing translator, guest state ABI,
checked memory, calls, service returns, and unknown-PC rejection.
"""
import argparse
from pathlib import Path
import mxb_ios_aot_modules as modules

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    ins={
        0x1000:(bytes.fromhex("b878563412"),"mov","eax, 0x12345678"),
        0x1005:(bytes.fromhex("8901"),"mov","dword ptr [rcx], eax"),
        0x1007:(bytes.fromhex("e8f40f0000"),"call","0x2000"),
        0x100c:(bytes.fromhex("8b11"),"mov","edx, dword ptr [rcx]"),
        0x100e:(bytes.fromhex("90"),"nop",""),
    }
    report,selected=modules.generate(ins,a.output,group_nodes=2,shard_nodes=1)
    if selected!=set(ins) or report["modules"]!=3:raise RuntimeError("multi-module AOT plan incomplete")
    fixture=Path(__file__).resolve().parents[1]/"tests/mxb_observed_aot_smoke.c"
    source=fixture.read_text(encoding="utf-8")
    if source.count("int main(void){")!=1 or source.count("static unsigned calls;")!=1:
        raise RuntimeError("unexpected AOT fixture interface")
    source=source.replace("int main(void){","int mxb_ios_aot_self_test(void){\n    calls=0;",1)
    (a.output/"ios_aot_fixture.c").write_text(source,encoding="utf-8")
    print(f"APPLE_AOT_FIXTURE_GENERATED modules={report['modules']} instructions={len(selected)} synthetic_only=1")

if __name__=="__main__":main()
