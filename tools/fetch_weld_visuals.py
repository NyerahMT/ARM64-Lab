"""Download licensed weld lab art and generate original DC-like audio.
Source downloads are validated; no unlicensed video/CAD/audio is bundled."""
import hashlib, io, json, math, pathlib, random, struct, time, urllib.request, wave, zipfile
ROOT=pathlib.Path(__file__).resolve().parents[1]/"game/assets/generated/weld"
ROOT.mkdir(parents=True,exist_ok=True)
UA="SelfMade-WeldLab/0.12.2 (https://github.com/NyerahMT/ARM64-Lab)"
records=[]
def read(url):
    for attempt in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url,headers={"User-Agent":UA}),timeout=70) as r:
                data=r.read(40*1024*1024+1)
            if len(data)>40*1024*1024:raise ValueError("oversize download")
            return data
        except Exception:
            if attempt==2:raise
            time.sleep(2**attempt)
def record(name,raw,url,license,source):
    (ROOT/name).write_bytes(raw)
    records.append(dict(path=name,download=url,source=source,license=license,sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw)))
    print("WELD ASSET READY",name,len(raw),flush=True)
def glb(raw):
    assert raw[:4]==b"glTF" and len(raw)>20
    version,total=struct.unpack_from("<II",raw,4)
    assert version==2 and total==len(raw)
    size,kind=struct.unpack_from("<II",raw,12)
    assert kind==0x4e4f534a and size+20<=len(raw)
    j=json.loads(raw[20:20+size])
    assert j.get("meshes")
    assert not any(x.get("uri") and not x["uri"].startswith("data:") for x in j.get("images",[])+j.get("buffers",[]))
    return j
page="https://vinish.dev/free-3d-models/metal-shop-and-welding"
for slug in ("tig-welder","welding-table","welding-screen","steel-stock-rack","auto-darkening-welding-helmet"):
    url="https://vinish-models.pages.dev/metal-shop-and-welding/"+slug+".glb"
    raw=read(url);glb(raw);record(slug+".glb",raw,url,"CC BY 4.0 — vinish.dev",page)
# Generic GMAW robot is a library/visual reference, not the active GTAW head.
robot="arc-welding-robot-with-hollow-wrist-and-torch-neutral-pose-04748c5c"
url="https://www.innerscene.com/api/library/"+robot+"/download"
try:
    raw=read(url);glb(raw);record("robot.glb",raw,url,"CC0","https://www.innerscene.com/tools/library/3d-parts/"+robot)
except Exception as e:
    print("OPTIONAL ROBOT ASSET UNAVAILABLE",str(e),flush=True)
# Resolve official Poly Haven 1K HDR metadata and integrity fields.
meta=json.loads(read("https://api.polyhaven.com/files/workshop"))
if isinstance(meta.get("data"),dict):meta=meta["data"]
rec=meta["hdr"]["1k"]["hdr"]
raw=read(rec["url"])
assert raw.startswith((b"#?RADIANCE",b"#?RGBE"))
if rec.get("md5"):assert hashlib.md5(raw).hexdigest()==rec["md5"]
if rec.get("size"):assert len(raw)==rec["size"]
record("workshop.hdr",raw,rec["url"],"CC0","https://polyhaven.com/a/workshop")
url="https://ambientcg.com/get?file=Metal009_1K-JPG.zip"
with zipfile.ZipFile(io.BytesIO(read(url))) as z:
    for suffix,name in [("_Color.jpg","steel_color.jpg"),("_Roughness.jpg","steel_roughness.jpg"),("_NormalGL.jpg","steel_normal.jpg")]:
        matches=[n for n in z.namelist() if n.lower().endswith(suffix.lower())]
        assert len(matches)==1,(suffix,z.namelist())
        raw=z.read(matches[0]);assert raw[:2]==b"\xff\xd8"
        record(name,raw,url,"CC0","https://ambientcg.com/view?id=Metal009")
# Seamless deterministic noise loops, not recordings. DC-like broad hiss,
# no 50/60 Hz or polarity-switching buzz. Separate arc and gas voices.
def audio(name,arc):
    rate=24000;n=rate*6;rng=random.Random(443 if arc else 114)
    samples=[rng.uniform(-1,1) for _ in range(n)]
    low=0;mid=0;out=[]
    for i in range(n):
        x=samples[i];low+=.025*(x-low);mid+=.19*(x-mid)
        s=(x-mid)*(.19 if arc else .065)+(mid-low)*(.25 if arc else .105)
        if arc:s*=.86+.14*math.sin(2*math.pi*3*i/n)+.06*math.sin(2*math.pi*17*i/n)
        edge=min(1,i/320,(n-1-i)/320)
        out.append(int(max(-1,min(1,s*edge))*32767))
    with wave.open(str(ROOT/name),"wb") as f:
        f.setnchannels(1);f.setsampwidth(2);f.setframerate(rate);f.writeframes(struct.pack("<"+"h"*n,*out))
    raw=(ROOT/name).read_bytes();record(name,raw,"generated","Original synthesized audio","Self Made")
audio("dc_arc.wav",True);audio("gas.wav",False)
(ROOT/"provenance.json").write_text(json.dumps(records,indent=2))
(ROOT/"CREDITS.txt").write_text("\n".join(f'{r["path"]}: {r["license"]} — {r["source"]}' for r in records)+"\n")
print("WELD VISUAL ASSETS PASS",len(records),flush=True)
