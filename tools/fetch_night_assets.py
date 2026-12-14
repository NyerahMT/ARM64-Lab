"""Explicit CC0 source allowlist; preserve source attribution and check binary data."""
import json, pathlib, hashlib, urllib.request, struct, subprocess, tempfile, time
ROOT=pathlib.Path(__file__).resolve().parents[1]/"game/assets/generated"
NIGHT=ROOT/"night";AUDIO=ROOT/"audio"
NIGHT.mkdir(parents=True,exist_ok=True);AUDIO.mkdir(parents=True,exist_ok=True)
records=[]
def fetch(url,target,kind):
    def valid(data):
        if kind=="glb":
            if len(data)<20 or data[:4]!=b"glTF":return False
            v,n=struct.unpack_from("<II",data,4)
            return v==2 and n==len(data)
        return len(data)>10000 and (data.startswith(b"ID3") or data[0]==255 and data[1]&224==224)
    if target.exists() and valid(target.read_bytes()):return target.read_bytes()
    for attempt in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url,headers={"User-Agent":"SelfMade/1.0 asset pipeline (https://github.com/NyerahMT/ARM64-Lab)"}),timeout=75) as r:
                data=r.read(24*1024*1024+1)
            if len(data)>24*1024*1024 or not valid(data):raise ValueError("Invalid "+kind+" "+url)
            target.write_bytes(data);return data
        except Exception as exc:
            if attempt==2:raise
            print("NIGHT ASSET RETRY",url,exc,flush=True);time.sleep(2**attempt)
def record(name,author,page,url,raw,derived):
    records.append(dict(name=name,author=author,source=page,download=url,license="CC0 1.0",sha256=hashlib.sha256(raw).hexdigest(),derived=derived))
page="https://www.innerscene.com/tools/library/3d-parts/cylinder-block-inline-4-73a55fc2"
url="https://www.innerscene.com/api/library/cylinder-block-inline-4-73a55fc2/download"
raw=fetch(url,NIGHT/"cylinder_block.glb","glb")
size,kind=struct.unpack_from("<II",raw,12)
assert kind==0x4e4f534a
doc=json.loads(raw[20:20+size])
assert doc.get("meshes") and not any(x.get("uri") and not x["uri"].startswith("data:") for x in doc.get("buffers",[])+doc.get("images",[]))
tris=sum(doc["accessors"][p.get("indices",p["attributes"]["POSITION"])]["count"]//3 for m in doc["meshes"] for p in m["primitives"] if p.get("mode",4)==4)
assert 0<tris<=50000
record("Cylinder block, inline-4","Innerscene",page,url,raw,["cylinder_block.glb"])
print("NIGHT BLOCK READY",len(raw),"bytes",tris,"triangles",flush=True)
for name,author,page,url,outputs in [
    ("Rain in the Gutter Loop","Ogrebane","https://opengameart.org/content/rain-gutter-loop","https://opengameart.org/sites/default/files/rain-gutter-loop_0.mp3",[("rain_out","highpass=f=100,lowpass=f=9000"),("rain_roof","highpass=f=70,lowpass=f=1300")]),
    ("Jazzy blues","LushoGames","https://opengameart.org/content/jazzy-blues","https://opengameart.org/sites/default/files/blues_0.mp3",[("radio_blues","highpass=f=160,lowpass=f=4200")]),
]:
    with tempfile.TemporaryDirectory() as tmp:
        path=pathlib.Path(tmp)/"source.mp3";raw=fetch(url,path,"mp3")
        for output,filter_ in outputs:
            dest=AUDIO/(output+".wav")
            subprocess.run(["ffmpeg","-nostdin","-v","error","-y","-i",str(path),"-af",filter_,"-ac","1","-ar","24000","-c:a","pcm_s16le",str(dest)],check=True)
            assert dest.stat().st_size>48000
            print("NIGHT AUDIO READY",output,dest.stat().st_size,flush=True)
        record(name,author,page,url,raw,[n+".wav" for n,_ in outputs])
(NIGHT/"provenance.json").write_text(json.dumps(records,indent=2))
(NIGHT/"CREDITS.txt").write_text("\n".join(f'{r["name"]} by {r["author"]}, CC0, {r["source"]}' for r in records)+"\n")
print("NIGHT ASSETS PASS",len(records),flush=True)
