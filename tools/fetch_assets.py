"""Fetch a small explicit CC0 allowlist. Never substitute primitive proxies."""
import hashlib,json,pathlib,urllib.request,urllib.parse,time
ROOT=pathlib.Path(__file__).resolve().parents[1]/"game/assets/generated"
ROOT.mkdir(parents=True,exist_ok=True)
UA="NyerahWorks-SelfMade-AssetPipeline/0.1 (+https://github.com/NyerahMT/ARM64-Lab)"
def get(url):
    for attempt in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url,headers={"User-Agent":UA}),timeout=90) as r:return r.read()
        except Exception:
            if attempt==2:raise
            time.sleep(2**attempt)
def api(slug):return json.loads(get("https://api.polyhaven.com/files/"+slug))
manifest=[]
def fetch(rec,target):
    target.parent.mkdir(parents=True,exist_ok=True)
    valid=lambda b: (not rec.get("size") or len(b)==rec["size"]) and (not rec.get("md5") or hashlib.md5(b).hexdigest()==rec["md5"])
    if target.exists() and valid(target.read_bytes()):b=target.read_bytes()
    else:
        b=get(rec["url"])
        if not valid(b):raise RuntimeError("Asset integrity failed: "+str(target))
        target.write_bytes(b)
    manifest.append({"path":str(target.relative_to(ROOT)),"url":rec["url"],"sha256":hashlib.sha256(b).hexdigest(),"license":"CC0","bytes":len(b)})
    return b
def find_map(data,key):
    item=data[key]["1k"]
    for ext in ("jpg","png"):
        if ext in item:return item[ext]
    raise RuntimeError("No supported 1K texture for "+key)
for slug in ("concrete_floor","painted_plaster_wall","asphalt_floor"):
    data=api(slug)
    for key,short in (("diff","color"),("nor_gl","normal"),("rough","rough")):
        fetch(find_map(data,key),ROOT/slug/(short+".jpg" if "jpg" in data[key]["1k"] else short+".png"))
for slug in ("metal_tool_chest","tool_cart","steel_frame_shelves_02","ratchet_wrench"):
    data=api(slug)
    rec=data["gltf"]["1k"]["gltf"]
    d=ROOT/slug
    b=fetch(rec,d/"model.gltf")
    dependencies=rec.get("include",{})
    # Preserve glTF-relative paths; validate every external buffer/image.
    for name,dep in dependencies.items():
        rel=pathlib.PurePosixPath(urllib.parse.unquote(name))
        if rel.is_absolute() or ".." in rel.parts:raise RuntimeError("Unsafe dependency path")
        fetch(dep,d/rel)
    gltf=json.loads(b)
    for item in gltf.get("buffers",[])+gltf.get("images",[]):
        uri=item.get("uri","")
        if uri and not uri.startswith("data:") and not (d/urllib.parse.unquote(uri)).is_file():
            raise RuntimeError("Missing glTF dependency "+slug+" "+uri)
    print("MODEL READY",slug,flush=True)
(ROOT/"manifest.json").write_text(json.dumps(manifest,indent=2))
print("ASSET INTEGRITY PASS",len(manifest), "files")
