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
def api(slug):
    data=json.loads(get("https://api.polyhaven.com/files/"+slug))
    if isinstance(data.get("data"),dict):data=data["data"]
    print("METADATA",slug,"keys:",", ".join(sorted(data)),flush=True)
    return data
manifest=[]
def fetch(rec,target):
    target.parent.mkdir(parents=True,exist_ok=True)
    valid=lambda b: (not rec.get("size") or len(b)==rec["size"]) and (not rec.get("md5") or hashlib.md5(b).hexdigest()==rec["md5"])
    if target.exists() and valid(target.read_bytes()):b=target.read_bytes()
    else:
        b=get(rec["url"])
        if not valid(b):raise RuntimeError("Asset integrity failed: "+str(target))
        target.write_bytes(b)
    print("FILE READY",target.relative_to(ROOT),len(b),"bytes",flush=True)
    manifest.append({"path":str(target.relative_to(ROOT)),"url":rec["url"],"sha256":hashlib.sha256(b).hexdigest(),"license":"CC0","bytes":len(b)})
    return b
def select(data,aliases,formats,slug):
    for key in aliases:
        if key not in data:continue
        for resolution in ("1k","2k","4k"):
            item=data[key].get(resolution,{})
            for ext in formats:
                if isinstance(item.get(ext),dict) and "url" in item[ext]:
                    print("SELECT",slug,key,resolution,ext,flush=True)
                    return item[ext],ext
    raise RuntimeError(f"{slug}: no supported map {aliases}; available keys {list(data)}")
for slug in ("concrete_floor","painted_plaster_wall","asphalt_floor"):
    data=api(slug)
    for aliases,short in ((("diffuse","diff","albedo","color"),"color"),(("nor_gl","normal_gl"),"normal"),(("rough","roughness"),"rough")):
        rec,ext=select(data,aliases,("jpg","png"),slug)
        fetch(rec,ROOT/slug/(short+"."+ext))
for slug in ("metal_tool_chest","tool_cart","steel_frame_shelves_02","ratchet_wrench"):
    data=api(slug)
    rec,_=select(data,("gltf",),("gltf",),slug)
    d=ROOT/slug
    b=fetch(rec,d/"model.gltf")
    dependencies=rec.get("include",{})
    if not isinstance(dependencies,dict):raise RuntimeError("Unexpected glTF include format "+slug)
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
(ROOT/"credits.txt").write_text("CC0 assets from Poly Haven: https://polyhaven.com/\\n"+"\\n".join("https://polyhaven.com/a/"+s for s in ("concrete_floor","painted_plaster_wall","asphalt_floor","metal_tool_chest","tool_cart","steel_frame_shelves_02","ratchet_wrench"))+"\\n")
(ROOT/"manifest.json").write_text(json.dumps(manifest,indent=2))
print("ASSET INTEGRITY PASS",len(manifest), "files")
