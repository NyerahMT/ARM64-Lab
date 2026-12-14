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
    keys={k.casefold():k for k in data}
    for alias in aliases:
        key=keys.get(alias.casefold())
        if key is None or not isinstance(data[key],dict):continue
        resolutions={k.casefold():v for k,v in data[key].items()}
        for resolution in ("1k","2k","4k"):
            item=resolutions.get(resolution,{})
            if not isinstance(item,dict):continue
            item={k.casefold():v for k,v in item.items()}
            for ext in formats:
                if isinstance(item.get(ext),dict) and "url" in item[ext]:
                    print("SELECT",slug,key,resolution,ext,flush=True)
                    return item[ext],ext
    raise RuntimeError(f"{slug}: no supported map {aliases}; available keys {list(data)}")

TEXTURES=("concrete_floor","painted_plaster_wall","asphalt_floor","wood_table","grass_path_3","white_planks_clean","roof_slates_03")
MODELS=("metal_tool_chest","tool_cart","steel_frame_shelves_02","ratchet_wrench","painted_wooden_table","bench_vice_01","boombox","clipboard","small_oil_can_01","old_tyre","cardboard_box_01","cleaner_tin_01")
MAPS=((("diffuse","diff","albedo","color"),"color"),(("nor_gl","normal_gl"),"normal"),(("rough","roughness"),"rough"))

def self_test():
    # Reproduce exact capitalization in the failed live runner response.
    rec={"url":"https://example.invalid/test.jpg"}
    fixture={"Diffuse":{"1k":{"jpg":rec}},"Rough":{"2K":{"PNG":rec}},"nor_gl":{"1k":{"jpg":rec}}}
    assert select(fixture,MAPS[0][0],("jpg","png"),"fixture")== (rec,"jpg")
    assert select(fixture,MAPS[2][0],("jpg","png"),"fixture")== (rec,"png")
    assert select(fixture,MAPS[1][0],("jpg","png"),"fixture")== (rec,"jpg")
    assert select({"glTF":{"1k":{"GLTF":rec}}},("gltf",),("gltf",),"fixture")== (rec,"gltf")
    try:select(fixture,("missing",),("jpg",),"fixture")
    except RuntimeError:pass
    else:raise AssertionError("Missing map accepted")
    print("ASSET PARSER REGRESSION PASS")

def main():
    self_test()
    # Resolve every manifest before transferring the large files; report all errors at once.
    plan=[];errors=[]
    for slug in TEXTURES+MODELS:
        try:
            data=api(slug)
            if slug in TEXTURES:
                for aliases,short in MAPS:
                    rec,ext=select(data,aliases,("jpg","png"),slug)
                    plan.append((slug,rec,ROOT/slug/(short+"."+ext),False))
            else:
                rec,_=select(data,("gltf",),("gltf",),slug)
                if not isinstance(rec.get("include",{}),dict):raise RuntimeError("Unexpected glTF include format")
                plan.append((slug,rec,ROOT/slug/"model.gltf",True))
        except Exception as exc:
            errors.append(f"{slug}: {exc}")
    if errors:raise RuntimeError("Manifest preflight failures:\n"+"\n".join(errors))
    print("ALL MANIFESTS PASS",len(plan),"primary files",flush=True)
    for slug,rec,target,is_model in plan:
        data=fetch(rec,target)
        if not is_model:continue
        dependencies=rec.get("include",{})
        d=target.parent
        for name,dep in dependencies.items():
            rel=pathlib.PurePosixPath(urllib.parse.unquote(name))
            if rel.is_absolute() or ".." in rel.parts:raise RuntimeError("Unsafe dependency path")
            fetch(dep,d/rel)
        gltf=json.loads(data)
        assert gltf["asset"]["version"].startswith("2")
        for item in gltf.get("buffers",[])+gltf.get("images",[]):
            uri=item.get("uri","")
            if uri and not uri.startswith("data:") and not (d/urllib.parse.unquote(uri)).is_file():
                raise RuntimeError("Missing glTF dependency "+slug+" "+uri)
        print("MODEL READY",slug,flush=True)
    (ROOT/"credits.txt").write_text("CC0 assets from Poly Haven: https://polyhaven.com/\n"+"\n".join("https://polyhaven.com/a/"+s for s in TEXTURES+MODELS)+"\n")
    (ROOT/"manifest.json").write_text(json.dumps(manifest,indent=2))
    print("ASSET INTEGRITY PASS",len(manifest),"files")

if __name__=="__main__":
    import sys
    if "--self-test" in sys.argv:self_test()
    else:main()
