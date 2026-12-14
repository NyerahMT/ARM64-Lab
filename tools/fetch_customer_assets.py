"""Download licensed original source GLBs, record provenance; no substitute meshes."""
import hashlib, json, pathlib, struct, time, urllib.request, subprocess, tempfile
ROOT=pathlib.Path(__file__).resolve().parents[1]/"game/assets/generated/customer"
ROOT.mkdir(parents=True,exist_ok=True)
ASSETS=[
 ("flange","Pipe Flange","3D Assets","https://3dassets.dev/assets/scavengers-loot-library-pipe-flange-82abc2e2","https://cdn.3dassets.dev/assets/2571/v1/model.glb",5000),
 ("tray","Magnetic Parts Tray","3D Assets","https://3dassets.dev/assets/salvage-and-repair-workshop-magnetic-parts-tray-6d810927","https://cdn.3dassets.dev/assets/25444/v1/model.glb",5000),
 ("brush_set","Dustpan and Brush","Grab3D","https://grab3d.com/models/props/dustpan/","https://grab3d.com/dl/dustpan/dustpan.glb",20000),
]
def check(raw,limit):
    assert len(raw)>20 and raw[:4]==b"glTF"
    version,size=struct.unpack_from("<II",raw,4)
    assert version==2 and size==len(raw)
    length,kind=struct.unpack_from("<II",raw,12)
    assert kind==0x4e4f534a and 20+length<=len(raw)
    d=json.loads(raw[20:20+length])
    assert d.get("meshes") and not any(x.get("uri") and not x["uri"].startswith("data:") for x in d.get("buffers",[])+d.get("images",[]))
    tris=sum(d["accessors"][p.get("indices",p["attributes"]["POSITION"])]["count"]//3 for m in d["meshes"] for p in m["primitives"] if p.get("mode",4)==4)
    assert 0<tris<=limit, tris
    return tris,[n.get("name","") for n in d.get("nodes",[]) if "mesh" in n],d
# Godot 4.5.1 rejects KHR_mesh_quantization. Convert actual accessors using
# glTF Transform rather than deleting the required-extension declaration.
CONVERTER="@gltf-transform/cli@4.5.0"
def compatible(raw,slug,limit):
    before,_,doc=check(raw,limit)
    required=doc.get("extensionsRequired",[])
    if "KHR_mesh_quantization" not in required and "KHR_mesh_quantization" not in doc.get("extensionsUsed",[]):
        return raw,"unchanged"
    with tempfile.TemporaryDirectory(prefix="selfmade-gltf-") as tmp:
        source=pathlib.Path(tmp)/"source.glb";out=pathlib.Path(tmp)/"converted.glb"
        source.write_bytes(raw)
        subprocess.run(["npx","--yes","--package="+CONVERTER,"gltf-transform","dequantize",str(source),str(out)],check=True,timeout=300)
        converted=out.read_bytes()
    after,_,d=check(converted,limit)
    assert before==after,(slug,before,after)
    assert "KHR_mesh_quantization" not in d.get("extensionsRequired",[])+d.get("extensionsUsed",[]),slug
    for mesh in d["meshes"]:
        for prim in mesh["primitives"]:
            for name in ("POSITION","NORMAL","TANGENT"):
                if name in prim["attributes"]:
                    assert d["accessors"][prim["attributes"][name]]["componentType"]==5126,(slug,name)
    print("CUSTOMER DEQUANTIZE PASS",slug,before,"triangles preserved",flush=True)
    return converted,"Dequantized geometry using "+CONVERTER
records=[]
for slug,title,author,page,url,limit in ASSETS:
    dest=ROOT/(slug+".glb")
    # Always fetch the small original binaries so provenance never points to a
    # previously converted cache entry. Only compatible outputs enter Godot.
    for attempt in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url,headers={"User-Agent":"SelfMade/0.11 (https://github.com/NyerahMT/ARM64-Lab)"}),timeout=60) as r:raw=r.read(12*1024*1024+1)
            assert len(raw)<=12*1024*1024
            check(raw,limit)
            break
        except Exception as e:
            if attempt==2:raise
            print("CUSTOMER ASSET RETRY",slug,e,flush=True);time.sleep(2**attempt)
    converted,modification=compatible(raw,slug,limit)
    tris,nodes,doc=check(converted,limit)
    assert "KHR_mesh_quantization" not in doc.get("extensionsRequired",[])
    dest.write_bytes(converted)
    records.append(dict(name=title,author=author,source=page,download=url,license="CC0 1.0",license_url="https://creativecommons.org/publicdomain/zero/1.0/",source_sha256=hashlib.sha256(raw).hexdigest(),sha256=hashlib.sha256(converted).hexdigest(),triangles=tris,bytes=len(converted),mesh_nodes=nodes,modifications=modification))
    print("CUSTOMER ASSET READY",slug,tris,nodes,doc.get("extensionsRequired",[]),flush=True)
(ROOT/"provenance.json").write_text(json.dumps(records,indent=2))
(ROOT/"CREDITS.txt").write_text("\n".join(f'{r["name"]} by {r["author"]}, CC0, {r["source"]}; {r["modifications"]}' for r in records)+"\n")
print("CUSTOMER ASSETS PASS",len(records),flush=True)
