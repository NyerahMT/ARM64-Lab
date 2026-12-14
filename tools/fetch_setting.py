"""Acquire explicitly licensed exterior scenes; verify GLB header, embedded assets and mesh budget."""
import hashlib, json, pathlib, struct, urllib.request, urllib.parse, re, html
ROOT=pathlib.Path(__file__).resolve().parents[1]/"game/assets/generated/setting"
ROOT.mkdir(parents=True,exist_ok=True)
UA="SelfMade-AssetPipeline/0.3 (+https://github.com/NyerahMT/ARM64-Lab)"
ASSETS=[
 ("ranch-house","Ranch House","https://vinish.dev/free-3d-models/suburban-houses","https://vinish-models.pages.dev/suburban-houses/ranch-house.glb",25000),
 ("suburban-house-row","Suburban House Row","https://vinish.dev/free-3d-models/town-and-suburb-scenes/american-suburb-street","https://locations.vinish.dev/american-suburb-street/suburban-house-row.glb",150000),
]
def read(url):
    with urllib.request.urlopen(urllib.request.Request(url,headers={"User-Agent":UA}),timeout=60) as r:
        return r.read(32*1024*1024+1)
def validate(raw,limit):
    if len(raw)<20 or raw[:4]!=b"glTF":raise ValueError("not a GLB")
    version,total=struct.unpack_from("<II",raw,4)
    if version!=2 or total!=len(raw):raise ValueError("invalid GLB container")
    size,kind=struct.unpack_from("<II",raw,12)
    if kind!=0x4e4f534a or 20+size>len(raw):raise ValueError("missing JSON chunk")
    data=json.loads(raw[20:20+size])
    if not data.get("meshes"):raise ValueError("no meshes")
    if any(x.get("uri") and not x["uri"].startswith("data:") for x in data.get("buffers",[])+data.get("images",[])):raise ValueError("external dependencies")
    tris=0
    for mesh in data["meshes"]:
        for prim in mesh.get("primitives",[]):
            if prim.get("mode",4)==4:
                index=prim.get("indices",prim.get("attributes",{}).get("POSITION"))
                if index is not None:tris+=data["accessors"][index]["count"]//3
    if not 0<tris<=limit:raise ValueError(f"mesh budget exceeded: {tris}")
    return tris
def candidates(page,slug,direct):
    # Provider pages publish the real GLB locations; only use same-owner asset hosts.
    yield direct
    try:
        source=html.unescape(read(page).decode("utf-8","replace")).replace("\\/","/")
        for url in re.findall(r'https?://[^\s"\'<>\\]+\.glb(?:\?[^\s"\'<>\\]*)?',source,re.I):
            host=urllib.parse.urlparse(url).hostname or ""
            if host in ("vinish-models.pages.dev","locations.vinish.dev","vinish.dev") and slug.replace("-","") in urllib.parse.urlparse(url).path.replace("-","").replace("_","").lower() and url!=direct:
                yield url
    except Exception as e:print("PAGE DISCOVERY",slug,str(e),flush=True)
records=[]
for slug,title,page,direct,limit in ASSETS:
    target=ROOT/(slug+".glb")
    errors=[]
    # The publisher's .webp previews and documented GLB names identify the initial URLs.
    for url in candidates(page,slug,direct):
        try:
            raw=read(url);tris=validate(raw,limit);target.write_bytes(raw)
            records.append({"name":title,"path":target.name,"source":page,"download":url,"author":"vinish.dev","license":"CC BY 4.0","license_url":"https://creativecommons.org/licenses/by/4.0/","modifications":"scene placement and tree instances","sha256":hashlib.sha256(raw).hexdigest(),"triangles":tris,"bytes":len(raw)})
            print("SETTING ASSET READY",slug,tris,len(raw),flush=True)
            break
        except Exception as e:errors.append(str(e))
    else:raise RuntimeError(f"Cannot obtain {slug}: {errors}")
(ROOT/"provenance.json").write_text(json.dumps(records,indent=2))
(ROOT/"CREDITS.txt").write_text("\n".join(f'{r["name"]} by vinish.dev ({r["source"]}), CC BY 4.0 ({r["license_url"]}); {r["modifications"]}' for r in records)+"\n")
print("SETTING ASSETS PASS",len(records),flush=True)
