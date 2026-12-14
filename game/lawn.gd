extends Node3D
# Each instance is six short curved/tapered blades, 18 triangles.
# Chunking lets the renderer cull small regions and limits active geometry.
const CHUNK=4.0
const GRID=32
const BLADES=6
const TRIANGLES_PER_TUFT=18
var chunks:Array[MultiMeshInstance3D]=[]
# Authoritative placement data: headless RenderingServer has no GPU buffer readback.
var roots:Array[PackedVector3Array]=[]
var mask:Array[Rect2]=[]
var area:Rect2
var total_instances=0
var active_instances=0
var last=Vector3(9999,0,9999)
var seed_value=14781
func tuft_mesh()->ArrayMesh:
 var st=SurfaceTool.new();st.begin(Mesh.PRIMITIVE_TRIANGLES)
 var rng=RandomNumberGenerator.new();rng.seed=401
 for blade in range(BLADES):
  var angle=float(blade)*TAU/BLADES+rng.randf_range(-.32,.32)
  var along=Vector3(cos(angle),0,sin(angle));var across=Vector3(-sin(angle),0,cos(angle))
  var h=rng.randf_range(.035,.072);var w=rng.randf_range(.006,.012)
  var base=along*rng.randf_range(.012,.052)
  var mid=base+along*.009+Vector3.UP*h*.55
  var tip=base+along*rng.randf_range(.014,.026)+Vector3.UP*h
  var root=Color.WHITE;var center=Color.WHITE;var top=Color.WHITE
  var vs=[base-across*w/2,base+across*w/2,mid-across*w*.32,mid+across*w*.32,tip]
  var colors=[root,root,center,center,top]
  var ys=[0.0,0.0,.55,.55,1.0]
  for idx in [0,1,2,1,3,2,2,3,4]:
   st.set_normal(Vector3.UP);st.set_color(colors[idx]);st.set_uv(Vector2(.5,ys[idx]));st.add_vertex(vs[idx])
 return st.commit()
func excluded(p:Vector2)->bool:
 for r in mask:
  if r.has_point(p):return true
 return false
func build(bounds:Rect2,exclusions:Array[Rect2],height:float):
 area=bounds;mask=exclusions
 var mesh=tuft_mesh()
 var mat=ShaderMaterial.new();mat.shader=preload("res://lawn.gdshader")
 var nx=ceili(area.size.x/CHUNK);var nz=ceili(area.size.y/CHUNK)
 for ix in range(nx):
  for iz in range(nz):
   var start=area.position+Vector2(ix,iz)*CHUNK
   var rng=RandomNumberGenerator.new();rng.seed=seed_value+ix*10007+iz*379
   var transforms:Array[Transform3D]=[];var colors:Array[Color]=[]
   for x in range(GRID):
    for z in range(GRID):
     var p=start+(Vector2(x,z)+Vector2(rng.randf(),rng.randf()))*(CHUNK/GRID)
     if not area.has_point(p) or excluded(p):continue
     var yaw=rng.randf_range(0,TAU);var size=rng.randf_range(.78,1.22)
     var b=Basis(Vector3.UP,yaw).scaled(Vector3(rng.randf_range(.85,1.25),size,rng.randf_range(.85,1.25)))
     transforms.append(Transform3D(b,Vector3(p.x-start.x,0,p.y-start.y)))
     var shade=rng.randf_range(.86,1.08)
     colors.append(Color(shade,shade,rng.randf_range(.83,1.06),1))
   if transforms.is_empty():continue
   # Shuffle using the same seeded RNG: a visible prefix is a distributed
   # subset, not a stripe at the edge of a tile.
   for k in range(transforms.size()-1,0,-1):
    var r=rng.randi_range(0,k);var t=transforms[k];transforms[k]=transforms[r];transforms[r]=t
    var c=colors[k];colors[k]=colors[r];colors[r]=c
   var mm=MultiMesh.new();mm.transform_format=MultiMesh.TRANSFORM_3D;mm.use_colors=true;mm.mesh=mesh;mm.instance_count=transforms.size()
   var positions=PackedVector3Array()
   for k in range(transforms.size()):
    mm.set_instance_transform(k,transforms[k]);mm.set_instance_color(k,colors[k])
    positions.append(transforms[k].origin)
   var tile=MultiMeshInstance3D.new();tile.multimesh=mm;tile.material_override=mat;tile.cast_shadow=GeometryInstance3D.SHADOW_CASTING_SETTING_OFF;add_child(tile)
   tile.position=Vector3(start.x,height,start.y)
   tile.custom_aabb=AABB(Vector3(-.15,-.02,-.15),Vector3(CHUNK+.30,.24,CHUNK+.30))
   chunks.append(tile);roots.append(positions);total_instances+=positions.size()
 print("LAWN GENERATED tiles=",chunks.size()," tufts=",total_instances," blades=",total_instances*BLADES)
func refresh(at:Vector3,force:bool=false):
 if not force and Vector2(at.x-last.x,at.z-last.z).length()<.65:return
 last=at;active_instances=0
 for tile in chunks:
  var d=Vector2(at.x-tile.position.x-CHUNK/2,at.z-tile.position.z-CHUNK/2).length()
  # 64 tufts per square meter near, smoothly reduced as distance increases.
  # Keep the near-field dense but reduce the outer geometry budget.
  var ratio=1.0 if d<6.5 else lerpf(1.0,.34,clampf((d-6.5)/6.0,0.0,1.0)) if d<12.5 else lerpf(.34,.065,clampf((d-12.5)/14.5,0.0,1.0)) if d<27.0 else 0.0
  var n=roundi(tile.multimesh.instance_count*ratio)
  tile.multimesh.visible_instance_count=n;tile.visible=n>0;active_instances+=n
func validate()->bool:
 if chunks.size()<10 or total_instances<5000 or active_instances<100 or roots.size()!=chunks.size():
  print("LAWN FAIL counts tiles=",chunks.size()," roots=",roots.size()," total=",total_instances," active=",active_instances)
  return false
 var count=0
 for k in range(chunks.size()):
  var tile=chunks[k]
  var positions=roots[k]
  if positions.size()!=tile.multimesh.instance_count:
   print("LAWN FAIL instance count tile=",k," CPU=",positions.size()," mesh=",tile.multimesh.instance_count);return false
  for pos in positions:
   var pt=tile.position+pos
   if excluded(Vector2(pt.x,pt.z)) or not area.has_point(Vector2(pt.x,pt.z)):
    print("LAWN FAIL placement tile=",k," point=",pt);return false
  count+=positions.size()
 if count!=total_instances:
  print("LAWN FAIL total mismatch ",count," expected=",total_instances);return false
 print("LAWN PASS ",chunks.size()," chunks; ",total_instances*BLADES," blade geometry; ",active_instances*TRIANGLES_PER_TUFT," active triangles at spawn")
 return true
func validate_renderer()->bool:
 # Called only with the real Mobile renderer, never the dummy headless backend.
 if DisplayServer.get_name()=="headless":
  print("LAWN RENDER FAIL: dummy renderer");return false
 var samples=0
 for k in range(chunks.size()):
  var tile=chunks[k]
  if not tile.visible:continue
  var positions=roots[k]
  for i in [0,positions.size()/2,positions.size()-1]:
   var index=int(i)
   var actual=tile.multimesh.get_instance_transform(index).origin
   if actual.distance_to(positions[index])>.002:
    print("LAWN RENDER FAIL tile=",k," index=",index," expected=",positions[index]," actual=",actual);return false
   samples+=1
 if samples<3:
  print("LAWN RENDER FAIL no visible instances");return false
 print("LAWN RENDER PASS ",samples," GPU-backed instance transform samples")
 return true
