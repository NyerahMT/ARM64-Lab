extends Node3D
# Imported models; the grime shader tracks four spatial sectors on the actual flange.
const ROOT="res://assets/generated/customer/"
const Grime=preload("res://customer_grime.gdshader")
var part:Node3D
var tray:Node3D
var brush_model:Node3D
var brush_set:Node3D
var brush_imported=false
var grime:ShaderMaterial
var markers:Array[MeshInstance3D]=[]
var selected=0
var part_height=.08
var part_radius=.115
var brush_rest=Vector3(.40,0,.12)
func mat(c:Color,rough:float)->StandardMaterial3D:
 var m=StandardMaterial3D.new();m.albedo_color=c;m.roughness=rough;return m
func box(parent:Node3D,p:Vector3,size:Vector3,m:Material)->MeshInstance3D:
 var mesh=BoxMesh.new();mesh.size=size
 var n=MeshInstance3D.new();n.mesh=mesh;n.material_override=m;parent.add_child(n);n.position=p;return n
func point(a:float,r:float,y:float)->Vector3:return Vector3(sin(a)*r,y,cos(a)*r)
func bounds(root:Node3D)->AABB:
 var merged=AABB();var first=true
 for mesh in root.find_children("*","MeshInstance3D",true,false):
  var a:AABB=root.global_transform.affine_inverse()*mesh.global_transform*mesh.get_aabb()
  if first:merged=a;first=false
  else:merged=merged.merge(a)
 return merged
func instantiate_asset(name_:String)->Node3D:
 var path=ROOT+name_+".glb"
 if not ResourceLoader.exists(path):push_error("Missing model "+path);return null
 var packed=load(path) as PackedScene
 if packed==null:return null
 return packed.instantiate() as Node3D
func fit(parent:Node3D,model:Node3D,span:float)->Vector3:
 parent.add_child(model)
 var b=bounds(parent)
 var longest=maxf(b.size.x,maxf(b.size.y,b.size.z))
 if longest<.001:return Vector3.ZERO
 var ratio=span/longest
 model.scale*=ratio
 b=bounds(parent)
 model.position-=Vector3(b.get_center().x,b.position.y,b.get_center().z)
 return b.size
func stylize(root:Node3D):
 for n in root.find_children("*","MeshInstance3D",true,false):
  for i in range(n.mesh.get_surface_count()):
   var old=n.get_active_material(i) as StandardMaterial3D
   if old==null:continue
   var m=old.duplicate() as StandardMaterial3D
   m.albedo_color=m.albedo_color.lerp(Color("#a9a49a"),.16)
   m.normal_enabled=false;m.roughness=.78
   n.set_surface_override_material(i,m)
func build():
 tray=Node3D.new();add_child(tray)
 var tray_src=instantiate_asset("tray")
 var flange_src=instantiate_asset("flange")
 var brush_src=instantiate_asset("brush_set")
 if tray_src==null or flange_src==null or brush_src==null:
  for source in [tray_src,flange_src,brush_src]:
   if is_instance_valid(source):source.free()
  push_error("Missing model: customer station could not initialize")
  return
 var ts=fit(tray,tray_src,.32)
 stylize(tray)
 part=Node3D.new();part.name="CustomerFlange";add_child(part);part.position.y=ts.y
 var ps=fit(part,flange_src,.23)
 if ps.length()<.05:push_error("Missing model geometry flange");return
 part_height=ps.y;part_radius=maxf(ps.x,ps.z)*.5
 grime=ShaderMaterial.new();grime.shader=Grime
 grime.set_shader_parameter("part_origin",part.global_position)
 for mesh in flange_src.find_children("*","MeshInstance3D",true,false):mesh.material_override=grime
 var marker_mat=mat(Color("#d9bb75"),.8)
 for k in range(4):
  var a=(float(k)+.5)*PI*.5
  markers.append(box(part,point(a,part_radius+.018,.012),Vector3(.012,.006,.012),marker_mat))
 # Extract brush meshes from the imported paired set if named; retain the whole set as a prop otherwise.
 brush_set=Node3D.new();add_child(brush_set);brush_set.position=brush_rest
 fit(brush_set,brush_src,.46);stylize(brush_set)
 brush_model=Node3D.new();add_child(brush_model)
 var selected_meshes:Array[MeshInstance3D]=[]
 for mesh in brush_src.find_children("*","MeshInstance3D",true,false):
  var node:Node=mesh;var names=""
  while node!=brush_src and node!=null:
   names+=" "+str(node.name).to_lower();node=node.get_parent()
  if ("brush" in names or "bristle" in names) and not ("dustpan" in names or "pan_" in names):selected_meshes.append(mesh)
 if not selected_meshes.is_empty():
  var source_root=Node3D.new();brush_model.add_child(source_root)
  for mesh in selected_meshes:
   var copy=mesh.duplicate() as MeshInstance3D;source_root.add_child(copy);copy.transform=brush_set.global_transform.affine_inverse()*mesh.global_transform
   mesh.hide()
  var b=bounds(brush_model)
  if b.size.length()>.02:
   var longest=maxf(b.size.x,maxf(b.size.y,b.size.z));source_root.scale*=.17/longest
   b=bounds(brush_model);source_root.position-=Vector3(b.get_center().x,b.position.y,b.get_center().z);brush_imported=true
 if not brush_imported:
  # Explicit temporary animated tool, not a falsely claimed isolated import.
  box(brush_model,Vector3(0,.029,0),Vector3(.11,.025,.035),mat(Color("#9a7143"),.87))
  for i in range(6):
   for k in range(3):box(brush_model,Vector3(-.045+i*.016,.006,-.012+k*.012),Vector3(.009,.025,.009),mat(Color("#c2a66a"),.96))
  print("CUSTOMER BRUSH NOTE source pair displayed; named mesh isolation unavailable")
 else:print("CUSTOMER BRUSH IMPORT PASS separate source meshes=",selected_meshes.size())
 brush_model.position=brush_rest+Vector3(-.10,0,.20)
 part.hide()
 print("CUSTOMER IMPORT PASS flange=",ps," tray=",ts," sourced brush set, animated source brush=",brush_imported)
func select_sector(i:int):
 selected=i
 for k in range(markers.size()):markers[k].visible=k==selected
func sync(job):
 if not is_instance_valid(part) or grime==null:return
 part.visible=job.active()
 grime.set_shader_parameter("grime",Vector4(job.dirt[0],job.dirt[1],job.dirt[2],job.dirt[3]))
 select_sector(selected)
func animate_brush(on:bool,k:int,t:float):
 if not is_instance_valid(brush_model):return
 if not on:
  brush_model.position=brush_rest+Vector3(-.10,0,.20);brush_model.rotation=Vector3.ZERO;return
 var a=(float(k)+.5)*PI*.5
 brush_model.position=part.position+point(a,part_radius*.70,part_height)+Vector3(cos(a),0,-sin(a))*sin(t*30.0)*.028
 brush_model.rotation.y=a
func validate()->bool:
 var ok=is_instance_valid(part) and is_instance_valid(tray) and is_instance_valid(brush_set) and is_instance_valid(brush_model) and grime!=null and markers.size()==4 and not part.visible
 if ok:print("CUSTOMER STATION PASS actual imported flange/tray/brush-set and four-sector grime shader")
 return ok
