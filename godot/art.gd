extends RefCounted
const Model=preload("res://facility.gd")
const Route=preload("res://routing.gd")
const PORT_COLORS={"power":Color("#e8b82b"),"data":Color("#27c680"),"supply":Color("#27cbe3"),"return":Color("#e56243"),"drain":Color("#c0c5c8"),"hv":Color("#d35b36"),"mv":Color("#d1a64a"),"water":Color("#388cfa"),"soft":Color("#92dcf1")}
const CABLE_COLORS={"power":Color("#20252b"),"data":Color("#1b9d62"),"supply":Color("#24bad1"),"return":Color("#b28b60"),"drain":Color("#b9c2c6"),"hv":Color("#762c26"),"mv":Color("#b07832"),"water":Color("#2770c1"),"soft":Color("#73bfd5")}
var mats={}
func mat(c: Color,metal: float=0.0,rough: float=.55,em: float=0.0) -> StandardMaterial3D:
 var key=str(c)+":"+str(metal)+":"+str(rough)+":"+str(em)
 if mats.has(key): return mats[key]
 var m=StandardMaterial3D.new()
 m.albedo_color=c; m.metallic=metal; m.roughness=rough
 if em>0: m.emission_enabled=true; m.emission=c; m.emission_energy_multiplier=em
 mats[key]=m
 return m
var meshes={}
func bevel_mesh(s: Vector3,r: float) -> ArrayMesh:
 # Six inset faces, twelve chamfer strips and eight corner triangles.
 var st=SurfaceTool.new();st.begin(Mesh.PRIMITIVE_TRIANGLES)
 var h=s*.5;var v=Vector3(maxf(.001,h.x-r),maxf(.001,h.y-r),maxf(.001,h.z-r))
 for ax in range(3):
  var u=(ax+1)%3;var w=(ax+2)%3
  for side in [-1,1]:
   var n=Vector3.ZERO;n[ax]=side
   var corners=[]
   for signs in [[-1,-1],[1,-1],[1,1],[-1,1]]:
    var q=Vector3.ZERO;q[ax]=side*h[ax];q[u]=signs[0]*v[u];q[w]=signs[1]*v[w];corners.append(q)
   face(st,corners,n)
 for ax in range(3):
  var u=(ax+1)%3;var w=(ax+2)%3
  for su in [-1,1]:
   for sw in [-1,1]:
    var n=Vector3.ZERO;n[u]=su;n[w]=sw;n=n.normalized()
    var c=[]
    for pair in [[-1,0],[1,0],[1,1],[-1,1]]:
     var q=Vector3.ZERO;q[ax]=pair[0]*v[ax];q[u]=su*(h[u] if pair[1]==0 else v[u]);q[w]=sw*(v[w] if pair[1]==0 else h[w]);c.append(q)
    face(st,c,n)
 for sx in [-1,1]:
  for sy in [-1,1]:
   for sz in [-1,1]:
    face(st,[Vector3(sx*h.x,sy*v.y,sz*v.z),Vector3(sx*v.x,sy*h.y,sz*v.z),Vector3(sx*v.x,sy*v.y,sz*h.z)],Vector3(sx,sy,sz).normalized())
 return st.commit()
func face(st: SurfaceTool,c: Array,n: Vector3):
 # Godot uses clockwise triangle winding.
 var flip=(c[1]-c[0]).cross(c[2]-c[0]).dot(n)>0
 var inds=[0,2,1] if flip else [0,1,2]
 if c.size()==4:inds.append_array([0,3,2] if flip else [0,2,3])
 for ix in inds:st.set_normal(n);st.add_vertex(c[ix])
func box(parent: Node3D,p: Vector3,s: Vector3,m: Material) -> MeshInstance3D:
 var node=MeshInstance3D.new();var key="box:"+str(s)
 if not meshes.has(key):
  var mesh=BoxMesh.new();mesh.size=s;meshes[key]=mesh
 node.mesh=meshes[key];node.material_override=m;parent.add_child(node);node.position=p
 return node
func shell(parent: Node3D,p: Vector3,s: Vector3,m: Material,r: float=.025) -> MeshInstance3D:
 var node=MeshInstance3D.new();var radius=minf(r,minf(s.x,minf(s.y,s.z))*.2)
 var key="chamfer:"+str(s)+":"+str(radius)
 if not meshes.has(key):meshes[key]=bevel_mesh(s,radius)
 node.mesh=meshes[key];node.material_override=m;parent.add_child(node);node.position=p
 return node
func cylinder(parent: Node3D,p: Vector3,r: float,length: float,m: Material,axis: Vector3=Vector3.UP) -> MeshInstance3D:
 var n=MeshInstance3D.new();var key="cylinder:"+str(r)+":"+str(length)
 if not meshes.has(key):
  var mesh=CylinderMesh.new();mesh.top_radius=r;mesh.bottom_radius=r;mesh.height=length;mesh.radial_segments=20;mesh.rings=1;meshes[key]=mesh
 n.mesh=meshes[key];n.material_override=m;parent.add_child(n);n.position=p
 n.quaternion=Quaternion(Vector3.UP,axis.normalized())
 return n
func batch_static(parent: Node3D):
 var groups={}
 for node in parent.get_children():
  if not node is MeshInstance3D or node.mesh==null:continue
  var key=str(node.mesh.get_instance_id())+":"+str(node.material_override.get_instance_id())
  if not groups.has(key):groups[key]=[]
  groups[key].append(node)
 for key in groups:
  var group: Array=groups[key]
  if group.size()<3:continue
  var mm=MultiMesh.new();mm.transform_format=MultiMesh.TRANSFORM_3D;mm.mesh=group[0].mesh;mm.instance_count=group.size()
  var instance=MultiMeshInstance3D.new();instance.multimesh=mm;instance.material_override=group[0].material_override;parent.add_child(instance)
  for k in range(group.size()):
   mm.set_instance_transform(k,group[k].transform);parent.remove_child(group[k]);group[k].queue_free()
func text3(parent: Node3D,p: Vector3,s: String,size: float,c: Color=Color.WHITE,top: bool=false):
 var l=Label3D.new(); l.text=s; l.font_size=40; l.pixel_size=size/40.0;l.modulate=c;l.outline_size=0
 parent.add_child(l);l.position=p
 if top:l.rotation_degrees.x=-90
func collision(parent: Node3D,p: Vector3,s: Vector3,mask: int,meta: Dictionary={}) -> StaticBody3D:
 var body=StaticBody3D.new();body.collision_layer=mask;body.collision_mask=0;parent.add_child(body);body.position=p
 for key in meta:body.set_meta(key,meta[key])
 var shape=CollisionShape3D.new();var geom=BoxShape3D.new();geom.size=s;shape.shape=geom;body.add_child(shape)
 return body
func port_local(o: Dictionary,k: String,out: bool,slot: int,model) -> Vector3:
 return model.port_local(o,k,out,slot)
func socket(parent: Node3D,p: Vector3,k: String,out: bool,slot: int,id: int,connected: bool,back: bool):
 var sign_z=-1.0 if back else 1.0
 var col=mat(PORT_COLORS[k],.24,.4);var steel=mat(Color("#88979e"),.66,.35);var black=mat(Color("#0b1218"),.1,.65)
 shell(parent,p-Vector3(0,0,.04*sign_z),Vector3(.12,.105,.055),col,.008)
 cylinder(parent,p-Vector3(0,0,.009*sign_z),.055,.044,steel,Vector3.BACK)
 cylinder(parent,p+Vector3(0,0,.016*sign_z),.032,.045,black,Vector3.BACK)
 if connected:
  cylinder(parent,p+Vector3(0,0,.038*sign_z),.044,.11,steel,Vector3.BACK)
  for i in range(3):cylinder(parent,p+Vector3(0,0,(.080+i*.016)*sign_z),.040,.01,col,Vector3.BACK)
 collision(parent,p,Vector3(.115,.10,.15),2,{"id":id,"k":k,"out":out,"slot":slot})
func device(parent: Node3D,o: Dictionary,model,online: bool,physical: bool=true) -> Node3D:
 var n=Node3D.new();parent.add_child(n);n.position=Vector3(o.x,0,o.z);n.rotation.y=-int(o.rot)*PI/2
 var f=Model.TYPES[o.type];var a=f.size;var w:float=a[0];var h:float=a[1];var d:float=a[2];var front=d/2
 var black=mat(Color("#111a21"),.12,.65);var steel=mat(Color("#86959b"),.55,.38);var ivory=mat(Color("#d0d7d9"),.12,.48);var dark=mat(Color("#26343e"),.25,.48)
 var rubber=mat(Color("#0c1115"),0,.8);var led=mat(Color("#35df94") if online else Color("#e9ac4d"),0,.3,1.7)
 var screen=mat(Color("#102634"),.08,.22);var cyan=mat(Color("#69c6d5"),.1,.35,.7)
 var power=mat(Color("#c9a24c"),.25,.45);var blue=mat(Color("#518baf"),.2,.44)
 if o.type=="wall":
  box(n,Vector3(0,h/2,0),Vector3(w,h,d),ivory)
  box(n,Vector3(0,.12,0),Vector3(w,.24,d+.02),dark)
  for s in [-1,1]:box(n,Vector3(s*w*.47,h/2,0),Vector3(.04,h,d+.025),steel)
 else:
  for x in [-1,1]:
   for z in [-1,1]:box(n,Vector3(x*w*.38,.035,z*d*.36),Vector3(w*.13,.07,d*.14),rubber)
  if h<.4:
   shell(n,Vector3(0,h*.51,0),Vector3(w,h*.8,d),ivory,.025)
   shell(n,Vector3(0,h-.012,0),Vector3(w*.91,.038,d*.86),dark,.008)
   var accent=power if model.category(o.type)=="Electrical" else cyan if model.category(o.type)=="Network" else blue
   box(n,Vector3(0,h+.008,-d*.35),Vector3(w*.80,.008,.035),accent)
   text3(n,Vector3(0,h+.014,-d*.13),f.name.to_upper(),.045,Color("#d0e6ea"),true)
   for x in range(8):
    box(n,Vector3((x-3.5)*w*.095,h+.014,d*.23),Vector3(.026,.008,.035),led if x<3 else black)
   for x in [-1,1]:box(n,Vector3(x*w*.47,h*.54,0),Vector3(.025,h*.58,d*.78),steel)
  elif f.has("revenue"):
   # Independent rack chassis, recessed rack rails, individually fitted server trays.
   shell(n,Vector3(0,h*.5,0),Vector3(w,h*.95,d),dark,.028)
   shell(n,Vector3(0,h*.50,front+.008),Vector3(w*.89,h*.88,.035),black,.007)
   for x in [-1,1]:
    shell(n,Vector3(x*w*.46,h*.51,front+.035),Vector3(.045,h*.91,.065),ivory,.008)
    for y in range(20):box(n,Vector3(x*w*.385,.49+y*.065,front+.043),Vector3(.018,.018,.016),steel)
   shell(n,Vector3(0,h-.095,front+.023),Vector3(w*.91,.15,.065),ivory,.012)
   shell(n,Vector3(0,h-.095,front+.061),Vector3(w*.73,.085,.019),screen,.004)
   text3(n,Vector3(0,h-.095,front+.074),"%02d  /  %s"%[int(o.id),"ONLINE" if online else "STANDBY"],.043,Color("#8ce2e5"))
   for k in range(11):
    var y=.51+k*.119
    shell(n,Vector3(0,y,front+.035),Vector3(w*.73,.102,.067),steel if k%4==0 else dark,.006)
    for vent in range(7):box(n,Vector3(-w*.22+vent*w*.055,y,front+.072),Vector3(w*.034,.046,.013),black)
    box(n,Vector3(-w*.30,y+.02,front+.075),Vector3(.014,.014,.009),led)
    shell(n,Vector3(w*.29,y,front+.082),Vector3(.031,.058,.035),steel,.005)
   shell(n,Vector3(0,.235,front+.022),Vector3(w*.86,.32,.045),ivory,.009)
   for k in range(9):box(n,Vector3(0,.53+k*.125,-front-.012),Vector3(w*.67,.036,.018),black)
   for x in [-1,1]:
    box(n,Vector3(x*w*.502,h*.56,0),Vector3(.012,h*.65,d*.78),dark)
  elif o.type in ["buffer","treatment","filter"]:
   var count=2 if o.type=="treatment" else 1
   var rad=minf(d*.40,w*.42/count)
   shell(n,Vector3(0,.08,0),Vector3(w,.09,d),dark,.015)
   for k in range(count):
    var x=(k-(count-1)*.5)*w*.44
    cylinder(n,Vector3(x,h*.47,0),rad,h*.77,blue if o.type=="treatment" else steel)
    cylinder(n,Vector3(x,h*.87,0),rad*.83,.09,dark)
    for y in [.22,h*.67]:cylinder(n,Vector3(x,y,0),rad+.012,.045,steel)
   shell(n,Vector3(0,h*.72,front-.018),Vector3(w*.66,.22,.14),ivory,.018)
   box(n,Vector3(0,h*.72,front+.054),Vector3(w*.49,.11,.013),screen)
   text3(n,Vector3(0,h*.72,front+.065),"TREATMENT" if count==2 else "WATER",.042,Color("#83d9e9"))
   shell(n,Vector3(0,h*.31,front-.02),Vector3(w*.90,.41,.15),dark,.01)
  elif f.get("plant",false) or o.type=="cdu":
   shell(n,Vector3(0,h*.5,0),Vector3(w,h*.93,d),ivory,.035)
   shell(n,Vector3(0,h*.66,front+.014),Vector3(w*.86,h*.34,.045),dark,.012)
   for j in range(12):box(n,Vector3(0,h*.53+j*h*.021,front+.04),Vector3(w*.73,.018,.02),black)
   for x in [-1,1]:
    cylinder(n,Vector3(x*w*.23,h-.026,0),minf(d,w)*.19,.04,black)
    cylinder(n,Vector3(x*w*.23,h-.002,0),minf(d,w)*.16,.015,steel)
    for j in range(7):
     var blade=box(n,Vector3(x*w*.23,h+.008,0),Vector3(.025,.012,minf(d,w)*.30),dark);blade.rotation.y=j*PI/7
   box(n,Vector3(0,h*.9,front+.03),Vector3(w*.62,.105,.04),screen)
   text3(n,Vector3(0,h*.9,front+.056),"LIQUID PLANT" if f.get("plant",false) else "COOLANT CDU",.043,Color("#92e2ec"))
   box(n,Vector3(w*.39,h*.47,front+.035),Vector3(.024,h*.67,.02),blue)
  elif o.type in ["substation","transformer","utility"]:
   shell(n,Vector3(0,h*.5,0),Vector3(w,h*.93,d),mat(Color("#687b83"),.30,.49),.028)
   for x in [-1,1]:
    shell(n,Vector3(x*w*.46,h*.56,0),Vector3(.055,h*.66,d*.82),dark,.006)
    for j in range(10):box(n,Vector3(x*w*.505,h*.56,-d*.35+j*d*.077),Vector3(.035,h*.61,.018),steel)
   shell(n,Vector3(0,h*.77,front+.02),Vector3(w*.83,.27,.048),dark,.012)
   box(n,Vector3(0,h*.82,front+.05),Vector3(w*.50,.06,.014),power)
   text3(n,Vector3(0,h*.73,front+.051),"VOLTAGE CONTROL",.045,Color("#d8e5e8"))
  else:
   shell(n,Vector3(0,h*.5,0),Vector3(w,h*.94,d),ivory,.026)
   shell(n,Vector3(0,h*.52,front+.012),Vector3(w*.84,h*.79,.045),dark,.012)
   for j in range(7):
    var y=h*.31+j*h*.071
    shell(n,Vector3(0,y,front+.036),Vector3(w*.71,h*.055,.027),black,.004)
    box(n,Vector3(-w*.28,y,front+.052),Vector3(.022,.022,.009),led)
   box(n,Vector3(0,h*.88,front+.044),Vector3(w*.69,.10,.022),screen)
   text3(n,Vector3(0,h*.88,front+.062),f.name.to_upper(),.036,Color("#a6e0e9"))
 if physical:collision(n,Vector3(0,h/2,0),Vector3(w,h,d),1,{"equipment":int(o.id)})
 for out in [false,true]:
  for k in f.get("out" if out else "in",[]):
   for i in range(model.slots(o,k,out)):
    var connected=false
    if physical:
     for l in model.links:
      if l.k==k and ((out and int(l.from)==int(o.id) and int(l.fs)==i) or (not out and int(l.to)==int(o.id) and int(l.ts)==i)):connected=true;break
    socket(n,port_local(o,k,out,i,model),k,out,i,int(o.id),connected,h<.4 and not out and o.type!="drain")
 if not physical:
  for child in n.get_children():
   if child is StaticBody3D:n.remove_child(child);child.queue_free()
 batch_static(n)
 return n
func port_world(o: Dictionary,k: String,out: bool,slot: int,model) -> Vector3:
 return model.port_world(o,k,out,slot)
func tube(parent: Node3D,points: PackedVector3Array,k: String,preview: bool=false,id: int=-1) -> MeshInstance3D:
 var st=SurfaceTool.new();st.begin(Mesh.PRIMITIVE_TRIANGLES)
 var rings: Array=[];var normals: Array=[]
 var radius=Route.radius(k)
 var prior_u=Vector3.ZERO
 for i in range(points.size()):
  var t=(points[mini(i+1,points.size()-1)]-points[maxi(0,i-1)]).normalized()
  if t.length_squared()<.001:t=Vector3.FORWARD
  var u=prior_u-t*prior_u.dot(t)
  if u.length_squared()<.001:u=t.cross(Vector3.RIGHT if absf(t.y)>.95 else Vector3.UP)
  u=u.normalized();prior_u=u;var v=t.cross(u).normalized()
  var ring=[];var nr=[]
  for j in range(12):
   var a=j*TAU/12.0;var normal=u*cos(a)+v*sin(a);ring.append(points[i]+normal*radius);nr.append(normal)
  rings.append(ring);normals.append(nr)
 for i in range(1,rings.size()):
  for j in range(12):
   var k2=(j+1)%12
   for idx in [[i-1,j],[i,j],[i,k2],[i-1,j],[i,k2],[i-1,k2]]:
    st.set_normal(normals[idx[0]][idx[1]]);st.add_vertex(rings[idx[0]][idx[1]])
 var n=MeshInstance3D.new()
 if points.size()>=2:n.mesh=st.commit()
 var m=mat(PORT_COLORS[k].lightened(.25) if preview else CABLE_COLORS[k],.06,.52,.42 if preview else 0.0)
 m.cull_mode=BaseMaterial3D.CULL_DISABLED
 n.material_override=m;parent.add_child(n)
 if id>=0 and not preview:
  var body=StaticBody3D.new();body.collision_layer=16;body.collision_mask=0;body.set_meta("cable_id",id);parent.add_child(body)
  for i in range(1,points.size()):
   var aa=points[i-1];var bb=points[i];var delta=bb-aa
   if delta.length()<.015:continue
   var shape=CollisionShape3D.new();var cap=CapsuleShape3D.new();cap.radius=radius+.015;cap.height=delta.length()+cap.radius*2;shape.shape=cap
   body.add_child(shape);shape.position=(aa+bb)*.5;shape.quaternion=Quaternion(Vector3.UP,delta.normalized())
 return n
