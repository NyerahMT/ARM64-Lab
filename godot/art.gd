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
func box(parent: Node3D,p: Vector3,s: Vector3,m: Material) -> MeshInstance3D:
 var node=MeshInstance3D.new(); var mesh=BoxMesh.new()
 mesh.size=s; node.mesh=mesh; node.material_override=m; parent.add_child(node); node.position=p
 return node
func cylinder(parent: Node3D,p: Vector3,r: float,length: float,m: Material,axis: Vector3=Vector3.UP) -> MeshInstance3D:
 var n=MeshInstance3D.new(); var mesh=CylinderMesh.new()
 mesh.top_radius=r;mesh.bottom_radius=r;mesh.height=length;mesh.radial_segments=16;n.mesh=mesh;n.material_override=m
 parent.add_child(n);n.position=p
 n.quaternion=Quaternion(Vector3.UP,axis.normalized())
 return n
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
 box(parent,p-Vector3(0,0,.04*sign_z),Vector3(.145,.139,.055),col)
 cylinder(parent,p-Vector3(0,0,.009*sign_z),.055,.044,steel,Vector3.BACK)
 cylinder(parent,p+Vector3(0,0,.016*sign_z),.035,.045,black,Vector3.BACK)
 if connected:
  cylinder(parent,p+Vector3(0,0,.038*sign_z),.044,.11,steel,Vector3.BACK)
  for i in range(3):cylinder(parent,p+Vector3(0,0,(.080+i*.016)*sign_z),.040,.01,col,Vector3.BACK)
 collision(parent,p,Vector3(.17,.17,.17),2,{"id":id,"k":k,"out":out,"slot":slot})
func device(parent: Node3D,o: Dictionary,model,online: bool) -> Node3D:
 var n=Node3D.new();parent.add_child(n);n.position=Vector3(o.x,0,o.z);n.rotation.y=-int(o.rot)*PI/2
 var f=Model.TYPES[o.type];var a=f.size;var w:float=a[0];var h:float=a[1];var d:float=a[2];var front=d/2
 var black=mat(Color("#151d26"),.2,.57);var steel=mat(Color("#89949a"),.65,.40);var ivory=mat(Color("#c5ccd0"),.25,.48);var dark=mat(Color("#27333f"),.35,.53);var rubber=mat(Color("#080e13"),.05,.75)
 var led=mat(Color("#2ee593") if online else Color("#eb9d35"),0,.35,2.4)
 var screen=mat(Color("#071a26"),.08,.19)
 var light=mat(Color("#68dcea"),.1,.35,1.6)
 if o.type=="wall":
  box(n,Vector3(0,h/2,0),Vector3(w,h,d),ivory)
  box(n,Vector3(0,.12,0),Vector3(w,.24,d+.02),dark)
  for s in [-1,1]:box(n,Vector3(s*w*.47,h/2,0),Vector3(.04,h,d+.025),steel)
  collision(n,Vector3(0,h/2,0),Vector3(w,h,d),1,{"equipment":int(o.id)})
  return n
 box(n,Vector3(0,.045,0),Vector3(w*.94,.09,d*.94),rubber)
 box(n,Vector3(0,h*.52,0),Vector3(w,h*.89,d),ivory if h<.4 or o.type in ["utility","chiller"] else dark)
 if h<.4:
  for s in [-1,1]:
   box(n,Vector3(s*w*.47,h*.5,0),Vector3(.045,h*.74,d*.91),steel)
   for q in [-1,1]:cylinder(n,Vector3(s*w*.43,h*.91,q*d*.37),.014,.012,steel)
  box(n,Vector3(0,h,0),Vector3(w*.94,.03,d*.91),black)
  box(n,Vector3(0,h+.017,-d*.09),Vector3(w*.83,.012,d*.46),screen)
  text3(n,Vector3(0,h+.028,-d*.10),f.name.to_upper(),.064,Color("#a5edf1"),true)
  for i in range(6):box(n,Vector3((i-2.5)*w*.12,h+.027,d*.18),Vector3(.049,.012,.043),led if i<3 else dark)
 else:
  box(n,Vector3(0,h-.018,0),Vector3(w*1.02,.036,d*1.02),steel)
  box(n,Vector3(0,h*.53,front+.012),Vector3(w*.88,h*.83,.026),black)
  for s in [-1,1]:box(n,Vector3(s*w*.46,h*.52,front+.025),Vector3(.035,h*.86,.055),steel)
  if f.has("revenue"):
   box(n,Vector3(0,.37,front+.031),Vector3(w*.83,.52,.04),ivory)
   box(n,Vector3(0,h*.86,front+.035),Vector3(w*.83,.23,.05),ivory)
   box(n,Vector3(0,h*.86,front+.063),Vector3(w*.70,.14,.012),screen)
   text3(n,Vector3(0,h*.86,front+.073),"RACK %02d  %s"%[int(o.id),"ON" if online else "STBY"],.055,Color("#76e7ec"))
   for j in range(11):
    var y=.65+j*.091
    box(n,Vector3(0,y,front+.036),Vector3(w*.76,.077,.052),dark if j%3 else steel)
    for i in range(5):box(n,Vector3(-w*.20+i*.064,y,front+.067),Vector3(.042,.038,.015),rubber)
    box(n,Vector3(-w*.31,y,front+.069),Vector3(.025,.023,.012),led)
    box(n,Vector3(w*.32,y,front+.067),Vector3(.028,.052,.045),steel)
   for j in range(10):box(n,Vector3(0,.70+j*.093,-front-.012),Vector3(w*.76,.034,.026),steel)
  else:
   if o.type in ["buffer","treatment","filter","water_main","cooling_pump"]:
    var shell=mat(Color("#98bfc8"),.42,.37)
    var collar=mat(Color("#485967"),.55,.38)
    cylinder(n,Vector3(0,h*.52,0),minf(w,d)*.43,h*.86,shell)
    for y in [.19,h*.78]:cylinder(n,Vector3(0,y,0),minf(w,d)*.46,.07,collar)
   box(n,Vector3(0,h*.72,front+.025),Vector3(w*.74,h*.30,.045),ivory if o.type=="chiller" else dark)
   for j in range(8):box(n,Vector3(0,h*.60+j*.045,front+.053),Vector3(w*.60,.018,.015),rubber)
   box(n,Vector3(0,h*.88,front+.035),Vector3(w*.62,.10,.032),screen)
   text3(n,Vector3(0,h*.88,front+.056),f.name.to_upper(),.047,Color("#80e5ed"))
   box(n,Vector3(w*.34,h*.90,front+.054),Vector3(.034,.034,.021),light)
 collision(n,Vector3(0,h/2,0),Vector3(w,h,d),1,{"equipment":int(o.id)})
 for out in [false,true]:
  for k in f.get("out" if out else "in",[]):
   for i in range(model.slots(o,k,out)):
    var connected=false
    for l in model.links:
     if l.k==k and ((out and int(l.from)==int(o.id) and int(l.fs)==i) or (not out and int(l.to)==int(o.id) and int(l.ts)==i)):connected=true;break
    socket(n,port_local(o,k,out,i,model),k,out,i,int(o.id),connected,h<.4 and not out and o.type!="drain")
 return n
func port_world(o: Dictionary,k: String,out: bool,slot: int,model) -> Vector3:
 return model.port_world(o,k,out,slot)
func tube(parent: Node3D,points: PackedVector3Array,k: String,preview: bool=false) -> MeshInstance3D:
 var st=SurfaceTool.new();st.begin(Mesh.PRIMITIVE_TRIANGLES)
 var rings: Array=[];var normals: Array=[]
 var radius=Route.radius(k)
 for i in range(points.size()):
  var t=(points[mini(i+1,points.size()-1)]-points[maxi(0,i-1)]).normalized()
  if t.length_squared()<.001:t=Vector3.FORWARD
  var u=t.cross(Vector3.RIGHT if absf(t.y)>.95 else Vector3.UP).normalized();var v=t.cross(u).normalized()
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
 var m=mat(Color("#83f6ac") if preview else CABLE_COLORS[k],.06,.42,.3 if preview else 0.0)
 m.cull_mode=BaseMaterial3D.CULL_DISABLED
 n.material_override=m;parent.add_child(n);return n
