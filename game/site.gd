extends Node3D
# V0.7: one continuous road grade, purposeful residential/shop composition.
var ground_y:float
var road_y:float
var width:float
var depth:float
var asphalt:StandardMaterial3D
var shoulder:StandardMaterial3D
var concrete:StandardMaterial3D
var green:StandardMaterial3D
var timber:StandardMaterial3D
var dark:StandardMaterial3D
var blue:StandardMaterial3D
var kraft:StandardMaterial3D
var steel:StandardMaterial3D
var detail_count=0
var reused=0
var removed_road=0
var road_sections=0
func mat(hex:String,rough:float=.86,metal:float=0.0)->StandardMaterial3D:
 var m=StandardMaterial3D.new();m.albedo_color=Color(hex);m.roughness=rough;m.metallic=metal;return m
func object(title:String,mesh:Mesh,p:Vector3,m:Material,solid:bool=false)->MeshInstance3D:
 var n=MeshInstance3D.new();n.name=title;n.mesh=mesh;n.material_override=m;add_child(n);n.position=p
 if solid:n.create_trimesh_collision()
 detail_count+=1
 return n
func box(title:String,p:Vector3,s:Vector3,m:Material,solid:bool=false)->MeshInstance3D:
 var mesh=BoxMesh.new();mesh.size=s;return object(title,mesh,p,m,solid)
func cylinder(title:String,p:Vector3,r:float,h:float,m:Material,axis:int=1)->MeshInstance3D:
 var mesh=CylinderMesh.new();mesh.top_radius=r;mesh.bottom_radius=r;mesh.height=h;mesh.radial_segments=16;mesh.rings=0
 var n=object(title,mesh,p,m)
 if axis==0:n.rotation.z=PI/2
 if axis==2:n.rotation.x=PI/2
 return n
func triangle(st:SurfaceTool,a:Vector3,b:Vector3,c:Vector3):
 # Godot uses clockwise fronts; ensure upward normals and collision winding.
 if (c-a).cross(b-a).y<0.0:
  var t=b;b=c;c=t
 for v in [a,b,c]:
  st.set_normal(Vector3.UP);st.add_vertex(v)
func quad(st:SurfaceTool,a:Vector3,b:Vector3,c:Vector3,d:Vector3):
 triangle(st,a,b,c);triangle(st,a,c,d)
func band(title:String,zs:Array,ys:Array,left:Array,right:Array,m:Material):
 var st=SurfaceTool.new();st.begin(Mesh.PRIMITIVE_TRIANGLES)
 for i in range(zs.size()-1):
  quad(st,Vector3(left[i],ys[i],zs[i]),Vector3(right[i],ys[i],zs[i]),Vector3(right[i+1],ys[i+1],zs[i+1]),Vector3(left[i+1],ys[i+1],zs[i+1]))
 var n=object(title,st.commit(),Vector3.ZERO,m,true)
 n.cast_shadow=GeometryInstance3D.SHADOW_CASTING_SETTING_OFF
 road_sections+=1
func build(w:float,d:float,gy:float,ry:float):
 width=w;depth=d;ground_y=gy;road_y=ry
 asphalt=mat("#444b52");shoulder=mat("#777b72");concrete=mat("#a5a6a0");green=mat("#6c8950")
 timber=mat("#aa8259");dark=mat("#343c41");blue=mat("#537a87");kraft=mat("#b99b73");steel=mat("#a8b1b4",.38,.55)
 # Slight crown: 1.6-inch rise at center, then soft paved shoulders.
 # Same triangles provide visible surfaces and physical collision.
 band("Road crown",[16.1,17.0,19.1,21.2,22.1],[ry,ry+.018,ry+.040,ry+.018,ry],[-59,-59,-59,-59,-59],[59,59,59,59,59],asphalt)
 band("Near shoulder left",[15.85,16.1],[gy+.012,ry],[-59,-59],[-w/2-.62,-w/2-.62],shoulder)
 band("Near shoulder right",[15.85,16.1],[gy+.012,ry],[w/2+.62,w/2+.62],[59,59],shoulder)
 band("Far shoulder",[22.1,22.5],[ry,gy+.008],[-59,-59],[59,59],shoulder)
 # Driveway climbs gradually from street level to garage floor.
 var half=w/2
 band("Driveway and flared apron",[d/2,5.1,13.7,15.0,16.1],[0.0,-.012,-.025,ry,ry],[-half,-half,-half,-half-.32,-half-.62],[half,half,half,half+.32,half+.62],concrete)
 # Walkway and roadside sidewalk are separate from vehicle paving.
 for side in [-1,1]:
  var lo=-59.0 if side<0 else half+.64
  var hi=-half-.64 if side<0 else 59.0
  band("Sidewalk",[14.8,15.05,15.65,15.85],[gy+.008,ry+.015,ry+.015,gy+.012],[lo,lo,lo,lo],[hi,hi,hi,hi],concrete)
 band("Home walkway",[1.0,14.8],[ry,ry],[-8.15,-8.15],[-7.05,-7.05],concrete)
 # Control joints rather than random stains.
 var joint=mat("#858983")
 for z in [5.1,8.0,11.0,13.7]:
  var y=0.0
  if z<=5.1:y=lerpf(0.0,-.012,(z-d/2)/(5.1-d/2))
  else:y=lerpf(-.012,-.025,(z-5.1)/8.6)
  box("Driveway control joint",Vector3(0,y+.002,z),Vector3(w-.025,.003,.013),joint)
 for x in range(-36,37,2):
  if absf(x)<half+1.0:continue
  box("Sidewalk panel joint",Vector3(x,ry+.017,15.35),Vector3(.012,.003,.55),joint)
 # Narrow, muted street center dashes conform to crown.
 var marking=mat("#cab877")
 for x in range(-56,57,8):box("Road marking",Vector3(x,ry+.043,19.1),Vector3(2.6,.004,.085),marking)
 # Future construction area: compacted earth, stacked stock, clear access.
 var gravel=mat("#a39b83")
 box("Future shop pad",Vector3(9.1,gy+.008,-5.0),Vector3(6.4,.025,5.8),gravel,true)
 for x in [6.15,12.05]:
  for z in [-7.6,-2.4]:box("Survey stake",Vector3(x,gy+.19,z),Vector3(.05,.42,.05),timber)
 for level in range(3):
  for j in range(3):box("Stacked stock",Vector3(10.5+j*.19,gy+.11+level*.12,-6.8),Vector3(.16,.11,1.55),timber,true)
 # Garage utility corner, outside circulation.
 box("Utility condenser",Vector3(4.35,gy+.37,-2.6),Vector3(.66,.75,.65),dark,true)
 box("Condenser top",Vector3(4.35,gy+.76,-2.6),Vector3(.70,.05,.69),steel)
 for i in range(8):box("Condenser grille",Vector3(4.35,gy+.17+i*.065,-2.26),Vector3(.57,.024,.018),steel)
 # Compact shrubs with intentionally simple silhouettes.
 for p in [Vector3(-5.4,gy,-1.8),Vector3(-5.4,gy,-3.0),Vector3(4.9,gy,2.7),Vector3(12.7,gy,10.0),Vector3(-24.5,gy,12.6)]:
  shrub(p)
func shrub(p:Vector3):
 var mesh=SphereMesh.new();mesh.radius=.52;mesh.height=.90;mesh.radial_segments=12;mesh.rings=6
 var n=object("Rounded shrub",mesh,p+Vector3.UP*.34,green)
 n.scale=Vector3(1.25,.88,.85)
func duplicate_asset(row:Node3D,needle:String,p:Vector3,angle:float):
 for n in row.find_children("*","MeshInstance3D",true,false):
  if not str(n.name).to_lower().contains(needle):continue
  var copy=n.duplicate() as MeshInstance3D;add_child(copy)
  var b=copy.get_aabb();copy.rotation=Vector3(0,angle,0);copy.scale=n.global_transform.basis.get_scale()
  copy.position=p-Vector3(0,b.position.y*copy.scale.y,0)
  reused+=1;return
 print("SITE NOTE missing reusable prop ",needle)
func adapt_neighborhood(row:Node3D):
 # The source street includes one combined base mesh with several material
 # surfaces. Hide only its asphalt surface, preserve terrain and sidewalks.
 for n in row.find_children("*","MeshInstance3D",true,false):
  if not str(n.name).to_lower().contains("suburban_house_row"):continue
  if n.mesh==null:continue
  for i in range(n.mesh.get_surface_count()):
   var m=n.get_active_material(i)
   var label=("" if m==null else str(m.resource_name)).to_lower()
   if "road" in label or "asphalt" in label or "marking" in label:
    var invisible=StandardMaterial3D.new();invisible.transparency=BaseMaterial3D.TRANSPARENCY_ALPHA;invisible.albedo_color=Color(0,0,0,0)
    n.set_surface_override_material(i,invisible);removed_road+=1
 duplicate_asset(row,"mailbox",Vector3(-4.8,ground_y,13.95),0.0)
 duplicate_asset(row,"wheelie_bin",Vector3(-4.9,ground_y,4.9),0.0)
 duplicate_asset(row,"wheelie_bin",Vector3(-4.9,ground_y,5.75),0.0)
 print("SITE AUTHORED PROPS ",reused," hidden road surfaces ",removed_road)
func shop_details():
 # Existing shelf faces the center of garage. Keep the working aisle open.
 var z=-depth/2+.13
 var peg=mat("#8a7051")
 box("Tool board",Vector3(-1.65,1.68,z),Vector3(2.00,.85,.045),peg)
 # Small readable tool silhouettes, grouped deliberately.
 for i in range(6):
  var x=-2.35+i*.19
  var handle=box("Hanging wrench",Vector3(x,1.65,z+.045),Vector3(.036,.25+i*.014,.025),steel)
  handle.rotation.z=.10
  cylinder("Wrench ring",Vector3(x,1.80+i*.007,z+.045),.042,.024,steel,2)
 for i in range(3):
  var x=-1.02+i*.13
  box("Screwdriver grip",Vector3(x,1.70,z+.055),Vector3(.065,.14,.05),blue)
  cylinder("Screwdriver shaft",Vector3(x,1.56,z+.055),.009,.18,steel)
 # Wall shelf and consumables, not floor clutter.
 box("Consumable shelf",Vector3(-1.65,2.22,z+.14),Vector3(1.7,.055,.27),dark)
 for i in range(4):
  cylinder("Oil bottle",Vector3(-2.15+i*.27,2.34,z+.16),.07,.18,blue if i%2==0 else kraft)
  cylinder("Bottle cap",Vector3(-2.15+i*.27,2.45,z+.16),.034,.04,dark)
 # Parts boxes on shelf, approximate known shelf heights and orientation.
 for i in range(3):
  box("Storage carton",Vector3(-width/2+.50,.31+i*.46,.45),Vector3(.33,.24,.43),kraft)
  box("Carton label",Vector3(-width/2+.325,.33+i*.46,.45),Vector3(.006,.075,.15),concrete)
 # Stool under the bench's right end.
 var sp=Vector3(-.58,0,-depth/2+1.46)
 cylinder("Stool seat",sp+Vector3.UP*.62,.18,.075,dark)
 cylinder("Stool stem",sp+Vector3.UP*.32,.035,.56,steel)
 cylinder("Stool base",sp+Vector3.UP*.045,.20,.06,dark)
 # Material stock and storage under the bench, outside the central aisle.
 for i in range(2):
  box("Parts crate",Vector3(-2.06+i*.46,.14,-depth/2+.67),Vector3(.40,.27,.39),blue,true)
  box("Crate lip",Vector3(-2.06+i*.46,.29,-depth/2+.67),Vector3(.43,.04,.42),dark)
 # Tool cart accessories.
 for i in range(2):cylinder("Stock round",Vector3(2.65+i*.10,.96,1.8),.035,.14,steel)
func validate(space:PhysicsDirectSpaceState3D,exclude:RID)->bool:
 if road_sections<7 or detail_count<45 or reused<3:
  print("SITE FAIL counts ",road_sections," ",detail_count," ",reused);return false
 # Sample both lanes and driveway, including shoulder/apron transitions.
 for data in [[Vector2(0,19.1),road_y+.04],[Vector2(0,17.0),road_y+.018],[Vector2(0,21.2),road_y+.018],[Vector2(0,16.1),road_y],[Vector2(0,5.1),-.012],[Vector2(0,13.7),-.025],[Vector2(5,15.35),road_y+.015]]:
  var p:Vector2=data[0];var expected:float=data[1]
  var q=PhysicsRayQueryParameters3D.create(Vector3(p.x,3,p.y),Vector3(p.x,-.5,p.y));q.exclude=[exclude]
  var hit=space.intersect_ray(q)
  if hit.is_empty() or absf(hit.position.y-expected)>.025:
   print("SITE GRADE FAIL ",p," expected ",expected," hit ",hit);return false
 print("SITE PASS profiled surfaces=",road_sections," detail meshes=",detail_count," reused=",reused)
 return true
