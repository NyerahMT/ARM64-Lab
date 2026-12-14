extends Node3D
# Original parametric industrial visual study. Dimensions in meters.
# No cutting physics, real machine controls, or manufacturing progression yet.
const INCH=.0254
const STOCK=4.000
const OVER=4.030
var overbore=false
var sample: MeshInstance3D
var rim: MeshInstance3D
var current_bore=STOCK
var mat_paint:StandardMaterial3D
var mat_dark:StandardMaterial3D
var mat_steel:StandardMaterial3D
var mat_bright:StandardMaterial3D
var mat_black:StandardMaterial3D
var mat_gold:StandardMaterial3D
var mat_accent:StandardMaterial3D
var geometry_count=0
func material(c:Color,r:float,m:float=0.0)->StandardMaterial3D:
 var a=StandardMaterial3D.new();a.albedo_color=c;a.roughness=r;a.metallic=m;a.cull_mode=BaseMaterial3D.CULL_DISABLED;return a
func part(parent:Node3D,title:String,mesh:Mesh,p:Vector3,m:Material)->MeshInstance3D:
 var n=MeshInstance3D.new();n.name=title;n.mesh=mesh;n.material_override=m;parent.add_child(n);n.position=p;geometry_count+=1;return n
# Chamfered rectangular extrusion, six main faces and bevel facets.
func beveled(size:Vector3,b:float)->ArrayMesh:
 var h=size/2.0
 b=minf(b,minf(h.x,minf(h.y,h.z))*.80)
 var st=SurfaceTool.new();st.begin(Mesh.PRIMITIVE_TRIANGLES)
 # Eight-sided horizontal profile at four vertical levels.
 var rings:Array=[]
 for k in range(4):
  var inset=b if k==0 or k==3 else 0.0
  var x=h.x-inset;var z=h.z-inset;var r=maxf(.0001,b-inset*.98)
  var y:float=[-h.y,-h.y+b,h.y-b,h.y][k]
  rings.append([Vector3(-x+r,y,-z),Vector3(x-r,y,-z),Vector3(x,y,-z+r),Vector3(x,y,z-r),Vector3(x-r,y,z),Vector3(-x+r,y,z),Vector3(-x,y,z-r),Vector3(-x,y,-z+r)])
 for k in range(3):
  for a in range(8):
   var n=(a+1)%8
   face(st,rings[k][a],rings[k+1][a],rings[k+1][n])
   face(st,rings[k][a],rings[k+1][n],rings[k][n])
 for a in range(8):
  var n=(a+1)%8
  face(st,Vector3(0,-h.y,0),rings[0][a],rings[0][n])
  face(st,Vector3(0,h.y,0),rings[3][n],rings[3][a])
 return st.commit()
func face(st:SurfaceTool,a:Vector3,b:Vector3,c:Vector3):
 # Godot front faces are clockwise.
 var normal=(c-a).cross(b-a).normalized()
 for p in [a,b,c]:st.set_normal(normal);st.add_vertex(p)
func block(parent:Node3D,title:String,p:Vector3,s:Vector3,m:Material,b:float=.012)->MeshInstance3D:
 return part(parent,title,beveled(s,b),p,m)
func cyl(parent:Node3D,title:String,p:Vector3,r:float,length:float,m:Material,axis:int=1)->MeshInstance3D:
 var mesh=CylinderMesh.new();mesh.top_radius=r;mesh.bottom_radius=r;mesh.height=length;mesh.radial_segments=40;mesh.rings=0
 var n=part(parent,title,mesh,p,m)
 if axis==0:n.rotation.z=PI/2.0
 if axis==2:n.rotation.x=PI/2.0
 return n
func wheel(parent:Node3D,p:Vector3,r:float):
 var mesh=TorusMesh.new();mesh.inner_radius=r-.012;mesh.outer_radius=r;mesh.rings=32;mesh.ring_segments=8
 var n=part(parent,"Handwheel rim",mesh,p,mat_bright);n.rotation.x=PI/2
 cyl(parent,"Handwheel hub",p,.025,.035,mat_dark,2)
 for k in range(3):
  var a=float(k)*TAU/3
  var arm=block(parent,"Spoke",p+Vector3(cos(a)*r*.45,sin(a)*r*.45,0),Vector3(r*.82,.014,.014),mat_steel,.003)
  arm.rotation.z=a
 cyl(parent,"Handle",p+Vector3(r*.79,0,.033),.013,.075,mat_black,2)
func ring_mesh(inner:float,outer:float,depth:float)->ArrayMesh:
 var st=SurfaceTool.new();st.begin(Mesh.PRIMITIVE_TRIANGLES)
 for k in range(96):
  var a=float(k)*TAU/96;var b=float(k+1)*TAU/96
  var v=[Vector3(cos(a)*inner,sin(a)*inner,0),Vector3(cos(b)*inner,sin(b)*inner,0),Vector3(cos(a)*outer,sin(a)*outer,0),Vector3(cos(b)*outer,sin(b)*outer,0)]
  var q=[]
  for t in v:q.append(t+Vector3.FORWARD*depth)
  face(st,v[0],v[1],v[3]);face(st,v[0],v[3],v[2])
  face(st,q[0],q[3],q[1]);face(st,q[0],q[2],q[3])
  face(st,v[0],q[0],q[1]);face(st,v[0],q[1],v[1])
  face(st,v[2],q[3],q[2]);face(st,v[2],v[3],q[3])
 return st.commit()
func build():
 mat_paint=material(Color("#426e68"),.46,.12)
 mat_dark=material(Color("#303e43"),.58,.12)
 mat_steel=material(Color("#a4b2bc"),.30,.72)
 mat_bright=material(Color("#dae2e5"),.24,.80)
 mat_black=material(Color("#252b30"),.82)
 mat_gold=material(Color("#c8a06a"),.40,.56)
 mat_accent=material(Color("#e1a44e"),.43,.10)
 # Cabinet and machined ways.
 block(self,"Cabinet",Vector3(0,.42,0),Vector3(2.29,.82,.72),mat_paint,.035)
 block(self,"Plinth",Vector3(0,.09,0),Vector3(2.36,.18,.77),mat_dark,.025)
 block(self,"Chip tray",Vector3(0,.89,0),Vector3(2.37,.10,.82),mat_dark,.028)
 for x in [-.65,.35,.84]:
  block(self,"Service panel",Vector3(x,.44,.365),Vector3(.39,.57,.032),mat_paint,.014)
  block(self,"Recessed pull",Vector3(x,.63,.39),Vector3(.13,.027,.022),mat_dark,.006)
 for z in [-.18,.18]:
  block(self,"Machined bed way",Vector3(.05,1.00,z),Vector3(2.04,.12,.115),mat_steel,.009)
 block(self,"Bed casting",Vector3(0,.98,0),Vector3(2.16,.19,.43),mat_dark,.018)
 # Headstock housing and separate concentric chuck features.
 block(self,"Headstock casting",Vector3(-.80,1.34,0),Vector3(.66,.64,.63),mat_paint,.045)
 block(self,"Gear cover",Vector3(-.80,1.36,.319),Vector3(.53,.46,.055),mat_dark,.018)
 cyl(self,"Spindle boss",Vector3(-.44,1.39,0),.192,.095,mat_dark,0)
 cyl(self,"Chuck back plate",Vector3(-.365,1.39,0),.185,.080,mat_steel,0)
 cyl(self,"Chuck body",Vector3(-.29,1.39,0),.169,.102,mat_bright,0)
 for k in range(3):
  var a=float(k)*TAU/3
  var jaw=block(self,"Chuck jaw",Vector3(-.222,1.39+cos(a)*.105,sin(a)*.105),Vector3(.078,.092,.049),mat_dark,.006)
  jaw.rotation.x=a
 # Tailstock, quill and handwheel.
 block(self,"Tailstock saddle",Vector3(.83,1.09,0),Vector3(.45,.12,.48),mat_dark,.014)
 block(self,"Tailstock casting",Vector3(.88,1.31,0),Vector3(.35,.42,.37),mat_paint,.045)
 cyl(self,"Tailstock quill",Vector3(.60,1.39,0),.070,.26,mat_bright,0)
 var center=CylinderMesh.new();center.top_radius=.005;center.bottom_radius=.046;center.height=.105;center.radial_segments=32
 var taper=part(self,"Center",center,Vector3(.445,1.39,0),mat_steel);taper.rotation.z=PI/2
 # Apron, cross slide and toolpost.
 block(self,"Saddle",Vector3(.12,1.10,.0),Vector3(.42,.14,.58),mat_dark,.018)
 block(self,"Apron",Vector3(.12,1.06,.32),Vector3(.43,.29,.14),mat_paint,.022)
 block(self,"Cross slide",Vector3(.12,1.20,.03),Vector3(.31,.11,.45),mat_steel,.009)
 block(self,"Compound",Vector3(.08,1.29,.05),Vector3(.24,.075,.25),mat_dark,.007)
 block(self,"Tool post",Vector3(.07,1.36,.08),Vector3(.135,.095,.135),mat_steel,.006)
 block(self,"Tool holder",Vector3(-.035,1.39,.085),Vector3(.20,.042,.05),mat_dark,.004)
 block(self,"Carbide insert",Vector3(-.145,1.416,.085),Vector3(.032,.012,.03),mat_gold,.003)
 cyl(self,"Feed rod",Vector3(.10,.94,.33),.014,1.92,mat_bright,0)
 cyl(self,"Lead screw",Vector3(.10,.88,.35),.018,1.92,mat_steel,0)
 wheel(self,Vector3(.04,1.045,.43),.105)
 wheel(self,Vector3(.35,1.24,.27),.068)
 wheel(self,Vector3(1.01,1.34,.225),.080)
 # Colored controls communicate function, rather than photo-texture noise.
 block(self,"Control strip",Vector3(-.79,1.63,.35),Vector3(.53,.15,.045),mat_dark,.010)
 for k in range(3):
  cyl(self,"Control",Vector3(-1.0+k*.13,1.63,.385),.026,.035,mat_accent if k==1 else mat_black,2)
 cyl(self,"Stop button",Vector3(-.57,1.63,.405),.037,.043,material(Color("#bf4a3b"),.43),2)
 var badge=Label3D.new();badge.text="SM  /  1440";badge.font_size=32;badge.pixel_size=.0015;badge.modulate=Color("#e8e9da");badge.position=Vector3(-.79,1.47,.355);add_child(badge)
 # Separate dimensional sample. Actual radius remains physically correct;
 # the comparison overlay exaggerates only the delta, never the stored bore.
 sample=part(self,"Bore sample",ring_mesh(STOCK*INCH/2.0,.081,.066),Vector3(.55,1.25,.265),mat_bright)
 rim=part(self,"Readable bore delta",ring_mesh(STOCK*INCH/2.0,(STOCK+.030*2.0)*INCH/2.0,.001),Vector3(.55,1.25,.267),mat_accent)
 rim.visible=false
func set_preview(on:bool):
 overbore=on;current_bore=OVER if on else STOCK
 if is_instance_valid(sample):
  sample.mesh=ring_mesh(current_bore*INCH/2.0,.081,.066)
  rim.visible=on
func validate()->bool:
 if geometry_count<45 or not is_instance_valid(sample):return false
 set_preview(true)
 var ok=absf(current_bore-4.030)<.000001 and absf((current_bore-STOCK)*.5-.015)<.000001 and rim.visible
 set_preview(false)
 if ok:print("MACHINE STUDY PASS parts=",geometry_count," exact bore 4.000/4.030 in; visual comparison only")
 return ok
