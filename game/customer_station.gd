extends Node3D
# Original simple annular flange. Four independently shaded working sectors.
var part:Node3D
var brush_model:Node3D
var sectors:Array[MeshInstance3D]=[]
var finishes:Array[StandardMaterial3D]=[]
var markers:Array[MeshInstance3D]=[]
var marker_material:StandardMaterial3D
var dirty=Color("#574538")
var clean=Color("#9b9e96")
var selected=0
func mat(c:Color,rough:float)->StandardMaterial3D:
 var m=StandardMaterial3D.new();m.albedo_color=c;m.roughness=rough;return m
func box(parent:Node3D,p:Vector3,size:Vector3,m:Material)->MeshInstance3D:
 var mesh=BoxMesh.new();mesh.size=size
 var n=MeshInstance3D.new();n.mesh=mesh;n.material_override=m;parent.add_child(n);n.position=p;return n
func quad(st:SurfaceTool,a:Vector3,b:Vector3,c:Vector3,d:Vector3,n:Vector3):
 for v in [a,b,c,a,c,d]:
  st.set_normal(n);st.add_vertex(v)
func point(a:float,r:float,y:float)->Vector3:return Vector3(sin(a)*r,y,cos(a)*r)
func wedge(k:int)->ArrayMesh:
 var st=SurfaceTool.new();st.begin(Mesh.PRIMITIVE_TRIANGLES)
 var r=.115;var inner=.053;var top=.053;var bottom=.012
 for i in range(12):
  var a=(float(k)+float(i)/12.0)*PI*.5
  var b=(float(k)+float(i+1)/12.0)*PI*.5
  var normal=Vector3(sin((a+b)*.5),0,cos((a+b)*.5))
  quad(st,point(a,inner,top),point(a,r,top),point(b,r,top),point(b,inner,top),Vector3.UP)
  quad(st,point(a,r,top),point(a,r,bottom),point(b,r,bottom),point(b,r,top),normal)
  quad(st,point(a,inner,bottom),point(a,inner,top),point(b,inner,top),point(b,inner,bottom),-normal)
 return st.commit()
func build():
 # Tray stays visible even when there is no customer part.
 box(self,Vector3(0,.004,0),Vector3(.39,.012,.35),mat(Color("#34403e"),.9))
 part=Node3D.new();part.name="CustomerFlange";add_child(part)
 marker_material=mat(Color("#d9bb75"),.8)
 for k in range(4):
  var mesh=MeshInstance3D.new();mesh.mesh=wedge(k)
  var finish=mat(dirty,.94);finish.cull_mode=BaseMaterial3D.CULL_DISABLED
  mesh.material_override=finish;part.add_child(mesh);sectors.append(mesh);finishes.append(finish)
  var a=(float(k)+.5)*PI*.5
  var marker=box(part,point(a,.136,.016),Vector3(.018,.008,.018),marker_material);markers.append(marker)
 brush_model=Node3D.new();add_child(brush_model)
 box(brush_model,Vector3(0,.029,0),Vector3(.11,.025,.035),mat(Color("#9a7143"),.87))
 for i in range(6):
  for j in range(3):box(brush_model,Vector3(-.045+i*.016,.006,-.012+j*.012),Vector3(.009,.025,.009),mat(Color("#c2a66a"),.96))
 brush_model.hide();part.hide()
func select_sector(i:int):
 selected=i
 for k in range(4):markers[k].visible=k==selected
func sync(job):
 part.visible=job.active()
 for i in range(4):
  finishes[i].albedo_color=clean.lerp(dirty,job.dirt[i])
  finishes[i].roughness=lerpf(.37,.94,job.dirt[i])
  finishes[i].metallic=lerpf(.5,.02,job.dirt[i])
 select_sector(selected)
func animate_brush(on:bool,k:int,t:float):
 brush_model.visible=on
 if not on:return
 var a=(float(k)+.5)*PI*.5
 brush_model.position=point(a,.082,.06)+Vector3(cos(a),0,-sin(a))*sin(t*30.0)*.038
 brush_model.rotation.y=a
func validate()->bool:
 var ok=sectors.size()==4 and finishes.size()==4 and markers.size()==4 and is_instance_valid(brush_model) and not part.visible
 if ok:print("CUSTOMER STATION PASS four independently shaded flange sectors, selection and brush geometry")
 return ok
