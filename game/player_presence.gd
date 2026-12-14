extends Node3D
# Original stylized work-glove and forearm, camera-space only, no collisions.
# Grip follows the held tool; no change to its physical dimensions.
var grip:Node3D
var sleeve:MeshInstance3D
var cuff:MeshInstance3D
var skin:StandardMaterial3D
var leather:StandardMaterial3D
var fabric:StandardMaterial3D
var seam:StandardMaterial3D
var amount=0.0
var last_grip=Transform3D.IDENTITY
var pieces=0
func mat(c:String)->StandardMaterial3D:
 var m=StandardMaterial3D.new();m.albedo_color=Color(c);m.roughness=.86;return m
func pill(parent:Node3D,title:String,p:Vector3,s:Vector3,m:Material)->MeshInstance3D:
 var n=MeshInstance3D.new();n.name=title;var mesh=SphereMesh.new();mesh.radius=.5;mesh.height=1;mesh.radial_segments=12;mesh.rings=6;n.mesh=mesh;n.scale=s;n.material_override=m;n.cast_shadow=GeometryInstance3D.SHADOW_CASTING_SETTING_OFF;parent.add_child(n);n.position=p;pieces+=1;return n
func tube(title:String,r:float,m:Material)->MeshInstance3D:
 var n=MeshInstance3D.new();n.name=title;var mesh=CylinderMesh.new();mesh.top_radius=r;mesh.bottom_radius=r*.94;mesh.height=1;mesh.radial_segments=14;mesh.rings=0;n.mesh=mesh;n.material_override=m;n.cast_shadow=GeometryInstance3D.SHADOW_CASTING_SETTING_OFF;add_child(n);pieces+=1;return n
func build():
 fabric=mat("#465149");leather=mat("#484743");skin=mat("#74624a");seam=mat("#2d332f")
 grip=Node3D.new();add_child(grip)
 pill(grip,"Glove palm",Vector3(0,-.037,.008),Vector3(.098,.062,.086),leather)
 # Four curled fingers wrap around the ratchet handle.
 for i in range(4):
  var x=-.031+i*.019
  var finger=pill(grip,"Curled finger",Vector3(x,-.009,.032),Vector3(.020,.062,.027),skin);finger.rotation.x=-.48
  pill(grip,"Finger tip",Vector3(x,.012,.018),Vector3(.020,.026,.032),leather)
 var thumb=pill(grip,"Thumb",Vector3(.043,-.006,-.021),Vector3(.052,.032,.035),skin);thumb.rotation.z=.62
 pill(grip,"Knuckle padding",Vector3(-.005,-.045,.033),Vector3(.080,.026,.042),seam)
 sleeve=tube("Work sleeve",.046,fabric);cuff=tube("Glove cuff",.046,seam)
 hide()
func align_tube(n:MeshInstance3D,a:Vector3,b:Vector3):
 var v=b-a
 if v.length()<.001:return
 n.position=(a+b)*.5;n.quaternion=Quaternion(Vector3.UP,v.normalized());n.scale=Vector3(1,v.length(),1)
func tick(dt:float,holding:bool,tool:Node3D,phase:float,speed:float):
 amount=move_toward(amount,1.0 if holding else 0.0,dt*(7.0 if holding else 5.0))
 visible=amount>.005
 if not visible:return
 if holding and is_instance_valid(tool):
  last_grip=tool.transform*Transform3D(Basis.IDENTITY,Vector3(-.055,-.004,0))
 grip.transform=last_grip
 grip.position.y-=.12*(1.0-amount)
 var wrist=grip.position+grip.basis*Vector3(-.024,-.055,0)
 var elbow=Vector3(.42,-.38-.014*sin(phase)*speed,-.15)
 align_tube(sleeve,elbow,wrist)
 align_tube(cuff,wrist,wrist.lerp(elbow,.19))
func validate()->bool:
 var ok=pieces>=12 and is_instance_valid(grip) and is_instance_valid(sleeve) and not visible
 if ok:print("PLAYER PRESENCE PASS ",pieces," original glove and sleeve meshes")
 return ok
