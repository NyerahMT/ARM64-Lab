extends Node3D
# Five rigid sections with shared hinge points on a vertical-to-horizontal
# track. The panel center and tangent are derived from its two hinges.
const COUNT=5
const LENGTH=.448
const THICK=.065
const RADIUS=.28
const CURVE_START=2.24
const ARC=PI*.5*RADIUS
var front:float
var top:float
var open_start:float
var panels:Array[AnimatableBody3D]=[]
var hinges:Array[Vector3]=[]
func path(s:float)->Vector3:
 if s<=CURVE_START:return Vector3(0,s,front)
 if s<CURVE_START+ARC:
  var a=(s-CURVE_START)/RADIUS
  return Vector3(0,CURVE_START+RADIUS*sin(a),front-RADIUS*(1.0-cos(a)))
 return Vector3(0,top,front-RADIUS-(s-CURVE_START-ARC))
func advance(s:float)->float:
 # Chord length, not arc length, is the actual rigid panel dimension.
 var lo=s;var hi=s+LENGTH+.30
 var a=path(s)
 for i in range(22):
  var mid=(lo+hi)*.5
  if path(mid).distance_to(a)<LENGTH:lo=mid
  else:hi=mid
 return (lo+hi)*.5
func mesh_box(parent:Node3D,p:Vector3,size:Vector3,m:Material)->MeshInstance3D:
 var n=MeshInstance3D.new();var mesh=BoxMesh.new();mesh.size=size;n.mesh=mesh;n.material_override=m;parent.add_child(n);n.position=p;return n
func build(width:float,ceiling:float,face_z:float,finish:Material,trim:Material,steel:Material):
 front=face_z-.14;top=CURVE_START+RADIUS;open_start=CURVE_START+ARC+.06
 for side in [-1,1]:
  # Tracks follow the identical analytic path, including the curved elbow.
  var x=side*(width/2+.055)
  var end=open_start+COUNT*LENGTH+.12
  var segments=36
  for k in range(segments):
   var a=path(float(k)*end/segments);var b=path(float(k+1)*end/segments)
   var v=b-a
   var n=mesh_box(self,Vector3(x,(a.y+b.y)/2,(a.z+b.z)/2),Vector3(.045,v.length()+.006,.045),steel)
   n.rotation.x=atan2(v.z,v.y)
 for k in range(COUNT):
  var body=AnimatableBody3D.new();body.name="Section_"+str(k);body.sync_to_physics=false;add_child(body)
  mesh_box(body,Vector3.ZERO,Vector3(width,LENGTH-.003,THICK),finish)
  # Raised panel design rather than a floating striped slab.
  for bay in range(4):
   var x=-width/2+width*(float(bay)+.5)/4
   mesh_box(body,Vector3(x,0,THICK*.5+.004),Vector3(width/4-.09,LENGTH-.095,.012),finish)
  mesh_box(body,Vector3(0,-LENGTH/2+.011,THICK*.5+.006),Vector3(width-.04,.018,.012),trim)
  if k==0:mesh_box(body,Vector3(0,-LENGTH/2+.006,0),Vector3(width,.018,THICK+.015),trim)
  for side in [-1,1]:
   mesh_box(body,Vector3(side*(width/2-.035),-LENGTH/2+.014,-.045),Vector3(.055,.055,.05),steel)
  var c=CollisionShape3D.new();var shape=BoxShape3D.new();shape.size=Vector3(width,LENGTH-.003,THICK);c.shape=shape;body.add_child(c)
  panels.append(body)
 pose(1.0)
func pose(amount:float):
 if panels.size()!=COUNT:return
 hinges.clear()
 var s=clampf(amount,0.0,1.0)*open_start
 hinges.append(path(s))
 for k in range(COUNT):
  s=advance(s);hinges.append(path(s))
  var a=hinges[k];var b=hinges[k+1];var v=b-a
  panels[k].position=(a+b)*.5
  panels[k].rotation.x=atan2(v.z,v.y)
func validate()->bool:
 if panels.size()!=COUNT:return false
 # Inspect actual panel endpoints at every travel sample, not just end states.
 for i in range(41):
  pose(float(i)/40)
  for k in range(COUNT):
   var panel=panels[k]
   var a=panel.position-panel.transform.basis.y*LENGTH*.5
   var b=panel.position+panel.transform.basis.y*LENGTH*.5
   if a.distance_to(hinges[k])>.001 or b.distance_to(hinges[k+1])>.001:
    print("DOOR HINGE FAIL ",i," ",k," ",a," ",b);pose(1.0);return false
   if not panel.get_child(panel.get_child_count()-1) is CollisionShape3D:return false
  if i==0 and (absf(hinges[0].y)>.001 or absf(hinges[COUNT].y-COUNT*LENGTH)>.001):return false
  if i==40 and (absf(hinges[0].y-top)>.001 or absf(hinges[COUNT].y-top)>.001):return false
 pose(1.0)
 print("DOOR TRACK PASS 41 poses; 205 rigid sections; connected hinges and panel colliders")
 return true
