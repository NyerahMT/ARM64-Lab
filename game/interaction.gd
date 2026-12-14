extends Node3D
# Dedicated interaction layer. The ray also hits ordinary collision bodies,
# so targets cannot be activated through walls or from across the property.
const REACH=2.65
var camera:Camera3D
var player:CharacterBody3D
var tool:Node3D
var tool_area:Area3D
var carrying=false
var areas:Array[Area3D]=[]
func setup(c:Camera3D,p:CharacterBody3D,t:Node3D):
 camera=c;player=p;tool=t
func register(id:String,parent:Node3D,offset:Vector3,size:Vector3):
 if parent==null:return
 var area=Area3D.new();area.name="Interact_"+id;area.collision_layer=2;area.collision_mask=0;area.monitoring=false;area.monitorable=false
 parent.add_child(area);area.position=offset;area.set_meta("action",id)
 var col=CollisionShape3D.new();var shape=BoxShape3D.new();shape.size=size;col.shape=shape;area.add_child(col)
 areas.append(area)
 if id=="wrench":tool_area=area
func query(from:Vector3,to:Vector3,mask:int,include_areas:bool)->Dictionary:
 var q=PhysicsRayQueryParameters3D.create(from,to,mask,[player.get_rid()])
 q.collide_with_areas=include_areas
 return get_world_3d().direct_space_state.intersect_ray(q)
func focus()->String:
 var from=camera.global_position
 var hit=query(from,from-camera.global_transform.basis.z*REACH,3,true)
 if hit.is_empty():return ""
 var collider=hit.collider
 if collider is Area3D and collider.has_meta("action"):return str(collider.get_meta("action"))
 return ""
func pickup()->bool:
 if carrying or not is_instance_valid(tool):return false
 carrying=true
 tool.reparent(camera,false)
 tool.position=Vector3(.23,-.23,-.60);tool.rotation=Vector3(-.25,.3,-.4)
 tool_area.set_deferred("collision_layer",0)
 return true
func placement()->Dictionary:
 if not carrying:return {}
 var from=camera.global_position
 var hit=query(from,from-camera.global_transform.basis.z*REACH,1,false)
 if hit.is_empty() or hit.normal.dot(Vector3.UP)<.86:return {}
 # Only horizontal surfaces in reach; no placement inside the player.
 if hit.position.distance_to(player.global_position)<.30:return {}
 return hit
func place()->bool:
 var hit=placement()
 if hit.is_empty():return false
 tool.reparent(get_parent(),true)
 tool.global_position=hit.position+Vector3.UP*.012;tool.global_rotation=Vector3(0,camera.global_rotation.y,0)
 carrying=false;tool_area.set_deferred("collision_layer",2)
 return true
func validate()->bool:
 if areas.size()!=4 or tool==null or tool_area==null:return false
 var home=tool.global_transform
 if not pickup() or not carrying or tool.get_parent()!=camera:return false
 # Restore the tool without a camera-dependent placement ray in the fixture.
 tool.reparent(get_parent(),true);tool.global_transform=home
 carrying=false;tool_area.set_deferred("collision_layer",2)
 # Actual target and occlusion ray: a point in front of the light switch.
 var target:Area3D=areas[1];var center=target.global_position
 var hit=query(center+Vector3(0,0,.65),center-Vector3(0,0,.03),3,true)
 if hit.is_empty() or hit.collider!=target:
  print("INTERACTION FAIL switch ray ",hit);return false
 print("INTERACTION PASS registered=",areas.size()," reach=",REACH," pickup and target ray")
 return true
