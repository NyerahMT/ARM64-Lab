extends Node3D
# Dedicated interaction layer. The ray also hits ordinary collision bodies,
# so targets cannot be activated through walls or from across the property.
const REACH=2.65
var camera:Camera3D
var player:CharacterBody3D
var tool:Node3D
var tool_area:Area3D
var carrying=false
var carry_tween:Tween
var last_surface=""
var home:Transform3D
var home_parent:Node3D
var areas:Array[Area3D]=[]
func setup(c:Camera3D,p:CharacterBody3D,t:Node3D):
 camera=c;player=p;tool=t
 if tool!=null:home=tool.global_transform;home_parent=tool.get_parent()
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
 if is_instance_valid(carry_tween):carry_tween.kill()
 tool.position=Vector3(.21,-.34,-.43);tool.rotation=Vector3(-.70,-.35,.42)
 carry_tween=create_tween().set_parallel(true)
 carry_tween.tween_property(tool,"position",Vector3(.21,-.17,-.43),.20).set_trans(Tween.TRANS_CUBIC).set_ease(Tween.EASE_OUT)
 carry_tween.tween_property(tool,"rotation",Vector3(-.52,-.35,.42),.20).set_trans(Tween.TRANS_CUBIC).set_ease(Tween.EASE_OUT)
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
 if is_instance_valid(carry_tween):carry_tween.kill()
 last_surface=""
 if hit.collider is Node and hit.collider.get_parent()!=null:last_surface=str(hit.collider.get_parent().name)
 tool.reparent(get_parent(),true)
 tool.global_position=hit.position+Vector3.UP*.012;tool.global_rotation=Vector3(0,camera.global_rotation.y,0)
 carrying=false;tool_area.set_deferred("collision_layer",2)
 return true
func restore_home():
 if not carrying:return
 if is_instance_valid(carry_tween):carry_tween.kill()
 tool.reparent(home_parent,true);tool.global_transform=home
 carrying=false;tool_area.set_deferred("collision_layer",2)
func validate()->bool:
 if areas.size()!=7 or tool==null or tool_area==null:return false
 var dimensions:Vector3=tool.get_meta("size")
 if absf(dimensions.x-.2286)>.001 or dimensions.y>dimensions.x*.35 or dimensions.z>dimensions.x*.65:
  print("TOOL SCALE FAIL ",dimensions);return false
 var original=tool.global_transform
 if not pickup() or not carrying or tool.get_parent()!=camera:return false
 # Restore the tool without a camera-dependent placement ray in the fixture.
 restore_home()
 if tool.global_position.distance_to(original.origin)>.001:return false
 print("TOOL SCALE PASS length=",dimensions.x," m; 9-inch ratchet")
 # Actual target and occlusion ray: a point in front of the light switch.
 var target:Area3D=areas[1];var center=target.global_position
 var hit=query(center+Vector3(0,0,.65),center-Vector3(0,0,.03),3,true)
 if hit.is_empty() or hit.collider!=target:
  print("INTERACTION FAIL switch ray ",hit);return false
 print("INTERACTION PASS registered=",areas.size()," reach=",REACH," pickup and target ray")
 return true
