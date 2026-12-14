extends RefCounted
# The maximum rise is seven inches. Test the full capsule, not just a ray,
# so stepping cannot clip through overhangs or climb vertical walls.
const MAX_STEP=7.0*.0254
const MARGIN=.001
static func try_step(body: CharacterBody3D,motion: Vector3)->bool:
 if motion.length_squared()<.0000001:return false
 var start=body.global_transform
 if not body.test_move(start,motion,null,MARGIN):return false
 var up=Vector3.UP*(MAX_STEP+.008)
 if body.test_move(start,up,null,MARGIN):return false
 var raised=start;raised.origin+=up
 if body.test_move(raised,motion,null,MARGIN):return false
 raised.origin+=motion
 var drop=KinematicCollision3D.new()
 if not body.test_move(raised,-Vector3.UP*(MAX_STEP+.035),drop,MARGIN):return false
 if drop.get_normal().dot(Vector3.UP)<.70:return false
 var landed=raised;landed.origin+=drop.get_travel()
 var rise=landed.origin.y-start.origin.y
 if rise<.002 or rise>MAX_STEP+.003:return false
 body.global_transform=landed
 body.velocity.y=0.0
 body.apply_floor_snap()
 return true
static func fixture(parent: Node3D,pos: Vector3,size: Vector3)->StaticBody3D:
 var b=StaticBody3D.new();parent.add_child(b);b.position=pos
 var c=CollisionShape3D.new();var shape=BoxShape3D.new();shape.size=size;c.shape=shape;b.add_child(c);return b
static func regression(parent: Node3D)->bool:
 var root=Node3D.new();parent.add_child(root)
 fixture(root,Vector3(-1,19.9,0),Vector3(2,.2,3))
 var body=CharacterBody3D.new();root.add_child(body)
 body.safe_margin=MARGIN
 var c=CollisionShape3D.new();var cap=CapsuleShape3D.new();cap.radius=.24;cap.height=1.76;c.shape=cap;c.position.y=.88;body.add_child(c)
 var ok=true
 for height in [.0254,.1524,.3048]:
  var step=fixture(root,Vector3(.75,20.0+height/2,0),Vector3(1.5,height,3))
  body.position=Vector3(-.30,20.002,0);body.velocity=Vector3.ZERO
  await parent.get_tree().physics_frame
  await parent.get_tree().physics_frame
  var stepped=try_step(body,Vector3(.52,0,0))
  var expected=height<=MAX_STEP
  if stepped!=expected or (expected and absf(body.position.y-(20.0+height))>.012):
   print("STEP FAIL ",height," result ",stepped," position ",body.position);ok=false
  else:print("STEP PASS ",height/.0254," inches expected=",expected)
  step.free()
 root.free()
 return ok
