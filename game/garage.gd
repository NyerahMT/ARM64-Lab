extends Node3D
const U=preload("res://units.gd")
const W=24.0*U.FOOT
const D=22.0*U.FOOT
const H=9.0*U.FOOT
var player: CharacterBody3D
var camera: Camera3D
var sun: DirectionalLight3D
var env: Environment
var sky_mat: ProceduralSkyMaterial
var bulbs: Array[OmniLight3D]=[]
var night=false
var pitch=-.06
var yaw=0.0
var look_id=-1
var move_id=-1
var origin=Vector2.ZERO
var stick=Vector2.ZERO
var visual=false
var smoke=false
var imported=0
var status: Label
var error_count=0
func _ready():
 var args=OS.get_cmdline_user_args()
 visual="--visual" in args
 smoke="--smoke" in args
 lighting()
 architecture()
 props()
 controller()
 if not visual and not smoke:make_hud()
 set_night(false)
 if smoke:
  if imported!=4 or error_count!=0 or U.length_label(W)!="24 ft 0 in" or absf(U.inch(1)-.0254)>.00001:
   push_error("SELF MADE SMOKE FAIL");get_tree().quit(1);return
  print("SELF MADE SMOKE PASS: four imported props, imperial scale, architecture and controller")
  get_tree().quit()
 if visual:
  var folder=""
  for a in args:
   if a.begins_with("--visual-dir="):folder=a.substr(13)
  call_deferred("capture",folder)
func paint(c: Color,rough: float=.7,metal: float=0.0)->StandardMaterial3D:
 var m=StandardMaterial3D.new();m.albedo_color=c;m.roughness=rough;m.metallic=metal;return m
func tex(slug: String,key: String)->Texture2D:
 for ext in ["jpg","png"]:
  var path="res://assets/generated/"+slug+"/"+key+"."+ext
  if ResourceLoader.exists(path):return load(path)
 error_count+=1;push_error("Missing material "+slug+"/"+key);return null
func surface(slug: String,tint: Color,tile: float)->StandardMaterial3D:
 var m=paint(tint);m.albedo_texture=tex(slug,"color");m.normal_enabled=true;m.normal_texture=tex(slug,"normal");m.normal_scale=.45
 m.roughness_texture=tex(slug,"rough");m.roughness_texture_channel=BaseMaterial3D.TEXTURE_CHANNEL_RED
 m.uv1_triplanar=true;m.uv1_scale=Vector3.ONE*tile;return m
func box_part(name_: String,p: Vector3,s: Vector3,m: Material,solid: bool=false)->MeshInstance3D:
 var n=MeshInstance3D.new();n.name=name_;var mesh=BoxMesh.new();mesh.size=s;n.mesh=mesh;n.material_override=m;add_child(n);n.position=p
 if solid:
  var b=StaticBody3D.new();n.add_child(b);var sh=CollisionShape3D.new();var shape=BoxShape3D.new();shape.size=s;sh.shape=shape;b.add_child(sh)
 return n
func lighting():
 env=Environment.new();env.background_mode=Environment.BG_SKY
 var sky=Sky.new();sky_mat=ProceduralSkyMaterial.new();sky.sky_material=sky_mat;env.sky=sky
 env.ambient_light_source=Environment.AMBIENT_SOURCE_COLOR
 env.tonemap_mode=Environment.TONE_MAPPER_FILMIC
 env.tonemap_exposure=1.0;env.tonemap_white=3.5
 var we=WorldEnvironment.new();we.environment=env;add_child(we)
 sun=DirectionalLight3D.new();sun.rotation_degrees=Vector3(-34,-35,0);sun.shadow_enabled=true;sun.directional_shadow_max_distance=24.0;add_child(sun)
 var probe=ReflectionProbe.new();probe.size=Vector3(W+.5,H+.5,D+.5);probe.position=Vector3(0,H/2,0);probe.interior=true;probe.box_projection=true;add_child(probe)
func set_night(on: bool):
 night=on
 sky_mat.sky_top_color=Color("#101d38") if on else Color("#6098c6")
 sky_mat.sky_horizon_color=Color("#27354e") if on else Color("#d4dce2")
 sky_mat.ground_bottom_color=Color("#141a22") if on else Color("#777d6a")
 sky_mat.ground_horizon_color=Color("#27354e") if on else Color("#a9aea0")
 env.ambient_light_color=Color("#8aa3d2") if on else Color("#d7e3f3")
 env.ambient_light_energy=.22 if on else .55
 sun.light_color=Color("#9db6eb") if on else Color("#ffe1b6")
 sun.light_energy=.08 if on else 1.65
 for l in bulbs:l.light_energy=2.0 if on else .65
 if is_instance_valid(status):status.text="11:20 PM" if on else "4:35 PM"
func architecture():
 var slab=surface("concrete_floor",Color("#b9b5a9"),.65)
 var wall=surface("painted_plaster_wall",Color("#e5dfce"),.55)
 var road=surface("asphalt_floor",Color("#97958e"),.5)
 var trim=paint(Color("#d7d4c9"))
 var dark=paint(Color("#3b413b"),.48,.15)
 var green=paint(Color("#65725d"))
 var wood=paint(Color("#987758"),.68)
 var steel=paint(Color("#5d645e"),.43,.3)
 var light=paint(Color("#f9ecd1"),.32);light.emission_enabled=true;light.emission=Color("#fff0ce");light.emission_energy_multiplier=.8
 box_part("Slab",Vector3(0,-.10,0),Vector3(W,.2,D),slab,true)
 box_part("Driveway",Vector3(0,-.13,D/2+3.4),Vector3(W,.18,6.8),road,true)
 box_part("Yard",Vector3(0,-.25,0),Vector3(45,.2,45),green,true)
 box_part("Back wall",Vector3(0,H/2,-D/2),Vector3(W,H,.16),wall,true)
 box_part("Left wall",Vector3(-W/2,H/2,0),Vector3(.16,H,D),wall,true)
 # Real window opening in right wall, not a painted rectangle.
 var wx=W/2;var wz=-.75;var ww=1.55;var sill=1.03;var wh=1.15
 box_part("Window sill wall",Vector3(wx,sill/2,wz),Vector3(.16,sill,ww),wall,true)
 box_part("Window header",Vector3(wx,(H+sill+wh)/2,wz),Vector3(.16,H-sill-wh,ww),wall,true)
 for segment in [[-D/2,wz-ww/2],[wz+ww/2,D/2]]:
  box_part("Side wall",Vector3(wx,H/2,(segment[0]+segment[1])/2),Vector3(.16,H,segment[1]-segment[0]),wall,true)
 for z in [wz-ww/2,wz,wz+ww/2]:
  box_part("Window jamb",Vector3(wx-.10,sill+wh/2,z),Vector3(.12,wh+.1,.065),trim,true)
 for y in [sill,sill+wh]:
  box_part("Window trim",Vector3(wx-.10,y,wz),Vector3(.22,.065,ww+.13),trim,true)
 box_part("Ceiling",Vector3(0,H+.085,0),Vector3(W,.17,D),trim,true)
 # Open 16-foot garage door; panel sections stored horizontally under ceiling.
 var opening=U.ft(16)
 for sign_ in [-1,1]:
  box_part("Door pier",Vector3(sign_*(W+opening)/4,H/2,D/2),Vector3((W-opening)/2,H,.18),wall,true)
  box_part("Door jamb",Vector3(sign_*opening/2,1.13,D/2-.12),Vector3(.09,2.26,.13),trim,true)
  box_part("Door track",Vector3(sign_*(opening/2+.06),H-.14,D/2-1.20),Vector3(.05,.07,2.35),steel)
 box_part("Door header",Vector3(0,(H+2.25)/2,D/2),Vector3(opening,H-2.25,.18),wall,true)
 for i in range(5):
  box_part("Sectional panel",Vector3(0,H-.16,D/2-.25-i*.43),Vector3(opening,.045,.42),trim)
 for x in [-W/2+.09,W/2-.09]:
  box_part("Base trim",Vector3(x,.055,0),Vector3(.045,.11,D-.16),trim)
 box_part("Back base trim",Vector3(0,.055,-D/2+.09),Vector3(W-.16,.11,.045),trim)
 # Structural built-in bench; no fake lathe.
 var bx=-1.75;var bz=-D/2+.50
 box_part("Bench butcher block",Vector3(bx,.91,bz),Vector3(2.5,.075,.78),wood,true)
 for x in [bx-1.15,bx+1.15]:
  for z in [bz-.32,bz+.32]:
   box_part("Bench leg",Vector3(x,.44,z),Vector3(.075,.88,.075),dark,true)
 box_part("Bench lower shelf",Vector3(bx,.19,bz),Vector3(2.37,.04,.65),wood,true)
 box_part("Bench backboard",Vector3(bx,1.43,-D/2+.13),Vector3(2.50,1.0,.07),wood)
 # A restrained industrial lighting layout with fixture housings.
 for z in [-1.60,1.28]:
  box_part("Fixture body",Vector3(0,H-.10,z),Vector3(2.05,.12,.18),dark)
  box_part("Diffuser",Vector3(0,H-.17,z),Vector3(1.96,.04,.14),light)
  var l=OmniLight3D.new();l.position=Vector3(0,H-.25,z);l.omni_range=6.0;l.light_color=Color("#fff0d5");l.shadow_enabled=true;add_child(l);bulbs.append(l)
 # A few simple exterior massing forms remain intentionally out of the hero camera.
 box_part("Neighbor fence",Vector3(0,.85,12),Vector3(22,1.7,.12),wood,true)
func mesh_bounds(node: Node3D,root: Node3D)->AABB:
 var combined=AABB();var first=true
 for n in node.find_children("*","MeshInstance3D",true,false):
  var b: AABB=root.global_transform.affine_inverse()*n.global_transform*n.get_aabb()
  if first:combined=b;first=false
  else:combined=combined.merge(b)
 return combined
func imported_prop(slug: String,p: Vector3,height: float,angle: float,solid: bool):
 var path="res://assets/generated/"+slug+"/model.gltf"
 if not ResourceLoader.exists(path):
  error_count+=1;push_error("Missing model "+slug);return
 var packed=load(path) as PackedScene
 if packed==null:error_count+=1;return
 var pivot=Node3D.new();pivot.name=slug;add_child(pivot)
 var model=packed.instantiate() as Node3D;pivot.add_child(model)
 var b=mesh_bounds(model,pivot)
 if b.size.y<.00001:error_count+=1;push_error("Invalid bounds "+slug);return
 var scale_factor=height/b.size.y
 model.scale*=scale_factor
 model.position-=Vector3(b.get_center().x,b.position.y,b.get_center().z)*scale_factor
 pivot.position=p;pivot.rotation.y=deg_to_rad(angle)
 if solid:
  var body=StaticBody3D.new();pivot.add_child(body);var col=CollisionShape3D.new();body.add_child(col)
  var sh=BoxShape3D.new();sh.size=b.size*scale_factor;col.shape=sh;col.position.y=height/2
 imported+=1
 print("IMPORTED ",slug," dimensions ",U.length_label(b.size.x*scale_factor)," x ",U.length_label(height))
func props():
 imported_prop("metal_tool_chest",Vector3(1.25,0,-D/2+.55),1.10,0,true)
 imported_prop("tool_cart",Vector3(2.60,0,-.65),.88,-90,true)
 imported_prop("steel_frame_shelves_02",Vector3(-W/2+.50,0,.25),1.95,90,true)
 imported_prop("ratchet_wrench",Vector3(-1.5,.95,-D/2+.50),.035,20,false)
func controller():
 player=CharacterBody3D.new();add_child(player);player.position=Vector3(0,.02,2.20)
 var col=CollisionShape3D.new();var shape=CapsuleShape3D.new();shape.radius=.24;shape.height=1.76;col.shape=shape;col.position.y=.88;player.add_child(col)
 camera=Camera3D.new();player.add_child(camera);camera.position.y=U.ft(5)+U.inch(8);camera.fov=74;camera.near=.045;camera.far=80;camera.current=true
func make_hud():
 var canvas=CanvasLayer.new();add_child(canvas)
 status=Label.new();canvas.add_child(status);status.position=Vector2(44,26);status.add_theme_font_size_override("font_size",21)
 var label=Label.new();canvas.add_child(label);label.text="HOME  /  GARAGE";label.position=Vector2(44,54);label.modulate=Color("#b6c3b9")
 var btn=Button.new();canvas.add_child(btn);btn.text="Day / Night";btn.set_anchors_and_offsets_preset(Control.PRESET_TOP_RIGHT);btn.offset_left=-190;btn.offset_right=-44;btn.offset_top=22;btn.offset_bottom=68;btn.pressed.connect(func():set_night(not night))
 var aim=Label.new();canvas.add_child(aim);aim.text="+";aim.set_anchors_and_offsets_preset(Control.PRESET_CENTER);aim.offset_left=-5;aim.offset_top=-12;aim.modulate=Color(1,1,1,.55)
func _unhandled_input(e):
 if visual or smoke:return
 if e is InputEventKey and e.pressed and e.keycode==KEY_N:set_night(not night)
 if e is InputEventScreenTouch:
  if e.pressed:
   if e.position.x<get_viewport().get_visible_rect().size.x*.43 and move_id==-1:move_id=e.index;origin=e.position
   elif look_id==-1:look_id=e.index
  else:
   if e.index==move_id:move_id=-1;stick=Vector2.ZERO
   if e.index==look_id:look_id=-1
 if e is InputEventScreenDrag:
  if e.index==move_id:stick=((e.position-origin)/72).limit_length()
  if e.index==look_id:look(e.relative)
 if e is InputEventMouseMotion and Input.is_mouse_button_pressed(MOUSE_BUTTON_RIGHT):look(e.relative)
func look(delta: Vector2):
 yaw-=delta.x*.004;pitch=clampf(pitch-delta.y*.004,-1.35,1.35);player.rotation.y=yaw;camera.rotation.x=pitch
func _physics_process(dt):
 if visual or smoke:return
 var v=stick+Vector2(float(Input.is_physical_key_pressed(KEY_D))-float(Input.is_physical_key_pressed(KEY_A)),float(Input.is_physical_key_pressed(KEY_S))-float(Input.is_physical_key_pressed(KEY_W)))
 var dir=Vector3(v.x,0,v.y).limit_length().rotated(Vector3.UP,yaw)
 player.velocity.x=move_toward(player.velocity.x,dir.x*2.4,dt*15);player.velocity.z=move_toward(player.velocity.z,dir.z*2.4,dt*15)
 player.velocity.y-=9.81*dt;player.move_and_slide()
func capture(folder: String):
 if imported!=4 or error_count!=0 or folder.is_empty():get_tree().quit(1);return
 DirAccess.make_dir_recursive_absolute(folder)
 for mode in [false,true]:
  set_night(mode)
  for shot in [0,1]:
   player.position=Vector3(-.25,.02,2.60) if shot==0 else Vector3(2.8,.02,1.85)
   camera.rotation=Vector3(-.10,0,0);player.rotation.y=0.12 if shot==0 else .70
   for i in range(12):await get_tree().process_frame
   await RenderingServer.frame_post_draw
   var img=get_viewport().get_texture().get_image()
   var name_=("night" if mode else "day")+"-"+str(shot+1)+".png"
   if img==null or img.save_png(folder.path_join(name_))!=OK:
    push_error("SCREENSHOT FAILED");get_tree().quit(2);return
   print("CAPTURE ",name_," ",img.get_size())
 print("SELF MADE VISUAL CAPTURE PASS")
 get_tree().quit()
