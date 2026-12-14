extends Node3D
const U=preload("res://units.gd")
const W=24.0*U.FOOT
const D=22.0*U.FOOT
const H=9.0*U.FOOT
const Grass=preload("res://lawn.gd")
const Machine=preload("res://machine_study.gd")
const Interact=preload("res://interaction.gd")
const Sound=preload("res://world_audio.gd")
const Shift=preload("res://starter_shift.gd")
const Night=preload("res://night_one.gd")
const Jobs=preload("res://customer_jobs.gd")
const Station=preload("res://customer_station.gd")
var jobs=Jobs.new()
var station:Node3D
var job_bench:Node3D
var phone:PanelContainer
var phone_text:Label
var accept_basic:Button
var accept_heavy:Button
var order_solvent:Button
var order_brush:Button
var turn_in:Button
var job_next:Button
var scrubbing=false
var work_sector=0
var scrub_sound_timer=0.0
var job_area:Area3D
const SAVE_PATH="user://self_made_v1.cfg"
var night_one:Node3D
var project_block:Node3D
var radio:Node3D
var project_bench:Node3D
var project_note:Node3D
var inspection_kind="lathe"
var radio_on=true
var bore_index=0
var note_review:Button
var radio_indicator:Label3D
const Presence=preload("res://player_presence.gd")
var shift=Shift.new()
var presence:Node3D
var task_label:Label
var task_progress:Label
var money_label:Label
var reticle:Label
var notebook:PanelContainer
var notebook_tasks:Label
var toast:Label
var toast_time=0.0
var fade:ColorRect
var fade_tween:Tween
var aim_text=""
var tree_motion:Array[Node3D]=[]
var world_clock=0.0
var step_phase=0.0
var walk_blend=0.0
var camera_base_y=0.0
var moving_amount=0.0
var hand_sway=0.0
var interaction: Node3D
var audio: Node3D
var wrench: Node3D
var wrench_home: Vector3
var door_panels:Array[Node3D]=[]
const Door=preload("res://sectional_door.gd")
var door_track:Node3D
var door_fraction=1.0
var door_target=1.0
var lights_on=true
var switch_mesh:MeshInstance3D
var fixture_meshes:Array[MeshInstance3D]=[]
var prompt:Label
var preview_button:Button
var pending_interact=false
var machine: Node3D
var inspection=false
var inspection_camera: Camera3D
var work_button: Button
var readout: Label
var world_hud: Control
const Walk=preload("res://walking.gd")
const Site=preload("res://site.gd")
var site: Node3D
const GROUND_Y=-.075
const ROAD_Y=-.04
const EYE=5.0*U.FOOT+8.0*U.INCH
var lawn: Node3D
var grass_timer=0.0
var player: CharacterBody3D
var camera: Camera3D
var sun: DirectionalLight3D
var env: Environment
var sky_mat: ProceduralSkyMaterial
var bulbs: Array[OmniLight3D]=[]
var window_fill: OmniLight3D
var work_light: SpotLight3D
const EXPECTED_PROPS=14
const EXPECTED_PLACES=2
var places=0
var property_root: Node3D
var location_label: Label
var porch_light: OmniLight3D
var street_lights: Array[OmniLight3D]=[]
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
 property()
 props()
 site.shop_details()
 build_project()
 if error_count!=0 or project_block==null or radio==null or project_note==null:
  push_error("WORLD REGRESSION FAIL: Night One initialization");get_tree().quit(1);return
 build_customer_station()
 if smoke:make_machine()
 if not smoke and not visual:load_progress()
 sync_station()
 controller()
 make_interactions()
 presence=Presence.new();camera.add_child(presence);presence.build()
 audio=Sound.new();add_child(audio);audio.setup()
 audio.set_radio_position(radio.global_position+Vector3.UP*.12)
 audio.toggle_radio(radio_on)
 radio_indicator.visible=radio_on
 make_lawn()
 if not smoke:make_hud()
 lights_on=true
 switch_mesh.rotation.x=.35
 set_night(true)
 if not smoke and not visual:transition()
 refresh_task_ui()
 if not smoke and not visual:audio.start()
 if smoke:
  if imported!=EXPECTED_PROPS or places!=EXPECTED_PLACES or error_count!=0 or U.length_label(W)!="24 ft 0 in" or absf(U.inch(1)-.0254)>.00001:
   push_error("SELF MADE SMOKE FAIL");get_tree().quit(1);return
  call_deferred("world_smoke")
 if visual:
  var folder=""
  for a in args:
   if a.begins_with("--visual-dir="):folder=a.substr(13)
  call_deferred("capture",folder)
func paint(c: Color,rough: float=.7,metal: float=0.0)->StandardMaterial3D:
 var m=StandardMaterial3D.new();m.albedo_color=c;m.roughness=rough;m.metallic=metal;return m
func tex(slug: String,key: String)->Texture2D:
 var graded="res://assets/generated/"+slug+"/graded.png"
 if key=="color" and ResourceLoader.exists(graded):return load(graded)
 for ext in ["jpg","png"]:
  var path="res://assets/generated/"+slug+"/"+key+"."+ext
  if ResourceLoader.exists(path):return load(path)
 error_count+=1;push_error("Missing material "+slug+"/"+key);return null
# Environmental materials are intentionally matte and color-led.
# Only broad wood/siding/roof patterns survive; no photo-normal maps.
func surface(slug: String,tint: Color,tile: float)->StandardMaterial3D:
 var palette={
  "concrete_floor":Color("#a9adb1"),"painted_plaster_wall":Color("#dfd6c5"),
  "asphalt_floor":Color("#515963"),"grass_path_3":Color("#6d944e"),
  "wood_table":Color("#a37d51"),"white_planks_clean":Color("#a9c0af"),
  "roof_slates_03":Color("#444e58")}
 var m=paint(palette.get(slug,tint),.88)
 if slug in ["wood_table","white_planks_clean","roof_slates_03"]:
  m.albedo_texture=tex(slug,"color");m.uv1_triplanar=true;m.uv1_scale=Vector3.ONE*tile
  m.albedo_color=Color("#dfdcd0") if slug!="roof_slates_03" else Color("#b2bfca")
 return m
# Imported models retain their authored geometry, atlas and material slots.
# The matte world pass removes photo-normal/metallic response without losing windows.
func stylize_import(root:Node3D,world:bool):
 var shared={}
 for node in root.find_children("*","MeshInstance3D",true,false):
  if node.mesh==null:continue
  for k in range(node.mesh.get_surface_count()):
   var original=node.get_active_material(k)
   if not original is StandardMaterial3D:continue
   if not shared.has(original):
    var m=original.duplicate() as StandardMaterial3D
    m.normal_enabled=false;m.roughness_texture=null;m.metallic_texture=null
    if m.transparency==BaseMaterial3D.TRANSPARENCY_DISABLED:
     m.roughness=.83 if world else .56
     m.metallic=0.0 if world else minf(m.metallic,.55)
     m.albedo_color=m.albedo_color.lerp(Color.WHITE,.06)
    shared[original]=m
   node.set_surface_override_material(k,shared[original])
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
 env.tonemap_exposure=1.0;env.tonemap_white=3.0
 # Atmospheric perspective softens the horizon without expensive volumetrics.
 env.fog_enabled=true;env.fog_density=.008;env.fog_sky_affect=.45
 env.adjustment_enabled=true;env.adjustment_saturation=1.16;env.adjustment_contrast=1.04
 var we=WorldEnvironment.new();we.environment=env;add_child(we)
 sun=DirectionalLight3D.new();sun.rotation_degrees=Vector3(-36,32,0);sun.shadow_enabled=true;sun.shadow_blur=2.0;sun.directional_shadow_max_distance=65.0;add_child(sun)
 var probe=ReflectionProbe.new();probe.size=Vector3(W+.5,H+.5,D+.5);probe.position=Vector3(0,H/2,0);probe.interior=true;probe.box_projection=true;add_child(probe)
func set_night(on: bool):
 night=on
 sky_mat.sky_top_color=Color("#26364c") if on else Color("#85939d")
 sky_mat.sky_horizon_color=Color("#514d58") if on else Color("#bbc7cc")
 sky_mat.ground_bottom_color=Color("#141a22") if on else Color("#777d6a")
 sky_mat.ground_horizon_color=Color("#33465b") if on else Color("#d4d0b5")
 env.fog_light_color=Color("#424c60") if on else Color("#adb9be")
 env.fog_density=.012 if on else .009
 env.ambient_light_color=Color("#a7b6d3") if on else Color("#c4d8ed")
 env.ambient_light_energy=.29 if on else .53
 sun.light_color=Color("#9db6eb") if on else Color("#ffe1b5")
 sun.light_energy=.065 if on else .68
 for l in bulbs:
  l.light_color=Color("#ffce94");l.light_energy=(1.45 if on else .65) if lights_on else 0.0
 window_fill.light_energy=.035 if on else .55
 work_light.light_energy=(1.30 if on else .55) if lights_on else 0.0
 if is_instance_valid(night_one):night_one.set_lamp(lights_on)
 for fixture in fixture_meshes:
  var material=fixture.material_override as StandardMaterial3D
  if material!=null:material.emission_enabled=lights_on
 if is_instance_valid(audio):audio.set_context(on,is_inside(),lights_on)
 porch_light.light_energy=1.55 if on else 0.0
 for l in street_lights:l.light_energy=1.1 if on else 0.0
 if is_instance_valid(status):status.text="7:42 PM" if on else "4:35 PM"
func architecture():
 var slab=surface("concrete_floor",Color("#ece8e0"),.65)
 var wall=surface("painted_plaster_wall",Color("#fff2df"),.65)
 var road=surface("asphalt_floor",Color("#b4b2ab"),.5)
 var trim=paint(Color("#d7d4c9"))
 var dark=paint(Color("#3b413b"),.48,.15)
 var green=surface("grass_path_3",Color.WHITE,.72)
 var wood=surface("wood_table",Color("#c5c2b6"),1.0)
 var steel=paint(Color("#5d645e"),.43,.3)
 var light=paint(Color("#f9ecd1"),.32);light.emission_enabled=true;light.emission=Color("#fff0ce");light.emission_energy_multiplier=1.5
 box_part("Slab",Vector3(0,-.10,0),Vector3(W,.2,D),slab,true)
 # Driveway and apron are continuous profiled meshes in site.gd.
 box_part("Ground",Vector3(0,GROUND_Y-.10,14),Vector3(125,.2,105),green,true)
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
 var sash=paint(Color("#9ba5a7"),.35,.15)
 for z in [wz-ww*.25,wz+ww*.25]:
  for y in [sill+.045,sill+wh-.045]:box_part("Sash rail",Vector3(wx-.03,y,z),Vector3(.075,.055,ww*.5-.06),sash)
  var glass=paint(Color(.68,.82,.92,.10),.12)
  glass.transparency=BaseMaterial3D.TRANSPARENCY_ALPHA
  var pane=box_part("Glazing",Vector3(wx+.005,sill+wh/2,z),Vector3(.012,wh-.12,ww*.5-.075),glass,true)
  pane.cast_shadow=GeometryInstance3D.SHADOW_CASTING_SETTING_OFF
 box_part("Window sill",Vector3(wx-.10,sill-.025,wz),Vector3(.29,.045,ww+.16),trim)
 box_part("Ceiling",Vector3(0,H+.085,0),Vector3(W,.17,D),wall,true)
 # Open 16-foot garage door; panel sections stored horizontally under ceiling.
 var opening=U.ft(16)
 for sign_ in [-1,1]:
  box_part("Door pier",Vector3(sign_*(W+opening)/4,H/2,D/2),Vector3((W-opening)/2,H,.18),wall,true)
  box_part("Door jamb",Vector3(sign_*opening/2,1.13,D/2-.12),Vector3(.09,2.26,.13),trim,true)
  # Sectional track geometry is built from the same path as the door.
 box_part("Door header",Vector3(0,(H+2.25)/2,D/2),Vector3(opening,H-2.25,.18),wall,true)
 door_track=Door.new();add_child(door_track)
 door_track.build(opening,H,D/2,trim,dark,steel)
 pose_door(1.0)
 for x in [-W/2+.09,W/2-.09]:
  box_part("Base trim",Vector3(x,.055,0),Vector3(.045,.11,D-.16),trim)
 box_part("Back base trim",Vector3(0,.055,-D/2+.09),Vector3(W-.16,.11,.045),trim)
 # Architectural details, with the old blockout bench removed.
 var joint=paint(Color("#686b68"),.94)
 for x in [-W/4,W/4]:box_part("Slab joint",Vector3(x,.001,0),Vector3(.007,.002,D-.20),joint)
 box_part("Cross joint",Vector3(0,.001,0),Vector3(W-.20,.002,.007),joint)
 for x in [-2.55,-.65,1.65]:
  box_part("Outlet cover",Vector3(x,1.12,-D/2+.097),Vector3(.075,.12,.025),trim)
  for y in [1.093,1.144]:
   for dx in [-.012,.012]:box_part("Outlet slot",Vector3(x+dx,y,-D/2+.112),Vector3(.005,.019,.004),dark)
 box_part("Service conduit",Vector3(2.85,1.55,-D/2+.115),Vector3(.026,2.15,.027),steel)
 box_part("Switch plate",Vector3(2.85,1.20,-D/2+.133),Vector3(.075,.12,.02),trim)
 switch_mesh=box_part("Switch",Vector3(2.85,1.20,-D/2+.15),Vector3(.018,.044,.02),dark)
 # A restrained industrial lighting layout with fixture housings.
 for z in [-1.60,1.28]:
  box_part("Fixture body",Vector3(0,H-.10,z),Vector3(2.05,.12,.18),dark)
  fixture_meshes.append(box_part("Diffuser",Vector3(0,H-.17,z),Vector3(1.96,.04,.14),light))
  var l=OmniLight3D.new();l.position=Vector3(0,H-.25,z);l.omni_range=5.4;l.light_color=Color("#ffead3");l.shadow_enabled=true;l.light_size=.23;l.shadow_blur=1.6;add_child(l);bulbs.append(l)
 window_fill=OmniLight3D.new();window_fill.position=Vector3(W/2-.35,1.75,-.75);window_fill.omni_range=4.4;window_fill.light_color=Color("#c5dfff");add_child(window_fill)
 work_light=SpotLight3D.new();work_light.position=Vector3(-1.7,2.35,-D/2+.68);work_light.rotation_degrees=Vector3(-78,0,0);work_light.spot_range=3.1;work_light.spot_angle=50;work_light.light_color=Color("#fff1d9");work_light.shadow_enabled=true;work_light.shadow_blur=1.6;add_child(work_light)
 box_part("Task fixture",Vector3(-1.7,2.45,-D/2+.62),Vector3(1.34,.08,.14),dark)
 fixture_meshes.append(box_part("Task diffuser",Vector3(-1.7,2.40,-D/2+.62),Vector3(1.25,.025,.10),light))
 box_part("Threshold",Vector3(0,-.045,D/2+.14),Vector3(U.ft(16),.09,.36),slab,true)
 box_part("Side path",Vector3(W/2+.65,ROAD_Y-.04,0),Vector3(.95,.08,D+1.1),slab,true)
# The workshop stays playable; the roof and exterior are an independent architectural layer.
func garage_envelope():
 var siding=surface("white_planks_clean",Color("#d4d9cb"),.56)
 var roof=surface("roof_slates_03",Color("#8c9190"),.65)
 var fascia=paint(Color("#deddd1"),.6)
 var flashing=paint(Color("#424c4d"),.6,.25)
 var rise=U.ft(3.5);var half=W/2+.38;var angle=atan2(rise,half)
 # Side wall cladding is interrupted at the existing window.
 for x in [-W/2-.095,W/2+.095]:
  if x<0:box_part("Side cladding",Vector3(x,H/2,0),Vector3(.035,H,D+.08),siding)
  else:
   var wz=-.75;var ww=1.55;var sill=1.03;var wh=1.15
   box_part("Siding under window",Vector3(x,sill/2,wz),Vector3(.035,sill,ww),siding)
   box_part("Siding above window",Vector3(x,(H+sill+wh)/2,wz),Vector3(.035,H-sill-wh,ww),siding)
   for seg in [[-D/2,wz-ww/2],[wz+ww/2,D/2]]:
    box_part("Siding beside window",Vector3(x,H/2,(seg[0]+seg[1])/2),Vector3(.035,H,seg[1]-seg[0]),siding)
   for z in [wz-ww/2,wz+ww/2]:box_part("Exterior window casing",Vector3(x+.02,sill+wh/2,z),Vector3(.045,wh+.15,.09),fascia)
   for y in [sill,sill+wh]:box_part("Exterior window sill",Vector3(x+.02,y,wz),Vector3(.08,.09,ww+.16),fascia)
 box_part("Back siding",Vector3(0,H/2,-D/2-.095),Vector3(W+.18,H,.035),siding)
 var opening=U.ft(16)
 for side in [-1,1]:
  box_part("Front siding",Vector3(side*(W+opening)/4,H/2,D/2+.103),Vector3((W-opening)/2,H,.035),siding)
  box_part("Corner board",Vector3(side*(W/2+.06),H/2,D/2+.14),Vector3(.13,H,.07),fascia)
  box_part("Door casing",Vector3(side*(opening/2+.05),1.13,D/2+.15),Vector3(.13,2.26,.08),fascia)
 box_part("Front siding header",Vector3(0,(H+2.25)/2,D/2+.103),Vector3(opening,H-2.25,.035),siding)
 # Gable infill meshes have actual triangular faces rather than a flat cube.
 for z in [-D/2-.12,D/2+.12]:
  var st=SurfaceTool.new();st.begin(Mesh.PRIMITIVE_TRIANGLES)
  var verts=[Vector3(-W/2,H,z),Vector3(0,H+rise,z),Vector3(W/2,H,z)]
  var order=[0,1,2] if z>0 else [2,1,0]
  for k in order:
   var v: Vector3=verts[k];st.set_uv(Vector2(v.x,v.y));st.add_vertex(v)
  st.generate_normals()
  var face=MeshInstance3D.new();face.mesh=st.commit()
  var gable=siding.duplicate() as StandardMaterial3D;gable.cull_mode=BaseMaterial3D.CULL_DISABLED;face.material_override=gable;add_child(face)
 for side in [-1,1]:
  var length=sqrt(half*half+rise*rise)
  var panel=box_part("Pitched roof",Vector3(side*half/2,H+rise/2+.06,0),Vector3(length,.13,D+.78),roof)
  panel.rotation.z=-side*angle
  for z in [-D/2-.39,D/2+.39]:
   var board=box_part("Rake fascia",Vector3(side*half/2,H+rise/2+.01,z),Vector3(length,.19,.06),fascia)
   board.rotation.z=-side*angle
  box_part("Eave gutter",Vector3(side*half,H-.025,0),Vector3(.13,.13,D+.8),flashing)
 box_part("Ridge flashing",Vector3(0,H+rise+.095,0),Vector3(.17,.07,D+.8),flashing)
 porch_light=OmniLight3D.new();porch_light.position=Vector3(0,H-.12,D/2+.25);porch_light.omni_range=6.0;porch_light.light_color=Color("#ffd5a2");porch_light.shadow_enabled=true;add_child(porch_light)
 var lamp=paint(Color("#fff3d3"),.4);lamp.emission_enabled=true;lamp.emission=Color("#ffdfa5")
 box_part("Exterior lamp",Vector3(0,H-.12,D/2+.15),Vector3(.22,.10,.13),lamp)
func place_scene(asset: String,p: Vector3,angle: float,collision: bool)->Node3D:
 var path="res://assets/generated/setting/"+asset+".glb"
 if not ResourceLoader.exists(path):error_count+=1;push_error("Missing setting "+asset);return null
 var scene=load(path) as PackedScene
 if scene==null:error_count+=1;return null
 var pivot=Node3D.new();pivot.name=asset;property_root.add_child(pivot)
 var model=scene.instantiate() as Node3D;pivot.add_child(model)
 stylize_import(model,true)
 var b=mesh_bounds(model,pivot)
 if b.size.x<1.0 or b.size.z<1.0 or b.size.y<1.0:error_count+=1;push_error("Invalid setting bounds "+asset);return null
 model.position-=Vector3(b.get_center().x,b.position.y,b.get_center().z)
 pivot.position=p;pivot.rotation.y=deg_to_rad(angle)
 if collision:
  for node in model.find_children("*","MeshInstance3D",true,false):
   if node.mesh!=null:node.create_trimesh_collision()
 places+=1
 print("SETTING READY ",asset," ",U.length_label(b.size.x)," x ",U.length_label(b.size.z))
 return pivot
func property():
 property_root=Node3D.new();property_root.name="Property";add_child(property_root)
 garage_envelope()
 var road=surface("asphalt_floor",Color("#91918e"),.5)
 var slab=surface("concrete_floor",Color("#e1e7e8"),.65)
 # Our lot faces a single street. The garage and future build pad remain ours.
 # Source GLB inspected: root translation +1.8, base min -1.8,
 # road local Y=0 and local Z=[14.175,20.175]. Align the road datum,
 # not the bottom of the terrain block. Imported road is visual only.
 site=Site.new();site.name="GroundAndLife";property_root.add_child(site)
 site.build(W,D,GROUND_Y,ROAD_Y)
 place_scene("ranch-house",Vector3(-14.5,GROUND_Y,3.5),0,true)
 var row=place_scene("suburban-house-row",Vector3(0,ROAD_Y-1.8,36.275),180,false)
 # Use actual tree meshes from the authored backdrop, not procedural trees.
 if row!=null:
  site.adapt_neighborhood(row)
  var trees:Array[Node3D]=[]
  for n in row.find_children("*","Node3D",true,false):
   if not str(n.name).to_lower().contains("tree"):continue
   if not n is MeshInstance3D and n.find_children("*","MeshInstance3D",true,false).is_empty():continue
   var ancestor=n.get_parent();var nested=false
   while ancestor!=row and ancestor!=null:
    if str(ancestor.name).to_lower().contains("tree"):nested=true;break
    ancestor=ancestor.get_parent()
   if not nested:trees.append(n)
  if not trees.is_empty():
   var points=[Vector3(-6.6,-.10,-7.0),Vector3(13.5,-.10,-9.2),Vector3(-25.5,-.10,10.0),Vector3(13.5,-.10,12.3),Vector3(27.0,-.10,1.0),Vector3(30.0,-.10,-12.0),Vector3(-30.0,-.10,-9.0),Vector3(6.5,-.10,-15.0)]
   for t in range(points.size()):
    var source=trees[t%trees.size()]
    var copy=source.duplicate() as Node3D;property_root.add_child(copy);copy.position=Vector3(points[t].x,GROUND_Y,points[t].z);copy.rotation.y=t*1.3;copy.scale=source.global_transform.basis.get_scale();tree_motion.append(copy)
   print("SETTING TREES ",points.size())
  else:print("SETTING TREES: source node hierarchy has no standalone tree root")
 # The public road is walkable; block only the far edge and sides of the current slice.
 var edge_material=paint(Color.TRANSPARENT);edge_material.transparency=BaseMaterial3D.TRANSPARENCY_ALPHA
 for x in [-39.0,39.0]:
  var bound=box_part("World boundary",Vector3(x,1.0,0),Vector3(.2,3,50),edge_material,true);bound.visible=false
 for z in [-24.0,23.0]:
  var bound=box_part("World boundary",Vector3(0,1.0,z),Vector3(78,3,.2),edge_material,true);bound.visible=false
 for x in [-20.0,15.0]:
  var l=OmniLight3D.new();l.position=Vector3(x,5.7,23.0);l.omni_range=13.0;l.light_color=Color("#ffd7ad");add_child(l);street_lights.append(l)
func mesh_bounds(node: Node3D,root: Node3D)->AABB:
 var combined=AABB();var first=true
 for n in node.find_children("*","MeshInstance3D",true,false):
  var b: AABB=root.global_transform.affine_inverse()*n.global_transform*n.get_aabb()
  if first:combined=b;first=false
  else:combined=combined.merge(b)
 return combined
func imported_prop(slug: String,p: Vector3,height: float,angle: float,solid: bool,length_based:bool=false) -> Node3D:
 var path="res://assets/generated/"+slug+"/model.gltf"
 if not ResourceLoader.exists(path):
  error_count+=1;push_error("Missing model "+slug);return null
 var packed=load(path) as PackedScene
 if packed==null:error_count+=1;return null
 var pivot=Node3D.new();pivot.name=slug;add_child(pivot)
 var model=packed.instantiate() as Node3D;pivot.add_child(model)
 stylize_import(model,false)
 var b=mesh_bounds(model,pivot)
 if b.size.y<.00001:error_count+=1;push_error("Invalid bounds "+slug);return null
 # Long tools are oriented flat before scaling: longest axis X, thinnest Y.
 if length_based:
  var axes=[Vector3.RIGHT,Vector3.UP,Vector3.BACK]
  var dims=[b.size.x,b.size.y,b.size.z]
  var longest=0;var thinnest=0
  for k in range(1,3):
   if dims[k]>dims[longest]:longest=k
   if dims[k]<dims[thinnest]:thinnest=k
  if longest==thinnest:thinnest=(longest+1)%3
  var x:Vector3=axes[longest];var y:Vector3=axes[thinnest]
  var rot=Basis(x,y,x.cross(y)).transposed()
  model.transform=Transform3D(rot,Vector3.ZERO)*model.transform
  b=mesh_bounds(model,pivot)
 var scale_factor=height/(b.size.x if length_based else b.size.y)
 model.scale*=scale_factor
 model.position*=scale_factor
 model.position-=Vector3(b.get_center().x,b.position.y,b.get_center().z)*scale_factor
 pivot.position=p;pivot.rotation.y=deg_to_rad(angle)
 if solid:
  var body=StaticBody3D.new();pivot.add_child(body);var col=CollisionShape3D.new();body.add_child(col)
  var sh=BoxShape3D.new();sh.size=b.size*scale_factor;col.shape=sh;col.position.y=height/2
 imported+=1
 pivot.set_meta("size",b.size*scale_factor)
 print("IMPORTED ",slug," dimensions ",b.size*scale_factor," meters")
 return pivot
func props():
 var bench=imported_prop("painted_wooden_table",Vector3(-1.65,0,-D/2+.80),U.inch(36),0,true)
 if bench==null:return
 var size: Vector3=bench.get_meta("size")
 var top=U.inch(36)
 var span=minf(size.x*.29,.76)
 imported_prop("bench_vice_01",bench.position+Vector3(-span,top,.08),U.inch(7.5),0,true)
 imported_prop("metal_tool_chest",bench.position+Vector3(span,top,-.08),U.inch(24),0,true)
 wrench=imported_prop("ratchet_wrench",bench.position+Vector3(0,top,.17),U.inch(9.0),20,false,true)
 if wrench!=null:wrench_home=wrench.position
 imported_prop("tool_cart",Vector3(2.65,0,1.8),U.inch(35),-90,true)
 imported_prop("steel_frame_shelves_02",Vector3(-W/2+.50,0,.60),U.inch(76),90,true)
func build_project():
 # A separate small project bench, leaving the central walking aisle open.
 project_bench=imported_prop("painted_wooden_table",Vector3(-1.62,0,.66),U.inch(36),0,true)
 if project_bench==null:return
 project_bench.name="ProjectWorkbench"
 var bsize:Vector3=project_bench.get_meta("size")
 var top=U.inch(36)
 night_one=Night.new();night_one.name="NightOne";add_child(night_one)
 night_one.build(W,D,H,site,smoke)
 project_block=night_one.load_block(project_bench.position+Vector3(-bsize.x*.15,top,0))
 if project_block==null:error_count+=1;return
 stylize_import(project_block,false)
 radio=imported_prop("boombox",project_bench.position+Vector3(bsize.x*.30,top,-.08),.23,0,false)
 var clipboard=imported_prop("clipboard",Vector3(-1.65,top,-D/2+1.09),.29,12,false,true)
 imported_prop("small_oil_can_01",project_bench.position+Vector3(-bsize.x*.39,top,-.08),.18,0,false)
 imported_prop("old_tyre",Vector3(-3.10,0,2.35),.57,0,true)
 imported_prop("cardboard_box_01",Vector3(-2.82,0,-1.17),.37,-12,true)
 project_note=night_one.make_note(Vector3(-.08,1.55,-D/2+.17))
 night_one.add_history(Vector3(0,0,-D/2+.15))
 night_one.add_task_lamp(project_block.global_position)
 if radio!=null:
  radio_indicator=Label3D.new();radio.add_child(radio_indicator);radio_indicator.text="FM  89.7";radio_indicator.font_size=24;radio_indicator.pixel_size=.0015
  var rs:Vector3=radio.get_meta("size")
  radio_indicator.position=Vector3(0,rs.y*.74,rs.z*.5+.008);radio_indicator.modulate=Color("#e5c98f")
  radio_indicator.no_depth_test=false
func build_customer_station():
 job_bench=imported_prop("painted_wooden_table",Vector3(1.65,0,-D/2+.68),U.inch(36),0,true)
 if job_bench==null:return
 job_bench.name="CustomerWorkbench"
 station=Station.new();add_child(station);station.position=job_bench.position+Vector3(0,U.inch(36),.12);station.build()
 imported_prop("cleaner_tin_01",job_bench.position+Vector3(-.58,U.inch(36),-.17),.22,0,false)
func sync_station():
 if not is_instance_valid(station):return
 station.sync(jobs)
 if is_instance_valid(job_area):job_area.set_deferred("collision_layer",2 if jobs.active() else 0)
func save_progress():
 if smoke or visual:return
 var cfg=ConfigFile.new();jobs.write(cfg)
 cfg.set_value("project","done",shift.done.keys())
 cfg.set_value("world","radio",radio_on)
 var err=cfg.save(SAVE_PATH+".tmp")
 if err==OK:err=DirAccess.rename_absolute(ProjectSettings.globalize_path(SAVE_PATH+".tmp"),ProjectSettings.globalize_path(SAVE_PATH))
 if err!=OK:push_warning("SAVE failed "+str(err))
func load_progress():
 var cfg=ConfigFile.new()
 if cfg.load(SAVE_PATH)!=OK:return
 if not jobs.read(cfg):return
 var done=cfg.get_value("project","done",[])
 if done is Array:
  for id in ["inspect","bore","bench","parts"]:
   if id in done:shift.record(id)
 radio_on=bool(cfg.get_value("world","radio",true))
func make_machine():
 machine=Machine.new();machine.name="MachiningStudy";add_child(machine)
 machine.position=Vector3(0,-40,0) # regression fixture only, never a starter possession
 machine.build()
 # Simple static collider independent of the detailed visual mesh.
 var body=StaticBody3D.new();machine.add_child(body)
 var c=CollisionShape3D.new();var s=BoxShape3D.new();s.size=Vector3(2.35,1.55,.82);c.shape=s;c.position=Vector3(0,.775,0);body.add_child(c)
func set_inspection(on:bool,kind:String="block"):
 if on!=inspection and not visual and not smoke:transition()
 if not on and inspection_kind=="customer":save_progress()
 inspection=on;stick=Vector2.ZERO;move_id=-1;look_id=-1;moving_amount=0.0;scrubbing=false
 if on:
  inspection_kind=kind
  if kind=="block":
   bore_index=0
   inspection_camera.global_position=project_block.global_position+Vector3(.16,.67,.65)
   inspection_camera.look_at(project_block.global_position+Vector3(0,.16,0),Vector3.UP)
  else:
   work_sector=jobs.next_sector()
   position_job_camera()
  inspection_camera.make_current()
 else:camera.make_current()
 if is_instance_valid(work_button):work_button.text="Back" if on else "Interact"
 if is_instance_valid(preview_button):
  preview_button.visible=on
  preview_button.text="Look at cylinder 1" if kind=="block" else "Inspect part"
  preview_button.disabled=false
 if is_instance_valid(job_next):job_next.visible=on and kind=="customer"
 if is_instance_valid(readout):
  readout.visible=on
  readout.text="USED INLINE-4  /  Condition unknown" if kind=="block" else "CUSTOMER PART"
 if on and kind=="customer":refresh_work_ui()
func controller():
 player=CharacterBody3D.new();player.floor_snap_length=U.inch(9);player.floor_constant_speed=true;player.safe_margin=.001;add_child(player);player.position=Vector3(.65,.02,2.35)
 var col=CollisionShape3D.new();var shape=CapsuleShape3D.new();shape.radius=.24;shape.height=1.76;col.shape=shape;col.position.y=.88;player.add_child(col)
 camera=Camera3D.new();player.add_child(camera);camera.position.y=EYE;camera_base_y=EYE;camera.fov=60;camera.near=.045;camera.far=120;camera.current=true
 inspection_camera=Camera3D.new();add_child(inspection_camera);inspection_camera.fov=43;inspection_camera.near=.025
 var target=project_block.global_position+Vector3.UP*.20
 var dir=(target-camera.global_position).normalized()
 yaw=atan2(-dir.x,-dir.z);pitch=asin(dir.y);player.rotation.y=yaw;camera.rotation.x=pitch
# A single visual language: warm off-white, muted amber, charcoal green.
func ui_style(c:Color,edge:Color=Color.TRANSPARENT)->StyleBoxFlat:
 var s=StyleBoxFlat.new();s.bg_color=c;s.set_corner_radius_all(12);s.set_border_width_all(1);s.border_color=edge
 s.content_margin_left=14;s.content_margin_right=14;s.content_margin_top=10;s.content_margin_bottom=10
 return s
func label(parent:Control,txt:String,size_:int,tint:Color=Color("#f0ebde"))->Label:
 var l=Label.new();parent.add_child(l);l.text=txt;l.add_theme_font_size_override("font_size",size_);l.add_theme_color_override("font_color",tint);l.mouse_filter=Control.MOUSE_FILTER_IGNORE;return l
func button(parent:Control,txt:String,size_:int=17)->Button:
 var b=Button.new();parent.add_child(b);b.text=txt;b.focus_mode=Control.FOCUS_NONE;b.add_theme_font_size_override("font_size",size_)
 b.add_theme_color_override("font_color",Color("#f0ebde"));b.add_theme_stylebox_override("normal",ui_style(Color("#242e2be6"),Color("#85958a66")))
 b.add_theme_stylebox_override("hover",ui_style(Color("#3c5043"),Color("#b8c6a1")));b.add_theme_stylebox_override("pressed",ui_style(Color("#576749"),Color("#dfca91")))
 return b
func panel(parent:Control)->PanelContainer:
 var n=PanelContainer.new();parent.add_child(n);n.mouse_filter=Control.MOUSE_FILTER_IGNORE;n.add_theme_stylebox_override("panel",ui_style(Color("#19221fe8"),Color("#8b9b8060")));return n
func make_hud():
 var canvas=CanvasLayer.new();add_child(canvas)
 var root=Control.new();canvas.add_child(root);root.set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT);root.mouse_filter=Control.MOUSE_FILTER_IGNORE
 world_hud=root
 var top=panel(root);top.position=Vector2(32,22)
 var stack=VBoxContainer.new();top.add_child(stack);stack.mouse_filter=Control.MOUSE_FILTER_IGNORE;stack.add_theme_constant_override("separation",3)
 var line=HBoxContainer.new();stack.add_child(line);line.mouse_filter=Control.MOUSE_FILTER_IGNORE;line.add_theme_constant_override("separation",20)
 status=label(line,"7:42 PM",21)
 money_label=label(line,"$250",21,Color("#d8cf9e"))
 location_label=label(stack,"HOME  /  PROPERTY",12,Color("#bac8b8"))
 var card=panel(root);card.position=Vector2(32,112);card.custom_minimum_size=Vector2(296,0)
 var tasks=VBoxContainer.new();card.add_child(tasks);tasks.mouse_filter=Control.MOUSE_FILTER_IGNORE;tasks.add_theme_constant_override("separation",4)
 task_progress=label(tasks,"NIGHT ONE  /  USED BLOCK",11,Color("#dfca91"))
 task_label=label(tasks,"See what I bought.",18)
 var hint=label(tasks,"Rain  •  89.7 FM  •  Home shop",12,Color("#bac8b8"))
 hint.autowrap_mode=TextServer.AUTOWRAP_WORD_SMART
 var phone_btn=button(root,"Phone",16);phone_btn.set_anchors_and_offsets_preset(Control.PRESET_TOP_RIGHT);phone_btn.offset_left=-305;phone_btn.offset_right=-184;phone_btn.offset_top=22;phone_btn.offset_bottom=69
 phone_btn.pressed.connect(func():toggle_phone())
 var book=button(root,"Notebook",16);book.set_anchors_and_offsets_preset(Control.PRESET_TOP_RIGHT);book.offset_left=-174;book.offset_right=-32;book.offset_top=22;book.offset_bottom=69
 book.pressed.connect(func():toggle_notebook())
 # Thumb-reachable action, stable position; only contextual label changes.
 work_button=button(root,"Interact",22);work_button.set_anchors_and_offsets_preset(Control.PRESET_BOTTOM_RIGHT);work_button.offset_left=-203;work_button.offset_right=-32;work_button.offset_top=-109;work_button.offset_bottom=-32
 work_button.pressed.connect(func():pending_interact=true)
 prompt=label(root,"",18);prompt.set_anchors_and_offsets_preset(Control.PRESET_CENTER);prompt.offset_left=-236;prompt.offset_right=236;prompt.offset_top=26;prompt.offset_bottom=58;prompt.horizontal_alignment=HORIZONTAL_ALIGNMENT_CENTER
 prompt.add_theme_color_override("font_shadow_color",Color(0,0,0,.95));prompt.add_theme_constant_override("shadow_offset_y",2);prompt.modulate.a=0.0
 reticle=label(root,"·",25);reticle.set_anchors_and_offsets_preset(Control.PRESET_CENTER);reticle.offset_left=-15;reticle.offset_right=15;reticle.offset_top=-18;reticle.offset_bottom=18;reticle.horizontal_alignment=HORIZONTAL_ALIGNMENT_CENTER;reticle.vertical_alignment=VERTICAL_ALIGNMENT_CENTER
 reticle.add_theme_color_override("font_shadow_color",Color(0,0,0,.9));reticle.add_theme_constant_override("shadow_offset_y",1)
 preview_button=button(root,"Inspect",18);preview_button.set_anchors_and_offsets_preset(Control.PRESET_BOTTOM_LEFT);preview_button.offset_left=32;preview_button.offset_right=251;preview_button.offset_top=-92;preview_button.offset_bottom=-32;preview_button.visible=false
 preview_button.pressed.connect(func():
  if not inspection:return
  if inspection_kind=="block":survey_bore()
  elif inspection_kind=="customer":work_action())
 preview_button.button_down.connect(func():
  if inspection and inspection_kind=="customer" and jobs.phase=="clean":scrubbing=true)
 preview_button.button_up.connect(func():scrubbing=false)
 job_next=button(root,"Next section",17);job_next.set_anchors_and_offsets_preset(Control.PRESET_BOTTOM_LEFT);job_next.offset_left=265;job_next.offset_right=430;job_next.offset_top=-92;job_next.offset_bottom=-32;job_next.hide()
 job_next.pressed.connect(func():
  scrubbing=false;work_sector=(work_sector+1)%4;position_job_camera();refresh_work_ui())
 readout=label(root,"",17);readout.set_anchors_and_offsets_preset(Control.PRESET_TOP_WIDE);readout.offset_left=330;readout.offset_right=-193;readout.offset_top=37;readout.horizontal_alignment=HORIZONTAL_ALIGNMENT_CENTER;readout.visible=false
 toast=label(root,"",21,Color("#f1d99a"));toast.set_anchors_and_offsets_preset(Control.PRESET_CENTER_BOTTOM);toast.offset_left=-275;toast.offset_right=275;toast.offset_top=-102;toast.offset_bottom=-65;toast.horizontal_alignment=HORIZONTAL_ALIGNMENT_CENTER;toast.modulate.a=0.0
 toast.add_theme_color_override("font_shadow_color",Color(0,0,0,.95));toast.add_theme_constant_override("shadow_offset_y",2)
 notebook=panel(root);notebook.set_anchors_and_offsets_preset(Control.PRESET_CENTER);notebook.offset_left=-245;notebook.offset_right=245;notebook.offset_top=-198;notebook.offset_bottom=198;notebook.mouse_filter=Control.MOUSE_FILTER_STOP;notebook.hide()
 var notes=VBoxContainer.new();notebook.add_child(notes);notes.add_theme_constant_override("separation",9)
 label(notes,"SELF MADE  /  NIGHT ONE",12,Color("#dfca91"));label(notes,"The block",28)
 notebook_tasks=label(notes,"",17);notebook_tasks.autowrap_mode=TextServer.AUTOWRAP_WORD_SMART
 note_review=button(notes,"Review parts and tools needed",15)
 note_review.pressed.connect(func():
  if shift.done.has("bore"):record_task("parts")
  refresh_task_ui())
 label(notes,"No deadline. No money for chores. Just get it right.",13,Color("#bac8b8")).autowrap_mode=TextServer.AUTOWRAP_WORD_SMART
 var time_button=button(notes,"Lighting preview: day / night",15);time_button.pressed.connect(func():set_night(not night))
 var credits=button(notes,"Asset credits",14)
 var dialog=AcceptDialog.new();dialog.title="Asset credits";dialog.dialog_text="Ranch House and Suburban House Row by vinish.dev\nhttps://vinish.dev/free-3d-models/\nCC BY 4.0 — https://creativecommons.org/licenses/by/4.0/\nAdapted placement and materials. Workshop assets: Poly Haven (CC0).\nCylinder block: Innerscene (CC0). Rain in the Gutter Loop: Ogrebane (CC0). Jazzy blues: LushoGames (CC0). Original signage and procedural Foley.\nPipe Flange and Magnetic Parts Tray: 3D Assets (CC0). Dustpan and Brush: Grab3D (CC0). Cleaner Tin 01: Poly Haven (CC0).";root.add_child(dialog)
 credits.pressed.connect(func():dialog.popup_centered(Vector2i(670,260)))
 var close=button(notes,"Back to game",18);close.pressed.connect(func():toggle_notebook())
 make_phone(root)
 fade=ColorRect.new();root.add_child(fade);fade.set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT);fade.color=Color(0.03,0.04,0.035,0);fade.mouse_filter=Control.MOUSE_FILTER_IGNORE
func toggle_notebook():
 if not is_instance_valid(notebook):return
 if is_instance_valid(phone) and phone.visible:toggle_phone()
 notebook.visible=not notebook.visible
 stick=Vector2.ZERO;move_id=-1;look_id=-1;pending_interact=false;moving_amount=0.0
 work_button.visible=not notebook.visible
 preview_button.visible=inspection and not notebook.visible
 if is_instance_valid(job_next):job_next.visible=inspection and inspection_kind=="customer" and not notebook.visible
 refresh_task_ui()
func transition():
 if not is_instance_valid(fade):return
 if is_instance_valid(fade_tween):fade_tween.kill()
 fade.color.a=.72
 fade_tween=create_tween();fade_tween.tween_property(fade,"color:a",0.0,.24).set_trans(Tween.TRANS_SINE)
func refresh_task_ui():
 if not is_instance_valid(task_label):return
 task_label.text=shift.next_text()
 task_progress.text="NIGHT ONE  /  "+str(shift.count())+" OF 4"
 money_label.text="$"+str(jobs.cash)
 if jobs.active():
  task_progress.text="CUSTOMER  /  "+jobs.customer_name()
  task_label.text=jobs.short_status()
 notebook_tasks.text=shift.notes()
 if is_instance_valid(note_review):note_review.disabled=not shift.done.has("bore") or shift.done.has("parts")
func record_task(id:String):
 if not shift.record(id):return
 save_progress()
 refresh_task_ui()
 if is_instance_valid(toast):
  toast.text="Ready for the next night." if shift.complete() else "Note updated"
  toast_time=3.0;toast.modulate.a=1.0
 if shift.complete():audio.confirm()
func make_phone(root:Control):
 phone=panel(root);phone.set_anchors_and_offsets_preset(Control.PRESET_CENTER);phone.offset_left=-265;phone.offset_right=265;phone.offset_top=-235;phone.offset_bottom=235;phone.mouse_filter=Control.MOUSE_FILTER_STOP;phone.hide()
 var stack=VBoxContainer.new();phone.add_child(stack);stack.add_theme_constant_override("separation",6)
 label(stack,"LOCAL JOBS  /  HOME SHOP",12,Color("#dfca91"))
 phone_text=label(stack,"",15);phone_text.autowrap_mode=TextServer.AUTOWRAP_WORD_SMART
 accept_basic=button(stack,"Mike: clean flange  •  $35",16);accept_basic.pressed.connect(func():accept_job(0))
 accept_heavy=button(stack,"Dana: heavy grime  •  $65",16);accept_heavy.pressed.connect(func():accept_job(1))
 var shop=HBoxContainer.new();stack.add_child(shop)
 order_solvent=button(shop,"Solvent x2  •  $10",15);order_solvent.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 order_solvent.pressed.connect(func():
  if jobs.buy("solvent"):save_progress();refresh_phone();refresh_task_ui())
 order_brush=button(shop,"Brush kit  •  $70",15);order_brush.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 order_brush.pressed.connect(func():
  if jobs.buy("brush"):save_progress();refresh_phone();refresh_task_ui())
 turn_in=button(stack,"Return verified part",16)
 turn_in.pressed.connect(func():
  var paid=jobs.finish()
  if paid>0:
   save_progress();sync_station();refresh_phone();refresh_task_ui();audio.confirm()
   toast.text="Customer paid  +$"+str(paid);toast_time=3.0;toast.modulate.a=1.0)
 var close=button(stack,"Put phone away",16);close.pressed.connect(func():toggle_phone())
 refresh_phone()
func toggle_phone():
 if not is_instance_valid(phone):return
 if not phone.visible and notebook.visible:toggle_notebook()
 if not phone.visible and inspection:set_inspection(false)
 phone.visible=not phone.visible
 stick=Vector2.ZERO;move_id=-1;look_id=-1;pending_interact=false;moving_amount=0.0;scrubbing=false
 work_button.visible=not phone.visible
 refresh_phone();refresh_task_ui()
func refresh_phone():
 if not is_instance_valid(phone_text):return
 phone_text.text=jobs.phone_summary()
 accept_basic.disabled=not jobs.can_accept(0)
 accept_heavy.disabled=not jobs.can_accept(1)
 order_solvent.disabled=jobs.cash<10 or jobs.solvent>=20
 order_brush.disabled=jobs.brush or jobs.cash<70
 turn_in.disabled=jobs.phase!="ready"
func accept_job(kind:int):
 if not jobs.accept(kind):return
 save_progress();sync_station();refresh_phone();refresh_task_ui()
 toast.text="Part dropped off at the customer bench";toast_time=3.0;toast.modulate.a=1.0
func position_job_camera():
 var a=float(work_sector)*PI*.5+PI*.25
 var at=station.global_position
 inspection_camera.global_position=at+Vector3(sin(a)*.29,.40,cos(a)*.29)
 inspection_camera.look_at(at+Vector3.UP*.045,Vector3.UP)
 station.select_sector(work_sector)
func refresh_work_ui():
 if not inspection or inspection_kind!="customer" or not is_instance_valid(readout):return
 var zone=work_sector+1
 readout.text=jobs.work_text(work_sector)
 preview_button.disabled=false
 match jobs.phase:
  "inspect":preview_button.text="Inspect section "+str(zone);preview_button.disabled=jobs.inspected[work_sector]
  "clean":preview_button.text="Hold to scrub "+str(zone);preview_button.disabled=jobs.dirt[work_sector]<=0.001
  "verify":preview_button.text="Verify section "+str(zone);preview_button.disabled=jobs.verified[work_sector]
  "ready":preview_button.text="Ready to return";preview_button.disabled=true
  _:preview_button.disabled=true
func work_action():
 var changed=false
 if jobs.phase=="inspect":changed=jobs.inspect_section(work_sector)
 elif jobs.phase=="verify":changed=jobs.verify_section(work_sector)
 if changed:
  audio.effect("switch",station.global_position)
  save_progress();sync_station();refresh_task_ui();refresh_work_ui()
func work_tick(dt:float):
 if not inspection or inspection_kind!="customer" or not scrubbing or jobs.phase!="clean":
  if is_instance_valid(station):station.animate_brush(false,work_sector,0)
  return
 var before=jobs.dirt[work_sector]
 if jobs.scrub(work_sector,dt):
  station.sync(jobs);station.animate_brush(true,work_sector,world_clock)
  scrub_sound_timer-=dt
  if scrub_sound_timer<=0:
   audio.effect("scrub",station.global_position);scrub_sound_timer=.28
  if jobs.dirt[work_sector]<=0.001 or jobs.phase!="clean":
   scrubbing=false;save_progress();refresh_task_ui();refresh_work_ui()
 elif before<=.001:scrubbing=false
func _unhandled_input(e):
 if visual or smoke:return
 if is_instance_valid(phone) and phone.visible:
  if e is InputEventKey and e.pressed and e.keycode==KEY_ESCAPE:toggle_phone()
  return
 if is_instance_valid(notebook) and notebook.visible:
  if e is InputEventKey and e.pressed and e.keycode==KEY_ESCAPE:toggle_notebook()
  return
 if e is InputEventKey and e.pressed and not e.echo and e.keycode==KEY_E:pending_interact=true;return
 if inspection:return
 if e is InputEventKey and e.pressed and e.keycode==KEY_N:set_night(not night)
 if e is InputEventKey and e.pressed and e.keycode==KEY_TAB:toggle_notebook();return
 if e is InputEventKey and e.pressed and e.keycode==KEY_P:toggle_phone();return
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
func is_inside()->bool:
 return is_instance_valid(player) and absf(player.position.x)<W/2 and absf(player.position.z)<D/2
func pose_door(amount:float):
 door_track.pose(amount)
func update_door(dt:float):
 if not is_instance_valid(player):return
 # Door moves through the opening and overhead; reverse if the player
 # enters its closing sweep. Each panel has its own moving collision.
 if door_target<.5 and absf(player.position.z-D/2)<.80 and absf(player.position.x)<U.ft(8)+.35:
  door_target=1.0
 if is_equal_approx(door_fraction,door_target):return
 door_fraction=move_toward(door_fraction,door_target,dt/2.3)
 pose_door(door_fraction)
func toggle_door():
 door_target=0.0 if door_target>.5 else 1.0
 audio.effect("door",Vector3(0,1.5,D/2))
func toggle_lights():
 lights_on=not lights_on
 switch_mesh.rotation.x=.35 if lights_on else -.35
 set_night(night)
 audio.effect("switch",switch_mesh.global_position)
 # Lighting is voluntary, not a paid objective.
func make_interactions():
 interaction=Interact.new();add_child(interaction)
 interaction.setup(camera,player,wrench)
 interaction.register("customer",station,Vector3(0,.10,0),Vector3(.38,.25,.38))
 job_area=interaction.areas.back();job_area.collision_layer=2 if jobs.active() else 0
 interaction.register("lights",self,Vector3(2.85,1.20,-D/2+.24),Vector3(.32,.40,.20))
 interaction.register("door",self,Vector3(U.ft(8)+.14,1.27,D/2-.22),Vector3(.26,.42,.31))
 if wrench!=null:
  var tool_size:Vector3=wrench.get_meta("size")
  interaction.register("wrench",wrench,Vector3(0,tool_size.y/2,0),tool_size+Vector3(.06,.08,.06))
 if project_block!=null:interaction.register("block",project_block,Vector3(0,.16,0),Vector3(.54,.35,.38))
 if radio!=null:
  var rs:Vector3=radio.get_meta("size")
  interaction.register("radio",radio,Vector3(0,rs.y*.5,0),rs+Vector3(.08,.08,.08))
 if project_note!=null:interaction.register("note",project_note,Vector3(0,0,.035),Vector3(.36,.46,.09))
 # A distinct wall-mounted garage-door control.
 var button_mat=paint(Color("#343c41"))
 box_part("Garage door control",Vector3(U.ft(8)+.14,1.27,D/2-.14),Vector3(.105,.18,.035),button_mat)
 box_part("Garage door pushbutton",Vector3(U.ft(8)+.14,1.28,D/2-.168),Vector3(.055,.065,.025),paint(Color("#d4d8cb")))
func interact_now():
 if inspection:set_inspection(false);return
 if interaction.carrying:
  if interaction.place():
   audio.effect("metal",wrench.global_position)
   if interaction.last_surface in ["painted_wooden_table","ProjectWorkbench"]:record_task("bench")
  return
 match interaction.focus():
  "customer":
   if jobs.active():set_inspection(true,"customer")
  "block":
   set_inspection(true,"block");record_task("inspect")
  "radio":
   radio_on=not radio_on;audio.toggle_radio(radio_on);radio_indicator.visible=radio_on;audio.effect("switch",radio.global_position);save_progress()
  "note":
   toggle_notebook()
  "lights":toggle_lights()
  "door":toggle_door()
  "wrench":
   var at=wrench.global_position
   if interaction.pickup():audio.effect("metal",at)
func survey_bore():
 # This is a visual survey of the imported casting, not a fake gauge reading.
 if inspection_kind!="block":return
 if bore_index>=4:return
 bore_index+=1
 var notes=["Cylinder 1: used surface; measure before ordering","Cylinder 2: condition unverified","Cylinder 3: check for taper and scoring","Cylinder 4: measure with a bore gauge"]
 var x=(float(bore_index)-2.5)*.095
 inspection_camera.global_position=project_block.global_position+Vector3(x,.59,.32)
 inspection_camera.look_at(project_block.global_position+Vector3(x,.19,0),Vector3.UP)
 readout.text=notes[bore_index-1]
 preview_button.text="Look at cylinder "+str(bore_index+1) if bore_index<4 else "Visual survey complete"
 if bore_index==4:record_task("bore")
func refresh_prompt():
 if not is_instance_valid(prompt):return
 aim_text=""
 if inspection:
  work_button.text="Back";reticle.visible=false;return
 reticle.visible=true
 work_button.text="Interact"
 if interaction.carrying:
  aim_text="Place wrench" if not interaction.placement().is_empty() else "Aim at a nearby surface"
 else:
  match interaction.focus():
   "customer":aim_text="Work on customer part" if jobs.active() else ""
   "lights":aim_text="Turn lights off" if lights_on else "Turn lights on"
   "door":aim_text="Close garage door" if door_target>.5 else "Open garage door"
   "wrench":aim_text="Pick up wrench"
   "block":aim_text="Inspect used block"
   "radio":aim_text="Turn radio off" if radio_on else "Turn radio on"
   "note":aim_text="Read bench notes"
 if not aim_text.is_empty():prompt.text=aim_text
 var focused=not aim_text.is_empty() and aim_text!="Aim at a nearby surface"
 reticle.text="○" if focused else "·"
 reticle.modulate=Color("#f3dca0") if focused else Color(1,1,1,.75)
 work_button.modulate=Color.WHITE if focused else Color(1,1,1,.72)
func _process(dt:float):
 if smoke:return
 world_clock+=dt
 if not visual:work_tick(dt)
 # Small movement of existing decorative trees, not a new simulation.
 for k in range(tree_motion.size()):
  var tree=tree_motion[k];tree.rotation.x=sin(world_clock*.83+k*1.7)*.008;tree.rotation.z=sin(world_clock*.57+k)*.006
 if is_instance_valid(presence) and is_instance_valid(interaction):
  presence.tick(dt,interaction.carrying and not inspection,wrench,step_phase,moving_amount)
 if not is_instance_valid(prompt):return
 var show_prompt=not aim_text.is_empty() and not inspection and not notebook.visible and not phone.visible
 prompt.modulate.a=lerpf(prompt.modulate.a,1.0 if show_prompt else 0.0,1.0-exp(-12.0*dt))
 toast_time=maxf(0,toast_time-dt)
 toast.modulate.a=minf(1.0,toast_time*2.0)
func make_lawn():
 lawn=Grass.new();lawn.name="InstancedLawn";add_child(lawn)
 # Explicit exclusion masks match solid architecture and paving. The
 # house footprint includes its authored driveway and foundation.
 var excludes:Array[Rect2]=[
  Rect2(-W/2-.20,-D/2-.20,W+.40,D+.40),
  Rect2(-W/2-.42,D/2-.04,W+.84,16.3-D/2+.04),
  Rect2(W/2+.15,-D/2-.57,1.0,D+1.14),
  Rect2(-23.6,-4.3,18.2,15.5),
  Rect2(-8.18,1.0,1.16,14.1),
  Rect2(-39,14.65,78,8.65),
  Rect2(5.8,-8.0,6.6,6.0),
  Rect2(-5.7,4.0,1.6,2.0)]
 lawn.build(Rect2(-38,-23,76,38),excludes,GROUND_Y)
 lawn.refresh(player.position,true)
func world_smoke():
 # Let Jolt register collision objects; verify the actual step controller.
 await get_tree().physics_frame
 await get_tree().physics_frame
 if not jobs.validate():
  push_error("WORLD REGRESSION FAIL: customer contract ledger");get_tree().quit(1);return
 if not station.validate():
  push_error("WORLD REGRESSION FAIL: customer model station");get_tree().quit(1);return
 if not night_one.validate() or not shift.validate() or not presence.validate():
  push_error("WORLD REGRESSION FAIL: player presentation or starter shift");get_tree().quit(1);return
 if not door_track.validate():
  push_error("WORLD REGRESSION FAIL: sectional door geometry");get_tree().quit(1);return
 if not interaction.validate() or not audio.validate():
  push_error("WORLD REGRESSION FAIL: interaction or audio");get_tree().quit(1);return
 if not machine.validate():
  push_error("WORLD REGRESSION FAIL: machine study");get_tree().quit(1);return
 var result=await Walk.regression(self)
 if not result:
  push_error("WORLD REGRESSION FAIL: step controller");get_tree().quit(1);return
 if not lawn.validate():
  push_error("WORLD REGRESSION FAIL: lawn placement");get_tree().quit(1);return
 var space=get_world_3d().direct_space_state
 if not site.validate(space,player.get_rid()):
  push_error("WORLD REGRESSION FAIL: profiled site");get_tree().quit(1);return
 for pt in [Vector2(0,19.1),Vector2(5,19.1),Vector2(0,12.0),Vector2(5,15.5)]:
  var q=PhysicsRayQueryParameters3D.create(Vector3(pt.x,6,pt.y),Vector3(pt.x,-1,pt.y))
  q.exclude=[player.get_rid()]
  var hit=space.intersect_ray(q)
  if hit.is_empty() or absf(hit.position.y-ROAD_Y)>.12:
   push_error("ROAD DATUM FAIL "+str(pt)+" "+str(hit));get_tree().quit(1);return
 print("ROAD DATUM PASS: road, sidewalk and driveway")
 print("SELF MADE SMOKE PASS: fourteen imported props, cylinder block, customer loop and world tests")
 get_tree().quit()
func _physics_process(dt):
 if visual or smoke:return
 update_door(dt)
 if pending_interact:
  pending_interact=false;interact_now()
 refresh_prompt()
 audio.set_context(night,is_inside(),lights_on)
 audio.tick(dt)
 if inspection or (is_instance_valid(notebook) and notebook.visible) or (is_instance_valid(phone) and phone.visible):
  moving_amount=0.0;return
 var old_pos=player.position
 var v=stick+Vector2(float(Input.is_physical_key_pressed(KEY_D))-float(Input.is_physical_key_pressed(KEY_A)),float(Input.is_physical_key_pressed(KEY_S))-float(Input.is_physical_key_pressed(KEY_W)))
 var dir=Vector3(v.x,0,v.y).limit_length().rotated(Vector3.UP,yaw)
 player.velocity.x=move_toward(player.velocity.x,dir.x*2.4,dt*15);player.velocity.z=move_toward(player.velocity.z,dir.z*2.4,dt*15)
 var motion=Vector3(player.velocity.x,0,player.velocity.z)*dt
 var stepped=false
 if player.is_on_floor() and motion.length_squared()>.0000001:
  var before=player.position.y
  stepped=Walk.try_step(player,motion)
  if stepped:camera_base_y-=player.position.y-before
 if not stepped:
  player.velocity.y-=9.81*dt;player.move_and_slide()
 var walked=Vector2(player.position.x-old_pos.x,player.position.z-old_pos.z).length()
 var grounded=player.is_on_floor() or stepped
 moving_amount=lerpf(moving_amount,clampf(walked/maxf(dt*2.4,.0001),0.0,1.0) if grounded else 0.0,1.0-exp(-9.0*dt))
 step_phase+=walked*TAU/1.32
 camera_base_y=lerpf(camera_base_y,EYE,1.0-exp(-14.0*dt))
 camera.position.y=camera_base_y+sin(step_phase*2.0)*.013*moving_amount
 camera.position.x=sin(step_phase)*.008*moving_amount
 camera.rotation.z=sin(step_phase)*.003*moving_amount
 audio.walked(walked,grounded,foot_surface(),player.global_position)
 grass_timer+=dt
 if grass_timer>.24:
  grass_timer=0.0;lawn.refresh(player.position)
 if is_instance_valid(location_label):
  location_label.text="HOME  /  GARAGE" if absf(player.position.x)<W/2 and absf(player.position.z)<D/2 else "HOME  /  PROPERTY"
func foot_surface()->String:
 var p=player.position
 if is_inside() or (absf(p.x)<W/2+.65 and p.z>D/2 and p.z<16.15) or p.z>=14.8:return "concrete"
 if p.x>5.8 and p.x<12.4 and p.z>-8 and p.z<-2:return "gravel"
 return "grass"
func capture(folder: String):
 if imported!=EXPECTED_PROPS or places!=EXPECTED_PLACES or error_count!=0 or folder.is_empty():get_tree().quit(1);return
 DirAccess.make_dir_recursive_absolute(folder)
 await get_tree().process_frame
 await RenderingServer.frame_post_draw
 if not lawn.validate() or not lawn.validate_renderer():
  push_error("WORLD REGRESSION FAIL: rendered grass");get_tree().quit(1);return
 for mode in [false,true]:
  set_night(mode)
  for shot in [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18]:
   var positions=[Vector3(-.25,.02,2.60),Vector3(2.55,.02,1.85),Vector3(8.5,.02,12.8),Vector3(2.0,.02,14.1),Vector3(-6.5,.02,13.0),Vector3(6.2,-1.12,9.0),Vector3(1.9,.10,-.35),Vector3(1.9,.10,-.35),Vector3(6.5,.02,11.8),Vector3(8.0,.02,1.0),Vector3(1.2,.02,6.7),Vector3(1.2,.02,6.7),Vector3(1.2,.02,6.7),Vector3(-1.65,.02,-1.05),Vector3(1.5,.02,9.5),Vector3(-.25,.02,2.60),Vector3(.65,.02,2.35),Vector3(.65,.02,2.35),Vector3(1.0,.02,-1.20)]
   var targets=[Vector3(-.45,1.20,-2.4),Vector3(-1.55,1.05,-2.6),Vector3(-6,2.2,0),Vector3(-13.5,2.0,3.0),Vector3(-4.0,2.2,35.0),Vector3(9.0,-.03,6.4),Vector3(1.5,1.18,-2.67),Vector3(1.5,1.18,-2.67),Vector3(0,.25,19.0),Vector3(9.0,.4,-5.0),Vector3(0,1.45,D/2),Vector3(0,1.45,D/2),Vector3(0,1.45,D/2),wrench.global_position,Vector3(0,1.25,0),Vector3(-.45,1.20,-2.4),project_block.global_position+Vector3.UP*.2,project_block.global_position+Vector3.UP*.2,project_note.global_position]
   player.position=positions[shot];player.rotation=Vector3.ZERO;camera.rotation=Vector3.ZERO
   camera.look_at(targets[shot],Vector3.UP)
   pose_door(0.0 if shot==10 else .5 if shot==11 else 1.0)
   if shot==6 or shot==7:
    jobs.reset();jobs.accept(0);sync_station()
    if shot==7:
     for n in range(4):jobs.inspect_section(n)
     jobs.scrub(0,4.0);sync_station()
   set_inspection(shot==6 or shot==7 or shot==17,"customer" if shot==6 or shot==7 else "block")
   if shot==17:survey_bore()
   if shot==13:
    interaction.pickup()
    refresh_prompt()
   if shot==14:toggle_notebook()
   if shot==15:
    for id in ["inspect","bore","bench","parts"]:record_task(id)
    toast_time=3.0
   if shot==16:toggle_phone()
   lawn.refresh(player.position,true)
   refresh_prompt()
   if is_instance_valid(location_label):location_label.text="HOME  /  GARAGE" if shot<2 else "HOME  /  PROPERTY"
   for i in range(16):await get_tree().process_frame
   await RenderingServer.frame_post_draw
   var img=get_viewport().get_texture().get_image()
   var name_=("night" if mode else "day")+"-"+str(shot+1)+".png"
   if img==null or img.save_png(folder.path_join(name_))!=OK:
    push_error("SCREENSHOT FAILED");get_tree().quit(2);return
   print("CAPTURE ",name_," ",img.get_size())
   if shot==6 or shot==7:jobs.reset();sync_station();refresh_task_ui()
   if shot==16:toggle_phone()
   if shot==13:interaction.restore_home()
   if shot==14:toggle_notebook()
   if shot==15 or shot==17:shift.reset();toast_time=0.0;refresh_task_ui()
 print("SELF MADE VISUAL CAPTURE PASS")
 get_tree().quit()
