extends Node3D
# Rain is limited to exterior zones. No particles spawn inside the workshop.
var emitters:Array[GPUParticles3D]=[]
var block:Node3D
var lamp:SpotLight3D
var note:Node3D
var details=0
func material(c:String,rough:float=.85)->StandardMaterial3D:
 var m=StandardMaterial3D.new();m.albedo_color=Color(c);m.roughness=rough;return m
func box(parent:Node3D,title:String,p:Vector3,size:Vector3,m:Material)->MeshInstance3D:
 var n=MeshInstance3D.new();n.name=title;var mesh=BoxMesh.new();mesh.size=size;n.mesh=mesh;n.material_override=m;parent.add_child(n);n.position=p;details+=1;return n
func make_sign(parent:Node3D,txt:String,p:Vector3,pixel:float,c:Color)->Label3D:
 var n=Label3D.new();parent.add_child(n);n.text=txt;n.position=p;n.pixel_size=pixel;n.font_size=40;n.modulate=c;n.outline_size=0;n.horizontal_alignment=HORIZONTAL_ALIGNMENT_CENTER
 return n
func rain_zone(center:Vector3,half:Vector3,amount_:int,smoke:bool):
 var p=GPUParticles3D.new();p.amount=amount_;p.lifetime=.69;p.preprocess=1.0;p.local_coords=false
 p.visibility_aabb=AABB(Vector3(-half.x-2,-7,-half.z-2),Vector3(half.x*2+4,10,half.z*2+4))
 var proc=ParticleProcessMaterial.new();proc.emission_shape=ParticleProcessMaterial.EMISSION_SHAPE_BOX;proc.emission_box_extents=half;proc.direction=Vector3(.06,-1,0);proc.spread=1.0;proc.initial_velocity_min=7.0;proc.initial_velocity_max=9.0;proc.gravity=Vector3(0,-3,0)
 p.process_material=proc
 var quad=QuadMesh.new();quad.size=Vector2(.008,.135)
 var m=StandardMaterial3D.new();m.shading_mode=BaseMaterial3D.SHADING_MODE_UNSHADED;m.transparency=BaseMaterial3D.TRANSPARENCY_ALPHA;m.albedo_color=Color(.68,.78,.88,.44);m.billboard_mode=BaseMaterial3D.BILLBOARD_ENABLED;m.cull_mode=BaseMaterial3D.CULL_DISABLED;quad.material=m
 p.draw_pass_1=quad;p.cast_shadow=GeometryInstance3D.SHADOW_CASTING_SETTING_OFF
 add_child(p);p.position=center;p.emitting=not smoke;emitters.append(p)
func build(w:float,d:float,h:float,site:Node3D,smoke:bool):
 rain_zone(Vector3(0,5.0,10.0),Vector3(w/2+.30,.12,6.2),1400,smoke)
 rain_zone(Vector3(15.0,5.0,2.0),Vector3(10.5,.12,13.0),1750,smoke)
 rain_zone(Vector3(-5.25,5.0,5.5),Vector3(1.0,.12,9.0),400,smoke)
 rain_zone(Vector3(0,5.0,19.0),Vector3(27.0,.12,2.6),1800,smoke)
 rain_zone(Vector3(0,5.0,-7.3),Vector3(4.0,.12,3.3),600,smoke)
 # Wet palette, not screen-space mirror effects. Same collision geometry.
 for n in site.find_children("*","MeshInstance3D",true,false):
  if not (str(n.name).begins_with("Road crown") or str(n.name).begins_with("Driveway and") or str(n.name).begins_with("Sidewalk") or str(n.name).begins_with("Home walkway")):continue
  var old=n.material_override as StandardMaterial3D
  if old==null:continue
  var wet=old.duplicate() as StandardMaterial3D;wet.albedo_color=wet.albedo_color.darkened(.26);wet.roughness=.32;wet.metallic=.03;n.material_override=wet
 # A handful of floor mats, not high-frequency grime.
 var mat=material("#44443d")
 box(self,"Old work mat",Vector3(-.15,.004,-1.45),Vector3(1.20,.008,.58),mat)
func load_block(p:Vector3)->Node3D:
 var path="res://assets/generated/night/cylinder_block.glb"
 if not ResourceLoader.exists(path):push_error("Missing setting cylinder block");return null
 var packed=load(path) as PackedScene
 if packed==null:return null
 block=Node3D.new();block.name="UsedCylinderBlock";add_child(block);block.position=p
 var model=packed.instantiate() as Node3D;block.add_child(model)
 var b=AABB();var first=true
 for n in model.find_children("*","MeshInstance3D",true,false):
  var a:AABB=block.global_transform.affine_inverse()*n.global_transform*n.get_aabb()
  if first:b=a;first=false
  else:b=b.merge(a)
 if first or b.size.x<.15 or b.size.x>1.0 or b.size.y<.08 or b.size.z<.08:push_error("Invalid cylinder block bounds "+str(b));return null
 # Preserve the published real-world scale; center and rest on the bench.
 model.position-=Vector3(b.get_center().x,b.position.y,b.get_center().z)
 block.set_meta("size",b.size)
 print("BLOCK MODEL READY ",b.size)
 return block
func make_note(p:Vector3)->Node3D:
 note=Node3D.new();note.name="BenchNotes";add_child(note);note.position=p
 box(note,"Worn note backing",Vector3.ZERO,Vector3(.34,.43,.012),material("#7a6548"))
 box(note,"Shop note paper",Vector3(0,0,.009),Vector3(.30,.38,.006),material("#e7d6af"))
 box(note,"Paper clip",Vector3(0,.18,.017),Vector3(.09,.025,.014),material("#606668"))
 make_sign(note,"NIGHT ONE\n\ncheck the block\nlook at bores\nfind measuring tools\nno guessing",Vector3(0,.005,.014),.00069,Color("#3d4039"))
 return note
func add_history(p:Vector3):
 var ink=material("#3a4642");var paper=material("#d3ba86")
 # Original fictional posters, not licensed racing-team graphics.
 box(self,"Faded race poster",p+Vector3(.43,2.07,.012),Vector3(.52,.39,.014),ink)
 make_sign(self,"COUNTY DRAGS\nSATURDAY NIGHT\nRUN WHAT YOU BRUNG",p+Vector3(.43,2.07,.022),.00090,Color("#d7c39a"))
 box(self,"Old calendar",p+Vector3(2.95,1.85,.012),Vector3(.34,.40,.014),paper)
 make_sign(self,"DECEMBER\nS M T W T F S\n   1 2 3 4 5\n6 7 8 9 10 11 12\n13 14 15 16 17 18 19\n20 21 22 23 24 25 26\n27 28 29 30 31",p+Vector3(2.95,1.85,.022),.00048,Color("#494136"))
 box(self,"Old shop plaque",p+Vector3(-2.74,2.28,.012),Vector3(.41,.13,.016),material("#66594a"))
 make_sign(self,"MEASURE TWICE",p+Vector3(-2.74,2.28,.022),.00076,Color("#e5d1a0"))
func add_task_lamp(at:Vector3):
 lamp=SpotLight3D.new();add_child(lamp);lamp.position=Vector3(at.x,2.52,at.z+.24);lamp.rotation_degrees=Vector3(-81,0,0);lamp.spot_range=3.0;lamp.spot_angle=44;lamp.light_color=Color("#ffd6a0");lamp.light_energy=1.65;lamp.shadow_enabled=true
 box(self,"Project task fixture",lamp.position+Vector3.UP*.065,Vector3(.74,.075,.15),material("#444a43"))
func set_lamp(on:bool):
 if is_instance_valid(lamp):lamp.light_energy=1.65 if on else 0.0
func validate()->bool:
 var ok=emitters.size()==5 and is_instance_valid(block) and is_instance_valid(note) and is_instance_valid(lamp) and details>=7
 if ok:print("NIGHT SCENE PASS block, physical note, original signage, five exterior rain zones and task light")
 return ok
