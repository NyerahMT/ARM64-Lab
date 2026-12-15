extends Control
# Independent arcade gameplay backend. All positions and rates are arbitrary
# scene units. No process settings, engineering predictions or legacy solver.
const Fluid=preload("res://game_fluid.gd")
const START:float=-1.6
const END:float=1.6
const SEGMENTS:int=96
const RATE:float=.38
# Persistent cosmetic coverage grid in normalized game coordinates.
# This stores authored visual edits, not a material or fluid state.
const MAP_W:int=97
const MAP_H:int=21
class VisualSurface:
 var pixels=PackedByteArray()
 var appearance=PackedByteArray()
 var revision:int=0
 func _init():
  pixels.resize(MAP_W*MAP_H);pixels.fill(0)
  appearance.resize(MAP_W*MAP_H);appearance.fill(128)
 func clear():
  pixels.fill(0);appearance.fill(128);revision+=1
 func paint_column(column:int,pattern:PackedFloat32Array):
  if column<0 or column>=MAP_W:return
  for j in range(MAP_H):
   var i:int=j*MAP_W+column
   pixels[i]=255
   # Capture an abstract graphics pattern once, rather than animating
   # already completed sections. This is a material finish decoration.
   var value:float=pattern[j] if pattern.size()==MAP_H else 0.0
   appearance[i]=clampi(roundi(128.0+clampf(value,-1.0,1.0)*100.0),0,255)
  revision+=1
 func erase_at(column:int,row:int):
  if column<0 or column>=MAP_W or row<0 or row>=MAP_H:return
  for j in range(maxi(0,row-2),mini(MAP_H,row+3)):
   for i in range(maxi(0,column-3),mini(MAP_W,column+4)):
    pixels[j*MAP_W+i]=0
    appearance[j*MAP_W+i]=128
  revision+=1
 func image()->Image:
  return Image.create_from_data(MAP_W,MAP_H,false,Image.FORMAT_R8,pixels)
 func appearance_image()->Image:
  return Image.create_from_data(MAP_W,MAP_H,false,Image.FORMAT_R8,appearance)
 func coverage()->int:
  var total:int=0
  for p in pixels:
   if p>0:total+=1
  return total
class GameState:
 var position:float=START
 var placed:int=0
 var running:bool=false
 var held:bool=false
 var surface=VisualSurface.new()
 func advance(dt:float,pattern:PackedFloat32Array=PackedFloat32Array()):
  if not running or held:return
  position=minf(END,position+RATE*maxf(0.0,dt))
  var next:int=clampi(int(floor((position-START)/(END-START)*SEGMENTS)),0,SEGMENTS)
  if next>placed:
   for i in range(placed+1,next+1):surface.paint_column(i,pattern)
   if placed==0:surface.paint_column(0,pattern)
  placed=next
  if position>=END:running=false
 func reset():
  position=START;placed=0;running=false;held=false;surface.clear()
static func validate_game()->bool:
 var a=GameState.new()
 var pattern=PackedFloat32Array();pattern.resize(MAP_H);pattern.fill(.5)
 a.running=true;a.advance(1.0,pattern)
 if a.placed<=0 or a.position<=START:return false
 var last:float=a.position;var count:int=a.placed
 var saved:PackedByteArray=a.surface.pixels.duplicate()
 var finish:PackedByteArray=a.surface.appearance.duplicate()
 if finish[0]!=178:return false
 if a.surface.coverage()!=(count+1)*MAP_H:return false
 pattern.fill(-.5)
 a.held=true;a.advance(1.0,pattern)
 if a.position!=last or a.placed!=count or a.surface.pixels!=saved or a.surface.appearance!=finish:return false
 a.held=false;a.running=false;a.advance(1.0,pattern)
 if a.position!=last or a.placed!=count or a.surface.pixels!=saved or a.surface.appearance!=finish:return false
 a.surface.erase_at(0,0)
 var edited:PackedByteArray=a.surface.pixels.duplicate()
 if edited==saved:return false
 a.running=true;a.advance(100.0,pattern)
 if a.running or a.placed!=SEGMENTS or a.position!=END:return false
 if a.surface.pixels[0]!=0 or a.surface.pixels[MAP_W*MAP_H-1]!=255:return false
 if a.surface.coverage()>=MAP_W*MAP_H:return false
 if a.surface.appearance[0]!=128 or a.surface.appearance[count]!=178 or a.surface.appearance[MAP_W-1]!=78:return false
 a.reset()
 if a.surface.coverage()!=0:return false
 for value in a.surface.appearance:
  if value!=128:return false
 if a.placed!=0 or a.running or a.held or a.position!=START:return false
 if not validate_trail():return false
 print("ARCADE GAME STATE PASS / CONTINUOUS VISUAL MESH PASS / EDITABLE VISUAL STATE PASS / FINISH SNAPSHOT PASS")
 return true

signal exit_requested
var game=GameState.new()
var root:Node3D
var camera:Camera3D
var tool:Node3D
var effect:MeshInstance3D
var trail:MeshInstance3D
var trail_mat:ShaderMaterial
var trail_texture:ImageTexture
var appearance_texture:ImageTexture
var last_surface_revision:int=-1
var edit_mode:bool=false
var edit_button:Button
var view:SubViewportContainer
var orbit_yaw:float=0.0
var orbit_pitch:float=.57
var orbit_distance:float=4.8
var view_focus:bool=true
var follow_x:float=START
var fluid
var fluid_clock:float=0.0
var stir_enabled:bool=true
var effect_mat:ShaderMaterial
var status:Label
var go:Button
var hold:Button
var frame_clock:float=0.0
var frame_count:int=0
var fps:float=0.0
const TRAIL_SHADER:String="""shader_type spatial;
render_mode cull_disabled;
uniform sampler2D coverage : filter_linear, repeat_disable;
uniform sampler2D finish_map : filter_linear, repeat_disable;
void fragment(){
 vec2 uv=(UV*vec2(96.0,20.0)+vec2(.5))/vec2(97.0,21.0);
 if(texture(coverage,uv).r<.5){discard;}
 float finish=texture(finish_map,uv).r;
 ALBEDO=vec3(.32,.35,.38)*mix(.78,1.22,finish);
 METALLIC=.88;
 ROUGHNESS=mix(.21,.35,finish);
}
"""
# Continuous decorative sweep, not simulated material geometry.
# The UV indexes persistent cosmetic coverage, independent of progress.
static func trail_arrays()->Array:
 var vertices=PackedVector3Array()
 var normals=PackedVector3Array()
 var uv=PackedVector2Array()
 var indices=PackedInt32Array()
 var sides:int=20
 for i in range(SEGMENTS+1):
  var t:float=float(i)/SEGMENTS
  for j in range(sides+1):
   var u:float=float(j)/sides
   var theta:float=PI*u
   var y:float=.048*sin(theta)
   var z:float=.098*cos(theta)
   vertices.append(Vector3(lerpf(START,END,t),y,z))
   normals.append(Vector3(0.0,sin(theta)/.048,cos(theta)/.098).normalized())
   uv.append(Vector2(t,u))
 for i in range(SEGMENTS):
  for j in range(sides):
   var a:int=i*(sides+1)+j
   var b:int=a+sides+1
   indices.append_array(PackedInt32Array([a,b,a+1,a+1,b,b+1]))
 var arrays:Array=[];arrays.resize(Mesh.ARRAY_MAX)
 arrays[Mesh.ARRAY_VERTEX]=vertices;arrays[Mesh.ARRAY_NORMAL]=normals
 arrays[Mesh.ARRAY_TEX_UV]=uv;arrays[Mesh.ARRAY_INDEX]=indices
 return arrays
static func validate_trail()->bool:
 var a:Array=trail_arrays()
 var v:PackedVector3Array=a[Mesh.ARRAY_VERTEX]
 var n:PackedVector3Array=a[Mesh.ARRAY_NORMAL]
 var uv:PackedVector2Array=a[Mesh.ARRAY_TEX_UV]
 var ix:PackedInt32Array=a[Mesh.ARRAY_INDEX]
 if v.size()!=(SEGMENTS+1)*21 or n.size()!=v.size() or uv.size()!=v.size() or ix.size()!=SEGMENTS*20*6:return false
 for i in range(v.size()):
  if not v[i].is_finite() or not n[i].is_finite() or absf(n[i].length()-1.0)>.0001:return false
  if uv[i].x<0.0 or uv[i].x>1.0:return false
 for i in ix:
  if i<0 or i>=v.size():return false
 return is_equal_approx(v[0].x,START) and is_equal_approx(v[-1].x,END)
func refresh_camera(dt:float):
 if camera==null:return
 var target_x:float=game.position if view_focus else 0.0
 follow_x=lerpf(follow_x,target_x,1.0-exp(-maxf(dt,0.0)*12.0))
 var target=Vector3(follow_x,.12,0)
 var direction=Vector3(sin(orbit_yaw)*cos(orbit_pitch),sin(orbit_pitch),cos(orbit_yaw)*cos(orbit_pitch))
 camera.position=target+direction*orbit_distance
 camera.look_at(target)
func edit_surface(point:Vector2):
 if game.running:return
 var ray:Vector3=camera.project_ray_normal(point)
 var origin:Vector3=camera.project_ray_origin(point)
 if absf(ray.y)<.0001:return
 var t:float=-origin.y/ray.y
 if t<=0.0:return
 var hit:Vector3=origin+t*ray
 if hit.x<START or hit.x>END or absf(hit.z)>.098:return
 var i:int=roundi((hit.x-START)/(END-START)*(MAP_W-1))
 var j:int=roundi(acos(clampf(hit.z/.098,-1.0,1.0))/PI*(MAP_H-1))
 game.surface.erase_at(i,j)
func orbit_input(event:InputEvent):
 if edit_mode and not game.running:
  if event is InputEventMouseButton and event.button_index==MOUSE_BUTTON_LEFT and event.pressed:edit_surface(event.position);return
  if event is InputEventMouseMotion and event.button_mask & MOUSE_BUTTON_MASK_LEFT:edit_surface(event.position);return
  if event is InputEventScreenTouch and event.pressed:edit_surface(event.position);return
  if event is InputEventScreenDrag:edit_surface(event.position);return
 if event is InputEventMouseMotion and event.button_mask & MOUSE_BUTTON_MASK_LEFT:
  orbit_yaw-=event.relative.x*.008
  orbit_pitch=clampf(orbit_pitch+event.relative.y*.008,.15,1.42)
 elif event is InputEventMouseButton and event.pressed:
  if event.button_index==MOUSE_BUTTON_WHEEL_UP:orbit_distance=clampf(orbit_distance*.88,1.0,7.0)
  elif event.button_index==MOUSE_BUTTON_WHEEL_DOWN:orbit_distance=clampf(orbit_distance/ .88,1.0,7.0)
 elif event is InputEventScreenDrag:
  orbit_yaw-=event.relative.x*.008
  orbit_pitch=clampf(orbit_pitch+event.relative.y*.008,.15,1.42)
 elif event is InputEventMagnifyGesture:
  orbit_distance=clampf(orbit_distance/maxf(event.factor,.01),1.0,7.0)
const FX_SHADER:String="""shader_type spatial;
render_mode cull_disabled;
uniform sampler2D dye_field : filter_linear, repeat_enable;
uniform bool animated=false;
void fragment(){
 vec2 uv=UV*2.0;
 float h=0.0;
 if(animated){
  h=texture(dye_field,uv).r;
  float x=texture(dye_field,uv+vec2(.03125,0.0)).r-texture(dye_field,uv-vec2(.03125,0.0)).r;
  float y=texture(dye_field,uv+vec2(0.0,.03125)).r-texture(dye_field,uv-vec2(0.0,.03125)).r;
  NORMAL=normalize(NORMAL+TANGENT*x*.4+BINORMAL*y*.4);
 }
 ALBEDO=vec3(.6,.44,.24);METALLIC=.45;ROUGHNESS=.24;
 EMISSION=vec3(.8,.23,.045)*(.6+h*.2);
}
"""
func _ready():
 set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT)
 var layout=VBoxContainer.new();add_child(layout);layout.set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT)
 var header=HBoxContainer.new();layout.add_child(header)
 var title=Label.new();title.text="SELF MADE / EXPERIMENTAL GAME BACKEND";title.size_flags_horizontal=Control.SIZE_EXPAND_FILL;header.add_child(title)
 button(header,"BACK",func():game.running=false;exit_requested.emit())
 view=SubViewportContainer.new();view.stretch=true;view.size_flags_vertical=Control.SIZE_EXPAND_FILL;layout.add_child(view)
 view.gui_input.connect(orbit_input)
 var vp=SubViewport.new();vp.own_world_3d=true;vp.render_target_update_mode=SubViewport.UPDATE_ALWAYS;view.add_child(vp)
 root=Node3D.new();vp.add_child(root)
 var env=WorldEnvironment.new();env.environment=Environment.new()
 env.environment.background_mode=Environment.BG_COLOR;env.environment.background_color=Color("#20252b")
 env.environment.ambient_light_source=Environment.AMBIENT_SOURCE_COLOR;env.environment.ambient_light_color=Color("#c8d5e1");env.environment.ambient_light_energy=.6
 root.add_child(env)
 var light=DirectionalLight3D.new();light.rotation_degrees=Vector3(-50,-30,0);light.light_energy=1.4;root.add_child(light)
 var fill=DirectionalLight3D.new();fill.rotation_degrees=Vector3(-22,130,0);fill.light_energy=.7;root.add_child(fill)
 camera=Camera3D.new();root.add_child(camera);camera.fov=45;camera.current=true;refresh_camera(1.0)
 box(root,Vector3(0,-.12,0),Vector3(4.1,.24,2.2),Color("#626d76"),.72)
 box(root,Vector3(0,-.28,0),Vector3(4.5,.12,2.6),Color("#343a40"),.15)
 var mesh=ArrayMesh.new();mesh.add_surface_from_arrays(Mesh.PRIMITIVE_TRIANGLES,trail_arrays())
 trail_mat=ShaderMaterial.new();var trail_shader=Shader.new();trail_shader.code=TRAIL_SHADER;trail_mat.shader=trail_shader
 trail_texture=ImageTexture.create_from_image(game.surface.image())
 trail_mat.set_shader_parameter("coverage",trail_texture)
 appearance_texture=ImageTexture.create_from_image(game.surface.appearance_image())
 trail_mat.set_shader_parameter("finish_map",appearance_texture)
 trail=part(root,mesh,Vector3.ZERO,trail_mat)
 tool=Node3D.new();root.add_child(tool)
 var cup=CylinderMesh.new();cup.top_radius=.15;cup.bottom_radius=.11;cup.height=.45
 part(tool,cup,Vector3(0,.40,0),material(Color("#c1a597"),.1))
 var tip=CylinderMesh.new();tip.top_radius=.026;tip.bottom_radius=.013;tip.height=.20
 part(tool,tip,Vector3(0,.095,0),material(Color("#929aa1"),.8))
 var pool=SphereMesh.new();pool.radius=.5;pool.height=1.0;pool.radial_segments=24;pool.rings=12
 effect_mat=ShaderMaterial.new();var shader=Shader.new();shader.code=FX_SHADER;effect_mat.shader=shader
 effect=part(tool,pool,Vector3(0,.04,0),effect_mat);effect.scale=Vector3(.24,.065,.23)
 fluid=Fluid.new();add_child(fluid)
 if fluid.ready_gpu and fluid.texture!=null:
  effect_mat.set_shader_parameter("dye_field",fluid.texture);effect_mat.set_shader_parameter("animated",true)
 var controls=HBoxContainer.new();layout.add_child(controls)
 go=button(controls,"START / RESUME",func():
  if game.position<END:game.running=true;game.held=false;edit_mode=false)
 hold=button(controls,"HOLD",func(): 
  if game.running:game.held=not game.held)
 button(controls,"STOP",func():game.running=false;game.held=false)
 button(controls,"NEW WORKPIECE",func():game.reset();fluid.reset_state();fluid_clock=0.0)
 button(controls,"STIR",func():stir_enabled=not stir_enabled)
 edit_button=button(controls,"ERASE VISUAL",func():edit_mode=not edit_mode)
 button(controls,"FOLLOW / OVERVIEW",func():view_focus=not view_focus;orbit_distance=2.6 if view_focus else 5.6)
 status=Label.new();layout.add_child(status)
 status.text="Arcade graphics prototype | no engineering calculations"
 refresh()
func material(color:Color,metal:float)->StandardMaterial3D:
 var m=StandardMaterial3D.new();m.albedo_color=color;m.metallic=metal;m.roughness=.32;return m
func part(parent:Node3D,mesh:Mesh,pos:Vector3,mat:Material)->MeshInstance3D:
 var node=MeshInstance3D.new();node.mesh=mesh;node.position=pos;node.material_override=mat;parent.add_child(node);return node
func box(parent:Node3D,pos:Vector3,sz:Vector3,color:Color,metal:float):
 var mesh=BoxMesh.new();mesh.size=sz;part(parent,mesh,pos,material(color,metal))
func button(parent:Control,label:String,action:Callable)->Button:
 var b=Button.new();b.text=label;b.size_flags_horizontal=Control.SIZE_EXPAND_FILL;b.custom_minimum_size.y=36;parent.add_child(b);b.pressed.connect(action);return b
func refresh():
 tool.position.x=game.position
 if last_surface_revision!=game.surface.revision:
  trail_texture.update(game.surface.image())
  appearance_texture.update(game.surface.appearance_image())
  last_surface_revision=game.surface.revision
 edit_button.disabled=game.running;edit_button.text="ERASE ON" if edit_mode else "ERASE VISUAL"
 effect.visible=game.running
 go.disabled=game.position>=END or (game.running and not game.held)
 hold.disabled=not game.running;hold.text="RESUME" if game.held else "HOLD"
 if is_instance_valid(fluid) and not fluid.ready_gpu:effect_mat.set_shader_parameter("animated",false)
 var state:String="COMPLETE" if game.position>=END else ("HOLD" if game.held else ("RUNNING" if game.running else "READY / STOPPED"))
 var fluid_info:String="game fluid %d steps / %.2f ms / div %.5f | stir %s"%[fluid.ticks,fluid.cost_ms,fluid.divergence,"ON" if stir_enabled else "OFF"] if fluid.ready_gpu else fluid.message
 status.text="%s | %.0f%% | %.1f FPS | legacy steps 0 | %s"%[state,100.0*game.placed/SEGMENTS,fps,fluid_info]
func graphics_pattern()->PackedFloat32Array:
 var pattern=PackedFloat32Array()
 if not is_instance_valid(fluid) or not fluid.ready_gpu or fluid.field.size()!=4*Fluid.N*Fluid.N:return pattern
 pattern.resize(MAP_H)
 for j in range(MAP_H):
  var index:int=Fluid.index(Fluid.N/2,roundi(float(j)*(Fluid.N-1)/(MAP_H-1)))+2
  var h:float=fluid.field[index]*2.0-1.0
  pattern[j]=clampf(h,-1.0,1.0) if is_finite(h) else 0.0
 return pattern
func _process(dt:float):
 if game.running:
  fluid_clock+=dt
  if fluid_clock>=1.0/30.0:
   fluid_clock=fmod(fluid_clock,1.0/30.0)
   fluid.advance(stir_enabled)
  if not game.held:game.advance(dt,graphics_pattern())
 refresh_camera(dt)
 frame_clock+=dt;frame_count+=1
 if frame_clock>=.5:
  fps=frame_count/frame_clock;frame_clock=0.0;frame_count=0
 refresh()
