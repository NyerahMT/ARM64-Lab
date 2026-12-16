extends Control
# Independent arcade gameplay backend. All positions and rates are arbitrary
# scene units. No process settings, engineering predictions or legacy solver.
const Fluid=preload("res://game_fluid.gd")
const START:float=-1.6
const END:float=1.6
const SEGMENTS:int=96
const RATE:float=.38
# Game-art sculpt map. Heights and colors are authored graphical relief,
# in arbitrary scene units. It is not a metal deposition or fusion model.
const MAP_W:int=97
const MAP_H:int=65
const HALF_SPAN:float=.52
const LANE_SPACING:float=.18
const RELIEF_SCALE:float=.12
class VisualSurface:
 var pixels=PackedByteArray()
 var appearance=PackedByteArray()
 var relief=PackedByteArray()
 var revision:int=0
 func _init():
  pixels.resize(MAP_W*MAP_H);pixels.fill(0)
  appearance.resize(MAP_W*MAP_H);appearance.fill(128)
  relief.resize(MAP_W*MAP_H);relief.fill(0)
 func clear():
  pixels.fill(0);appearance.fill(128);relief.fill(0);revision+=1
 func paint_column(column:int,lane:int,pattern:PackedFloat32Array):
  if column<0 or column>=MAP_W:return
  for j in range(MAP_H):
   var z:float=lerpf(-HALF_SPAN,HALF_SPAN,float(j)/(MAP_H-1))
   var u:float=absf(z-float(lane)*LANE_SPACING)/.14
   if u>=1.0:continue
   var i:int=j*MAP_W+column
   var detail:float=pattern[j] if pattern.size()==MAP_H else 0.0
   # A bounded artist-authored brush profile. Overlap is a union of
   # visual shapes, not additive physical material volume.
   var mask:float=smoothstep(1.0,0.0,u)
   var end_fade:float=smoothstep(0.0,3.0,float(column))*smoothstep(0.0,3.0,float(MAP_W-1-column))
   var decor:float=.94+.012*clampf(detail,-1.0,1.0)
   var stamp:int=clampi(roundi(165.0*mask*end_fade*decor),0,255)
   if stamp>int(relief[i]):
    relief[i]=stamp
    pixels[i]=clampi(roundi(mask*255.0),0,255)
    appearance[i]=clampi(roundi(128.0+clampf(detail,-1.0,1.0)*80.0),0,255)
  revision+=1
 func erase_at(column:int,row:int):
  if column<0 or column>=MAP_W or row<0 or row>=MAP_H:return
  for j in range(maxi(0,row-2),mini(MAP_H,row+3)):
   for i in range(maxi(0,column-3),mini(MAP_W,column+4)):
    var k:int=j*MAP_W+i
    pixels[k]=0;appearance[k]=128;relief[k]=0
  revision+=1
 func image()->Image:
  return Image.create_from_data(MAP_W,MAP_H,false,Image.FORMAT_R8,pixels)
 func appearance_image()->Image:
  return Image.create_from_data(MAP_W,MAP_H,false,Image.FORMAT_R8,appearance)
 func relief_image()->Image:
  return Image.create_from_data(MAP_W,MAP_H,false,Image.FORMAT_R8,relief)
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
 var lane:int=0
 var completed:int=0
 var surface=VisualSurface.new()
 func advance(dt:float,pattern:PackedFloat32Array=PackedFloat32Array()):
  if not running or held:return
  position=minf(END,position+RATE*maxf(0.0,dt))
  var next:int=clampi(int(floor((position-START)/(END-START)*SEGMENTS)),0,SEGMENTS)
  if next>placed:
   for i in range(placed+1,next+1):surface.paint_column(i,lane,pattern)
   if placed==0:surface.paint_column(0,lane,pattern)
  placed=next
  if position>=END:running=false;completed+=1
 func next_pass():
  if running:return
  position=START;placed=0;held=false
 func reset():
  position=START;placed=0;running=false;held=false;lane=0;completed=0;surface.clear()
static func validate_game()->bool:
 var a=GameState.new()
 var pattern=PackedFloat32Array();pattern.resize(MAP_H);pattern.fill(.5)
 a.running=true;a.advance(1.0,pattern)
 if a.placed<=0 or a.position<=START or a.surface.coverage()==0:return false
 var last:float=a.position;var count:int=a.placed
 var saved:PackedByteArray=a.surface.pixels.duplicate()
 var finish:PackedByteArray=a.surface.appearance.duplicate()
 var shape:PackedByteArray=a.surface.relief.duplicate()
 pattern.fill(-.5)
 a.held=true;a.advance(1.0,pattern)
 if a.position!=last or a.placed!=count or a.surface.relief!=shape:return false
 a.held=false;a.running=false;a.advance(1.0,pattern)
 if a.position!=last or a.placed!=count or a.surface.pixels!=saved or a.surface.appearance!=finish:return false
 a.running=true;a.advance(100.0,pattern)
 if a.running or a.placed!=SEGMENTS or a.position!=END or a.completed!=1:return false
 var center:int=(MAP_H/2)*MAP_W+MAP_W/2
 var old_height:int=a.surface.relief[center]
 if old_height<=0:return false
 var old_count:int=a.surface.coverage()
 var old_shape:PackedByteArray=a.surface.relief.duplicate()
 a.next_pass();a.lane=1
 if a.surface.relief!=old_shape or a.position!=START:return false
 a.running=true;a.advance(100.0,pattern)
 if a.completed!=2 or a.surface.coverage()<=old_count or a.surface.relief[center]!=old_height:return false
 a.surface.erase_at(MAP_W/2,MAP_H/2)
 if a.surface.relief[center]!=0 or a.surface.pixels[center]!=0:return false
 a.reset()
 if a.surface.coverage()!=0 or a.completed!=0:return false
 for value in a.surface.relief:
  if value!=0:return false
 if not validate_trail():return false
 print("ARCADE GAME STATE PASS / MULTI PASS SCULPT MAP PASS")
 return true

signal exit_requested
var game=GameState.new()
var root:Node3D
var camera:Camera3D
var tool:Node3D
var trail:MeshInstance3D
var trail_mat:ShaderMaterial
var trail_texture:ImageTexture
var appearance_texture:ImageTexture
var relief_texture:ImageTexture
var lane_button:Button
var next_button:Button
var last_surface_revision:int=-1
var edit_mode:bool=false
var edit_button:Button
var view:SubViewportContainer
var orbit_yaw:float=0.0
var orbit_pitch:float=.57
var orbit_distance:float=2.1
var view_focus:bool=true
var follow_x:float=START
var fluid
var fluid_clock:float=0.0
var stir_enabled:bool=true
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
uniform sampler2D relief_map : filter_linear, repeat_disable;
uniform sampler2D dye_field : filter_linear, repeat_disable;
uniform bool animated=false;
uniform bool active=false;
uniform vec2 cursor=vec2(0.0);
varying vec2 surface_pos;
vec2 texuv(vec2 p){return (p*vec2(96.0,64.0)+vec2(.5))/vec2(97.0,65.0);}
float height_at(vec2 uv){return textureLod(relief_map,texuv(clamp(uv,vec2(0),vec2(1))),0.0).r*.12;}
void vertex(){
 float h=height_at(UV);
 float hx=height_at(UV+vec2(1.0/96.0,0.0))-height_at(UV-vec2(1.0/96.0,0.0));
 float hz=height_at(UV+vec2(0.0,1.0/64.0))-height_at(UV-vec2(0.0,1.0/64.0));
 surface_pos=VERTEX.xz;
 VERTEX.y+=h;
 NORMAL=normalize(vec3(-hx/(6.4/96.0),1.0,-hz/(2.08/64.0)));
}
void fragment(){
 vec2 uv=texuv(UV);
 float cover=texture(coverage,uv).r;
 float finish=texture(finish_map,uv).r;
 vec3 base=vec3(.29,.33,.36);
 vec3 bead=vec3(.34,.37,.40)*mix(.92,1.08,finish);
 ALBEDO=mix(base,bead,smoothstep(0.0,.65,cover));
 METALLIC=.72;
 ROUGHNESS=mix(.42,.35,cover);
 if(active){
  vec2 q=(surface_pos-cursor)/vec2(.16,.115);
  float edge=1.0-smoothstep(.48,1.0,length(q));
  float dye=animated?texture(dye_field,clamp(q*.5+.5,vec2(0),vec2(1))).r:0.0;
  ALBEDO=mix(ALBEDO,vec3(.40,.37,.33),edge*.72);
  ROUGHNESS=mix(ROUGHNESS,.19,edge);
  EMISSION=vec3(.32,.11,.025)*edge*(.6+dye*.4);
 }
}
"""
# A shared editable grid, rather than separate overlapping bead objects.
static func trail_arrays()->Array:
 var vertices=PackedVector3Array()
 var normals=PackedVector3Array()
 var uv=PackedVector2Array()
 var indices=PackedInt32Array()
 for i in range(MAP_W):
  var t:float=float(i)/(MAP_W-1)
  for j in range(MAP_H):
   var u:float=float(j)/(MAP_H-1)
   vertices.append(Vector3(lerpf(START,END,t),.001,lerpf(-HALF_SPAN,HALF_SPAN,u)))
   normals.append(Vector3.UP);uv.append(Vector2(t,u))
 for i in range(MAP_W-1):
  for j in range(MAP_H-1):
   var k:int=i*MAP_H+j
   var l:int=k+MAP_H
   indices.append_array(PackedInt32Array([k,l,k+1,k+1,l,l+1]))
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
 if v.size()!=MAP_W*MAP_H or n.size()!=v.size() or uv.size()!=v.size() or ix.size()!=(MAP_W-1)*(MAP_H-1)*6:return false
 for i in range(v.size()):
  if not v[i].is_finite() or n[i]!=Vector3.UP:return false
  if uv[i].x<0.0 or uv[i].x>1.0 or uv[i].y<0.0 or uv[i].y>1.0:return false
 for i in ix:
  if i<0 or i>=v.size():return false
 return is_equal_approx(v[0].x,START) and is_equal_approx(v[-1].x,END)
func refresh_camera(dt:float):
 if camera==null:return
 var target_x:float=game.position if view_focus else 0.0
 follow_x=lerpf(follow_x,target_x,1.0-exp(-maxf(dt,0.0)*12.0))
 var target=Vector3(follow_x,.12,float(game.lane)*LANE_SPACING if view_focus else 0.0)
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
 if hit.x<START or hit.x>END or absf(hit.z)>HALF_SPAN:return
 var i:int=roundi((hit.x-START)/(END-START)*(MAP_W-1))
 var j:int=roundi((hit.z+HALF_SPAN)/(2.0*HALF_SPAN)*(MAP_H-1))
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
func _ready():
 set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT)
 var backdrop=ColorRect.new();backdrop.color=Color("#20252b");add_child(backdrop);backdrop.set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT);backdrop.mouse_filter=Control.MOUSE_FILTER_IGNORE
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
 # Match the base top material to the displaced central patch.
 var plate=box(root,Vector3(0,-.12,0),Vector3(4.1,.24,2.2),Color(.29,.33,.36),.72)
 plate.material_override.roughness=.42
 box(root,Vector3(0,-.28,0),Vector3(4.5,.12,2.6),Color("#343a40"),.15)
 var mesh=ArrayMesh.new();mesh.add_surface_from_arrays(Mesh.PRIMITIVE_TRIANGLES,trail_arrays())
 trail_mat=ShaderMaterial.new();var trail_shader=Shader.new();trail_shader.code=TRAIL_SHADER;trail_mat.shader=trail_shader
 trail_texture=ImageTexture.create_from_image(game.surface.image())
 trail_mat.set_shader_parameter("coverage",trail_texture)
 appearance_texture=ImageTexture.create_from_image(game.surface.appearance_image())
 trail_mat.set_shader_parameter("finish_map",appearance_texture)
 relief_texture=ImageTexture.create_from_image(game.surface.relief_image())
 trail_mat.set_shader_parameter("relief_map",relief_texture)
 trail=part(root,mesh,Vector3.ZERO,trail_mat)
 trail.extra_cull_margin=RELIEF_SCALE
 tool=Node3D.new();root.add_child(tool)
 var cup=CylinderMesh.new();cup.top_radius=.15;cup.bottom_radius=.11;cup.height=.45
 part(tool,cup,Vector3(0,.40,0),material(Color("#c1a597"),.1))
 var tip=CylinderMesh.new();tip.top_radius=.026;tip.bottom_radius=.013;tip.height=.20
 part(tool,tip,Vector3(0,.095,0),material(Color("#929aa1"),.8))
 # Active game highlight is rendered on the shared workpiece, not a sphere.
 fluid=Fluid.new();add_child(fluid)
 if fluid.ready_gpu and fluid.texture!=null:
  trail_mat.set_shader_parameter("dye_field",fluid.texture);trail_mat.set_shader_parameter("animated",true)
 var controls=HBoxContainer.new();layout.add_child(controls)
 go=button(controls,"START / RESUME",func():
  if game.position<END:game.running=true;game.held=false;edit_mode=false)
 hold=button(controls,"HOLD",func(): 
  if game.running:game.held=not game.held)
 button(controls,"STOP",func():game.running=false;game.held=false)
 button(controls,"NEW WORKPIECE",func():game.reset();fluid.reset_state();fluid_clock=0.0)
 next_button=button(controls,"NEXT PASS",func():game.next_pass();fluid.reset_state();fluid_clock=0.0)
 lane_button=button(controls,"LANE: CENTER",func():
  if not game.running and game.placed==0:game.lane=1 if game.lane==0 else (-1 if game.lane==1 else 0))
 edit_button=button(controls,"ERASE VISUAL",func():edit_mode=not edit_mode)
 button(controls,"FOLLOW / OVERVIEW",func():view_focus=not view_focus;orbit_distance=2.6 if view_focus else 5.6)
 status=Label.new();layout.add_child(status)
 status.text="Arcade graphics prototype | no engineering calculations"
 refresh()
func material(color:Color,metal:float)->StandardMaterial3D:
 var m=StandardMaterial3D.new();m.albedo_color=color;m.metallic=metal;m.roughness=.32;return m
func part(parent:Node3D,mesh:Mesh,pos:Vector3,mat:Material)->MeshInstance3D:
 var node=MeshInstance3D.new();node.mesh=mesh;node.position=pos;node.material_override=mat;parent.add_child(node);return node
func box(parent:Node3D,pos:Vector3,sz:Vector3,color:Color,metal:float)->MeshInstance3D:
 var mesh=BoxMesh.new();mesh.size=sz;return part(parent,mesh,pos,material(color,metal))
func button(parent:Control,label:String,action:Callable)->Button:
 var b=Button.new();b.text=label;b.size_flags_horizontal=Control.SIZE_EXPAND_FILL;b.custom_minimum_size.y=36;parent.add_child(b);b.pressed.connect(action);return b
func refresh():
 tool.position.x=game.position
 tool.position.z=float(game.lane)*LANE_SPACING
 if last_surface_revision!=game.surface.revision:
  trail_texture.update(game.surface.image())
  appearance_texture.update(game.surface.appearance_image())
  relief_texture.update(game.surface.relief_image())
  last_surface_revision=game.surface.revision
 edit_button.disabled=game.running;edit_button.text="ERASE ON" if edit_mode else "ERASE VISUAL"
 next_button.disabled=game.running or game.placed==0
 lane_button.disabled=game.running or game.placed!=0
 lane_button.text="LANE: "+("CENTER" if game.lane==0 else ("RIGHT" if game.lane==1 else "LEFT"))
 trail_mat.set_shader_parameter("active",game.running)
 trail_mat.set_shader_parameter("cursor",Vector2(game.position,float(game.lane)*LANE_SPACING))
 go.disabled=game.position>=END or (game.running and not game.held)
 hold.disabled=not game.running;hold.text="RESUME" if game.held else "HOLD"
 if is_instance_valid(fluid) and not fluid.ready_gpu:trail_mat.set_shader_parameter("animated",false)
 var state:String="COMPLETE" if game.position>=END else ("HOLD" if game.held else ("RUNNING" if game.running else "READY / STOPPED"))
 var fluid_info:String="game fluid %d steps / %.2f ms / div %.5f | stir %s"%[fluid.ticks,fluid.cost_ms,fluid.divergence,"ON" if stir_enabled else "OFF"] if fluid.ready_gpu else fluid.message
 status.text="%s | passes %d | %.0f%% | %.1f FPS | legacy steps 0 | %s"%[state,game.completed,100.0*game.placed/SEGMENTS,fps,fluid_info]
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
