extends Control
# Independent arcade gameplay backend. All positions and rates are arbitrary
# scene units. No process settings, engineering predictions or legacy solver.
const Wave=preload("res://weld_ripple_demo.gd")
const START:float=-1.6
const END:float=1.6
const SEGMENTS:int=96
const RATE:float=.38
class GameState:
 var position:float=START
 var placed:int=0
 var running:bool=false
 var held:bool=false
 func advance(dt:float):
  if not running or held:return
  position=minf(END,position+RATE*maxf(0.0,dt))
  placed=clampi(int(floor((position-START)/(END-START)*SEGMENTS)),0,SEGMENTS)
  if position>=END:running=false
 func reset():
  position=START;placed=0;running=false;held=false
static func validate_game()->bool:
 var a=GameState.new()
 a.running=true;a.advance(1.0)
 if a.placed<=0 or a.position<=START:return false
 var last:float=a.position;var count:int=a.placed
 a.held=true;a.advance(1.0)
 if a.position!=last or a.placed!=count:return false
 a.held=false;a.running=false;a.advance(1.0)
 if a.position!=last or a.placed!=count:return false
 a.running=true;a.advance(100.0)
 if a.running or a.placed!=SEGMENTS or a.position!=END:return false
 a.reset()
 if a.placed!=0 or a.running or a.held or a.position!=START:return false
 print("ARCADE GAME STATE PASS")
 return true

signal exit_requested
var game=GameState.new()
var root:Node3D
var camera:Camera3D
var tool:Node3D
var effect:MeshInstance3D
var trail:MultiMesh
var wave
var effect_mat:ShaderMaterial
var status:Label
var go:Button
var hold:Button
var frame_clock:float=0.0
var frame_count:int=0
var fps:float=0.0
const FX_SHADER:String="""shader_type spatial;
render_mode cull_disabled;
uniform sampler2D wave_field : filter_linear, repeat_enable;
uniform bool animated=false;
void fragment(){
 vec2 uv=UV*2.0;
 float h=0.0;
 if(animated){
  h=texture(wave_field,uv).r;
  float x=texture(wave_field,uv+vec2(.03125,0.0)).r-texture(wave_field,uv-vec2(.03125,0.0)).r;
  float y=texture(wave_field,uv+vec2(0.0,.03125)).r-texture(wave_field,uv-vec2(0.0,.03125)).r;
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
 var view=SubViewportContainer.new();view.stretch=true;view.size_flags_vertical=Control.SIZE_EXPAND_FILL;layout.add_child(view)
 var vp=SubViewport.new();vp.own_world_3d=true;vp.render_target_update_mode=SubViewport.UPDATE_ALWAYS;view.add_child(vp)
 root=Node3D.new();vp.add_child(root)
 var env=WorldEnvironment.new();env.environment=Environment.new()
 env.environment.background_mode=Environment.BG_COLOR;env.environment.background_color=Color("#20252b")
 env.environment.ambient_light_source=Environment.AMBIENT_SOURCE_COLOR;env.environment.ambient_light_color=Color("#c8d5e1");env.environment.ambient_light_energy=.6
 root.add_child(env)
 var light=DirectionalLight3D.new();light.rotation_degrees=Vector3(-50,-30,0);light.light_energy=1.4;root.add_child(light)
 var fill=DirectionalLight3D.new();fill.rotation_degrees=Vector3(-22,130,0);fill.light_energy=.7;root.add_child(fill)
 camera=Camera3D.new();root.add_child(camera);camera.position=Vector3(0,3.2,4.5);camera.look_at(Vector3(0,.2,0));camera.fov=45;camera.current=true
 box(root,Vector3(0,-.12,0),Vector3(4.1,.24,2.2),Color("#626d76"),.72)
 box(root,Vector3(0,-.28,0),Vector3(4.5,.12,2.6),Color("#343a40"),.15)
 var bead=SphereMesh.new();bead.radius=.5;bead.height=1.0;bead.radial_segments=12;bead.rings=6
 var mesh=MultiMeshInstance3D.new();trail=MultiMesh.new()
 trail.transform_format=MultiMesh.TRANSFORM_3D;trail.mesh=bead;trail.instance_count=SEGMENTS
 for i in range(SEGMENTS):
  var x:float=lerpf(START,END,float(i+1)/SEGMENTS)
  trail.set_instance_transform(i,Transform3D(Basis.from_scale(Vector3(.085,.065,.19)),Vector3(x,.028,0)))
 trail.visible_instance_count=0
 mesh.multimesh=trail;mesh.material_override=material(Color("#8a9299"),.88);root.add_child(mesh)
 tool=Node3D.new();root.add_child(tool)
 var cup=CylinderMesh.new();cup.top_radius=.15;cup.bottom_radius=.11;cup.height=.45
 part(tool,cup,Vector3(0,.40,0),material(Color("#c1a597"),.1))
 var tip=CylinderMesh.new();tip.top_radius=.026;tip.bottom_radius=.013;tip.height=.20
 part(tool,tip,Vector3(0,.095,0),material(Color("#929aa1"),.8))
 var pool=SphereMesh.new();pool.radius=.5;pool.height=1.0;pool.radial_segments=24;pool.rings=12
 effect_mat=ShaderMaterial.new();var shader=Shader.new();shader.code=FX_SHADER;effect_mat.shader=shader
 effect=part(tool,pool,Vector3(0,.04,0),effect_mat);effect.scale=Vector3(.24,.065,.23)
 wave=Wave.new();wave.material_feed=true;wave.hide();add_child(wave)
 if wave.ready_gpu and wave.material_texture!=null:
  effect_mat.set_shader_parameter("wave_field",wave.material_texture);effect_mat.set_shader_parameter("animated",true)
 wave.set_process(false)
 var controls=HBoxContainer.new();layout.add_child(controls)
 go=button(controls,"START / RESUME",func():
  if game.position<END:game.running=true;game.held=false)
 hold=button(controls,"HOLD",func(): 
  if game.running:game.held=not game.held)
 button(controls,"STOP",func():game.running=false;game.held=false)
 button(controls,"NEW WORKPIECE",func():game.reset())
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
 tool.position.x=game.position;trail.visible_instance_count=game.placed
 effect.visible=game.running
 go.disabled=game.position>=END or (game.running and not game.held)
 hold.disabled=not game.running;hold.text="RESUME" if game.held else "HOLD"
 if is_instance_valid(wave):wave.set_process(game.running and wave.ready_gpu)
 var state:String="COMPLETE" if game.position>=END else ("HOLD" if game.held else ("RUNNING" if game.running else "READY / STOPPED"))
 status.text="%s | progress %.0f%% | %.1f FPS | legacy steps 0 | %s | game graphics only"%[state,100.0*game.placed/SEGMENTS,fps,"GPU wave" if wave.ready_gpu else "static FX"]
func _process(dt:float):
 game.advance(dt)
 frame_clock+=dt;frame_count+=1
 if frame_clock>=.5:
  fps=frame_count/frame_clock;frame_clock=0.0;frame_count=0
 refresh()
