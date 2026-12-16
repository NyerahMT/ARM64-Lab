extends Control
# Stationary game-art sandbox. Its GPU state is abstract dye, not molten
# metal, and its controls do not correspond to engineering parameters.
const Fluid=preload("res://game_fluid.gd")
signal exit_requested
var fluid
var surface_mat:ShaderMaterial
var camera:Camera3D
var view:SubViewportContainer
var status:Label
var arc_button:Button
var base_button:Button
var filler_button:Button
var matte_button:Button
var arc_on:bool=false
var style:int=0
var pending_pulse:bool=false
var matte:bool=false
var clock:float=0.0
var fps:float=0.0
var elapsed:float=0.0
var frames:int=0
var yaw:float=.25
var pitch:float=.85
var distance:float=1.9
var peak:float=0.0
const SURFACE:String="""shader_type spatial;
render_mode cull_disabled;
uniform sampler2D field : filter_linear, repeat_disable;
uniform bool enabled=false;
uniform bool active=false;
uniform bool matte=false;
uniform int style=0;
float sample_state(vec2 q){
 if(!enabled){return 0.0;}
 vec2 edge=smoothstep(vec2(0.0),vec2(.15),q)*(1.0-smoothstep(vec2(.85),vec2(1.0),q));
 return textureLod(field,clamp(q,vec2(0),vec2(1)),0.0).r*edge.x*edge.y;
}
float art_height(vec2 q){return .105*sample_state(q);}
void vertex(){
 vec2 d=vec2(1.0/64.0,0);
 float h=art_height(UV);
 float x=art_height(UV+d)-art_height(UV-d);
 float z=art_height(UV+d.yx)-art_height(UV-d.yx);
 VERTEX.y+=h;
 NORMAL=normalize(vec3(-x/(2.6/64.0),1.0,-z/(2.6/64.0)));
}
void fragment(){
 float a=sample_state(UV);
 float mask=smoothstep(.025,.24,a);
 vec3 base=style==0?vec3(.27,.30,.33):vec3(.22,.25,.29);
 ALBEDO=mix(base,vec3(.54,.57,.60),mask);
 METALLIC=matte?0.0:mix(.70,.94,mask);
 ROUGHNESS=matte?.85:mix(.43,.14,mask);
 if(active && !matte){EMISSION=vec3(.16,.065,.018)*mask*a;}
}
"""
func _ready():
 set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT)
 var background=ColorRect.new();background.color=Color("#20252b");add_child(background);background.set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT);background.mouse_filter=Control.MOUSE_FILTER_IGNORE
 var layout=VBoxContainer.new();add_child(layout);layout.set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT)
 var header=HBoxContainer.new();layout.add_child(header)
 var title=Label.new();title.text="SELF MADE / STATIONARY PUDDLE";title.size_flags_horizontal=Control.SIZE_EXPAND_FILL;header.add_child(title)
 button(header,"BACK",func():arc_on=false;exit_requested.emit())
 view=SubViewportContainer.new();view.stretch=true;view.size_flags_vertical=Control.SIZE_EXPAND_FILL;layout.add_child(view);view.gui_input.connect(orbit_input)
 var vp=SubViewport.new();vp.own_world_3d=true;vp.render_target_update_mode=SubViewport.UPDATE_ALWAYS;view.add_child(vp)
 var scene=Node3D.new();vp.add_child(scene)
 var world=WorldEnvironment.new();var env=Environment.new();world.environment=env
 env.background_mode=Environment.BG_COLOR;env.background_color=Color("#23292f")
 env.ambient_light_source=Environment.AMBIENT_SOURCE_COLOR;env.ambient_light_color=Color("#cbd8e5");env.ambient_light_energy=.6
 var hdr=load("res://assets/generated/weld/workshop.hdr") as Texture2D
 if hdr!=null:
  var panorama=PanoramaSkyMaterial.new();panorama.panorama=hdr
  var sky=Sky.new();sky.sky_material=panorama;env.sky=sky
  env.reflected_light_source=Environment.REFLECTED_SOURCE_SKY
 scene.add_child(world)
 var light=DirectionalLight3D.new();light.rotation_degrees=Vector3(-47,-30,0);light.light_energy=1.1;scene.add_child(light)
 var fill=DirectionalLight3D.new();fill.rotation_degrees=Vector3(-30,138,0);fill.light_energy=.8;scene.add_child(fill)
 camera=Camera3D.new();scene.add_child(camera);camera.fov=38;camera.current=true;update_camera()
 var body=MeshInstance3D.new();var box=BoxMesh.new();box.size=Vector3(1.3,.16,1.3);body.mesh=box
 body.position.y=-.082;var steel=StandardMaterial3D.new();steel.albedo_color=Color(.27,.30,.33);steel.metallic=.70;steel.roughness=.43;body.material_override=steel;scene.add_child(body)
 var plane=PlaneMesh.new();plane.size=Vector2(1.3,1.3);plane.subdivide_width=63;plane.subdivide_depth=63
 var surface=MeshInstance3D.new();surface.mesh=plane;surface.extra_cull_margin=.15
 surface_mat=ShaderMaterial.new();var shader=Shader.new();shader.code=SURFACE;surface_mat.shader=shader
 surface.material_override=surface_mat;scene.add_child(surface)
 fluid=Fluid.new();add_child(fluid)
 if fluid.ready_gpu and fluid.texture!=null:
  surface_mat.set_shader_parameter("field",fluid.texture)
  surface_mat.set_shader_parameter("enabled",true)
 var controls=HBoxContainer.new();layout.add_child(controls)
 arc_button=button(controls,"ARC OFF",func():arc_on=not arc_on)
 base_button=button(controls,"BASE A",func():style=1-style;reset_state())
 filler_button=button(controls,"FILLER",func():pending_pulse=true)
 matte_button=button(controls,"MATTE OFF",func():matte=not matte)
 button(controls,"RESET",func():reset_state())
 status=Label.new();layout.add_child(status);refresh()
func button(parent:Control,label:String,action:Callable)->Button:
 var b=Button.new();b.text=label;b.size_flags_horizontal=Control.SIZE_EXPAND_FILL;b.custom_minimum_size.y=36;parent.add_child(b);b.pressed.connect(action);return b
func reset_state():
 arc_on=false;pending_pulse=false;clock=0.0;peak=0.0;fluid.reset_state()
func tick():
 if not fluid.ready_gpu:return
 # A/B selects an abstract stir pattern, filler triggers a dye pulse.
 # Both alter the same GPU field consumed by the vertex shader.
 var flags:int=style | (2 if pending_pulse else 0)
 fluid.advance(arc_on,flags)
 pending_pulse=false
 peak=0.0
 for i in range(Fluid.N*Fluid.N):peak=maxf(peak,fluid.field[i*4+2])
func update_camera():
 var target=Vector3(0,.025,0)
 camera.position=target+distance*Vector3(sin(yaw)*cos(pitch),sin(pitch),cos(yaw)*cos(pitch))
 camera.look_at(target)
func orbit_input(event:InputEvent):
 if event is InputEventMouseMotion and event.button_mask & MOUSE_BUTTON_MASK_LEFT:
  yaw-=event.relative.x*.008;pitch=clampf(pitch+event.relative.y*.008,.2,1.42)
 elif event is InputEventScreenDrag:
  yaw-=event.relative.x*.008;pitch=clampf(pitch+event.relative.y*.008,.2,1.42)
 elif event is InputEventMouseButton and event.pressed:
  if event.button_index==MOUSE_BUTTON_WHEEL_UP:distance=clampf(distance*.88,.65,3.0)
  elif event.button_index==MOUSE_BUTTON_WHEEL_DOWN:distance=clampf(distance/.88,.65,3.0)
 elif event is InputEventMagnifyGesture:distance=clampf(distance/maxf(event.factor,.01),.65,3.0)
 update_camera()
func refresh():
 surface_mat.set_shader_parameter("active",arc_on)
 surface_mat.set_shader_parameter("enabled",fluid.ready_gpu)
 surface_mat.set_shader_parameter("style",style)
 surface_mat.set_shader_parameter("matte",matte)
 arc_button.text="ARC ON" if arc_on else "ARC OFF"
 arc_button.disabled=not fluid.ready_gpu
 base_button.text="BASE A" if style==0 else "BASE B"
 filler_button.disabled=not arc_on or not fluid.ready_gpu
 matte_button.text="MATTE ON" if matte else "MATTE OFF"
 status.text=("%.1f FPS | GPU %.2f ms | steps %d | surface %.3f | legacy 0"%[fps,fluid.cost_ms,fluid.ticks,peak]) if fluid.ready_gpu else fluid.message
func _process(dt:float):
 clock+=dt
 if clock>=1.0/30.0:
  clock=fmod(clock,1.0/30.0)
  if arc_on or peak>.001:tick()
 elapsed+=dt;frames+=1
 if elapsed>=.5:
  fps=frames/elapsed;elapsed=0.0;frames=0
 refresh()
