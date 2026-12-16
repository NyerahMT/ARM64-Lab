extends Control
# Conservative free-surface game fluid. All quantities are game units.
# Height is the actual visible surface, not passive dye. This is not a
# calibrated process model, a 3-D volume solver, or a metallurgy model.
class SurfaceFluid:
 extends RefCounted
 const N:int=32
 const REST:float=.45
 var h:=PackedFloat32Array()
 var activity:=PackedFloat32Array()
 var fx:=PackedFloat32Array()
 var fy:=PackedFloat32Array()
 var delta:=PackedFloat32Array()
 var texture:ImageTexture
 var ticks:int=0
 var expected:float=0.0
 var total:float=0.0
 var moving:float=0.0
 var cost_ms:float=0.0
 var healthy:bool=true

 func reset_state():
  h.resize(N*N);h.fill(REST)
  activity.resize(N*N);activity.fill(0.0)
  fx.resize(N*N);fx.fill(0.0)
  fy.resize(N*N);fy.fill(0.0)
  delta.resize(N*N);delta.fill(0.0)
  ticks=0;moving=0.0;expected=REST*N*N;total=expected;healthy=true
  publish_texture()

 func face(i:int,j:int,previous:float,drive:float)->float:
  var m:float=minf(activity[i],activity[j])
  if m<.001:return 0.0
  # Pairwise signed flux: equal removal and addition, no wrapping.
  var flux:float=(previous*.80+(h[i]-h[j])*.16+drive)*m
  return clampf(flux,-h[j]*.20,h[i]*.20)

 func advance(active:bool,pulse:bool):
  if not healthy:return
  var start:int=Time.get_ticks_usec()
  moving=0.0
  for y in range(N):
   for x in range(N):
    var i:int=x+y*N
    var q:=Vector2(x-(N-1)*.5,y-(N-1)*.5)
    var target:float=exp(-q.length_squared()*.055) if active else 0.0
    activity[i]=lerpf(activity[i],target,.15 if active else .035)
    if activity[i]<.001:activity[i]=0.0
    moving=maxf(moving,activity[i])
    if pulse:
     # A source adds material volume; it never stamps a bead shape.
     var added:float=.12*exp(-q.distance_squared_to(Vector2(0,2))*.65)
     h[i]+=added;expected+=added
  delta.fill(0.0)
  for y in range(N):
   for x in range(N):
    var i:int=x+y*N
    var q:=Vector2(x-(N-1)*.5,y-(N-1)*.5)
    var drive:=q*.009*exp(-q.length_squared()*.075) if active else Vector2.ZERO
    if x+1<N:
     var f:float=face(i,i+1,fx[i],drive.x)
     fx[i]=f;delta[i]-=f;delta[i+1]+=f
    if y+1<N:
     var f:float=face(i,i+N,fy[i],drive.y)
     fy[i]=f;delta[i]-=f;delta[i+N]+=f
  total=0.0
  for i in range(N*N):
   h[i]+=delta[i]
   if not is_finite(h[i]) or h[i]<0.0:
    healthy=false;return
   total+=h[i]
  if absf(total-expected)>.01:
   healthy=false;return
  ticks+=1
  publish_texture()
  var ms:float=(Time.get_ticks_usec()-start)*.001
  cost_ms=ms if cost_ms==0.0 else lerpf(cost_ms,ms,.15)

 func publish_texture():
  var pixels:=PackedFloat32Array()
  pixels.resize(N*N*4)
  for i in range(N*N):
   pixels[i*4]=h[i]
   pixels[i*4+1]=activity[i]
   pixels[i*4+2]=absf(fx[i])+absf(fy[i])
   pixels[i*4+3]=1.0
  var img:=Image.create_from_data(N,N,false,Image.FORMAT_RGBAF,pixels.to_byte_array())
  if texture==null:texture=ImageTexture.create_from_image(img)
  else:texture.update(img)

signal exit_requested
var fluid:SurfaceFluid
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
const SURFACE:String="""shader_type spatial;
render_mode cull_disabled;
uniform sampler2D field : filter_linear, repeat_disable;
uniform bool enabled=false;
uniform bool active=false;
uniform bool matte=false;
uniform int style=0;
vec4 sample_state(vec2 q){
 if(!enabled){return vec4(.45,0.,0.,1.);}
 return textureLod(field,clamp(q,vec2(0),vec2(1)),0.0);
}
float surface_height(vec2 q){
 vec2 edge=smoothstep(vec2(0.0),vec2(.10),q)*(1.0-smoothstep(vec2(.90),vec2(1.0),q));
 return mix(-.04,.075*(sample_state(q).r-.45),edge.x*edge.y);
}
void vertex(){
 vec2 d=vec2(1.0/63.0,0);
 float h=surface_height(UV);
 float x=surface_height(UV+d)-surface_height(UV-d);
 float z=surface_height(UV+d.yx)-surface_height(UV-d.yx);
 VERTEX.y+=h;
 NORMAL=normalize(vec3(-x/(2.6/63.0),1.0,-z/(2.6/63.0)));
}
void fragment(){
 vec4 state=sample_state(UV);
 float live=smoothstep(.01,.4,state.g);
 float changed=smoothstep(.003,.10,abs(state.r-.45));
 vec3 base=style==0?vec3(.27,.30,.33):vec3(.22,.25,.29);
 ALBEDO=mix(base,vec3(.54,.57,.60),max(live,changed*.55));
 METALLIC=matte?0.0:mix(.70,.94,live);
 ROUGHNESS=matte?.85:mix(.43,.14,live);
 if(active && !matte){EMISSION=vec3(.10,.04,.01)*live;}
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
  env.background_mode=Environment.BG_SKY
 scene.add_child(world)
 var light=DirectionalLight3D.new();light.rotation_degrees=Vector3(-47,-30,0);light.light_energy=1.1;scene.add_child(light)
 var fill=DirectionalLight3D.new();fill.rotation_degrees=Vector3(-30,138,0);fill.light_energy=.8;scene.add_child(fill)
 camera=Camera3D.new();scene.add_child(camera);camera.fov=38;camera.current=true;update_camera()
 var body=MeshInstance3D.new();var box=BoxMesh.new();box.size=Vector3(1.3,.16,1.3);body.mesh=box
 body.position.y=-.12;var steel=StandardMaterial3D.new();steel.albedo_color=Color(.27,.30,.33);steel.metallic=.70;steel.roughness=.43;body.material_override=steel;scene.add_child(body)
 var plane=PlaneMesh.new();plane.size=Vector2(1.3,1.3);plane.subdivide_width=63;plane.subdivide_depth=63
 var surface=MeshInstance3D.new();surface.mesh=plane;surface.extra_cull_margin=.15
 surface_mat=ShaderMaterial.new();var shader=Shader.new();shader.code=SURFACE;surface_mat.shader=shader
 surface.material_override=surface_mat;scene.add_child(surface)
 fluid=SurfaceFluid.new();fluid.reset_state()
 surface_mat.set_shader_parameter("field",fluid.texture)
 surface_mat.set_shader_parameter("enabled",true)
 var controls=HBoxContainer.new();layout.add_child(controls)
 arc_button=button(controls,"ARC OFF",func():arc_on=not arc_on)
 base_button=button(controls,"FINISH A",func():style=1-style)
 filler_button=button(controls,"FILLER",func():pending_pulse=true)
 matte_button=button(controls,"MATTE OFF",func():matte=not matte)
 button(controls,"RESET",func():reset_state())
 status=Label.new();layout.add_child(status);refresh()
func button(parent:Control,label:String,action:Callable)->Button:
 var b=Button.new();b.text=label;b.size_flags_horizontal=Control.SIZE_EXPAND_FILL;b.custom_minimum_size.y=36;parent.add_child(b);b.pressed.connect(action);return b
func reset_state():
 arc_on=false;pending_pulse=false;clock=0.0;fluid.reset_state()
func tick():
 fluid.advance(arc_on,pending_pulse)
 pending_pulse=false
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
 surface_mat.set_shader_parameter("enabled",fluid.healthy)
 surface_mat.set_shader_parameter("style",style)
 surface_mat.set_shader_parameter("matte",matte)
 arc_button.text="ARC ON" if arc_on else "ARC OFF"
 arc_button.disabled=not fluid.healthy
 base_button.text="FINISH A" if style==0 else "FINISH B"
 filler_button.disabled=not arc_on or not fluid.healthy
 matte_button.text="MATTE ON" if matte else "MATTE OFF"
 status.text=("%.1f FPS | surface %.2f ms | steps %d | volume error %.5f | added %.3f"%[fps,fluid.cost_ms,fluid.ticks,absf(fluid.total-fluid.expected),fluid.expected-SurfaceFluid.REST*SurfaceFluid.N*SurfaceFluid.N]) if fluid.healthy else "Surface conservation check failed"
func _process(dt:float):
 clock+=dt
 if clock>=1.0/30.0:
  clock=fmod(clock,1.0/30.0)
  if arc_on or pending_pulse or fluid.moving>.001:tick()
 elapsed+=dt;frames+=1
 if elapsed>=.5:
  fps=frames/elapsed;elapsed=0.0;frames=0
 refresh()
