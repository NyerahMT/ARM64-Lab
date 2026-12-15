extends Control
# Generic interactive graphics heightfield, independent of production physics.
# Dimensionless damped linear wave model. Not a 3D fluid or welding solver.
const Probe=preload("res://weld_gpu_probe.gd")
const N:int=32
const WAVE:float=.15
const DAMP:float=.98
const CHECK_STEPS:int=32
const SOURCE:String="""#version 450
layout(local_size_x=8,local_size_y=8,local_size_z=1) in;
layout(set=0,binding=0,std430) readonly buffer InState { vec2 u[]; };
layout(set=0,binding=1,std430) writeonly buffer OutState { vec2 v[]; };
layout(push_constant,std430) uniform Params { uint n; uint pad0; uint pad1; uint pad2; } p;
uint at(ivec2 a) {
 int n=int(p.n);ivec2 w=(a+ivec2(n))%n;return uint(w.x+n*w.y);
}
void main(){
 ivec2 a=ivec2(gl_GlobalInvocationID.xy);
 if(any(greaterThanEqual(a,ivec2(int(p.n)))))return;
 uint i=at(a);vec2 s=u[i];
 float lap=u[at(a+ivec2(1,0))].x+u[at(a-ivec2(1,0))].x
 +u[at(a+ivec2(0,1))].x+u[at(a-ivec2(0,1))].x-4.0*s.x;
 float vel=0.98*s.y+0.15*lap;
 v[i]=vec2(s.x+vel,vel);
}
"""
var rd:RenderingDevice
var shader:RID
var pipeline:RID
var buffers:Array[RID]=[]
var sets:Array[RID]=[]
var parity:int=0
var field=PackedFloat32Array()
var ready_gpu:bool=false
var message:String="Initializing GPU..."
var elapsed_clock:float=0.0
var frame_mean:float=0.0
var cost_mean:float=0.0
var mean_height:float=0.0
var max_height:float=0.0
var steps_taken:int=0
var ripple_index:int=0
var startup_error:float=INF
var pending_touch:Vector2=Vector2(-1,-1)
var touch_cooldown:float=0.0
var touches:int=0
var last_touch:Vector2i=Vector2i(-1,-1)
var marker_time:float=0.0
var compact_preview:bool=false
# Optional in-game 3D graphics presentation of exactly the same wave field.
var spatial_preview:bool=false
# Render-only texture feed for the live game material, no standalone canvas.
var material_feed:bool=false
var material_texture:ImageTexture
var material_impulse_clock:int=0
func update_material_feed():
 if not material_feed or field.size()!=2*N*N:return
 var image:Image=Image.create_from_data(N,N,false,Image.FORMAT_RGF,field.to_byte_array())
 if material_texture==null:material_texture=ImageTexture.create_from_image(image)
 else:material_texture.update(image)
func decorative_impulse()->bool:
 if not material_feed:return true
 material_impulse_clock+=1
 if material_impulse_clock<20:return true
 material_impulse_clock=0
 var centers:Array[Vector2i]=[Vector2i(10,12),Vector2i(21,18),Vector2i(16,24),Vector2i(24,7)]
 var center:Vector2i=centers[ripple_index%centers.size()]
 ripple_index+=1
 field=add_graphics_impulse(field,center)
 var data:PackedByteArray=field.to_byte_array()
 if rd.buffer_update(buffers[parity],0,data.size(),data)!=OK:
  fail_demo("material graphics upload");return false
 return true
var spatial_texture:ImageTexture
var spatial_view:SubViewport
var spatial_camera:Camera3D
var spatial_status:Label
var spatial_upload_ms:float=0.0
const SPATIAL_SHADER:String="""shader_type spatial;
render_mode cull_disabled;
uniform sampler2D wave_field : filter_linear, repeat_disable;
void vertex() {
 float d=1.0/32.0;
 vec2 uv=(UV*31.0+0.5)/32.0;
 float h=textureLod(wave_field,uv,0.0).r;
 float gx=textureLod(wave_field,uv+vec2(d,0.0),0.0).r-textureLod(wave_field,uv-vec2(d,0.0),0.0).r;
 float gz=textureLod(wave_field,uv+vec2(0.0,d),0.0).r-textureLod(wave_field,uv-vec2(0.0,d),0.0).r;
 VERTEX.y+=h*0.22;
 NORMAL=normalize(vec3(-gx*0.22/(2.0*2.4/31.0),1.0,-gz*0.22/(2.0*2.4/31.0)));
}
void fragment(){
 ALBEDO=vec3(0.20,0.48,0.64);
 METALLIC=0.32;
 ROUGHNESS=0.23;
}
"""
func build_spatial_preview():
 var container=SubViewportContainer.new()
 container.stretch=true;container.mouse_filter=Control.MOUSE_FILTER_IGNORE
 add_child(container);container.set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT)
 container.offset_bottom=-44
 spatial_view=SubViewport.new()
 spatial_view.own_world_3d=true
 spatial_view.render_target_update_mode=SubViewport.UPDATE_ALWAYS
 container.add_child(spatial_view)
 var root=Node3D.new();spatial_view.add_child(root)
 var world=WorldEnvironment.new();world.environment=Environment.new()
 world.environment.background_mode=Environment.BG_COLOR
 world.environment.background_color=Color("#1d272d")
 world.environment.ambient_light_source=Environment.AMBIENT_SOURCE_COLOR
 world.environment.ambient_light_color=Color("#b5c6d8")
 world.environment.ambient_light_energy=0.65
 root.add_child(world)
 var light=DirectionalLight3D.new();light.rotation_degrees=Vector3(-55,-30,0);light.light_energy=1.5;root.add_child(light)
 var fill=DirectionalLight3D.new();fill.rotation_degrees=Vector3(-25,145,0);fill.light_energy=.55;root.add_child(fill)
 spatial_camera=Camera3D.new();root.add_child(spatial_camera)
 spatial_camera.position=Vector3(2.6,2.8,3.3);spatial_camera.look_at(Vector3.ZERO);spatial_camera.fov=43.0
 spatial_camera.current=true
 var surface=MeshInstance3D.new()
 var mesh=PlaneMesh.new();mesh.size=Vector2(2.4,2.4);mesh.subdivide_width=N-2;mesh.subdivide_depth=N-2
 surface.mesh=mesh;root.add_child(surface)
 var zeros=PackedFloat32Array();zeros.resize(2*N*N);zeros.fill(0.0)
 spatial_texture=ImageTexture.create_from_image(Image.create_from_data(N,N,false,Image.FORMAT_RGF,zeros.to_byte_array()))
 var mat=ShaderMaterial.new();var program=Shader.new();program.code=SPATIAL_SHADER
 mat.shader=program;mat.set_shader_parameter("wave_field",spatial_texture);surface.material_override=mat
 spatial_status=Label.new();spatial_status.mouse_filter=Control.MOUSE_FILTER_IGNORE;add_child(spatial_status)
 spatial_status.set_anchors_and_offsets_preset(Control.PRESET_BOTTOM_WIDE)
 spatial_status.offset_top=-42;spatial_status.offset_bottom=0
 spatial_status.add_theme_font_size_override("font_size",13)
 spatial_status.text="Initializing independent 3D graphics field..."
func update_spatial_preview():
 if not spatial_preview or spatial_texture==null:return
 if field.size()==2*N*N:
  var start:int=Time.get_ticks_usec()
  spatial_texture.update(Image.create_from_data(N,N,false,Image.FORMAT_RGF,field.to_byte_array()))
  var ms:float=float(Time.get_ticks_usec()-start)/1000.0
  spatial_upload_ms=ms if spatial_upload_ms==0.0 else lerpf(spatial_upload_ms,ms,.12)
 if is_instance_valid(spatial_status):
  spatial_status.text=message+"\n%.1f FPS | compute %.2f ms | texture submit %.2f ms | graphics only"%[1.0/maxf(frame_mean,.001),cost_mean,spatial_upload_ms]
func spatial_touch_cell(point:Vector2)->Vector2i:
 if spatial_camera==null or spatial_view==null:return Vector2i(-1,-1)
 if point.x<0.0 or point.y<0.0 or point.x>=spatial_view.size.x or point.y>=spatial_view.size.y:return Vector2i(-1,-1)
 var origin:Vector3=spatial_camera.project_ray_origin(point)
 var ray:Vector3=spatial_camera.project_ray_normal(point)
 if absf(ray.y)<.00001:return Vector2i(-1,-1)
 var t:float=-origin.y/ray.y
 if t<=0.0:return Vector2i(-1,-1)
 var hit:Vector3=origin+ray*t
 if absf(hit.x)>1.2 or absf(hit.z)>1.2:return Vector2i(-1,-1)
 return Vector2i(clampi(roundi((hit.x/2.4+.5)*(N-1)),0,N-1),clampi(roundi((hit.z/2.4+.5)*(N-1)),0,N-1))
var preview_draw_clock:float=0.0
var draw_indices=PackedInt32Array()
var draw_points=PackedVector2Array()
var draw_colors=PackedColorArray()
var projected_grid=PackedVector2Array()
var draw_mean:float=0.0
static func at_xy(x:int,y:int)->int:
 return 2*(posmod(x,N)+N*posmod(y,N))
static func mode_value(x:int,y:int)->float:
 return cos(TAU*float(x)/N)*cos(TAU*float(y)/N)
static func analytic_mode_initial()->PackedFloat32Array:
 var a=PackedFloat32Array();a.resize(2*N*N);a.fill(0.0)
 for y in range(N):
  for x in range(N):a[at_xy(x,y)]=mode_value(x,y)
 return a
static func expected_mode(count:int)->Vector2:
 var h:float=1.0;var v:float=0.0
 var eigen:float=-8.0*pow(sin(PI/N),2.0)
 for k in range(count):
  v=DAMP*v+WAVE*eigen*h;h+=v
 return Vector2(h,v)
static func cpu_step(a:PackedFloat32Array)->PackedFloat32Array:
 var b=PackedFloat32Array();b.resize(a.size())
 for y in range(N):
  for x in range(N):
   var i:int=at_xy(x,y)
   var h:float=a[i]
   var lap:float=a[at_xy(x-1,y)]+a[at_xy(x+1,y)]+a[at_xy(x,y-1)]+a[at_xy(x,y+1)]-4.0*h
   var v:float=DAMP*a[i+1]+WAVE*lap
   b[i]=h+v;b[i+1]=v
 return b
static func mode_error(a:PackedFloat32Array,count:int)->float:
 if a.size()!=2*N*N:return INF
 var expected:Vector2=expected_mode(count)
 var err:float=0.0
 for y in range(N):
  for x in range(N):
   var i:int=at_xy(x,y);var m:float=mode_value(x,y)
   if not is_finite(a[i]) or not is_finite(a[i+1]):return INF
   err=maxf(err,maxf(absf(a[i]-expected.x*m),absf(a[i+1]-expected.y*m)))
 return err
static func add_graphics_impulse(a:PackedFloat32Array,center:Vector2i)->PackedFloat32Array:
 var weights=PackedFloat32Array();weights.resize(N*N)
 var sum:float=0.0
 for y in range(N):
  for x in range(N):
   var dx:int=absi(x-center.x);var dy:int=absi(y-center.y)
   dx=mini(dx,N-dx);dy=mini(dy,N-dy)
   var w:float=exp(-float(dx*dx+dy*dy)/5.0)
   weights[x+N*y]=w;sum+=w
 var average:float=sum/float(N*N)
 var b:PackedFloat32Array=a.duplicate()
 for i in range(N*N):b[2*i+1]+=.16*(weights[i]-average)
 return b
static func validate_cpu()->bool:
 var a:PackedFloat32Array=analytic_mode_initial()
 for k in range(CHECK_STEPS):a=cpu_step(a)
 var err:float=mode_error(a,CHECK_STEPS)
 if not is_finite(err) or err>.00001:return false
 var interactive=PackedFloat32Array();interactive.resize(2*N*N);interactive.fill(0.0)
 var drift:float=0.0;var peak:float=0.0
 for k in range(120):
  if k%5==0:interactive=add_graphics_impulse(interactive,Vector2i((k*3)%N,(k*7)%N))
  interactive=cpu_step(interactive)
  var mean:float=0.0
  for i in range(N*N):
   if not is_finite(interactive[2*i]) or not is_finite(interactive[2*i+1]):return false
   mean+=interactive[2*i];peak=maxf(peak,absf(interactive[2*i]))
  drift=maxf(drift,absf(mean/float(N*N)))
 if drift>.00001 or peak>2.0 or peak<.01:return false
 print("RIPPLE CPU PASS discrete periodic wave mode error=",err," touch fixture drift=",drift," peak=",peak)
 return true
func prepare_draw_arrays():
 var quads:int=(N-1)*(N-1)
 draw_indices.resize(quads*6);draw_points.resize(quads*4);draw_colors.resize(quads*4)
 projected_grid.resize(N*N)
 for q in range(quads):
  var v:int=q*4;var i:int=q*6
  draw_indices[i]=v;draw_indices[i+1]=v+1;draw_indices[i+2]=v+2
  draw_indices[i+3]=v;draw_indices[i+4]=v+2;draw_indices[i+5]=v+3
func _ready():
 if spatial_preview:build_spatial_preview()
 elif not material_feed:prepare_draw_arrays()
 mouse_filter=Control.MOUSE_FILTER_IGNORE if material_feed else Control.MOUSE_FILTER_STOP
 set_process(false)
 if RenderingServer.get_rendering_device()==null:
  message="RIPPLE UNAVAILABLE: no RenderingDevice";queue_redraw();return
 rd=RenderingServer.create_local_rendering_device()
 if rd==null:
  message="RIPPLE UNAVAILABLE: no local device";queue_redraw();return
 var src=RDShaderSource.new();src.source_compute=SOURCE
 var spirv:RDShaderSPIRV=rd.shader_compile_spirv_from_source(src)
 if spirv==null:
  fail_demo("shader compiler");return
 if not spirv.compile_error_compute.is_empty():
  fail_demo(spirv.compile_error_compute);return
 shader=rd.shader_create_from_spirv(spirv)
 if not shader.is_valid():
  fail_demo("shader creation");return
 pipeline=rd.compute_pipeline_create(shader)
 if not pipeline.is_valid():
  fail_demo("pipeline creation");return
 var data:PackedByteArray=analytic_mode_initial().to_byte_array()
 for k in range(2):
  var rid:RID=rd.storage_buffer_create(data.size(),data)
  if not rid.is_valid():
   fail_demo("buffer creation");return
  buffers.append(rid)
 for k in range(2):
  var uniforms:Array[RDUniform]=[Probe.uniform(rd,0,buffers[k]),Probe.uniform(rd,1,buffers[1-k])]
  var set_id:RID=rd.uniform_set_create(uniforms,shader,0)
  if not set_id.is_valid():
   fail_demo("uniform creation");return
  sets.append(set_id)
 dispatch_steps(CHECK_STEPS)
 startup_error=mode_error(field,CHECK_STEPS)
 if not is_finite(startup_error) or startup_error>.00005:
  fail_demo("GPU mode check error %.8f"%startup_error);return
 print("RIPPLE GPU PASS discrete wave mode error=",startup_error)
 ready_gpu=true
 new_ripple()
 set_process(ready_gpu)
func fail_demo(reason:String):
 message="RIPPLE FAIL: "+reason
 ready_gpu=false
 set_process(false)
 print(message)
 if spatial_preview:update_spatial_preview()
 queue_redraw()
func dispatch_steps(count:int):
 var constants:PackedByteArray=PackedInt32Array([N,0,0,0]).to_byte_array()
 var groups:int=N>>3
 var list:int=rd.compute_list_begin()
 rd.compute_list_bind_compute_pipeline(list,pipeline)
 rd.compute_list_set_push_constant(list,constants,constants.size())
 for k in range(count):
  rd.compute_list_bind_uniform_set(list,sets[parity],0)
  rd.compute_list_dispatch(list,groups,groups,1)
  parity=1-parity
  if k+1<count:rd.compute_list_add_barrier(list)
 rd.compute_list_end();rd.submit();rd.sync()
 field=rd.buffer_get_data(buffers[parity]).to_float32_array()
func upload_field(a:PackedFloat32Array):
 if not ready_gpu:return
 var data:PackedByteArray=a.to_byte_array()
 parity=0
 if rd.buffer_update(buffers[0],0,data.size(),data)!=OK:
  fail_demo("buffer update");return
 field=a
 steps_taken=0;elapsed_clock=0.0;cost_mean=0.0
 pending_touch=Vector2(-1,-1);touches=0;marker_time=0.0;touch_cooldown=0.0
 measure_field();update_spatial_preview();update_material_feed()
 if not material_feed:queue_redraw()
func clear_surface():
 if not ready_gpu:return
 var a=PackedFloat32Array();a.resize(2*N*N);a.fill(0.0)
 upload_field(a)
func new_ripple():
 if not ready_gpu:return
 var a=PackedFloat32Array();a.resize(2*N*N);a.fill(0.0)
 var centers:Array[Vector2]=[Vector2(15.5,15.5),Vector2(9.5,20.5),Vector2(21.5,10.5)]
 var center:Vector2=centers[ripple_index%centers.size()]
 ripple_index+=1
 var total:float=0.0
 for y in range(N):
  for x in range(N):
   var i:int=at_xy(x,y)
   var r:Vector2=Vector2(x,y)-center
   a[i]=exp(-r.length_squared()/12.0)
   total+=a[i]
 var average:float=total/float(N*N)
 for i in range(N*N):a[2*i]-=average
 upload_field(a)
func measure_field():
 if field.size()!=2*N*N:
  fail_demo("readback size");return
 var sum:float=0.0;var peak:float=0.0
 for i in range(N*N):
  var h:float=field[2*i];var v:float=field[2*i+1]
  if not is_finite(h) or not is_finite(v):
   fail_demo("nonfinite state");return
  sum+=h;peak=maxf(peak,absf(h))
 mean_height=sum/float(N*N);max_height=peak
 if absf(mean_height)>.001:
  fail_demo("mean-height drift");return
 message="GPU mode PASS | 32 x 32 | steps %d | touches %d | mean h %.7f | peak %.3f"%[steps_taken,touches,mean_height,max_height]
func _gui_input(event:InputEvent):
 if not ready_gpu:return
 if event is InputEventScreenTouch:
  if event.pressed:pending_touch=event.position
  accept_event()
 elif event is InputEventScreenDrag:
  pending_touch=event.position;accept_event()
 elif event is InputEventMouseButton:
  if event.button_index==MOUSE_BUTTON_LEFT and event.pressed:pending_touch=event.position
  accept_event()
 elif event is InputEventMouseMotion:
  if event.button_mask & MOUSE_BUTTON_MASK_LEFT:pending_touch=event.position
  accept_event()
func apply_touch()->bool:
 if pending_touch.x<0.0 or pending_touch.y<0.0 or touch_cooldown>0.0:return true
 var point:Vector2=pending_touch
 pending_touch=Vector2(-1,-1)
 var closest:Vector2i=Vector2i.ZERO
 if spatial_preview:
  closest=spatial_touch_cell(point)
  if closest.x<0:return true
 else:
  var scale:float=minf(size.x/(2.0*N+4.0),size.y/(N*.9+12.0))
  if scale<=0.0:return true
  var distance:float=INF
  for y in range(N):
   for x in range(N):
    var d:float=point.distance_squared_to(projected(x,y,scale))
    if d<distance:distance=d;closest=Vector2i(x,y)
  if distance>scale*scale*6.25:return true
 field=add_graphics_impulse(field,closest)
 var data:PackedByteArray=field.to_byte_array()
 if rd.buffer_update(buffers[parity],0,data.size(),data)!=OK:
  fail_demo("touch upload");return false
 touches+=1;last_touch=closest;marker_time=.25;touch_cooldown=.083
 return true
func _process(dt:float):
 if not ready_gpu:return
 frame_mean=dt if frame_mean==0.0 else lerpf(frame_mean,dt,.08)
 touch_cooldown=maxf(0.0,touch_cooldown-dt);marker_time=maxf(0.0,marker_time-dt)
 elapsed_clock+=dt
 # Preserve 60 numerical updates/sec at either display mode, cap catch-up.
 if elapsed_clock<1.0/60.0:return
 var count:int=clampi(int(elapsed_clock*60.0),1,2)
 elapsed_clock=fmod(elapsed_clock,1.0/60.0)
 var start:int=Time.get_ticks_usec()
 if not apply_touch() or not decorative_impulse():return
 dispatch_steps(count)
 var ms:float=float(Time.get_ticks_usec()-start)/1000.0
 cost_mean=ms if cost_mean==0.0 else lerpf(cost_mean,ms,.12)
 steps_taken+=count
 measure_field()
 # Only the inset drawing is throttled; the wave update clock is unchanged.
 preview_draw_clock+=dt
 if material_feed:
  update_material_feed()
 elif spatial_preview:
  update_spatial_preview()
 elif not compact_preview or preview_draw_clock>=1.0/30.0:
  preview_draw_clock=0.0;queue_redraw()
func projected(x:int,y:int,s:float)->Vector2:
 var h:float=field[at_xy(x,y)]
 return Vector2(size.x*.5+(x-y)*s,size.y*.45+(x+y-(N-1))*s*.38-h*s*4.5)
func _draw():
 if spatial_preview or material_feed:return
 var font:Font=ThemeDB.fallback_font
 if compact_preview:
  var status:String="GPU graphics PASS | steps %d"%steps_taken if ready_gpu else message
  draw_string(font,Vector2(4,12),status,HORIZONTAL_ALIGNMENT_LEFT,size.x-8,11,Color("#e1e8ea"))
 else:
  draw_string(font,Vector2(10,18),message,HORIZONTAL_ALIGNMENT_LEFT,-1,15,Color("#e1e8ea"))
 if not ready_gpu or field.size()!=2*N*N:return
 var s:float=minf(size.x/(2.0*N+4.0),size.y/(N*.9+12.0))
 var started:int=Time.get_ticks_usec()
 var low:Color=Color("#183b55");var high:Color=Color("#8ed9e6")
 var light:Vector3=Vector3(-.5,.8,-.3).normalized()
 for y in range(N):
  for x in range(N):projected_grid[x+N*y]=projected(x,y,s)
 # Preserve original quad order and flat shading, submit one indexed batch.
 var q:int=0
 for y in range(N-1):
  for x in range(N-1):
   var h:float=field[at_xy(x,y)]
   var gx:float=field[at_xy(x+1,y)]-h
   var gy:float=field[at_xy(x,y+1)]-h
   var normal:Vector3=Vector3(-gx*4.5,1.0,-gy*4.5).normalized()
   var lit:float=clampf(.45+.55*normal.dot(light)+h*.16,0.0,1.0)
   var color:Color=low.lerp(high,lit)
   var v:int=q*4;var i:int=x+N*y
   draw_points[v]=projected_grid[i];draw_points[v+1]=projected_grid[i+1]
   draw_points[v+2]=projected_grid[i+N+1];draw_points[v+3]=projected_grid[i+N]
   for k in range(4):draw_colors[v+k]=color
   q+=1
 RenderingServer.canvas_item_add_triangle_array(get_canvas_item(),draw_indices,draw_points,draw_colors)
 var cost:float=float(Time.get_ticks_usec()-started)/1000.0
 draw_mean=cost if draw_mean==0.0 else lerpf(draw_mean,cost,.12)
 if marker_time>0.0:
  var point:Vector2=projected(last_touch.x,last_touch.y,s)
  draw_arc(point,maxf(5.0,s*1.5),0.0,TAU,32,Color(0.8,0.95,1.0,marker_time*4.0),1.5,true)
 var fps:float=1.0/maxf(frame_mean,.001)
 var info:String="GPU %.2f ms | draw prep %.2f ms | display %.1f FPS | cap %d"%[cost_mean,draw_mean,fps,Engine.max_fps]
 if compact_preview:
  draw_string(font,Vector2(4,size.y-26),"%.1f FPS | cap %d | touches %d"%[fps,Engine.max_fps,touches],HORIZONTAL_ALIGNMENT_LEFT,size.x-8,11,Color("#e1e8ea"))
  draw_string(font,Vector2(4,size.y-14),"Compute %.2f | draw %.2f ms"%[cost_mean,draw_mean],HORIZONTAL_ALIGNMENT_LEFT,size.x-8,11,Color("#e1e8ea"))
  draw_string(font,Vector2(4,size.y-2),"Independent graphics preview",HORIZONTAL_ALIGNMENT_LEFT,size.x-8,10,Color("#a7b6be"))
 else:
  draw_string(font,Vector2(10,size.y-22),info,HORIZONTAL_ALIGNMENT_LEFT,-1,15,Color("#e1e8ea"))
  draw_string(font,Vector2(10,size.y-4),"Tap or drag | interactive graphics wave preview | mode error %.8f"%startup_error,HORIZONTAL_ALIGNMENT_LEFT,-1,12,Color("#a7b6be"))
func _exit_tree():
 if rd==null:return
 for rid in sets:
  if rid.is_valid():rd.free_rid(rid)
 for rid in buffers:
  if rid.is_valid():rd.free_rid(rid)
 if pipeline.is_valid():rd.free_rid(pipeline)
 if shader.is_valid():rd.free_rid(shader)
 rd.free();rd=null
