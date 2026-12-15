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
static func validate_cpu()->bool:
 var a:PackedFloat32Array=analytic_mode_initial()
 for k in range(CHECK_STEPS):a=cpu_step(a)
 var err:float=mode_error(a,CHECK_STEPS)
 if not is_finite(err) or err>.00001:return false
 print("RIPPLE CPU PASS discrete periodic wave mode error=",err)
 return true
func _ready():
 mouse_filter=Control.MOUSE_FILTER_IGNORE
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
 measure_field();queue_redraw()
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
 message="GPU mode PASS | 32 x 32 | steps %d | mean h %.7f | peak %.3f"%[steps_taken,mean_height,max_height]
func _process(dt:float):
 if not ready_gpu:return
 frame_mean=dt if frame_mean==0.0 else lerpf(frame_mean,dt,.08)
 elapsed_clock+=dt
 # Two dimensionless updates per 30 Hz visual refresh. Bounded workload.
 if elapsed_clock<1.0/30.0:return
 elapsed_clock=fmod(elapsed_clock,1.0/30.0)
 var start:int=Time.get_ticks_usec()
 dispatch_steps(2)
 var ms:float=float(Time.get_ticks_usec()-start)/1000.0
 cost_mean=ms if cost_mean==0.0 else lerpf(cost_mean,ms,.12)
 steps_taken+=2
 measure_field()
 queue_redraw()
func projected(x:int,y:int,s:float)->Vector2:
 var h:float=field[at_xy(x,y)]
 return Vector2(size.x*.5+(x-y)*s,size.y*.45+(x+y-(N-1))*s*.38-h*s*4.5)
func _draw():
 var font:Font=ThemeDB.fallback_font
 draw_string(font,Vector2(10,18),message,HORIZONTAL_ALIGNMENT_LEFT,-1,15,Color("#e1e8ea"))
 if not ready_gpu or field.size()!=2*N*N:return
 var s:float=minf(size.x/(2.0*N+4.0),size.y/(N*.9+12.0))
 var low:Color=Color("#183b55");var high:Color=Color("#8ed9e6")
 # Back-to-front surface quads, shaded from the local height gradient.
 for y in range(N-1):
  for x in range(N-1):
   var h:float=field[at_xy(x,y)]
   var gx:float=field[at_xy(x+1,y)]-h
   var gy:float=field[at_xy(x,y+1)]-h
   var normal:Vector3=Vector3(-gx*4.5,1.0,-gy*4.5).normalized()
   var lit:float=clampf(.45+.55*normal.dot(Vector3(-.5,.8,-.3).normalized())+h*.16,0.0,1.0)
   var color:Color=low.lerp(high,lit)
   var points=PackedVector2Array([projected(x,y,s),projected(x+1,y,s),projected(x+1,y+1,s),projected(x,y+1,s)])
   draw_colored_polygon(points,color)
 var fps:float=1.0/maxf(frame_mean,.001)
 var info:String="GPU + readback %.2f ms | display %.1f FPS | mode error %.8f"%[cost_mean,fps,startup_error]
 draw_string(font,Vector2(10,size.y-22),info,HORIZONTAL_ALIGNMENT_LEFT,-1,15,Color("#e1e8ea"))
 draw_string(font,Vector2(10,size.y-4),"Dimensionless graphics wave preview - not coupled CFD",HORIZONTAL_ALIGNMENT_LEFT,-1,12,Color("#a7b6be"))
func _exit_tree():
 if rd==null:return
 for rid in sets:
  if rid.is_valid():rd.free_rid(rid)
 for rid in buffers:
  if rid.is_valid():rd.free_rid(rid)
 if pipeline.is_valid():rd.free_rid(pipeline)
 if shader.is_valid():rd.free_rid(shader)
 rd.free();rd=null
