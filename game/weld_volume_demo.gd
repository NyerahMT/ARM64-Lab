extends Control
# Generic graphics volume preview: prescribed, reversible dimensionless shear.
# Conservative donor-cell transport of a curved volume; NOT dynamic CFD.
const Probe=preload("res://weld_gpu_probe.gd")
const N:int=32
const W:int=256
const H:int=192
const HD_W:int=384
const HD_H:int=288
const SOURCE:String="""#version 450
layout(local_size_x=4,local_size_y=4,local_size_z=4) in;
layout(set=0,binding=0,std430) readonly buffer InField { float u[]; };
layout(set=0,binding=1,std430) writeonly buffer OutField { float v[]; };
layout(push_constant,std430) uniform Params { uint n; uint direction; uint method; uint pad1; } p;
uint at(ivec3 a) {
 int n=int(p.n);ivec3 w=(a+ivec3(n))%n;
 return uint(w.x+n*(w.y+n*w.z));
}
float limited_slope(ivec3 a){
 float f=u[at(a)];
 float l=f-u[at(a-ivec3(1,0,0))];
 float r=u[at(a+ivec3(1,0,0))]-f;
 if(l*r<=0.0)return 0.0;
 return sign(l)*min(min(2.0*abs(l),2.0*abs(r)),0.5*abs(l+r));
}
float graphics_flux(ivec3 a,float speed){
 ivec3 b=a+ivec3(1,0,0);
 if(speed>=0.0)return speed*(u[at(a)]+0.5*(1.0-speed)*limited_slope(a));
 return speed*(u[at(b)]-0.5*(1.0+speed)*limited_slope(b));
}
void main(){
 ivec3 a=ivec3(gl_GlobalInvocationID.xyz);
 if(any(greaterThanEqual(a,ivec3(int(p.n)))))return;
 float speed=0.25*sin(6.28318530718*(float(a.y)+0.5)/float(p.n));
 if(p.direction==1u)speed=-speed;
 uint i=at(a);
 float f=u[i];
 if(p.method==0u){
  v[i]=f+max(speed,0.0)*(u[at(a-ivec3(1,0,0))]-f)
        +max(-speed,0.0)*(u[at(a+ivec3(1,0,0))]-f);
 }else{
  v[i]=f+graphics_flux(a-ivec3(1,0,0),speed)-graphics_flux(a,speed);
 }
}
"""
const VIEW_SOURCE:String="""#version 450
layout(local_size_x=8,local_size_y=8,local_size_z=1) in;
layout(set=0,binding=0,std430) readonly buffer InField { float u[]; };
layout(set=0,binding=1,std430) writeonly buffer Pixels { uint pixels[]; };
layout(push_constant,std430) uniform Params { uint n; uint w; uint h; uint view_index; } p;
float cell(ivec3 a){
 int n=int(p.n);
 if(any(lessThan(a,ivec3(0)))||any(greaterThanEqual(a,ivec3(n))))return 0.0;
 return u[uint(a.x+n*(a.y+n*a.z))];
}
float sample_field(vec3 x){
 ivec3 b=ivec3(floor(x));vec3 f=fract(x);
 float a0=mix(cell(b),cell(b+ivec3(1,0,0)),f.x);
 float a1=mix(cell(b+ivec3(0,1,0)),cell(b+ivec3(1,1,0)),f.x);
 float a2=mix(cell(b+ivec3(0,0,1)),cell(b+ivec3(1,0,1)),f.x);
 float a3=mix(cell(b+ivec3(0,1,1)),cell(b+ivec3(1,1,1)),f.x);
 return mix(mix(a0,a1,f.y),mix(a2,a3,f.y),f.z);
}
void main(){
 uvec2 px=gl_GlobalInvocationID.xy;
 if(px.x>=p.w||px.y>=p.h)return;
 vec2 uv=(vec2(px)+0.5)/vec2(p.w,p.h);
 float n=float(p.n);
 float angle=float(p.view_index)*1.57079632679;
 vec3 dir=normalize(vec3(-0.82*cos(angle)-1.25*sin(angle),-0.55,0.82*sin(angle)-1.25*cos(angle)));
 vec3 right=normalize(cross(dir,vec3(0,1,0)));
 vec3 up=normalize(cross(right,dir));
 vec2 s=(uv-0.5)*vec2(float(p.w)/float(p.h),-1.0)*n*1.18;
 vec3 origin=vec3((n-1.0)*0.5)-dir*n*1.5+right*s.x+up*s.y;
 vec3 lo=(vec3(-0.5)-origin)/dir;
 vec3 hi=(vec3(n-0.5)-origin)/dir;
 vec3 mn=min(lo,hi),mx=max(lo,hi);
 float begin=max(0.0,max(mn.x,max(mn.y,mn.z)));
 float end=min(mx.x,min(mx.y,mx.z));
 vec3 color=mix(vec3(0.035,0.065,0.09),vec3(0.095,0.14,0.18),max(0.0,1.0-length(uv-0.5)*1.45));
 float previous=0.0;
 for(float t=begin;t<=end;t+=0.5){
  vec3 x=origin+t*dir;
  float f=sample_field(x);
  if(f>=0.5){
   float refine=clamp((0.5-previous)/max(f-previous,0.00001),0.0,1.0);
   x-=dir*0.5*(1.0-refine);
   vec3 grad=vec3(sample_field(x+vec3(0.5,0,0))-sample_field(x-vec3(0.5,0,0)),
                  sample_field(x+vec3(0,0.5,0))-sample_field(x-vec3(0,0.5,0)),
                  sample_field(x+vec3(0,0,0.5))-sample_field(x-vec3(0,0,0.5)));
   vec3 normal=-grad/max(length(grad),0.00001);
   vec3 light=normalize(vec3(-0.65,0.85,0.7));
   float diffuse=max(dot(normal,light),0.0);
   float fresnel=pow(1.0-clamp(dot(normal,-dir),0.0,1.0),3.0);
   float spec=pow(max(dot(normal,normalize(light-dir)),0.0),48.0);
   float band=pow(max(dot(normal,normalize(vec3(0.7,0.5,-0.4))),0.0),7.0);
   color=vec3(0.035,0.18,0.29)+diffuse*vec3(0.10,0.43,0.54)
        +fresnel*vec3(0.12,0.24,0.30)+spec*vec3(0.95,0.99,1.0)+band*vec3(0.08,0.18,0.25);
   break;
  }
  previous=f;
 }
 pixels[px.x+p.w*px.y]=packUnorm4x8(vec4(clamp(color,0.0,1.0),1.0));
}
"""
var rd:RenderingDevice
var shaders:Array[RID]=[]
var pipelines:Array[RID]=[]
var buffers:Array[RID]=[]
var move_sets:Array[RID]=[]
var view_sets:Array[RID]=[]
var image_buffer:RID
var texture:ImageTexture
var active_gpu:bool=false
var paused_demo:bool=false
var parity:int=0
var reversed:bool=false
var sharp_transport:bool=true
var clock:float=0.0
var frame_mean:float=0.0
var compute_mean:float=0.0
var step_count:int=0
var initial_volume:float=0.0
var volume_error:float=0.0
var fraction_error:float=0.0
var message:String="Initializing volume lab..."
var high_detail:bool=false
var view_index:int=0
var initial_solid:int=0
var solid_cells:int=0
var initial_sharpness:float=0.0
var sharpness:float=0.0
static func field_index(x:int,y:int,z:int,n:int)->int:
 return posmod(x,n)+n*(posmod(y,n)+n*posmod(z,n))
static func initial_shape(n:int)->PackedFloat32Array:
 var a=PackedFloat32Array();a.resize(n*n*n)
 var center:Vector3=Vector3.ONE*(float(n-1)*.5)
 for z in range(n):
  for y in range(n):
   for x in range(n):
    a[field_index(x,y,z,n)]=clampf(float(n)*.25+.5-(Vector3(x,y,z)-center).length(),0.0,1.0)
 return a
static func volume_stats(a:PackedFloat32Array)->Vector3:
 var total:float=0.0;var low:float=INF;var high:float=-INF
 for f in a:
  if not is_finite(f):return Vector3(NAN,NAN,NAN)
  total+=f;low=minf(low,f);high=maxf(high,f)
 return Vector3(total,low,high)
static func shape_stats(a:PackedFloat32Array)->Vector2:
 var mass:float=0.0;var squared:float=0.0;var solid:int=0
 for f in a:
  mass+=f;squared+=f*f
  if f>=.5:solid+=1
 return Vector2(squared/maxf(mass,1e-12),float(solid))
static func cpu_slope(a:PackedFloat32Array,n:int,x:int,y:int,z:int)->float:
 var f:float=a[field_index(x,y,z,n)]
 var left:float=f-a[field_index(x-1,y,z,n)]
 var right:float=a[field_index(x+1,y,z,n)]-f
 if left*right<=0.0:return 0.0
 return signf(left)*minf(minf(2.0*absf(left),2.0*absf(right)),.5*absf(left+right))
static func cpu_flux_step(a:PackedFloat32Array,n:int,reverse:bool,limited:bool=false)->PackedFloat32Array:
 # Independent oracle: each periodic shared face contributes opposite signs.
 var delta=PackedFloat64Array();delta.resize(a.size());delta.fill(0.0)
 for z in range(n):
  for y in range(n):
   var speed:float=.25*sin(TAU*(float(y)+.5)/n)*(-1.0 if reverse else 1.0)
   for x in range(n):
    var i:int=field_index(x,y,z,n)
    var j:int=field_index(x+1,y,z,n)
    var flux:float=speed*(a[i] if speed>=0.0 else a[j])
    if limited:
     if speed>=0.0:flux+=speed*.5*(1.0-speed)*cpu_slope(a,n,x,y,z)
     else:flux-=speed*.5*(1.0+speed)*cpu_slope(a,n,x+1,y,z)
    delta[i]-=flux;delta[j]+=flux
 var b=PackedFloat32Array();b.resize(a.size())
 for i in range(a.size()):b[i]=a[i]+delta[i]
 return b
static func max_error(a:PackedFloat32Array,b:PackedFloat32Array)->float:
 if a.size()!=b.size():return INF
 var err:float=0.0
 for i in range(a.size()):
  if not is_finite(a[i]):return INF
  err=maxf(err,absf(a[i]-b[i]))
 return err
static func validate_cpu()->bool:
 var n:int=8
 var a:PackedFloat32Array=initial_shape(n)
 var mass:float=volume_stats(a).x
 var original:Vector2=shape_stats(a)
 for k in range(32):a=cpu_flux_step(a,n,k>=16)
 var s:Vector3=volume_stats(a)
 if not is_finite(s.x) or absf(s.x-mass)/mass>1e-6 or s.y<0.0 or s.z>1.000001:return false
 var after:Vector2=shape_stats(a)
 if after.x>=original.x or after.x<0.0 or after.y<0.0:return false
 var seed_field:PackedFloat32Array=initial_shape(n)
 var return_error:float=max_error(a,seed_field)
 if not is_finite(return_error) or return_error<.01:return false
 var improved:PackedFloat32Array=seed_field.duplicate()
 for k in range(32):improved=cpu_flux_step(improved,n,k>=16,true)
 var bounds:Vector3=volume_stats(improved)
 if not is_finite(bounds.x) or absf(bounds.x-mass)/mass>1e-6 or bounds.y<-.000001 or bounds.z>1.000001:return false
 var base_l1:float=0.0;var new_l1:float=0.0
 for i in range(a.size()):
  base_l1+=absf(a[i]-seed_field[i]);new_l1+=absf(improved[i]-seed_field[i])
 if new_l1>=base_l1*.8:return false
 print("VOLUME LAB CPU PASS conservative bounded curved volume transport; shape diagnostics agree; limited L1 improvement ",base_l1/new_l1)
 return true
func fail_lab(reason:String):
 message="VOLUME LAB FAIL: "+reason
 active_gpu=false;set_process(false);queue_redraw()
 print(message)
func setup_shader(source_code:String)->bool:
 var source=RDShaderSource.new();source.source_compute=source_code
 var spirv:RDShaderSPIRV=rd.shader_compile_spirv_from_source(source)
 if spirv==null:
  fail_lab("shader compiler unavailable");return false
 if not spirv.compile_error_compute.is_empty():
  fail_lab(spirv.compile_error_compute);return false
 var shader:RID=rd.shader_create_from_spirv(spirv)
 if not shader.is_valid():
  fail_lab("shader creation");return false
 shaders.append(shader)
 var pipeline:RID=rd.compute_pipeline_create(shader)
 if not pipeline.is_valid():
  fail_lab("pipeline creation");return false
 pipelines.append(pipeline)
 return true
func make_set(shader:RID,a:RID,b:RID)->RID:
 var uniforms:Array[RDUniform]=[Probe.uniform(rd,0,a),Probe.uniform(rd,1,b)]
 return rd.uniform_set_create(uniforms,shader,0)
func _ready():
 mouse_filter=Control.MOUSE_FILTER_IGNORE
 set_process(false)
 if RenderingServer.get_rendering_device()==null:
  fail_lab("no RenderingDevice");return
 rd=RenderingServer.create_local_rendering_device()
 if rd==null:
  fail_lab("no local rendering device");return
 if not setup_shader(SOURCE) or not setup_shader(VIEW_SOURCE):return
 var initial:PackedFloat32Array=initial_shape(N)
 var data:PackedByteArray=initial.to_byte_array()
 for k in range(2):
  var rid:RID=rd.storage_buffer_create(data.size(),data)
  if not rid.is_valid():
   fail_lab("field allocation");return
  buffers.append(rid)
 image_buffer=rd.storage_buffer_create(HD_W*HD_H*4)
 if not image_buffer.is_valid():
  fail_lab("pixel allocation");return
 for k in range(2):
  var a:RID=make_set(shaders[0],buffers[k],buffers[1-k])
  if not a.is_valid():
   fail_lab("transport uniform set");return
  move_sets.append(a)
  var b:RID=make_set(shaders[1],buffers[k],image_buffer)
  if not b.is_valid():
   fail_lab("view uniform set");return
  view_sets.append(b)
 fraction_error=0.0
 for limited in [false,true]:
  sharp_transport=limited
  parity=0
  if rd.buffer_update(buffers[0],0,data.size(),data)!=OK:
   fail_lab("startup field upload");return
  advance_volume(1)
  var output:PackedFloat32Array=rd.buffer_get_data(buffers[parity]).to_float32_array()
  var error:float=max_error(output,cpu_flux_step(initial,N,false,limited))
  if not is_finite(error) or error>.00001:
   fail_lab("startup CPU comparison %.8f"%error);return
  fraction_error=maxf(fraction_error,error)
 print("VOLUME LAB GPU PASS both graphics transport modes; CPU agreement error=",fraction_error)
 sharp_transport=true
 active_gpu=true
 reset_volume()
 set_process(active_gpu)
func advance_volume(count:int):
 var constants:PackedByteArray=PackedInt32Array([N,int(reversed),int(sharp_transport),0]).to_byte_array()
 var list:int=rd.compute_list_begin()
 rd.compute_list_bind_compute_pipeline(list,pipelines[0])
 rd.compute_list_set_push_constant(list,constants,constants.size())
 for k in range(count):
  rd.compute_list_bind_uniform_set(list,move_sets[parity],0)
  rd.compute_list_dispatch(list,N>>2,N>>2,N>>2)
  parity=1-parity
  if k+1<count:rd.compute_list_add_barrier(list)
 rd.compute_list_end();rd.submit();rd.sync()
func render_volume():
 var w:int=HD_W if high_detail else W
 var h:int=HD_H if high_detail else H
 var constants:PackedByteArray=PackedInt32Array([N,w,h,view_index]).to_byte_array()
 var list:int=rd.compute_list_begin()
 rd.compute_list_bind_compute_pipeline(list,pipelines[1])
 rd.compute_list_set_push_constant(list,constants,constants.size())
 rd.compute_list_bind_uniform_set(list,view_sets[parity],0)
 rd.compute_list_dispatch(list,w>>3,h>>3,1)
 rd.compute_list_end();rd.submit();rd.sync()
 var pixels:PackedByteArray=rd.buffer_get_data(image_buffer,0,w*h*4)
 if pixels.size()!=w*h*4:
  fail_lab("pixel readback size");return
 var img:Image=Image.create_from_data(w,h,false,Image.FORMAT_RGBA8,pixels)
 if texture==null or texture.get_width()!=w:texture=ImageTexture.create_from_image(img)
 else:texture.update(img)
func reset_volume():
 if not active_gpu:return
 var a:PackedFloat32Array=initial_shape(N)
 var data:PackedByteArray=a.to_byte_array()
 parity=0;reversed=false;step_count=0;clock=0.0;paused_demo=false
 initial_volume=volume_stats(a).x;volume_error=0.0
 var shape:Vector2=shape_stats(a)
 initial_sharpness=shape.x;sharpness=shape.x;initial_solid=int(shape.y);solid_cells=initial_solid
 compute_mean=0.0
 if rd.buffer_update(buffers[0],0,data.size(),data)!=OK:
  fail_lab("reset upload");return
 message="GPU transport PASS | %s | forward"%method_name()
 render_volume();queue_redraw()
func toggle_detail():
 if not active_gpu:return
 high_detail=not high_detail
 compute_mean=0.0
 render_volume();queue_redraw()
func rotate_view():
 if not active_gpu:return
 view_index=(view_index+1)%4
 render_volume();queue_redraw()
func method_name()->String:
 return "LIMITED" if sharp_transport else "DONOR"
func toggle_transport():
 if not active_gpu:return
 sharp_transport=not sharp_transport
 reset_volume()
func round_trip_test():
 if not active_gpu:return
 reset_volume()
 if not active_gpu:return
 paused_demo=true
 var original:PackedFloat32Array=initial_shape(N)
 var start:int=Time.get_ticks_usec()
 advance_volume(60)
 reversed=true
 advance_volume(60)
 reversed=false
 step_count=120
 measure_volume()
 if not active_gpu:return
 var a:PackedFloat32Array=rd.buffer_get_data(buffers[parity]).to_float32_array()
 var l1:float=0.0
 for i in range(a.size()):l1+=absf(a[i]-original[i])
 var error:float=l1/maxf(initial_volume,1.0)
 var maximum:float=max_error(a,original)
 var duration:float=float(Time.get_ticks_usec()-start)/1000.0
 message="ROUND TRIP %s | shape L1 %.4f | max %.4f | %.2f ms"%[method_name(),error,maximum,duration]
 print("VOLUME ROUND TRIP ",message," scalar volume err=",volume_error)
 render_volume();queue_redraw()
func reverse_motion():
 if not active_gpu:return
 reversed=not reversed
func toggle_pause():
 if active_gpu:paused_demo=not paused_demo
func measure_volume():
 var a:PackedFloat32Array=rd.buffer_get_data(buffers[parity]).to_float32_array()
 if a.size()!=N*N*N:
  fail_lab("field readback size");return
 var s:Vector3=volume_stats(a)
 volume_error=absf(s.x-initial_volume)/maxf(initial_volume,1.0)
 if not is_finite(s.x) or volume_error>.0001 or s.y<-.000001 or s.z>1.000001:
  fail_lab("volume or fraction bounds");return
 var shape:Vector2=shape_stats(a)
 sharpness=shape.x;solid_cells=int(shape.y)
func _process(dt:float):
 if not active_gpu:return
 frame_mean=dt if frame_mean==0.0 else lerpf(frame_mean,dt,.08)
 if paused_demo:
  queue_redraw();return
 clock+=dt
 if clock<1.0/20.0:return
 clock=fmod(clock,1.0/20.0)
 var start:int=Time.get_ticks_usec()
 advance_volume(1);step_count+=1
 render_volume()
 if step_count%10==0:measure_volume()
 var ms:float=float(Time.get_ticks_usec()-start)/1000.0
 compute_mean=ms if compute_mean==0.0 else lerpf(compute_mean,ms,.12)
 if active_gpu:message="GPU transport PASS | %s | step %d | %s"%[method_name(),step_count,"reverse" if reversed else "forward"]
 queue_redraw()
func _draw():
 var font:Font=ThemeDB.fallback_font
 draw_string(font,Vector2(10,18),message,HORIZONTAL_ALIGNMENT_LEFT,-1,15,Color("#e1e8ea"))
 if texture!=null:
  var dimensions:Vector2=texture.get_size()
  var factor:float=maxf(0.0,minf(size.x/dimensions.x,(size.y-96.0)/dimensions.y))
  var image_size:Vector2=dimensions*factor
  draw_texture_rect(texture,Rect2(Vector2((size.x-image_size.x)*.5,25),image_size),false)
 if not active_gpu:return
 var info:String="32³ | %s view | GPU + transfer %.2f ms | %.1f FPS | volume err %.8f"%["384x288" if high_detail else "256x192",compute_mean,1.0/maxf(frame_mean,.001),volume_error]
 draw_string(font,Vector2(10,size.y-42),info,HORIZONTAL_ALIGNMENT_LEFT,-1,14,Color("#e1e8ea"))
 var shape_info:String="Cells >= 0.5: %d / %d | sharpness %.3f / %.3f (1 = fully filled cells)"%[solid_cells,initial_solid,sharpness,initial_sharpness]
 draw_string(font,Vector2(10,size.y-22),shape_info,HORIZONTAL_ALIGNMENT_LEFT,-1,14,Color("#e1e8ea"))
 draw_string(font,Vector2(10,size.y-4),"Prescribed 3D transport - not a coupled fluid solver | CPU err %.8f"%fraction_error,HORIZONTAL_ALIGNMENT_LEFT,-1,12,Color("#a7b6be"))
func _exit_tree():
 if rd==null:return
 for rid in move_sets+view_sets:
  if rid.is_valid():rd.free_rid(rid)
 for rid in buffers:
  if rid.is_valid():rd.free_rid(rid)
 if image_buffer.is_valid():rd.free_rid(image_buffer)
 for rid in pipelines:
  if rid.is_valid():rd.free_rid(rid)
 for rid in shaders:
  if rid.is_valid():rd.free_rid(rid)
 rd.free();rd=null
