extends Node
# Dimensionless periodic game-fluid sandbox: velocity and passive dye share
# a state. No alloy, heat source, phase change, deposition or process prediction.
const Probe=preload("res://weld_gpu_probe.gd")
const N:int=16
const JACOBI:int=48
const SOURCE:String="""#version 450
layout(local_size_x=8,local_size_y=8) in;
layout(set=0,binding=0,std430) readonly buffer InState { vec4 a[]; };
layout(set=0,binding=1,std430) writeonly buffer OutState { vec4 b[]; };
layout(push_constant,std430) uniform Params { int mode; int stir; int tick; int flags; } p;
const int N=16;
int idx(ivec2 x){ivec2 q=(x+ivec2(N))%N;return q.x+N*q.y;}
vec4 read_at(ivec2 x){return a[idx(x)];}
vec4 sample_at(vec2 x){
 ivec2 k=ivec2(floor(x));vec2 f=fract(x);
 return mix(mix(read_at(k),read_at(k+ivec2(1,0)),f.x),mix(read_at(k+ivec2(0,1)),read_at(k+ivec2(1,1)),f.x),f.y);
}
void main(){
 ivec2 q=ivec2(gl_GlobalInvocationID.xy);int i=idx(q);
 vec4 c=a[i],l=read_at(q-ivec2(1,0)),r=read_at(q+ivec2(1,0)),d=read_at(q-ivec2(0,1)),u=read_at(q+ivec2(0,1));
 if(p.mode==0){
  vec2 v=sample_at(vec2(q)-c.xy).xy*.985;
  float dye=c.z;
  if(p.stir!=0){
   vec2 center=vec2(7.5)+vec2(3.0*sin(float(p.tick)*.07),3.0*cos(float(p.tick)*.07));
   if((p.flags & 1)!=0) center.x=7.5;
   vec2 delta=vec2(q)-center;
   float g=exp(-dot(delta,delta)*.10);
   v+=vec2(-delta.y,delta.x)*g*.025;
   dye=max(dye,g*.7);
  }
  if((p.flags & 2)!=0){
   vec2 delta=vec2(q)-vec2(7.5,9.0);
   dye=max(dye,exp(-dot(delta,delta)*.20)*.95);
  }
  b[i]=vec4(clamp(v,vec2(-.6),vec2(.6)),dye,0.0);
 }else if(p.mode==1){
  float div=c.x-l.x+c.y-d.y;
  b[i]=vec4(c.xyz,mix(c.w,(l.w+r.w+d.w+u.w-div)*.25,.8));
 }else if(p.mode==2){
  b[i]=vec4(c.x-(r.w-c.w),c.y-(u.w-c.w),c.z,0.0);
 }else{
  b[i]=vec4(c.xy,clamp(sample_at(vec2(q)-c.xy).z*.995,0.0,1.0),0.0);
 }
}
"""
var rd:RenderingDevice
var shader:RID
var pipeline:RID
var buffers:Array[RID]=[]
var sets:Array[RID]=[]
var parity:int=0
var field=PackedFloat32Array()
var texture:ImageTexture
var ready_gpu:bool=false
var message:String="Game fluid unavailable"
var ticks:int=0
var cost_ms:float=0.0
var startup_error:float=INF
var divergence:float=0.0
static func index(x:int,y:int)->int:
 return 4*(posmod(x,N)+N*posmod(y,N))
static func fixture()->PackedFloat32Array:
 var a=PackedFloat32Array();a.resize(N*N*4);a.fill(0.0)
 for y in range(N):
  for x in range(N):
   var i:int=index(x,y)
   a[i]=.10*sin(TAU*float(y)/N)+.08*sin(TAU*float(x)/N)
   a[i+1]=.06*cos(TAU*float(y)/N)
   a[i+2]=.5+.25*cos(TAU*float(x)/N)
 return a
static func zero_field()->PackedFloat32Array:
 var a=PackedFloat32Array();a.resize(N*N*4);a.fill(0.0);return a
static func value(a:PackedFloat32Array,x:int,y:int)->Vector4:
 var i:int=index(x,y)
 return Vector4(a[i],a[i+1],a[i+2],a[i+3])
static func interp(a:PackedFloat32Array,x:float,y:float)->Vector4:
 var i:int=floori(x);var j:int=floori(y)
 var fx:float=x-i;var fy:float=y-j
 return value(a,i,j).lerp(value(a,i+1,j),fx).lerp(value(a,i,j+1).lerp(value(a,i+1,j+1),fx),fy)
static func cpu_pass(a:PackedFloat32Array,mode:int)->PackedFloat32Array:
 var b=zero_field()
 for y in range(N):
  for x in range(N):
   var i:int=index(x,y);var c:Vector4=value(a,x,y)
   var l:Vector4=value(a,x-1,y);var r:Vector4=value(a,x+1,y)
   var d:Vector4=value(a,x,y-1);var u:Vector4=value(a,x,y+1)
   var v:Vector4
   if mode==0:
    var q:Vector4=interp(a,x-c.x,y-c.y)
    v=Vector4(clampf(q.x*.985,-.6,.6),clampf(q.y*.985,-.6,.6),c.z,0)
   elif mode==1:
    var div:float=c.x-l.x+c.y-d.y
    v=Vector4(c.x,c.y,c.z,lerpf(c.w,(l.w+r.w+d.w+u.w-div)*.25,.8))
   elif mode==2:v=Vector4(c.x-r.w+c.w,c.y-u.w+c.w,c.z,0)
   else:v=Vector4(c.x,c.y,clampf(interp(a,x-c.x,y-c.y).z*.995,0,1),0)
   b[i]=v.x;b[i+1]=v.y;b[i+2]=v.z;b[i+3]=v.w
 return b
static func cpu_step(a:PackedFloat32Array)->PackedFloat32Array:
 var b:PackedFloat32Array=cpu_pass(a,0)
 for k in range(JACOBI):b=cpu_pass(b,1)
 b=cpu_pass(b,2);return cpu_pass(b,3)
static func div_max(a:PackedFloat32Array)->float:
 var maximum:float=0.0
 for y in range(N):
  for x in range(N):
   var c:Vector4=value(a,x,y)
   maximum=maxf(maximum,absf(c.x-value(a,x-1,y).x+c.y-value(a,x,y-1).y))
 return maximum
static func valid(a:PackedFloat32Array)->bool:
 if a.size()!=N*N*4:return false
 for k in range(a.size()):
  if not is_finite(a[k]):return false
  if k%4==2 and (a[k]<0.0 or a[k]>1.0):return false
 return true
static func validate_cpu()->bool:
 var a:PackedFloat32Array=fixture()
 var b:PackedFloat32Array=cpu_step(a)
 if not valid(b) or div_max(b)>=div_max(a)*.35:return false
 if b==a or cpu_step(zero_field())!=zero_field():return false
 print("GAME FLUID CPU PASS | divergence ",div_max(a)," -> ",div_max(b))
 return true
func _ready():
 set_process(false)
 if RenderingServer.get_rendering_device()==null:return
 rd=RenderingServer.create_local_rendering_device()
 if rd==null:return
 var src=RDShaderSource.new();src.source_compute=SOURCE
 var spirv:RDShaderSPIRV=rd.shader_compile_spirv_from_source(src)
 if spirv==null or not spirv.compile_error_compute.is_empty():
  message="Game fluid shader failed";return
 shader=rd.shader_create_from_spirv(spirv)
 if not shader.is_valid():return
 pipeline=rd.compute_pipeline_create(shader)
 if not pipeline.is_valid():return
 var data:PackedByteArray=fixture().to_byte_array()
 for k in range(2):
  var buffer:RID=rd.storage_buffer_create(data.size(),data)
  if not buffer.is_valid():return
  buffers.append(buffer)
 for k in range(2):
  var uniforms:Array[RDUniform]=[Probe.uniform(rd,0,buffers[k]),Probe.uniform(rd,1,buffers[1-k])]
  var binding:RID=rd.uniform_set_create(uniforms,shader,0)
  if not binding.is_valid():return
  sets.append(binding)
 dispatch(false)
 var expected:PackedFloat32Array=cpu_step(fixture())
 if not valid(field):return
 startup_error=0.0
 for k in range(field.size()):startup_error=maxf(startup_error,absf(field[k]-expected[k]))
 if startup_error>.0001:
  message="Game fluid CPU/GPU comparison failed";return
 ready_gpu=true
 reset_state()
 print("GAME FLUID GPU PASS | fixture max error ",startup_error)
func dispatch(stir:bool,flags:int=0):
 var list:int=rd.compute_list_begin()
 rd.compute_list_bind_compute_pipeline(list,pipeline)
 for k in range(JACOBI+3):
  var mode:int=0 if k==0 else (1 if k<=JACOBI else (2 if k==JACOBI+1 else 3))
  var constants:PackedByteArray=PackedInt32Array([mode,1 if stir else 0,ticks,flags]).to_byte_array()
  rd.compute_list_set_push_constant(list,constants,constants.size())
  rd.compute_list_bind_uniform_set(list,sets[parity],0)
  rd.compute_list_dispatch(list,N/8,N/8,1)
  parity=1-parity
  if k<JACOBI+2:rd.compute_list_add_barrier(list)
 rd.compute_list_end();rd.submit();rd.sync()
 field=rd.buffer_get_data(buffers[parity]).to_float32_array()
func reset_state():
 if not ready_gpu:return
 field=zero_field();parity=0;ticks=0;divergence=0.0
 if rd.buffer_update(buffers[0],0,field.size()*4,field.to_byte_array())!=OK:
  ready_gpu=false;return
 publish_texture()
func publish_texture():
 var dye=PackedFloat32Array();dye.resize(N*N)
 for i in range(dye.size()):dye[i]=field[i*4+2]
 var img:Image=Image.create_from_data(N,N,false,Image.FORMAT_RF,dye.to_byte_array())
 if texture==null:texture=ImageTexture.create_from_image(img)
 else:texture.update(img)
func advance(stir:bool,flags:int=0):
 if not ready_gpu:return
 var begin:int=Time.get_ticks_usec()
 dispatch(stir,flags)
 if not valid(field):ready_gpu=false;message="Game fluid invalid field";return
 ticks+=1
 divergence=div_max(field)
 publish_texture()
 var ms:float=(Time.get_ticks_usec()-begin)*.001
 cost_ms=ms if cost_ms==0.0 else lerpf(cost_ms,ms,.15)
func _exit_tree():
 if rd==null:return
 for rid in sets:
  if rid.is_valid():rd.free_rid(rid)
 for rid in buffers:
  if rid.is_valid():rd.free_rid(rid)
 if pipeline.is_valid():rd.free_rid(pipeline)
 if shader.is_valid():rd.free_rid(shader)
 rd.free()
