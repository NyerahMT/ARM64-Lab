extends RefCounted
# Production enthalpy kernel. Same units, geometry, heat input and
# finite-volume face conductance as the CPU particle reference.
# Persistent ping-pong buffers; one readback per submitted batch.
const SOURCE:String="""#version 450
layout(local_size_x=64) in;
layout(set=0,binding=0,std430) readonly buffer InField { vec4 u[]; };
layout(set=0,binding=1,std430) writeonly buffer OutField { vec4 v[]; };
layout(set=0,binding=2,std430) readonly buffer SourceField { float source[]; };
layout(set=0,binding=3,std430) readonly buffer JointField { vec2 joint[]; };
layout(push_constant,std430) uniform Params {
 int nx; int ny; int nz; int n;
 float dt; float dx; float cv; float power;
 float cap; float hs; float hl; float k;
 int reset_history; int pad0; int pad1; int pad2;
} p;
float temperature(float h){
 if(h<p.hs)return 20.0+h/p.cap;
 if(h<p.hl)return 1370.0+80.0*(h-p.hs)/(p.hl-p.hs);
 return 1450.0+(h-p.hl)/p.cap;
}
// AISI 304 nominal temperature-dependent conductivity (W/mm K).
// Harmonic averaging gives identical and opposite face energy exchange.
float conductivity(float t){
 float tk=t+273.15;
 return .001*mix(10.865+.014*tk,5.5357+.0131*tk,clamp((t-1370.)/80.,0.,1.));
}
int at(ivec3 q){
 if(any(lessThan(q,ivec3(0)))||any(greaterThanEqual(q,ivec3(p.nx,p.ny,p.nz))))return -1;
 return q.x+p.nx*(q.y+p.ny*q.z);
}
const ivec3 dirs[6]=ivec3[6](ivec3(1,0,0),ivec3(-1,0,0),ivec3(0,1,0),ivec3(0,-1,0),ivec3(0,0,1),ivec3(0,0,-1));
void main(){
 int i=int(gl_GlobalInvocationID.x);if(i>=p.n)return;
 vec4 c=u[i];
 if(c.x<=0.0){v[i]=vec4(0.0);return;}
 ivec3 q=ivec3(i%p.nx,(i/p.nx)%p.ny,i/(p.nx*p.ny));
 float t=temperature(c.y/c.x);float delta=0.0;float exposed=0.;
 float ki=conductivity(t);float fill=clamp(c.x/p.cv,0.,1.);
 for(int a=0;a<6;a++){
  int j=at(q+dirs[a]);
  if(j<0){exposed+=pow(fill,2./3.);continue;}
  vec4 other=u[j];
  if(other.x<=0.0){exposed+=pow(fill,2./3.);continue;}
  float tj=temperature(other.y/other.x),kj=conductivity(tj);
  float contact=pow(min(1.,min(c.x,other.x)/p.cv),2./3.);
  // Partially occupied cells have an approximate area proportional
  // to volume^(2/3). Limit the symmetric explicit face coefficient
  // for tiny cut cells to avoid overshooting the equilibrium temperature.
  float bulk=2.*ki*kj/(ki+kj)*p.dx*contact;
  // Dry backing contact is a series thermal resistance, not a
  // monolithic metal connection. Prior melting of both sides is a
  // provisional bond-history proxy until explicit interfaces exist.
  float mismatch=abs(joint[i].x-joint[j].x);
  float bonded=max(min(joint[i].y,joint[j].y),min(clamp((t-1370.)/80.,0.,1.),clamp((tj-1370.)/80.,0.,1.)));
  float resistance=mismatch*(1.-bonded)/(.003*p.dx*p.dx*contact);
  float conductance=min(1./(1./max(bulk,1e-12)+resistance),.12*min(c.x,other.x)*p.cap/p.dt);
  delta+=conductance*(tj-t)*p.dt;
  exposed+=max(0.,pow(fill,2./3.)-pow(clamp(other.x/p.cv,0.,1.),2./3.));
 }
 float tk=t+273.15;float tk2=tk*tk;float ambient=293.15;float amb2=ambient*ambient;
 float loss=(0.35*5.670374419e-8*(tk2*tk2-amb2*amb2)+15.0*(t-20.0))*p.dx*p.dx*1e-6*exposed*p.dt;
 loss=clamp(loss,0.0,max(0.0,c.y+delta));
 float energy=max(0.0,c.y+delta-loss+p.power*p.dt*source[i]);
 v[i]=vec4(c.x,energy,(p.reset_history!=0?0.0:c.z)+loss,max(p.reset_history!=0?c.y/c.x:c.w,energy/c.x));
}
"""
var rd:RenderingDevice
var shader:RID
var pipeline:RID
var buffers:Array[RID]=[]
var sets:Array[RID]=[]
var source_buffer:RID
var joint_buffer:RID
var ready:bool=false
var error:String=""
var cells:int=0
var last_ms:float=0.0
var dispatches:int=0
var owner_thread:int=0

func uniform(binding:int,buffer:RID)->RDUniform:
 var u:=RDUniform.new()
 u.uniform_type=RenderingDevice.UNIFORM_TYPE_STORAGE_BUFFER
 u.binding=binding;u.add_id(buffer)
 return u

func initialize(n:int)->bool:
 if ready:return cells==n
 cells=n
 owner_thread=OS.get_thread_caller_id()
 if RenderingServer.get_rendering_device()==null:
  error="RenderingDevice unavailable";return false
 rd=RenderingServer.create_local_rendering_device()
 if rd==null:
  error="Local GPU compute unavailable";return false
 var src:=RDShaderSource.new();src.source_compute=SOURCE
 var spirv:RDShaderSPIRV=rd.shader_compile_spirv_from_source(src)
 if spirv==null:
  error="Shader compiler unavailable";close();return false
 if not spirv.compile_error_compute.is_empty():
  error=spirv.compile_error_compute;close();return false
 shader=rd.shader_create_from_spirv(spirv)
 if not shader.is_valid():
  error="Shader creation failed";close();return false
 pipeline=rd.compute_pipeline_create(shader)
 if not pipeline.is_valid():
  error="Pipeline creation failed";close();return false
 var zeros:=PackedByteArray();zeros.resize(n*16)
 var source_zeros:=PackedByteArray();source_zeros.resize(n*4)
 for i in range(2):buffers.append(rd.storage_buffer_create(n*16,zeros))
 source_buffer=rd.storage_buffer_create(n*4,source_zeros)
 var joint_zeros:=PackedByteArray();joint_zeros.resize(n*8)
 joint_buffer=rd.storage_buffer_create(n*8,joint_zeros)
 if not buffers[0].is_valid() or not buffers[1].is_valid() or not source_buffer.is_valid() or not joint_buffer.is_valid():
  error="Thermal buffer allocation failed";close();return false
 for i in range(2):
  var bindings:Array[RDUniform]=[uniform(0,buffers[i]),uniform(1,buffers[1-i]),uniform(2,source_buffer),uniform(3,joint_buffer)]
  sets.append(rd.uniform_set_create(bindings,shader,0))
 if not sets[0].is_valid() or not sets[1].is_valid():
  error="Thermal uniform binding failed";close();return false
 ready=true;return true

func solve(input:PackedFloat32Array,source:PackedFloat32Array,nx:int,ny:int,nz:int,dt:float,dx:float,cv:float,power:float,cap:float,hs:float,hl:float,k:float,steps:int,joint:PackedFloat32Array=PackedFloat32Array())->PackedFloat32Array:
 error=""
 if OS.get_thread_caller_id()!=owner_thread:
  error="GPU thread ownership mismatch";return PackedFloat32Array()
 if not ready or input.size()!=cells*4 or source.size()!=cells or steps<1:
  error="GPU input size or device readiness";return PackedFloat32Array()
 var started:int=Time.get_ticks_usec()
 var data:PackedByteArray=input.to_byte_array()
 var weights:PackedByteArray=source.to_byte_array()
 var upload_error:int=rd.buffer_update(buffers[0],0,data.size(),data)
 if upload_error!=OK:
  error="GPU state upload: %s (%d)"%[error_string(upload_error),upload_error];return PackedFloat32Array()
 upload_error=rd.buffer_update(source_buffer,0,weights.size(),weights)
 if upload_error!=OK:
  error="GPU source upload: %s (%d)"%[error_string(upload_error),upload_error];return PackedFloat32Array()
 if not joint.is_empty():
  if joint.size()!=cells*2:error="GPU joint input size";return PackedFloat32Array()
  var joint_bytes:PackedByteArray=joint.to_byte_array()
  upload_error=rd.buffer_update(joint_buffer,0,joint_bytes.size(),joint_bytes)
  if upload_error!=OK:error="GPU joint upload failed";return PackedFloat32Array()
 var constants:PackedByteArray=PackedInt32Array([nx,ny,nz,cells]).to_byte_array()
 constants.append_array(PackedFloat32Array([dt,dx,cv,power,cap,hs,hl,k]).to_byte_array())
 var list:int=rd.compute_list_begin()
 if list<0:
  error="GPU compute list creation failed";return PackedFloat32Array()
 rd.compute_list_bind_compute_pipeline(list,pipeline)
 constants.append_array(PackedInt32Array([0,0,0,0]).to_byte_array())
 for i in range(steps):
  constants.encode_s32(48,1 if i==0 else 0)
  rd.compute_list_set_push_constant(list,constants,constants.size())
  rd.compute_list_bind_uniform_set(list,sets[i%2],0)
  rd.compute_list_dispatch(list,ceili(float(cells)/64.0),1,1)
  if i+1<steps:rd.compute_list_add_barrier(list)
 rd.compute_list_end();rd.submit();rd.sync()
 var bytes:PackedByteArray=rd.buffer_get_data(buffers[steps%2],0,cells*16)
 if bytes.size()!=cells*16:
  error="GPU readback %d/%d bytes on %s"%[bytes.size(),cells*16,RenderingServer.get_current_rendering_driver_name()]
  return PackedFloat32Array()
 var out:PackedFloat32Array=bytes.to_float32_array()
 last_ms=(Time.get_ticks_usec()-started)*.001
 dispatches+=steps
 return out

func close():
 ready=false
 if rd==null:return
 for rid in sets:
  if rid.is_valid():rd.free_rid(rid)
 for rid in buffers:
  if rid.is_valid():rd.free_rid(rid)
 if source_buffer.is_valid():rd.free_rid(source_buffer)
 if joint_buffer.is_valid():rd.free_rid(joint_buffer)
 if pipeline.is_valid():rd.free_rid(pipeline)
 if shader.is_valid():rd.free_rid(shader)
 sets.clear();buffers.clear();rd.free();rd=null

# Explicit owner-managed lifetime: close() before releasing the reference.
