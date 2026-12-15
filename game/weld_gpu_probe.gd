extends RefCounted
# Independent GPU capability probe; dimensionless diffusion, NOT a weld solver.
# Original implementation of the standard explicit 7-point diffusion stencil.
# No third-party source imported. No native CPU JIT.
const Phase=preload("res://weld_phase_reference.gd")
const STEPS:int=16
const ALPHA:float=.125
const SOURCE:String="""#version 450
layout(local_size_x=4,local_size_y=4,local_size_z=4) in;
layout(set=0,binding=0,std430) readonly buffer InField { float u[]; };
layout(set=0,binding=1,std430) writeonly buffer OutField { float v[]; };
layout(push_constant,std430) uniform Params { uint n; uint phase_mode; uint pad1; uint pad2; } p;
uint at(uvec3 a) { return a.x+p.n*(a.y+p.n*a.z); }
// Dimensionless isothermal enthalpy closure, no material calibration.
float theta(float h) { return p.phase_mode==0u?h:(h<1.0?h:(h<=2.0?1.0:h-1.0)); }
void main() {
 uvec3 a=gl_GlobalInvocationID.xyz;
 if(p.phase_mode==2u) {
  if(a.y!=0u || a.z!=0u || a.x>=p.n) return;
  uint x=a.x;
  float t=theta(u[x]);
  float l=x==0u?4.0-t:theta(u[x-1u]);
  float r=x+1u==p.n?t:theta(u[x+1u]);
  v[x]=u[x]+0.125*(l+r-2.0*t);
  return;
 }
 if(any(greaterThanEqual(a,uvec3(p.n)))) return;
 uint i=at(a); float t=theta(u[i]); uint last=p.n-1u;
 float lap=theta(u[at(uvec3(a.x>0u?a.x-1u:0u,a.y,a.z))])
 +theta(u[at(uvec3(min(a.x+1u,last),a.y,a.z))])
 +theta(u[at(uvec3(a.x,a.y>0u?a.y-1u:0u,a.z))])
 +theta(u[at(uvec3(a.x,min(a.y+1u,last),a.z))])
 +theta(u[at(uvec3(a.x,a.y,a.z>0u?a.z-1u:0u))])
 +theta(u[at(uvec3(a.x,a.y,min(a.z+1u,last)))])-6.0*t;
 v[i]=u[i]+0.125*lap;
}
"""
static func initial(n:int)->PackedFloat32Array:
 var u=PackedFloat32Array();u.resize(n*n*n);u.fill(0.0)
 var c:int=n >> 1
 u[c+n*(c+n*c)]=1.0
 return u
static func cpu_reference(n:int,steps:int)->PackedFloat32Array:
 var u:PackedFloat32Array=initial(n)
 var v=PackedFloat32Array();v.resize(u.size())
 for k in range(steps):
  for z in range(n):
   for y in range(n):
    for x in range(n):
     var i:int=x+n*(y+n*z)
     var t:float=u[i]
     var lap:float=u[maxi(0,x-1)+n*(y+n*z)]+u[mini(n-1,x+1)+n*(y+n*z)]+u[x+n*(maxi(0,y-1)+n*z)]+u[x+n*(mini(n-1,y+1)+n*z)]+u[x+n*(y+n*maxi(0,z-1))]+u[x+n*(y+n*mini(n-1,z+1))]-6.0*t
     v[i]=t+ALPHA*lap
  var swap:PackedFloat32Array=u;u=v;v=swap
 return u
static func summarize(field:PackedFloat32Array)->Vector3:
 var total:float=0.0;var low:float=INF;var high:float=-INF
 for v in field:
  if not is_finite(v):return Vector3(NAN,NAN,NAN)
  total+=v;low=minf(low,v);high=maxf(high,v)
 return Vector3(total,low,high)
static func validate_cpu()->bool:
 var a:PackedFloat32Array=cpu_reference(8,4)
 var stats:Vector3=summarize(a)
 if absf(stats.x-1.0)>1e-6 or stats.y<0.0 or stats.z>=1.0:return false
 print("GPU PROBE CPU PASS conservative dimensionless reference")
 return true
static func uniform(rd:RenderingDevice,binding:int,buffer:RID)->RDUniform:
 var u=RDUniform.new()
 u.uniform_type=RenderingDevice.UNIFORM_TYPE_STORAGE_BUFFER
 u.binding=binding;u.add_id(buffer)
 return u
static func run_grid(rd:RenderingDevice,shader:RID,pipeline:RID,n:int,phase_mode:bool=false,steps:int=STEPS)->Dictionary:
 var seed:PackedFloat32Array=Phase.phase_fixture_initial(n) if phase_mode else initial(n)
 var data:PackedByteArray=seed.to_byte_array()
 var a:RID=rd.storage_buffer_create(data.size(),data)
 var b:RID=rd.storage_buffer_create(data.size(),data)
 if not a.is_valid() or not b.is_valid():
  if a.is_valid():rd.free_rid(a)
  if b.is_valid():rd.free_rid(b)
  return {"ok":false,"text":"buffer allocation failed"}
 var ua:Array[RDUniform]=[uniform(rd,0,a),uniform(rd,1,b)]
 var ub:Array[RDUniform]=[uniform(rd,0,b),uniform(rd,1,a)]
 var sa:RID=rd.uniform_set_create(ua,shader,0)
 var sb:RID=rd.uniform_set_create(ub,shader,0)
 if not sa.is_valid() or not sb.is_valid():
  if sa.is_valid():rd.free_rid(sa)
  if sb.is_valid():rd.free_rid(sb)
  rd.free_rid(a);rd.free_rid(b)
  return {"ok":false,"text":"uniform set failed"}
 var constants:PackedByteArray=PackedInt32Array([n,int(phase_mode),0,0]).to_byte_array()
 var groups:int=ceili(float(n)/4.0)
 var begin:int=Time.get_ticks_usec()
 var list:int=rd.compute_list_begin()
 rd.compute_list_bind_compute_pipeline(list,pipeline)
 rd.compute_list_set_push_constant(list,constants,constants.size())
 for k in range(steps):
  rd.compute_list_bind_uniform_set(list,sa if k%2==0 else sb,0)
  rd.compute_list_dispatch(list,groups,groups,groups)
  if k+1<steps:rd.compute_list_add_barrier(list)
 rd.compute_list_end();rd.submit();rd.sync()
 var elapsed:float=float(Time.get_ticks_usec()-begin)/1000.0
 var output:PackedFloat32Array=rd.buffer_get_data(a if steps%2==0 else b).to_float32_array()
 rd.free_rid(sa);rd.free_rid(sb);rd.free_rid(a);rd.free_rid(b)
 if output.size()!=seed.size():return {"ok":false,"text":"readback size mismatch"}
 var stats:Vector3=summarize(output)
 if phase_mode:return Phase.assess(n,steps,output,elapsed)
 var err:float=0.0
 if n==16:
  var expected:PackedFloat32Array=cpu_reference(n,STEPS)
  for i in range(output.size()):err=maxf(err,absf(expected[i]-output[i]))
 var ok:bool=is_finite(stats.x) and absf(stats.x-1.0)<.0001 and stats.y>=-1e-7 and stats.z<1.0 and err<.00001
 var result:String="%d³ / %d steps: %.2f ms, mass error %.8f, CPU error %.8f"%[n,STEPS,elapsed,absf(stats.x-1.0),err] if n==16 else "%d³ / %d steps: %.2f ms, mass error %.8f"%[n,STEPS,elapsed,absf(stats.x-1.0)]
 print("GPU PROBE ", "PASS " if ok else "FAIL ",result)
 return {"ok":ok,"text":result}
static func run(phase_mode:bool=false)->String:
 if RenderingServer.get_rendering_device()==null:return "GPU PROBE UNAVAILABLE: renderer has no RenderingDevice"
 var rd:RenderingDevice=RenderingServer.create_local_rendering_device()
 if rd==null:return "GPU PROBE UNAVAILABLE: local compute device unsupported"
 var src=RDShaderSource.new();src.source_compute=SOURCE
 var spirv:RDShaderSPIRV=rd.shader_compile_spirv_from_source(src)
 if spirv==null:
  rd.free();return "GPU PROBE FAIL: shader compiler unavailable"
 if not spirv.compile_error_compute.is_empty():
  var error:String=spirv.compile_error_compute
  rd.free();return "GPU PROBE FAIL: "+error
 var shader:RID=rd.shader_create_from_spirv(spirv)
 if not shader.is_valid():
  rd.free();return "GPU PROBE FAIL: shader creation"
 var pipeline:RID=rd.compute_pipeline_create(shader)
 if not pipeline.is_valid():
  rd.free_rid(shader);rd.free();return "GPU PROBE FAIL: pipeline creation"
 var lines=PackedStringArray()
 var ok:bool=true
 if phase_mode:
  var first:Dictionary=run_grid(rd,shader,pipeline,16,true,1)
  lines.append(str(first["text"]));ok=bool(first["ok"])
 if ok:
  for n in [16,32,64]:
   var result:Dictionary=run_grid(rd,shader,pipeline,n,phase_mode)
   lines.append(str(result["text"]))
   if not bool(result["ok"]):ok=false;break
 rd.free_rid(pipeline);rd.free_rid(shader);rd.free()
 var prefix:String="GPU PHASE" if phase_mode else "GPU PROBE"
 var summary:String=prefix+(" COMPLETE" if ok else " FAIL")+"\n"+"\n".join(lines)
 print(summary)
 return summary
