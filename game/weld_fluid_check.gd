extends RefCounted
# Independent dimensionless periodic 2D incompressible-flow component tests.
# Chorin projection (1968), compatible staggered face gradient/divergence.
# No free surface, advection, physical alloy data, or weld prediction.
const Probe=preload("res://weld_gpu_probe.gd")
const ALPHA:float=.125
const ITERATIONS:int=256
const DIFF_STEPS:int=16
const SOURCE:String="""#version 450
layout(local_size_x=8,local_size_y=8,local_size_z=1) in;
layout(set=0,binding=0,std430) readonly buffer InField { vec4 u[]; };
layout(set=0,binding=1,std430) writeonly buffer OutField { vec4 v[]; };
layout(push_constant,std430) uniform Params { uint n; uint mode; uint pad0; uint pad1; } p;
uint idx(uint x,uint y) { return x+p.n*y; }
void main(){
 uvec2 a=gl_GlobalInvocationID.xy;
 if(any(greaterThanEqual(a,uvec2(p.n)))) return;
 uint x=a.x,y=a.y,n=p.n;
 uint i=idx(x,y);
 vec4 c=u[i],l=u[idx((x+n-1u)%n,y)],r=u[idx((x+1u)%n,y)];
 vec4 d=u[idx(x,(y+n-1u)%n)],t=u[idx(x,(y+1u)%n)];
 // xy: face velocities; z: pressure potential; w: divergence.
 if(p.mode==0u) v[i]=vec4(c.xy+0.125*(l.xy+r.xy+d.xy+t.xy-4.0*c.xy),0,0);
 else if(p.mode==1u) v[i]=vec4(c.xy,0,c.x-l.x+c.y-d.y);
 else if(p.mode==2u) v[i]=vec4(c.xy,mix(c.z,(l.z+r.z+d.z+t.z-c.w)*0.25,0.8),c.w);
 else v[i]=vec4(c.x-(r.z-c.z),c.y-(t.z-c.z),c.z,c.w);
}
"""
static func potential_at(x:int,y:int,n:int)->float:
 return cos(TAU*4.0*float(x)/n)*cos(TAU*4.0*float(y)/n)
static func shear_at(y:int,n:int)->float:
 return sin(TAU*float(y)/n)
static func fixture_field(n:int,projection:bool)->PackedFloat32Array:
 var a=PackedFloat32Array();a.resize(n*n*4);a.fill(0.0)
 for y in range(n):
  for x in range(n):
   var i:int=(x+y*n)*4
   a[i]=shear_at(y,n)
   if projection:
    var p:float=potential_at(x,y,n)
    a[i]+=potential_at(x+1,y,n)-p
    a[i+1]=potential_at(x,y+1,n)-p
 return a
static func divergence_max(a:PackedFloat32Array,n:int)->float:
 var worst:float=0.0
 for y in range(n):
  for x in range(n):
   var i:int=(x+y*n)*4
   var l:int=(posmod(x-1,n)+y*n)*4
   var d:int=(x+posmod(y-1,n)*n)*4
   worst=maxf(worst,absf(a[i]-a[l]+a[i+1]-a[d+1]))
 return worst
static func velocity_error(a:PackedFloat32Array,n:int,amplitude:float)->float:
 if a.size()!=4*n*n:return INF
 var worst:float=0.0
 for y in range(n):
  for x in range(n):
   var i:int=(x+y*n)*4
   if not is_finite(a[i]) or not is_finite(a[i+1]):return INF
   worst=maxf(worst,maxf(absf(a[i]-amplitude*shear_at(y,n)),absf(a[i+1])))
 return worst
static func discrete_decay(n:int)->float:
 return pow(1.0-4.0*ALPHA*pow(sin(PI/n),2.0),DIFF_STEPS)
static func validate_cpu()->bool:
 # Independent manufactured projection: subtract known gradient exactly.
 # Also verify the finite-difference viscous shear eigenmode in real time.
 for n in [16,32,64]:
  var a:PackedFloat32Array=fixture_field(n,true)
  var before:float=divergence_max(a,n)
  for y in range(n):
   for x in range(n):
    var i:int=(x+y*n)*4
    var p:float=potential_at(x,y,n)
    a[i]-=potential_at(x+1,y,n)-p
    a[i+1]-=potential_at(x,y+1,n)-p
  if before<.01 or divergence_max(a,n)>1e-6 or velocity_error(a,n,1.0)>1e-6:return false
  var values=PackedFloat64Array();values.resize(n)
  var next_values=PackedFloat64Array();next_values.resize(n)
  for y in range(n):values[y]=shear_at(y,n)
  for k in range(DIFF_STEPS):
   for y in range(n):next_values[y]=values[y]+ALPHA*(values[posmod(y-1,n)]+values[(y+1)%n]-2.0*values[y])
   var swap:PackedFloat64Array=values;values=next_values;next_values=swap
  for y in range(n):
   if absf(values[y]-discrete_decay(n)*shear_at(y,n))>1e-10:return false
 print("FLUID CPU PASS manufactured projection and discrete viscous decay")
 return true
static func dispatch_batch(rd:RenderingDevice,pipeline:RID,sets:Array[RID],n:int,mode:int,count:int,parity:int)->int:
 var constants:PackedByteArray=PackedInt32Array([n,mode,0,0]).to_byte_array()
 var groups:int=ceili(float(n)/8.0)
 var list:int=rd.compute_list_begin()
 rd.compute_list_bind_compute_pipeline(list,pipeline)
 rd.compute_list_set_push_constant(list,constants,constants.size())
 for k in range(count):
  rd.compute_list_bind_uniform_set(list,sets[(parity+k)%2],0)
  rd.compute_list_dispatch(list,groups,groups,1)
  if k+1<count:rd.compute_list_add_barrier(list)
 rd.compute_list_end();rd.submit();rd.sync()
 return (parity+count)%2
static func gpu_case(rd:RenderingDevice,shader:RID,pipeline:RID,n:int,projection:bool)->Dictionary:
 var initial_field:PackedFloat32Array=fixture_field(n,projection)
 var data:PackedByteArray=initial_field.to_byte_array()
 var a:RID=rd.storage_buffer_create(data.size(),data)
 var b:RID=rd.storage_buffer_create(data.size(),data)
 if not a.is_valid() or not b.is_valid():
  if a.is_valid():rd.free_rid(a)
  if b.is_valid():rd.free_rid(b)
  return {"ok":false,"text":"buffer allocation failed"}
 var ua:Array[RDUniform]=[Probe.uniform(rd,0,a),Probe.uniform(rd,1,b)]
 var ub:Array[RDUniform]=[Probe.uniform(rd,0,b),Probe.uniform(rd,1,a)]
 var sa:RID=rd.uniform_set_create(ua,shader,0)
 var sb:RID=rd.uniform_set_create(ub,shader,0)
 if not sa.is_valid() or not sb.is_valid():
  if sa.is_valid():rd.free_rid(sa)
  if sb.is_valid():rd.free_rid(sb)
  rd.free_rid(a);rd.free_rid(b)
  return {"ok":false,"text":"uniform creation failed"}
 var sets:Array[RID]=[sa,sb]
 var parity:int=0
 var start:int=Time.get_ticks_usec()
 if projection:
  parity=dispatch_batch(rd,pipeline,sets,n,1,1,parity)
  for base in range(0,ITERATIONS,64):
   parity=dispatch_batch(rd,pipeline,sets,n,2,mini(64,ITERATIONS-base),parity)
  parity=dispatch_batch(rd,pipeline,sets,n,3,1,parity)
 else:parity=dispatch_batch(rd,pipeline,sets,n,0,DIFF_STEPS,parity)
 var ms:float=float(Time.get_ticks_usec()-start)/1000.0
 var result_field:PackedFloat32Array=rd.buffer_get_data(a if parity==0 else b).to_float32_array()
 rd.free_rid(sa);rd.free_rid(sb);rd.free_rid(a);rd.free_rid(b)
 if result_field.size()!=initial_field.size():return {"ok":false,"text":"readback mismatch"}
 var err:float=velocity_error(result_field,n,1.0 if projection else discrete_decay(n))
 var residual:float=divergence_max(result_field,n)
 var ok:bool=is_finite(err) and err<.0001 and residual<.0001
 var line:String="%d² %s | %.2f ms | vel err %.7f | div %.7f"%[n,"projection" if projection else "viscosity",ms,err,residual]
 print("FLUID GPU ", "PASS " if ok else "FAIL ",line)
 return {"ok":ok,"text":line}
static func run()->String:
 if RenderingServer.get_rendering_device()==null:return "FLUID UNAVAILABLE: no RenderingDevice"
 var rd:RenderingDevice=RenderingServer.create_local_rendering_device()
 if rd==null:return "FLUID UNAVAILABLE: no local device"
 var src=RDShaderSource.new();src.source_compute=SOURCE
 var spirv:RDShaderSPIRV=rd.shader_compile_spirv_from_source(src)
 if spirv==null:
  rd.free();return "FLUID FAIL: compiler unavailable"
 if not spirv.compile_error_compute.is_empty():
  var reason:String=spirv.compile_error_compute
  rd.free();return "FLUID FAIL: "+reason
 var shader:RID=rd.shader_create_from_spirv(spirv)
 if not shader.is_valid():
  rd.free();return "FLUID FAIL: shader creation"
 var pipeline:RID=rd.compute_pipeline_create(shader)
 if not pipeline.is_valid():
  rd.free_rid(shader);rd.free();return "FLUID FAIL: pipeline creation"
 var lines=PackedStringArray()
 var ok:bool=true
 for n in [16,32,64]:
  for projection in [false,true]:
   var result:Dictionary=gpu_case(rd,shader,pipeline,n,projection)
   lines.append(str(result["text"]))
   ok=ok and bool(result["ok"])
 rd.free_rid(pipeline);rd.free_rid(shader);rd.free()
 var report:String=("FLUID COMPLETE" if ok else "FLUID FAIL")+"\n"+"\n".join(lines)
 print(report)
 return report
