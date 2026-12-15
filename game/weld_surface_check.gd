extends RefCounted
# Generic graphics volume-fraction transport test, not a dynamic weld model.
# Axis-aligned planar interfaces, prescribed uniform translation, periodic box.
# Hirt & Nichols (1981) VOF concept; original restricted test implementation.
const Probe=preload("res://weld_gpu_probe.gd")
const SOURCE:String="""#version 450
layout(local_size_x=4,local_size_y=4,local_size_z=4) in;
layout(set=0,binding=0,std430) readonly buffer InField { float u[]; };
layout(set=0,binding=1,std430) writeonly buffer OutField { float v[]; };
layout(push_constant,std430) uniform Params { uint n; uint axis; uint method; uint pad; } p;
uint at(ivec3 a) {
 int n=int(p.n);ivec3 w=(a+ivec3(n))%n;
 return uint(w.x+n*(w.y+n*w.z));
}
float outgoing(ivec3 a,ivec3 e) {
 float f=u[at(a)];
 if(p.method==0u)return 0.25*f;
 // Restricted geometric flux for a planar interface normal to motion.
 // Determine which side of a partially filled cell contains liquid.
 return u[at(a+e)]>u[at(a-e)]?min(0.25,f):max(0.0,f-0.75);
}
void main(){
 ivec3 a=ivec3(gl_GlobalInvocationID.xyz);
 if(any(greaterThanEqual(a,ivec3(int(p.n)))))return;
 ivec3 e=p.axis==0u?ivec3(1,0,0):(p.axis==1u?ivec3(0,1,0):ivec3(0,0,1));
 uint i=at(a);
 v[i]=u[i]+outgoing(a-e,e)-outgoing(a,e);
}
"""
static func exact_line(n:int,wrapped:bool,shift:float)->PackedFloat32Array:
 var result=PackedFloat32Array();result.resize(n);result.fill(0.0)
 var start:float=float(n)*(.75 if wrapped else .125)+.25+shift
 var finish:float=start+float(n)*.375+.5
 for x in range(n):
  for k in range(-2,3):
   result[x]+=maxf(0.0,minf(float(x+1),finish+k*n)-maxf(float(x),start+k*n))
 return result
static func fixture_field(n:int,axis:int,wrapped:bool,shift:float=0.0)->PackedFloat32Array:
 var line:PackedFloat32Array=exact_line(n,wrapped,shift)
 var result=PackedFloat32Array();result.resize(n*n*n);result.fill(0.0)
 for z in range(n):
  for y in range(n):
   for x in range(n):
    var coords:Vector3i=Vector3i(x,y,z)
    var a:int=coords[axis];var b:int=coords[(axis+1)%3];var c:int=coords[(axis+2)%3]
    if b>=(n>>2) and b<((3*n)>>2) and c>=(n>>2) and c<(n>>1):
     result[x+n*(y+n*z)]=line[a]
 return result
static func cpu_line(n:int,wrapped:bool,geometric:bool)->PackedFloat32Array:
 var a:PackedFloat32Array=exact_line(n,wrapped,0.0)
 var flux=PackedFloat32Array();flux.resize(n)
 var b=PackedFloat32Array();b.resize(n)
 for k in range(n):
  for x in range(n):
   if geometric:
    flux[x]=minf(.25,a[x]) if a[(x+1)%n]>a[posmod(x-1,n)] else maxf(0.0,a[x]-.75)
   else:flux[x]=.25*a[x]
  for x in range(n):b[x]=a[x]+flux[posmod(x-1,n)]-flux[x]
  var swap:PackedFloat32Array=a;a=b;b=swap
 return a
static func measure(a:PackedFloat32Array,expected:PackedFloat32Array)->Dictionary:
 if a.size()!=expected.size():return {"ok":false,"error":INF,"volume":INF,"mixed":-1}
 var error:float=0.0;var total:float=0.0;var target:float=0.0;var mixed:int=0
 var bounded:bool=true
 for i in range(a.size()):
  var v:float=a[i]
  if not is_finite(v):return {"ok":false,"error":INF,"volume":INF,"mixed":-1}
  if v<-.000001 or v>1.000001:bounded=false
  total+=v;target+=expected[i];error=maxf(error,absf(v-expected[i]))
  if v>.00001 and v<.99999:mixed+=1
 var volume:float=absf(total-target)/maxf(target,1.0)
 return {"ok":bounded and volume<.000001,"error":error,"volume":volume,"mixed":mixed}
static func validate_cpu()->bool:
 for n in [16,32,64]:
  for wrapped in [false,true]:
   var exact:PackedFloat32Array=exact_line(n,wrapped,float(n)*.25)
   var a:Dictionary=measure(cpu_line(n,wrapped,true),exact)
   var b:Dictionary=measure(cpu_line(n,wrapped,false),exact)
   if not bool(a["ok"]) or not bool(b["ok"]) or float(a["error"])>1e-6 or float(b["error"])<.2:return false
 print("SURFACE CPU PASS analytical planar translation, periodic wrap and volume conservation")
 return true
static func gpu_case(rd:RenderingDevice,shader:RID,pipeline:RID,n:int,axis:int,wrapped:bool,geometric:bool)->Dictionary:
 var initial:PackedFloat32Array=fixture_field(n,axis,wrapped)
 var data:PackedByteArray=initial.to_byte_array()
 var a:RID=rd.storage_buffer_create(data.size(),data)
 var b:RID=rd.storage_buffer_create(data.size(),data)
 if not a.is_valid() or not b.is_valid():
  if a.is_valid():rd.free_rid(a)
  if b.is_valid():rd.free_rid(b)
  return {"ok":false,"error":INF,"volume":INF,"mixed":-1,"ms":0.0}
 var ua:Array[RDUniform]=[Probe.uniform(rd,0,a),Probe.uniform(rd,1,b)]
 var ub:Array[RDUniform]=[Probe.uniform(rd,0,b),Probe.uniform(rd,1,a)]
 var sa:RID=rd.uniform_set_create(ua,shader,0)
 var sb:RID=rd.uniform_set_create(ub,shader,0)
 if not sa.is_valid() or not sb.is_valid():
  if sa.is_valid():rd.free_rid(sa)
  if sb.is_valid():rd.free_rid(sb)
  rd.free_rid(a);rd.free_rid(b)
  return {"ok":false,"error":INF,"volume":INF,"mixed":-1,"ms":0.0}
 var constants:PackedByteArray=PackedInt32Array([n,axis,int(geometric),0]).to_byte_array()
 var groups:int=n>>2
 var start:int=Time.get_ticks_usec()
 var list:int=rd.compute_list_begin()
 rd.compute_list_bind_compute_pipeline(list,pipeline)
 rd.compute_list_set_push_constant(list,constants,constants.size())
 for k in range(n):
  rd.compute_list_bind_uniform_set(list,sa if k%2==0 else sb,0)
  rd.compute_list_dispatch(list,groups,groups,groups)
  if k+1<n:rd.compute_list_add_barrier(list)
 rd.compute_list_end();rd.submit();rd.sync()
 var ms:float=float(Time.get_ticks_usec()-start)/1000.0
 var output:PackedFloat32Array=rd.buffer_get_data(a).to_float32_array()
 rd.free_rid(sa);rd.free_rid(sb);rd.free_rid(a);rd.free_rid(b)
 var result:Dictionary=measure(output,fixture_field(n,axis,wrapped,float(n)*.25))
 result["ms"]=ms
 if geometric:result["ok"]=bool(result["ok"]) and float(result["error"])<.00001
 else:result["ok"]=bool(result["ok"]) and float(result["error"])>.2
 print("SURFACE GPU n=",n," axis=",axis," wrapped=",wrapped," geometric=",geometric," ",result)
 return result
static func run()->String:
 if RenderingServer.get_rendering_device()==null:return "SURFACE UNAVAILABLE: no RenderingDevice"
 var rd:RenderingDevice=RenderingServer.create_local_rendering_device()
 if rd==null:return "SURFACE UNAVAILABLE: no local device"
 var src=RDShaderSource.new();src.source_compute=SOURCE
 var spirv:RDShaderSPIRV=rd.shader_compile_spirv_from_source(src)
 if spirv==null:
  rd.free();return "SURFACE FAIL: compiler"
 if not spirv.compile_error_compute.is_empty():
  var reason:String=spirv.compile_error_compute
  rd.free();return "SURFACE FAIL: "+reason
 var shader:RID=rd.shader_create_from_spirv(spirv)
 if not shader.is_valid():
  rd.free();return "SURFACE FAIL: shader"
 var pipeline:RID=rd.compute_pipeline_create(shader)
 if not pipeline.is_valid():
  rd.free_rid(shader);rd.free();return "SURFACE FAIL: pipeline"
 var lines=PackedStringArray();var ok:bool=true
 for n in [16,32,64]:
  var max_error:float=0.0;var max_volume:float=0.0;var time:float=0.0
  for axis in range(3):
   var result:Dictionary=gpu_case(rd,shader,pipeline,n,axis,axis!=0,true)
   ok=ok and bool(result["ok"])
   max_error=maxf(max_error,float(result["error"]))
   max_volume=maxf(max_volume,float(result["volume"]))
   time+=float(result["ms"])
  var donor:Dictionary=gpu_case(rd,shader,pipeline,n,0,false,false)
  ok=ok and bool(donor["ok"])
  lines.append("%d³: geom err %.7f | V err %.7f | %.2fms/case"%[n,max_error,max_volume,time/3.0])
  lines.append("  donor err %.5f | mixed %d"%[float(donor["error"]),int(donor["mixed"])])
 rd.free_rid(pipeline);rd.free_rid(shader);rd.free()
 var report:String=("SURFACE COMPLETE" if ok else "SURFACE FAIL")+"\n"+"\n".join(lines)
 print(report)
 return report
