extends RefCounted
# Dimensionless one-phase Neumann-Stefan benchmark, not a weld prediction.
# See docs/self-made-stefan.md for analytical solution and verification scope.
const Probe=preload("res://weld_gpu_probe.gd")
const Phase=preload("res://weld_phase_reference.gd")
const ALPHA:float=.125
const LAMBDA:float=.6200626333135955
const EXACT_FRONT:float=2.0*LAMBDA*sqrt(.125)
static func initial_column(n:int)->PackedFloat32Array:
 var h=PackedFloat32Array();h.resize(n);h.fill(1.0)
 return h
static func cpu_column(n:int)->PackedFloat32Array:
 var h=initial_column(n)
 var v=PackedFloat32Array();v.resize(n)
 for k in range(n*n):
  for x in range(n):
   var t:float=Phase.theta(h[x])
   var l:float=4.0-t if x==0 else Phase.theta(h[x-1])
   var r:float=t if x==n-1 else Phase.theta(h[x+1])
   v[x]=h[x]+ALPHA*(l+r-2.0*t)
  var swap:PackedFloat32Array=h;h=v;v=swap
 return h
static func front(h:PackedFloat32Array)->float:
 var sum:float=0.0
 for v in h:
  if not is_finite(v) or v<.99999 or v>3.00001:return INF
  sum+=Phase.liquid_fraction(v)
 return sum/float(h.size())
static func validate_cpu()->bool:
 var prior:float=INF
 for n in [16,32,64]:
  var h:PackedFloat32Array=cpu_column(n)
  var f:float=front(h)
  var err:float=absf(f-EXACT_FRONT)
  print("STEFAN CPU n=",n," front=",f," exact=",EXACT_FRONT," error=",err)
  if not is_finite(err) or err>=prior:return false
  prior=err
 if prior>.001:return false
 print("STEFAN CPU PASS analytical front convergence")
 return true
static func gpu_column(rd:RenderingDevice,shader:RID,pipeline:RID,n:int)->Dictionary:
 var data:PackedByteArray=initial_column(n).to_byte_array()
 var a:RID=rd.storage_buffer_create(data.size(),data)
 var b:RID=rd.storage_buffer_create(data.size(),data)
 if not a.is_valid() or not b.is_valid():
  if a.is_valid():rd.free_rid(a)
  if b.is_valid():rd.free_rid(b)
  return {"ok":false,"text":"buffer allocation failed","error":INF}
 var ua:Array[RDUniform]=[Probe.uniform(rd,0,a),Probe.uniform(rd,1,b)]
 var ub:Array[RDUniform]=[Probe.uniform(rd,0,b),Probe.uniform(rd,1,a)]
 var sa:RID=rd.uniform_set_create(ua,shader,0)
 var sb:RID=rd.uniform_set_create(ub,shader,0)
 if not sa.is_valid() or not sb.is_valid():
  if sa.is_valid():rd.free_rid(sa)
  if sb.is_valid():rd.free_rid(sb)
  rd.free_rid(a);rd.free_rid(b)
  return {"ok":false,"text":"uniform creation failed","error":INF}
 var constants:PackedByteArray=PackedInt32Array([n,2,0,0]).to_byte_array()
 var groups:int=ceili(float(n)/4.0)
 var start:int=Time.get_ticks_usec()
 # Bound command list size; synchronize each batch, preserve ping-pong state.
 for base in range(0,n*n,128):
  var list:int=rd.compute_list_begin()
  rd.compute_list_bind_compute_pipeline(list,pipeline)
  rd.compute_list_set_push_constant(list,constants,constants.size())
  var count:int=mini(128,n*n-base)
  for k in range(count):
   rd.compute_list_bind_uniform_set(list,sa if (base+k)%2==0 else sb,0)
   rd.compute_list_dispatch(list,groups,1,1)
   if k+1<count:rd.compute_list_add_barrier(list)
  rd.compute_list_end();rd.submit();rd.sync()
 var ms:float=float(Time.get_ticks_usec()-start)/1000.0
 var h:PackedFloat32Array=rd.buffer_get_data(a).to_float32_array()
 rd.free_rid(sa);rd.free_rid(sb);rd.free_rid(a);rd.free_rid(b)
 if h.size()!=n:return {"ok":false,"text":"readback mismatch","error":INF}
 var f:float=front(h)
 var err:float=absf(f-EXACT_FRONT)
 var cpu_err:float=Phase.max_difference(h,cpu_column(n))
 var line:String="%d: front %.7f | error %.7f | CPU %.7f | %.1f ms"%[n,f,err,cpu_err,ms]
 print("STEFAN GPU ",line)
 return {"ok":is_finite(err) and cpu_err<.0001,"text":line,"error":err}
static func run()->String:
 if RenderingServer.get_rendering_device()==null:return "STEFAN UNAVAILABLE: no RenderingDevice"
 var rd:RenderingDevice=RenderingServer.create_local_rendering_device()
 if rd==null:return "STEFAN UNAVAILABLE: no local device"
 var src=RDShaderSource.new();src.source_compute=Probe.SOURCE
 var spirv:RDShaderSPIRV=rd.shader_compile_spirv_from_source(src)
 if spirv==null:
  rd.free();return "STEFAN FAIL: shader compiler"
 if not spirv.compile_error_compute.is_empty():
  var reason:String=spirv.compile_error_compute
  rd.free();return "STEFAN FAIL: "+reason
 var shader:RID=rd.shader_create_from_spirv(spirv)
 if not shader.is_valid():
  rd.free();return "STEFAN FAIL: shader"
 var pipeline:RID=rd.compute_pipeline_create(shader)
 if not pipeline.is_valid():
  rd.free_rid(shader);rd.free();return "STEFAN FAIL: pipeline"
 var lines=PackedStringArray(["Analytical front %.7f"%EXACT_FRONT])
 var prior:float=INF
 var ok:bool=true
 for n in [16,32,64]:
  var result:Dictionary=gpu_column(rd,shader,pipeline,n)
  lines.append(str(result["text"]))
  var err:float=float(result["error"])
  if not bool(result["ok"]) or err>=prior:ok=false;break
  prior=err
 rd.free_rid(pipeline);rd.free_rid(shader);rd.free()
 ok=ok and prior<.001
 var report:String=("STEFAN COMPLETE" if ok else "STEFAN FAIL")+"\n"+"\n".join(lines)
 print(report)
 return report
