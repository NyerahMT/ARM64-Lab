extends RefCounted
# Synthetic sustained compute workload with the normal garage rendered.
# Uses the existing dimensionless phase stencil. No new material model.
const Probe=preload("res://weld_gpu_probe.gd")
const Phase=preload("res://weld_phase_reference.gd")
const N:int=64
const BASE_FRAMES:int=120
const LOAD_FRAMES:int=600
const STEPS:int=16
static func stats(values:Array[float])->Vector2:
 if values.is_empty():return Vector2.ZERO
 var sum:float=0.0
 for v in values:sum+=v
 var sorted:Array[float]=values.duplicate();sorted.sort()
 return Vector2(sum/float(values.size()),sorted[clampi(ceili(.95*float(values.size()))-1,0,values.size()-1)])
static func run(tree:SceneTree)->String:
 if RenderingServer.get_rendering_device()==null:return "ENDURANCE UNAVAILABLE: no RenderingDevice"
 var rd:RenderingDevice=RenderingServer.create_local_rendering_device()
 if rd==null:return "ENDURANCE UNAVAILABLE: no local device"
 var src=RDShaderSource.new();src.source_compute=Probe.SOURCE
 var spirv:RDShaderSPIRV=rd.shader_compile_spirv_from_source(src)
 if spirv==null:
  rd.free();return "ENDURANCE FAIL: shader compiler"
 if not spirv.compile_error_compute.is_empty():
  var reason:String=spirv.compile_error_compute
  rd.free();return "ENDURANCE FAIL: "+reason
 var shader:RID=rd.shader_create_from_spirv(spirv)
 if not shader.is_valid():
  rd.free();return "ENDURANCE FAIL: shader"
 var pipeline:RID=rd.compute_pipeline_create(shader)
 if not pipeline.is_valid():
  rd.free_rid(shader);rd.free();return "ENDURANCE FAIL: pipeline"
 var seed_data:PackedByteArray=Phase.phase_fixture_initial(N).to_byte_array()
 var a:RID=rd.storage_buffer_create(seed_data.size(),seed_data)
 var b:RID=rd.storage_buffer_create(seed_data.size(),seed_data)
 if not a.is_valid() or not b.is_valid():
  if a.is_valid():rd.free_rid(a)
  if b.is_valid():rd.free_rid(b)
  rd.free_rid(pipeline);rd.free_rid(shader);rd.free();return "ENDURANCE FAIL: buffers"
 var ua:Array[RDUniform]=[Probe.uniform(rd,0,a),Probe.uniform(rd,1,b)]
 var ub:Array[RDUniform]=[Probe.uniform(rd,0,b),Probe.uniform(rd,1,a)]
 var sa:RID=rd.uniform_set_create(ua,shader,0)
 var sb:RID=rd.uniform_set_create(ub,shader,0)
 if not sa.is_valid() or not sb.is_valid():
  if sa.is_valid():rd.free_rid(sa)
  if sb.is_valid():rd.free_rid(sb)
  rd.free_rid(a);rd.free_rid(b);rd.free_rid(pipeline);rd.free_rid(shader);rd.free()
  return "ENDURANCE FAIL: uniform sets"
 var constants:PackedByteArray=PackedInt32Array([N,1,0,0]).to_byte_array()
 var baseline:Array[float]=[]
 var loaded:Array[float]=[]
 var compute:Array[float]=[]
 # Sample real inter-frame wall time with the same camera and UI state.
 # Local-device sync serializes CPU submission; conservative prototype.
 for k in range(15):await tree.process_frame
 var stamp:int=Time.get_ticks_usec()
 for k in range(BASE_FRAMES):
  await tree.process_frame
  var now:int=Time.get_ticks_usec()
  baseline.append(float(now-stamp)/1000.0);stamp=now
 var groups:int=N >> 2
 for k in range(LOAD_FRAMES):
  var start:int=Time.get_ticks_usec()
  var list:int=rd.compute_list_begin()
  rd.compute_list_bind_compute_pipeline(list,pipeline)
  rd.compute_list_set_push_constant(list,constants,constants.size())
  for j in range(STEPS):
   rd.compute_list_bind_uniform_set(list,sa if j%2==0 else sb,0)
   rd.compute_list_dispatch(list,groups,groups,groups)
   if j+1<STEPS:rd.compute_list_add_barrier(list)
  rd.compute_list_end();rd.submit();rd.sync()
  compute.append(float(Time.get_ticks_usec()-start)/1000.0)
  await tree.process_frame
  var now:int=Time.get_ticks_usec()
  loaded.append(float(now-stamp)/1000.0);stamp=now
 var state:PackedFloat32Array=rd.buffer_get_data(a).to_float32_array()
 rd.free_rid(sa);rd.free_rid(sb);rd.free_rid(a);rd.free_rid(b)
 rd.free_rid(pipeline);rd.free_rid(shader);rd.free()
 if state.size()!=N*N*N:return "ENDURANCE FAIL: readback size"
 var summary:Dictionary=Phase.inspect_state(state)
 if not bool(summary["valid"]):return "ENDURANCE FAIL: nonfinite state"
 var err:float=absf(float(summary["energy"])-12.0)/12.0
 var bs:Vector2=stats(baseline);var ls:Vector2=stats(loaded);var cs:Vector2=stats(compute)
 var ok:bool=err<.0001 and float(summary["low"])>=-1e-7
 var report:String=("ENDURANCE COMPLETE" if ok else "ENDURANCE FAIL")+"\n"
 report+="Baseline %.1f FPS | frame p95 %.2f ms\n"%[1000.0/maxf(bs.x,.001),bs.y]
 report+="Loaded %.1f FPS | frame p95 %.2f ms\n"%[1000.0/maxf(ls.x,.001),ls.y]
 report+="64³ x16: mean %.2f ms | p95 %.2f ms\n"%[cs.x,cs.y]
 report+="%d loaded frames | E err %.8f"%[LOAD_FRAMES,err]
 print(report)
 return report
