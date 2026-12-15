extends RefCounted
# Generic periodic scalar Poisson verification for graphics. Not a weld model.
# Geometric multigrid, cell-centered restriction/prolongation, weighted Jacobi.
const Probe=preload("res://weld_gpu_probe.gd")
const CYCLES:int=6
const SOURCE:String="""#version 450
layout(local_size_x=4,local_size_y=4,local_size_z=4) in;
layout(set=0,binding=0,std430) readonly buffer Pressure { float q[]; };
layout(set=0,binding=1,std430) readonly buffer RightSide { float b[]; };
layout(set=0,binding=2,std430) readonly buffer Coarse { float c[]; };
layout(set=0,binding=3,std430) writeonly buffer Output { float o[]; };
layout(push_constant,std430) uniform Params { uint n; uint mode; uint unused0; uint unused1; } p;
uint at(ivec3 a,int n) {
 ivec3 w=(a+ivec3(n))%n;return uint(w.x+n*(w.y+n*w.z));
}
float lap(ivec3 a,int n) {
 return q[at(a+ivec3(1,0,0),n)]+q[at(a-ivec3(1,0,0),n)]
 +q[at(a+ivec3(0,1,0),n)]+q[at(a-ivec3(0,1,0),n)]
 +q[at(a+ivec3(0,0,1),n)]+q[at(a-ivec3(0,0,1),n)]-6.0*q[at(a,n)];
}
void main(){
 ivec3 a=ivec3(gl_GlobalInvocationID.xyz);int n=int(p.n);
 if(p.mode==1u){
  if(any(greaterThanEqual(a,ivec3(n/2))))return;
  float r=0.0;
  for(int z=0;z<2;z++)for(int y=0;y<2;y++)for(int x=0;x<2;x++){
   ivec3 f=2*a+ivec3(x,y,z);r+=b[at(f,n)]-lap(f,n);
  }
  o[at(a,n/2)]=0.5*r;return;
 }
 if(any(greaterThanEqual(a,ivec3(n))))return;
 uint i=at(a,n);
 if(p.mode==0u){o[i]=q[i]+0.8*(lap(a,n)-b[i])/6.0;return;}
 if(p.mode==3u){o[i]=0.0;return;}
 vec3 x=(vec3(a)+vec3(0.5))*0.5-vec3(0.5);
 ivec3 k=ivec3(floor(x));vec3 f=fract(x);float sum=0.0;
 for(int z=0;z<2;z++)for(int y=0;y<2;y++)for(int j=0;j<2;j++){
  vec3 w=mix(vec3(1.0)-f,f,vec3(j,y,z));
  sum+=w.x*w.y*w.z*c[at(k+ivec3(j,y,z),n/2)];
 }
 o[i]=q[i]+sum;
}
"""
static func ix(x:int,y:int,z:int,n:int)->int:
 return posmod(x,n)+n*(posmod(y,n)+n*posmod(z,n))
static func lap_at(a:PackedFloat32Array,x:int,y:int,z:int,n:int)->float:
 return a[ix(x+1,y,z,n)]+a[ix(x-1,y,z,n)]+a[ix(x,y+1,z,n)]+a[ix(x,y-1,z,n)]+a[ix(x,y,z+1,n)]+a[ix(x,y,z-1,n)]-6.0*a[ix(x,y,z,n)]
static func exact_field(n:int)->PackedFloat32Array:
 var a=PackedFloat32Array();a.resize(n*n*n)
 for z in range(n):
  for y in range(n):
   for x in range(n):
    var xx:float=TAU*float(x)/n;var yy:float=TAU*float(y)/n;var zz:float=TAU*float(z)/n
    a[ix(x,y,z,n)]=.4*cos(xx)*cos(yy)*cos(zz)+.2*cos(4.0*xx)*sin(4.0*yy)*cos(4.0*zz)
 return a
static func rhs_field(a:PackedFloat32Array,n:int)->PackedFloat32Array:
 var b=PackedFloat32Array();b.resize(a.size())
 for z in range(n):
  for y in range(n):
   for x in range(n):b[ix(x,y,z,n)]=lap_at(a,x,y,z,n)
 return b
static func validate_cpu()->bool:
 var n:int=16
 var a:PackedFloat32Array=exact_field(n)
 var b:PackedFloat32Array=rhs_field(a,n)
 var sum:float=0.0;var e:float=0.0
 var l1:float=-12.0*pow(sin(PI/n),2.0)
 var l4:float=-12.0*pow(sin(4.0*PI/n),2.0)
 for z in range(n):
  for y in range(n):
   for x in range(n):
    var xx:float=TAU*float(x)/n;var yy:float=TAU*float(y)/n;var zz:float=TAU*float(z)/n
    var expected:float=l1*.4*cos(xx)*cos(yy)*cos(zz)+l4*.2*cos(4.0*xx)*sin(4.0*yy)*cos(4.0*zz)
    var actual:float=b[ix(x,y,z,n)]
    sum+=actual;e=maxf(e,absf(actual-expected))
 if absf(sum)>.0001 or e>.00001:return false
 print("MULTIGRID CPU PASS analytical periodic Poisson fixture")
 return true
static func set_for(rd:RenderingDevice,shader:RID,cache:Dictionary,a:RID,b:RID,c:RID,d:RID)->RID:
 var key:String="%d:%d:%d:%d"%[a.get_id(),b.get_id(),c.get_id(),d.get_id()]
 if cache.has(key):return cache[key]
 var uniforms:Array[RDUniform]=[Probe.uniform(rd,0,a),Probe.uniform(rd,1,b),Probe.uniform(rd,2,c),Probe.uniform(rd,3,d)]
 var result:RID=rd.uniform_set_create(uniforms,shader,0)
 cache[key]=result
 return result
static func emit_dispatch(rd:RenderingDevice,shader:RID,list:int,cache:Dictionary,n:int,mode:int,a:RID,b:RID,c:RID,d:RID)->bool:
 var uniforms:RID=set_for(rd,shader,cache,a,b,c,d)
 if not uniforms.is_valid():return false
 var constants:PackedByteArray=PackedInt32Array([n,mode,0,0]).to_byte_array()
 var side:int=(n>>1) if mode==1 else n
 var groups:int=ceili(float(side)/4.0)
 rd.compute_list_set_push_constant(list,constants,constants.size())
 rd.compute_list_bind_uniform_set(list,uniforms,0)
 rd.compute_list_dispatch(list,groups,groups,groups)
 rd.compute_list_add_barrier(list)
 return true
static func smooth_level(rd:RenderingDevice,shader:RID,list:int,cache:Dictionary,level:Dictionary,count:int)->bool:
 var p:Array=level["p"]
 var b:RID=level["b"];var n:int=level["n"];var parity:int=level["parity"]
 for k in range(count):
  if not emit_dispatch(rd,shader,list,cache,n,0,p[parity],b,p[parity],p[1-parity]):return false
  parity=1-parity
 level["parity"]=parity
 return true
static func cycle(rd:RenderingDevice,shader:RID,list:int,cache:Dictionary,levels:Array[Dictionary],i:int)->bool:
 var fine:Dictionary=levels[i]
 if i+1==levels.size():return smooth_level(rd,shader,list,cache,fine,24)
 if not smooth_level(rd,shader,list,cache,fine,3):return false
 var coarse:Dictionary=levels[i+1]
 var fp:Array=fine["p"];var cp:Array=coarse["p"];var parity:int=fine["parity"]
 var n:int=fine["n"];var m:int=coarse["n"]
 var a:RID=fp[parity];var b:RID=fine["b"]
 if not emit_dispatch(rd,shader,list,cache,n,1,a,b,a,coarse["b"]):return false
 if not emit_dispatch(rd,shader,list,cache,m,3,a,b,a,cp[0]):return false
 coarse["parity"]=0
 if not cycle(rd,shader,list,cache,levels,i+1):return false
 if not emit_dispatch(rd,shader,list,cache,n,2,a,b,cp[int(coarse["parity"])],fp[1-parity]):return false
 fine["parity"]=1-parity
 return smooth_level(rd,shader,list,cache,fine,3)
static func gpu_case(rd:RenderingDevice,shader:RID,pipeline:RID,n:int)->Dictionary:
 var exact:PackedFloat32Array=exact_field(n)
 var rhs:PackedFloat32Array=rhs_field(exact,n)
 var levels:Array[Dictionary]=[]
 var allocated:Array[RID]=[]
 var size:int=n;var ok:bool=true
 while size>=4:
  var blank=PackedFloat32Array();blank.resize(size*size*size);blank.fill(0.0)
  var bytes:PackedByteArray=blank.to_byte_array()
  var a:RID=rd.storage_buffer_create(bytes.size(),bytes)
  var b:RID=rd.storage_buffer_create(bytes.size(),bytes)
  var r:RID=rd.storage_buffer_create(bytes.size(),rhs.to_byte_array() if size==n else bytes)
  for rid in [a,b,r]:
   if rid.is_valid():allocated.append(rid)
   else:ok=false
  if not ok:break
  levels.append({"n":size,"p":[a,b],"b":r,"parity":0})
  size=size>>1
 var cache:Dictionary={}
 var elapsed:float=0.0
 # Warm up descriptor cache through the actual first cycle; report all six.
 if ok:
  var start:int=Time.get_ticks_usec()
  for k in range(CYCLES):
   var list:int=rd.compute_list_begin()
   rd.compute_list_bind_compute_pipeline(list,pipeline)
   ok=cycle(rd,shader,list,cache,levels,0)
   rd.compute_list_end();rd.submit();rd.sync()
   if not ok:break
  elapsed=float(Time.get_ticks_usec()-start)/1000.0
 var output=PackedFloat32Array()
 if ok:
  var top:Dictionary=levels[0]
  var pp:Array=top["p"]
  output=rd.buffer_get_data(pp[int(top["parity"])]).to_float32_array()
 for rid in cache.values():
  if rid.is_valid():rd.free_rid(rid)
 for rid in allocated:rd.free_rid(rid)
 if not ok or output.size()!=n*n*n:return {"ok":false,"text":"multigrid allocation/dispatch/readback failed"}
 var mean:float=0.0
 for v in output:
  if not is_finite(v):return {"ok":false,"text":"nonfinite pressure"}
  mean+=v
 mean/=float(output.size())
 var error:float=0.0;var residual:float=0.0
 for z in range(n):
  for y in range(n):
   for x in range(n):
    var i:int=ix(x,y,z,n)
    error=maxf(error,absf(output[i]-mean-exact[i]))
    residual=maxf(residual,absf(lap_at(output,x,y,z,n)-rhs[i]))
 var line:String="%d³ MG6 %.2fms | p %.7f | r %.7f"%[n,elapsed,error,residual]
 print("MULTIGRID GPU ",line)
 return {"ok":error<.0001 and residual<.00002,"text":line}
static func run()->String:
 if RenderingServer.get_rendering_device()==null:return "MULTIGRID UNAVAILABLE: no RenderingDevice"
 var rd:RenderingDevice=RenderingServer.create_local_rendering_device()
 if rd==null:return "MULTIGRID UNAVAILABLE: no local device"
 var src=RDShaderSource.new();src.source_compute=SOURCE
 var spirv:RDShaderSPIRV=rd.shader_compile_spirv_from_source(src)
 if spirv==null:
  rd.free();return "MULTIGRID FAIL: compiler"
 if not spirv.compile_error_compute.is_empty():
  var reason:String=spirv.compile_error_compute
  rd.free();return "MULTIGRID FAIL: "+reason
 var shader:RID=rd.shader_create_from_spirv(spirv)
 if not shader.is_valid():
  rd.free();return "MULTIGRID FAIL: shader"
 var pipeline:RID=rd.compute_pipeline_create(shader)
 if not pipeline.is_valid():
  rd.free_rid(shader);rd.free();return "MULTIGRID FAIL: pipeline"
 var lines=PackedStringArray();var ok:bool=true
 for n in [16,32,64]:
  var result:Dictionary=gpu_case(rd,shader,pipeline,n)
  lines.append(str(result["text"]));ok=ok and bool(result["ok"])
 rd.free_rid(pipeline);rd.free_rid(shader);rd.free()
 var report:String=("MULTIGRID COMPLETE" if ok else "MULTIGRID FAIL")+"\n"+"\n".join(lines)
 print(report)
 return report
