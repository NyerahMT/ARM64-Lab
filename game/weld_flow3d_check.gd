extends RefCounted
# Generic game fluid component benchmarks. Periodic dimensionless cube.
# Pressure uses staggered faces; transport is a separate collocated test.
# Neither is coupled to the welding simulation or calibrated to a material.
const Probe=preload("res://weld_gpu_probe.gd")
const SOURCE:String="""#version 450
layout(local_size_x=4,local_size_y=4,local_size_z=4) in;
struct Cell { vec4 v; vec4 extra; };
layout(set=0,binding=0,std430) readonly buffer InField { Cell u[]; };
layout(set=0,binding=1,std430) writeonly buffer OutField { Cell v[]; };
layout(push_constant,std430) uniform Params { uint n; uint mode; uint color; uint pad; } p;
uint idx(ivec3 a) {
 ivec3 w=(a+ivec3(int(p.n)))%int(p.n);
 return uint(w.x)+p.n*(uint(w.y)+p.n*uint(w.z));
}
vec3 sample_velocity(vec3 x) {
 ivec3 b=ivec3(floor(x)); vec3 f=fract(x);
 vec3 a0=mix(u[idx(b)].v.xyz,u[idx(b+ivec3(1,0,0))].v.xyz,f.x);
 vec3 a1=mix(u[idx(b+ivec3(0,1,0))].v.xyz,u[idx(b+ivec3(1,1,0))].v.xyz,f.x);
 vec3 a2=mix(u[idx(b+ivec3(0,0,1))].v.xyz,u[idx(b+ivec3(1,0,1))].v.xyz,f.x);
 vec3 a3=mix(u[idx(b+ivec3(0,1,1))].v.xyz,u[idx(b+ivec3(1,1,1))].v.xyz,f.x);
 return mix(mix(a0,a1,f.y),mix(a2,a3,f.y),f.z);
}
vec4 cubic_weights(float t) {
 float t2=t*t,t3=t2*t;
 return vec4(-0.5*t+t2-0.5*t3,1.0-2.5*t2+1.5*t3,0.5*t+2.0*t2-1.5*t3,-0.5*t2+0.5*t3);
}
vec3 cubic_velocity(vec3 x) {
 ivec3 b=ivec3(floor(x))-ivec3(1);vec3 f=fract(x);
 vec4 wx=cubic_weights(f.x),wy=cubic_weights(f.y),wz=cubic_weights(f.z);
 vec3 sum=vec3(0);
 for(int z=0;z<4;z++) for(int y=0;y<4;y++) for(int k=0;k<4;k++)
  sum+=wx[k]*wy[y]*wz[z]*u[idx(b+ivec3(k,y,z))].v.xyz;
 return sum;
}
void main(){
 ivec3 a=ivec3(gl_GlobalInvocationID.xyz);
 if(any(greaterThanEqual(a,ivec3(int(p.n))))) return;
 uint i=idx(a);
 Cell c=u[i];
 if(p.mode==4u || p.mode==5u) {
  vec3 origin=vec3(a)-c.v.xyz;
  c.v=vec4(p.mode==4u?sample_velocity(origin):cubic_velocity(origin),0);
  v[i]=c;return;
 }
 Cell l=u[idx(a-ivec3(1,0,0))],r=u[idx(a+ivec3(1,0,0))];
 Cell d=u[idx(a-ivec3(0,1,0))],t=u[idx(a+ivec3(0,1,0))];
 Cell b=u[idx(a-ivec3(0,0,1))],f=u[idx(a+ivec3(0,0,1))];
 if(p.mode==0u) {
  c.extra.x=c.v.x-l.v.x+c.v.y-d.v.y+c.v.z-b.v.z;c.v.w=0;
 } else if(p.mode==1u || p.mode==2u) {
  float q=(l.v.w+r.v.w+d.v.w+t.v.w+b.v.w+f.v.w-c.extra.x)/6.0;
  if(p.mode==1u) c.v.w+=0.8*(q-c.v.w);
  else if(uint(a.x+a.y+a.z)%2u==p.color) c.v.w+=1.5*(q-c.v.w);
 } else {
  c.v.xyz-=vec3(r.v.w,t.v.w,f.v.w)-vec3(c.v.w);
 }
 v[i]=c;
}
"""
static func field_index(x:int,y:int,z:int,n:int)->int:
 return (posmod(x,n)+n*(posmod(y,n)+n*posmod(z,n)))*8
static func manufactured_pressure(x:int,y:int,z:int,n:int)->float:
 return .4*cos(TAU*2.0*x/n)*cos(TAU*2.0*y/n)*cos(TAU*2.0*z/n)+.2*cos(TAU*4.0*x/n)*sin(TAU*4.0*y/n)*cos(TAU*4.0*z/n)
static func exact_velocity(x:int,y:int,z:int,n:int)->Vector3:
 return Vector3(sin(TAU*float(y)/n),.5*sin(TAU*float(z)/n),.25*sin(TAU*float(x)/n))
static func initial_field(n:int,transport:bool)->PackedFloat32Array:
 var a=PackedFloat32Array();a.resize(8*n*n*n);a.fill(0.0)
 for z in range(n):
  for y in range(n):
   for x in range(n):
    var i:int=field_index(x,y,z,n)
    var vel:Vector3=Vector3(.25,sin(TAU*float(x)/n),.5*cos(TAU*float(x)/n)) if transport else exact_velocity(x,y,z,n)
    if not transport:
     var p:float=manufactured_pressure(x,y,z,n)
     vel+=Vector3(manufactured_pressure(x+1,y,z,n)-p,manufactured_pressure(x,y+1,z,n)-p,manufactured_pressure(x,y,z+1,n)-p)
    a[i]=vel.x;a[i+1]=vel.y;a[i+2]=vel.z
 return a
static func transport_oracle(n:int,cubic:bool=false)->PackedVector2Array:
 var a=PackedVector2Array();a.resize(n)
 var b=PackedVector2Array();b.resize(n)
 for x in range(n):a[x]=Vector2(sin(TAU*float(x)/n),.5*cos(TAU*float(x)/n))
 for k in range(n):
  for x in range(n):
   if cubic:b[x]=(-3.0*a[posmod(x-2,n)]+29.0*a[posmod(x-1,n)]+111.0*a[x]-9.0*a[(x+1)%n])/128.0
   else:b[x]=.75*a[x]+.25*a[posmod(x-1,n)]
  var swap:PackedVector2Array=a;a=b;b=swap
 return a
static func transport_error(a:PackedVector2Array,n:int)->float:
 var e:float=0.0
 for x in range(n):
  var angle:float=TAU*(float(x)/n-.25)
  e=maxf(e,maxf(absf(a[x].x-sin(angle)),absf(a[x].y-.5*cos(angle))))
 return e
static func validate_cpu()->bool:
 var prior:float=INF
 for n in [16,32,64]:
  var e:float=transport_error(transport_oracle(n),n)
  if not is_finite(e) or e>=prior:return false
  prior=e
  print("FLOW3D CPU transport n=",n," continuum error=",e)
  var cubic_error:float=transport_error(transport_oracle(n,true),n)
  if cubic_error>=e*.1:return false
  print("FLOW3D CPU cubic n=",n," continuum error=",cubic_error)
 # Verify compatible discrete gradient and divergence on an independent
 # analytic manufactured pressure field by subtracting its gradient.
 var n:int=8
 var a:PackedFloat32Array=initial_field(n,false)
 for z in range(n):
  for y in range(n):
   for x in range(n):
    var i:int=field_index(x,y,z,n)
    var p:float=manufactured_pressure(x,y,z,n)
    var v:Vector3=Vector3(a[i],a[i+1],a[i+2])-Vector3(manufactured_pressure(x+1,y,z,n)-p,manufactured_pressure(x,y+1,z,n)-p,manufactured_pressure(x,y,z+1,n)-p)
    if (v-exact_velocity(x,y,z,n)).length()>1e-6:return false
 print("FLOW3D CPU PASS manufactured projection and translated shear convergence")
 return prior<.07
static func dispatch_batch(rd:RenderingDevice,pipeline:RID,sets:Array[RID],n:int,mode:int,count:int,parity:int,base:int=0)->int:
 var groups:int=ceili(float(n)/4.0)
 var list:int=rd.compute_list_begin()
 rd.compute_list_bind_compute_pipeline(list,pipeline)
 for k in range(count):
  var constants:PackedByteArray=PackedInt32Array([n,mode,(base+k)%2,0]).to_byte_array()
  rd.compute_list_set_push_constant(list,constants,constants.size())
  rd.compute_list_bind_uniform_set(list,sets[(parity+k)%2],0)
  rd.compute_list_dispatch(list,groups,groups,groups)
  if k+1<count:rd.compute_list_add_barrier(list)
 rd.compute_list_end();rd.submit();rd.sync()
 return (parity+count)%2
static func inspect_output(a:PackedFloat32Array,n:int,transport:bool,cubic:bool=false)->Dictionary:
 var err:float=0.0;var div:float=0.0;var continuum:float=0.0
 var oracle:PackedVector2Array=transport_oracle(n,cubic) if transport else PackedVector2Array()
 for z in range(n):
  for y in range(n):
   for x in range(n):
    var i:int=field_index(x,y,z,n)
    var vx:float=a[i];var vy:float=a[i+1];var vz:float=a[i+2]
    if not is_finite(vx) or not is_finite(vy) or not is_finite(vz):return {"ok":false,"error":INF,"div":INF,"continuum":INF}
    var l:int=field_index(x-1,y,z,n)
    var d:int=field_index(x,y-1,z,n)
    var b:int=field_index(x,y,z-1,n)
    div=maxf(div,absf(vx-a[l]+vy-a[d+1]+vz-a[b+2]))
    if transport:
     var expected:Vector2=oracle[x]
     err=maxf(err,maxf(absf(vx-.25),maxf(absf(vy-expected.x),absf(vz-expected.y))))
     var angle:float=TAU*(float(x)/n-.25)
     continuum=maxf(continuum,maxf(absf(vy-sin(angle)),absf(vz-.5*cos(angle))))
    else:
     var v:Vector3=exact_velocity(x,y,z,n)
     err=maxf(err,maxf(absf(vx-v.x),maxf(absf(vy-v.y),absf(vz-v.z))))
 return {"ok":err<.0001 and div<.0001,"error":err,"div":div,"continuum":continuum}
static func gpu_case(rd:RenderingDevice,shader:RID,pipeline:RID,n:int,method:int)->Dictionary:
 var transport:bool=method>=4
 var data:PackedByteArray=initial_field(n,transport).to_byte_array()
 var a:RID=rd.storage_buffer_create(data.size(),data)
 var b:RID=rd.storage_buffer_create(data.size(),data)
 if not a.is_valid() or not b.is_valid():
  if a.is_valid():rd.free_rid(a)
  if b.is_valid():rd.free_rid(b)
  return {"ok":false,"text":"buffer allocation failed","continuum":INF}
 var ua:Array[RDUniform]=[Probe.uniform(rd,0,a),Probe.uniform(rd,1,b)]
 var ub:Array[RDUniform]=[Probe.uniform(rd,0,b),Probe.uniform(rd,1,a)]
 var sa:RID=rd.uniform_set_create(ua,shader,0)
 var sb:RID=rd.uniform_set_create(ub,shader,0)
 if not sa.is_valid() or not sb.is_valid():
  if sa.is_valid():rd.free_rid(sa)
  if sb.is_valid():rd.free_rid(sb)
  rd.free_rid(a);rd.free_rid(b)
  return {"ok":false,"text":"uniform creation failed","continuum":INF}
 var sets:Array[RID]=[sa,sb]
 var parity:int=0
 var count:int=n if transport else (512 if method==1 else 128)
 var start:int=Time.get_ticks_usec()
 if not transport:parity=dispatch_batch(rd,pipeline,sets,n,0,1,parity)
 for base in range(0,count,64):
  parity=dispatch_batch(rd,pipeline,sets,n,method,mini(64,count-base),parity,base)
 if not transport:parity=dispatch_batch(rd,pipeline,sets,n,3,1,parity)
 var ms:float=float(Time.get_ticks_usec()-start)/1000.0
 var output:PackedFloat32Array=rd.buffer_get_data(a if parity==0 else b).to_float32_array()
 rd.free_rid(sa);rd.free_rid(sb);rd.free_rid(a);rd.free_rid(b)
 if output.size()!=n*n*n*8:return {"ok":false,"text":"readback mismatch","continuum":INF}
 var result:Dictionary=inspect_output(output,n,transport,method==5)
 var name:String=("CUB" if method==5 else "ADV") if transport else ("J512" if method==1 else "SOR128")
 var line:String="%d³ %s %.2fms | e %.7f | d %.7f"%[n,name,ms,float(result["error"]),float(result["div"])]
 if transport:line+=" | cont %.5f"%float(result["continuum"])
 print("FLOW3D GPU ", "PASS " if bool(result["ok"]) else "FAIL ",line)
 result["text"]=line
 return result
static func run(cubic_only:bool=false)->String:
 if RenderingServer.get_rendering_device()==null:return "FLOW3D UNAVAILABLE: no RenderingDevice"
 var rd:RenderingDevice=RenderingServer.create_local_rendering_device()
 if rd==null:return "FLOW3D UNAVAILABLE: no local device"
 var src=RDShaderSource.new();src.source_compute=SOURCE
 var spirv:RDShaderSPIRV=rd.shader_compile_spirv_from_source(src)
 if spirv==null:
  rd.free();return "FLOW3D FAIL: compiler"
 if not spirv.compile_error_compute.is_empty():
  var reason:String=spirv.compile_error_compute
  rd.free();return "FLOW3D FAIL: "+reason
 var shader:RID=rd.shader_create_from_spirv(spirv)
 if not shader.is_valid():
  rd.free();return "FLOW3D FAIL: shader"
 var pipeline:RID=rd.compute_pipeline_create(shader)
 if not pipeline.is_valid():
  rd.free_rid(shader);rd.free();return "FLOW3D FAIL: pipeline"
 var lines=PackedStringArray()
 var ok:bool=true
 var prior:float=INF
 for n in [16,32,64]:
  var methods:Array[int]=[]
  if cubic_only:methods.append(5)
  else:
   methods.append(4);methods.append(1);methods.append(2)
  for method in methods:
   var result:Dictionary=gpu_case(rd,shader,pipeline,n,method)
   lines.append(str(result["text"]))
   ok=ok and bool(result["ok"])
   if method>=4:
    var e:float=float(result.get("continuum",INF))
    ok=ok and e<prior
    prior=e
 rd.free_rid(pipeline);rd.free_rid(shader);rd.free()
 ok=ok and prior<(.002 if cubic_only else .07)
 var prefix:String="CUBIC" if cubic_only else "FLOW3D"
 var report:String=prefix+(" COMPLETE" if ok else " FAIL")+"\n"+"\n".join(lines)
 print(report)
 return report
