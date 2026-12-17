extends "res://weld_particle_cfd.gd"
# Adapter preserves the operator and immutable presentation interfaces.
# GPU cell occupancy, never the inspection proxies, owns material.
const VOF=preload("res://weld_vof_gpu.gd")
const Surface=preload("res://weld_vof_surface.gd")
var column_renderer=Surface.new()
var column_data:Dictionary={}
var surface_fallbacks:int=0
var column_path_active:bool=false
var vof_device
var vof_initial:=PackedFloat32Array()
var backing_initial:=PackedFloat32Array()
var vof_joint:=PackedFloat32Array()
var backing_melted_mm3:float=0.0
var backing_volume_error:float=0.0
var rollback_count:int=0
var rod_tip_y_mm:float=0.0
var rod_contact_gap_mm:float=0.0
var vof_fill:=PackedFloat32Array()
var vof_hot:=PackedFloat32Array()
var vof_data:=PackedFloat32Array()
var feed_requested:float=0.0
var using_vof:bool=true

func reset(use_groove:bool=true,use_backing:bool=true):
 super.reset(use_groove,use_backing)
 vof_initial.resize(N*4);vof_initial.fill(0.0)
 vof_fill.resize(N);vof_fill.fill(0.0)
 vof_hot.resize(N);vof_hot.fill(0.0)
 backing_initial.resize(N);backing_initial.fill(0.0)
 for i in density:
  vof_initial[i*4]=float(density[i])/CELL_VOL
  vof_fill[i]=vof_initial[i*4]
  if use_groove and use_backing:
   for j in bins[i]:
    if backing[j]!=0:backing_initial[i]+=vol[j]/CELL_VOL
 initial_density=vof_fill.duplicate()
 feed_requested=0.0
 vof_data.clear()
 column_renderer=Surface.new();surface_fallbacks=0;column_path_active=false
 column_data=Surface.columns(vof_fill,vof_hot,NX,NY,NZ,DX,plate_bottom)
 vof_joint.clear();backing_melted_mm3=0.0;backing_volume_error=0.0;rollback_count=0
 update_electrode_geometry()

func enable_gpu()->bool:
 gpu_requested=true
 if not healthy:return false
 if vof_device!=null:return true
 vof_device=VOF.new()
 if not vof_device.initialize(Vector3i(NX,NY,NZ),vof_initial,backing_initial if groove and backing_enabled else PackedFloat32Array()):
  gpu_error=vof_device.error;failure_reason=gpu_error;healthy=false
  vof_device.close();vof_device=null;return false
 gpu_error="";return true

func close_gpu():
 if vof_device!=null:vof_device.close()
 vof_device=null

func update_electrode_geometry():
 electrode_y_mm=(plate_bottom if groove else plate_top)+gap_command_mm+avc_offset_mm
 arc_foot_y_mm=height_at(arc_x,arc_z)
 arc_gap_mm=electrode_y_mm-arc_foot_y_mm
 arc_sigma_mm=footprint_sigma(arc_gap_mm)
 arc_contact=arc_gap_mm<=.25
 # Wire position is a torch-mounted independent physical datum, not
 # a mesh point that automatically snaps to the molten surface.
 rod_tip_y_mm=electrode_y_mm-gap_command_mm+rod_height_mm
 rod_contact_gap_mm=rod_tip_y_mm-height_at(clampf(arc_x+rod_x_mm,DX,(NX-1)*DX),arc_z)

func publish_field():
 var started:int=Time.get_ticks_usec()
 vof_data=vof_device.read()
 vof_joint=vof_device.read_joint()
 rollback_count=vof_device.retries
 if vof_data.size()!=N*32 or (groove and backing_enabled and vof_joint.size()!=N*4):
  healthy=false;failure_reason="VOF readback size";return
 p.clear();v.clear();origin.clear();vol.clear();h.clear();filler.clear();backing.clear();ever_molten.clear()
 density.clear();surface.clear();bins.clear()
 var total:float=0.0;var energy:float=0.0
 var backing_total:float=0.0;var backing_expected:float=0.0
 backing_melted_mm3=0.0
 supplied_j=0.0;lost_j=0.0;added_volume=0.0;peak_temp=AMBIENT;liquid_count=0;max_velocity=0.0
 for i in range(N):
  var b:int=i*32
  var f:float=vof_data[b]
  var e:float=vof_data[b+1]
  supplied_j+=vof_data[b+28]*CELL_VOL
  lost_j+=vof_data[b+29]*CELL_VOL
  added_volume+=vof_data[b+30]*CELL_VOL
  total+=f*CELL_VOL;energy+=e*CELL_VOL
  if not is_finite(f) or not is_finite(e) or f<-.0001 or f>1.0001 or e<-.0001:
   healthy=false
   failure_reason="VOF unbounded cell %d at %s: fill %.9f enthalpy density %.9f"%( [i,str(coord(i)),f,e] )
   print("VOF BAD CELL | tick ",ticks," | x ",arc_x," | z ",arc_z," | cell ",i," | data ",vof_data.slice(b,b+32))
   for direction in DIRS:
    var q:Vector3i=coord(i)+direction
    if inside(q):
     var j:int=idx(q)*32
     print("VOF BAD NEIGHBOR | ",q," | ",vof_data.slice(j,j+32))
   return
  vof_fill[i]=clampf(f,0.0,1.0);vof_hot[i]=0.0
  if f<=1e-7:continue
  var c:Vector3i=coord(i)
  var enthalpy:float=e/f
  var phase_value:float=phase(enthalpy)
  vof_hot[i]=f*phase_value
  peak_temp=maxf(peak_temp,temperature(enthalpy))
  if phase_value>.01:liquid_count+=1
  max_velocity=maxf(max_velocity,Vector3(vof_data[b+4],vof_data[b+5],vof_data[b+6]).length())
  # Inspection-only proxy samples. Section renderer will read the VOF
  # field directly; these are not advected or supplied to the solver.
  var q:Vector3=(Vector3(c)+Vector3.ONE*.5)*DX
  var j:int=p.size()
  p.append(q);vol.append(f*CELL_VOL);h.append(enthalpy)
  filler.append(1 if vof_data[b+2]/f>.5 else 0)
  backing.append(1 if vof_joint.size()==N*4 and vof_joint[i*4]/f>.5 else 0);ever_molten.append(1 if vof_data[b+3]/f>.5 else 0)
  if vof_joint.size()==N*4:
   backing_total+=vof_joint[i*4]*CELL_VOL
   backing_melted_mm3+=vof_joint[i*4+1]*CELL_VOL
  density[i]=f*CELL_VOL;bins[i]=[j]
  var col:int=c.x+NX*c.z
  if not surface.has(col) or c.y>coord(int(surface[col])).y:surface[col]=i
 topology_count=p.size()
 if vof_joint.size()==N*4:
  for f in backing_initial:backing_expected+=f*CELL_VOL
  backing_volume_error=absf(backing_total-backing_expected)
 mass_error=absf(total-initial_volume-added_volume)
 energy_error=absf(energy-supplied_j+lost_j)
 uncaptured_volume=maxf(0.0,feed_requested-added_volume)
 projection_residual=vof_data[31]
 divergence=projection_residual
 mesh_support_volume_error=mass_error
 if mass_error>.02 or energy_error>.10 or backing_volume_error>.02:
  healthy=false;failure_reason="VOF conservation %.6f mm3 / %.6f J"%[mass_error,energy_error]
 column_data=Surface.columns(vof_fill,vof_hot,NX,NY,NZ,DX,plate_bottom)
 thermal_apply_ms+=(Time.get_ticks_usec()-started)*.001

func advance(dt:float,amps:float,volts:float,rod_ipm:float,diameter_mm:float,pulse:bool,travel_mm_s:float=0.0,preheat_seconds:float=0.0):
 if not healthy or vof_device==null or dt<=0.0:return
 var started:int=Time.get_ticks_usec()
 thermal_sync_ms=0.0;mechanics_ms=0.0;thermal_apply_ms=0.0
 var remaining:float=dt
 var heating:bool=amps>0.0 and volts>0.0
 var dab:float=PI*pow(diameter_mm*.5,2.0)*2.0 if pulse else 0.0
 while remaining>1e-8 and healthy:
  update_electrode_geometry()
  if heating and arc_contact:
   arc_trip_reason="TUNGSTEN CONTACT";arc_trip_gap_mm=arc_gap_mm
   heating=false
  var traveling:bool=heating and arc_elapsed+1e-8>=preheat_seconds
  var velocity_command:float=travel_mm_s if traveling else 0.0
  var limit:float=maxf(0.0,travel_end_mm-arc_x)
  if traveling and limit<1e-7:heating=false;traveling=false;velocity_command=0.0
  var stable_dt:float=minf(CAPILLARY_DT_MAX,.30*DX/maxf(max_velocity,1.0))
  var interval:float=minf(remaining,32.0*stable_dt)
  if heating and not traveling:interval=minf(interval,maxf(1e-8,preheat_seconds-arc_elapsed))
  if velocity_command>0.0:interval=minf(interval,limit/velocity_command)
  actual_amps=amps if heating else 0.0
  if heating and pulse_enabled:
   var cycle:float=fposmod(arc_elapsed*pulse_hz,1.0)
   var peak:bool=cycle<pulse_duty-1e-7
   actual_amps=amps if peak else minf(amps,pulse_background)
   var until:float=((pulse_duty if peak else 1.0)-cycle)/pulse_hz
   if until>1e-8:interval=minf(interval,until)
  if interval<=1e-8:break
  advance_avc(interval,volts,heating)
  if heating and oscillation_enabled:
   arc_z=clampf(JOINT_Z+cross_center_mm+weave_position(weave_time+interval*.5,oscillation_width_mm,oscillation_speed_mm_s,left_dwell,right_dwell),2.0*DX,(NZ-2)*DX)
  var feed:float=PI*pow(diameter_mm*.5,2.0)*rod_ipm*25.4/60.0 if traveling else 0.0
  if heating and dab>0.0:feed+=dab/interval;dab=0.0
  var count:int=clampi(ceili(interval/stable_dt),1,32)
  var geometry:=PackedFloat32Array([plate_bottom,plate_top,root_gap if groove else 0.0,land,tan(deg_to_rad(bevel_deg)),BACKING_WIDTH if groove and backing_enabled else 0.0,BACKING_THICKNESS,JOINT_Z])
  if not vof_device.step(interval/count,DX,G,count,actual_amps,volts,arc_x,arc_z,electrode_y_mm,velocity_command,feed,-1.0,heating,false,rod_x_mm,rod_contact_gap_mm,arc_gap_mm,geometry):
   healthy=false;gpu_error=vof_device.error;failure_reason=gpu_error;break
  thermal_sync_ms+=vof_device.last_ms
  mechanics_ms+=vof_device.last_ms # coupled GPU time, not exclusive
  feed_requested+=feed*interval
  gpu_steps+=count;thermal_steps+=count;physical_steps+=count;thermal_batches+=1
  arc_x+=velocity_command*interval
  if heating:arc_elapsed+=interval
  if heating and oscillation_enabled:weave_time+=interval
  remaining-=interval
  publish_field()
  # Counter indicates batches with liquid observed at readback, not
  # the exact number of liquid-only substeps inside each dispatch.
  if liquid_count>0:motion_batches+=1;motion_gpu_steps+=count
  # The device checks the peak CFL of every actual projected substep
  # and retries the entire physical interval with a smaller timestep.
  # End-of-batch velocity only informs the next interval.
 dropped_time+=maxf(remaining,0.0);ticks+=1
 update_electrode_geometry()
 cost_ms=(Time.get_ticks_usec()-started)*.001

func sample_fill(q:Vector3i)->float:
 if q.x<0 or q.x>=NX or q.y<0 or q.y>=NY or q.z<0 or q.z>=NZ:return 0.0
 return vof_fill[idx(q)]

static func plane_volume(n:Vector3,b:float)->float:
 var a:Vector3=n.abs()
 var lo:float=minf(a.x,minf(a.y,a.z));var hi:float=maxf(a.x,maxf(a.y,a.z))
 var mid:float=a.x+a.y+a.z-lo-hi;var total:float=lo+mid+hi
 if b<=0.0:return 0.0
 if b>=total:return 1.0
 var flip:bool=b>total*.5;var t:float=total-b if flip else b
 var result:float=0.0
 if mid<.00001:result=t/maxf(hi,1e-8)
 elif lo<.00001:
  result=(pow(maxf(t,0.0),2.0)-pow(maxf(t-mid,0.0),2.0)-pow(maxf(t-hi,0.0),2.0)+pow(maxf(t-mid-hi,0.0),2.0))/(2.0*mid*hi)
 else:
  for mask in range(8):
   var v:float=t;var bits:int=0
   for k in range(3):
    if mask&(1<<k):v-=a[k];bits+=1
   result+=(1.0 if bits%2==0 else -1.0)*pow(maxf(v,0.0),3.0)
  result/=6.0*lo*mid*hi
 return clampf(1.0-result if flip else result,0.0,1.0)

func groove_ray_height(x:float,z:float)->float:
 var ix:int=floori(x/DX);var iz:int=floori(z/DX)
 if ix<1 or ix>=NX-1 or iz<1 or iz>=NZ-1:return 0.0
 var ux:float=x/DX-ix;var uz:float=z/DX-iz
 # Exact analytic cut for untouched stock. For changed cells use
 # the local reconstructed PLIC plane instead of averaging the two
 # groove sidewalls into a fictitious closed root.
 var base_top:float=0.0
 var half:float=absf(z-JOINT_Z)
 if half>=root_gap*.5:
  base_top=minf(plate_top,plate_bottom+land+(half-root_gap*.5)/tan(deg_to_rad(bevel_deg)))
 var back_top:float=plate_bottom if backing_enabled and half<BACKING_WIDTH*.5 else 0.0
 for y in range(NY-1,-1,-1):
  var q:=Vector3i(ix,y,iz);var i:int=idx(q);var f:float=vof_fill[i]
  if f<1e-6:continue
  if vof_initial.size()==N*4 and absf(f-vof_initial[i*4])<1e-6 and (vof_data.size()!=N*32 or vof_data[i*32+3]<1e-6):
   var top:float=base_top if y*DX>=plate_bottom-1e-6 else back_top
   var lower:float=plate_bottom if y*DX>=plate_bottom-1e-6 else plate_bottom-BACKING_THICKNESS
   if top>maxf(lower,y*DX)+1e-7:return minf(top,(y+1)*DX)
   continue
  if f>=1.0-1e-6:return (y+1)*DX
  var g:=Vector3(sample_fill(q+Vector3i.RIGHT)-sample_fill(q-Vector3i.RIGHT),sample_fill(q+Vector3i.UP)-sample_fill(q-Vector3i.UP),sample_fill(q+Vector3i.BACK)-sample_fill(q-Vector3i.BACK))
  if g.length_squared()<1e-8:return (float(y)+f)*DX
  var n:Vector3=-g.normalized()
  var a:Vector3=n.abs();var lo:float=0.0;var hi:float=a.x+a.y+a.z
  for k in range(18):
   var mid:float=.5*(lo+hi)
   if plane_volume(n,mid)<f:lo=mid
   else:hi=mid
  var b:float=.5*(lo+hi)-a.x*(ux if n.x>=0.0 else 1.0-ux)-a.z*(uz if n.z>=0.0 else 1.0-uz)
  if b<0.0:continue
  if n.y<=0.0 or a.y<1e-8:return (y+1)*DX
  return (float(y)+clampf(b/a.y,0.0,1.0))*DX
 return 0.0

func height_at(x:float,z:float)->float:
 if groove and vof_fill.size()==N:return groove_ray_height(x,z)
 if column_data.get("valid",false) and x>=DX and x<=(NX-1)*DX and z>=DX and z<=(NZ-1)*DX:
  return Surface.sample(column_data["height"],NX,NZ,x,z,DX)
 return super.height_at(x,z)

func mesh_arrays()->Array:
 if not groove and column_data.get("valid",false):
  var arrays:Array=column_renderer.build(column_data,NX,NZ,DX,plate_top,plate_bottom)
  if not arrays.is_empty():
   column_path_active=true
   return arrays
 if column_path_active:
  mesh_pose_cache.clear();previous_mesh_density.clear();previous_mesh_hot.clear();column_path_active=false
 surface_fallbacks+=1
 column_renderer.history.clear()
 return super.mesh_arrays()

func density_field()->Array:
 return [vof_fill.duplicate(),vof_hot.duplicate()]

func correct_mesh_volume(verts:PackedVector3Array,_norms:PackedVector3Array,_indices:PackedInt32Array,_movable:PackedFloat32Array)->PackedVector3Array:
 # Render the actual transported interface, without a volume-matching
 # vertex displacement that could conceal numerical defects.
 return verts

func presentation():
 var copy=super.presentation()
 copy.vof_fill=vof_fill.duplicate();copy.vof_hot=vof_hot.duplicate()
 copy.vof_data=vof_data.duplicate()
 copy.vof_initial=vof_initial.duplicate();copy.backing_initial=backing_initial.duplicate();copy.vof_joint=vof_joint.duplicate()
 copy.backing_melted_mm3=backing_melted_mm3;copy.backing_volume_error=backing_volume_error;copy.rollback_count=rollback_count
 copy.rod_tip_y_mm=rod_tip_y_mm;copy.rod_contact_gap_mm=rod_contact_gap_mm
 copy.column_data=column_data.duplicate(true);copy.surface_fallbacks=surface_fallbacks;copy.column_path_active=column_path_active
 copy.projection_residual=projection_residual
 copy.using_vof=true
 return copy
