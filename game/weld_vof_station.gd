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
 for i in density:
  vof_initial[i*4]=float(density[i])/CELL_VOL
  vof_fill[i]=vof_initial[i*4]
 initial_density=vof_fill.duplicate()
 feed_requested=0.0
 vof_data.clear()
 column_renderer=Surface.new();surface_fallbacks=0;column_path_active=false
 column_data=Surface.columns(vof_fill,vof_hot,NX,NY,NZ,DX,plate_bottom)
 if use_groove:
  healthy=false;failure_reason="VOF groove contact model not qualified"
 update_electrode_geometry()

func enable_gpu()->bool:
 gpu_requested=true
 if not healthy:return false
 if vof_device!=null:return true
 vof_device=VOF.new()
 if not vof_device.initialize(Vector3i(NX,NY,NZ),vof_initial):
  gpu_error=vof_device.error;failure_reason=gpu_error;healthy=false
  vof_device.close();vof_device=null;return false
 gpu_error="";return true

func close_gpu():
 if vof_device!=null:vof_device.close()
 vof_device=null

func update_electrode_geometry():
 electrode_y_mm=(plate_bottom if groove else plate_top)+gap_command_mm
 arc_foot_y_mm=height_at(arc_x,arc_z)
 arc_gap_mm=electrode_y_mm-arc_foot_y_mm
 arc_sigma_mm=footprint_sigma(arc_gap_mm)
 arc_contact=arc_gap_mm<=.25

func publish_field():
 var started:int=Time.get_ticks_usec()
 vof_data=vof_device.read()
 if vof_data.size()!=N*32:
  healthy=false;failure_reason="VOF readback size";return
 p.clear();v.clear();origin.clear();vol.clear();h.clear();filler.clear();backing.clear();ever_molten.clear()
 density.clear();surface.clear();bins.clear()
 var total:float=0.0;var energy:float=0.0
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
  backing.append(0);ever_molten.append(1 if vof_data[b+3]/f>.5 else 0)
  density[i]=f*CELL_VOL;bins[i]=[j]
  var col:int=c.x+NX*c.z
  if not surface.has(col) or c.y>coord(int(surface[col])).y:surface[col]=i
 topology_count=p.size()
 mass_error=absf(total-initial_volume-added_volume)
 energy_error=absf(energy-supplied_j+lost_j)
 uncaptured_volume=maxf(0.0,feed_requested-added_volume)
 projection_residual=vof_data[31]
 divergence=projection_residual
 mesh_support_volume_error=mass_error
 if mass_error>.02 or energy_error>.10:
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
  var limit:float=maxf(0.0,(NX-3)*DX-arc_x)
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
  if heating and oscillation_enabled:
   arc_z=clampf(JOINT_Z+cross_center_mm+weave_position(weave_time+interval*.5,oscillation_width_mm,oscillation_speed_mm_s,left_dwell,right_dwell),2.0*DX,(NZ-2)*DX)
  var feed:float=PI*pow(diameter_mm*.5,2.0)*rod_ipm*25.4/60.0 if traveling else 0.0
  if heating and dab>0.0:feed+=dab/interval;dab=0.0
  var count:int=clampi(ceili(interval/stable_dt),1,32)
  if not vof_device.step(interval/count,DX,G,count,actual_amps,volts,arc_x,arc_z,electrode_y_mm,velocity_command,feed,-1.0,heating,false,rod_x_mm,rod_height_mm):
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
  if max_velocity*interval/count/DX>.35:
   # Do not pretend the clipped flux is an accurate high-CFL solve.
   healthy=false;failure_reason="VOF advective CFL exceeded"
 dropped_time+=maxf(remaining,0.0);ticks+=1
 update_electrode_geometry()
 cost_ms=(Time.get_ticks_usec()-started)*.001

func height_at(x:float,z:float)->float:
 if column_data.get("valid",false) and x>=DX and x<=(NX-1)*DX and z>=DX and z<=(NZ-1)*DX:
  return Surface.sample(column_data["height"],NX,NZ,x,z,DX)
 return super.height_at(x,z)

func mesh_arrays()->Array:
 if column_data.get("valid",false):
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
 copy.column_data=column_data.duplicate(true);copy.surface_fallbacks=surface_fallbacks
 copy.projection_residual=projection_residual
 copy.using_vof=true
 return copy
