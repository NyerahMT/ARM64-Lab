extends RefCounted
# CPU reference for a particle / finite-volume welding solver.
# Positions mm, velocity mm/s, particle volume mm^3, enthalpy J/mm^3.
# Nonperiodic domain. Particles are the authoritative metal; the temporary
# grid handles thermal exchange and incompressible liquid pressure.
# First-order PIC/FLIP reference, not a calibrated GTAW model or GPU port.
const ThermalGPU=preload("res://weld_particle_thermal_gpu.gd")
const MotionGPU=preload("res://weld_particle_motion_gpu.gd")
const DX:float=.75
const NX:int=84
const NY:int=18
const NZ:int=20
const N:int=NX*NY*NZ
const CELL_VOL:float=DX*DX*DX
const RHO:float=7000.0
const CAP:float=.0171/3.375
const LATENT:float=6.8/3.375
const AMBIENT:float=20.0
const SOLIDUS:float=1370.0
const LIQUIDUS:float=1450.0
const HS:float=CAP*(SOLIDUS-AMBIENT)
const HL:float=CAP*(LIQUIDUS-AMBIENT)+LATENT
const K:float=.025 # W/(mm K), nominal constant stainless conductivity
const GAMMA:float=1.5
# Provisional equilibrium angle; not a measured alloy-specific value.
var contact_angle:float=PI/3.0
var contact_evaluations:int=0
var contact_angle_error:float=0.0
const DGAMMA_DT:float=-.00049
const MU:float=.0076
var projection_residual:float=0.0
var projection_sweeps:int=0
const MUSHY_CONSTANT:float=5e6
var pressure_mobility:Dictionary={}
var support_delta:Dictionary={}
const G:float=9806.65
const DT_MAX:float=.002
# Brackbill explicit capillary bound for 0.75 mm, rho=7000 kg/m3,
# maximum liquid/mushy surface tension approximately 1.54 N/m.
const CAPILLARY_DT_MAX:float=.000390
# Fixed physical packing relaxation time. The prior 0.1/dt term
# increased the imposed divergence whenever CFL reduced the timestep.
const PACKING_RELAX_S:float=.020
const DIRS:Array[Vector3i]=[Vector3i(1,0,0),Vector3i(-1,0,0),Vector3i(0,1,0),Vector3i(0,-1,0),Vector3i(0,0,1),Vector3i(0,0,-1)]
var p:=PackedVector3Array()
var v:=PackedVector3Array()
var origin:=PackedVector3Array()
var vol:=PackedFloat64Array()
var h:=PackedFloat64Array()
var filler:=PackedByteArray()
var ever_molten:=PackedByteArray()
var bins:Dictionary={}
var liquid:Dictionary={}
var solid:Dictionary={}
var weights:Dictionary={}
var old_velocity:Dictionary={}
var velocity:Dictionary={}
var pressure:Dictionary={}
var face_velocity:Dictionary={}
var density:Dictionary={}
var normals:Dictionary={}
var external:Dictionary={}
var cell_heat:Dictionary={}
var cell_temp:Dictionary={}
var surface:Dictionary={}
var arc_exposed:Dictionary={}
var cached_exposure:Dictionary={}
var cached_interception:Dictionary={}
var cached_weight_sum:float=0.0
var cached_incident_sum:float=0.0
var cold_ray_mask:=PackedInt32Array()
var cached_backing_share:float=0.0
var backing_direct_j:float=0.0
var backing_historical_peak:float=20.0
var peak_cell_fill:float=0.0
var peak_cell_index:int=-1
var cached_arc:Vector2=Vector2(INF,INF)
var cached_electrode_y:float=-INF
var cached_revision:int=-1
var material_revision:int=0
var stock_count:int=0
var stock_origins:=PackedVector3Array()
var stock_volumes:=PackedFloat64Array()
var stock_subdivided:=PackedByteArray()
var subdivided_count:int=0
var initial_density:=PackedFloat32Array()
var previous_mesh_density:=PackedFloat32Array()
var previous_mesh_hot:=PackedFloat32Array()
var mesh_vertices:Dictionary={}
var mesh_pose_cache:Dictionary={}
var mesh_support_volume_error:float=0.0
var mesh_reference_volume:float=-1.0
var mesh_volume_residual:float=0.0
var mesh_volume_shift_mm:float=0.0
var mesh_dirty_cubes:int=0
var thermal_gpu
var motion_gpu
var motion_error:String=""
var motion_last_failure:String=""
var motion_region_retries:int=0
var motion_batches:int=0
var motion_gpu_steps:int=0
var motion_cpu_steps:int=0
var motion_attempted:bool=false
var motion_last_ms:float=0.0
var gpu_requested:bool=false
var gpu_attempted:bool=false
var gpu_steps:int=0
var gpu_ms:float=0.0
var thermal_batches:int=0
var thermal_pack_ms:float=0.0
var thermal_apply_ms:float=0.0
var motion_pack_ms:float=0.0
var motion_apply_ms:float=0.0
var dense_mass:=PackedFloat64Array()
var dense_joint:=PackedFloat32Array()
var dense_energy:=PackedFloat64Array()
var dense_thermal:=PackedFloat32Array()
var dense_valid:bool=false
var thermal_epoch:int=0
var cell_epoch:=PackedInt32Array()
var occupied_ids:=PackedInt32Array()
var thermal_steps:int=0
var thermal_sync_ms:float=0.0
var mechanics_ms:float=0.0
# First-order operator split: heat advances on its stable diffusion
# timestep; motion advances independently on its stricter CFL limit.
# Geometry is held only over a bounded thermal coupling interval.
# Explicit conduction stability bound: K*DX/CELL_VOL/CAP per face.
# Even a partially occupied cell has <=6 of those coefficients,
# because face contact is limited by the smaller material volume.
# 6 ms gives a Fourier sum ~0.316, below the explicit limit of 1.
const THERMAL_DT_MAX:float=.006
const MAX_THERMAL_COUPLING_S:float=.008
const MAX_THERMAL_DISPLACEMENT_CELLS:float=.75
var split_thermal:bool=true
var gpu_error:String=""
# Cold stock retains its original particles, mass, composition and heat.
# Only the near-melt band gets mechanical activation work. Exactly warm
# cells and their conductive neighbors remain in the thermal stencil.
const WAKE_C:float=1200.0
const SLEEP_C:float=1100.0
var warm_cells:Dictionary={}
var near_hot:Dictionary={}
var moving_ids:=PackedInt32Array()
var point_cell:=PackedInt32Array()
var topology_count:int=-1
var neighbor_ids:=PackedInt32Array()
var thermal_cells:int=0
var hot_cells:int=0
var relocated_points:int=0
var initial_volume:float=0.0
var added_volume:float=0.0
var supplied_j:float=0.0
var lost_j:float=0.0
var energy_error:float=0.0
var mass_error:float=0.0
var peak_temp:float=AMBIENT
var liquid_count:int=0
var divergence:float=0.0
var max_velocity:float=0.0
var cost_ms:float=0.0
var ticks:int=0
var healthy:bool=true
var failure_reason:String=""
var groove:bool=true
var backing_enabled:bool=true
const BACKING_WIDTH:float=6.0
const BACKING_THICKNESS:float=1.5
var backing:=PackedByteArray()
var root_gap:float=1.0
var land:float=.75
var bevel_deg:float=30.0
var plate_bottom:float=2.25
var plate_top:float=6.75
var rod_pending:float=0.0
var uncaptured_volume:float=0.0
var arc_x:float=4.5
var arc_elapsed:float=0.0
var physical_steps:int=0
const JOINT_Z:float=NZ*DX*.5
var arc_z:float=JOINT_Z
# Fixed machine Y datum: the cold backing surface or plate face.
var gap_command_mm:float=2.0
var electrode_y_mm:float=8.75
var arc_foot_y_mm:float=6.75
var arc_gap_mm:float=2.0
var arc_sigma_mm:float=1.4
var arc_contact:bool=false
var arc_trip_reason:String=""
var arc_trip_gap_mm:float=0.0
var avc_enabled:bool=false
var avc_offset_mm:float=0.0
var avc_filtered_gap_mm:float=2.0
var avc_measured_voltage:float=0.0
var avc_reference_voltage:float=0.0
var travel_end_mm:float=(NX-3)*DX
var cross_center_mm:float=0.0
var rod_x_mm:float=-.9
var rod_height_mm:float=0.0
var pulse_enabled:bool=false
var pulse_background:float=70.0
var pulse_hz:float=1.0
var pulse_duty:float=.5
var oscillation_enabled:bool=false
var oscillation_width_mm:float=2.0
var oscillation_speed_mm_s:float=2.6
var left_dwell:float=0.0
var right_dwell:float=0.0
var weave_time:float=0.0
var actual_amps:float=0.0
var dropped_time:float=0.0

func idx(c:Vector3i)->int:
 return c.x+NX*(c.y+NY*c.z)
func coord(i:int)->Vector3i:
 @warning_ignore("integer_division")
 return Vector3i(i%NX,(i/NX)%NY,i/(NX*NY))
func inside(c:Vector3i)->bool:
 return c.x>=0 and c.x<NX and c.y>=0 and c.y<NY and c.z>=0 and c.z<NZ
func cell(q:Vector3)->Vector3i:
 return Vector3i(floori(q.x/DX),floori(q.y/DX),floori(q.z/DX))
func neighbor(i:int,d:Vector3i)->int:
 var c:Vector3i=coord(i)+d
 return idx(c) if inside(c) else -1

func prepare_connectivity():
 if neighbor_ids.size()==N*6:return
 neighbor_ids.resize(N*6)
 for i in range(N):
  for axis in range(6):neighbor_ids[i*6+axis]=neighbor(i,DIRS[axis])

func adjacent(i:int,axis:int)->int:
 return neighbor_ids[i*6+axis] if i>=0 else -1

func update_thermal_cache(i:int,t:float):
 if t>AMBIENT:warm_cells[i]=true
 else:warm_cells.erase(i)
 if t>=WAKE_C or (near_hot.has(i) and t>=SLEEP_C):near_hot[i]=true
 else:near_hot.erase(i)
static func conductivity(t:float)->float:
 var tk:float=t+273.15
 return .001*lerpf(10.865+.014*tk,5.5357+.0131*tk,clampf((t-SOLIDUS)/(LIQUIDUS-SOLIDUS),0.0,1.0))
static func face_conductance(t:float,tj:float,m:float,mj:float,dt:float,mismatch:float=0.0,bonded:float=0.0)->float:
 var ki:float=conductivity(t);var kj:float=conductivity(tj)
 var contact:float=pow(minf(1.0,minf(m,mj)/CELL_VOL),2.0/3.0)
 var bulk:float=2.0*ki*kj/(ki+kj)*DX*contact
 var resistance:float=mismatch*(1.0-bonded)/maxf(.003*DX*DX*contact,1e-12)
 return minf(1.0/(1.0/maxf(bulk,1e-12)+resistance),.12*minf(m,mj)*CAP/dt)

func temperature(e:float)->float:
 if e<HS:return AMBIENT+e/CAP
 if e<HL:return lerpf(SOLIDUS,LIQUIDUS,(e-HS)/(HL-HS))
 return LIQUIDUS+(e-HL)/CAP
func phase(e:float)->float:
 return clampf((e-HS)/(HL-HS),0.0,1.0)
func append_point(q:Vector3,volume:float,e:float,rod:bool,strip:bool=false):
 p.append(q);origin.append(q);v.append(Vector3.ZERO);vol.append(volume);h.append(e)
 filler.append(1 if rod else 0);ever_molten.append(1 if e>HS else 0);backing.append(1 if strip else 0)
func in_backing(q:Vector3)->bool:
 return groove and backing_enabled and q.y>=plate_bottom-BACKING_THICKNESS and q.y<plate_bottom and absf(q.z-JOINT_Z)<BACKING_WIDTH*.5

func in_stock(q:Vector3)->bool:
 if in_backing(q):return true
 if q.y<plate_bottom or q.y>=plate_top:return false
 if not groove:return true
 var half_open:float=root_gap*.5+maxf(0.0,q.y-plate_bottom-land)*tan(deg_to_rad(bevel_deg))
 return absf(q.z-JOINT_Z)>=half_open

func reset(use_groove:bool=true,use_backing:bool=true):
 groove=use_groove;backing_enabled=use_backing
 p.clear();origin.clear();v.clear();vol.clear();h.clear();filler.clear();ever_molten.clear();backing.clear()
 initial_volume=0.0;added_volume=0.0;supplied_j=0.0;lost_j=0.0;rod_pending=0.0;uncaptured_volume=0.0
 cold_ray_mask.resize(N);cold_ray_mask.fill(0)
 backing_direct_j=0.0;backing_historical_peak=AMBIENT;cached_backing_share=0.0
 energy_error=0.0;mass_error=0.0;peak_temp=AMBIENT;liquid_count=0;divergence=0.0
 max_velocity=0.0;ticks=0;healthy=true;failure_reason="";arc_x=4.5;cost_ms=0.0;dropped_time=0.0;arc_elapsed=0.0;physical_steps=0
 # Integrate partial bevel cells by quadrature, never fill the cut with
 # cold stock. Boundary packets carry fractional physical volume.
 for z in range(1,NZ-1):
  for y in range(1,NY-1):
   for x in range(1,NX-1):
    var center:Vector3=(Vector3(x,y,z)+Vector3.ONE*.5)*DX
    if center.y<plate_bottom-(BACKING_THICKNESS if groove and backing_enabled else 0.0)-DX or center.y>plate_top+DX:continue
    var samples:int=0
    var centroid:=Vector3.ZERO
    var mask:int=0
    for sy in range(4):
     for sz in range(4):
      var q:Vector3=center+Vector3(0.0,(float(sy)+.5-2.0)*DX/4.0,(float(sz)+.5-2.0)*DX/4.0)
      if in_stock(q):samples+=1;centroid+=q;mask|=1<<sz
    cold_ray_mask[idx(Vector3i(x,y,z))]=mask
    if samples>0:
     var volume:float=CELL_VOL*float(samples)/16.0
     var q:Vector3=centroid/float(samples)
     append_point(q,volume,0.0,false,in_backing(q))
     initial_volume+=volume
 stock_count=p.size();initial_density.clear()
 stock_origins=origin.duplicate();stock_volumes=vol.duplicate()
 stock_subdivided.resize(stock_count);stock_subdivided.fill(0);subdivided_count=0
 previous_mesh_density.clear();previous_mesh_hot.clear();mesh_vertices.clear();mesh_pose_cache.clear()
 mesh_reference_volume=-1.0;mesh_volume_residual=0.0;mesh_volume_shift_mm=0.0
 arc_z=JOINT_Z;arc_contact=false;arc_trip_reason="";arc_trip_gap_mm=0.0
 avc_offset_mm=0.0;avc_filtered_gap_mm=gap_command_mm;avc_measured_voltage=0.0;avc_reference_voltage=0.0
 electrode_y_mm=(plate_bottom if groove else plate_top)+gap_command_mm
 rebuild_bins()
 update_electrode_geometry()

func rebuild_bins():
 material_revision+=1
 prepare_connectivity()
 bins.clear();density.clear();cell_heat.clear();cell_temp.clear();surface.clear()
 dense_mass.resize(N);dense_mass.fill(0.0);dense_energy.resize(N);dense_energy.fill(0.0)
 dense_joint.resize(N*2);dense_joint.fill(0.0)
 dense_thermal.resize(N*4);dense_thermal.fill(0.0);dense_valid=true
 cell_epoch.resize(N);cell_epoch.fill(thermal_epoch)
 warm_cells.clear();near_hot.clear();moving_ids.clear()
 point_cell.resize(p.size());point_cell.fill(-1)
 topology_count=p.size()
 for j in range(p.size()):
  var c:Vector3i=cell(p[j])
  if not inside(c):healthy=false;continue
  var i:int=idx(c)
  point_cell[j]=i
  if not bins.has(i):bins[i]=[]
  bins[i].append(j)
  density[i]=float(density.get(i,0.0))+vol[j]
  cell_heat[i]=float(cell_heat.get(i,0.0))+vol[j]*h[j]
  var col:int=c.x+NX*c.z
  if not surface.has(col) or c.y>coord(int(surface[col])).y:surface[col]=i
 occupied_ids=PackedInt32Array(bins.keys())
 for i in occupied_ids:
  var t:float=temperature(float(cell_heat[i])/maxf(float(density[i]),1e-12))
  cell_temp[i]=t;update_thermal_cache(i,t)
  update_dense_cell(i)

func update_dense_cell(i:int):
 if not dense_valid:return
 var mass:float=float(density.get(i,0.0))
 var energy:float=float(cell_heat.get(i,0.0))
 dense_mass[i]=mass;dense_energy[i]=energy
 var k:int=i*4
 dense_thermal[k]=mass;dense_thermal[k+1]=energy;dense_thermal[k+2]=0.0
 dense_thermal[k+3]=energy/mass if mass>0.0 else 0.0
 cell_epoch[i]=thermal_epoch
 update_joint_cell(i)

func update_joint_cell(i:int):
 if not groove or not backing_enabled:return
 var backing_mass:float=0.0;var fused_mass:float=0.0
 var mass:float=float(density.get(i,0.0))
 if mass>0.0:
  for j in bins[i]:
   if backing[j]!=0:backing_mass+=vol[j]
   if ever_molten[j]!=0:fused_mass+=vol[j]
 dense_joint[i*2]=backing_mass/maxf(mass,1e-12)
 dense_joint[i*2+1]=fused_mass/maxf(mass,1e-12)

# GPU heat is authoritative between coupling batches. Materialize cold
# particles only once per frame, or before their bin membership changes.
func materialize_cell(i:int):
 if not dense_valid or i<0 or cell_epoch[i]==thermal_epoch:return
 cell_epoch[i]=thermal_epoch
 if not bins.has(i):return
 var energy:float=dense_thermal[i*4+1]
 if energy==dense_energy[i]:return
 var e:float=energy/dense_mass[i]
 var t:float=temperature(e)
 cell_heat[i]=energy;cell_temp[i]=t;dense_energy[i]=energy
 update_thermal_cache(i,t)
 var frozen:bool=e<HS+.05*(HL-HS)
 var molten:bool=e>HS
 for j in bins[i]:
  h[j]=e
  if molten:ever_molten[j]=1
  if frozen:v[j]=Vector3.ZERO
 if molten:update_joint_cell(i)

func materialize_thermal():
 if not dense_valid:return
 for i in occupied_ids:materialize_cell(i)

func ensure_bins():
 if topology_count!=p.size():rebuild_bins()

# Rebin only actual cell crossings and inserted filler. Frozen particle
# membership never changes just because the torch advances.
func relocate(changed:PackedInt32Array):
 if changed.is_empty():return
 material_revision+=1
 var touched:Dictionary={}
 var cols:Dictionary={}
 var old_size:int=point_cell.size()
 if old_size<p.size():point_cell.resize(p.size())
 var membership_changed:bool=false
 for j in changed:
  var old:int=point_cell[j] if j<old_size else -1
  var c:Vector3i=cell(p[j])
  if not inside(c):healthy=false;continue
  var next:int=idx(c)
  if old==next:continue
  materialize_cell(old);materialize_cell(next)
  if old>=0:
   var members:Array=bins[old];members.erase(j)
   if members.is_empty():
    bins.erase(old);membership_changed=true
   else:bins[old]=members
   touched[old]=true
   var q:Vector3i=coord(old);cols[q.x+NX*q.z]=true
  if not bins.has(next):
   bins[next]=[];membership_changed=true
  bins[next].append(j)
  point_cell[j]=next;touched[next]=true
  cols[c.x+NX*c.z]=true
  relocated_points+=1
 topology_count=p.size()
 if membership_changed:occupied_ids=PackedInt32Array(bins.keys())
 for i in touched:
  if not bins.has(i):
   density.erase(i);cell_heat.erase(i);cell_temp.erase(i);warm_cells.erase(i);near_hot.erase(i)
   update_dense_cell(i)
   continue
  var mass:float=0.0;var energy:float=0.0
  for j in bins[i]:mass+=vol[j];energy+=vol[j]*h[j]
  density[i]=mass;cell_heat[i]=energy
  var t:float=temperature(energy/maxf(mass,1e-12))
  cell_temp[i]=t;update_thermal_cache(i,t);update_dense_cell(i)
 for col in cols:
  surface.erase(col)
  @warning_ignore("integer_division")
  var z:int=col/NX
  var x:int=col%NX
  for y in range(NY-1,-1,-1):
   var i:int=x+NX*(y+NY*z)
   if bins.has(i):surface[col]=i;break

# The identical projected source weights are used by the CPU and GPU.
# Reuse the geometry exposure until the arc or particle occupancy moves.
# An unchanged stock cell has known projected solid occupancy on each
# of the same four sub-rays used to integrate its bevel geometry.
# Deformed material retains the existing conservative volume-fraction
# approximation until a fully reconstructed dynamic optical surface exists.
func stock_ray_mask(i:int)->int:
 if cold_ray_mask.size()!=N or not bins.has(i):return -1
 var members:Array=bins[i]
 if members.size()!=1:return -1
 var j:int=members[0]
 if j>=stock_count or stock_subdivided[j]!=0 or p[j]!=stock_origins[j] or absf(vol[j]-stock_volumes[j])>1e-10:return -1
 return cold_ray_mask[i]

# Provisional conical current/heat footprint. At the original nominal
# 2 mm arc length the Gaussian sigma is 1.4 mm. Shorter/longer arcs
# concentrate/spread the same incident power. Not a plasma-MHD solve.
static func footprint_sigma(gap:float)->float:
 return .2+.6*maxf(gap,.25)

# Provisional voltage/gap response. Adjust the physical torch datum
# with a finite actuator speed, never displace the metal.
func advance_avc(dt:float,volts:float,heating:bool):
 if not heating or dt<=0.0:return
 avc_reference_voltage=volts
 avc_filtered_gap_mm=lerpf(avc_filtered_gap_mm,arc_gap_mm,1.0-exp(-dt/.035))
 avc_measured_voltage=maxf(0.0,volts+.8*(avc_filtered_gap_mm-gap_command_mm))
 if not avc_enabled or arc_contact:return
 var error_mm:float=(avc_reference_voltage-avc_measured_voltage)/.8
 var speed:float=clampf(18.0*error_mm,-5.0,5.0)
 avc_offset_mm=clampf(avc_offset_mm+speed*dt,-3.0,8.0)
 update_electrode_geometry()

# Preserve exact cold bevel and backing intersections even when
# nearby material becomes mobile. Only changed cells use the
# interpolated particle-volume approximation. The old whole-column
# switch replaced the entire root opening with a blurred height field
# as soon as any one packet moved.
func groove_ray_coverage(x:float,z:float,y:float)->float:
 var px:float=x/DX-.5;var pz:float=z/DX-.5
 var bx:int=floori(px);var bz:int=floori(pz)
 var cy:int=floori(y/DX)
 var value:float=0.0
 var cold_hit:float=1.0 if in_stock(Vector3(x,y,z)) else 0.0
 for zz in range(2):
  for xx in range(2):
   var cx:int=bx+xx;var cz:int=bz+zz
   if not inside(Vector3i(cx,cy,cz)):continue
   var i:int=idx(Vector3i(cx,cy,cz))
   if not bins.has(i):continue
   var w:float=(1.0-absf(px-cx))*(1.0-absf(pz-cz))
   var coverage:float=cold_hit if stock_ray_mask(i)>=0 else fraction(i)
   value+=w*coverage
 return value

func groove_axis_height(x:float,z:float)->float:
 # Evaluate at subcell ray midpoints, consistent with the cold stock
 # integration. Do not infer metal above an open root from sidewall
 # cells that the axial ray never intersects.
 for sy in range(NY*4-1,-1,-1):
  var y:float=(float(sy)+.5)*DX*.25
  if groove_ray_coverage(x,z,y)>=.5:
   return (float(sy)+1.0)*DX*.25
 return plate_bottom-BACKING_THICKNESS if backing_enabled else 0.0

func update_electrode_geometry():
 electrode_y_mm=(plate_bottom if groove else plate_top)+gap_command_mm+avc_offset_mm
 arc_foot_y_mm=groove_axis_height(arc_x,arc_z) if groove else height_at(arc_x,arc_z)
 arc_gap_mm=electrode_y_mm-arc_foot_y_mm
 arc_sigma_mm=footprint_sigma(arc_gap_mm)
 arc_contact=arc_gap_mm<=.25

func source_weights(power:float)->Dictionary:
 if power<=0.0:
  arc_exposed.clear()
  return {}
 update_electrode_geometry()
 var current_arc:=Vector2(arc_x,arc_z)
 if cached_revision==material_revision and cached_arc==current_arc and cached_electrode_y==electrode_y_mm:
  arc_exposed=cached_interception.duplicate()
  return cached_exposure
 var exposure:Dictionary={}
 var weight_sum:float=0.0
 var incident_sum:float=0.0
 var interception:Dictionary={}
 # Gaussian angular quadrature starts at the physical tungsten tip.
 # Trace each ray down through the actual cold cut or dynamic metal.
 # The incident sum includes rays escaping the coupon: no reallocation.
 # Resolve the narrow transverse root opening at quarter-sigma
 # spacing while retaining half-sigma longitudinal spacing. The
 # incident sum includes every ray, so refinement adds no energy.
 var transverse_samples:int=12 if groove else 6
 var transverse_spacing:float=.25 if groove else .5
 for rz in range(-transverse_samples,transverse_samples+1):
  for rx in range(-6,7):
   var direction:=Vector2(float(rx)*.5,float(rz)*transverse_spacing)
   var beam:float=exp(-.5*direction.length_squared())
   incident_sum+=beam
   if arc_contact:continue
   var transmission:float=1.0
   var prior:int=-1
   var sy_start:int=mini(NY*2-1,floori(electrode_y_mm/(DX*.5)))
   for sy in range(sy_start,-1,-1):
    var y:float=(float(sy)+.5)*DX*.5
    if y>=electrode_y_mm:continue
    # Intersect the flat stock surface at its actual height, not at
    # the midpoint of the first subsurface sampling slab. The latter
    # artificially broadens the incident Gaussian even on cold plate.
    var ray_y:float=y
    if not groove and y<plate_top and y+DX*.5>=plate_top and electrode_y_mm>plate_top:
     ray_y=plate_top-1e-5
    var lateral:Vector2=current_arc+direction*footprint_sigma(electrode_y_mm-ray_y)
    var q:=Vector3(lateral.x,ray_y,lateral.y)
    var c:Vector3i=cell(q)
    if not inside(c):break
    var i:int=idx(c)
    if not bins.has(i):continue
    var mask:int=stock_ray_mask(i)
    var coverage:float=0.0
    if mask>=0:
     coverage=1.0 if in_stock(q) else 0.0
    else:
     if i==prior:continue
     coverage=fraction(i)
    prior=i
    var intercepted:float=transmission*coverage
    if intercepted>1e-6:
     var w:float=beam*intercepted
     exposure[i]=float(exposure.get(i,0.0))+w
     weight_sum+=w
     interception[i]=maxf(float(interception.get(i,0.0)),intercepted)
    transmission*=1.0-coverage
    if transmission<1e-6:break
 cached_exposure=exposure;cached_interception=interception
 cached_incident_sum=maxf(incident_sum,1e-12)
 cached_backing_share=0.0
 if groove and backing_enabled and weight_sum>1e-12:
  for i in exposure:cached_backing_share+=float(exposure[i])*float(dense_joint[i*2])/weight_sum
 cached_weight_sum=weight_sum;cached_revision=material_revision;cached_arc=current_arc;cached_electrode_y=electrode_y_mm
 arc_exposed=interception.duplicate()
 return cached_exposure

func enable_gpu()->bool:
 gpu_requested=true
 if gpu_attempted:return thermal_gpu!=null and thermal_gpu.ready
 gpu_attempted=true
 thermal_gpu=ThermalGPU.new()
 if not thermal_gpu.initialize(N):
  gpu_error=thermal_gpu.error
  thermal_gpu=null
  return false
 gpu_error=""
 return true

func close_gpu():
 if motion_gpu!=null:motion_gpu.close()
 motion_gpu=null
 if thermal_gpu!=null:thermal_gpu.close()
 thermal_gpu=null

# CPU material positions remain authoritative. GPU runs one or several
# heat steps, then publishes the conservative cell enthalpies.
# A multi-step cold batch is accepted only if no cell crossed solidus.
func gpu_heat_step(dt:float,power:float,steps:int=1,cold_only:bool=false)->bool:
 if thermal_gpu==null or not thermal_gpu.ready:return false
 var pack_start:int=Time.get_ticks_usec()
 var exposure:Dictionary=source_weights(power)
 var effective_power:float=power*clampf(cached_weight_sum/maxf(cached_incident_sum,1e-12),0.0,1.0) if not exposure.is_empty() else 0.0
 if not dense_valid:rebuild_bins()
 var weights:=PackedFloat32Array();weights.resize(N)
 for i in exposure:weights[i]=float(exposure[i])/cached_weight_sum
 thermal_pack_ms+=float(Time.get_ticks_usec()-pack_start)*.001
 var output:PackedFloat32Array=thermal_gpu.solve(dense_thermal,weights,NX,NY,NZ,dt,DX,CELL_VOL,effective_power,CAP,HS,HL,K,steps,dense_joint)
 var apply_start:int=Time.get_ticks_usec()
 gpu_ms=thermal_gpu.last_ms
 if output.size()!=N*4:
  gpu_error=thermal_gpu.error if not thermal_gpu.error.is_empty() else "GPU thermal output size mismatch"
  close_gpu();return false
 var loss_total:float=0.0
 var input:float=effective_power*dt*steps
 var initial_energy:float=0.0;var final_energy:float=0.0
 var hot:=PackedInt32Array()
 var peak_e:float=0.0
 var sleep_e:float=CAP*(SLEEP_C-AMBIENT)
 for i in occupied_ids:
  var j:int=i*4
  var energy:float=output[j+1]
  var loss:float=output[j+2]
  if not is_finite(energy) or energy<0.0 or not is_finite(loss):
   gpu_error="GPU thermal nonfinite energy";close_gpu();return false
  if cold_only and output[j+3]>=HS:return false
  initial_energy+=dense_thermal[j+1];final_energy+=energy;loss_total+=loss
  var e:float=energy/dense_mass[i]
  if groove and backing_enabled and dense_joint[i*2]>0.0:backing_historical_peak=maxf(backing_historical_peak,temperature(e))
  if e>peak_e:
   peak_e=e;peak_cell_index=i;peak_cell_fill=dense_mass[i]/CELL_VOL
  if e>=sleep_e or near_hot.has(i):hot.append(i)
 # The device resets its own batch-history channels on the next
 # dispatch. Keep the readback array itself rather than copying fields.
 if absf(final_energy-initial_energy-input+loss_total)>.002:
  gpu_error="GPU thermal conservation tolerance exceeded";close_gpu();return false
 supplied_j+=input;lost_j+=loss_total
 backing_direct_j+=input*cached_backing_share
 dense_thermal=output;thermal_epoch+=1
 peak_temp=temperature(peak_e);thermal_cells=hot.size()
 for i in hot:materialize_cell(i)
 gpu_steps+=steps;thermal_steps+=steps;thermal_batches+=1
 thermal_sync_ms+=gpu_ms;thermal_apply_ms+=float(Time.get_ticks_usec()-apply_start)*.001
 return true

func heat_step(dt:float,power:float):
 if gpu_requested and gpu_heat_step(dt,power):return
 materialize_thermal()
 var delta:Dictionary={}
 var exposure:Dictionary=source_weights(power)
 var weight_sum:float=cached_weight_sum if not exposure.is_empty() else 0.0
 var input:float=power*dt*clampf(weight_sum/maxf(cached_incident_sum,1e-12),0.0,1.0) if weight_sum>0.0 else 0.0
 supplied_j+=input
 backing_direct_j+=input*cached_backing_share
 # Exact sparse conduction: ambient/ambient faces have zero flux.
 # Include every warm cell and its occupied one-ring neighbors, no
 # temperature cutoff for diffusion into colder base material.
 var work:Dictionary=exposure.duplicate()
 for i in warm_cells:
  work[i]=true
  for axis in range(6):
   var j:int=adjacent(i,axis)
   if bins.has(j):work[j]=true
 thermal_cells=work.size()
 # Compute each conductive face exactly once.
 for i in work:
  var t:float=cell_temp[i]
  for axis in [0,2,4]:
   var j:int=adjacent(i,axis)
   if not bins.has(j):continue
   var tj:float=cell_temp[j]
   if tj==t:continue
   var mismatch:float=absf(dense_joint[i*2]-dense_joint[j*2])
   var bonded:float=maxf(minf(dense_joint[i*2+1],dense_joint[j*2+1]),minf(clampf((t-SOLIDUS)/(LIQUIDUS-SOLIDUS),0.0,1.0),clampf((tj-SOLIDUS)/(LIQUIDUS-SOLIDUS),0.0,1.0)))
   var q:float=face_conductance(t,tj,float(density[i]),float(density[j]),dt,mismatch,bonded)*(tj-t)*dt
   delta[i]=float(delta.get(i,0.0))+q
   delta[j]=float(delta.get(j,0.0))-q
 # Loss and source are evaluated after assembling the conservative
 # conductive flux. No cold thermal volume is deleted.
 for i in work:
  var t:float=cell_temp[i]
  var exposed:float=0.0
  var area:float=pow(clampf(float(density[i])/CELL_VOL,0.0,1.0),2.0/3.0)
  if t>AMBIENT:
   for axis in range(6):
    var j:int=adjacent(i,axis)
    var other_area:float=pow(clampf(float(density.get(j,0.0))/CELL_VOL,0.0,1.0),2.0/3.0)
    exposed+=maxf(0.0,area-other_area)
  var tk:float=t+273.15
  var loss:float=(.35*5.670374419e-8*(pow(tk,4.0)-pow(AMBIENT+273.15,4.0))+15.0*(t-AMBIENT))*DX*DX*1e-6*exposed*dt
  loss=minf(maxf(loss,0.0),maxf(0.0,float(cell_heat[i])+float(delta.get(i,0.0))))
  lost_j+=loss
  delta[i]=float(delta.get(i,0.0))-loss+input*float(exposure.get(i,0.0))/maxf(weight_sum,1e-12)
 peak_temp=AMBIENT
 for i in delta:
  var mass:float=density[i]
  var e:float=(float(cell_heat[i])+float(delta[i]))/mass
  if e<-.000001 or not is_finite(e):healthy=false
  e=maxf(0.0,e)
  var t:float=temperature(e)
  cell_heat[i]=e*mass;cell_temp[i]=t;update_thermal_cache(i,t)
  update_dense_cell(i)
  for j in bins[i]:
   h[j]=e
   if e>HS:ever_molten[j]=1
   if phase(e)<.05:v[j]=Vector3.ZERO
  peak_temp=maxf(peak_temp,t)
  if groove and backing_enabled and dense_joint[i*2]>0.0:backing_historical_peak=maxf(backing_historical_peak,t)

func inject_rod(dt:float,rod_ipm:float,diameter_mm:float,pulse:bool):
 # Pending volume represents a fractional material packet, not a
 # reservoir of rod that can later teleport into the molten pool.
 var incoming:float=PI*pow(diameter_mm*.5,2.0)*(rod_ipm*25.4/60.0*dt+(2.0 if pulse else 0.0))
 rod_pending+=incoming
 if not pulse and rod_pending>CELL_VOL*.5:
  uncaptured_volume+=rod_pending-CELL_VOL*.5
  rod_pending=CELL_VOL*.5
 if rod_pending<CELL_VOL*.125:return
 # Contact-limited capture: search actual liquid near the rod tip.
 # Incoming cold metal shares the receiving bin enthalpy; no free heat.
 var best:int=-1
 var distance:float=3.0*3.0
 var target_x:float=clampf(arc_x+rod_x_mm,DX,(NX-1)*DX)
 var target_y:float=height_at(target_x,arc_z)+rod_height_mm
 for i in near_hot:
  var q:Vector3=(Vector3(coord(i))+Vector3.ONE*.5)*DX
  var col:int=coord(i).x+NX*coord(i).z
  if not arc_exposed.has(i) and int(surface.get(col,-1))!=i:continue
  var j:int=bins[i][0]
  if phase(h[j])<.15:continue
  var dist:float=Vector3(q.x-target_x,q.y+DX*.5-target_y,q.z-arc_z).length_squared()
  # Positive height must reach the molten surface; no remote capture.
  if target_y>q.y+DX*1.5:continue
  if dist<distance:distance=dist;best=i
 if best<0:
  uncaptured_volume+=rod_pending;rod_pending=0.0
  return
 # Spread the cold rod packet only into touching, exposed molten cells.
 # Available enthalpy limits how much can melt without freezing the
 # receiving material. A single small cell no longer rejects the whole
 # packet when adjacent liquid has sufficient energy.
 var receivers:=PackedInt32Array([best])
 var best_c:Vector3i=coord(best)
 for axis in range(6):
  var i:int=adjacent(best,axis)
  if i<0 or not bins.has(i) or not near_hot.has(i):continue
  var c:Vector3i=coord(i)
  var col:int=c.x+NX*c.z
  if not arc_exposed.has(i) and int(surface.get(col,-1))!=i:continue
  if phase(float(cell_heat[i])/float(density[i]))<.15:continue
  if (Vector3(c-best_c)*DX).length()>DX+.001:continue
  receivers.append(i)
 var remaining:float=minf(rod_pending,CELL_VOL*.5)
 var added:=PackedInt32Array()
 var target_phase:float=HS+.05*(HL-HS)
 for i in receivers:
  if remaining<1e-8:break
  var mass:float=density[i]
  var energy:float=cell_heat[i]
  var capacity:float=maxf(0.0,energy/target_phase-mass)
  var amount:float=minf(remaining,capacity)
  if amount<CELL_VOL*.015:continue
  var mixed:float=energy/(mass+amount)
  var q:=Vector3.ZERO
  var momentum:=Vector3.ZERO
  var live_mass:float=0.0
  for j in bins[i]:
   if phase(h[j])>=.05:
    q+=p[j]*vol[j];momentum+=v[j]*vol[j];live_mass+=vol[j]
   h[j]=mixed
  var c:Vector3i=coord(i)
  var lower:Vector3=Vector3(c)*DX
  var upper:Vector3=lower+Vector3.ONE*DX
  q=q/live_mass if live_mass>1e-9 else (lower+upper)*.5
  # Deposit against the existing pool, not at a fixed detached point.
  q.x=clampf(target_x,lower.x+.1*DX,upper.x-.1*DX)
  q.y=clampf(q.y+.12*DX,lower.y+.1*DX,upper.y-.1*DX)
  q.z=clampf(arc_z,lower.z+.1*DX,upper.z-.1*DX)
  append_point(q,amount,mixed,true)
  var j:int=p.size()-1
  # Inelastic incorporation of a cold packet: preserve the receiving
  # liquid's momentum, including the newly added mass.
  var mixture_velocity:Vector3=momentum/(live_mass+amount) if live_mass>1e-9 else Vector3.ZERO
  if live_mass>1e-9:
   for old_j in bins[i]:
    if v[old_j]!=Vector3.ZERO:v[old_j]*=live_mass/(live_mass+amount)
  v[j]=mixture_velocity
  added.append(j)
  remaining-=amount;rod_pending-=amount;added_volume+=amount
 relocate(added)
 if rod_pending>CELL_VOL*.5:
  uncaptured_volume+=rod_pending-CELL_VOL*.5;rod_pending=CELL_VOL*.5

func fraction(i:int)->float:
 return clampf(float(density.get(i,0.0))/CELL_VOL,0.0,1.0)
func support_volume(i:int)->float:
 return maxf(0.0,float(density.get(i,0.0))+float(support_delta.get(i,0.0)))

func smooth_support(i:int)->float:
 if i<0:return 0.0
 var q:float=.5*clampf(support_volume(i)/CELL_VOL,0.0,1.0)
 for axis in range(6):
  var j:int=adjacent(i,axis)
  if j>=0:q+=clampf(support_volume(j)/CELL_VOL,0.0,1.0)/12.0
 return q

func normal_at(i:int)->Vector3:
 if i<0:return Vector3.ZERO
 var grad:=Vector3(smooth_support(adjacent(i,0))-smooth_support(adjacent(i,1)),smooth_support(adjacent(i,2))-smooth_support(adjacent(i,3)),smooth_support(adjacent(i,4))-smooth_support(adjacent(i,5)))
 return -grad.normalized()

func rebuild_pressure_support():
 support_delta.clear()
 for i in near_hot:
  for j in bins[i]:
   if phase(h[j])<.05:continue
   support_delta[i]=float(support_delta.get(i,0.0))-vol[j]
   var q:Vector3=p[j]/DX-Vector3.ONE*.5
   var b:=Vector3i(floori(q.x),floori(q.y),floori(q.z))
   var f:Vector3=q-Vector3(b)
   var ids:=PackedInt32Array()
   var shares:=PackedFloat64Array()
   var total:float=0.0
   for z in range(2):
    for y in range(2):
     for x in range(2):
      var c:Vector3i=b+Vector3i(x,y,z)
      if not inside(c):continue
      var w:float=(f.x if x==1 else 1.0-f.x)*(f.y if y==1 else 1.0-f.y)*(f.z if z==1 else 1.0-f.z)
      ids.append(idx(c));shares.append(w);total+=w
   for k in range(ids.size()):
    var n:int=ids[k]
    support_delta[n]=float(support_delta.get(n,0.0))+vol[j]*shares[k]/maxf(total,1e-12)
func is_wall(i:int)->bool:
 return i<0 or (bins.has(i) and not liquid.has(i))

# Refine only newly mobile stock packets. Each original cell is
# quadrature-integrated into two transverse halves and two axial halves.
# This is material-point refinement, not a finer pressure/heat grid.
func subdivide_mobile_stock():
 if stock_count<=0 or p.size()<stock_count:return
 var candidates:=PackedInt32Array()
 for i in near_hot:
  for j in bins[i]:
   if j<stock_count and stock_subdivided[j]==0 and phase(h[j])>=.05 and vol[j]>.25*CELL_VOL and p[j]==stock_origins[j]:candidates.append(j)
 var appended:=PackedInt32Array()
 for j in candidates:
  stock_subdivided[j]=1
  var c:Vector3i=cell(stock_origins[j])
  var center:Vector3=(Vector3(c)+Vector3.ONE*.5)*DX
  var locations:=PackedVector3Array()
  var volumes:=PackedFloat64Array()
  for half in range(2):
   var sum:=Vector3.ZERO;var samples:int=0
   for sy in range(4):
    for sz in range(half*2,half*2+2):
     var q:Vector3=center+Vector3(0.0,(float(sy)+.5-2.0)*DX/4.0,(float(sz)+.5-2.0)*DX/4.0)
     if in_stock(q):sum+=q;samples+=1
   if samples<=0:continue
   for sign_x in [-1.0,1.0]:
    locations.append(sum/float(samples)+Vector3(sign_x*DX*.25,0,0))
    volumes.append(CELL_VOL*float(samples)/32.0)
  if locations.size()<2:
   stock_subdivided[j]=0;continue
  var mass:float=0.0
  for volume in volumes:mass+=volume
  if absf(mass-vol[j])>1e-9:
   stock_subdivided[j]=0;continue
  var energy:float=h[j];var speed:Vector3=v[j];var strip:bool=backing[j]!=0
  var was_melted:int=ever_molten[j]
  p[j]=locations[0];origin[j]=locations[0];vol[j]=volumes[0]
  for k in range(1,locations.size()):
   append_point(locations[k],volumes[k],energy,false,strip)
   var last:int=p.size()-1
   v[last]=speed;ever_molten[last]=was_melted
   appended.append(last)
  subdivided_count+=1
 relocate(appended)

static func adhesion_normal(n:Vector3,wall_normal:Vector3,air_direction:Vector3,theta:float)->Vector3:
 if wall_normal.length_squared()<1e-10 or air_direction.length_squared()<1e-10:return n
 var nw:Vector3=wall_normal.normalized()
 var tangent:Vector3=n-nw*n.dot(nw)
 if tangent.length_squared()<1e-10:tangent=air_direction-nw*air_direction.dot(nw)
 if tangent.length_squared()<1e-10:return n
 return nw*cos(theta)+tangent.normalized()*sin(theta)

func contact_normal(i:int,n:Vector3)->Vector3:
 var nw:=Vector3.ZERO;var air:=Vector3.ZERO
 for axis in range(6):
  var j:int=adjacent(i,axis)
  if j<0:continue
  if is_wall(j):nw-=Vector3(DIRS[axis])*fraction(j)
  elif not liquid.has(j):air+=Vector3(DIRS[axis])
 return adhesion_normal(n,nw,air,contact_angle)

func classify():
 subdivide_mobile_stock()
 rebuild_pressure_support()
 liquid.clear();solid.clear();old_velocity.clear();velocity.clear();weights.clear()
 moving_ids.clear()
 hot_cells=near_hot.size()
 for i in near_hot:
  var mv:float=0.0
  var sv:float=0.0
  var momentum:=Vector3.ZERO
  for j in bins[i]:
   var f:float=phase(h[j])
   if f>=.05:
    mv+=vol[j];momentum+=v[j]*vol[j]
   else:sv+=vol[j];v[j]=Vector3.ZERO
  # Resolved frozen material is an impermeable obstacle; cells with
  # both phases use a mushy mobility approximation at this resolution.
  if sv>1e-9 and mv<sv:solid[i]=true
  elif mv>1e-9:
   liquid[i]=true;old_velocity[i]=momentum/mv;weights[i]=mv
   for j in bins[i]:
    if phase(h[j])>=.05:moving_ids.append(j)
  if not liquid.has(i):
   for j in bins[i]:v[j]=Vector3.ZERO
 # Deposit particle momentum to surrounding liquid grid nodes with the
 # same trilinear weights used by grid-to-particle interpolation.
 var momentum_grid:Dictionary={}
 var mass_grid:Dictionary={}
 for j in moving_ids:
  var q:Vector3=p[j]/DX-Vector3.ONE*.5
  var base:=Vector3i(floori(q.x),floori(q.y),floori(q.z))
  var f:Vector3=q-Vector3(base)
  for z in range(2):
   for y in range(2):
    for x in range(2):
     var c:Vector3i=base+Vector3i(x,y,z)
     if not inside(c):continue
     var i:int=idx(c)
     if not liquid.has(i):continue
     var w:float=(f.x if x==1 else 1.0-f.x)*(f.y if y==1 else 1.0-f.y)*(f.z if z==1 else 1.0-f.z)*vol[j]
     momentum_grid[i]=Vector3(momentum_grid.get(i,Vector3.ZERO))+v[j]*w
     mass_grid[i]=float(mass_grid.get(i,0.0))+w
 for i in liquid:
  if float(mass_grid.get(i,0.0))>1e-12:old_velocity[i]=Vector3(momentum_grid[i])/float(mass_grid[i])
 liquid_count=liquid.size()

func face_key(i:int,axis:int)->int:
 return i*6+axis
# Material-space density reconstruction: compact trilinear kernel at
# cell centers. The interface is extracted from the resulting continuous
# scalar field, not a height map; holes and suspended root are representable.
const CORNERS:Array[Vector3i]=[Vector3i(0,0,0),Vector3i(1,0,0),Vector3i(1,1,0),Vector3i(0,1,0),Vector3i(0,0,1),Vector3i(1,0,1),Vector3i(1,1,1),Vector3i(0,1,1)]
const EDGES:Array[Vector2i]=[Vector2i(0,1),Vector2i(1,2),Vector2i(2,3),Vector2i(3,0),Vector2i(4,5),Vector2i(5,6),Vector2i(6,7),Vector2i(7,4),Vector2i(0,4),Vector2i(1,5),Vector2i(2,6),Vector2i(3,7)]
func local_pos(q:Vector3)->Vector3:
 return (q-Vector3(NX*DX*.5,plate_top,NZ*DX*.5))*(.08/1.5)
# Quadratic B-spline particle reconstruction. Three sample nodes per
# axis give continuous first derivatives and partition of unity.
# Normalize clipped boundary support to preserve material volume.
func splat_field(field:PackedFloat32Array,q_mm:Vector3,amount:float):
 var q:Vector3=q_mm/DX-Vector3.ONE*.5
 var b:=Vector3i(floori(q.x+.5),floori(q.y+.5),floori(q.z+.5))
 var f:Vector3=q-Vector3(b)
 var wx:=Vector3(.5*pow(.5-f.x,2),.75-f.x*f.x,.5*pow(.5+f.x,2))
 var wy:=Vector3(.5*pow(.5-f.y,2),.75-f.y*f.y,.5*pow(.5+f.y,2))
 var wz:=Vector3(.5*pow(.5-f.z,2),.75-f.z*f.z,.5*pow(.5+f.z,2))
 var norm:float=1.0
 if b.x<1 or b.x>=NX-1 or b.y<1 or b.y>=NY-1 or b.z<1 or b.z>=NZ-1:
  var sx:float=0.0;var sy:float=0.0;var sz:float=0.0
  for k in range(3):
   if b.x+k-1>=0 and b.x+k-1<NX:sx+=wx[k]
   if b.y+k-1>=0 and b.y+k-1<NY:sy+=wy[k]
   if b.z+k-1>=0 and b.z+k-1<NZ:sz+=wz[k]
  norm=maxf(sx*sy*sz,1e-12)
 var scale:float=amount/norm
 for z in range(3):
  var iz:int=b.z+z-1
  if iz<0 or iz>=NZ:continue
  for y in range(3):
   var iy:int=b.y+y-1
   if iy<0 or iy>=NY:continue
   var base:int=NX*(iy+NY*iz)
   var yz:float=wy[y]*wz[z]*scale
   for x in range(3):
    var ix:int=b.x+x-1
    if ix>=0 and ix<NX:field[base+ix]+=wx[x]*yz

func density_field()->Array:
 var f:=PackedFloat32Array();f.resize(N)
 var hot:=PackedFloat32Array();hot.resize(N)
 var count:int=stock_count if p.size()>=stock_count else 0
 if count>0:
  if initial_density.size()!=N:
   initial_density.resize(N);initial_density.fill(0.0)
   for j in range(count):splat_field(initial_density,stock_origins[j],stock_volumes[j]/CELL_VOL)
  f=initial_density.duplicate()
 for j in range(p.size()):
  var amount:float=vol[j]/CELL_VOL
  if j>=count:splat_field(f,p[j],amount)
  elif stock_subdivided[j]!=0 or p[j]!=stock_origins[j]:
   splat_field(f,stock_origins[j],-stock_volumes[j]/CELL_VOL);splat_field(f,p[j],amount)
  var live:float=phase(h[j])
  if live>0.0:splat_field(hot,p[j],amount*live)
 var total:float=0.0
 for value in f:total+=value
 mesh_support_volume_error=absf(total*CELL_VOL-(initial_volume+added_volume))
 return [f,hot]

func emit_quad(indices:PackedInt32Array,verts:PackedVector3Array,a:int,b:int,c:int,d:int,outward:Vector3):
 if mini(mini(a,b),mini(c,d))<0:return
 if (verts[b]-verts[a]).cross(verts[c]-verts[a]).dot(outward)>0.0:
  indices.append_array(PackedInt32Array([a,c,b,a,d,c]))
 else:indices.append_array(PackedInt32Array([a,b,c,a,c,d]))

func update_surface_cube(base:int,f:PackedFloat32Array,hot:PackedFloat32Array):
 var c:Vector3i=coord(base)
 var values:=PackedFloat32Array();values.resize(8)
 var mask:int=0
 var live:float=0.0
 var occupied:float=0.0
 for k in range(8):
  var i:int=idx(c+CORNERS[k])
  values[k]=f[i]
  if values[k]>=.5:mask|=1<<k
  live+=hot[i];occupied+=maxf(f[i],0.0)
 if mask==0 or mask==255:
  mesh_vertices.erase(base);return
 var sum:=Vector3.ZERO;var hits:int=0
 for edge in EDGES:
  var a:int=edge.x;var b:int=edge.y
  if (values[a]>=.5)==(values[b]>=.5):continue
  var t:float=(.5-values[a])/(values[b]-values[a])
  sum+=Vector3(CORNERS[a]).lerp(Vector3(CORNERS[b]),t);hits+=1
 if hits==0:
  mesh_vertices.erase(base);return
 var n:Vector3=-Vector3(values[1]+values[2]+values[5]+values[6]-values[0]-values[3]-values[4]-values[7],values[2]+values[3]+values[6]+values[7]-values[0]-values[1]-values[4]-values[5],values[4]+values[5]+values[6]+values[7]-values[0]-values[1]-values[2]-values[3]).normalized()
 mesh_vertices[base]=[local_pos((Vector3(c)+Vector3.ONE*.5+sum/float(hits))*DX),n if n.length_squared()>.001 else Vector3.UP,Color(.43,.45,.47,clampf(live/maxf(occupied,1e-6),0.0,1.0))]

# Correct the enclosed *mesh* volume relative to the cold mesh baseline.
# Never alter solver particles, fill empty cells, or change topology here.
# The reference isolates intrinsic cold surface-net discretization error.
func correct_mesh_volume(verts:PackedVector3Array,norms:PackedVector3Array,indices:PackedInt32Array,movable:PackedFloat32Array)->PackedVector3Array:
 const SCALE:float=.08/1.5
 var unit_volume:float=SCALE*SCALE*SCALE
 var signed_volume:float=0.0
 for k in range(0,indices.size(),3):
  signed_volume+=verts[indices[k]].dot(verts[indices[k+1]].cross(verts[indices[k+2]]))/6.0
 if mesh_reference_volume<0.0 and added_volume<=1e-9 and subdivided_count==0:
  mesh_reference_volume=absf(signed_volume)/unit_volume
 if mesh_reference_volume<0.0:return verts
 var orientation:float=1.0 if signed_volume>=0.0 else -1.0
 var goal:float=orientation*(mesh_reference_volume+added_volume)*unit_volume
 mesh_volume_shift_mm=0.0
 var displacement:=PackedFloat32Array();displacement.resize(verts.size())
 for iteration in range(3):
  var error:float=goal-signed_volume
  if absf(error)/unit_volume<.05:break
  var gradient:=PackedVector3Array();gradient.resize(verts.size())
  for k in range(0,indices.size(),3):
   var a:int=indices[k];var b:int=indices[k+1];var c:int=indices[k+2]
   if movable[a]>0.0:gradient[a]+=verts[b].cross(verts[c])/6.0
   if movable[b]>0.0:gradient[b]+=verts[c].cross(verts[a])/6.0
   if movable[c]>0.0:gradient[c]+=verts[a].cross(verts[b])/6.0
  var slope:float=0.0
  for i in range(verts.size()):
   if movable[i]>0.0:slope+=gradient[i].dot(norms[i])*movable[i]
  if absf(slope)<1e-8:break
  var delta:float=clampf(error/slope,-.10*DX*SCALE,.10*DX*SCALE)
  for i in range(verts.size()):
   if movable[i]<=0.0:continue
   var shift:float=delta*movable[i]
   verts[i]+=norms[i]*shift;displacement[i]+=shift
   mesh_volume_shift_mm=maxf(mesh_volume_shift_mm,absf(displacement[i])/SCALE)
  signed_volume=0.0
  for k in range(0,indices.size(),3):
   signed_volume+=verts[indices[k]].dot(verts[indices[k+1]].cross(verts[indices[k+2]]))/6.0
 mesh_volume_residual=absf(goal-signed_volume)/unit_volume
 return verts

func mesh_arrays()->Array:
 var fields:Array=density_field()
 var f:PackedFloat32Array=fields[0]
 var hot:PackedFloat32Array=fields[1]
 var dirty:Dictionary={}
 if previous_mesh_density.size()!=N:
  mesh_vertices.clear()
  for z in range(NZ-1):
   for y in range(NY-1):
    for x in range(NX-1):dirty[x+NX*(y+NY*z)]=true
 else:
  # A changed scalar sample can affect at most eight adjacent cubes.
  # Preserve every untouched frozen vertex exactly; no cold mesh scan.
  for i in range(N):
   if f[i]==previous_mesh_density[i] and hot[i]==previous_mesh_hot[i]:continue
   var c:Vector3i=coord(i)
   for k in CORNERS:
    var b:Vector3i=c-k
    if b.x>=0 and b.y>=0 and b.z>=0 and b.x<NX-1 and b.y<NY-1 and b.z<NZ-1:dirty[idx(b)]=true
 for i in dirty:update_surface_cube(i,f,hot)
 previous_mesh_density=f;previous_mesh_hot=hot
 mesh_dirty_cubes=dirty.size()
 var ids:=PackedInt32Array();ids.resize(N);ids.fill(-1)
 var verts:=PackedVector3Array()
 var norms:=PackedVector3Array()
 var colors:=PackedColorArray()
 var indices:=PackedInt32Array()
 var movable:=PackedFloat32Array()
 var mixed:Array=mesh_vertices.keys()
 mixed.sort()
 for i in mixed:
  var entry:Array=mesh_vertices[i]
  ids[i]=verts.size()
  verts.append(entry[0]);norms.append(entry[1]);colors.append(entry[2])
  var changed:float=0.0
  if initial_density.size()==N:
   var c:Vector3i=coord(i)
   for corner in CORNERS:
    var j:int=idx(c+corner)
    changed=maxf(changed,absf(f[j]-initial_density[j]))
  movable.append(clampf(changed/.10,0.0,1.0))
 for i in mixed:
  var c:Vector3i=coord(i)
  var filled:bool=f[i]>=.5
  var sign_dir:float=1.0 if filled else -1.0
  if c.y>0 and c.z>0 and filled!=(f[i+1]>=.5):
   emit_quad(indices,verts,ids[i],ids[i-NX],ids[i-NX-NX*NY],ids[i-NX*NY],Vector3.RIGHT*sign_dir)
  if c.x>0 and c.z>0 and filled!=(f[i+NX]>=.5):
   emit_quad(indices,verts,ids[i],ids[i-NX*NY],ids[i-1-NX*NY],ids[i-1],Vector3.UP*sign_dir)
  if c.x>0 and c.y>0 and filled!=(f[i+NX*NY]>=.5):
   emit_quad(indices,verts,ids[i],ids[i-1],ids[i-1-NX],ids[i-NX],Vector3.BACK*sign_dir)
 var a:Array=[]
 if not indices.is_empty():
  verts=correct_mesh_volume(verts,norms,indices,movable)
  # Cube IDs survive re-indexing. Interpolate only persistent surface
  # vertices; new topology is never extrapolated or invented.
  var previous_xy:=PackedVector2Array();var previous_z_phase:=PackedVector2Array()
  var next_pose:Dictionary={}
  for k in range(mixed.size()):
   var id:int=mixed[k]
   var current:=Vector4(verts[k].x,verts[k].y,verts[k].z,colors[k].a)
   var prior:Vector4=mesh_pose_cache.get(id,current)
   previous_xy.append(Vector2(prior.x,prior.y));previous_z_phase.append(Vector2(prior.z,prior.w))
   next_pose[id]=current
  mesh_pose_cache=next_pose
  a.resize(Mesh.ARRAY_MAX);a[Mesh.ARRAY_VERTEX]=verts;a[Mesh.ARRAY_NORMAL]=norms;a[Mesh.ARRAY_COLOR]=colors;a[Mesh.ARRAY_INDEX]=indices
  a[Mesh.ARRAY_TEX_UV]=previous_xy;a[Mesh.ARRAY_TEX_UV2]=previous_z_phase
 return a

func face_mobility(i:int,j:int)->float:
 if is_wall(j):return 0.0
 var mi:float=pressure_mobility[i]
 if not liquid.has(j):return mi
 var mj:float=pressure_mobility[j]
 return 2.0*mi*mj/maxf(mi+mj,1e-12)

static func liquid_viscosity(c:float)->float:
 return .0076*exp(5500.0*(1.0/(maxf(c,1435.0)+273.15)-1.0/1708.15))

func velocity_gradient(i:int,axis:int)->Vector3:
 var u:Vector3=old_velocity[i]
 var a:int=adjacent(i,axis*2)
 var b:int=adjacent(i,axis*2+1)
 var plus:Vector3=old_velocity[a] if liquid.has(a) else (-u if is_wall(a) else u)
 var minus:Vector3=old_velocity[b] if liquid.has(b) else (-u if is_wall(b) else u)
 return (plus-minus)/(2.0*DX)

func viscous_flux(i:int,j:int,a:int)->Vector3:
 var u:Vector3=old_velocity[i]
 var mui:float=liquid_viscosity(float(cell_temp[i]))
 if is_wall(j):return -2.0*mui*u/DX
 if not liquid.has(j):return Vector3.ZERO
 var other:Vector3=old_velocity[j]
 var muj:float=liquid_viscosity(float(cell_temp[j]))
 var muf:float=2.0*mui*muj/(mui+muj)
 @warning_ignore("integer_division")
 var ax:int=a/2
 var signv:float=1.0 if a%2==0 else -1.0
 var transpose:=Vector3.ZERO
 for k in range(3):
  if k==ax:transpose[k]=(other[k]-u[k])/DX
  else:transpose[k]=signv*.5*(velocity_gradient(i,k)[ax]+velocity_gradient(j,k)[ax])
 return muf*((other-u)/DX+transpose)

func packing_target(i:int)->float:
 var interior:bool=true
 for axis in range(6):
  var j:int=adjacent(i,axis)
  if not is_wall(j) and support_volume(j)/CELL_VOL<.85:interior=false
 var error:float=support_volume(i)/CELL_VOL-1.0
 return clampf(error if interior else maxf(error,0.0),-.25,.25)*DX/PACKING_RELAX_S

func pressure_step(dt:float,amps:float):
 pressure_mobility.clear()
 face_velocity.clear();pressure.clear();external.clear();normals.clear()
 if liquid.is_empty():return
 var alpha:float=dt*1e6/(RHO*DX)
 for i in liquid:
  var u:Vector3=old_velocity[i]
  # Gravity and nominal phase-dependent mushy resistance.
  var cell_e:float=float(cell_heat[i])/maxf(float(density[i]),1e-12)
  var f:float=phase(cell_e)
  var drag:float=MUSHY_CONSTANT*(1.0-f)*(1.0-f)/(f*f*f+.001)/RHO
  pressure_mobility[i]=1.0/(1.0+drag*dt)
  var stress:=Vector3.ZERO
  var grad:=Vector3.ZERO
  var t:float=temperature(cell_e)
  var exposed:bool=false
  for axis in range(6):
   var j:int=adjacent(i,axis)
   stress+=viscous_flux(i,j,axis)
   if not is_wall(j) and not liquid.has(j):exposed=true
   var tj:float=float(cell_temp.get(j,t))
   grad+=Vector3(DIRS[axis])*(tj-t)/(2.0*DX)
  var normal:Vector3=contact_normal(i,normal_at(i))
  normals[i]=normal
  var tangent:Vector3=grad-normal*grad.dot(normal)
  var shear:Vector3=tangent*(DGAMMA_DT*1000.0) if exposed else Vector3.ZERO
  # Viscous momentum diffusion and thermocapillary surface traction.
  # The latter is applied over one resolved control-volume thickness.
  var accel:Vector3=Vector3.DOWN*G+stress*(1e6/(RHO*DX))+shear*(1e6/(RHO*DX))
  velocity[i]=(u+accel*dt)*float(pressure_mobility[i])
  pressure[i]=0.0
 for i in liquid:
  var u:Vector3=velocity[i]
  var norm:Vector3=normals[i]
  var curvature:float=0.0
  for axis in range(6):
   var j:int=adjacent(i,axis)
   if not normals.has(j):normals[j]=normal_at(j)
   if j>=0:curvature+=(norm if is_wall(j) else Vector3(normals[j])).dot(Vector3(DIRS[axis]))
  curvature=clampf(curvature/(2.0*DX*.001),-2.0/(DX*.001),2.0/(DX*.001))
  var q:Vector3=(Vector3(coord(i))+Vector3.ONE*.5)*DX
  var r2:float=Vector2(q.x-arc_x,q.z-arc_z).length_squared()
  var sigma:float=footprint_sigma(electrode_y_mm-q.y-DX*.5)
  var arc:float=1.25663706212e-6*amps*amps/(8.0*PI*PI*pow(sigma*.001,2.0))*exp(-r2/(2.0*sigma*sigma)) if electrode_y_mm>q.y+DX*.5 and not arc_contact else 0.0
  for axis in range(6):
   var j:int=adjacent(i,axis)
   var direction:Vector3=Vector3(DIRS[axis])
   var key:int=face_key(i,axis)
   var speed:float=0.0
   if not is_wall(j):
    speed=u.dot(direction)
    if liquid.has(j):speed=.5*(u+Vector3(velocity[j])).dot(direction)
    else:
     var gamma:float=maxf(.6,GAMMA+DGAMMA_DT*(float(cell_temp[i])-LIQUIDUS))
     external[key]=gamma*curvature+(arc*maxf(norm.y,0.0) if axis==2 else 0.0)
   face_velocity[key]=speed
 # Assemble the identical oriented-face Jacobi system once, then
 # perform all 24 sweeps on packed numeric rows. Air Dirichlet and
 # solid Neumann boundaries, pressure RHS and drift term are unchanged.
 var cells:=PackedInt32Array()
 var row_by_cell:Dictionary={}
 for i in liquid:
  row_by_cell[i]=cells.size();cells.append(i)
 var count_rows:int=cells.size()
 var links:=PackedInt32Array();links.resize(count_rows*6);links.fill(-1)
 var coeff:=PackedFloat64Array();coeff.resize(count_rows*6)
 var rhs:=PackedFloat64Array();rhs.resize(count_rows)
 var inv_diag:=PackedFloat64Array();inv_diag.resize(count_rows)
 var p0:=PackedFloat64Array();p0.resize(count_rows)
 var colors:=PackedInt32Array();colors.resize(count_rows)
 var rhs_scale:float=1.0
 for row in range(count_rows):
  var i:int=cells[row]
  var div:float=0.0;var count:float=0.0;var boundary:float=0.0
  for axis in range(6):
   var j:int=adjacent(i,axis)
   if is_wall(j):continue
   var key:int=face_key(i,axis)
   var mobility:float=face_mobility(i,j)
   coeff[row*6+axis]=mobility
   div+=float(face_velocity[key]);count+=mobility
   if row_by_cell.has(j):links[row*6+axis]=int(row_by_cell[j])
   else:boundary+=mobility*float(external.get(key,0.0))
  var target:float=packing_target(i)
  rhs[row]=boundary-(div-target)/alpha
  rhs_scale=maxf(rhs_scale,absf(rhs[row]))
  var c:Vector3i=coord(i)
  colors[row]=(c.x+c.y+c.z)&1
  inv_diag[row]=1.0/count if count>0.0 else 0.0
 var residual:float=0.0
 for iteration in range(64):
  for color in range(2):
   for row in range(count_rows):
    if colors[row]!=color:continue
    var sum:float=rhs[row]
    var base:int=row*6
    for axis in range(6):
     var j:int=links[base+axis]
     if j>=0:sum+=coeff[base+axis]*p0[j]
    p0[row]=lerpf(p0[row],sum*inv_diag[row],1.35)
  if iteration%4==3:
   residual=0.0
   for row in range(count_rows):
    if inv_diag[row]<=0.0:continue
    var sum:float=rhs[row]
    var base:int=row*6
    for axis in range(6):
     var j:int=links[base+axis]
     if j>=0:sum+=coeff[base+axis]*p0[j]
    residual=maxf(residual,absf(sum-p0[row]/inv_diag[row])/rhs_scale)
   projection_sweeps+=4
   if residual<.005:break
 projection_residual=maxf(projection_residual,residual)
 for row in range(count_rows):pressure[cells[row]]=p0[row]
 divergence=0.0
 for i in liquid:
  var corrected:=Vector3.ZERO
  var div:float=0.0
  for axis in range(6):
   var j:int=adjacent(i,axis)
   var key:int=face_key(i,axis)
   var speed:float=0.0
   if not is_wall(j):
    var pj:float=float(pressure[j]) if liquid.has(j) else float(external.get(key,0.0))
    speed=float(face_velocity[key])-alpha*face_mobility(i,j)*(pj-float(pressure[i]))
   face_velocity[key]=speed
   div+=speed;corrected+=Vector3(DIRS[axis])*speed*.5
  velocity[i]=corrected
  var target:float=packing_target(i)
  divergence=maxf(divergence,absf(div-target)/DX)

func sample(q:Vector3,field:Dictionary,fallback:Vector3)->Vector3:
 var pos:Vector3=q/DX-Vector3.ONE*.5
 var base:=Vector3i(floori(pos.x),floori(pos.y),floori(pos.z))
 var f:Vector3=pos-Vector3(base)
 var value:=Vector3.ZERO
 var weight:float=0.0
 for z in range(2):
  for y in range(2):
   for x in range(2):
    var c:Vector3i=base+Vector3i(x,y,z)
    if not inside(c):continue
    var i:int=idx(c)
    if not field.has(i):continue
    var w:float=(f.x if x==1 else 1.0-f.x)*(f.y if y==1 else 1.0-f.y)*(f.z if z==1 else 1.0-f.z)
    value+=Vector3(field[i])*w;weight+=w
 return value/weight if weight>1e-8 else fallback

# Conservative numerical remap, not a physical repulsion force.
# Pair corrections preserve volume-weighted centroid and leave energy,
# momentum, material identity, and bin membership untouched.
func regularize_pair(a:int,b:int,i:int):
 if idx(cell(p[a]))!=i or idx(cell(p[b]))!=i or phase(h[a])<.5 or phase(h[b])<.5:return
 var ma:float=vol[a];var mb:float=vol[b]
 var d:Vector3=p[a]-p[b]
 var dist:float=d.length()
 var spacing:float=.325*(pow(ma,1.0/3.0)+pow(mb,1.0/3.0))
 if dist>=spacing:return
 var shift:Vector3=(d/dist if dist>1e-7 else Vector3.RIGHT)*minf(.025*DX,.25*(spacing-dist))
 var qa:Vector3=p[a]+shift*(mb/(ma+mb))
 var qb:Vector3=p[b]-shift*(ma/(ma+mb))
 if inside(cell(qa)) and inside(cell(qb)) and idx(cell(qa))==i and idx(cell(qb))==i:
  p[a]=qa;p[b]=qb

# Reconstruct the projected normal flux inside a cell. The analytical
# divergence equals the pressure projection's finite-volume divergence.
func transport_velocity(q:Vector3,i:int)->Vector3:
 var f:Vector3=(q/DX-Vector3(coord(i))).clamp(Vector3.ZERO,Vector3.ONE)
 return Vector3(lerpf(-float(face_velocity[face_key(i,1)]),float(face_velocity[face_key(i,0)]),f.x),lerpf(-float(face_velocity[face_key(i,3)]),float(face_velocity[face_key(i,2)]),f.y),lerpf(-float(face_velocity[face_key(i,5)]),float(face_velocity[face_key(i,4)]),f.z))

func advect(dt:float):
 max_velocity=0.0
 var changed:=PackedInt32Array()
 for j in moving_ids:
  var here:int=idx(cell(p[j]))
  if not liquid.has(here):v[j]=Vector3.ZERO;continue
  var pic:Vector3=sample(p[j],velocity,Vector3.ZERO)
  var old:Vector3=sample(p[j],old_velocity,Vector3.ZERO)
  var flip:Vector3=v[j]+pic-old
  var blend:float=.75
  for axis in range(6):
   var neighbor:int=adjacent(here,axis)
   if not is_wall(neighbor) and not liquid.has(neighbor):blend=.25
  var speed:Vector3=pic.lerp(flip,blend*float(pressure_mobility.get(here,1.0)))
  # CFL bound for the reference; excess velocity is reported by the
  # caller through the adaptive time step, not silently integrated.
  var transport:Vector3=transport_velocity(p[j],here)
  var midpoint:Vector3=p[j]+.5*dt*transport
  var mc:Vector3i=cell(midpoint)
  if inside(mc) and liquid.has(idx(mc)):transport=transport_velocity(midpoint,idx(mc))
  var next:Vector3=p[j]+transport*dt
  for axis in range(3):
   var candidate:Vector3=p[j]
   candidate[axis]=next[axis]
   var c:Vector3i=cell(candidate)
   if not inside(c) or is_wall(idx(c)):
    speed[axis]=0.0;transport[axis]=0.0
   else:p[j]=candidate
  v[j]=speed
  # CFL is based on accepted particle velocity, not a rejected collision.
  max_velocity=maxf(max_velocity,maxf(speed.length(),transport.length()))
  if idx(cell(p[j]))!=here:changed.append(j)
 for i in liquid:
  if phase(float(cell_heat[i])/float(density[i]))<.5:continue
  var ids:Array=bins[i]
  for a in range(ids.size()):
   for b in range(a+1,mini(ids.size(),a+13)):regularize_pair(ids[a],ids[b],i)
 relocate(changed)

# Return accepted mechanical step count, or -1 for an untouched CPU fallback.
# Static stock contributes mass, energy and collision boundaries but never
# participates in the moving-particle buffer.
func gpu_motion_step(dt:float,amps:float,travel:float,full_region:bool=false)->int:
 subdivide_mobile_stock()
 var ids:=PackedInt32Array()
 var lo:=Vector3i(NX,NY,NZ)
 var hi:=Vector3i(-1,-1,-1)
 for i in near_hot:
  for j in bins[i]:
   if phase(h[j])<.05:continue
   ids.append(j)
   var c:Vector3i=cell(p[j])
   lo=Vector3i(mini(lo.x,c.x),mini(lo.y,c.y),mini(lo.z,c.z))
   hi=Vector3i(maxi(hi.x,c.x),maxi(hi.y,c.y),maxi(hi.z,c.z))
 if ids.is_empty():
  liquid_count=0;max_velocity=0.0
  return maxi(1,ceili(dt/DT_MAX))
 if not motion_attempted:
  motion_attempted=true
  motion_gpu=MotionGPU.new()
  if not motion_gpu.initialize(Vector3i(NX,NY,NZ)):
   motion_error=motion_gpu.error;motion_gpu=null
 if motion_gpu==null:return -1
 var pad:int=4+ceili(dt*max_velocity/DX)
 lo=Vector3i(maxi(0,lo.x-pad),maxi(0,lo.y-pad),maxi(0,lo.z-pad))
 hi=Vector3i(mini(NX-1,hi.x+pad),mini(NY-1,hi.y+pad),mini(NZ-1,hi.z+pad))
 if full_region:
  lo=Vector3i.ZERO;hi=Vector3i(NX-1,NY-1,NZ-1)
 var dims:Vector3i=hi-lo+Vector3i.ONE
 var pack_start:int=Time.get_ticks_usec()
 # Row copies avoid per-voxel Vector3i construction and dictionary lookups.
 # Dense thermal records are [mass, energy, zero, specific enthalpy].
 var fixed32:=PackedFloat32Array()
 for z in range(lo.z,hi.z+1):
  for y in range(lo.y,hi.y+1):
   var first:int=(lo.x+NX*(y+NY*z))*4
   fixed32.append_array(dense_thermal.slice(first,first+dims.x*4))
 var moving_mass:Dictionary={}
 var moving_energy:Dictionary={}
 var data:=PackedByteArray();data.resize(ids.size()*48)
 for row in range(ids.size()):
  var j:int=ids[row];var q:Vector3=p[j];var speed:Vector3=v[j]
  var c:Vector3i=cell(q)-lo
  var k:int=(c.x+dims.x*(c.y+dims.y*c.z))*4
  moving_mass[k]=float(moving_mass.get(k,0.0))+vol[j]
  moving_energy[k]=float(moving_energy.get(k,0.0))+vol[j]*h[j]
  var b:int=row*48
  data.encode_float(b,q.x);data.encode_float(b+4,q.y);data.encode_float(b+8,q.z);data.encode_float(b+12,vol[j])
  data.encode_float(b+16,speed.x);data.encode_float(b+20,speed.y);data.encode_float(b+24,speed.z);data.encode_float(b+28,h[j])
 for k in moving_mass:
  # Subtract in float64 from the exact CPU aggregate, not the rounded
  # upload. A fully mobile cell must not acquire phantom frozen mass.
  @warning_ignore("integer_division")
  var local:int=k/4
  @warning_ignore("integer_division")
  var y:int=(local/dims.x)%dims.y
  @warning_ignore("integer_division")
  var z:int=local/(dims.x*dims.y)
  var i:int=lo.x+local%dims.x+NX*(lo.y+y+NY*(lo.z+z))
  var remaining:float=dense_mass[i]-float(moving_mass[k])
  fixed32[k]=maxf(0.0,remaining) if remaining>1e-9 else 0.0
  fixed32[k+1]=maxf(0.0,dense_energy[i]-float(moving_energy[k])) if remaining>1e-9 else 0.0
 motion_pack_ms+=float(Time.get_ticks_usec()-pack_start)*.001
 var output:Dictionary=motion_gpu.solve(data,fixed32,dims,lo,ids.size(),dt,DX,max_velocity,amps,arc_x,arc_z,travel,CELL_VOL,CAP,HS,HL,contact_angle,electrode_y_mm,arc_contact)
 if output.is_empty():
  motion_error=motion_gpu.error
  motion_last_failure=motion_error
  # A retry starts from the untouched CPU material state. Only accept
  # completed finite GPU results; do not silently skip physics.
  if not full_region and dims!=Vector3i(NX,NY,NZ):
   motion_region_retries+=1
   return gpu_motion_step(dt,amps,travel,true)
  motion_gpu.close();motion_gpu=null
  return -1
 var apply_start:int=Time.get_ticks_usec()
 var bytes:PackedByteArray=output["points"]
 var new_pos:=PackedVector3Array();new_pos.resize(ids.size())
 var new_vel:=PackedVector3Array();new_vel.resize(ids.size())
 for row in range(ids.size()):
  var b:int=row*48
  var q:=Vector3(bytes.decode_float(b),bytes.decode_float(b+4),bytes.decode_float(b+8))
  var speed:=Vector3(bytes.decode_float(b+16),bytes.decode_float(b+20),bytes.decode_float(b+24))
  if not q.is_finite() or not speed.is_finite() or not inside(cell(q)):
   motion_error="Invalid mechanical result";motion_last_failure=motion_error
   return -1
  var c:Vector3i=cell(q)
  if (lo.x>0 and c.x<=lo.x) or (hi.x<NX-1 and c.x>=hi.x) or (lo.y>0 and c.y<=lo.y) or (hi.y<NY-1 and c.y>=hi.y) or (lo.z>0 and c.z<=lo.z) or (hi.z<NZ-1 and c.z>=hi.z):
   motion_error="Active region boundary reached at %s (lo %s hi %s)"%[c,lo,hi]
   motion_last_failure=motion_error
   if not full_region:
    motion_region_retries+=1
    return gpu_motion_step(dt,amps,travel,true)
   return -1
  new_pos[row]=q;new_vel[row]=speed
 var changed:=PackedInt32Array()
 for row in range(ids.size()):
  var j:int=ids[row]
  if cell(p[j])!=cell(new_pos[row]):changed.append(j)
  p[j]=new_pos[row];v[j]=new_vel[row]
 relocate(changed)
 max_velocity=float(output["speed"])
 # Refresh liquid-count telemetry without repeating the momentum gather.
 var live_cells:Dictionary={}
 for j in ids:
  var i:int=idx(cell(p[j]))
  live_cells[i]=float(live_cells.get(i,0.0))+vol[j]
 liquid_count=0
 for i in live_cells:
  if float(live_cells[i])*2.0>=float(density[i])-1e-9:liquid_count+=1
 var accepted:int=output["steps"]
 motion_gpu_steps+=accepted;motion_batches+=1;motion_last_ms=motion_gpu.last_ms
 contact_evaluations+=int(output["contacts"]);contact_angle_error=maxf(contact_angle_error,float(output["angle_error"]))
 projection_residual=maxf(projection_residual,float(output["pressure_residual"]));projection_sweeps+=int(output["pressure_sweeps"])
 motion_error=""
 motion_apply_ms+=float(Time.get_ticks_usec()-apply_start)*.001
 return accepted

static func weave_position(seconds:float,width:float,speed:float,left:float,right:float)->float:
 if width<=.0001:return 0.0
 var traverse:float=width/maxf(speed,.01)
 var t:float=fposmod(seconds+left+traverse*.5,maxf(.001,2.0*traverse+left+right))
 if t<left:return -width*.5
 t-=left
 if t<traverse:return -width*.5+width*t/traverse
 t-=traverse
 if t<right:return width*.5
 return width*.5-width*(t-right)/traverse

func configure_operator(c:Dictionary):
 avc_enabled=bool(c.get("avc",false))
 gap_command_mm=clampf(float(c.get("gap_mm",2.0)),.25,8.0)
 cross_center_mm=float(c.get("cross",0.0))
 rod_x_mm=float(c.get("rod_x",-.9));rod_height_mm=float(c.get("rod_y",0.0))
 pulse_enabled=bool(c.get("pulse",false));pulse_background=float(c.get("background",70.0))
 pulse_hz=maxf(.1,float(c.get("pps",1.0)));pulse_duty=clampf(float(c.get("duty",.5)),.05,.95)
 oscillation_enabled=bool(c.get("osc",false));oscillation_width_mm=float(c.get("width",2.0))
 oscillation_speed_mm_s=float(c.get("osc_speed",2.6));left_dwell=float(c.get("left",0.0));right_dwell=float(c.get("right",0.0))
 arc_z=clampf(JOINT_Z+cross_center_mm+(weave_position(weave_time,oscillation_width_mm,oscillation_speed_mm_s,left_dwell,right_dwell) if oscillation_enabled else 0.0),2.0*DX,(NZ-2)*DX)

func advance_split(dt:float,amps:float,volts:float,rod_ipm:float,diameter_mm:float,pulse:bool,travel_mm_s:float,preheat_seconds:float):
 if not healthy:return
 var started:int=Time.get_ticks_usec()
 ensure_bins();relocated_points=0
 thermal_sync_ms=0.0;mechanics_ms=0.0
 thermal_pack_ms=0.0;thermal_apply_ms=0.0;motion_pack_ms=0.0;motion_apply_ms=0.0
 var left:float=dt
 var steps:int=0
 var heating:bool=amps>0.0 and volts>0.0
 var pulse_pending:bool=pulse
 while left>1e-8 and steps<96 and healthy:
  var traveling:bool=heating and arc_elapsed+1e-8>=preheat_seconds
  var interval:float=minf(left,MAX_THERMAL_COUPLING_S)
  # Bound the splitting error by limiting motion relative to the grid.
  # Heat diffusion uses its own <=6 ms stable explicit substeps.
  interval=minf(interval,MAX_THERMAL_DISPLACEMENT_CELLS*DX/maxf(max_velocity,1.0))
  if heating and not traveling:interval=minf(interval,preheat_seconds-arc_elapsed)
  if traveling and travel_mm_s>0.0:
   var remaining_travel:float=maxf(0.0,travel_end_mm-arc_x)
   if remaining_travel<1e-7:
    # Stop heat and feed at the programmed endpoint, even inside a job.
    heating=false;traveling=false;amps=0.0;volts=0.0;rod_ipm=0.0;pulse_pending=false
   else:interval=minf(interval,minf(.25*DX,remaining_travel)/travel_mm_s)
  # Split precisely at pulse transitions. Advance weave on simulated time,
  # not render time. The joint geometry remains centered at JOINT_Z.
  actual_amps=amps if heating else 0.0
  if heating and pulse_enabled:
   var phase_s:float=fposmod(arc_elapsed*pulse_hz,1.0)
   var peak:bool=phase_s<pulse_duty-1e-7
   actual_amps=amps if peak else minf(amps,pulse_background)
   var until:float=((pulse_duty if peak else 1.0)-phase_s)/pulse_hz
   if until>1e-8:interval=minf(interval,until)
  if interval<=1e-8:break
  if heating and oscillation_enabled:
   arc_z=clampf(JOINT_Z+cross_center_mm+weave_position(weave_time+interval*.5,oscillation_width_mm,oscillation_speed_mm_s,left_dwell,right_dwell),2.0*DX,(NZ-2)*DX)
  var count:int=maxi(1,ceili(interval/THERMAL_DT_MAX))
  var heat_dt:float=interval/count
  # Time-center the moving source without advancing the mechanical
  # state before its heat has been applied. All deposited energy is
  # accounted for on the same interval as the subsequent transport.
  var old_x:float=arc_x
  if traveling:arc_x=minf(travel_end_mm,old_x+travel_mm_s*interval*.5)
  update_electrode_geometry()
  advance_avc(interval,volts,heating)
  if heating and arc_contact:
   arc_trip_reason="TUNGSTEN CONTACT";arc_trip_gap_mm=arc_gap_mm
   heating=false;traveling=false;amps=0.0;actual_amps=0.0;volts=0.0;rod_ipm=0.0;pulse_pending=false
  var ok:bool=gpu_heat_step(heat_dt,.60*actual_amps*volts,count)
  if not ok:
   for k in range(count):heat_step(heat_dt,.60*actual_amps*volts)
  arc_x=old_x
  var mechanical_left:float=interval
  var mechanics_started:int=Time.get_ticks_usec()
  # Feed once per bounded coupling interval. GPU retains the full
  # mechanical CFL substeps; CPU owns mass/enthalpy accounting.
  if (traveling and rod_ipm>0.0) or (heating and pulse_pending):
   inject_rod(interval,rod_ipm if traveling else 0.0,diameter_mm,pulse_pending)
  pulse_pending=false
  var accepted:int=gpu_motion_step(interval,actual_amps,travel_mm_s if traveling else 0.0)
  if accepted>0:
   if traveling:arc_x=minf(travel_end_mm,arc_x+travel_mm_s*interval)
   if heating:arc_elapsed+=interval
   physical_steps+=accepted;steps+=accepted
   mechanical_left=0.0
  if accepted<0:
   motion_last_failure=motion_error
   print("MOTION FALLBACK | ",motion_last_failure," | interval ",interval," | max velocity ",max_velocity)
   materialize_thermal()
  # Complete the thermal interval before applying the outer budget:
  # never advance heat farther than material transport.
  while mechanical_left>1e-8 and healthy:
   var sub:float=minf(mechanical_left,minf(CAPILLARY_DT_MAX if not near_hot.is_empty() else DT_MAX,.35*DX/maxf(max_velocity,1.0)))
   classify();pressure_step(sub,actual_amps);advect(sub)
   motion_cpu_steps+=1
   if traveling:arc_x=minf(travel_end_mm,arc_x+travel_mm_s*sub)
   if heating:arc_elapsed+=sub
   mechanical_left-=sub;steps+=1;physical_steps+=1
   # Reject a numerically runaway state rather than hanging the worker.
   if steps>256 or not is_finite(max_velocity):healthy=false;break
  mechanics_ms+=float(Time.get_ticks_usec()-mechanics_started)*.001
  if heating and oscillation_enabled:weave_time+=interval
  left-=interval
 dropped_time+=maxf(left,0.0);ticks+=1
 check_conservation(started)

func check_conservation(start:int):
 materialize_thermal()
 var total:float=0.0;var energy:float=0.0
 for j in range(p.size()):
  total+=vol[j];energy+=vol[j]*h[j]
  if not p[j].is_finite() or not v[j].is_finite() or not is_finite(h[j]):
   healthy=false;failure_reason="Nonfinite particle %d"%j
 mass_error=absf(total-initial_volume-added_volume)
 energy_error=absf(energy-(supplied_j-lost_j))
 if not is_finite(mass_error) or mass_error>1e-5:
  healthy=false;failure_reason="Material volume error %.9f mm3"%mass_error
 if not is_finite(energy_error) or energy_error>.02:
  healthy=false;failure_reason="Enthalpy error %.9f J"%energy_error
 if not healthy:
  if failure_reason.is_empty():failure_reason="Numerical state rejected"
  print("WELD STATE FAIL | ",failure_reason," | mass mm3 ",mass_error," | heat J ",energy_error," | arc x ",arc_x," | GPU heat ",gpu_error," | GPU motion ",motion_last_failure)
 cost_ms=(Time.get_ticks_usec()-start)*.001

func advance(dt:float,amps:float,volts:float,rod_ipm:float,diameter_mm:float,pulse:bool,travel_mm_s:float=0.0,preheat_seconds:float=0.0):
 if gpu_requested and thermal_gpu!=null and split_thermal:
  advance_split(dt,amps,volts,rod_ipm,diameter_mm,pulse,travel_mm_s,preheat_seconds)
  return
 if not healthy:return
 var start:int=Time.get_ticks_usec()
 ensure_bins()
 relocated_points=0
 var left:float=dt
 var steps:int=0
 while left>1e-8 and steps<96:
  var sub:float=minf(left,minf(CAPILLARY_DT_MAX if not near_hot.is_empty() else DT_MAX,.35*DX/maxf(max_velocity,1.0)))
  var heating:bool=amps>0.0 and volts>0.0
  var traveling:bool=heating and arc_elapsed>=preheat_seconds
  # Split the preheat boundary rather than moving the source in render
  # frame jumps. Each physical step sees its correct continuous X.
  if heating and not traveling:sub=minf(sub,preheat_seconds-arc_elapsed)
  if traveling and travel_mm_s>0.0:
   var remaining:float=maxf(0.0,travel_end_mm-arc_x)
   if remaining<1e-7:
    heating=false;traveling=false;amps=0.0;volts=0.0;rod_ipm=0.0;pulse=false
   else:sub=minf(sub,remaining/travel_mm_s)
  actual_amps=amps if heating else 0.0
  if heating and pulse_enabled:
   var phase_s:float=fposmod(arc_elapsed*pulse_hz,1.0)
   var peak:bool=phase_s<pulse_duty-1e-7
   actual_amps=amps if peak else minf(amps,pulse_background)
   var until:float=((pulse_duty if peak else 1.0)-phase_s)/pulse_hz
   if until>1e-8:sub=minf(sub,until)
  if heating and oscillation_enabled:
   arc_z=clampf(JOINT_Z+cross_center_mm+weave_position(weave_time+sub*.5,oscillation_width_mm,oscillation_speed_mm_s,left_dwell,right_dwell),2.0*DX,(NZ-2)*DX)
  update_electrode_geometry()
  advance_avc(sub,volts,heating)
  if heating and arc_contact:
   arc_trip_reason="TUNGSTEN CONTACT";arc_trip_gap_mm=arc_gap_mm
   heating=false;traveling=false;amps=0.0;actual_amps=0.0;volts=0.0;rod_ipm=0.0;pulse=false
  # With cold geometry and a stationary source, multiple GPU thermal
  # substeps are exactly separable. A batch crossing melting is discarded
  # and replayed one coupled step at a time.
  if gpu_requested and thermal_gpu!=null and near_hot.is_empty() and not pulse and not pulse_enabled and not oscillation_enabled and (not heating or not traveling or (travel_mm_s==0.0 and rod_ipm<=0.0)):
   var duration:float=minf(left,preheat_seconds-arc_elapsed) if heating and not traveling else left
   var batch:int=mini(96-steps,mini(16,floori(duration/sub+1e-7)))
   if batch>1 and gpu_heat_step(sub,.60*amps*volts,batch,true):
    var elapsed:float=batch*sub
    if heating:arc_elapsed+=elapsed
    left-=elapsed;steps+=batch;physical_steps+=batch
    continue
  heat_step(sub,.60*actual_amps*volts)
  if (traveling and rod_ipm>0.0) or (heating and pulse):inject_rod(sub,rod_ipm if traveling else 0.0,diameter_mm,pulse and steps==0)
  classify()
  pressure_step(sub,actual_amps)
  advect(sub)
  if traveling:arc_x=minf(travel_end_mm,arc_x+travel_mm_s*sub)
  if heating:arc_elapsed+=sub
  if heating and oscillation_enabled:weave_time+=sub
  left-=sub;steps+=1;physical_steps+=1
 dropped_time+=maxf(left,0.0)
 ticks+=1
 check_conservation(start)

# Immutable presentation copy. No worker-owned dictionaries or arrays
# are mutated by the scene thread.
func presentation():
 var copy= get_script().new()
 copy.p=p.duplicate();copy.vol=vol.duplicate();copy.h=h.duplicate()
 copy.filler=filler.duplicate();copy.ever_molten=ever_molten.duplicate();copy.backing=backing.duplicate()
 copy.groove=groove;copy.backing_enabled=backing_enabled
 copy.arc_x=arc_x;copy.arc_z=arc_z;copy.plate_top=plate_top;copy.plate_bottom=plate_bottom
 copy.actual_amps=actual_amps;copy.rod_x_mm=rod_x_mm;copy.rod_height_mm=rod_height_mm
 copy.gap_command_mm=gap_command_mm;copy.electrode_y_mm=electrode_y_mm;copy.arc_foot_y_mm=arc_foot_y_mm;copy.arc_gap_mm=arc_gap_mm;copy.arc_sigma_mm=arc_sigma_mm;copy.arc_contact=arc_contact
 copy.peak_temp=peak_temp;copy.liquid_count=liquid_count;copy.mass_error=mass_error
 copy.energy_error=energy_error;copy.cost_ms=cost_ms;copy.healthy=healthy;copy.failure_reason=failure_reason
 copy.arc_trip_reason=arc_trip_reason;copy.arc_trip_gap_mm=arc_trip_gap_mm
 copy.avc_enabled=avc_enabled;copy.avc_offset_mm=avc_offset_mm;copy.avc_filtered_gap_mm=avc_filtered_gap_mm;copy.avc_measured_voltage=avc_measured_voltage;copy.avc_reference_voltage=avc_reference_voltage;copy.travel_end_mm=travel_end_mm
 copy.max_velocity=max_velocity;copy.divergence=divergence;copy.mesh_dirty_cubes=mesh_dirty_cubes
 copy.subdivided_count=subdivided_count;copy.mesh_support_volume_error=mesh_support_volume_error
 copy.ticks=ticks;copy.dropped_time=dropped_time;copy.arc_elapsed=arc_elapsed;copy.physical_steps=physical_steps
 copy.gpu_requested=gpu_requested;copy.gpu_steps=gpu_steps;copy.gpu_ms=gpu_ms;copy.gpu_error=gpu_error
 copy.thermal_batches=thermal_batches;copy.thermal_steps=thermal_steps;copy.thermal_sync_ms=thermal_sync_ms;copy.mechanics_ms=mechanics_ms
 copy.motion_batches=motion_batches;copy.motion_gpu_steps=motion_gpu_steps;copy.motion_cpu_steps=motion_cpu_steps;copy.motion_error=motion_error;copy.motion_last_ms=motion_last_ms
 copy.contact_evaluations=contact_evaluations;copy.contact_angle_error=contact_angle_error
 copy.thermal_pack_ms=thermal_pack_ms;copy.thermal_apply_ms=thermal_apply_ms;copy.motion_pack_ms=motion_pack_ms;copy.motion_apply_ms=motion_apply_ms
 copy.initial_volume=initial_volume;copy.added_volume=added_volume;copy.uncaptured_volume=uncaptured_volume
 copy.hot_cells=hot_cells;copy.thermal_cells=thermal_cells;copy.relocated_points=relocated_points
 copy.bins=bins.duplicate(true);copy.surface=surface.duplicate();copy.density=density.duplicate()
 return copy

# Subcell vertical interface estimate from occupied volume. The root
# center must not be mistaken for the top of a partially occupied wall.
func section_coverage(x:float,z:float,y:int)->float:
 if y<0 or y>=NY:return 0.0
 var px:float=x/DX-.5;var pz:float=z/DX-.5
 var bx:int=floori(px);var bz:int=floori(pz)
 var value:float=0.0
 for zz in range(2):
  for xx in range(2):
   var cx:int=bx+xx;var cz:int=bz+zz
   if cx<0 or cx>=NX or cz<0 or cz>=NZ:continue
   var w:float=(1.0-absf(px-cx))*(1.0-absf(pz-cz))
   value+=w*fraction(cx+NX*(y+NY*cz))
 return value

func height_at(x:float,z:float)->float:
 var upper:float=0.0
 for y in range(NY-1,-1,-1):
  var f:float=section_coverage(x,z,y)
  if f>=.5:
   var t:float=clampf((f-.5)/maxf(f-upper,1e-8),0.0,1.0)
   return (float(y)+.5+t)*DX
  upper=f
 return plate_bottom-BACKING_THICKNESS if groove and backing_enabled else plate_bottom

static func validate_sparse()->bool:
 var s:=new()
 # Two neighboring material packets: exact finite-volume exchange
 # must cross the activation boundary into initially ambient stock.
 var hot_e:float=CAP*(1300.0-AMBIENT)
 s.append_point(Vector3(6.375,6.375,6.375),CELL_VOL,hot_e,false)
 s.append_point(Vector3(7.125,6.375,6.375),CELL_VOL,0.0,false)
 s.initial_volume=2.0*CELL_VOL;s.supplied_j=CELL_VOL*hot_e
 s.rebuild_bins()
 var hot:int=s.point_cell[0];var cold:int=s.point_cell[1]
 if s.near_hot.size()!=1 or not s.near_hot.has(hot):return false
 var dt:float=.0001
 var expected:float=face_conductance(1300.0,AMBIENT,CELL_VOL,CELL_VOL,dt)*(1300.0-AMBIENT)*dt
 s.heat_step(dt,0.0)
 if absf(s.h[1]*CELL_VOL-expected)>1e-9:return false
 if absf((s.h[0]+s.h[1])*CELL_VOL-(s.supplied_j-s.lost_j))>1e-9:return false
 s.update_thermal_cache(hot,1150.0)
 if not s.near_hot.has(hot):return false
 s.update_thermal_cache(hot,1099.0)
 if s.near_hot.has(hot):return false
 # Relocating a single point must not reconstruct stationary material.
 s.p[0]+=Vector3(0,DX,0)
 s.relocate(PackedInt32Array([0]))
 if s.bins.has(hot) or s.point_cell[1]!=cold or s.relocated_points!=1:return false
 if absf(float(s.density[s.point_cell[0]])+float(s.density[cold])-2.0*CELL_VOL)>1e-10:return false
 var bulk:float=face_conductance(800.0,100.0,CELL_VOL,CELL_VOL,.0001)
 var dry:float=face_conductance(800.0,100.0,CELL_VOL,CELL_VOL,.0001,1.0,0.0)
 var bonded:float=face_conductance(800.0,100.0,CELL_VOL,CELL_VOL,.0001,1.0,1.0)
 if dry>=bulk or absf(bonded-bulk)>1e-10:return false
 print("JOINT THERMAL PASS | dry contact W/K ",dry," | bonded W/K ",bonded)
 print("SPARSE ACTIVATION PASS | exact conductive exchange J ",expected," | hysteresis and incremental relocation")
 return true

# Quantify the actual reconstructed surface, not merely the integral
# of the density field. Values are diagnostics pending physical calibration.
func plate_geometry_metrics(x_start:float,x_end:float)->Dictionary:
 var fields:Array=density_field()
 var f:PackedFloat32Array=fields[0]
 var deep_voids:int=0
 var gaps:int=0
 var max_drop:float=0.0
 var max_rise:float=0.0
 var max_step:float=0.0
 var last:float=plate_top
 var samples:int=0
 var xlo:int=maxi(2,ceili(x_start/DX))
 var xhi:int=mini(NX-3,floori((x_end-DX)/DX))
 var zlo:int=maxi(2,floori(arc_z/DX)-2)
 var zhi:int=mini(NZ-3,floori(arc_z/DX)+2)
 for z in range(zlo,zhi+1):
  last=plate_top
  for x in range(xlo,xhi+1):
   var top:float=plate_bottom
   var found:bool=false
   for y in range(NY-2,0,-1):
    var i:int=idx(Vector3i(x,y,z))
    if not found and f[i]>=.5:
     top=(float(y)+.5+clampf((f[i]-.5)/maxf(f[i]-f[i+NX],1e-8),0.0,1.0))*DX
     found=true
    var cy:float=(float(y)+.5)*DX
    if cy>=plate_bottom+DX and cy<=plate_top-DX and f[i]<.5:deep_voids+=1
   if not found:gaps+=1
   max_drop=maxf(max_drop,plate_top-top);max_rise=maxf(max_rise,top-plate_top)
   if x>xlo:max_step=maxf(max_step,absf(top-last))
   last=top;samples+=1
 var arrays:Array=mesh_arrays()
 var signed_volume:float=0.0
 if not arrays.is_empty():
  var vertices:PackedVector3Array=arrays[Mesh.ARRAY_VERTEX]
  var indices:PackedInt32Array=arrays[Mesh.ARRAY_INDEX]
  for i in range(0,indices.size(),3):
   signed_volume+=vertices[indices[i]].dot(vertices[indices[i+1]].cross(vertices[indices[i+2]]))/6.0
  signed_volume=absf(signed_volume)/pow(.08/1.5,3.0)
 return {"samples":samples,"deep_void_voxels":deep_voids,"empty_columns":gaps,"max_depression_mm":max_drop,"max_reinforcement_mm":max_rise,"max_adjacent_step_mm":max_step,"mesh_volume_mm3":signed_volume,"material_volume_mm3":initial_volume+added_volume,"cold_mesh_volume_mm3":mesh_reference_volume,"mesh_delta_volume_error_mm3":mesh_volume_residual,"max_mesh_shift_mm":mesh_volume_shift_mm}

static func validate_root_run(use_gpu:bool=false,use_groove:bool=true,user_settings:bool=false,test_current:float=-1.0)->bool:
 var model:=new()
 model.reset(use_groove,use_groove)
 # Preserve the former short-coupon travel target in legacy regression.
 model.travel_end_mm=24.75
 model.avc_enabled=use_groove
 var label:String="ROOT" if use_groove else ("PLATE MID INPUT" if test_current>0.0 else ("PLATE LOW INPUT" if user_settings else "PLATE"))
 var initial_height:float=model.height_at(model.arc_x,model.arc_z)
 if not use_groove and absf(initial_height-model.plate_top)>.001:return false
 if use_gpu and not model.enable_gpu():
  print(label+" GPU FAIL | ",model.gpu_error);return false
 var started:int=Time.get_ticks_usec()
 var original_x:float=model.arc_x
 if use_gpu and model.mesh_arrays().is_empty():model.close_gpu();return false
 var preheat:float=.8
 var requested:float=0.0
 var max_liquid:int=0
 var max_peak:float=AMBIENT
 var peak_fill:float=0.0
 var peak_at:int=-1
 var hot_wall_ms:float=0.0;var hot_sim:float=0.0
 var heat_pack:float=0.0;var heat_apply:float=0.0;var heat_gpu:float=0.0
 var motion_pack:float=0.0;var motion_apply:float=0.0;var motion_total:float=0.0
 var mesh_time:float=0.0;var meshes:int=0
 # Cold stock, real arc energy, no manufactured molten particles.
 # Verify preheat does not advance travel and the subsequent heated
 # travel actually captures filler while conserving the metal and heat.
 # Long, slower flat run exercises accumulated heat and the complete
 # bead track rather than only the first few millimeters.
 var frames:int=(720 if not use_groove else 180) if use_gpu else 84
 var travel_ipm:float=7.1 if use_groove else (5.1 if user_settings else 4.0)
 var current:float=test_current if test_current>0.0 else (70.0 if user_settings else 120.0)
 var feed:float=15.0 if user_settings else 30.0
 print(label+" SETTINGS | A ",current," | V 10 | travel IPM ",travel_ipm," | filler IPM ",feed," | electrode Y mm ",model.electrode_y_mm," | measured gap mm ",model.arc_gap_mm)
 var endpoint_time:float=-1.0
 var preheat_logged:bool=false
 for frame in range(frames):
  var before_drop:float=model.dropped_time
  var was_hot:bool=model.arc_elapsed>=preheat
  var tick_start:int=Time.get_ticks_usec()
  var at_end:bool=model.arc_x>=model.travel_end_mm-1e-7
  if at_end and endpoint_time<0.0:endpoint_time=requested
  model.advance(1.0/60.0,0.0 if at_end else current,10.0,0.0 if at_end else feed,.889,false,travel_ipm*25.4/60.0,preheat)
  if use_gpu and was_hot:
   heat_pack+=model.thermal_pack_ms;heat_apply+=model.thermal_apply_ms;heat_gpu+=model.thermal_sync_ms
   motion_pack+=model.motion_pack_ms;motion_apply+=model.motion_apply_ms;motion_total+=model.mechanics_ms
   if frame%6==0:
    var mesh_start:int=Time.get_ticks_usec()
    var surface_mesh:Array=model.mesh_arrays()
    mesh_time+=float(Time.get_ticks_usec()-mesh_start)*.001;meshes+=1
    if surface_mesh.is_empty() or model.mesh_support_volume_error>.005:
     print(label+" SURFACE FAIL | support volume error ",model.mesh_support_volume_error);model.close_gpu();return false
   hot_sim+=1.0/60.0-(model.dropped_time-before_drop)
   hot_wall_ms+=float(Time.get_ticks_usec()-tick_start)*.001
  requested+=1.0/60.0
  max_liquid=maxi(max_liquid,model.liquid_count)
  if use_groove and not preheat_logged and model.arc_elapsed>=preheat:
   preheat_logged=true
   print("ROOT PREHEAT TRACE | backing peak C ",model.backing_historical_peak," | direct backing J ",model.backing_direct_j," | absorbed J ",model.supplied_j)
  if model.peak_temp>max_peak:
   max_peak=model.peak_temp;peak_fill=model.peak_cell_fill;peak_at=model.peak_cell_index
  if not model.healthy:break
  if model.arc_elapsed<preheat and absf(model.arc_x-original_x)>1e-8:return false
 var fused_backing:int=0
 var backing_peak:float=AMBIENT
 var fused_base:int=0
 var backing_points:int=0
 for j in range(model.p.size()):
  if model.backing[j]!=0:
   backing_points+=1
   backing_peak=maxf(backing_peak,model.temperature(model.h[j]))
   if model.ever_molten[j]!=0:fused_backing+=1
  elif model.filler[j]==0 and model.ever_molten[j]!=0:fused_base+=1
 var simulated:float=requested-model.dropped_time
 var ms:float=(Time.get_ticks_usec()-started)*.001
 if use_groove:
  var open_root:int=0
  var root_samples:int=0
  var x_lo:int=ceili(original_x/DX)
  var x_hi:int=floori((model.arc_x-DX)/DX)
  for x in range(x_lo,x_hi+1):
   root_samples+=1
   var root_height:float=model.height_at((float(x)+.5)*DX,JOINT_Z)
   if root_height<=model.plate_bottom+.25*DX:open_root+=1
  print("ROOT GAP TRACE | low centerline samples ",open_root," / ",root_samples," | final backing peak C ",backing_peak," | historical backing peak C ",model.backing_historical_peak," | direct backing J ",model.backing_direct_j," | backing molten particles ",fused_backing)
 print(label+" ARC TRACE | electrode Y mm ",model.electrode_y_mm," | foot Y mm ",model.arc_foot_y_mm," | gap mm ",model.arc_gap_mm," | sigma mm ",model.arc_sigma_mm," | contact ",model.arc_contact)
 print(label+" THERMAL TRACE | peak C ",max_peak," | peak cell fill ",peak_fill," | peak cell ",peak_at," | absorbed J ",model.supplied_j," | lost J ",model.lost_j)
 print(label+" WELD TRACE | healthy ",model.healthy," | simulated s ",simulated," | wall ms ",ms," | physical steps ",model.physical_steps," | peak C ",max_peak," | max liquid cells ",max_liquid," | backing fused ",fused_backing," | base fused ",fused_base," | filler mm3 ",model.added_volume," | uncaptured mm3 ",model.uncaptured_volume," | travel mm ",model.arc_x-original_x," | mass err ",model.mass_error," | heat err ",model.energy_error," | refined stock ",model.subdivided_count," | thermal batches ",model.thermal_batches)
 if use_gpu and use_groove and (not model.arc_trip_reason.is_empty() or model.arc_contact or model.arc_x-original_x<(float(frames)/60.0-preheat)*travel_ipm*25.4/60.0*.95):
  print("ROOT CONTINUOUS TRAVEL FAIL | trip ",model.arc_trip_reason," | gap ",model.arc_gap_mm);model.close_gpu();return false
 if not model.healthy or (use_groove and fused_backing<=0) or (not use_groove and (backing_points!=0 or fused_base<=0)) or max_liquid<=0 or model.added_volume<=0.0 or model.arc_x<=original_x or model.mass_error>1e-5 or model.energy_error>.02:
  model.close_gpu();return false
 if use_gpu:
  if model.gpu_steps!=model.thermal_steps or model.thermal_batches<=0 or model.thermal_batches>=model.physical_steps or not model.gpu_error.is_empty():
   print(label+" GPU FAIL | accepted thermal steps ",model.gpu_steps," | mechanics steps ",model.physical_steps," | batches ",model.thermal_batches," | ",model.gpu_error);model.close_gpu();return false
  if model.motion_batches<=0 or model.motion_gpu_steps<=0 or model.motion_cpu_steps>0:
   print(label+" MOTION GPU FAIL | ",model.motion_last_failure," | batches ",model.motion_batches," | fallback steps ",model.motion_cpu_steps," | region retries ",model.motion_region_retries);model.close_gpu();return false
  print(label+" STEADY PROFILE | simulated s ",hot_sim," | wall ms ",hot_wall_ms," | realtime % ",100000.0*hot_sim/maxf(hot_wall_ms,1.0)," | heat pack/apply/gpu ms ",heat_pack,"/",heat_apply,"/",heat_gpu," | motion pack/apply/total ms ",motion_pack,"/",motion_apply,"/",motion_total," | mesh ms ",mesh_time," | meshes ",meshes," | surface volume err ",model.mesh_support_volume_error)
  if model.contact_evaluations<=0 or model.contact_angle_error>1e-5:
   print(label+" WETTING FAIL | contacts ",model.contact_evaluations," | cos error ",model.contact_angle_error);model.close_gpu();return false
  print(label+" PROJECTION TRACE | max relative equation residual ",model.projection_residual," | total sweeps ",model.projection_sweeps)
  print(label+" WETTING PASS | contact-line evaluations ",model.contact_evaluations," | prescribed angle deg ",rad_to_deg(model.contact_angle)," | max cos error ",model.contact_angle_error)
  print(label+" MOTION GPU PASS | batches ",model.motion_batches," | on-device substeps ",model.motion_gpu_steps," | region retries ",model.motion_region_retries," | last ms ",model.motion_last_ms)
  print(label+" GPU PASS | thermal steps ",model.gpu_steps," | mechanical steps ",model.physical_steps," | synchronization batches ",model.thermal_batches," | last dispatch/readback ms ",model.gpu_ms)
  if not use_groove:
   var metrics:Dictionary=model.plate_geometry_metrics(original_x,model.arc_x)
   print(label+" GEOMETRY TRACE | ",metrics," | endpoint time ",endpoint_time)
   var quality:bool=int(metrics["deep_void_voxels"])==0 and int(metrics["empty_columns"])==0 and float(metrics["max_adjacent_step_mm"])<=DX
   print(label+" GEOMETRY ", "PASS" if quality else "FAIL", " | provisional coherence criterion; no manufactured filling or forced bead profile")
  model.close_gpu()
 print(label+" WELD PASS | cold-start preheat, base fusion, actual travel and deposited filler")
 return true

static func validate_refinement()->bool:
 var model:=new()
 model.reset(true,true)
 var selected:int=-1
 for j in range(model.stock_count):
  if absf(model.vol[j]-CELL_VOL)<1e-10 and model.backing[j]==0:
   selected=j;break
 if selected<0:return false
 var base:Array=model.mesh_arrays()
 if base.is_empty():return false
 var pos:Vector3=model.p[selected]
 var total:float=model.vol[selected]
 model.h[selected]=HL
 model.rebuild_bins()
 var before:int=model.p.size()
 model.subdivide_mobile_stock()
 if model.subdivided_count!=1 or model.p.size()!=before+3:return false
 var mass:float=model.vol[selected]
 var moment:Vector3=model.p[selected]*mass
 var energy:float=mass*model.h[selected]
 for j in range(before,model.p.size()):
  mass+=model.vol[j];moment+=model.p[j]*model.vol[j];energy+=model.vol[j]*model.h[j]
 if absf(mass-total)>1e-10 or (moment/mass-pos).length()>1e-6 or absf(energy-total*HL)>1e-9:return false
 var cached:Array=model.mesh_arrays()
 if model.mesh_support_volume_error>.005:return false
 # The reconstruction may smooth a boundary but must not close the
 # actual cold groove at the root. Sample the centerline occupancy.
 var fields:Array=model.density_field()
 var field:PackedFloat32Array=fields[0]
 var root_y:int=floori((model.plate_bottom+.375)/DX)
 var root_z:int=floori(model.arc_z/DX)
 @warning_ignore("integer_division")
 var middle_x:int=NX/2
 var root_left:float=field[model.idx(Vector3i(middle_x,root_y,root_z-1))]
 var root_right:float=field[model.idx(Vector3i(middle_x,root_y,root_z))]
 if .5*(root_left+root_right)>=.5:
  print("SURFACE ROOT FAIL | ",root_left," ",root_right);return false
 var dirty:int=model.mesh_dirty_cubes
 model.previous_mesh_density.clear()
 var rebuilt:Array=model.mesh_arrays()
 if cached.is_empty() or rebuilt.is_empty() or dirty>=model.mesh_dirty_cubes:return false
 # History UVs deliberately differ between successive snapshots; the
 # current physical geometry and phase must still be identical.
 for channel in [Mesh.ARRAY_VERTEX,Mesh.ARRAY_NORMAL,Mesh.ARRAY_COLOR,Mesh.ARRAY_INDEX]:
  if cached[channel]!=rebuilt[channel]:return false
 print("MOBILE STOCK PASS | four subcell packets | exact mass, centroid and enthalpy | incremental cubes ",dirty," / ",model.mesh_dirty_cubes)
 return true

static func validate_wetting()->bool:
 for theta in [30.0,60.0,90.0,120.0]:
  for nw in [Vector3.UP,Vector3(0,1,1).normalized(),Vector3.RIGHT]:
   var tangent:Vector3=Vector3.BACK if absf(nw.dot(Vector3.BACK))<.9 else Vector3.RIGHT
   var n:Vector3=adhesion_normal(tangent,nw,tangent,deg_to_rad(theta))
   if absf(n.dot(nw)-cos(deg_to_rad(theta)))>1e-6 or absf(n.length()-1.0)>1e-6:return false
 print("WETTING NORMAL PASS | 12 planar and inclined wall angle fixtures")
 return true

static func validate_projected_transport()->bool:
 var s:=new()
 var c:=Vector3i(10,8,10)
 var i:int=s.idx(c)
 var q:Vector3=(Vector3(c)+Vector3.ONE*.5)*DX
 for a in range(6):s.face_velocity[s.face_key(i,a)]=[30.0,-10.0,-15.0,5.0,-5.0,-5.0][a]
 # The six oriented fluxes sum to zero; check actual interpolated
 # divergence at the cell interior, not only the pressure residual.
 var d:float=.10*DX
 var divergence_test:float=0.0
 for a in range(3):
  var offset:=Vector3.ZERO;offset[a]=d
  divergence_test+=(s.transport_velocity(q+offset,i)[a]-s.transport_velocity(q-offset,i)[a])/(2.0*d)
 if absf(divergence_test)>.001:return false
 var right:int=s.idx(c+Vector3i.RIGHT)
 for a in range(6):s.face_velocity[s.face_key(right,a)]=0.0
 s.face_velocity[s.face_key(right,1)]=-30.0
 var shared:Vector3=(Vector3(c)+Vector3(1,.5,.5))*DX
 if absf(s.transport_velocity(shared,i).x-s.transport_velocity(shared,right).x)>.0001:return false
 print("PROJECTED TRANSPORT PASS | zero-divergence manufactured field and shared normal face flux")
 return true

static func validate_particle_remap()->bool:
 var s:=new()
 var q:=Vector3(7.8,6.3,7.8)
 s.append_point(q,CELL_VOL*.25,HL,false)
 s.append_point(q+Vector3(.005,0,0),CELL_VOL*.5,HL+1.0,true)
 var before:Vector3=s.p[0]*s.vol[0]+s.p[1]*s.vol[1]
 var energy:float=s.h[0]*s.vol[0]+s.h[1]*s.vol[1]
 var distance:float=s.p[0].distance_to(s.p[1])
 s.regularize_pair(0,1,s.idx(s.cell(q)))
 if s.p[0].distance_to(s.p[1])<=distance or (s.p[0]*s.vol[0]+s.p[1]*s.vol[1]-before).length()>1e-6 or s.h[0]*s.vol[0]+s.h[1]*s.vol[1]!=energy:return false
 print("PARTICLE REMAP PASS | pair spacing improved without changing centroid or enthalpy")
 return true

static func validate_viscosity()->bool:
 var cold:float=liquid_viscosity(1435.0)
 var middle:float=liquid_viscosity(1835.0)
 var hot:float=liquid_viscosity(2500.0)
 if not (cold>middle and middle>hot and hot>.001 and cold<.010):return false
 var s:=new()
 s.prepare_connectivity()
 var i:int=s.idx(Vector3i(10,8,10))
 var j:int=s.adjacent(i,0)
 s.liquid[i]=true;s.liquid[j]=true
 s.old_velocity[i]=Vector3(0,100,0);s.old_velocity[j]=Vector3(0,-100,0)
 s.cell_temp[i]=1450.0;s.cell_temp[j]=2000.0
 var a:Vector3=s.viscous_flux(i,j,0)
 var b:Vector3=s.viscous_flux(j,i,1)
 if (a+b).length()>1e-6 or a.y>=0.0:return false
 print("VISCOUS FACE PASS | nominal viscosity Pa s ",cold," / ",middle," / ",hot," | equal opposite shared face traction")
 return true

static func validate_electrode()->bool:
 var s:=new()
 s.reset(true,true)
 if absf(s.electrode_y_mm-s.plate_bottom-2.0)>.0001 or absf(s.arc_gap_mm-2.0)>.0001:return false
 var a:Dictionary=s.source_weights(720.0).duplicate()
 if a.is_empty():return false
 var original:float=s.arc_sigma_mm
 s.configure_operator({"gap_mm":3.0})
 var b:Dictionary=s.source_weights(720.0)
 if b.is_empty() or b==a or s.arc_sigma_mm<=original or absf(s.electrode_y_mm-s.plate_bottom-3.0)>.0001:return false
 s.reset(false,false)
 if absf(s.electrode_y_mm-s.plate_top-3.0)>.0001:return false
 # Mark an unchanged backing packet as dynamically reconstructed.
 # Adjacent cold sidewalls must not become an axial obstruction.
 # Use a fresh model: reset intentionally preserves operator settings.
 s=new()
 s.reset(true,true)
 var root_cell:int=s.idx(s.cell(Vector3(s.arc_x,s.plate_bottom-DX*.5,s.arc_z)))
 if not s.bins.has(root_cell):return false
 var root_point:int=s.bins[root_cell][0]
 s.stock_subdivided[root_point]=1
 s.update_electrode_geometry()
 if absf(s.arc_foot_y_mm-s.plate_bottom)>DX*.25 or absf(s.arc_gap_mm-2.0)>DX*.25:
  print("ELECTRODE MIXED GEOMETRY FAIL | foot ",s.arc_foot_y_mm," gap ",s.arc_gap_mm);return false
 print("ELECTRODE MIXED GEOMETRY PASS | exact cold bevel retained around modified backing")
 print("ELECTRODE GEOMETRY PASS | backing and plate datum, gap-dependent physical interception")
 return true

static func validate_cpu()->bool:
 if not validate_electrode():return false
 if not validate_viscosity():return false
 if not validate_particle_remap():return false
 if not validate_projected_transport():return false
 if not validate_wetting():return false
 if not validate_sparse():return false
 if not validate_refinement():return false
 if not validate_root_run():return false
 var s:=new()
 s.reset(true)
 var n:int=s.p.size()
 var mesh:Array=s.mesh_arrays()
 if mesh.is_empty() or mesh[Mesh.ARRAY_VERTEX].size()<8:return false
 if n<=0 or s.initial_volume<=0.0:return false
 # The actual cut must be empty at the root and open more at the top.
 if s.in_stock(Vector3(5.0,s.plate_bottom+.1,s.arc_z)):return false
 if s.in_stock(Vector3(5.0,s.plate_top-.1,s.arc_z+1.0)):return false
 if not s.in_stock(Vector3(5.0,s.plate_bottom+.1,s.arc_z+1.0)):return false
 # Backing must be actual thermally active metal directly under the root.
 var root_cell:int=s.idx(s.cell(Vector3(s.arc_x,s.plate_bottom-DX*.5,s.arc_z)))
 if not s.bins.has(root_cell) or not s.in_backing(s.p[s.bins[root_cell][0]]):return false
 var root_point:int=s.bins[root_cell][0]
 if s.backing[root_point]!=1:return false
 var old_energy:float=s.h[root_point]
 s.heat_step(.002,720.0)
 if s.h[root_point]<=old_energy:return false
 var exposed_energy:float=s.h[root_point]
 if absf(s.height_at(s.arc_x,s.arc_z)-s.plate_bottom)>DX:return false
 # Manufactured molten backing fixture: demonstrate capture with
 # conservative cold filler dilution before the full flow reference.
 var feed_root:int=s.idx(s.cell(Vector3(s.arc_x-.9,s.plate_bottom-DX*.5,s.arc_z)))
 if not s.bins.has(feed_root) or not s.arc_exposed.has(feed_root):return false
 for j in s.bins[feed_root]:s.h[j]=HL+3.0
 s.rebuild_bins()
 var prior_energy:float=0.0
 for j in range(s.p.size()):prior_energy+=s.h[j]*s.vol[j]
 s.inject_rod(.01,30.0,.889,false)
 # The feed buffer may be smaller than one packet; a manual dab
 # supplies enough physical volume to exercise capture immediately.
 s.inject_rod(.01,30.0,.889,true)
 if s.added_volume<=0.0 or s.backing[s.p.size()-1]!=0 or s.filler[s.p.size()-1]!=1:return false
 var final_energy:float=0.0
 for j in range(s.p.size()):final_energy+=s.h[j]*s.vol[j]
 if absf(final_energy-prior_energy)>1e-8:return false
 print("BACKING STRIP PASS | width mm ",BACKING_WIDTH," | thickness mm ",BACKING_THICKNESS," | direct root heating J/mm3 ",exposed_energy," | cold filler captured mm3 ",s.added_volume)

 # An isolated liquid point in open space must move vertically under
 # gravity with no column or prescribed surface shape constraining it.
 s.p.clear();s.v.clear();s.origin.clear();s.vol.clear();s.h.clear();s.filler.clear();s.ever_molten.clear();s.backing.clear()
 s.append_point(Vector3(6.0,9.0,6.0),CELL_VOL,HL,false)
 s.initial_volume=CELL_VOL;s.supplied_j=CELL_VOL*HL;s.added_volume=0.0;s.lost_j=0.0
 var old_y:float=s.p[0].y
 s.advance(.004,0.0,0.0,0.0,.889,false)
 if not s.healthy or s.p[0].y>=old_y or absf(s.mass_error)>1e-5:return false
 print("PARTICLE CFD PASS | beveled stock points ",n," | free liquid fall mm ",old_y-s.p[0].y," | energy error ",s.energy_error)
 return true
