extends RefCounted
const BeadGeometry=preload("res://weld_bead_geometry.gd")
# Persistent free-surface height and edge flux on a 2x-refined physical grid.
# Render interpolation is independent of physical discretization.
# Lengths mm, time s. Effective molten layer, not calibrated 3D CFD.
# Thermal phase is interpolated from the independent enthalpy grid.
const CX:int=201
const CZ:int=35
const REFINE:int=2
const NX:int=(CX-1)*REFINE+1
const NZ:int=(CZ-1)*REFINE+1
const DX:float=.85/REFINE
const AREA:float=DX*DX
const N:int=NX*NZ
const LIQ:float=.045
const DEPTH:float=1.0
# SI material parameters; height is stored in mm only at the grid interface.
# Nominal low-sulfur 304L case, NOT a measured heat chemistry.
const RHO:float=7000.0
const MU:float=.0067 # AISI 304, Ebrahimi et al. IJHMT 2021, Table 1.
# Enthalpy-porosity Darcy resistance (kg/m^3/s). Nominal, uncalibrated.
const MUSHY_A:float=1.0e4
const MUSHY_EPS:float=.001
const GAMMA_L:float=1.5
const DGAMMA_DT:float=-.00049
const G:float=9.80665
const DX_M:float=DX*.001
const ARC_SIGMA_M:float=.0014
const MU0:float=1.25663706212e-6
const SUBSTEPS:int=4
const WIRE_SIN:float=10.0/sqrt(13.6*13.6+10.0*10.0)
# Effective shallow molten depth, not a penetration prediction.
var period_x:int=0
# Closed-root machined V preparation, independent of deposited filler.
var groove_depth:float=0.0
var pipe_wall_mm:float=3.175
# Nominal wetting closure, not measured for this heat chemistry.
const GROOVE_CONTACT_ANGLE:float=PI/4.0
func groove_enabled()->bool:return period_x>0 and groove_depth>.0001
# Exact radial volume per unit nominal OD area. R, h and q are mm.
# q = ((R+h)^2-R^2)/(2R), dq/dh = (R+h)/R.
# Flat plate is the R -> infinity limit.
func volume_depth(h:float)->float:
 if period_x<=0:return h
 var r:float=float(period_x)*DX/TAU
 return h*(1.0+h/(2.0*r))
func radial_height(q:float)->float:
 if period_x<=0:return q
 var r:float=float(period_x)*DX/TAU
 return 2.0*q/(1.0+sqrt(maxf(.000001,1.0+2.0*q/r)))
func radial_compliance(h:float)->float:
 if period_x<=0:return 1.0
 var r:float=float(period_x)*DX/TAU
 return r/maxf(r+h,.1)
func cell_mobile_volume(i:int)->float:
 return maxf(0.0,volume_depth(height[i])-volume_depth(solid_floor[i]))
var groove_tan:float=.767326988
var baseline_volume:float=0.0
var groove_rows:PackedFloat32Array
var gravity_cos:PackedFloat32Array
func groove_at(z_mm:float)->float:
 return minf(0.0,-groove_depth+absf(z_mm)/maxf(groove_tan,.01)) if period_x>0 else 0.0
func base_at_row(z:int)->float:
 return groove_rows[z] if period_x>0 else 0.0
var pipe_center_mm:float=0.0
func wrap_delta(x:float)->float:
 var c=float(period_x)*DX
 return fposmod(x+c*.5,c)-c*.5 if period_x>0 else x
func x_left(i:int)->int:return i+period_x-1 if period_x>0 and i%NX==0 else i-1
func x_right(i:int)->int:return i-period_x+1 if period_x>0 and i%NX==period_x-1 else i+1
var geometry_aware_deposition:bool=true # experimental groove-only comparison switch
var substrate_guard:bool=true # virtual geometry closure; legacy comparator can disable
# Filler as equivalent radial volume per nominal cell area (mm).
# Mixed-column tracer, not a metallurgical composition model.
var filler_q:PackedFloat64Array
var record_heat_flow:bool=false
var mix_x:PackedFloat32Array
var mix_z:PackedFloat32Array
var episode_parent:PackedFloat32Array
var gamma_slope:float=DGAMMA_DT
var arc_peak_pa:float=0.0
var arc_center_mm:float=0.0
var arc_pressure:PackedFloat32Array
var surface_tension:PackedFloat32Array
var height:PackedFloat32Array
var phase:PackedFloat32Array
# Local impermeable substrate during each melting episode, in mm.
var solid_floor:PackedFloat32Array
# Frozen surface at the beginning of a melting episode. This is the
# actual prior bead/sidewall geometry, not the original machined V.
var episode_surface:PackedFloat32Array
var thermal:PackedFloat32Array
var potential:PackedFloat32Array
var drag_mushy:PackedFloat32Array
var viscosity:PackedFloat32Array
# Signed face flux history: equivalent height-transfer rate, mm/s.
var flux_x:PackedFloat32Array
var flux_z:PackedFloat32Array
var weights:PackedFloat32Array
var previous:Rect2i=Rect2i()
var dt_clock:float=0.0
var last_retained:float=0.0
var last_rejected:float=0.0
var height_revision:int=0
var optical_height:PackedFloat32Array
var optical_pair:PackedFloat32Array
var optical_dirty:Rect2i=Rect2i()
var optical_last:Rect2i=Rect2i()
var optical_raw:PackedFloat32Array
func _init():
 reset()
func reset():
 for key in ["height","phase","thermal","potential","flux_x","flux_z","weights","arc_pressure","surface_tension","solid_floor","episode_surface","drag_mushy","viscosity"]:
  var data=PackedFloat32Array()
  data.resize(N);data.fill(-DEPTH if key=="solid_floor" else 0.0);set(key,data)
 filler_q.resize(N);filler_q.fill(0.0)
 mix_x.resize(CX*CZ);mix_x.fill(0.0)
 mix_z.resize(CX*CZ);mix_z.fill(0.0)
 episode_parent.resize(N);episode_parent.fill(0.0)
 groove_rows.resize(NZ);groove_rows.fill(0.0)
 gravity_cos.resize(NX);gravity_cos.fill(1.0)
 baseline_volume=0.0
 if period_x>0:
  for z in range(NZ):
   groove_rows[z]=groove_at((float(z)-(NZ-1)*.5)*DX)
   for x in range(period_x):
    var i=z*NX+x
    height[i]=groove_rows[z];episode_surface[i]=height[i];episode_parent[i]=height[i];solid_floor[i]=groove_rows[z] if groove_enabled() else groove_rows[z]-DEPTH
    baseline_volume+=volume_depth(height[i])*AREA
 previous=Rect2i();dt_clock=0.0;last_retained=0.0;last_rejected=0.0;height_revision+=1
 optical_height.resize(N);optical_height.fill(0.0)
 optical_pair.resize(N*2);optical_pair.fill(0.0)
 optical_dirty=Rect2i(0,0,NX,NZ);optical_last=Rect2i()
 optical_raw.resize(N);optical_raw.fill(0.0)
func idx(x:int,z:int)->int:return z*NX+(posmod(x,period_x) if period_x>0 else x)
func coarse_sample(data:PackedFloat32Array,x:int,z:int)->float:
 var u=float(x)/REFINE;var v=float(z)/REFINE
 var ix=floori(u);var iz=floori(v)
 var jx=posmod(ix+1,period_x/REFINE) if period_x>0 else mini(ix+1,CX-1);var jz=mini(iz+1,CZ-1)
 var a=lerpf(data[iz*CX+ix],data[iz*CX+jx],u-ix)
 var b=lerpf(data[jz*CX+ix],data[jz*CX+jx],u-ix)
 return lerpf(a,b,v-iz)
func advance(coarse_phase:PackedFloat32Array,coarse_temp:PackedFloat32Array,bounds:Rect2i,torch_x:float,wire_x:float,feed_volume:float,heat_on:bool,current:float,dt:float,wire_radius:float=.4445,torch_z:float=0.0,rod_force_n:float=0.0,source_z:float=INF):
 last_retained=0.0;last_rejected=feed_volume
 if record_heat_flow:mix_x.fill(0.0);mix_z.fill(0.0)
 pipe_center_mm=torch_x
 var active=Rect2i()
 if bounds.has_area():
  var x0=0 if period_x>0 and bounds.position.x==0 else maxi(1,(bounds.position.x-1)*REFINE)
  var z0=maxi(1,(bounds.position.y-1)*REFINE)
  var x1=mini(period_x if period_x>0 else NX-1,(bounds.end.x+1)*REFINE)
  if period_x>0 and (x0<=REFINE or x1>=period_x-REFINE):x0=0;x1=period_x
  var z1=mini(NZ-1,(bounds.end.y+1)*REFINE)
  active=Rect2i(x0,z0,x1-x0,z1-z0)
 # Clear momentum outside the live footprint, including a pool that just froze.
 # Retain the height everywhere, including after travel reversal and remelting.
 if previous.has_area():
  for z in range(previous.position.y,previous.end.y):
   for x in range(previous.position.x,previous.end.x):
    if active.has_point(Vector2i(x,z)):continue
    var i=idx(x,z);update_melt_phase(i,0.0);flux_x[i]=0.0;flux_z[i]=0.0
 previous=active
 if not active.has_area():return
 # Magnetic pressure scale B^2/(2 mu0), B=mu0 I/(2 pi r).
 # Arc stagnation pressure is not measured; this is an order-of-magnitude closure.
 arc_peak_pa=MU0*current*current/(8.0*PI*PI*ARC_SIGMA_M*ARC_SIGMA_M) if heat_on else 0.0
 arc_center_mm=torch_x
 if period_x>0:
  var r:float=float(period_x)*DX/TAU
  for x in range(active.position.x,active.end.x):gravity_cos[x]=cos(wrap_delta(float(x)*DX-torch_x)/r)
 var weight_sum:float=0.0
 var feed_z:float=source_z if is_finite(source_z) else torch_z
 # Model the liquid meniscus as a finite pool-facing source, not a
 # wire-sized point. Three radii include the spreading contact neck.
 var footprint_radius:float=3.0*wire_radius
 var footprint_r2:float=footprint_radius*footprint_radius
 var wet_nodes=PackedInt32Array()
 var deposit_nodes=PackedInt32Array()
 var arc_x=PackedFloat64Array();arc_x.resize(active.size.x)
 for x in range(active.position.x,active.end.x):
  var ax=wrap_delta(float(x)*DX-torch_x)*.001
  arc_x[x-active.position.x]=exp(-ax*ax/(2.0*ARC_SIGMA_M*ARC_SIGMA_M))
 for z in range(active.position.y,active.end.y):
  var pz=(float(z)-(NZ-1)*.5)*DX-torch_z
  var arc_z=arc_peak_pa*exp(-pz*pz*.000001/(2.0*ARC_SIGMA_M*ARC_SIGMA_M))
  for x in range(active.position.x,active.end.x):
   var i=idx(x,z)
   update_melt_phase(i,coarse_sample(coarse_phase,x,z))
   thermal[i]=coarse_sample(coarse_temp,x,z)
   if phase[i]>=LIQ:
    drag_mushy[i]=mushy_resistance(phase[i]);viscosity[i]=liquid_viscosity(thermal[i])
   weights[i]=0.0
   if phase[i]<LIQ:
    flux_x[i]=0.0;flux_z[i]=0.0
   else:wet_nodes.append(i)
   surface_tension[i]=maxf(.6,GAMMA_L+gamma_slope*(thermal[i]-1723.0))
   arc_pressure[i]=arc_z*arc_x[x-active.position.x]
   # Finite contact load displaces liquid through the same conservative
   # pressure solver. Solid cells stay immobile; no fictitious gouging.
   if rod_force_n>0.0 and phase[i]>LIQ:
    var rx=wrap_delta(float(x)*DX-wire_x)*.001
    var radius_m=maxf(wire_radius*.001,.0002)
    arc_pressure[i]+=rod_force_n/(TAU*radius_m*radius_m)*exp(-(rx*rx+pz*pz*.000001)/(2.0*radius_m*radius_m))
   if feed_volume>0.0:
    var px=wrap_delta(float(x)*DX-wire_x)
    # The projected wire and its short melt meniscus have finite area.
    # A partially frozen contact cannot concentrate the entire feed volume
    # into a single liquid cell: integrate actual liquid overlap.
    var rz=pz+torch_z-feed_z
    var r2=(px*WIRE_SIN)*(px*WIRE_SIN)+rz*rz
    if r2<footprint_r2:
     var k=maxf(0.0,1.0-r2/footprint_r2)
     var kernel=k*k
     # Contact efficiency is not the liquid volume fraction. A connected
     # molten bridge can accept the wire while its surroundings are mushy.
     weights[i]=kernel*smoothstep(LIQ,.50,phase[i])
     weight_sum+=weights[i]
     if weights[i]>0.0:deposit_nodes.append(i)
 # Kernel integral on the projected physical wire cross-section.
 # Normalize over the available wet region only when it can accommodate
 # at least this reference support. Tiny isolated patches still reject feed.
 var min_support=PI*wire_radius*wire_radius/(3.0*WIRE_SIN*AREA)
 var full_weight=maxf(weight_sum,min_support)
 if weight_sum>0.00001 and full_weight>0.00001:
  # Compare the new source only on previously built-up groove surfaces.
  # Virgin preparation and the plate comparator retain the old source.
  var has_prior_bead:bool=false
  if geometry_aware_deposition and groove_enabled():
   for i in deposit_nodes:
    var row:int=floori(float(i)/NX)
    if episode_surface[i]>base_at_row(row)+DX*.25:
     has_prior_bead=true;break
  if has_prior_bead:
   var geometry_points=PackedVector3Array()
   var geometry_weights=PackedFloat64Array()
   for i in deposit_nodes:
    var x:float=wrap_delta(float(i%NX)*DX-wire_x)
    var z:float=(float(floori(float(i)/NX))-(NZ-1)*.5)*DX-feed_z
    geometry_points.append(Vector3(x,z,height[i]))
    geometry_weights.append(weights[i])
   var ranked=BeadGeometry.allocate(geometry_points,geometry_weights,2.0*DX)
   for k in range(deposit_nodes.size()):weights[deposit_nodes[k]]=ranked[k]
  for i in deposit_nodes:
   var dh=feed_volume*weights[i]/(full_weight*AREA)
   height[i]=radial_height(volume_depth(height[i])+dh) if period_x>0 else height[i]+dh
   if groove_enabled():filler_q[i]+=dh
   last_retained+=dh*AREA
  last_rejected=maxf(0.0,feed_volume-last_retained)
 var sub_dt=dt/SUBSTEPS
 # Nonlinear capillary energy is minimized by conservative, implicit
 # shared-face transfers. Re-evaluate pressure after EVERY transfer;
 # stale explicit fourth-order curvature at 60 Hz is unstable at this grid.
 # Build the wet edge list once. Same sweep order, same phase gate,
 # same implicit pair solve; no repeated scanning of frozen cells.
 var edge_flags=PackedByteArray();edge_flags.resize(wet_nodes.size())
 var count=wet_nodes.size()
 for k in range(count):
  var i=wet_nodes[k]
  var x=i%NX
  var z:int=floori(float(i)/NX)
  var flags:int=0
  if (x<active.end.x-1 or (period_x>0 and x==period_x-1 and active.position.x==0)) and phase[x_right(i)]>=LIQ:flags|=1
  if z<active.end.y-1 and phase[i+NX]>=LIQ:flags|=2
  edge_flags[k]=flags
  # Clear face history even if only the receiving cell froze.
  if (flags&1)==0:flux_x[i]=0.0
  if (flags&2)==0:flux_z[i]=0.0
 # Red-black face coloring: disjoint edges per directional sweep.
 # Alternate the order by timestep and substep; unlike a single row-major
 # walk this does not always feed the +Z side before the -Z side.
 var parity:int=int(round(dt_clock/dt))&1
 for sub in range(SUBSTEPS):
  if (sub+parity)%2==0:
   sweep_faces(wet_nodes,edge_flags,1,parity,sub_dt)
   sweep_faces(wet_nodes,edge_flags,2,1-parity,sub_dt)
  else:
   sweep_faces(wet_nodes,edge_flags,2,parity,sub_dt)
   sweep_faces(wet_nodes,edge_flags,1,1-parity,sub_dt)
 dt_clock+=dt
 if count>0 or last_retained>0.0:
  height_revision+=1
  mark_optical_dirty(active)
func sweep_faces(nodes:PackedInt32Array,flags:PackedByteArray,axis:int,first:int,dt:float):
 for color_index in range(2):
  var color:int=(color_index+first)&1
  for k in range(nodes.size()):
   if (flags[k]&axis)==0:continue
   var i:int=nodes[k]
   if axis==1:
    if ((i%NX)&1)==color:flux_x[i]=move_edge(i,x_right(i),flux_x[i],dt)
   else:
    if (floori(float(i)/NX)&1)==color:flux_z[i]=move_edge(i,i+NX,flux_z[i],dt)
# A newly melted cell receives a finite mobile layer measured from its
# existing surface. The rest of the prior bead remains solid. This is a
# reduced-order nominal remelt-depth closure, not a penetration prediction.
func update_melt_phase(i:int,next:float):
 if groove_enabled():
  # A mushy cell does not instantly liberate a whole millimeter of
  # machined wall. Limit the mobile layer by liquid fraction and the
  # remaining stock, including the thin root land.
  var base:float=groove_rows[floori(float(i)/NX)]
  if next<LIQ:
   solid_floor[i]=height[i];episode_surface[i]=height[i]
  else:
   if phase[i]<LIQ:
    episode_surface[i]=height[i]
    episode_parent[i]=radial_height(volume_depth(height[i])-filler_q[i])
   # Anchor remelting to the pre-existing surface for this episode,
   # never chase a capillary depression down into the same substrate.
   # Existing deposited stock participates above the original root.
   var remelt:float=minf(DEPTH*clampf(next,0.0,1.0),maxf(0.0,pipe_wall_mm+episode_surface[i]-.1))
   var deepest:float=maxf(-pipe_wall_mm+.1,base-DEPTH)
   var target:float=maxf(deepest,episode_surface[i]-remelt)
   # Independently limit virtual parent-stock mobility at the bevel.
   # Filler can still reflow. The allowance is a grid-scale game-model
   # constraint, not physical fusion depth or a weld acceptance rule.
   if substrate_guard and is_bevel_row(floori(float(i)/NX)):
    var allowance:float=DX*.45
    var parent_floor:float=maxf(base-allowance,episode_parent[i]-allowance*clampf(next,0.0,1.0))
    target=maxf(target,parent_floor)
   if phase[i]<LIQ or next>phase[i]:solid_floor[i]=minf(height[i],target)
   elif next<phase[i]:
    solid_floor[i]=minf(height[i],maxf(solid_floor[i],height[i]-mobile_depth(i)*next/maxf(phase[i],.00001)))
 else:
  if phase[i]<LIQ and next>=LIQ:
   solid_floor[i]=maxf(base_at_row(floori(float(i)/NX))-DEPTH,height[i]-DEPTH)
 phase[i]=next
func is_bevel_row(row:int)->bool:
 if row<=0 or row>=NZ-1 or row==floori(float(NZ-1)*.5):return false
 return groove_rows[row]<-.0001 or groove_rows[row-1]<-.0001 or groove_rows[row+1]<-.0001
func filler_volume()->float:
 var sum:float=0.0
 if not groove_enabled():return 0.0
 for z in range(NZ):
  for x in range(period_x):sum+=filler_q[idx(x,z)]
 return sum*AREA
func mobile_depth(i:int)->float:
 return maxf(0.0,height[i]-solid_floor[i])
func gamma_at(i:int)->float:
 return surface_tension[i] if surface_tension[i]>.0 else maxf(.6,GAMMA_L+gamma_slope*(thermal[i]-1723.0))
func slope_term(dh:float)->float:
 var slope=dh/DX
 return slope/sqrt(1.0+slope*slope)
# At a liquid/solid interface use a contact-angle boundary condition,
# not the curvature of an imaginary free surface over the machined wall.
# For outward wall inclination beta, the equilibrium free-surface
# inclination is beta - theta. Blend only across the resolved mushy zone.
func wet_neighbor_weight(j:int)->float:
 # A contact angle is a boundary condition at a pinned solid contact
 # line, not an extra pressure source inside a connected mobile region.
 return 1.0 if phase[j]>=LIQ else 0.0
func capillary_face(i:int,j:int)->float:
 var actual:float=slope_term(height[i]-height[j])
 if not groove_enabled():return actual
 if phase[j]>=LIQ:return actual
 # The contact line meets the actual frozen prior bead or workpiece.
 # Original bevel normals are irrelevant once the groove is filled.
 var beta:float=atan((episode_surface[j]-episode_surface[i])/DX)
 var meniscus:float=sin(GROOVE_CONTACT_ANGLE-beta)
 # A shallow mobile skin is not a resolved meniscus. Avoid imposing
 # full contact-angle curvature on a virtually dry cell at the bevel.
 if substrate_guard and is_bevel_row(floori(float(i)/NX)):
  var support:float=smoothstep(0.0,DX,mobile_depth(i))
  return lerpf(actual,meniscus,support)
 return meniscus
func capillary_stiffness(i:int,j:int)->float:
 var derivative:float=slope_derivative(height[i]-height[j])
 return derivative*wet_neighbor_weight(j) if groove_enabled() else derivative
func pressure(i:int)->float:
 # d(surface area)/d(volume) plus hydrostatic and arc pressure, in Pa.
 # The discrete nonlinear area gradient remains bounded at steep slopes.
 var h=height[i]
 var cap:float
 if groove_enabled():cap=(capillary_face(i,x_left(i))+capillary_face(i,x_right(i))+capillary_face(i,i-NX)+capillary_face(i,i+NX))*gamma_at(i)/DX_M
 else:cap=(slope_term(h-height[x_left(i)])+slope_term(h-height[x_right(i)])+slope_term(h-height[i-NX])+slope_term(h-height[i+NX]))*gamma_at(i)/DX_M
  # Gravity potential follows the rotating ring; cylindrical curvature
 # adds a first-order radial curvature correction (thin-layer model).
 var y_mm=h
 if period_x>0:
  var r=float(period_x)*DX/TAU
  y_mm=(r+h)*gravity_cos[i%NX]-r
  cap+=gamma_at(i)*1000.0/maxf(r+h,.1)
 return RHO*G*y_mm*.001+cap+arc_pressure[i]
# Temperature dependence is a provisional Arrhenius-like rational
# approximation, anchored to published 304 nominal viscosity at liquidus.
# Its slope is NOT a measured 304L/308L material curve.
func liquid_viscosity(t:float)->float:
 return MU/clampf(1.0+.00125*(maxf(1723.0,t)-1723.0),1.0,2.8)
func mushy_resistance(f:float)->float:
 var l=clampf(f,0.0,1.0)
 return MUSHY_A*(1.0-l)*(1.0-l)/(l*l*l+MUSHY_EPS)
# Integrate a depth-averaged face momentum balance:
# rho du/dt = dp/dx + Marangoni - (3 mu/d^2 + A_mush) u.
# q = d*u; height-transfer rate = 1000*q/DX_M.
# Backward Euler couples the new pressure to the conservative transfer.
# No claim of resolved vertical velocity or convective acceleration.
func move_edge(i:int,j:int,old_rate:float,dt:float)->float:
 var melt=minf(phase[i],phase[j])
 if melt<LIQ or dt<=0.0:return 0.0
 var di=mobile_depth(i);var dj=mobile_depth(j)
 var depth=maxf(.03,(di+dj)*.5)*.001
 if groove_enabled():
  # Shared liquid thickness is limited by the shallow side of the face.
  # Harmonic mean avoids treating a nearly solid wall as a deep channel.
  depth=maxf(.005,2.0*maxf(di,.005)*maxf(dj,.005)/maxf(di+dj,.01))*.001
 var mu_i=viscosity[i] if viscosity[i]>0.0 else liquid_viscosity(thermal[i])
 var mu_j=viscosity[j] if viscosity[j]>0.0 else liquid_viscosity(thermal[j])
 var mu=(mu_i+mu_j)*.5
 # The cached term is populated by advance; standalone tests can set
 # phase directly and evaluate the same constitutive function.
 var mush=maxf(drag_mushy[i],drag_mushy[j])
 if mush==0.0 and melt<1.0:mush=mushy_resistance(melt)
 var geometric=DX_M*DX_M/(depth*1000.0)
 var inertia=RHO*geometric/(dt*dt)
 var resistance=(3.0*mu/(depth*depth)+mush)*geometric/dt
 var shear=1.5*(gamma_at(j)-gamma_at(i))/depth
 var drive=pressure(i)-pressure(j)+shear
 var memory=inertia*old_rate*dt
 var rhs=drive+memory
 var hi=height[i];var hj=height[j]
 var gi=gamma_at(i);var gj=gamma_at(j)
 var si=local_stiffness(i);var sj=local_stiffness(j)
 var shared=slope_derivative(hi-hj)
 if groove_enabled():shared*=.5*(wet_neighbor_weight(i)+wet_neighbor_weight(j))
 var stiffness=(gi*(si+shared)+gj*(sj+shared))/(DX_M*DX)+2.0*RHO*G*.001
 # Flux history and delta are equivalent volume per nominal cell area,
 # not radial displacement. Convert both endpoints with the same metric.
 var qi:float=hi;var qj:float=hj
 var donor_i:float=di;var donor_j:float=dj
 if period_x>0:
  qi=volume_depth(hi);qj=volume_depth(hj)
  donor_i=cell_mobile_volume(i);donor_j=cell_mobile_volume(j)
  stiffness*=.5*(radial_compliance(hi)+radial_compliance(hj))
 var delta=clampf(rhs/(maxf(stiffness,1.0)+resistance+inertia),-donor_j,donor_i)
 for attempt in range(6):
  if period_x>0:
   height[i]=radial_height(qi-delta);height[j]=radial_height(qj+delta)
  else:height[i]=hi-delta;height[j]=hj+delta
  var residual=pressure(i)-pressure(j)+shear+memory-(resistance+inertia)*delta
  if absf(residual)<=absf(rhs)+.001:
   if record_heat_flow and period_x>0:
    var ix:int=floori(float(i%NX)/REFINE);var iz:int=floori(float(floori(float(i)/NX))/REFINE)
    var jx:int=floori(float(j%NX)/REFINE);var jz:int=floori(float(floori(float(j)/NX))/REFINE)
    var coarse:int=iz*CX+ix
    if ix!=jx:mix_x[coarse]+=absf(delta)*AREA
    elif iz!=jz:mix_z[coarse]+=absf(delta)*AREA
   if groove_enabled():
    # Move the tracer with the accepted conservative face transfer.
    if delta>0.0 and donor_i>1e-10:
     var moved:float=minf(filler_q[i],delta*minf(1.0,filler_q[i]/donor_i))
     filler_q[i]-=moved;filler_q[j]+=moved
    elif delta<0.0 and donor_j>1e-10:
     var moved:float=minf(filler_q[j],-delta*minf(1.0,filler_q[j]/donor_j))
     filler_q[j]-=moved;filler_q[i]+=moved
   return delta/dt
  delta*=.5
 height[i]=hi;height[j]=hj
 return 0.0
func slope_derivative(dh:float)->float:
 var q=dh/DX
 var d=1.0+q*q
 return 1.0/(d*sqrt(d))
func local_stiffness(i:int)->float:
 var h=height[i]
 if groove_enabled():return capillary_stiffness(i,x_left(i))+capillary_stiffness(i,x_right(i))+capillary_stiffness(i,i-NX)+capillary_stiffness(i,i+NX)
 return slope_derivative(h-height[x_left(i)])+slope_derivative(h-height[x_right(i)])+slope_derivative(h-height[i-NX])+slope_derivative(h-height[i+NX])
func sample(x_mm:float,z_mm:float)->float:
 var u=fposmod(x_mm/DX,float(period_x)) if period_x>0 else clampf(x_mm/DX,0.0,float(NX-1))
 var v=clampf(z_mm/DX+float(NZ-1)*.5,0.0,float(NZ-1))
 var ix=floori(u);var iz=floori(v)
 var jx=ix+1 if period_x>0 else mini(ix+1,NX-1);var jz=mini(iz+1,NZ-1)
 var a=lerpf(height[idx(ix,iz)],height[idx(jx,iz)],u-ix)
 var b=lerpf(height[idx(ix,jz)],height[idx(jx,jz)],u-ix)
 var h=lerpf(a,b,v-iz)
 if period_x>0:h+=groove_at(z_mm)-lerpf(groove_rows[iz],groove_rows[jz],v-iz)
 return h
func validate_filled_optics()->bool:
 var g=get_script().new()
 g.period_x=200;g.groove_depth=5.588;g.groove_tan=tan(deg_to_rad(37.5));g.reset()
 var virgin:Image=g.optical_image(true)
 if absf(virgin.get_pixel(100,34).r)>.0001:return false
 # Manufactured planar free surface through the root of a deep groove.
 # The renderer must reproduce the plane, rather than the original V.
 for z in range(29,40):
  for x in range(95,106):g.height[g.idx(x,z)]=-2.0
 var im:Image=g.optical_image(true)
 for z in range(32,37):
  if absf(im.get_pixel(100,z).r+g.groove_rows[z]+2.0)>.004:return false
 print("WELD FILLED OPTICS PASS planar filled groove has no inherited centerline V")
 return true
func validate_groove_contact()->bool:
 var g=get_script().new()
 g.substrate_guard=false # existing comparator assertions
 g.period_x=200;g.groove_depth=2.413;g.groove_tan=tan(deg_to_rad(37.5));g.pipe_wall_mm=3.175;g.reset()
 var c:int=g.idx(100,34)
 var side:int=g.idx(100,35)
 var original:float=g.height[side]
 g.update_melt_phase(side,.05)
 if g.mobile_depth(side)>.05001 or g.mobile_depth(side)<.04999:return false
 g.update_melt_phase(c,1.0)
 if g.mobile_depth(c)>.66301:return false
 var expected:float=sin(GROOVE_CONTACT_ANGLE-atan((g.episode_surface[g.idx(100,36)]-g.episode_surface[side])/DX))
 if absf(g.capillary_face(side,g.idx(100,36))-expected)>.00001:return false
 if absf(g.capillary_face(c,side)-g.slope_term(g.height[c]-g.height[side]))>.00001:return false
 if absf(g.capillary_face(c,side)+g.capillary_face(side,c))>.00001:return false
 print("WELD WET FACE PASS antisymmetric curvature on connected liquid/mushy faces")
 var mass:float=g.volume()
 for k in range(20):g.move_edge(c,side,0.0,.001)
 if g.height[side]<original-.05001 or absf(g.volume()-mass)>.0001:return false
 var frozen:float=g.height[side]
 g.update_melt_phase(side,0.0)
 if g.mobile_depth(side)>.00001 or g.move_edge(c,side,0.0,.001)!=0.0 or g.height[side]!=frozen:return false
 g.update_melt_phase(side,.05)
 if g.mobile_depth(side)>.05001:return false
 # Radial fill and flow conserve the annular-sector volume even when
 # the donor and receiver sit at different radii.
 var q:float=g.volume_depth(-2.413)
 if absf(g.radial_height(q)+2.413)>.000001:return false
 if g.radial_compliance(-2.413)<=1.0:return false
 var pre:float=g.volume()
 var add:float=.125
 g.height[c]=g.radial_height(g.volume_depth(g.height[c])+add/AREA)
 if absf(g.volume()-pre-add)>.0001:return false
 # A previously deposited flat layer is not a V-shaped solid boundary.
 var a:int=g.idx(90,34);var b:int=g.idx(90,35)
 g.height[a]=-1.0;g.height[b]=-1.0
 g.update_melt_phase(a,0.0);g.update_melt_phase(b,0.0)
 g.update_melt_phase(a,.5)
 if absf(g.capillary_face(a,b)-sin(GROOVE_CONTACT_ANGLE))>.00001:return false
 var anchor:float=g.episode_surface[a]
 g.height[a]-=.2
 g.update_melt_phase(a,.8)
 if absf(g.episode_surface[a]-anchor)>.00001 or g.solid_floor[a]<anchor-.80001:return false
 if not validate_substrate_guard():return false
 print("WELD OVERLAP BOUNDARY PASS actual prior bead contact geometry and fixed remelt anchor")
 print("WELD RADIAL VOLUME PASS annular-sector deposition and conservative transfer")
 print("WELD GROOVE CONTACT PASS phase-limited wall mobility, wetting boundary, root stock, freeze/remelt and conservation")
 return true
func validate_substrate_guard()->bool:
 var g=get_script().new()
 g.period_x=200;g.groove_depth=5.588;g.groove_tan=tan(deg_to_rad(37.5));g.pipe_wall_mm=6.35;g.reset()
 var i:int=g.idx(100,38);var j:int=g.idx(101,38)
 var base:float=g.height[i]
 g.update_melt_phase(i,1.0);g.update_melt_phase(j,1.0)
 if g.mobile_depth(i)>DX*.45+.00001 or g.mobile_depth(i)<=0.0:return false
 # Two separate melt episodes cannot progressively excavate the bevel.
 g.height[i]=g.solid_floor[i]
 g.update_melt_phase(i,0.0);g.update_melt_phase(i,1.0)
 if g.solid_floor[i]<base-DX*.45-.00001:return false
 # Put a known amount of filler on the same cell and exercise transfer.
 var q:float=.5
 g.height[i]=g.radial_height(g.volume_depth(g.height[i])+q);g.filler_q[i]=q
 g.update_melt_phase(i,0.0);g.update_melt_phase(i,1.0)
 if g.mobile_depth(i)<=DX*.45:return false
 var mass:float=g.volume();var tracer:float=g.filler_volume()
 g.thermal[i]=1723.0;g.thermal[j]=1723.0
 for k in range(20):g.move_edge(i,j,0.0,.001)
 if absf(g.volume()-mass)>.0001 or absf(g.filler_volume()-tracer)>.000001:return false
 if g.filler_q[j]<=0.0 or g.height[i]<base-DX*.45-.00001:return false
 print("WELD PARENT STOCK PASS repeated melt bound, separate filler mobility and conservative tracer transport")
 return true
func volume()->float:
 var total:float=0.0
 if period_x>0:
  for z in range(NZ):
   var r:int=z*NX
   for x in range(period_x):total+=volume_depth(height[r+x])
 else:
  for q in height:total+=q
 return total*AREA-baseline_volume
# Numeric cross section at a material coordinate, independent of optics.
# x: geometric added area, y: remaining below nominal OD, z: area above OD,
# w: maximum depression below the original machined profile (all mm units).
func section_metrics(x_mm:float)->Vector4:
 var out=Vector4.ZERO
 for z in range(NZ):
  var zz:float=(float(z)-(NZ-1)*.5)*DX
  var h:float=sample(x_mm,zz)
  var base:float=groove_at(zz)
  var weight:float=.5 if z==0 or z==NZ-1 else 1.0
  out.x+=(h-base)*DX*weight
  out.y+=maxf(0.0,-h)*DX*weight
  out.z+=maxf(0.0,h)*DX*weight
  out.w=maxf(out.w,base-h)
 return out
func section_profile(x_mm:float)->PackedFloat32Array:
 var out=PackedFloat32Array()
 for z in range(NZ):
  out.append(sample(x_mm,(float(z)-(NZ-1)*.5)*DX))
 return out
func surface_range()->Vector2:
 var low:float=0.0;var high:float=0.0
 for q in height:
  low=minf(low,q);high=maxf(high,q)
 return Vector2(low,high)
# Local, linear optical filtering. No cross-section fit: connected beads
# are not one cap. Changing one pass must not reshape an entire column.
# Kernel support is two samples in travel and one transverse sample.
func mark_optical_dirty(changed:Rect2i):
 if not changed.has_area():return
 var padded=Rect2i(changed.position-Vector2i(2,1),changed.size+Vector2i(4,2)).intersection(Rect2i(0,0,NX,NZ))
 if period_x>0 and (padded.position.x<2 or padded.end.x>=period_x-1):padded=Rect2i(0,padded.position.y,period_x+1,padded.size.y)
 optical_dirty=optical_dirty.merge(padded) if optical_dirty.has_area() else padded
func optical_pending()->bool:
 return optical_dirty.has_area() or optical_last.has_area()
func optical_prefilter(x:int,z:int)->float:
 var a=z*NX
 if period_x>0:
  var c=posmod(x,period_x)
  var m1=c-1 if c>=1 else period_x-1
  var m2=c-2 if c>=2 else c+period_x-2
  var p1=c+1 if c+1<period_x else 0
  var p2=c+2 if c+2<period_x else c+2-period_x
  return (height[a+m2]+4.0*height[a+m1]+6.0*height[a+c]+4.0*height[a+p1]+height[a+p2])/16.0-groove_rows[z]
 var x0=maxi(0,x-2);var x1=maxi(0,x-1);var x3=mini(NX-1,x+1);var x4=mini(NX-1,x+2)
 return (height[a+x0]+4.0*height[a+x1]+6.0*height[a+x]+4.0*height[a+x3]+height[a+x4])/16.0
func optical_image(snap:bool=false)->Image:
 var changed=optical_dirty
 if snap:changed=Rect2i(0,0,period_x+1 if period_x>0 else NX,NZ)
 var work=changed
 if optical_last.has_area():work=work.merge(optical_last) if work.has_area() else optical_last
 # Copy preceding values before rebuilding any column, including the
 # padded neighborhood. This keeps temporal interpolation synchronized.
 for z in range(work.position.y,work.end.y):
  for x in range(work.position.x,work.end.x):
   var i=z*NX+x
   optical_pair[i*2]=optical_height[i]
 # Include transverse filter inputs outside the dirty rect.
 for z in range(maxi(0,changed.position.y-1),mini(NZ,changed.end.y+1)):
  for x in range(changed.position.x,changed.end.x):
   optical_raw[z*NX+x]=optical_prefilter(x,z)
 for z in range(changed.position.y,changed.end.y):
  for x in range(changed.position.x,changed.end.x):
   if period_x>0:
    # Filter the actual total surface, not the deposit residual alone.
    # Otherwise smoothing the residual over a sharp V and adding that V
    # back produces a line even on a perfectly planar filled groove.
    var zm:int=maxi(0,z-1);var zp:int=mini(NZ-1,z+1)
    var a:float=optical_raw[zm*NX+x];var b:float=optical_raw[z*NX+x];var c:float=optical_raw[zp*NX+x]
    var change:float=maxf(absf(a),maxf(absf(b),absf(c)))
    var blend:float=smoothstep(.0001,.02,change)
    var total:float=.125*(a+groove_rows[zm])+.75*(b+groove_rows[z])+.125*(c+groove_rows[zp])
    optical_height[z*NX+x]=lerpf(b,total-groove_rows[z],blend)
   else:
    optical_height[z*NX+x]=.125*optical_raw[maxi(0,z-1)*NX+x]+.75*optical_raw[z*NX+x]+.125*optical_raw[mini(NZ-1,z+1)*NX+x]
 for z in range(work.position.y,work.end.y):
  for x in range(work.position.x,work.end.x):
   var i=z*NX+x
   if snap:optical_pair[i*2]=optical_height[i]
   optical_pair[i*2+1]=optical_height[i]
 optical_last=Rect2i() if snap else changed
 optical_dirty=Rect2i()
 var im=Image.create_from_data(NX,NZ,false,Image.FORMAT_RGF,optical_pair.to_byte_array())
 im.convert(Image.FORMAT_RGH)
 return im
func validate_optical()->bool:
 var test=get_script().new()
 for z in range(10,59):
  for x in range(20,61):
   test.height[z*NX+x]=.2+.003*float(x-40)+.001*float(z-34)+(.025 if x%2==0 else -.025)
 for x in range(23,58):
  if absf(test.optical_prefilter(x,34)-(.2+.003*float(x-40)))>.000001:return false
 test.reset()
 # Two connected beads with a saddle. Butter the left crown only.
 # The old whole-column fit reshaped the untouched right crown.
 for x in range(20,61):
  for z in range(22,47):
   var a=maxf(0.0,1.0-pow((float(z)-28.0)/7.0,2.0))*.55
   var b=maxf(0.0,1.0-pow((float(z)-39.0)/8.0,2.0))*.80
   test.height[z*NX+x]=a+b
 var original:PackedFloat32Array=test.height.duplicate()
 var first:Image=test.optical_image(true)
 if first.get_format()!=Image.FORMAT_RGH or first.get_size()!=Vector2i(NX,NZ):return false
 var raw_sum:float=0.0;var optical_sum:float=0.0
 for z in range(NZ):
  raw_sum+=test.height[z*NX+40];optical_sum+=first.get_pixel(40,z).g
 if absf(raw_sum-optical_sum)>.006:return false
 for x in range(35,46):
  for z in range(26,31):
   test.height[z*NX+x]+=.30
   original[z*NX+x]+=.30
 test.mark_optical_dirty(Rect2i(35,26,11,5))
 var second:Image=test.optical_image()
 if second.get_pixel(40,28).g<=first.get_pixel(40,28).g+.25:return false
 for x in range(20,61):
  for z in range(32,NZ):
   if first.get_pixel(x,z).g!=second.get_pixel(x,z).g:return false
 if absf(second.get_pixel(40,28).r-first.get_pixel(40,28).g)>.001:return false
 var third:Image=test.optical_image()
 if third.get_pixel(40,28).r!=third.get_pixel(40,28).g:return false
 if original!=test.height:return false
 # Full reconstruction must also leave the untouched connected bead alone.
 var rebuilt:Image=test.optical_image(true)
 for z in range(32,NZ):
  if rebuilt.get_pixel(40,z).g!=first.get_pixel(40,z).g:return false
 print("WELD OPTICAL PASS local anti-grid filter, signed area, temporal pairs and unchanged physics")
 print("WELD BUTTER PASS connected neighboring crown unchanged after local deposition and full rebuild")
 return true
func image()->Image:
 # Native conversion/upload avoids per-texel scripting; signed mm values.
 var result=Image.create_from_data(NX,NZ,false,Image.FORMAT_RF,height.to_byte_array())
 result.convert(Image.FORMAT_RH)
 return result
func max_slope()->float:
 var result:float=0.0
 for z in range(1,NZ-1):
  for x in range(1,NX-1):
   var i=idx(x,z)
   result=maxf(result,maxf(absf(height[i]-height[x_right(i)]),absf(height[i]-height[i+NX]))/DX)
 return result
func validate()->bool:
 if not BeadGeometry.validate():return false
 var m=idx(20,20);var n=m+1
 phase[m]=1.0;phase[n]=1.0;thermal[m]=1723.0;thermal[n]=1723.0
 height[m]=.6
 var v0=volume()
 var p0=pressure(m)-pressure(n)
 var flux=move_edge(m,n,0.0,1.0/120.0)
 var p1=pressure(m)-pressure(n)
 if flux<=0.0 or absf(p1)>=absf(p0):return false
 phase[n]=0.0
 var frozen=height[n]
 if move_edge(m,n,flux,1.0/120.0)!=0.0 or height[n]!=frozen:return false
 if absf(volume()-v0)>.0001:return false
 var state=image()
 if state.get_format()!=Image.FORMAT_RH or state.get_width()!=NX or state.get_height()!=NZ:return false
 if absf(state.get_pixel(20,20).r-height[m])>.003:return false
 # Identical relief translated vertically must retain its mobility.
 # The former depth closure incorrectly scaled conductance with buildup.
 var flat=get_script().new()
 var stacked=get_script().new()
 var a=idx(35,35);var b=a+1
 for z in range(33,38):
  for x in range(33,39):
   stacked.height[idx(x,z)]=3.0
 for model in [flat,stacked]:
  model.update_melt_phase(a,1.0);model.update_melt_phase(b,1.0)
  model.thermal[a]=1723.0;model.thermal[b]=1723.0
  model.height[a]+=.3
 var fa:float=flat.move_edge(a,b,0.0,1.0/120.0)
 var fb:float=stacked.move_edge(a,b,0.0,1.0/120.0)
 if fa<=0.0 or absf(fa-fb)>.00002:return false
 var floor_before:float=stacked.solid_floor[a]
 var initial_volume:float=stacked.volume()
 for k in range(20):
  stacked.move_edge(a,b,0.0,1.0/120.0)
 if stacked.height[a]<floor_before-.00001 or stacked.height[b]<stacked.solid_floor[b]-.00001:return false
 if absf(stacked.volume()-initial_volume)>.0001:return false
 stacked.update_melt_phase(b,0.0)
 var solid:float=stacked.height[b]
 if stacked.move_edge(a,b,0.0,1.0/120.0)!=0.0 or stacked.height[b]!=solid:return false
 stacked.update_melt_phase(b,1.0)
 if absf(stacked.solid_floor[b]-maxf(-DEPTH,solid-DEPTH))>.00001:return false
 print("WELD SUBSTRATE PASS local mobile depth, height-translation invariance, solid donor limit and remelt mass conservation")
 # At equal height and temperature, pressure and shear cancel. Any
 # transfer is therefore due to retained momentum, not a pressure bias.
 var hot=get_script().new()
 var mushy=get_script().new()
 var cold=get_script().new()
 for model in [hot,mushy,cold]:
  model.thermal[a]=1723.0;model.thermal[b]=1723.0
  model.phase[a]=1.0;model.phase[b]=1.0
 mushy.phase[a]=.25;mushy.phase[b]=.25
 cold.phase[b]=0.0
 var hot_rate:float=hot.move_edge(a,b,10.0,.0005)
 var mush_rate:float=mushy.move_edge(a,b,10.0,.0005)
 if hot_rate<=0.0 or hot_rate>=10.0 or mush_rate<=0.0 or mush_rate>=hot_rate:return false
 if cold.move_edge(a,b,10.0,.0005)!=0.0 or cold.height[a]!=0.0 or cold.height[b]!=0.0:return false
 if absf(hot.volume())>.000001 or absf(mushy.volume())>.000001:return false
 if hot.liquid_viscosity(2500.0)>=hot.liquid_viscosity(1723.0):return false
 var next_rate:float=hot.move_edge(a,b,hot_rate,.0005)
 if not is_finite(next_rate):return false
 print("WELD MOMENTUM PASS zero-pressure inertial transfer, progressive Darcy damping, hot viscosity, frozen face and mass; liquid rate=",hot_rate," mush rate=",mush_rate)
 if not validate_optical():return false
 print("WELD INERTIA PASS implicit capillary momentum, phase gate, mass and signed surface")
 print("WELD CAPILLARY PASS pressure drop ",p0," -> ",p1," Pa; rho=",RHO," mu=",MU," gamma=",GAMMA_L)
 return true
