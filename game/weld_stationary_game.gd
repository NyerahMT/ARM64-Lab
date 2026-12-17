extends Control
const MaterialParcels=preload("res://weld_material_parcels.gd")
const ParticleCFD=preload("res://weld_particle_cfd.gd")
const VOFStation=preload("res://weld_vof_station.gd")
const Heightmap=preload("res://weld_heightmap_capture.gd")
var heightmap_capture=Heightmap.new()
var capture_enabled:bool=false
var capture_seconds:float=0.0
var capture_mesh_tick:int=0
var use_vof:bool=false
var use_vof_groove:bool=false
# Device checkpoint: stationary volume and height comparison modes.
# Conservative free-surface game fluid. All quantities are game units.
# Height is the actual visible surface, not passive dye. This is not a
# calibrated process model, a 3-D volume solver, or a metallurgy model.
class SurfaceFluid:
 extends RefCounted
 const N:int=32
 const REST:float=.45
 var h:=PackedFloat32Array()
 var activity:=PackedFloat32Array()
 var fx:=PackedFloat32Array()
 var fy:=PackedFloat32Array()
 var delta:=PackedFloat32Array()
 var texture:ImageTexture
 var ticks:int=0
 var expected:float=0.0
 var total:float=0.0
 var moving:float=0.0
 var cost_ms:float=0.0
 var healthy:bool=true

 func reset_state():
  h.resize(N*N);h.fill(REST)
  activity.resize(N*N);activity.fill(0.0)
  fx.resize(N*N);fx.fill(0.0)
  fy.resize(N*N);fy.fill(0.0)
  delta.resize(N*N);delta.fill(0.0)
  ticks=0;moving=0.0;expected=REST*N*N;total=expected;healthy=true
  publish_texture()

 func face(i:int,j:int,previous:float,drive:float)->float:
  var m:float=minf(activity[i],activity[j])
  if m<.001:return 0.0
  # Pairwise signed flux: equal removal and addition, no wrapping.
  var flux:float=(previous*.80+(h[i]-h[j])*.16+drive)*m
  return clampf(flux,-h[j]*.20,h[i]*.20)

 func advance(active:bool,pulse:bool):
  if not healthy:return
  var start:int=Time.get_ticks_usec()
  moving=0.0
  for y in range(N):
   for x in range(N):
    var i:int=x+y*N
    var q:=Vector2(x-(N-1)*.5,y-(N-1)*.5)
    var target:float=exp(-q.length_squared()*.055) if active else 0.0
    activity[i]=lerpf(activity[i],target,.15 if active else .035)
    if activity[i]<.001:activity[i]=0.0
    moving=maxf(moving,activity[i])
    if pulse:
     # A source adds material volume; it never stamps a bead shape.
     var added:float=.12*exp(-q.distance_squared_to(Vector2(0,2))*.65)
     h[i]+=added;expected+=added
  delta.fill(0.0)
  for y in range(N):
   for x in range(N):
    var i:int=x+y*N
    var q:=Vector2(x-(N-1)*.5,y-(N-1)*.5)
    var drive:=q*.009*exp(-q.length_squared()*.075) if active else Vector2.ZERO
    if x+1<N:
     var f:float=face(i,i+1,fx[i],drive.x)
     fx[i]=f;delta[i]-=f;delta[i+1]+=f
    if y+1<N:
     var f:float=face(i,i+N,fy[i],drive.y)
     fy[i]=f;delta[i]-=f;delta[i+N]+=f
  total=0.0
  for i in range(N*N):
   h[i]+=delta[i]
   if not is_finite(h[i]) or h[i]<0.0:
    healthy=false;return
   total+=h[i]
  if absf(total-expected)>.01:
   healthy=false;return
  ticks+=1
  publish_texture()
  var ms:float=(Time.get_ticks_usec()-start)*.001
  cost_ms=ms if cost_ms==0.0 else lerpf(cost_ms,ms,.15)

 func publish_texture():
  var pixels:=PackedFloat32Array()
  pixels.resize(N*N*4)
  for i in range(N*N):
   pixels[i*4]=h[i]
   pixels[i*4+1]=activity[i]
   pixels[i*4+2]=absf(fx[i])+absf(fy[i])
   pixels[i*4+3]=1.0
  var img:=Image.create_from_data(N,N,false,Image.FORMAT_RGBAF,pixels.to_byte_array())
  if texture==null:texture=ImageTexture.create_from_image(img)
  else:texture.update(img)

# Three-dimensional, dimensionless game-material experiment.
# Scalar occupancy is authoritative; the mesh is an extracted isosurface.
# This is not MPM, engineering CFD, or a calibrated process model.
class VolumeFluid:
 extends RefCounted
 const W:int=40
 const H:int=12
 const D:int=18
 const COUNT:int=W*H*D
 const CHUNK:int=6
 const CHUNKS:int=7
 const ISO:float=.5
 const CELL:float=.08
 # Physical scale of the experimental bead-on-plate mode. Rendering uses
 # CELL scene units; material calculations use MM_PER_CELL millimeters.
 const MM_PER_CELL:float=1.5
 const REFINE:int=2
 const TW:int=(W-2)*REFINE+2
 const TD:int=(D-2)*REFINE+2
 const AREA_SCALE:float=1.0/(REFINE*REFINE)
 const HEAT_CAPACITY:float=.0171
 const SOLIDUS:float=1370.0
 const LIQUIDUS:float=1450.0
 const LATENT:float=6.8
 const AMBIENT:float=20.0
 const MELT_START:float=(SOLIDUS-AMBIENT)*HEAT_CAPACITY
 const MELT_END:float=(LIQUIDUS-AMBIENT)*HEAT_CAPACITY+LATENT
 # Nominal low-sulfur stainless, same constitutive baseline as
 # weld_free_surface.gd. SI units in the momentum closure.
 const RHO:float=7000.0
 const MU:float=.0067
 const GAMMA_L:float=1.5
 const DGAMMA_DT:float=-.00049
 const G:float=9.80665
 const MU0:float=1.25663706212e-6
 const CELL_M:float=MM_PER_CELL*.001
 const DX_M:float=CELL_M/REFINE
 const ARC_SIGMA_M:float=.0014
 const MUSHY_A:float=1.0e4
 # Six finite volumes resolve the existing 4.5 mm plate thickness.
 # Enthalpy units remain J per equivalent coarse cell; each layer
 # represents half of that volume. No empirical penetration curve.
 const DEPTH_LAYERS:int=6
 const LAYER_MM:float=3.0*MM_PER_CELL/DEPTH_LAYERS
 const LAYER_SCALE:float=LAYER_MM/MM_PER_CELL
 const PLANE:int=TW*TD
 const THERMAL_DIFF_MM2_S:float=3.6
 const BACKING_H:float=6300.0
 const EMISSIVITY:float=.35
 const STEFAN_BOLTZMANN:float=5.670374419e-8
 var depth_energy:=PackedFloat32Array()
 var depth_next:=PackedFloat32Array()
 var depth_sensible:=PackedFloat32Array()
 var molten_depth:=PackedFloat32Array()
 var fusion_depth:=PackedFloat32Array()
 var peak_fusion_mm:float=0.0
 var max_molten_mm:float=0.0
 var thermal_cost_ms:float=0.0
 var gamma_slope:float=DGAMMA_DT
 var surface_gamma:=PackedFloat32Array()
 var arc_pressure:=PackedFloat32Array()
 var thermal_mode:bool=false
 # Actual transferred material is stored as parcels, including filler
 # provenance. The current CFD still supplies lateral face fluxes.
 var material=MaterialParcels.new()
 var track_parcels:bool=true
 var amps:float=120.0
 var volts:float=10.0
 var rod_ipm:float=30.0
 var rod_in:float=.035
 var energy:=PackedFloat32Array()
 var energy_next:=PackedFloat32Array()
 var phase:=PackedFloat32Array()
 # Signed distance proxy in coarse-cell units: positive inside molten
 # material. The zero contour is independent of the surface mesh.
 var front_phi:=PackedFloat32Array()
 var front_next:=PackedFloat32Array()
 var front_source_x:float=0.0
 var column_height:=PackedFloat32Array()
 var head:=PackedFloat32Array()
 var flow_x:=PackedFloat32Array()
 var flow_z:=PackedFloat32Array()
 var heat_weight:=PackedFloat32Array()
 var peak_temp:float=AMBIENT
 var liquid_columns:int=0
 var input_j:float=0.0
 var loss_j:float=0.0
 var thermal_total:float=0.0
 var feed_requested:float=0.0
 var feed_rejected:float=0.0
 const CORNERS:Array[Vector3i]=[Vector3i(0,0,0),Vector3i(1,0,0),Vector3i(1,1,0),Vector3i(0,1,0),Vector3i(0,0,1),Vector3i(1,0,1),Vector3i(1,1,1),Vector3i(0,1,1)]
 const EDGES:Array[Vector2i]=[Vector2i(0,1),Vector2i(1,2),Vector2i(2,3),Vector2i(3,0),Vector2i(4,5),Vector2i(5,6),Vector2i(6,7),Vector2i(7,4),Vector2i(0,4),Vector2i(1,5),Vector2i(2,6),Vector2i(3,7)]
 var fill:=PackedFloat32Array()
 var active_min:int=W
 var active_max:int=-1
 var source_x:float=(W-1)*.5
 var visited:int=0
 var dirty:=PackedByteArray()
 var dirty_samples:=PackedByteArray()
 var chunk_meshes:Array[ArrayMesh]=[]
 var chunk_counts:=PackedInt32Array()
 var rebuilt:int=0
 var mesh_cells:int=0
 var last_mesh_cells:int=0
 var total_triangles:int=0
 var mixed:=PackedInt32Array()
 var values:=PackedFloat32Array()
 var offsets:PackedInt32Array=PackedInt32Array([0,1,1+W,W,W*H,1+W*H,1+W+W*H,W+W*H])
 var mobile:=PackedFloat32Array()
 var ids:=PackedInt32Array()
 var vertices:=PackedVector3Array()
 var normals:=PackedVector3Array()
 var colors:=PackedColorArray()
 var triangles:=PackedInt32Array()
 var total:float=0.0
 var expected:float=0.0
 var initial:float=0.0
 var moving:float=0.0
 var cost_ms:float=0.0
 var mesh_ms:float=0.0
 var ticks:int=0
 var healthy:bool=true

 func at(x:int,y:int,z:int)->int:
  return x+W*(y+H*z)

 func reset_state():
  fill.resize(COUNT);fill.fill(0.0)
  mobile.resize(COUNT);mobile.fill(0.0)
  ids.resize(COUNT);ids.fill(-1)
  total=0.0
  for z in range(1,D-1):
   for y in range(1,4):
    for x in range(1,W-1):
     fill[at(x,y,z)]=1.0;total+=1.0
  initial=total;expected=total;moving=0.0;ticks=0;healthy=true;cost_ms=0.0
  active_min=W;active_max=-1;source_x=(W-1)*.5;visited=0;values.resize(8)
  dirty.resize(CHUNKS);dirty.fill(1)
  dirty_samples.resize(W);dirty_samples.fill(0)
  chunk_meshes.resize(CHUNKS);chunk_counts.resize(CHUNKS);chunk_counts.fill(0)
  rebuilt=0;mesh_cells=0;last_mesh_cells=0;total_triangles=0
  energy.resize(TW*TD);energy.fill(0.0)
  energy_next.resize(TW*TD);energy_next.fill(0.0)
  depth_energy.resize(PLANE*DEPTH_LAYERS);depth_energy.fill(0.0)
  depth_next.resize(PLANE*DEPTH_LAYERS);depth_next.fill(0.0)
  depth_sensible.resize(PLANE*DEPTH_LAYERS);depth_sensible.fill(0.0)
  molten_depth.resize(PLANE);molten_depth.fill(0.0)
  fusion_depth.resize(PLANE);fusion_depth.fill(0.0)
  peak_fusion_mm=0.0;max_molten_mm=0.0;thermal_cost_ms=0.0
  material.reset(TW,TD,DEPTH_LAYERS,MM_PER_CELL,REFINE)
  phase.resize(TW*TD);phase.fill(0.0)
  front_phi.resize(TW*TD);front_phi.fill(-2.0)
  front_next.resize(TW*TD);front_next.fill(-2.0)
  front_source_x=source_x
  column_height.resize(TW*TD);column_height.fill(0.0)
  head.resize(TW*TD);head.fill(0.0)
  surface_gamma.resize(TW*TD);surface_gamma.fill(GAMMA_L)
  arc_pressure.resize(TW*TD);arc_pressure.fill(0.0)
  flow_x.resize(TW*TD);flow_x.fill(0.0)
  flow_z.resize(TW*TD);flow_z.fill(0.0)
  heat_weight.resize(TW*TD);heat_weight.fill(0.0)
  for z in range(1,TD-1):
   for x in range(1,TW-1):column_height[x+TW*z]=3.0
  peak_temp=AMBIENT;liquid_columns=0;input_j=0.0;loss_j=0.0;thermal_total=0.0;feed_requested=0.0;feed_rejected=0.0

 func mark_sample(x:int):
  # A quad owned at x uses lattice samples from x-1 through x+1.
  var halo:int=3 if thermal_mode else 1
  @warning_ignore("integer_division")
  var first:int=maxi(0,x-halo)/CHUNK
  @warning_ignore("integer_division")
  var last:int=mini(W-2,x+halo)/CHUNK
  for c in range(first,last+1):dirty[c]=1

 func transfer(i:int,j:int,bias:float,step_scale:float=1.0):
  var m:float=minf(mobile[i],mobile[j])
  if m<.001:return
  var q:float=(.13*(fill[i]-fill[j])+bias)*m*step_scale
  q=clampf(q,-minf(fill[j],1.0-fill[i]),minf(fill[i],1.0-fill[j]))
  if q!=0.0:
   fill[i]-=q;fill[j]+=q

 # Enthalpy inversion shared by all six through-thickness control
 # volumes. Constant sensible heat capacity is a nominal alloy closure.
 func temperature(e:float)->float:
  if e<MELT_START:return AMBIENT+e/HEAT_CAPACITY
  if e<MELT_END:return lerpf(SOLIDUS,LIQUIDUS,(e-MELT_START)/(MELT_END-MELT_START))
  return LIQUIDUS+(e-MELT_END)/HEAT_CAPACITY

 # Thermal columns are authoritative; the old occupancy field is
 # retained only for legacy mode. A fine cell covers one quarter of a
 # coarse column's area, and the height unit remains the same.
 func fine_coord(i:int)->float:
  return .5+(float(i)-.5)/REFINE

 func write_column(c:int):
  var x:float=fine_coord(c%TW)
  dirty_samples[clampi(roundi(x),1,W-2)]=1

 # Surface tension of the nominal low-sulfur alloy. The slope can
 # be changed for sensitivity studies, not inferred from unknown chemistry.
 func gamma_at_temperature(t:float)->float:
  return maxf(.6,GAMMA_L+gamma_slope*(t-LIQUIDUS))

 func capillary_slope(dh:float)->float:
  var slope:float=dh*REFINE
  return slope/sqrt(1.0+slope*slope)

 func pressure_at(c:int)->float:
  var h:float=column_height[c]
  var curvature:float=(capillary_slope(h-column_height[c-1])+capillary_slope(h-column_height[c+1])+capillary_slope(h-column_height[c-TW])+capillary_slope(h-column_height[c+TW]))/DX_M
  return RHO*G*(h-3.0)*CELL_M+surface_gamma[c]*curvature+arc_pressure[c]

 func surface_shear(a:int,b:int,depth:float)->float:
  # Positive force moves the surface toward higher surface tension.
  return 1.5*(surface_gamma[b]-surface_gamma[a])/depth

 func thermal_face(a:int,b:int,previous:float,dt:float)->float:
  var mobility:float=minf(phase[a],phase[b])
  if mobility<.001:return 0.0
  # Use the connected liquid thickness from the volumetric enthalpy
  # solution. A shallow side limits transport across the shared face.
  var da:float=molten_depth[a]*.001
  var db:float=molten_depth[b]*.001
  if minf(da,db)<.000001:return 0.0
  var depth:float=maxf(.000001,2.0*da*db/(da+db))
  var mush:float=MUSHY_A*pow(1.0-mobility,2.0)/(pow(mobility,3.0)+.001)
  var geometric:float=DX_M*DX_M*CELL_M/depth
  var inertia:float=RHO*geometric/(dt*dt)
  var drag:float=(3.0*MU/(depth*depth)+mush)*geometric/dt
  # Backward-Euler local capillary stiffness bounds the response to
  # a signed height exchange. Ten is the flat five-point pair Jacobian.
  var stiffness:float=5.0*(surface_gamma[a]+surface_gamma[b])*CELL_M/(DX_M*DX_M)+2.0*RHO*G*CELL_M
  var drive:float=pressure_at(a)-pressure_at(b)+surface_shear(a,b,depth)
  var q:float=(drive+inertia*previous*dt)/(inertia+drag+stiffness)
  # The resolved molten thickness bounds accessible stock; retain
  # a small numerical bottom margin in this height-field prototype.
  var donor_a:float=minf(maxf(0.0,column_height[a]-.05),da/CELL_M)
  var donor_b:float=minf(maxf(0.0,column_height[b]-.05),db/CELL_M)
  q=clampf(q,-minf(donor_b,float(H-2)-column_height[a]),minf(donor_a,float(H-2)-column_height[b]))
  if track_parcels:
   q=material.transfer(a,b,q)
   column_height[a]=material.heights[a];column_height[b]=material.heights[b]
  else:
   column_height[a]-=q;column_height[b]+=q
  if absf(q)>1e-8:write_column(a);write_column(b)
  return q/dt if absf(q)>1e-8 else 0.0

 # Bilinear backtrace of the previous implicit field. This predictor
 # is corrected against the enthalpy solution, not used to move mass.
 func front_backtrace(x:float,z:float)->float:
  x=clampf(x,1.0,float(TW-2));z=clampf(z,1.0,float(TD-2))
  var ix:int=floori(x);var iz:int=floori(z)
  var jx:int=mini(ix+1,TW-2);var jz:int=mini(iz+1,TD-2)
  return lerpf(lerpf(front_phi[ix+TW*iz],front_phi[jx+TW*iz],x-ix),lerpf(front_phi[ix+TW*jz],front_phi[jx+TW*jz],x-ix),z-iz)

 func advance_front(active:bool,dt:float):
  var drift:float=clampf(source_x-front_source_x,-.25,.25) if active and ticks>0 else 0.0
  front_source_x=source_x
  for z in range(1,TD-1):
   for x in range(1,TW-1):
    var c:int=x+TW*z
    var e:float=energy[c]
    if e<MELT_START-8.0 and front_phi[c]<-.5:
     front_next[c]=-2.0;continue
    # Reinitialize in a narrow band using the local enthalpy gradient.
    # Away from the band the sign is sufficient. Thermal accounting
    # and phase-dependent feed/flux continue to use the original field.
    var gx:float=(energy[c+1]-energy[c-1])*.5*REFINE
    var gz:float=(energy[c+TW]-energy[c-TW])*.5*REFINE
    var gradient:float=maxf(sqrt(gx*gx+gz*gz),1.0)
    var target:float=clampf((e-MELT_START)/gradient,-2.0,2.0)
    var vx:float=clampf(.5*(flow_x[c]+flow_x[c-1])*phase[c],-2.0,2.0)
    var vz:float=clampf(.5*(flow_z[c]+flow_z[c-TW])*phase[c],-2.0,2.0)
    var predicted:float=front_backtrace(x-(drift+vx*dt)*REFINE,z-vz*dt*REFINE)
    # Bound the predictor to 0.08 coarse cells (0.12 mm) of the
    # thermally reconstructed interface; never maintain a cold pool.
    front_next[c]=clampf(lerpf(predicted,target,.70),target-.08,target+.08) if absf(target)<1.5 else target
  var previous:PackedFloat32Array=front_phi;front_phi=front_next;front_next=previous
  if liquid_columns==0:front_phi.fill(-2.0)

 # CPU equivalent of the fragment shader's continuous cubic contour.
 func front_distance(x:float,z:float)->float:
  return column_sample(front_phi,x,z)

 func front_edge(z:float)->float:
  var hi:float=fine_coord(TW-2)
  var high_value:float=front_distance(hi,z)
  if high_value>=0.0:return hi
  for x in range(TW-3,0,-1):
   var lo:float=fine_coord(x)
   if front_distance(lo,z)>=0.0:
    for iteration in range(12):
     var mid:float=(lo+hi)*.5
     if front_distance(mid,z)>=0.0:lo=mid
     else:hi=mid
    return (lo+hi)*.5
   hi=lo
  return -INF

 # Three-dimensional conduction of temperature (not enthalpy) with
 # latent heat inversion. Face fluxes cancel between adjacent volumes.
 # Surface radiation/convection and an effective backing contact are
 # the only external losses. A fixed substrate grid is the first
 # depth-resolved coupling; it is not yet an advected 3D free surface.
 func advance_depth(supplied:float,weight_sum:float,dt:float):
  var started:int=Time.get_ticks_usec()
  var lateral:float=THERMAL_DIFF_MM2_S*dt/pow(MM_PER_CELL/REFINE,2.0)
  var vertical:float=THERMAL_DIFF_MM2_S*dt/(LAYER_MM*LAYER_MM)
  var face_area:float=DX_M*DX_M
  var scale:float=AREA_SCALE*LAYER_SCALE
  for i in range(depth_energy.size()):
   var e:float=depth_energy[i]
   depth_sensible[i]=(temperature(e)-AMBIENT)*HEAT_CAPACITY if e>0.0 else 0.0
  max_molten_mm=0.0
  for k in range(DEPTH_LAYERS):
   var offset:int=k*PLANE
   for z in range(1,TD-1):
    for x in range(1,TW-1):
     var c:int=x+TW*z
     var i:int=offset+c
     var t:float=depth_sensible[i]
     var lap:float=0.0
     if x>1:lap+=depth_sensible[i-1]-t
     if x<TW-2:lap+=depth_sensible[i+1]-t
     if z>1:lap+=depth_sensible[i-TW]-t
     if z<TD-2:lap+=depth_sensible[i+TW]-t
     var through:float=0.0
     if k>0:through+=depth_sensible[i-PLANE]-t
     if k<DEPTH_LAYERS-1:through+=depth_sensible[i+PLANE]-t
     var lost:float=0.0
     var gained:float=0.0
     if k==0:
      var tk:float=t/HEAT_CAPACITY+AMBIENT+273.15
      lost=(EMISSIVITY*STEFAN_BOLTZMANN*(pow(tk,4.0)-pow(AMBIENT+273.15,4.0))+15.0*t/HEAT_CAPACITY)*face_area*dt/scale
      gained=supplied*heat_weight[c]/maxf(weight_sum,1e-9)/scale
     elif k==DEPTH_LAYERS-1:
      lost=BACKING_H*t/HEAT_CAPACITY*face_area*dt/scale
     var next:float=depth_energy[i]+lateral*lap+vertical*through-lost+gained
     if next<0.0:
      lost+=next;next=0.0
     depth_next[i]=next
     loss_j+=lost*scale;thermal_total+=next*scale
  var old:PackedFloat32Array=depth_energy;depth_energy=depth_next;depth_next=old
  # Connected liquid and fusion envelopes are distinct: current depth
  # controls fluid mobility; deepest-ever solidus crossing survives
  # cooling. Integrate phase fractions rather than count binary cells.
  for z in range(1,TD-1):
   for x in range(1,TW-1):
    var c:int=x+TW*z
    var top:float=depth_energy[c]
    energy[c]=top
    var p:float=clampf((top-MELT_START)/(MELT_END-MELT_START),0.0,1.0)
    if phase[c]!=p:write_column(c)
    phase[c]=p
    if p>.001:liquid_columns+=1
    peak_temp=maxf(peak_temp,temperature(top))
    moving=maxf(moving,p)
    var d:float=0.0
    var penetration:float=0.0
    for k in range(DEPTH_LAYERS):
     var e:float=depth_energy[c+k*PLANE]
     var fraction:float=clampf((e-MELT_START)/(MELT_END-MELT_START),0.0,1.0)
     if fraction<=.001:break
     d+=fraction*LAYER_MM
     penetration=(float(k)+fraction)*LAYER_MM
    molten_depth[c]=d
    fusion_depth[c]=maxf(fusion_depth[c],penetration)
    peak_fusion_mm=maxf(peak_fusion_mm,penetration)
    max_molten_mm=maxf(max_molten_mm,d)
    visited+=1
  thermal_cost_ms=(Time.get_ticks_usec()-started)*.001

 func advance_thermal(active:bool,pulse:bool,feed:bool,dt:float):
  var start:int=Time.get_ticks_usec()
  var weight_sum:float=0.0
  var feed_sum:float=0.0
  var center_z:float=(D-1)*.5
  var power:float=.60*amps*volts if active else 0.0
  var sigma:float=1.4
  for z in range(1,TD-1):
   for x in range(1,TW-1):
    var c:int=x+TW*z
    var dx:float=fine_coord(x)-source_x
    var dz:float=fine_coord(z)-center_z
    var w:float=exp(-(dx*dx+dz*dz)/(2.0*sigma*sigma)) if active and absf(dx)<6.0 and absf(dz)<6.0 else 0.0
    heat_weight[c]=w;weight_sum+=w
  var supplied:float=power*dt
  input_j+=supplied
  peak_temp=AMBIENT;liquid_columns=0;thermal_total=0.0;moving=0.0;visited=0
  advance_depth(supplied,weight_sum,dt)
  # Physical rod volume enters only where the receiving pool is molten.
  # Unaccepted rod volume is recorded, never silently deposited cold.
  var rod_area:float=PI*pow(rod_in*25.4*.5,2.0)
  var incoming:float=rod_area*(rod_ipm*25.4/60.0*dt if feed and active else 0.0)/pow(MM_PER_CELL,3.0)
  if pulse and active:incoming+=rod_area*2.0/pow(MM_PER_CELL,3.0)
  feed_requested+=incoming
  if incoming>0.0:
   for z in range(1,TD-1):
    for x in range(1,TW-1):
     var c:int=x+TW*z
     var dx:float=fine_coord(x)-source_x+.65
     var dz:float=fine_coord(z)-center_z
     var w:float=exp(-(dx*dx+dz*dz)*.9)*phase[c] if absf(dx)<3.0 and absf(dz)<3.0 else 0.0
     heat_weight[c]=w;feed_sum+=w
   var accepted:float=0.0
   if feed_sum>.01:
    for z in range(1,TD-1):
     for x in range(1,TW-1):
      var c:int=x+TW*z
      var add:float=minf(float(H-2)-column_height[c],incoming*heat_weight[c]/feed_sum/AREA_SCALE)
      if add>0.0:write_column(c)
      if track_parcels:
       material.add_filler(c,add)
       column_height[c]=material.heights[c]
      else:column_height[c]+=add
      accepted+=add*AREA_SCALE
   expected+=accepted;feed_rejected+=incoming-accepted
  # Arc stagnation load uses the magnetic pressure scale, not a
  # measured plasma pressure distribution. Pressure and Marangoni
  # shear enter the same conservative depth-averaged face balance.
  var arc_peak:float=MU0*amps*amps/(8.0*PI*PI*ARC_SIGMA_M*ARC_SIGMA_M) if active else 0.0
  for z in range(1,TD-1):
   for x in range(1,TW-1):
    var c:int=x+TW*z
    if phase[c]<.001:continue
    surface_gamma[c]=gamma_at_temperature(temperature(energy[c]))
    var dx:float=(fine_coord(x)-source_x)*CELL_M
    var dz:float=(fine_coord(z)-center_z)*CELL_M
    arc_pressure[c]=arc_peak*exp(-(dx*dx+dz*dz)/(2.0*ARC_SIGMA_M*ARC_SIGMA_M))
  for zz in range(1,TD-1):
   for xx in range(1,TW-1):
    var x:int=xx if ticks%2==0 else TW-1-xx
    var z:int=zz if ticks%2==0 else TD-1-zz
    var c:int=x+TW*z
    if phase[c]<.001:
     flow_x[c]=0.0;flow_z[c]=0.0;continue
    if x<TW-2:flow_x[c]=thermal_face(c,c+1,flow_x[c],dt)
    if z<TD-2:flow_z[c]=thermal_face(c,c+TW,flow_z[c],dt)
  total=0.0
  for z in range(1,TD-1):
   for x in range(1,TW-1):
    var c:int=x+TW*z
    if not is_finite(column_height[c]) or column_height[c]<.04999 or column_height[c]>H-2+.00001:
     healthy=false;return
    total+=column_height[c]*AREA_SCALE
  if track_parcels and ticks%120==0 and not material.validate():
   healthy=false;return
  if absf(total-expected)>.01 or absf(thermal_total-(input_j-loss_j))>.1:
   healthy=false;return
  advance_front(active,dt)
  # Continue conduction and cooldown after the last liquid disappears.
  moving=maxf(moving,.002 if peak_temp>25.0 else 0.0)
  ticks+=1;cost_ms=(Time.get_ticks_usec()-start)*.001

 func advance(active:bool,pulse:bool,feed:bool=false,dt:float=.05):
  if not healthy:return
  if thermal_mode:
   advance_thermal(active,pulse,feed,dt);return
  var start:int=Time.get_ticks_usec()
  var step_scale:float=clampf(dt/.05,0.0,1.0)
  var response:float=1.0-pow(.75 if active else .94,step_scale)
  var lo:int=active_min
  var hi:int=active_max
  if active or pulse:
   lo=mini(lo,maxi(1,floori(source_x)-8))
   hi=maxi(hi,mini(W-2,ceili(source_x)+8))
  moving=0.0;visited=0
  if lo>hi:return
  var next_lo:int=W
  var next_hi:int=-1
  for z in range(1,D-1):
   var dz:float=z-(D-1)*.5
   for y in range(1,H-1):
    var dy:float=(y-3.5)*1.5
    for x in range(lo,hi+1):
     var i:int=at(x,y,z)
     var dx:float=x-source_x
     var target:float=exp(-(dx*dx+dy*dy+dz*dz)*.15) if active else 0.0
     mobile[i]=lerpf(mobile[i],target,response)
     if mobile[i]<.001:mobile[i]=0.0
     else:
      next_lo=mini(next_lo,x);next_hi=maxi(next_hi,x)
     moving=maxf(moving,mobile[i]);visited+=1
     if (pulse or feed) and y>=4 and y<=6 and absf(dx)<4.0:
      var rate:float=(.32 if pulse else 0.0)+(.085*step_scale if feed else 0.0)
      var add:float=minf(1.0-fill[i],rate*exp(-(dx*dx+(dy-2.0)*(dy-2.0)+(dz-1.0)*(dz-1.0))*.7))
      if add>0.0:
       fill[i]+=add;expected+=add
  for zz in range(1,D-1):
   for yy in range(1,H-1):
    for xx in range(lo,hi+1):
     var x:int=xx if ticks%2==0 else lo+hi-xx
     var y:int=yy if ticks%2==0 else H-1-yy
     var z:int=zz if ticks%2==0 else D-1-zz
     var i:int=at(x,y,z)
     if mobile[i]<.001:continue
     if x<hi:transfer(i,i+1,0.0,step_scale)
     if y<H-2:transfer(i,i+W,-.08,step_scale)
     if z<D-2:transfer(i,i+W*H,0.0,step_scale)
  # Every changed sample is inside the previous/new mobile bounds or
  # the independent filler source. Mark each column once, not each face.
  var changed_lo:int=mini(active_min,next_lo)
  var changed_hi:int=maxi(active_max,next_hi)
  if pulse or feed:
   changed_lo=mini(changed_lo,maxi(1,floori(source_x)-4))
   changed_hi=maxi(changed_hi,mini(W-2,ceili(source_x)+4))
  for x in range(changed_lo,changed_hi+1):dirty_samples[x]=1
  active_min=next_lo;active_max=next_hi
  total=0.0
  for v in fill:
   if not is_finite(v) or v<-.00001 or v>1.00001:
    healthy=false;return
   total+=v
  if absf(total-expected)>.01:healthy=false;return
  ticks+=1
  cost_ms=(Time.get_ticks_usec()-start)*.001

 func pos(p:Vector3)->Vector3:
  return (p-Vector3((W-1)*.5,3.5,(D-1)*.5))*CELL

 func emit_quad(a:int,b:int,c:int,d:int,outward:Vector3):
  if mini(mini(a,b),mini(c,d))<0:return
  var cross:Vector3=(vertices[b]-vertices[a]).cross(vertices[c]-vertices[a])
  # Godot front faces use clockwise winding.
  if cross.dot(outward)>0.0:
   triangles.append_array(PackedInt32Array([a,c,b,a,d,c]))
  else:
   triangles.append_array(PackedInt32Array([a,b,c,a,c,d]))

 # Thermal mode has a single-valued material column, so reconstruct its
 # actual continuous height directly rather than thresholding occupancy.
 # Fixed topology is intentional; this path cannot represent overhangs.
 # Shape-preserving cubic Hermite interpolation. It passes through
 # material samples, avoids overshoot, and removes bilinear slope kinks.
 func monotone(a:float,b:float,c:float,d:float,t:float)->float:
  var delta:float=c-b
  var left:float=b-a
  var right:float=d-c
  var m0:float=2.0*left*delta/(left+delta) if left*delta>0.0 else 0.0
  var m1:float=2.0*right*delta/(right+delta) if right*delta>0.0 else 0.0
  var t2:float=t*t
  var t3:float=t2*t
  return (2.0*t3-3.0*t2+1.0)*b+(t3-2.0*t2+t)*m0+(-2.0*t3+3.0*t2)*c+(t3-t2)*m1

 func row_sample(field:PackedFloat32Array,ix:int,z:int,t:float)->float:
  var base:int=clampi(z,1,TD-2)*TW
  return monotone(field[base+maxi(1,ix-1)],field[base+ix],field[base+mini(TW-2,ix+1)],field[base+mini(TW-2,ix+2)],t)

 func column_sample(field:PackedFloat32Array,x:float,z:float)->float:
  x=clampf((x-.5)*REFINE+.5,1.0,float(TW-2))
  z=clampf((z-.5)*REFINE+.5,1.0,float(TD-2))
  var ix:int=floori(x);var iz:int=floori(z)
  var t:float=x-ix
  return monotone(row_sample(field,ix,iz-1,t),row_sample(field,ix,iz,t),row_sample(field,ix,iz+1,t),row_sample(field,ix,iz+2,t),z-iz)

 func grid_coord(i:int,limit:int)->float:
  if i==0:return .5
  if i==limit-1:return float(limit)-1.5
  return float(i)

 func sub_coord(i:int,limit:int)->float:
  @warning_ignore("integer_division")
  var a:int=i/2
  if i%2==0:return grid_coord(a,limit)
  return .5*(grid_coord(a,limit)+grid_coord(a+1,limit))

 func append_vertex(p:Vector3,n:Vector3,live:float)->int:
  var i:int=vertices.size()
  vertices.append(pos(p));normals.append(n);colors.append(Color(live,0.0,0.0,1.0))
  return i

 func wall(a:Vector3,b:Vector3,outward:Vector3):
  var i:int=append_vertex(a,outward,0.0)
  var j:int=append_vertex(b,outward,0.0)
  var k:int=append_vertex(Vector3(b.x,.5,b.z),outward,0.0)
  var l:int=append_vertex(Vector3(a.x,.5,a.z),outward,0.0)
  emit_quad(i,j,k,l,outward)

 func thermal_mesh_arrays(owner_lo:int,owner_hi:int)->Array:
  var start:int=Time.get_ticks_usec()
  vertices.clear();normals.clear();colors.clear();triangles.clear()
  var first:int=owner_lo*2
  var last:int=(owner_hi+1)*2
  var depth:int=(D-1)*2
  var width:int=last-first+1
  mesh_cells=(width-1)*depth
  # Shared world-coordinate samples and normals on every chunk boundary.
  for iz in range(depth+1):
   var z:float=sub_coord(iz,D)
   for ix in range(first,last+1):
    var x:float=sub_coord(ix,W)
    var h:float=column_sample(column_height,x,z)
    var gx:float=column_sample(column_height,x+.5,z)-column_sample(column_height,x-.5,z)
    var gz:float=column_sample(column_height,x,z+.5)-column_sample(column_height,x,z-.5)
    append_vertex(Vector3(x,.5+h,z),Vector3(-gx,1.0,-gz).normalized(),column_sample(phase,x,z))
  for iz in range(depth):
   for ix in range(width-1):
    var i:int=ix+width*iz
    triangles.append_array(PackedInt32Array([i,i+1,i+1+width,i,i+1+width,i+width]))
  var bottom:int=vertices.size()
  for iz in range(depth+1):
   for ix in range(first,last+1):
    append_vertex(Vector3(sub_coord(ix,W),.5,sub_coord(iz,D)),Vector3.DOWN,0.0)
  for iz in range(depth):
   for ix in range(width-1):
    var i:int=bottom+ix+width*iz
    triangles.append_array(PackedInt32Array([i,i+1+width,i+1,i,i+width,i+1+width]))
  # Independent exterior walls and bottom close the plate. No interior
  # walls are emitted between chunks. Bottom triangles have same ownership
  # as top segments, independent of the selected chunk range.
  for ix in range(first,last):
   var x:float=sub_coord(ix,W);var xx:float=sub_coord(ix+1,W)
   var z0:float=.5;var z1:float=D-1.5
   wall(Vector3(x,.5+column_sample(column_height,x,z0),z0),Vector3(xx,.5+column_sample(column_height,xx,z0),z0),Vector3.FORWARD)
   wall(Vector3(x,.5+column_sample(column_height,x,z1),z1),Vector3(xx,.5+column_sample(column_height,xx,z1),z1),Vector3.BACK)
  for iz in range(depth):
   var z:float=sub_coord(iz,D);var zz:float=sub_coord(iz+1,D)
   if owner_lo==0:
    wall(Vector3(.5,.5+column_sample(column_height,.5,z),z),Vector3(.5,.5+column_sample(column_height,.5,zz),zz),Vector3.LEFT)
   if owner_hi==W-2:
    var x:float=W-1.5
    wall(Vector3(x,.5+column_sample(column_height,x,z),z),Vector3(x,.5+column_sample(column_height,x,zz),zz),Vector3.RIGHT)
  var arrays:Array=[];arrays.resize(Mesh.ARRAY_MAX)
  arrays[Mesh.ARRAY_VERTEX]=vertices.duplicate()
  arrays[Mesh.ARRAY_NORMAL]=normals.duplicate()
  arrays[Mesh.ARRAY_COLOR]=colors.duplicate()
  arrays[Mesh.ARRAY_INDEX]=triangles.duplicate()
  mesh_ms=(Time.get_ticks_usec()-start)*.001
  return arrays

 # Pure data extraction. This method does not touch rendering resources.
 func mesh_arrays(owner_lo:int=0,owner_hi:int=W-2)->Array:
  if thermal_mode:return thermal_mesh_arrays(owner_lo,owner_hi)
  var start:int=Time.get_ticks_usec()
  var sample_lo:int=maxi(0,owner_lo-1)
  mesh_cells=(owner_hi-sample_lo+1)*(H-1)*(D-1)
  ids.fill(-1);vertices.clear();normals.clear();colors.clear();triangles.clear();mixed.clear()
  # Surface nets: one averaged edge-crossing vertex per mixed cube.
  for z in range(D-1):
   for y in range(H-1):
    for x in range(sample_lo,owner_hi+1):
     var base:int=at(x,y,z)
     var mask:int=0
     for k in range(8):
      var v:float=fill[base+offsets[k]]
      values[k]=v
      if v>=ISO:mask|=1<<k
     if mask==0 or mask==255:continue
     var live:float=0.0
     for offset in offsets:live=maxf(live,mobile[base+offset])
     var sum:=Vector3.ZERO
     var hits:int=0
     for edge in EDGES:
      var a:int=edge.x;var b:int=edge.y
      if (values[a]>=ISO)==(values[b]>=ISO):continue
      var t:float=(ISO-values[a])/(values[b]-values[a])
      sum+=Vector3(CORNERS[a]).lerp(Vector3(CORNERS[b]),t);hits+=1
     if hits==0:continue
     var gx:float=values[1]+values[2]+values[5]+values[6]-values[0]-values[3]-values[4]-values[7]
     var gy:float=values[2]+values[3]+values[6]+values[7]-values[0]-values[1]-values[4]-values[5]
     var gz:float=values[4]+values[5]+values[6]+values[7]-values[0]-values[1]-values[2]-values[3]
     var normal:= -Vector3(gx,gy,gz).normalized()
     if normal.length_squared()<.001:normal=Vector3.UP
     ids[base]=vertices.size();mixed.append(base)
     vertices.append(pos(Vector3(x,y,z)+sum/float(hits)))
     normals.append(normal);colors.append(Color(live,0.0,0.0,1.0))
  # Every crossing edge has a mixed owner cube. Visit those cubes only.
  for i in mixed:
   @warning_ignore("integer_division")
   var z:int=i/(W*H)
   @warning_ignore("integer_division")
   var y:int=(i/W)%H
   var x:int=i%W
   if x<owner_lo or x>owner_hi:continue
   var inside:bool=fill[i]>=ISO
   var sign_dir:float=1.0 if inside else -1.0
   if y>0 and z>0 and inside!=(fill[i+1]>=ISO):
    emit_quad(ids[i],ids[i-W],ids[i-W-W*H],ids[i-W*H],Vector3.RIGHT*sign_dir)
   if x>0 and z>0 and inside!=(fill[i+W]>=ISO):
    emit_quad(ids[i],ids[i-W*H],ids[i-1-W*H],ids[i-1],Vector3.UP*sign_dir)
   if x>0 and y>0 and inside!=(fill[i+W*H]>=ISO):
    emit_quad(ids[i],ids[i-1],ids[i-1-W],ids[i-W],Vector3.BACK*sign_dir)
  var arrays:Array=[]
  if not triangles.is_empty():
   arrays.resize(Mesh.ARRAY_MAX)
   arrays[Mesh.ARRAY_VERTEX]=vertices.duplicate()
   arrays[Mesh.ARRAY_NORMAL]=normals.duplicate()
   arrays[Mesh.ARRAY_COLOR]=colors.duplicate()
   arrays[Mesh.ARRAY_INDEX]=triangles.duplicate()
  mesh_ms=(Time.get_ticks_usec()-start)*.001
  return arrays

 func upload_mesh(arrays:Array)->ArrayMesh:
  var mesh:=ArrayMesh.new()
  if not arrays.is_empty():mesh.add_surface_from_arrays(Mesh.PRIMITIVE_TRIANGLES,arrays)
  return mesh

 func make_mesh(owner_lo:int=0,owner_hi:int=W-2)->ArrayMesh:
  return upload_mesh(mesh_arrays(owner_lo,owner_hi))

 func has_dirty()->bool:
  return dirty.has(1) or dirty_samples.has(1)

 func take_dirty(force:bool=false)->Array[int]:
  var changed:Array[int]=[]
  for x in range(W):
   if dirty_samples[x]!=0:mark_sample(x)
  dirty_samples.fill(0)
  for c in range(CHUNKS):
   if not force and dirty[c]==0:continue
   dirty[c]=0;changed.append(c)
  return changed

 func snapshot()->VolumeFluid:
  var copy:=VolumeFluid.new()
  copy.fill=fill.duplicate();copy.mobile=mobile.duplicate()
  copy.thermal_mode=thermal_mode
  if thermal_mode:
   copy.column_height=column_height.duplicate();copy.phase=phase.duplicate()
  copy.ids.resize(COUNT);copy.values.resize(8)
  return copy

 func build_batch(changed:Array[int])->Dictionary:
  var start:int=Time.get_ticks_usec()
  var batches:Array=[]
  var counts:=PackedInt32Array()
  var cells:int=0
  for c in changed:
   var lo:int=c*CHUNK
   var hi:int=mini(W-2,lo+CHUNK-1)
   batches.append(mesh_arrays(lo,hi))
   @warning_ignore("integer_division")
   var count:int=triangles.size()/3
   counts.append(count);cells+=mesh_cells
  return {"ids":changed,"arrays":batches,"counts":counts,"cells":cells,"ms":(Time.get_ticks_usec()-start)*.001}

 func apply_batch(batch:Dictionary)->Array[int]:
  var changed:Array[int]=batch["ids"]
  var batches:Array=batch["arrays"]
  var counts:PackedInt32Array=batch["counts"]
  for i in range(changed.size()):
   var c:int=changed[i]
   chunk_meshes[c]=upload_mesh(batches[i]);chunk_counts[c]=counts[i]
  rebuilt=changed.size();last_mesh_cells=batch["cells"];mesh_ms=batch["ms"]
  total_triangles=0
  for n in chunk_counts:total_triangles+=n
  return changed

 func update_chunks(force:bool=false)->Array[int]:
  return apply_batch(build_batch(take_dirty(force)))

# Real simulation cross-section, not a stylized macroetch or a defect
# classifier. Material packets and the historical fusion envelope are
# drawn from the selected transverse plane; vertical scale is explicit.
class SectionView:
 extends Control
 var model
 var section_x:int=1
 var thermal_view:bool=false
 func _draw():
  if model==null:return
  # Equal physical scale: a 0.75 mm lateral cell is exactly as wide
  # as a 0.75 mm thermal layer is high. Fit the actual section.
  var pitch_mm:float=model.MM_PER_CELL/model.REFINE
  var width_mm:float=float(model.TD-2)*pitch_mm
  var max_height:float=3.0*model.MM_PER_CELL
  for z in range(1,model.TD-1):
   var c:int=clampi(section_x,1,model.TW-2)+model.TW*z
   max_height=maxf(max_height,model.column_height[c]*model.MM_PER_CELL)
  var height_mm:float=maxf(8.0,max_height+1.0)
  var sy:float=minf(maxf(size.x-36.0,1.0)/width_mm,maxf(size.y-48.0,1.0)/height_mm)
  var sx:float=pitch_mm*sy
  var left:float=(size.x-width_mm*sy)*.5
  var right:float=left+width_mm*sy
  var bottom:float=(size.y-30.0+height_mm*sy)*.5
  draw_rect(Rect2(Vector2.ZERO,size),Color("#171c22"))
  var original:float=bottom-3.0*model.MM_PER_CELL*sy
  for z in range(1,model.TD-1):
   var c:int=clampi(section_x,1,model.TW-2)+model.TW*z
   var x:float=left+(z-1)*sx
   var h:float=model.column_height[c]*model.MM_PER_CELL
   if thermal_view:
    for k in range(model.DEPTH_LAYERS):
     var e:float=model.depth_energy[c+k*model.PLANE]
     var temp:float=model.temperature(e)
     var a:float=clampf((temp-20.0)/1430.0,0.0,1.0)
     var color:Color=Color("#344454").lerp(Color("#e9a34b"),a)
     if temp>=model.SOLIDUS:color=Color("#ffde9a")
     var y0:float=original+float(k)*model.LAYER_MM*sy
     var top:float=maxf(y0,bottom-h*sy)
     var end:float=minf(y0+model.LAYER_MM*sy,bottom)
     if end>top:draw_rect(Rect2(x,top,sx+.3,end-top),color)
    if h>3.0*model.MM_PER_CELL:
     draw_rect(Rect2(x,bottom-h*sy,sx+.3,original-(bottom-h*sy)),Color("#a2a7b0"))
   else:
    var p:PackedFloat64Array=model.material.get_bin(c)
    var y:float=bottom
    for j in range(0,p.size(),5):
     var dy:float=p[j]*model.MM_PER_CELL*sy
     var f:float=p[j+1]/maxf(p[j],1e-9)
     draw_rect(Rect2(x,y-dy,sx+.3,dy),Color("#77838e").lerp(Color("#e4c38c"),f))
     y-=dy
   if model.fusion_depth[c]>.001:
    var fy:float=original+model.fusion_depth[c]*sy
    draw_line(Vector2(x,fy),Vector2(x+sx,fy),Color("#67d3d4"),1.5)
   draw_line(Vector2(x,bottom-h*sy),Vector2(x+sx,bottom-h*sy),Color("#dce6ef"),1.0)
  draw_line(Vector2(left,original),Vector2(right,original),Color("#50616e"),1.0)
  var font:Font=ThemeDB.fallback_font
  var legend:String="Base / filler | cyan: historical fusion" if not thermal_view else "Thermal field | cyan: historical fusion"
  draw_string(font,Vector2(12,size.y-7.0),legend+" | 1:1 aspect",HORIZONTAL_ALIGNMENT_LEFT,-1,12,Color("#dce6ef"))
  var bar_start:Vector2=Vector2(right-2.0*sy,14.0)
  draw_line(bar_start,bar_start+Vector2(2.0*sy,0),Color("#dce6ef"),1.5)
  draw_line(bar_start-Vector2(0,3),bar_start+Vector2(0,3),Color("#dce6ef"),1.0)
  draw_line(bar_start+Vector2(2.0*sy,-3),bar_start+Vector2(2.0*sy,3),Color("#dce6ef"),1.0)
  draw_string(font,bar_start+Vector2(0,13),"2 mm",HORIZONTAL_ALIGNMENT_LEFT,-1,11,Color("#dce6ef"))

class ParticleSection:
 extends Control
 var model
 var x_mm:float=4.5
 var heat:bool=false
 var slice_texture:ImageTexture
 var cache_model
 var cache_x:float=-INF
 var cache_heat:bool=false
 var last_slice_ms:int=-1000
 var slice_task:int=-1
 var slice_result:Dictionary={}
 const SAMPLE:int=8
 # Snapshot passed explicitly; the worker never reads mutable UI state.
 func rebuild_slice(snapshot,plane:float,heat_view:bool):
  var model=snapshot
  var x_mm:float=plane
  var heat:bool=heat_view
  # Evaluate the same trilinear material kernel as the 3D density mesh
  # on a finer transverse raster. This is inspection interpolation,
  # not eightfold physical resolution.
  var f:=PackedFloat32Array()
  var rod:=PackedFloat32Array()
  var strip:=PackedFloat32Array()
  var fused:=PackedFloat32Array()
  var thermal:=PackedFloat32Array()
  var n:int=model.NY*model.NZ
  f.resize(n);rod.resize(n);strip.resize(n);fused.resize(n);thermal.resize(n)
  var xp:float=x_mm/model.DX-.5
  var x0:int=floori(xp);var tx:float=xp-x0
  if "using_vof" in model and model.vof_data.size()==model.N*32:
   for y in range(model.NY):
    for z in range(model.NZ):
     var k:int=z+model.NZ*y
     for xx in range(2):
      var x:int=x0+xx
      if x<0 or x>=model.NX:continue
      var b:int=(x+model.NX*(y+model.NY*z))*32
      var w:float=1.0-tx if xx==0 else tx
      var fraction:float=maxf(0.0,model.vof_data[b])
      f[k]+=w*fraction;rod[k]+=w*model.vof_data[b+2];fused[k]+=w*model.vof_data[b+3]
      if fraction>1e-7:thermal[k]+=w*fraction*model.temperature(model.vof_data[b+1]/fraction)
  else:
   for j in range(model.p.size()):
    var p:Vector3=model.p[j]/model.DX-Vector3.ONE*.5
    var bx:int=floori(p.x)
    var wx:float=0.0
    for xx in range(2):
     var ix:int=bx+xx
     var grid_weight:float=1.0-absf(p.x-ix)
     if ix==x0:wx+=grid_weight*(1.0-tx)
     elif ix==x0+1:wx+=grid_weight*tx
    if wx<=0.0:continue
    var by:int=floori(p.y);var bz:int=floori(p.z)
    var volume:float=model.vol[j]/model.CELL_VOL
    var temp:float=model.temperature(model.h[j])
    for yy in range(2):
     for zz in range(2):
      var y:int=by+yy;var z:int=bz+zz
      if y<0 or y>=model.NY or z<0 or z>=model.NZ:continue
      var i:int=z+model.NZ*y
      var w:float=volume*wx*(1.0-absf(p.y-y))*(1.0-absf(p.z-z))
      f[i]+=w;rod[i]+=w*model.filler[j];strip[i]+=w*model.backing[j]
      fused[i]+=w*model.ever_molten[j];thermal[i]+=w*temp
  var image:=Image.create_empty(model.NZ*SAMPLE,model.NY*SAMPLE,false,Image.FORMAT_RGBA8)
  for iy in range(image.get_height()):
   var y:float=(float(image.get_height()-iy)-.5)/SAMPLE-.5
   for ix in range(image.get_width()):
    var z:float=(ix+.5)/SAMPLE-.5
    var d:float=sample_field(f,z,y,model.NZ,model.NY)
    if d<.42:continue
    var fraction:float=clampf(sample_field(rod,z,y,model.NZ,model.NY)/maxf(d,.0001),0.0,1.0)
    var support:float=clampf(sample_field(strip,z,y,model.NZ,model.NY)/maxf(d,.0001),0.0,1.0)
    var was_molten:float=clampf(sample_field(fused,z,y,model.NZ,model.NY)/maxf(d,.0001),0.0,1.0)
    var color:Color=Color("#8798a6").lerp(Color("#526779"),support).lerp(Color("#e1bc7e"),fraction)
    if heat:
     var temp:float=sample_field(thermal,z,y,model.NZ,model.NY)/maxf(d,.0001)
     color=Color("#344454").lerp(Color("#ffdc9a"),clampf((temp-20.0)/1430.0,0.0,1.0))
    if was_molten>.4 and was_molten<.6:color=Color("#65d6d5")
    color.a=smoothstep(.42,.58,d)
    image.set_pixel(ix,iy,color)
  slice_result={"image":image,"model":snapshot,"x":plane,"heat":heat_view}
 func sample_field(field:PackedFloat32Array,z:float,y:float,nz:int,ny:int)->float:
  var iz:int=floori(z);var iy:int=floori(y)
  var value:float=0.0
  for yy in range(2):
   for zz in range(2):
    var a:int=iz+zz;var b:int=iy+yy
    if a<0 or a>=nz or b<0 or b>=ny:continue
    value+=field[a+nz*b]*(1.0-absf(z-a))*(1.0-absf(y-b))
  return value
 func _process(_dt:float):
  if slice_task>=0 and WorkerThreadPool.is_task_completed(slice_task):
   var error:int=WorkerThreadPool.wait_for_task_completion(slice_task)
   slice_task=-1
   if error==OK and not slice_result.is_empty():
    if is_visible_in_tree() and slice_result["x"]==x_mm and slice_result["heat"]==heat:
     slice_texture=ImageTexture.create_from_image(slice_result["image"])
     cache_model=slice_result["model"];cache_x=x_mm;cache_heat=heat
    slice_result={};queue_redraw()
  if not is_visible_in_tree() or model==null or model.p.is_empty() or slice_task>=0:return
  if cache_x!=x_mm or cache_heat!=heat or slice_texture==null or (cache_model!=model and Time.get_ticks_msec()-last_slice_ms>=200):
   last_slice_ms=Time.get_ticks_msec()
   slice_task=WorkerThreadPool.add_task(rebuild_slice.bind(model,x_mm,heat),false,"Weld section reconstruction")
 func _exit_tree():
  if slice_task>=0:
   WorkerThreadPool.wait_for_task_completion(slice_task)
   slice_task=-1
 func _draw():
  if model==null:return
  draw_rect(Rect2(Vector2.ZERO,size),Color("#171c22"))
  if model.p.is_empty():return
  if slice_texture==null:return
  var sx:float=(size.x-32.0)/(model.NZ*model.DX)
  var sy:float=(size.y-36.0)/(model.NY*model.DX)
  var scale:float=minf(sx,sy)
  var dims:=Vector2(model.NZ*model.DX,model.NY*model.DX)*scale
  var offset:=Vector2((size.x-dims.x)*.5,(size.y-24.0-dims.y)*.5)
  draw_texture_rect(slice_texture,Rect2(offset,dims),false)
  var legend:String="Heat / cyan: fusion transition" if heat else "Base / filler / blue-gray backing / cyan: fusion transition"
  draw_string(ThemeDB.fallback_font,Vector2(12,size.y-5),legend+" | %.1f mm | 1:1 aspect"%x_mm,HORIZONTAL_ALIGNMENT_LEFT,-1,12,Color("#dce6ef"))
  var bar_start:=Vector2(offset.x+dims.x-2.0*scale,12.0)
  draw_line(bar_start,bar_start+Vector2(2.0*scale,0),Color("#dce6ef"),1.5)
  draw_string(ThemeDB.fallback_font,bar_start+Vector2(0,13),"2 mm",HORIZONTAL_ALIGNMENT_LEFT,-1,11,Color("#dce6ef"))

signal exit_requested
# Shipping mode uses the same backend as the regression fixture but
# selects a workpiece before the weld, never a graphics experiment.
const OperatorPanel=preload("res://weld_operator_panel.gd")
var operator_panel
var operator_dirty:bool=false
var operator_settings:Dictionary={"avc":true,"cross":0.0,"rod_x":-.9,"rod_y":0.0,"pulse":false,"background":70.0,"pps":1.0,"duty":.5,"osc":false,"width":2.0,"osc_speed":2.6,"left":0.0,"right":0.0}
var particle_cross_pose:float=0.0
var particle_tip_pose:float=0.0
var production_mode:bool=false
var initial_groove:bool=false
var initial_amps:float=120.0
var initial_volts:float=10.0
var initial_travel_ipm:float=7.1
var initial_rod_ipm:float=30.0
var production_settings:HBoxContainer
var reset_confirm:ConfirmationDialog
var exit_confirm:ConfirmationDialog
var production_gap:SpinBox
var production_touches:Dictionary={}
var particle_mode:bool=false
var particle_model=ParticleCFD.new()
# A local RenderingDevice has a single lifetime owner. Never hand its
# resources between arbitrary worker-pool threads or the scene thread.
var particle_worker_model
var particle_thread:=Thread.new()
var particle_request:=Semaphore.new()
var particle_done:=Semaphore.new()
var particle_work:Callable
var particle_busy:bool=false
var particle_shutdown:bool=false
var particle_result:Dictionary={}
var particle_new_arc:bool=false
var particle_preheat:float=.8
var particle_wall_clock:float=0.0
var particle_pose_valid:bool=false
var particle_pose:=Vector3.ZERO
var particle_pose_dt:float=1.0/60.0
var particle_mesh_average_ms:float=0.0
var particle_generation:int=0
var particle_needs_reset:bool=false
var particle_ready:bool=false
var particle_requested_x:float=-1.0
var particle_mesh_due:float=0.0
var particle_sim_seconds:float=0.0
var particle_realtime:float=0.0
var particle_worker_error:bool=false
var particle_mesh:MeshInstance3D
var particle_material:ShaderMaterial
var particle_blend:float=1.0
var particle_button:Button
var particle_mesh_clock:float=0.0
var particle_last_mesh_ms:float=0.0
var particle_inspector:ParticleSection
var particle_section_slider:HSlider
var particle_panel:VBoxContainer
var section_panel:VBoxContainer
var section_view:SectionView
var section_slider:HSlider
var section_label:Label
var fluid:SurfaceFluid
var volume:VolumeFluid
var volume_mode:bool=true
var travel_mode:bool=false
var travel_speed:float=2.0
var feed_on:bool=true
var travel_button:Button
var speed_button:Button
var physics_button:Button
var amps_button:Button
var volts_button:Button
var rod_button:Button
var marker:MeshInstance3D
var next_mesh_tick:int=0
const SIM_DT:float=1.0/60.0
const MESH_DT:float=1.0/30.0
const MAX_STEPS:int=4
var dropped_time:float=0.0
var simulation_hz:float=0.0
var mesh_hz:float=0.0
var rate_steps:int=0
var rate_meshes:int=0
var volume_mesh:MeshInstance3D
var chunk_nodes:Array[MeshInstance3D]=[]
var async_enabled:bool=true
var mesh_thread:=Thread.new()
var mesh_snapshot:VolumeFluid
var mesh_submit_ms:float=0.0
var mesh_upload_ms:float=0.0
var mesh_revision:int=0
var mesh_job_tick:int=0
var mesh_applied_tick:int=0
var mesh_jobs:int=0
var mesh_failures:int=0
var reference_mesh:MeshInstance3D
var reference_body:MeshInstance3D
var mode_button:Button
var volume_mat:ShaderMaterial
var front_texture:ImageTexture
var front_texture_tick:int=-1
var surface_mat:ShaderMaterial
var camera:Camera3D
var view:Control
var garage
var garage_scene:Node3D
var garage_hidden:Array[Node3D]=[]
var garage_visibility:Array[bool]=[]
var garage_gap_mm:float=2.0
var garage_closed:bool=false
var gap_button:Button
var status:Label
var arc_button:Button
var base_button:Button
var filler_button:Button
var matte_button:Button
var arc_on:bool=false
var style:int=0
var pending_pulse:bool=false
var matte:bool=false
var clock:float=0.0
var fps:float=0.0
var elapsed:float=0.0
var frames:int=0
var yaw:float=.25
var pitch:float=.85
var distance:float=3.6
const SURFACE:String="""shader_type spatial;
render_mode cull_disabled;
uniform sampler2D field : filter_linear, repeat_disable;
uniform bool enabled=false;
uniform bool active=false;
uniform bool matte=false;
uniform int style=0;
vec4 sample_state(vec2 q){
 if(!enabled){return vec4(.45,0.,0.,1.);}
 return textureLod(field,clamp(q,vec2(0),vec2(1)),0.0);
}
float surface_height(vec2 q){
 vec2 edge=smoothstep(vec2(0.0),vec2(.10),q)*(1.0-smoothstep(vec2(.90),vec2(1.0),q));
 return mix(-.04,.075*(sample_state(q).r-.45),edge.x*edge.y);
}
void vertex(){
 vec2 d=vec2(1.0/63.0,0);
 float h=surface_height(UV);
 float x=surface_height(UV+d)-surface_height(UV-d);
 float z=surface_height(UV+d.yx)-surface_height(UV-d.yx);
 VERTEX.y+=h;
 NORMAL=normalize(vec3(-x/(2.6/63.0),1.0,-z/(2.6/63.0)));
}
void fragment(){
 vec4 state=sample_state(UV);
 float live=smoothstep(.01,.4,state.g);
 float changed=smoothstep(.003,.10,abs(state.r-.45));
 vec3 base=style==0?vec3(.27,.30,.33):vec3(.22,.25,.29);
 ALBEDO=mix(base,vec3(.54,.57,.60),max(live,changed*.55));
 METALLIC=matte?0.0:mix(.70,.94,live);
 ROUGHNESS=matte?.85:mix(.43,.14,live);
 if(active && !matte){EMISSION=vec3(.10,.04,.01)*live;}
}
"""
func _ready():
 set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT)
 mouse_filter=Control.MOUSE_FILTER_IGNORE
 if garage==null:
  var background=ColorRect.new();background.color=Color("#20252b");add_child(background);background.set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT);background.mouse_filter=Control.MOUSE_FILTER_IGNORE
 var layout=VBoxContainer.new();add_child(layout);layout.set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT)
 var header=HBoxContainer.new();layout.add_child(header)
 var title=Label.new();title.text=("SELF MADE / BACKED V-GROOVE" if initial_groove else "SELF MADE / BEAD ON PLATE") if production_mode else ("SELF MADE / THERMAL WELD" if garage!=null else "SELF MADE / VOLUME TRAVEL LAB")
 title.size_flags_horizontal=Control.SIZE_EXPAND_FILL;header.add_child(title)
 button(header,"HOME" if production_mode else "BACK",func():request_exit())
 var scene:Node3D
 if garage!=null:
  view=Control.new();view.size_flags_vertical=Control.SIZE_EXPAND_FILL;layout.add_child(view)
  view.mouse_filter=Control.MOUSE_FILTER_STOP;view.gui_input.connect(orbit_input)
  scene=Node3D.new();garage.add_child(scene);garage_scene=scene
  # The existing solid plate becomes the backing fixture; the new
  # coupon bottom sits on its upper surface, 2 mm below work origin.
  scene.position=garage.work_origin()+Vector3.UP*(3.0*VolumeFluid.MM_PER_CELL*.001-.002+(ParticleCFD.BACKING_THICKNESS*.001 if production_mode and initial_groove else 0.0))
  scene.scale=Vector3.ONE*(VolumeFluid.MM_PER_CELL*.001/VolumeFluid.CELL)
  for node in garage.plate_tiles:hide_garage_node(node)
  travel_mode=true
  garage.reset_camera()
 else:
  var container:=SubViewportContainer.new();view=container;container.stretch=true;view.size_flags_vertical=Control.SIZE_EXPAND_FILL;layout.add_child(view);view.gui_input.connect(orbit_input)
  var vp=SubViewport.new();vp.own_world_3d=true;vp.render_target_update_mode=SubViewport.UPDATE_ALWAYS;view.add_child(vp)
  scene=Node3D.new();vp.add_child(scene)
  var world=WorldEnvironment.new();var env=Environment.new();world.environment=env
  env.background_mode=Environment.BG_COLOR;env.background_color=Color("#23292f")
  env.ambient_light_source=Environment.AMBIENT_SOURCE_COLOR;env.ambient_light_color=Color("#cbd8e5");env.ambient_light_energy=.6
  var hdr=load("res://assets/generated/weld/workshop.hdr") as Texture2D
  if hdr!=null:
   var panorama=PanoramaSkyMaterial.new();panorama.panorama=hdr
   var sky=Sky.new();sky.sky_material=panorama;env.sky=sky
   env.background_mode=Environment.BG_SKY
  scene.add_child(world)
  var light=DirectionalLight3D.new();light.rotation_degrees=Vector3(-47,-30,0);light.light_energy=1.1;scene.add_child(light)
  var fill=DirectionalLight3D.new();fill.rotation_degrees=Vector3(-30,138,0);fill.light_energy=.8;scene.add_child(fill)
  camera=Camera3D.new();scene.add_child(camera);camera.fov=38;camera.current=true;update_camera()
 var body=MeshInstance3D.new();reference_body=body;var box=BoxMesh.new();box.size=Vector3(1.3,.16,1.3);body.mesh=box
 body.position.y=-.12;var steel=StandardMaterial3D.new();steel.albedo_color=Color(.27,.30,.33);steel.metallic=.70;steel.roughness=.43;body.material_override=steel;scene.add_child(body)
 var plane=PlaneMesh.new();plane.size=Vector2(1.3,1.3);plane.subdivide_width=63;plane.subdivide_depth=63
 var surface=MeshInstance3D.new();reference_mesh=surface;surface.mesh=plane;surface.extra_cull_margin=.15
 surface_mat=ShaderMaterial.new();var shader=Shader.new();shader.code=SURFACE;surface_mat.shader=shader
 surface.material_override=surface_mat;scene.add_child(surface)
 fluid=SurfaceFluid.new();fluid.reset_state()
 surface_mat.set_shader_parameter("field",fluid.texture)
 surface_mat.set_shader_parameter("enabled",true)
 volume=VolumeFluid.new();volume.thermal_mode=true;volume.reset_state()
 if production_mode:
  volume.amps=initial_amps;volume.volts=initial_volts;volume.rod_ipm=initial_rod_ipm
  travel_speed=initial_travel_ipm*25.4/(60.0*VolumeFluid.MM_PER_CELL)
  feed_on=initial_rod_ipm>0.0
 if garage!=null:volume.source_x=5.0
 volume_mesh=MeshInstance3D.new();scene.add_child(volume_mesh)
 particle_mesh=MeshInstance3D.new();scene.add_child(particle_mesh);particle_mesh.hide()
 particle_material=ShaderMaterial.new()
 particle_material.shader=preload("res://weld_molten_surface.gdshader")
 particle_mesh.material_override=particle_material
 volume_mat=ShaderMaterial.new()
 var volume_shader:=Shader.new()
 volume_shader.code="""shader_type spatial;
uniform bool matte=false;
uniform bool thermal_front=false;
uniform sampler2D front_field : filter_nearest, repeat_disable;
uniform vec2 front_size=vec2(78.0,34.0);
varying vec2 front_coord;
varying float front_top;
void vertex(){
 front_coord=VERTEX.xz/0.08+vec2(19.5,8.5);
 front_top=step(0.0,NORMAL.y)*step(0.01,abs(NORMAL.y));
}
float cubic(float a,float b,float c,float d,float t){
 float delta=c-b;
 float left=b-a;
 float right=d-c;
 float m0=left*delta>0.0?2.0*left*delta/(left+delta):0.0;
 float m1=right*delta>0.0?2.0*right*delta/(right+delta):0.0;
 float t2=t*t;
 float t3=t2*t;
 return (2.0*t3-3.0*t2+1.0)*b+(t3-2.0*t2+t)*m0+(-2.0*t3+3.0*t2)*c+(t3-t2)*m1;
}
float phi_tex(vec2 p){
 return textureLod(front_field,(clamp(p,vec2(1.0),front_size-2.0)+0.5)/front_size,0.0).r;
}
float phi_row(vec2 p,float t){
 return cubic(phi_tex(p-vec2(1.0,0.0)),phi_tex(p),phi_tex(p+vec2(1.0,0.0)),phi_tex(p+vec2(2.0,0.0)),t);
}
float front_distance(vec2 q){
 vec2 p=clamp((q-0.5)*2.0+0.5,vec2(1.0),front_size-2.0);
 vec2 base=floor(p);
 vec2 f=fract(p);
 return cubic(phi_row(base-vec2(0.0,1.0),f.x),phi_row(base,f.x),phi_row(base+vec2(0.0,1.0),f.x),phi_row(base+vec2(0.0,2.0),f.x),f.y);
}
void fragment(){
 float live=smoothstep(.01,.45,COLOR.r);
 if(thermal_front && front_top<0.5){live=0.0;}
 if(thermal_front && front_top>=0.5){
  // The molten boundary is a continuous zero contour evaluated at
  // each fragment, not a threshold of the mesh's vertex colors.
  float distance=front_distance(front_coord);
  float aa=clamp(fwidth(distance),0.035,0.12);
  live=smoothstep(-aa,aa,distance);
 }
 ALBEDO=mix(vec3(.27,.30,.33),vec3(.54,.57,.60),live);
 METALLIC=matte?0.0:mix(.70,.94,live);
 ROUGHNESS=matte?.85:mix(.43,.14,live);
}
"""
 volume_mat.shader=volume_shader;volume_mesh.material_override=volume_mat
 volume_mat.set_shader_parameter("front_size",Vector2(VolumeFluid.TW,VolumeFluid.TD))
 for c in range(VolumeFluid.CHUNKS):
  var node:=MeshInstance3D.new();node.material_override=volume_mat
  volume_mesh.add_child(node);chunk_nodes.append(node)
 rebuild_chunks(true)
 marker=MeshInstance3D.new()
 var marker_shape:=SphereMesh.new();marker_shape.radius=.025;marker_shape.height=.05;marker.mesh=marker_shape
 var marker_mat:=StandardMaterial3D.new();marker_mat.shading_mode=BaseMaterial3D.SHADING_MODE_UNSHADED;marker_mat.albedo_color=Color("#f8ba59");marker.material_override=marker_mat
 scene.add_child(marker);marker.visible=false
 reference_body.visible=false;reference_mesh.visible=false
 var controls=HBoxContainer.new();layout.add_child(controls)
 mode_button=button(controls,"VOLUME",func():switch_mode())
 arc_button=button(controls,"ARC OFF",func():toggle_arc())
 travel_button=button(controls,"TRAVEL OFF",func():toggle_travel())
 speed_button=button(controls,"SPEED 2",func():travel_speed=1.0 if travel_speed>=4.0 else travel_speed*2.0)
 base_button=button(controls,"FEED ON",func():toggle_feed())
 filler_button=button(controls,"FILLER",func():pending_pulse=true)
 matte_button=button(controls,"MATTE OFF",func():matte=not matte)
 button(controls,"NEW WORKPIECE" if production_mode else "RESET",func():request_reset())
 var settings=HBoxContainer.new();layout.add_child(settings)
 physics_button=button(settings,"THERMAL",func():volume.thermal_mode=not volume.thermal_mode;reset_state())
 amps_button=button(settings,"120 A",func():volume.amps=60.0 if volume.amps>=180.0 else volume.amps+30.0)
 volts_button=button(settings,"10 V",func():volume.volts=8.0 if volume.volts>=14.0 else volume.volts+2.0)
 rod_button=button(settings,"ROD 30 IPM",func():volume.rod_ipm=10.0 if volume.rod_ipm>=50.0 else volume.rod_ipm+10.0)
 if garage!=null:
  mode_button.hide();physics_button.hide()
  gap_button=button(settings,"GAP 2.0 mm",func():garage_gap_mm=1.0 if garage_gap_mm>=3.0 else garage_gap_mm+.5)
 button(settings,"SECTION",func():toggle_section())
 particle_button=button(settings,"3D V",func():toggle_particles())
 particle_panel=VBoxContainer.new();layout.add_child(particle_panel)
 var particle_controls:=HBoxContainer.new();particle_panel.add_child(particle_controls)
 var particle_label:=Label.new();particle_label.text="3D SECTION";particle_controls.add_child(particle_label)
 particle_section_slider=HSlider.new();particle_section_slider.min_value=ParticleCFD.DX;particle_section_slider.max_value=(ParticleCFD.NX-1)*ParticleCFD.DX;particle_section_slider.step=ParticleCFD.DX*.5;particle_section_slider.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 particle_controls.add_child(particle_section_slider)
 button(particle_controls,"MATERIAL / HEAT",func():particle_inspector.heat=not particle_inspector.heat;particle_inspector.queue_redraw())
 particle_inspector=ParticleSection.new();particle_inspector.model=particle_model;particle_inspector.custom_minimum_size.y=220;particle_panel.add_child(particle_inspector)
 particle_section_slider.value_changed.connect(func(value:float):particle_inspector.x_mm=value;particle_inspector.queue_redraw())
 particle_panel.hide()
 section_panel=VBoxContainer.new();layout.add_child(section_panel)
 var section_controls:=HBoxContainer.new();section_panel.add_child(section_controls)
 section_label=Label.new();section_controls.add_child(section_label)
 section_slider=HSlider.new();section_slider.min_value=1;section_slider.max_value=VolumeFluid.TW-2;section_slider.step=1;section_slider.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 section_controls.add_child(section_slider)
 button(section_controls,"MATERIAL / HEAT",func():section_view.thermal_view=not section_view.thermal_view;section_view.queue_redraw())
 section_view=SectionView.new();section_view.model=volume;section_view.custom_minimum_size.y=180;section_panel.add_child(section_view)
 section_slider.value_changed.connect(func(value:float):section_view.section_x=int(value);section_view.queue_redraw())
 section_panel.hide()
 if production_mode:
  mode_button.hide();physics_button.hide();particle_button.hide()
  amps_button.hide();volts_button.hide();rod_button.hide();speed_button.hide()
  if is_instance_valid(gap_button):gap_button.hide()
  matte_button.hide()
  # Supported controls are direct setpoints rather than cycle buttons.
  production_settings=HBoxContainer.new();layout.add_child(production_settings)
  layout.move_child(production_settings,controls.get_index()+1)
  parameter(production_settings,"CURRENT A",40,250,1,volume.amps,func(value:float):volume.amps=value)
  parameter(production_settings,"VOLTAGE V",8,16,.1,volume.volts,func(value:float):volume.volts=value)
  parameter(production_settings,"TRAVEL IPM",.5,20,.1,initial_travel_ipm,func(value:float):travel_speed=value*25.4/(60.0*VolumeFluid.MM_PER_CELL))
  parameter(production_settings,"FILLER IPM",0,60,.5,volume.rod_ipm,func(value:float):volume.rod_ipm=value)
  production_gap=parameter(production_settings,"GAP in",.03,.16,.005,garage_gap_mm/25.4,func(value:float):garage_gap_mm=value*25.4)
  button(settings,"RETURN X",func():return_travel())
  button(settings,"RESET VIEW",func():
   if garage!=null:garage.reset_camera()
  )
  if garage!=null:
   button(settings,"SOUND",func():garage.audio_muted=not garage.audio_muted)
   parameter(settings,"SHADE",0,6,1,0,func(value:float):garage.shade_level=int(value);garage.apply_shade())
  # Production workpiece shape is an initial condition, never a solver choice.
  particle_mode=true;volume_mesh.hide();particle_mesh.show();queue_particle_reset()
  # Keep hidden legacy widgets alive only for the regression harness.
  # Production uses the original industrial meter/pendant arrangement.
  if garage!=null:
   header.hide();controls.hide();settings.hide();production_settings.hide()
   operator_panel=OperatorPanel.new();layout.add_child(operator_panel);layout.move_child(operator_panel,0)
   operator_panel.initialize(self,view)
 status=Label.new();layout.add_child(status);refresh()

func operator_value(k:String)->float:
 match k:
  "current":return volume.amps
  "voltage":return volume.volts
  "travel":return travel_speed*VolumeFluid.MM_PER_CELL*60.0/25.4
  "feed":return volume.rod_ipm
  "gap":return garage_gap_mm/25.4
  "preheat":return particle_preheat
  "rod_x","rod_y","width","osc_speed":return float(operator_settings[k])/25.4
  "duty":return float(operator_settings[k])*100.0
 return float(operator_settings.get(k,0.0))

func set_operator_value(k:String,value:float):
 match k:
  "current":volume.amps=value
  "voltage":volume.volts=value
  "travel":travel_speed=value*25.4/(60.0*VolumeFluid.MM_PER_CELL)
  "feed":volume.rod_ipm=value
  "gap":garage_gap_mm=value*25.4
  "preheat":particle_preheat=value
  "rod_x","rod_y","width","osc_speed":operator_settings[k]=value*25.4
  "duty":operator_settings[k]=value*.01
  _:operator_settings[k]=value
 operator_dirty=true

func apply_operator_jog(torch_input:Vector2,wire_input:Vector2,dt:float):
 if torch_input==Vector2.ZERO and wire_input==Vector2.ZERO:return
 dt=clampf(dt,0.0,.05)
 operator_settings["cross"]=clampf(float(operator_settings["cross"])+torch_input.x*2.0*dt,-4.0,4.0)
 garage_gap_mm=clampf(garage_gap_mm+torch_input.y*1.25*dt,.03*25.4,.16*25.4)
 operator_settings["rod_x"]=clampf(float(operator_settings["rod_x"])+wire_input.x*1.5*dt,-5.0,5.0)
 operator_settings["rod_y"]=clampf(float(operator_settings["rod_y"])+wire_input.y*1.5*dt,-3.0,5.0)
 operator_dirty=true

func jog_travel(delta_mm:float):
 if arc_on:return
 var x:float=particle_requested_x if particle_requested_x>=0.0 else particle_model.arc_x
 particle_requested_x=clampf(x+delta_mm,ParticleCFD.DX*2.0,(ParticleCFD.NX-3)*ParticleCFD.DX)

func parameter(parent:Control,name:String,lo:float,hi:float,increment:float,value:float,change:Callable)->SpinBox:
 var group:=VBoxContainer.new();parent.add_child(group);group.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 var title:=Label.new();group.add_child(title);title.text=name;title.add_theme_font_size_override("font_size",12)
 var spin:=SpinBox.new();group.add_child(spin);spin.min_value=lo;spin.max_value=hi;spin.step=increment;spin.value=value
 spin.custom_minimum_size.y=36;spin.value_changed.connect(change)
 return spin

func toggle_arc():
 arc_on=not arc_on
 if particle_mode and arc_on:particle_new_arc=true

func request_exit():
 if not production_mode:
  close_garage();arc_on=false;exit_requested.emit();return
 if arc_on:return
 var has_work:bool=particle_model.ticks>0 if particle_mode else volume.ticks>0
 if not has_work:
  close_garage();exit_requested.emit();return
 if not is_instance_valid(exit_confirm):
  exit_confirm=ConfirmationDialog.new();add_child(exit_confirm)
  exit_confirm.title="Return home"
  exit_confirm.dialog_text="Leaving this workpiece discards its simulated weld. Return home?"
  exit_confirm.confirmed.connect(func():close_garage();exit_requested.emit())
 exit_confirm.popup_centered()

func request_reset():
 if not production_mode:reset_state();return
 if arc_on:return
 if not is_instance_valid(reset_confirm):
  reset_confirm=ConfirmationDialog.new();add_child(reset_confirm)
  reset_confirm.title="New workpiece";reset_confirm.dialog_text="Discard all deposited material on this workpiece?"
  reset_confirm.confirmed.connect(reset_state)
 reset_confirm.popup_centered()

func return_travel():
 if arc_on:return
 if particle_mode:particle_requested_x=4.5
 else:volume.source_x=5.0
 refresh()

# This worker owns all mutable CFD state. Scene nodes, UI and ArrayMesh
# uploads remain on the main thread. At most one bounded job is in flight.
func particle_loop():
 while true:
  particle_request.wait()
  if particle_shutdown:break
  particle_work.call()
  particle_done.post()
 if particle_worker_model!=null:
  particle_worker_model.close_gpu()
  particle_worker_model=null

func stop_particle_worker():
 if not particle_thread.is_started():return
 collect_particle(true,true)
 particle_shutdown=true
 particle_request.post()
 particle_thread.wait_to_finish()
 particle_shutdown=false
 particle_work=Callable()

func particle_job(gen:int,reset:bool,step:float,amps:float,volts:float,feed:float,diameter:float,pulse:bool,speed:float,requested_x:float,mesh_due:bool,new_arc:bool,preheat:float,use_groove:bool,commands:Dictionary):
 if reset or particle_worker_model==null:
  if particle_worker_model!=null:particle_worker_model.close_gpu()
  particle_worker_model=VOFStation.new() if use_vof and (not use_groove or use_vof_groove) else ParticleCFD.new()
  particle_worker_model.reset(use_groove,use_groove)
  particle_worker_model.enable_gpu()
 var model=particle_worker_model
 if new_arc:
  model.arc_elapsed=0.0;model.weave_time=0.0
  model.arc_trip_reason="";model.arc_trip_gap_mm=0.0
 model.configure_operator(commands)
 if requested_x>=0.0:model.arc_x=requested_x
 model.update_electrode_geometry()
 var before:float=model.dropped_time
 if step>0.0:model.advance(step,amps,volts,feed,diameter,pulse,speed,preheat)
 var simulated:float=maxf(0.0,step-(model.dropped_time-before))
 # Positions and section snapshot must refer to the same post-advection state.
 model.ensure_bins()
 model.update_electrode_geometry()
 var arrays:Array=[]
 var ms:float=0.0
 if mesh_due or reset:
  var started:int=Time.get_ticks_usec()
  arrays=model.mesh_arrays()
  ms=(Time.get_ticks_usec()-started)*.001
 particle_result={"generation":gen,"snapshot":model.presentation(),"simulated":simulated,"has_mesh":mesh_due or reset,"arrays":arrays,"mesh_ms":ms}

func collect_particle(block:bool=false,discard:bool=false):
 if not particle_busy:return
 if block:particle_done.wait()
 elif not particle_done.try_wait():return
 particle_busy=false
 var result:Dictionary=particle_result;particle_result={}
 if discard:return
 if result.is_empty():
  particle_worker_error=true;arc_on=false;return
 if not particle_mode or int(result["generation"])!=particle_generation:return
 particle_model=result["snapshot"]
 particle_inspector.model=particle_model
 particle_sim_seconds+=float(result["simulated"])
 capture_seconds+=float(result["simulated"])
 particle_ready=true
 var interrupted:bool=arc_on and (not particle_model.healthy or particle_model.arc_contact or not particle_model.arc_trip_reason.is_empty())
 if particle_model.arc_x>=particle_model.travel_end_mm or interrupted:arc_on=false
 if result["has_mesh"]:
  var mesh:=ArrayMesh.new()
  var data:Array=result["arrays"]
  if not data.is_empty():mesh.add_surface_from_arrays(Mesh.PRIMITIVE_TRIANGLES,data)
  particle_mesh.mesh=mesh
  particle_blend=0.0
  particle_material.set_shader_parameter("snapshot_mix",particle_blend)
  particle_material.set_shader_parameter("interpolate_normals","using_vof" in particle_model and particle_model.column_path_active)
  particle_last_mesh_ms=float(result["mesh_ms"])
  particle_mesh_average_ms=lerpf(particle_mesh_average_ms,particle_last_mesh_ms,.2)
  rate_meshes+=1
  particle_mesh_due=0.0
  capture_mesh_tick=particle_model.ticks
 if capture_enabled and (arc_on or particle_model.peak_temp>25.0):
  heightmap_capture.record(particle_model,capture_seconds,capture_settings(),capture_mesh_tick,false,particle_mesh.mesh,particle_blend)
 if interrupted:
  print("WELD AUTOMATIC STOP | ",particle_model.arc_trip_reason," | trip gap mm ",particle_model.arc_trip_gap_mm," | current gap mm ",particle_model.arc_gap_mm," | ",particle_model.failure_reason)
  if capture_enabled:save_heightmap()

func capture_settings()->Dictionary:
 var data:Dictionary=operator_settings.duplicate(true)
 data["current_a"]=volume.amps;data["voltage_v"]=volume.volts
 data["travel_ipm"]=travel_speed*VolumeFluid.MM_PER_CELL*60.0/25.4
 data["filler_ipm"]=volume.rod_ipm;data["wire_diameter_in"]=volume.rod_in
 data["commanded_gap_mm"]=garage_gap_mm;data["arc_on"]=arc_on;data["feed_on"]=feed_on;data["travel_on"]=travel_mode
 data["trip_reason"]=particle_model.arc_trip_reason;data["trip_gap_mm"]=particle_model.arc_trip_gap_mm
 data["avc_offset_mm"]=particle_model.avc_offset_mm;data["measured_voltage_v"]=particle_model.avc_measured_voltage;data["travel_end_mm"]=particle_model.travel_end_mm
 if "using_vof" in particle_model:
  data["rod_tip_y_mm"]=particle_model.rod_tip_y_mm;data["rod_contact_gap_mm"]=particle_model.rod_contact_gap_mm;data["rollback_count"]=particle_model.rollback_count;data["backing_melted_mm3"]=particle_model.backing_melted_mm3
 return data

func save_heightmap()->bool:
 if not particle_ready:return false
 heightmap_capture.record(particle_model,capture_seconds,capture_settings(),capture_mesh_tick,true,particle_mesh.mesh,particle_blend)
 var saved:bool=heightmap_capture.save()
 if saved:print("WELD HEIGHTMAP SAVED | ",heightmap_capture.frames.size()," frames | ",ProjectSettings.globalize_path(Heightmap.PATH))
 return saved

func queue_particle_reset():
 heightmap_capture.reset();capture_seconds=0.0;capture_mesh_tick=0
 particle_generation+=1
 particle_needs_reset=true;particle_ready=false;particle_worker_error=false
 particle_requested_x=4.5 if travel_mode or production_mode else ParticleCFD.NX*ParticleCFD.DX*.5
 particle_mesh.mesh=null
 particle_blend=1.0
 particle_mesh_due=.10
 particle_pose_valid=false;particle_mesh_average_ms=0.0
 particle_sim_seconds=0.0;particle_realtime=0.0;particle_wall_clock=0.0;particle_new_arc=false

func schedule_particle(dt:float)->int:
 collect_particle()
 if particle_busy or particle_worker_error:return 0
 if not particle_needs_reset and (not particle_ready or not particle_model.healthy):return 0
 if not particle_needs_reset and not arc_on and not pending_pulse and particle_model.peak_temp<25.0 and particle_requested_x<0.0 and not operator_dirty:return 0
 var reset:bool=particle_needs_reset
 if not particle_thread.is_started():
  particle_shutdown=false
  if particle_thread.start(particle_loop)!=OK:
   particle_worker_error=true;arc_on=false;return 0
 # One persistent owner thread, bounded time debt, unchanged
 # physical substep limits. No new OS thread per simulation batch.
 var step:float=0.0 if reset else minf(maxf(particle_wall_clock,dt),SIM_DT*2.0)
 # Aim for 20 Hz geometry when affordable; keep meshing below ~15%
 # of wall time rather than consuming the entire simulation budget.
 var mesh_interval:float=clampf(particle_mesh_average_ms*.001/.15,.05,.15)
 var run_mesh:bool=reset or particle_mesh_due>=mesh_interval
 var commands:Dictionary=operator_settings.duplicate(true)
 commands["gap_mm"]=garage_gap_mm
 var work:=particle_job.bind(particle_generation,reset,step,volume.amps if arc_on and not reset else 0.0,volume.volts,volume.rod_ipm if arc_on and feed_on and (travel_mode or production_mode) and not reset else 0.0,volume.rod_in*25.4,pending_pulse and arc_on and not reset,travel_speed*VolumeFluid.MM_PER_CELL if travel_mode and arc_on and not reset else 0.0,particle_requested_x,run_mesh,particle_new_arc,particle_preheat if production_mode else 0.0,initial_groove if production_mode else true,commands)
 operator_dirty=false
 particle_result={}
 particle_work=work
 particle_busy=true
 particle_request.post()
 particle_wall_clock=maxf(0.0,particle_wall_clock-step)
 particle_needs_reset=false;particle_requested_x=-1.0;particle_new_arc=false
 if not reset:pending_pulse=false
 return 1

func toggle_particles():
 if not volume_mode or not volume.thermal_mode:return
 arc_on=false;pending_pulse=false;clock=0.0
 collect_mesh(true,true)
 particle_mode=not particle_mode
 volume_mesh.visible=not particle_mode
 particle_mesh.visible=particle_mode
 section_panel.hide();particle_panel.hide()
 if particle_mode:queue_particle_reset()
 else:
  particle_generation+=1
  rebuild_chunks(true)
 refresh()

func toggle_section():
 if particle_mode:
  particle_panel.visible=not particle_panel.visible
  if particle_panel.visible:
   particle_section_slider.value=particle_model.arc_x
   particle_inspector.x_mm=particle_section_slider.value
   particle_inspector.queue_redraw()
  return
 if not volume_mode or not volume.thermal_mode:return
 section_panel.visible=not section_panel.visible
 if section_panel.visible:
  section_slider.value=clampf((volume.source_x-.5)*VolumeFluid.REFINE+.5,1.0,VolumeFluid.TW-2)
  section_view.section_x=int(section_slider.value)
  section_view.queue_redraw()

func button(parent:Control,label:String,action:Callable)->Button:
 var b=Button.new();b.text=label;b.size_flags_horizontal=Control.SIZE_EXPAND_FILL;b.custom_minimum_size.y=36;parent.add_child(b);b.pressed.connect(action);return b
func install_chunks(changed:Array[int]):
 for c in changed:chunk_nodes[c].mesh=volume.chunk_meshes[c]

func request_mesh()->bool:
 if mesh_thread.is_started():return false
 if not volume.has_dirty():return false
 var start:int=Time.get_ticks_usec()
 var changed:Array[int]=volume.take_dirty()
 mesh_snapshot=volume.snapshot()
 mesh_job_tick=volume.ticks
 var error:int=mesh_thread.start(mesh_snapshot.build_batch.bind(changed))
 if error!=OK:
  # A failed launch must never lose invalidations.
  for c in changed:volume.dirty[c]=1
  mesh_snapshot=null;mesh_failures+=1
  return false
 mesh_submit_ms=(Time.get_ticks_usec()-start)*.001
 return true

func collect_mesh(block:bool=false,discard:bool=false)->bool:
 if not mesh_thread.is_started():return false
 if not block and mesh_thread.is_alive():return false
 var batch:Variant=mesh_thread.wait_to_finish()
 mesh_snapshot=null
 if discard:return true
 if not batch is Dictionary:
  volume.dirty.fill(1);mesh_failures+=1
  return false
 var start:int=Time.get_ticks_usec()
 install_chunks(volume.apply_batch(batch))
 mesh_upload_ms=(Time.get_ticks_usec()-start)*.001
 mesh_applied_tick=mesh_job_tick;mesh_revision+=1;mesh_jobs+=1;rate_meshes+=1
 return true

func rebuild_chunks(force:bool=false):
 collect_mesh(true)
 install_chunks(volume.update_chunks(force))
 mesh_applied_tick=volume.ticks

func hide_garage_node(node:Node3D):
 if not is_instance_valid(node):return
 garage_hidden.append(node);garage_visibility.append(node.visible);node.hide()

func close_garage():
 if garage==null or garage_closed:return
 garage_closed=true;arc_on=false
 if is_instance_valid(garage_scene):
  garage_scene.hide();garage_scene.queue_free()
 for i in range(garage_hidden.size()):
  if is_instance_valid(garage_hidden[i]):garage_hidden[i].visible=garage_visibility[i]
 if is_instance_valid(garage):
  if is_instance_valid(garage.arc):garage.arc.hide()
  if is_instance_valid(garage.arc_light):garage.arc_light.hide()
  garage.state_dirty=true
  if production_mode and garage.env!=null:
   garage.shade_level=0;garage.apply_shade()
  garage.reset_camera()
 garage=null

func _exit_tree():
 collect_mesh(true,true)
 stop_particle_worker()
 close_garage()
func switch_mode():
 arc_on=false;pending_pulse=false;clock=0.0
 volume_mode=not volume_mode
 volume_mesh.visible=volume_mode
 reference_body.visible=not volume_mode;reference_mesh.visible=not volume_mode
func toggle_feed():
 if volume_mode:feed_on=not feed_on
 else:style=1-style
func toggle_travel():
 if not volume_mode:return
 if production_mode:
  travel_mode=not travel_mode
  return
 arc_on=false;travel_mode=not travel_mode
 if particle_mode:
  particle_requested_x=4.5 if travel_mode else ParticleCFD.NX*ParticleCFD.DX*.5
  return
 if travel_mode:volume.source_x=5.0
 else:volume.source_x=(VolumeFluid.W-1)*.5
func reset_state():
 arc_on=false;pending_pulse=false;clock=0.0;next_mesh_tick=0;dropped_time=0.0;rate_steps=0;rate_meshes=0
 if particle_mode:
  queue_particle_reset();return
 if volume_mode:
  collect_mesh(true,true)
  volume.reset_state();mesh_applied_tick=0;mesh_job_tick=0
  front_texture_tick=-1
  if travel_mode or production_mode:volume.source_x=5.0
  rebuild_chunks(true)
 else:fluid.reset_state()
func tick(dt:float=.05):
 if particle_mode:
  schedule_particle(dt);return
 if volume_mode:
  var was_moving:bool=volume.moving>.001
  var before_tick:int=volume.ticks
  volume.advance(arc_on,pending_pulse,arc_on and feed_on and (travel_mode or production_mode),dt)
  rate_steps+=volume.ticks-before_tick
  if travel_mode and arc_on:
   volume.source_x=minf(VolumeFluid.W-6,volume.source_x+travel_speed*dt)
   if volume.source_x>=VolumeFluid.W-6:arc_on=false
  if volume.healthy and (volume.ticks>=next_mesh_tick or (was_moving and volume.moving<=.001) or pending_pulse):
   if not async_enabled:
    rebuild_chunks()
    next_mesh_tick=volume.ticks+maxi(1,ceili(MESH_DT/dt-.00001))
   elif request_mesh():
    next_mesh_tick=volume.ticks+maxi(1,ceili(MESH_DT/dt-.00001))
 else:fluid.advance(arc_on,pending_pulse)
 pending_pulse=false
func update_camera():
 if garage!=null:return
 var target=Vector3(0,.025,0)
 camera.position=target+distance*Vector3(sin(yaw)*cos(pitch),sin(pitch),cos(yaw)*cos(pitch))
 camera.look_at(target)
func orbit_input(event:InputEvent):
 if garage!=null:
  if production_mode and event is InputEventScreenTouch:
   if event.pressed:production_touches[event.index]=event.position
   else:production_touches.erase(event.index)
   return
  if production_mode and event is InputEventScreenDrag:
   if not production_touches.has(event.index):production_touches[event.index]=event.position-event.relative
   var previous:Vector2=production_touches[event.index]
   if production_touches.size()==1:garage.rotate_camera(event.relative)
   else:
    var other:Vector2=Vector2.ZERO
    for key in production_touches:
     if key!=event.index:other=production_touches[key];break
    var old_distance:float=previous.distance_to(other)
    var new_distance:float=event.position.distance_to(other)
    if old_distance>5.0 and new_distance>5.0:garage.zoom_camera(new_distance/old_distance)
    garage.pan_camera(event.relative*.5)
   production_touches[event.index]=event.position
   return
  if event is InputEventMouseMotion and event.button_mask & MOUSE_BUTTON_MASK_LEFT:garage.rotate_camera(event.relative)
  elif event is InputEventScreenDrag:garage.rotate_camera(event.relative)
  elif event is InputEventMagnifyGesture:garage.zoom_camera(event.factor)
  elif event is InputEventMouseButton and event.pressed:
   if event.button_index==MOUSE_BUTTON_WHEEL_UP:garage.zoom_camera(1.12)
   elif event.button_index==MOUSE_BUTTON_WHEEL_DOWN:garage.zoom_camera(1.0/1.12)
  return
 if event is InputEventMouseMotion and event.button_mask & MOUSE_BUTTON_MASK_LEFT:
  yaw-=event.relative.x*.008;pitch=clampf(pitch+event.relative.y*.008,.2,1.42)
 elif event is InputEventScreenDrag:
  yaw-=event.relative.x*.008;pitch=clampf(pitch+event.relative.y*.008,.2,1.42)
 elif event is InputEventMouseButton and event.pressed:
  if event.button_index==MOUSE_BUTTON_WHEEL_UP:distance=clampf(distance*.88,.65,3.0)
  elif event.button_index==MOUSE_BUTTON_WHEEL_DOWN:distance=clampf(distance/.88,.65,3.0)
 elif event is InputEventMagnifyGesture:distance=clampf(distance/maxf(event.factor,.01),.65,3.0)
 update_camera()
# Bind the shared solver to the existing physical torch and garage camera.
# The visual arc gap follows the material surface; no AVC controller yet.
func update_garage_pose():
 if garage==null or garage_closed:return
 # A production scene has no legacy torch pose while its CFD initializes.
 if particle_mode and not particle_ready:
  garage.arc.hide();garage.arc_light.hide();return
 var z:float=(VolumeFluid.D-1)*.5
 var h:float=volume.column_sample(volume.column_height,volume.source_x,z)
 var x:float=(volume.source_x-(VolumeFluid.W-1)*.5)*VolumeFluid.MM_PER_CELL*.001
 var y:float=(h-3.0)*VolumeFluid.MM_PER_CELL*.001
 var cross:float=0.0
 var gap:float=garage_gap_mm*.001
 var tip_height:float=y+gap
 if particle_mode and particle_ready:
  x=(particle_model.arc_x-ParticleCFD.NX*ParticleCFD.DX*.5)*.001
  y=(particle_model.arc_foot_y_mm-particle_model.plate_top)*.001
  var target_tip:float=(particle_model.electrode_y_mm-particle_model.plate_top)*.001
  var rod_height:float=(particle_model.height_at(clampf(particle_model.arc_x+particle_model.rod_x_mm,ParticleCFD.DX,(ParticleCFD.NX-1)*ParticleCFD.DX),particle_model.arc_z)-particle_model.plate_top+particle_model.rod_height_mm)*.001
  if "using_vof" in particle_model:rod_height=(particle_model.rod_tip_y_mm-particle_model.plate_top)*.001
  var target_cross:float=(particle_model.arc_z-ParticleCFD.JOINT_Z)*.001
  var target:=Vector3(x,y,rod_height)
  if not particle_pose_valid:
   particle_pose=target;particle_cross_pose=target_cross;particle_tip_pose=target_tip;particle_pose_valid=true
  else:
   # Causal presentation filter, never extrapolate torch or weld state.
   particle_pose=particle_pose.lerp(target,1.0-exp(-particle_pose_dt/.045))
   particle_cross_pose=lerpf(particle_cross_pose,target_cross,1.0-exp(-particle_pose_dt/.045))
   particle_tip_pose=lerpf(particle_tip_pose,target_tip,1.0-exp(-particle_pose_dt/.045))
  x=particle_pose.x;y=particle_pose.y;cross=particle_cross_pose
  tip_height=particle_tip_pose;gap=maxf(.00005,tip_height-y)
 var tip_y:float=garage.ELECTRODE_TIP
 if not particle_mode:tip_height=y+gap
 var p:Vector3=garage_scene.position+Vector3(x,tip_height-tip_y,cross)
 garage.torch.position=p
 var foot:=Vector3(0.0,tip_y-gap,0.0)
 var tip:=Vector3(0.0,tip_y,0.0)
 garage.arc.visible=arc_on and (particle_ready and particle_model.healthy and not particle_model.arc_contact if particle_mode else volume.healthy)
 garage.arc_light.visible=garage.arc.visible
 garage.arc_shell.position=(foot+tip)*.5
 var strength:float=clampf((particle_model.actual_amps if particle_mode else volume.amps)/160.0,.025,1.65)
 var width:float=clampf(.0048*sqrt(strength)+.35*(gap-.002),.0025,.0075)
 if particle_mode:width=ParticleCFD.footprint_sigma(gap*1000.0)*.0048
 garage.arc_shell.scale=Vector3(width,gap,width)
 garage.arc_light.position=(foot+tip)*.5
 garage.arc_light.light_energy=.018*strength
 garage.plasma_mat.set_shader_parameter("phase_time",float(Time.get_ticks_msec()%100000)*.001)
 garage.plasma_mat.set_shader_parameter("strength",3.6*strength)
 garage.plasma_mat.set_shader_parameter("gap_mm",gap*1000.0)
 garage.plasma_mat.set_shader_parameter("footprint_mm",ParticleCFD.footprint_sigma(gap*1000.0) if particle_mode else width*1000.0/4.8)
 garage.plasma_mat.set_shader_parameter("current_a",particle_model.actual_amps if particle_mode else volume.amps)
 var feed_x:float=maxf(1.0,volume.source_x-.65)
 var feed_height:float=volume.column_sample(volume.column_height,feed_x,z)
 var rod_end:=Vector3((feed_x-volume.source_x)*VolumeFluid.MM_PER_CELL*.001,foot.y+(feed_height-h)*VolumeFluid.MM_PER_CELL*.001,0.0)
 if particle_mode and particle_ready:
  var rod_y:float=particle_pose.z
  rod_end=Vector3(particle_model.rod_x_mm*.001,foot.y+rod_y-y,0.0)
 garage.aim_segment(garage.wire,rod_end,garage.wire_base)
 garage.wire.visible=feed_on
 garage.wire_end.hide();garage.rod_ball.hide();garage.fall_ball.hide()
 garage.update_camera(p)
 if is_instance_valid(gap_button):gap_button.text="GAP %.1f mm"%garage_gap_mm

# Publish on the render thread. A compact scalar texture allows the
# optical front to update independently of the asynchronous mesh.
func publish_front():
 volume_mat.set_shader_parameter("thermal_front",volume.thermal_mode and not particle_mode)
 if not volume.thermal_mode or particle_mode:return
 if front_texture!=null and front_texture_tick==volume.ticks:return
 var img:=Image.create_from_data(VolumeFluid.TW,VolumeFluid.TD,false,Image.FORMAT_RF,volume.front_phi.to_byte_array())
 if front_texture==null:
  front_texture=ImageTexture.create_from_image(img)
  volume_mat.set_shader_parameter("front_field",front_texture)
 else:front_texture.update(img)
 front_texture_tick=volume.ticks

func refresh():
 update_garage_pose()
 publish_front()
 if is_instance_valid(section_panel) and section_panel.visible:
  if not volume_mode or not volume.thermal_mode:section_panel.hide()
  else:
   section_label.text="SECTION %.1f mm"%(volume.fine_coord(section_view.section_x)*VolumeFluid.MM_PER_CELL)
   section_view.queue_redraw()
 surface_mat.set_shader_parameter("active",arc_on)
 surface_mat.set_shader_parameter("enabled",fluid.healthy)
 surface_mat.set_shader_parameter("style",style)
 surface_mat.set_shader_parameter("matte",matte)
 volume_mat.set_shader_parameter("matte",matte)
 mode_button.text="VOLUME" if volume_mode else "HEIGHT"
 particle_button.text="3D V ON" if particle_mode else "3D V"
 if particle_panel.visible:particle_inspector.queue_redraw()
 mode_button.disabled=particle_mode;physics_button.disabled=particle_mode
 var ok:bool=(particle_ready and particle_model.healthy and not particle_worker_error) if particle_mode else (volume.healthy if volume_mode else fluid.healthy)
 arc_button.text=("STOP / PREHEAT" if particle_mode and particle_model.arc_elapsed<particle_preheat else "STOP") if production_mode and arc_on else ("START" if production_mode else ("ARC ON" if arc_on else "ARC OFF"))
 arc_button.disabled=not ok
 travel_button.text=("HOLD TRAVEL" if travel_mode else "RESUME TRAVEL") if production_mode else ("TRAVEL ON" if travel_mode else "TRAVEL OFF")
 travel_button.disabled=not volume_mode
 speed_button.text=("%.1f IPM"%(travel_speed*VolumeFluid.MM_PER_CELL*60.0/25.4)) if volume.thermal_mode and volume_mode else ("SPD %.0f"%travel_speed)
 physics_button.text="THERMAL" if volume.thermal_mode else "LEGACY"
 physics_button.disabled=not volume_mode or particle_mode
 amps_button.text="%.0f A"%volume.amps;volts_button.text="%.0f V"%volume.volts
 rod_button.text=".035 ROD %.0f IPM"%volume.rod_ipm
 amps_button.disabled=not volume_mode or not volume.thermal_mode
 volts_button.disabled=amps_button.disabled;rod_button.disabled=amps_button.disabled
 speed_button.disabled=not volume_mode or not travel_mode
 base_button.text=("FEED ON" if feed_on else "FEED OFF") if volume_mode else ("FINISH A" if style==0 else "FINISH B")
 marker.visible=garage==null and volume_mode and travel_mode
 marker.position=volume.pos(Vector3(volume.source_x,7.0,(VolumeFluid.D-1)*.5))
 filler_button.disabled=not arc_on or not ok
 matte_button.text="MATTE ON" if matte else "MATTE OFF"
 if particle_mode:
  if particle_worker_error:status.text="3D worker failed; reset to retry"
  elif particle_ready and particle_model.arc_contact:status.text="TUNGSTEN CONTACT | Gap %.3f mm | Raise torch Y before restart"%particle_model.arc_gap_mm
  elif particle_ready and not arc_on and particle_model.healthy and not particle_model.arc_trip_reason.is_empty():status.text="%s at %.3f mm | Current gap %.3f mm | Check torch Y, restart manually"%[particle_model.arc_trip_reason,particle_model.arc_trip_gap_mm,particle_model.arc_gap_mm]
  elif not particle_ready:status.text="Preparing workpiece on worker..."
  elif particle_ready and not arc_on and particle_model.arc_x>=particle_model.travel_end_mm-.0001:status.text="TRAVEL COMPLETE | X %.2f mm | Return travel or new workpiece"%particle_model.arc_x
  else:
   var thermal_mode_text:String="VOF GPU" if "using_vof" in particle_model else ("GPU HEAT" if particle_model.gpu_steps>0 and particle_model.gpu_error.is_empty() else ("CPU HEAT / "+particle_model.gpu_error if not particle_model.gpu_error.is_empty() else "GPU HEAT READY"))
   var motion_text:String="MAC / PLIC" if "using_vof" in particle_model else ("GPU MOTION" if particle_model.motion_gpu_steps>0 and particle_model.motion_error.is_empty() else ("CPU MOTION / "+particle_model.motion_error if not particle_model.motion_error.is_empty() else "MOTION READY"))
   status.text=("%.0f FPS | %.1f%% RT | %s | %s | heat %.1f / motion %.1f / mesh %.1f ms | %.0f C | liquid %d"%[fps,particle_realtime*100.0,thermal_mode_text,motion_text,particle_model.thermal_sync_ms,particle_model.mechanics_ms,particle_last_mesh_ms,particle_model.peak_temp,particle_model.liquid_count]) if ok else ("WELD STOP | %s | mass %.7f mm3 | heat %.6f J"%[particle_model.failure_reason,particle_model.mass_error,particle_model.energy_error])
  return
 if volume_mode:
  if volume.thermal_mode:
   status.text=("%.0f FPS | sim %.0f Hz %.2f ms | mesh %.0f Hz | %.0f C | melt %.2f mm | fusion %.2f mm | add %.2f | err %.5f"%[fps,simulation_hz,volume.cost_ms,mesh_hz,volume.peak_temp,volume.max_molten_mm,volume.peak_fusion_mm,volume.expected-volume.initial,absf(volume.total-volume.expected)]) if ok else "Thermal conservation check failed"
   return
  status.text=("%.0f FPS | sim %.0f Hz %.2f ms | mesh %.0f Hz %.2f ms | upload %.2f | lag %.0f ms | drop %.2f s | err %.5f"%[fps,simulation_hz,volume.cost_ms,mesh_hz,volume.mesh_ms,mesh_upload_ms,maxi(0,volume.ticks-mesh_applied_tick)*SIM_DT*1000.0,dropped_time,absf(volume.total-volume.expected)]) if ok else "Volume conservation check failed"
  return
 status.text=("%.1f FPS | surface %.2f ms | steps %d | volume error %.5f | added %.3f"%[fps,fluid.cost_ms,fluid.ticks,absf(fluid.total-fluid.expected),fluid.expected-SurfaceFluid.REST*SurfaceFluid.N*SurfaceFluid.N]) if fluid.healthy else "Surface conservation check failed"
# Fixed-time accumulator: preserve travel/feed time under ordinary frame
# jitter, bound catch-up work under stalls and report discarded time.
func advance_clock(dt:float)->int:
 if particle_mode:
  particle_mesh_due+=maxf(dt,0.0)
  particle_wall_clock=minf(particle_wall_clock+maxf(dt,0.0),SIM_DT*2.0)
  return schedule_particle(dt)
 var interval:float=SIM_DT if volume_mode else 1.0/30.0
 var moving:float=volume.moving if volume_mode else fluid.moving
 if not arc_on and not pending_pulse and moving<=.001:
  clock=0.0;return 0
 clock+=maxf(dt,0.0)
 var limit:float=interval*MAX_STEPS
 if clock>limit:
  dropped_time+=clock-limit;clock=limit
 var steps:int=0
 while clock+1e-8>=interval and steps<MAX_STEPS:
  clock=maxf(0.0,clock-interval)
  moving=volume.moving if volume_mode else fluid.moving
  if not arc_on and not pending_pulse and moving<=.001:
   clock=0.0;break
  tick(interval);steps+=1
 return steps

func _process(dt:float):
 particle_pose_dt=clampf(dt,0.0,.1)
 if is_instance_valid(particle_material) and particle_blend<1.0:
  particle_blend=minf(1.0,particle_blend+dt/.045)
  particle_material.set_shader_parameter("snapshot_mix",particle_blend)
 if is_instance_valid(operator_panel):operator_panel.drive(dt)
 collect_mesh()
 collect_particle()
 advance_clock(dt)
 # Submit the newest pending state whenever the previous job is done
 # and the cadence permits. A final frozen snapshot is always flushed.
 if not particle_mode and async_enabled and volume_mode and volume.healthy and volume.has_dirty():
  if volume.ticks>=next_mesh_tick or (not arc_on and volume.moving<=.001):
   if request_mesh():next_mesh_tick=volume.ticks+2
 elapsed+=dt;frames+=1
 if elapsed>=.5:
  fps=frames/elapsed;simulation_hz=rate_steps/elapsed;mesh_hz=rate_meshes/elapsed
  particle_realtime=particle_sim_seconds/elapsed;particle_sim_seconds=0.0
  elapsed=0.0;frames=0;rate_steps=0;rate_meshes=0
 refresh()
 if is_instance_valid(operator_panel):operator_panel.refresh(dt)
