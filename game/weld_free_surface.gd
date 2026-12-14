extends RefCounted
# Persistent free-surface height and edge flux on a 4x-refined grid.
# Lengths mm, time s. Effective molten layer, not calibrated 3D CFD.
# Thermal phase is interpolated from the independent enthalpy grid.
const CX:int=201
const CZ:int=35
const REFINE:int=4
const NX:int=(CX-1)*REFINE+1
const NZ:int=(CZ-1)*REFINE+1
const DX:float=.85/REFINE
const AREA:float=DX*DX
const N:int=NX*NZ
const LIQ:float=.045
const DEPTH:float=1.0
const CAPILLARY:float=.024
const MOBILITY:float=8.0
const SUBSTEPS:int=2
var height:PackedFloat32Array
var phase:PackedFloat32Array
var thermal:PackedFloat32Array
var potential:PackedFloat32Array
var flux_x:PackedFloat32Array
var flux_z:PackedFloat32Array
var weights:PackedFloat32Array
var previous:Rect2i=Rect2i()
var last_retained:float=0.0
var last_rejected:float=0.0
func _init():
 reset()
func reset():
 for key in ["height","phase","thermal","potential","flux_x","flux_z","weights"]:
  var data=PackedFloat32Array()
  data.resize(N);data.fill(0.0);set(key,data)
 previous=Rect2i();last_retained=0.0;last_rejected=0.0
func idx(x:int,z:int)->int:return z*NX+x
func coarse_sample(data:PackedFloat32Array,x:int,z:int)->float:
 var u=float(x)/REFINE;var v=float(z)/REFINE
 var ix=floori(u);var iz=floori(v)
 var jx=mini(ix+1,CX-1);var jz=mini(iz+1,CZ-1)
 var a=lerpf(data[iz*CX+ix],data[iz*CX+jx],u-ix)
 var b=lerpf(data[jz*CX+ix],data[jz*CX+jx],u-ix)
 return lerpf(a,b,v-iz)
func advance(coarse_phase:PackedFloat32Array,coarse_temp:PackedFloat32Array,bounds:Rect2i,torch_x:float,wire_x:float,feed_volume:float,heat_on:bool,current:float,dt:float):
 last_retained=0.0;last_rejected=feed_volume
 var active=Rect2i()
 if bounds.has_area():
  var x0=maxi(1,(bounds.position.x-1)*REFINE)
  var z0=maxi(1,(bounds.position.y-1)*REFINE)
  var x1=mini(NX-1,(bounds.end.x+1)*REFINE)
  var z1=mini(NZ-1,(bounds.end.y+1)*REFINE)
  active=Rect2i(x0,z0,x1-x0,z1-z0)
 # Clear momentum outside the live footprint, including a pool that just froze.
 # Retain the height everywhere, including after travel reversal and remelting.
 if previous.has_area():
  for z in range(previous.position.y,previous.end.y):
   for x in range(previous.position.x,previous.end.x):
    if active.has_point(Vector2i(x,z)):continue
    var i=idx(x,z);phase[i]=0.0;flux_x[i]=0.0;flux_z[i]=0.0
 previous=active
 if not active.has_area():return
 var weight_sum:float=0.0
 for z in range(active.position.y,active.end.y):
  var pz=(float(z)-(NZ-1)*.5)*DX
  for x in range(active.position.x,active.end.x):
   var i=idx(x,z)
   phase[i]=coarse_sample(coarse_phase,x,z)
   thermal[i]=coarse_sample(coarse_temp,x,z)
   weights[i]=0.0
   if phase[i]<LIQ:
    flux_x[i]=0.0;flux_z[i]=0.0
   if feed_volume>0.0 and phase[i]>.55:
    var px=float(x)*DX-wire_x
    # Finite contact footprint; feed is centered at the visible wire contact.
    var r2=px*px+pz*pz
    if r2<3.24:
     weights[i]=phase[i]*exp(-r2/0.72);weight_sum+=weights[i]
 if weight_sum>0.00001:
  for z in range(active.position.y,active.end.y):
   for x in range(active.position.x,active.end.x):
    var i=idx(x,z)
    if weights[i]<=0.0:continue
    var dh=minf(feed_volume*weights[i]/(weight_sum*AREA),maxf(0.0,3.8-height[i]))
    height[i]+=dh;last_retained+=dh*AREA
  last_rejected=maxf(0.0,feed_volume-last_retained)
 var sub_dt=dt/SUBSTEPS
 for sub in range(SUBSTEPS):
  # Free-surface pressure: hydrostatic height, capillary curvature, arc
  # depression and a temperature-dependent surface-tension approximation.
  # There is no prescribed oscillation or stamped bead pattern.
  for z in range(active.position.y,active.end.y):
   var pz=(float(z)-(NZ-1)*.5)*DX
   for x in range(active.position.x,active.end.x):
    var i=idx(x,z)
    if phase[i]<LIQ:continue
    var px=float(x)*DX-torch_x
    var curvature=(height[i-1]+height[i+1]+height[i-NX]+height[i+NX]-4.0*height[i])/AREA
    var pressure=.30*clampf(current/160.0,0.0,3.0)*exp(-(px*px+pz*pz)/3.4) if heat_on else 0.0
    potential[i]=height[i]-CAPILLARY*curvature+pressure+.00018*maxf(thermal[i]-1673.0,0.0)
  # Shared-face flux transfers equal and opposite volume. The phase gate
  # provides mushy-zone drag and exactly immobilizes solid material.
  # Alternate sweep orientation to reduce directional splitting bias.
  for z in range(active.position.y,active.end.y):
   for x in range(active.position.x,active.end.x):
    var i=idx(x,z)
    if phase[i]<LIQ:continue
    if sub==0:
     if x<active.end.x-1:flux_x[i]=move_edge(i,i+1,flux_x[i],sub_dt)
     else:flux_x[i]=0.0
     if z<active.end.y-1:flux_z[i]=move_edge(i,i+NX,flux_z[i],sub_dt)
     else:flux_z[i]=0.0
    else:
     if z<active.end.y-1:flux_z[i]=move_edge(i,i+NX,flux_z[i],sub_dt)
     else:flux_z[i]=0.0
     if x<active.end.x-1:flux_x[i]=move_edge(i,i+1,flux_x[i],sub_dt)
     else:flux_x[i]=0.0
func move_edge(i:int,j:int,old:float,dt:float)->float:
 var melt=minf(phase[i],phase[j])
 if melt<LIQ:return 0.0
 var mobility=smoothstep(LIQ,1.0,melt)
 var inertia=.55*mobility
 var depth=clampf(DEPTH+(height[i]+height[j])*.5,.08,2.5)
 var drive=(potential[i]-potential[j])*MOBILITY*mobility*depth*dt
 var delta=clampf(old*inertia+drive*(1.0-inertia),-.035,.035)
 if delta>0.0:
  delta=minf(delta,maxf(0.0,minf(height[i]+DEPTH,3.8-height[j])))
 else:
  delta=-minf(-delta,maxf(0.0,minf(height[j]+DEPTH,3.8-height[i])))
 height[i]-=delta;height[j]+=delta
 return delta
func sample(x_mm:float,z_mm:float)->float:
 var u=clampf(x_mm/DX,0.0,float(NX-1))
 var v=clampf(z_mm/DX+float(NZ-1)*.5,0.0,float(NZ-1))
 var ix=floori(u);var iz=floori(v)
 var jx=mini(ix+1,NX-1);var jz=mini(iz+1,NZ-1)
 var a=lerpf(height[idx(ix,iz)],height[idx(jx,iz)],u-ix)
 var b=lerpf(height[idx(ix,jz)],height[idx(jx,jz)],u-ix)
 return lerpf(a,b,v-iz)
func volume()->float:
 var total:float=0.0
 for q in height:total+=q
 return total*AREA
func surface_range()->Vector2:
 var low:float=0.0;var high:float=0.0
 for q in height:
  low=minf(low,q);high=maxf(high,q)
 return Vector2(low,high)
func image()->Image:
 # Native conversion/upload avoids per-texel scripting; signed mm values.
 var result=Image.create_from_data(NX,NZ,false,Image.FORMAT_RF,height.to_byte_array())
 result.convert(Image.FORMAT_RH)
 return result
func validate()->bool:
 var m=idx(20,20);var n=m+1
 phase[m]=1.0;phase[n]=1.0
 height[m]=.6;potential[m]=.6
 var v0=volume()
 var flux=move_edge(m,n,0.0,1.0/120.0)
 potential[m]=0.0;potential[n]=0.0
 var follow=move_edge(m,n,flux,1.0/120.0)
 if flux<=0.0 or follow<=0.0 or follow>=flux:return false
 phase[n]=0.0
 var frozen=height[n]
 if move_edge(m,n,follow,1.0/120.0)!=0.0 or height[n]!=frozen:return false
 if absf(volume()-v0)>.0001:return false
 var state=image()
 if state.get_format()!=Image.FORMAT_RH or state.get_width()!=NX or state.get_height()!=NZ:return false
 if absf(state.get_pixel(20,20).r-height[m])>.003:return false
 print("WELD INERTIA PASS fine-grid momentum, phase gate, mass and signed half-float surface")
 return true
