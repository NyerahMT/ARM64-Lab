extends RefCounted
# Reduced-order bead-on-plate model. All solver lengths in mm, time s,
# enthalpy J/mm^2, temperature K. Effective heated layer, not penetration CFD.
const NX:int=201
const NZ:int=35
const DX:float=0.85
const DT:float=1.0/60.0
const N:int=NX*NZ
const AMBIENT:float=293.0
const TS:float=1673.0
const TL:float=1723.0
const CAP:float=0.0111
const LATENT:float=4.12
const DIFF:float=4.0
const LOSS:float=0.56
const HS:float=CAP*(TS-AMBIENT)
const HL:float=HS+CAP*(TL-TS)+LATENT
const WIDTH:float=(NZ-1)*DX
const LENGTH:float=(NX-1)*DX
const START:float=9.0
const END:float=161.4
const PREHEAT:float=1.3
var enthalpy:PackedFloat32Array
var temp:PackedFloat32Array
var liquid:PackedFloat32Array
var height:PackedFloat32Array
var peak:PackedFloat32Array
var potential:PackedFloat32Array
var flow_x:PackedFloat32Array
var flow_z:PackedFloat32Array
const FLOW_MEMORY:float=.76
var elapsed:float=0
var torch_x:float=START
var current:float=160.0
var voltage:float=12.0
var efficiency:float=.68
var travel:float=3.0
var wire_feed:float=10.0
var wire_diameter:float=1.2
var filler:bool=true
var heat_on:bool=true
var stopped:bool=false
var deposited:float=0.0
var energy_in:float=0.0
var rejected:float=0.0
var max_temp:float=AMBIENT
var pool_width:float=0.0
var pool_cells:int=0
# Active thermal interval is reversible; never discard enthalpy or bead.
var active_lo:int=NX
var active_hi:int=0
var travel_hold:bool=false
var jog_target:float=START
var jog_pending:bool=false
const JOG_MM:float=.635
const JOG_RATE:float=6.35
func speed_ipm()->float:return travel*60.0/25.4
func set_speed_ipm(value:float):
 travel=clampf(value,.5,20.0)*25.4/60.0
func jog(direction:int):
 travel_hold=true
 if not jog_pending:jog_target=torch_x
 jog_target=clampf(jog_target+float(direction)*JOG_MM,START,END)
 jog_pending=absf(jog_target-torch_x)>.00001
func resume_travel():
 jog_pending=false;jog_target=torch_x;travel_hold=false
func column_cold(x:int)->bool:
 for z in range(1,NZ-1):
  if temp[index(x,z)]>AMBIENT+1.0:return false
 return true
func _init():
 reset()
func reset():
 for a in ["enthalpy","temp","liquid","height","peak","potential","flow_x","flow_z"]:
  var arr=PackedFloat32Array();arr.resize(N)
  arr.fill(AMBIENT if a in ["temp","peak"] else 0.0)
  set(a,arr)
 elapsed=0;torch_x=START;heat_on=true;stopped=false;deposited=0;energy_in=0;rejected=0;max_temp=AMBIENT;pool_cells=0;pool_width=0;active_lo=NX;active_hi=0;travel_hold=false;jog_target=START;jog_pending=false
func index(x:int,z:int)->int:return z*NX+x
func kelvin(e:float)->float:
 if e<=HS:return AMBIENT+e/CAP
 if e<HL:return TS+(TL-TS)*(e-HS)/(HL-HS)
 return TL+(e-HL)/CAP
func phase(e:float)->float:return clampf((e-HS)/(HL-HS),0.0,1.0)
func advance():
 elapsed+=DT
 if stopped:heat_on=false
 if jog_pending:
  torch_x=move_toward(torch_x,jog_target,JOG_RATE*DT)
  if absf(torch_x-jog_target)<.00001:jog_pending=false
 elif heat_on and not travel_hold and elapsed>PREHEAT:
  torch_x=minf(END,torch_x+travel*DT)
  if torch_x>=END:heat_on=false
 var cx=int(torch_x/DX)
 var target_lo=maxi(1,cx-13)
 var target_hi=mini(NX-2,cx+13)
 # Expand around either direction of travel, retain the entire warm wake.
 # Prune only nearly ambient columns, without resetting any saved state.
 active_lo=mini(active_lo,target_lo);active_hi=maxi(active_hi,target_hi)
 while active_lo<target_lo and column_cold(active_lo):active_lo+=1
 while active_hi>target_hi and column_cold(active_hi):active_hi-=1
 var lo=active_lo
 var hi=active_hi
 var a=DIFF*CAP/(DX*DX)
 var power=current*voltage*efficiency if heat_on else 0.0
 # Integrate the Gaussian over the finite grid to conserve input energy.
 var sigma=2.25
 var radius=8.0
 var xs=maxi(lo,int(floor((torch_x-radius)/DX)))
 var xe=mini(hi,int(ceil((torch_x+radius)/DX)))
 var norm=0.0
 if heat_on:
  for z in range(1,NZ-1):
   var pz=(float(z)-(NZ-1)*.5)*DX
   if absf(pz)>radius:continue
   for x in range(xs,xe+1):
    var px=float(x)*DX-torch_x
    norm+=exp(-(px*px+pz*pz)/(2.0*sigma*sigma))
  energy_in+=power*DT
 # Explicit finite-difference heat conduction on the previous temperature field.
 for z in range(1,NZ-1):
  var pz=(float(z)-(NZ-1)*.5)*DX
  for x in range(lo,hi+1):
   var i=index(x,z)
   var t=temp[i]
   var lap=temp[i-1]+temp[i+1]+temp[i-NX]+temp[i+NX]-4.0*t
   var input=0.0
   if heat_on and norm>0.0 and x>=xs and x<=xe and absf(pz)<=radius:
    var px=float(x)*DX-torch_x
    input=power*exp(-(px*px+pz*pz)/(2.0*sigma*sigma))/(norm*DX*DX)
   enthalpy[i]=maxf(0.0,enthalpy[i]+DT*(a*lap+input-LOSS*CAP*(t-AMBIENT)))
 max_temp=AMBIENT;pool_cells=0
 var min_z=NZ
 var max_z=-1
 for z in range(1,NZ-1):
  for x in range(lo,hi+1):
   var i=index(x,z)
   var t=kelvin(enthalpy[i]);temp[i]=t;peak[i]=maxf(peak[i],t)
   liquid[i]=phase(enthalpy[i])
   max_temp=maxf(max_temp,t)
   if liquid[i]>.50:
    pool_cells+=1;min_z=mini(min_z,z);max_z=maxi(max_z,z)
 pool_width=float(max_z-min_z+1)*DX if pool_cells>0 else 0.0
 # Continuous filler enters only the molten region; unretained feed is reported.
 if heat_on and elapsed>PREHEAT and filler:
  var volume=PI*wire_diameter*wire_diameter*.25*wire_feed*DT
  var fx=torch_x-1.4
  var wsum=0.0
  for z in range(1,NZ-1):
   var pz=(float(z)-(NZ-1)*.5)*DX
   for x in range(maxi(lo,cx-7),mini(hi,cx+4)+1):
    var i=index(x,z)
    if liquid[i]<.55:continue
    var px=float(x)*DX-fx
    wsum+=liquid[i]*exp(-(px*px+pz*pz)/3.2)
  if wsum>0.00001:
   var retained=0.0
   for z in range(1,NZ-1):
    var pz=(float(z)-(NZ-1)*.5)*DX
    for x in range(maxi(lo,cx-7),mini(hi,cx+4)+1):
     var i=index(x,z)
     if liquid[i]<.55:continue
     var px=float(x)*DX-fx
     var dh=volume*liquid[i]*exp(-(px*px+pz*pz)/3.2)/(wsum*DX*DX)
     dh=minf(dh,maxf(0.0,3.8-height[i]))
     height[i]+=dh;retained+=dh*DX*DX
   deposited+=retained;rejected+=volume-retained
  else:rejected+=volume
 # Height potential approximates hydrostatic leveling, capillary curvature,
 # arc pressure and outward thermocapillary forcing. Persistent edge flux
 # adds damped inertia; forcing is an artistic reduced-order approximation.
 for z in range(1,NZ-1):
  var pz=(float(z)-(NZ-1)*.5)*DX
  for x in range(lo,hi+1):
   var i=index(x,z)
   if liquid[i]<.02:continue
   var px=float(x)*DX-torch_x
   var pressure=0.0
   if heat_on:
    # Bounded oscillatory pressure, and a localized continuous-wire disturbance.
    # These drive conservative real height transport, not a painted ripple.
    pressure=(.38+.11*sin(TAU*5.1*elapsed)+.045*sin(TAU*8.3*elapsed))*exp(-(px*px+pz*pz)/4.8)
    if filler and elapsed>PREHEAT:
     var wx=px+1.4
     pressure+=(.10+.085*sin(TAU*6.7*elapsed))*exp(-(wx*wx+pz*pz)/1.5)
   var curvature=(height[i-1]+height[i+1]+height[i-NX]+height[i+NX]-4.0*height[i])/(DX*DX)
   potential[i]=height[i]-.30*curvature+pressure+.0010*(temp[i]-TS)
 # Pairwise flux conserves volume, and a frozen cell cannot be moved.
 for z in range(1,NZ-1):
  for x in range(lo,hi+1):
   var i=index(x,z)
   if liquid[i]<.02:
    flow_x[i]=0.0;flow_z[i]=0.0;continue
   if x<hi:flow_x[i]=transfer(i,i+1,flow_x[i])
   else:flow_x[i]=0.0
   if z<NZ-2:flow_z[i]=transfer(i,i+NX,flow_z[i])
   else:flow_z[i]=0.0
func transfer(i:int,j:int,previous:float)->float:
 var mobility=minf(liquid[i],liquid[j])
 if mobility<.02:return 0.0
 var drive=(potential[i]-potential[j])*4.2*mobility*DT
 # Decay at the freeze front. Carry only flux actually transported last step.
 var memory=FLOW_MEMORY*sqrt(mobility)
 var delta=clampf(previous*memory+drive*(1.0-memory),-.065,.065)
 if delta>0:
  delta=minf(delta,minf(height[i]+.92,3.8-height[j]))
 else:
  delta=-minf(-delta,minf(height[j]+.92,3.8-height[i]))
 height[i]-=delta;height[j]+=delta
 return delta
func volume()->float:
 var v=0.0
 for q in height:v+=q
 return v*DX*DX
func surface_range()->Vector2:
 var low=0.0;var high=0.0
 for q in height:
  low=minf(low,q);high=maxf(high,q)
 return Vector2(low,high)
func image()->Image:
 # Half-float state eliminates visible 8-bit height quantization (~20 microns).
 # Normalize channels exactly as before; conversion is native engine code.
 var pixels=PackedFloat32Array();pixels.resize(N*4)
 for i in range(N):
  pixels[i*4]=clampf((height[i]+1.0)/5.0,0.0,1.0)
  pixels[i*4+1]=clampf((temp[i]-AMBIENT)/2500.0,0.0,1.0)
  pixels[i*4+2]=liquid[i]
  pixels[i*4+3]=clampf((peak[i]-AMBIENT)/2500.0,0.0,1.0)
 var result=Image.create_from_data(NX,NZ,false,Image.FORMAT_RGBAF,pixels.to_byte_array())
 result.convert(Image.FORMAT_RGBAH)
 return result
func validate()->bool:
 var t=get_script().new()
 # Check enthalpy landmarks and stable explicit conduction coefficient.
 if absf(t.kelvin(0)-AMBIENT)>.01 or absf(t.kelvin(HS)-TS)>.01 or absf(t.kelvin(HL)-TL)>.01 or DIFF*DT/(DX*DX)>.25:return false
 for n in range(240):t.advance()
 if t.pool_cells<4 or t.deposited<1.0 or t.torch_x<=START or t.max_temp<TS:
  print("WELD POOL FAIL cells=",t.pool_cells," deposited=",t.deposited," T=",t.max_temp);return false
 var mass_error=absf(t.volume()-t.deposited)
 if mass_error>maxf(.02,t.deposited*.002):print("WELD MASS FAIL ",mass_error);return false
 var power_energy=t.energy_in
 t.stopped=true
 for n in range(420):t.advance()
 if t.pool_cells!=0 or t.energy_in!=power_energy:return false
 var frozen=t.height.duplicate()
 for n in range(30):t.advance()
 if frozen!=t.height or t.surface_range().y<.05:return false
 print("WELD SOLIDIFICATION PASS frozen surface remains; volume=",t.volume()," mm3")
 var auto=get_script().new();auto.filler=false
 for n in range(200):auto.advance()
 if auto.pool_cells<4 or absf(auto.volume())>.02 or auto.deposited!=0:return false
 print("WELD MASS PASS filler volume error=",mass_error," mm3; autogenous net volume=",auto.volume())
 print("WELD THERMAL PASS effective-layer enthalpy, moving Gaussian, liquid fraction and cooling")
 # Jog and feed are independent; hold leaves the arc heating.
 var j=get_script().new()
 j.set_speed_ipm(12.0)
 if absf(j.speed_ipm()-12.0)>.001:return false
 for n in range(180):j.advance()
 var x0:float=j.torch_x
 var e0:float=j.energy_in
 j.travel_hold=true
 for n in range(12):j.advance()
 if absf(j.torch_x-x0)>.00001 or j.energy_in<=e0:return false
 j.jog(-1)
 for n in range(8):j.advance()
 if absf(j.torch_x-(x0-JOG_MM))>.0001 or j.jog_pending:return false
 j.jog(1)
 for n in range(8):j.advance()
 if absf(j.torch_x-x0)>.0001:return false
 j.resume_travel()
 for n in range(60):j.advance()
 if absf(j.torch_x-x0-12.0*25.4/60.0)>.001:return false
 j.stopped=true;j.heat_on=false;j.jog(-1)
 var old_energy:float=j.energy_in
 var before:float=j.torch_x
 for n in range(8):j.advance()
 if absf(j.torch_x-before+JOG_MM)>.0001 or absf(j.energy_in-old_energy)>.0001:return false
 if absf(j.volume()-j.deposited)>maxf(.02,j.deposited*.002):return false
 # Revisit a retired-side region without resetting stored bead/thermal history.
 var revisit=get_script().new()
 revisit.travel_hold=true;revisit.torch_x=55.0
 for n in range(120):revisit.advance()
 var old_peak:float=revisit.peak[revisit.index(65,17)]
 revisit.jog_target=25.0;revisit.jog_pending=true
 for n in range(300):revisit.advance()
 if absf(revisit.torch_x-25.0)>.001 or revisit.peak[revisit.index(65,17)]<old_peak:return false
 if absf(revisit.volume()-revisit.deposited)>maxf(.02,revisit.deposited*.002):return false
 print("WELD TRAVEL PASS speed conversion, hold heating, forward/reverse 0.025 in jog, arc-off jog, revisit and volume")
 var motion=get_script().new()
 var m0:int=motion.index(20,17)
 var m1:int=motion.index(21,17)
 motion.liquid[m0]=1.0;motion.liquid[m1]=1.0
 motion.height[m0]=.6;motion.potential[m0]=.6
 var v0:float=motion.volume()
 var flux:float=motion.transfer(m0,m1,0.0)
 motion.potential[m0]=0.0;motion.potential[m1]=0.0
 var follow:float=motion.transfer(m0,m1,flux)
 if flux<=0.0 or follow<=0.0 or follow>=flux:return false
 motion.liquid[m1]=0.0
 var solid_height:float=motion.height[m1]
 if motion.transfer(m0,m1,follow)!=0.0 or motion.height[m1]!=solid_height:return false
 if absf(motion.volume()-v0)>.0001:return false
 var state:Image=motion.image()
 if state.get_format()!=Image.FORMAT_RGBAH:return false
 if absf(state.get_pixel(20,17).r*5.0-1.0-motion.height[m0])>.003:return false
 print("WELD INERTIA PASS damped carry, freeze gate, conservative transfer and half-float state")
 return true
