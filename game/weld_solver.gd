extends RefCounted
# Reduced-order bead-on-plate model. All solver lengths in mm, time s,
# enthalpy J/mm^2, temperature K. Effective heated layer, not penetration CFD.
const Fine=preload("res://weld_free_surface.gd")
const WIRE_ENTRY_MM:float=1.4
const WIRE_GUIDE_X_MM:float=15.0
const WIRE_GUIDE_Y_MM:float=10.0
const WIRE_SLOPE:float=WIRE_GUIDE_Y_MM/(WIRE_GUIDE_X_MM-WIRE_ENTRY_MM)
const WIRE_COS:float=13.6/sqrt(13.6*13.6+10.0*10.0)
const WIRE_NOMINAL_LENGTH:float=sqrt(13.6*13.6+10.0*10.0)
# Game-model voltage/length calibration, not a measured machine curve.
const ARC_NOMINAL_GAP:float=4.0
const ARC_VOLTS_PER_MM:float=.8
const AVC_FILTER_S:float=.10
const AVC_DEADBAND_V:float=.08
const AVC_MAX_RATE:float=2.0
const AVC_ACCEL:float=12.0
const WIRE_RHO:float=7900.0
const WIRE_CP:float=650.0
const WIRE_FUSION:float=247000.0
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
var peak:PackedFloat32Array
var surface=Fine.new()
var elapsed:float=0
var torch_x:float=START
var current:float=160.0
var voltage:float=12.0
var voltage_setpoint:float=12.0
var avc_enabled:bool=true
var avc_offset:float=0.0
var avc_velocity:float=0.0
var arc_gap:float=ARC_NOMINAL_GAP
var torch_z:float=0.0
var weave_enabled:bool=false
var weave_phase:float=0.0
var weave_width:float=2.0
var weave_frequency:float=.65
var wire_length:float=WIRE_NOMINAL_LENGTH
var wire_commanded:float=0.0
var wire_blocked:float=0.0
var wire_net_fed:float=0.0
var wire_in_contact:bool=false
var wire_actual_feed:float=0.0
var efficiency:float=.68
var travel:float=3.0
var wire_feed:float=10.0
var wire_diameter:float=1.2
var filler:bool=true
var heat_on:bool=true
var stopped:bool=false
var deposited:float=0.0
var energy_in:float=0.0
var wire_energy:float=0.0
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
 surface.reset()
 for a in ["enthalpy","temp","liquid","peak"]:
  var arr=PackedFloat32Array();arr.resize(N)
  arr.fill(AMBIENT if a in ["temp","peak"] else 0.0)
  set(a,arr)
 avc_offset=0.0;avc_velocity=0.0;arc_gap=ARC_NOMINAL_GAP;voltage=voltage_setpoint;torch_z=0.0;weave_phase=0.0
 wire_length=WIRE_NOMINAL_LENGTH;wire_commanded=0.0;wire_blocked=0.0;wire_net_fed=0.0;wire_in_contact=false;wire_actual_feed=0.0
 elapsed=0;torch_x=START;heat_on=true;stopped=false;deposited=0;energy_in=0;wire_energy=0;rejected=0;max_temp=AMBIENT;pool_cells=0;pool_width=0;active_lo=NX;active_hi=0;travel_hold=false;jog_target=START;jog_pending=false
func index(x:int,z:int)->int:return z*NX+x
func kelvin(e:float)->float:
 if e<=HS:return AMBIENT+e/CAP
 if e<HL:return TS+(TL-TS)*(e-HS)/(HL-HS)
 return TL+(e-HL)/CAP
func phase(e:float)->float:return clampf((e-HS)/(HL-HS),0.0,1.0)
# Arc voltage is estimated from the vertical arc gap. A filtered measurement
# drives a rate- and acceleration-limited height axis, never an instant snap.
func update_avc(dt:float):
 arc_gap=ARC_NOMINAL_GAP+avc_offset-surface.sample(torch_x,torch_z)
 if not heat_on:
  avc_velocity=0.0
  voltage=0.0
  return
 var raw=voltage_setpoint+ARC_VOLTS_PER_MM*(arc_gap-ARC_NOMINAL_GAP)
 voltage=lerpf(voltage,raw,1.0-exp(-dt/AVC_FILTER_S))
 var error=voltage_setpoint-voltage
 var command=clampf(error*3.0,-AVC_MAX_RATE,AVC_MAX_RATE) if avc_enabled and absf(error)>AVC_DEADBAND_V else 0.0
 avc_velocity=move_toward(avc_velocity,command,AVC_ACCEL*dt)
 avc_offset=clampf(avc_offset+avc_velocity*dt,-3.0,8.0)
 arc_gap=ARC_NOMINAL_GAP+avc_offset-surface.sample(torch_x,torch_z)
 if arc_gap<.25:
  heat_on=false;stopped=true;avc_velocity=0.0;voltage=0.0
func wire_tip_mm()->Vector2:
 # Torch-local solid wire tip. The guide and feed direction never bend.
 return Vector2(WIRE_GUIDE_X_MM-wire_length*WIRE_COS,WIRE_GUIDE_Y_MM-wire_length*Fine.WIRE_SIN)
func wire_contact_mm()->Vector2:
 # First collision on a straight feed axis translated with the AVC slide.
 # The solved contact is returned in torch-local coordinates.
 var previous:float=WIRE_GUIDE_X_MM
 var x:float=previous
 for k in range(1,100):
  x=WIRE_GUIDE_X_MM-float(k)*.2
  var y=(x-WIRE_ENTRY_MM)*WIRE_SLOPE
  if y+avc_offset<=surface.sample(torch_x+x,torch_z):
   var lo=x;var hi=previous
   for n in range(8):
    var mid=(lo+hi)*.5
    if (mid-WIRE_ENTRY_MM)*WIRE_SLOPE+avc_offset<=surface.sample(torch_x+mid,torch_z):lo=mid
    else:hi=mid
   var hit=(lo+hi)*.5
   return Vector2(hit,(hit-WIRE_ENTRY_MM)*WIRE_SLOPE)
  previous=x
 return Vector2(WIRE_ENTRY_MM,-avc_offset)
func wire_area()->float:
 return PI*wire_diameter*wire_diameter*.25
func wire_specific_energy()->float:
 return 1e-9*WIRE_RHO*(WIRE_CP*(TL-AMBIENT)+WIRE_FUSION)
func advance_wire(commanded:float)->float:
 # Feed motor advances a persistent solid length. Collision stops feed
 # until liquid capture permits burnoff. Geometry does not chase the pool.
 var contact=wire_contact_mm()
 var collision_length=maxf(0.0,(WIRE_GUIDE_X_MM-contact.x)/WIRE_COS)
 var candidate=wire_length+commanded/wire_area()
 wire_length=minf(candidate,collision_length)
 wire_in_contact=absf(wire_length-collision_length)<.02
 if not wire_in_contact:return 0.0
 # Only material reaching the contact can melt. Any unaccepted motor
 # command is stalled; displaced stock can retract through the guide.
 return minf(commanded,maxf(0.0,candidate-collision_length)*wire_area())
func advance():
 elapsed+=DT
 if stopped:heat_on=false
 if jog_pending:
  torch_x=move_toward(torch_x,jog_target,JOG_RATE*DT)
  if absf(torch_x-jog_target)<.00001:jog_pending=false
 elif heat_on and not travel_hold and elapsed>PREHEAT:
  torch_x=minf(END,torch_x+travel*DT)
  if torch_x>=END:heat_on=false
 if weave_enabled and heat_on and elapsed>PREHEAT and not travel_hold:
  weave_phase=fposmod(weave_phase+TAU*weave_frequency*DT,TAU)
  torch_z=sin(weave_phase)*weave_width*.5
 elif not weave_enabled:
  torch_z=move_toward(torch_z,0.0,DT*3.0)
 update_avc(DT)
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
   var pz=(float(z)-(NZ-1)*.5)*DX-torch_z
   if absf(pz)>radius:continue
   for x in range(xs,xe+1):
    var px=float(x)*DX-torch_x
    norm+=exp(-(px*px+pz*pz)/(2.0*sigma*sigma))
  energy_in+=power*DT
 # Explicit finite-difference heat conduction on the previous temperature field.
 for z in range(1,NZ-1):
  var pz=(float(z)-(NZ-1)*.5)*DX-torch_z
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
 var fine_min_x=NX;var fine_max_x=-1;var fine_min_z=NZ;var fine_max_z=-1
 for z in range(1,NZ-1):
  for x in range(lo,hi+1):
   var i=index(x,z)
   var t=kelvin(enthalpy[i]);temp[i]=t;peak[i]=maxf(peak[i],t)
   liquid[i]=phase(enthalpy[i])
   max_temp=maxf(max_temp,t)
   if liquid[i]>Fine.LIQ:
    fine_min_x=mini(fine_min_x,x);fine_max_x=maxi(fine_max_x,x)
    fine_min_z=mini(fine_min_z,z);fine_max_z=maxi(fine_max_z,z)
   if liquid[i]>.50:
    pool_cells+=1;min_z=mini(min_z,z);max_z=maxi(max_z,z)
 pool_width=float(max_z-min_z+1)*DX if pool_cells>0 else 0.0
 # Independently resolved free surface; no coarse height displacement.
 var bounds=Rect2i()
 if fine_max_x>=fine_min_x and fine_max_z>=fine_min_z:
  bounds=Rect2i(fine_min_x,fine_min_z,fine_max_x-fine_min_x+1,fine_max_z-fine_min_z+1)
 var commanded=wire_area()*wire_feed*DT if heat_on and elapsed>PREHEAT and filler else 0.0
 var old_length=wire_length
 var offered=advance_wire(commanded) if filler else 0.0
 var contact=wire_tip_mm().x
 var transfer_x=contact-wire_diameter*.25/Fine.WIRE_SIN
 # Estimate the energy available for melting wire from the same footprint
 # used by the thermal sink. A cold contact stalls instead of depositing.
 var nodes:Array[int]=[]
 var fractions:Array[float]=[]
 var total:float=0.0
 var available:float=0.0
 if offered>0.0:
  var wx=clampi(roundi((torch_x+transfer_x)/DX),1,NX-2)
  var wz=clampi(roundi(float(NZ-1)*.5+torch_z/DX),1,NZ-2)
  for z in range(maxi(1,wz-2),mini(NZ-2,wz+2)+1):
   for x in range(maxi(1,wx-3),mini(NX-2,wx+3)+1):
    var wi=index(x,z)
    var px=(float(x)*DX-torch_x-transfer_x)*Fine.WIRE_SIN
    var pz=(float(z)-float(NZ-1)*.5)*DX-torch_z
    var r2=px*px+pz*pz
    if r2>=2.25 or liquid[wi]<Fine.LIQ:continue
    var k=1.0-r2/2.25
    var w=liquid[wi]*k*k
    nodes.append(wi);fractions.append(w);total+=w
    available+=maxf(0.0,enthalpy[wi]-HS)*DX*DX
 var volume_in=minf(offered,available/wire_specific_energy())
 surface.advance(liquid,temp,bounds,torch_x,torch_x+transfer_x,volume_in,heat_on,current,DT,wire_diameter*.5,torch_z)
 deposited+=surface.last_retained
 wire_commanded+=commanded
 var stock_delta=(wire_length-old_length)*wire_area()
 var fed=stock_delta+surface.last_retained
 wire_net_fed+=fed
 wire_blocked+=commanded-fed
 wire_actual_feed=maxf(0.0,fed)/(wire_area()*DT)
 # 'rejected' is the unmet deposition command, including extension stock.
 rejected+=commanded-surface.last_retained
 var required=surface.last_retained*wire_specific_energy()
 if required>0.0 and total>0.0:
  for k in range(nodes.size()):
   var wi=nodes[k]
   var removed=minf(enthalpy[wi],required*fractions[k]/(total*DX*DX))
   enthalpy[wi]-=removed;wire_energy+=removed*DX*DX
   temp[wi]=kelvin(enthalpy[wi]);liquid[wi]=phase(enthalpy[wi])
func volume()->float:return surface.volume()
func surface_range()->Vector2:return surface.surface_range()
func image()->Image:
 # Half-float state eliminates visible 8-bit height quantization (~20 microns).
 # Normalize channels exactly as before; conversion is native engine code.
 var pixels=PackedFloat32Array();pixels.resize(N*4)
 for i in range(N):
  pixels[i*4]=0.0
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
 var frozen=t.surface.height.duplicate()
 for n in range(30):t.advance()
 if frozen!=t.surface.height or t.surface_range().y<.05:return false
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
 var motion=Fine.new()
 if not motion.validate():return false
 # Resolution and independent state checks. The bead remains fine even after
 # the thermal pool travels away. Compare volume against the real height sum.
 if Fine.NX!=401 or Fine.NZ!=69 or absf(Fine.DX-.425)>.00001:return false
 if t.surface.height.size()!=Fine.N or t.surface_range().y<.05:return false
 if absf(t.volume()-t.deposited)>maxf(.02,t.deposited*.002):return false
 # Sustained 5 IPM bead; catch the old capillary spike/alternating grid artifact.
 var steady=get_script().new()
 steady.set_speed_ipm(5.0)
 var benchmark_start:int=Time.get_ticks_usec()
 for n in range(480):steady.advance()
 var bench_ms:float=float(Time.get_ticks_usec()-benchmark_start)/480000.0
 print("WELD PERF solver mean ms=",bench_ms," physical cells=",Fine.N," rate=",1000.0/maxf(bench_ms,.001))
 var ext:Vector2=steady.surface_range()
 var slope:float=steady.surface.max_slope()
 if not is_finite(slope) or ext.y>3.0 or slope>3.5 or absf(steady.volume()-steady.deposited)>.05 or steady.wire_energy<=0.0:
  print("WELD SHAPE FAIL range=",ext," slope=",slope," wire J=",steady.wire_energy);return false
 var requested:float=steady.wire_commanded
 var stock:float=(steady.wire_length-WIRE_NOMINAL_LENGTH)*steady.wire_area()
 if absf(steady.wire_net_fed-steady.deposited-stock)>.01 or absf(steady.wire_commanded-steady.wire_net_fed-steady.wire_blocked)>.01:
  print("WELD WIRE FAIL feed ledger");return false
 print("WELD WIRE PASS commanded=",requested," delivered=",steady.wire_net_fed," stock change=",stock," blocked=",steady.wire_blocked)
 var capture:float=steady.deposited/maxf(requested,.000001)
 var expected:float=PI*steady.wire_diameter*steady.wire_diameter*.25*steady.wire_feed*(steady.elapsed-PREHEAT)
 print("WELD CONTACT METRICS range=",ext," max slope=",slope," capture=",capture," retained=",steady.deposited," rejected=",steady.rejected," requested=",requested)
 if absf(requested-expected)>.25:
  print("WELD SHAPE FAIL feed accounting expected=",expected," requested=",requested);return false
 if capture<.65:
  print("WELD SHAPE FAIL filler capture=",capture," deposited=",steady.deposited," rejected=",steady.rejected);return false
 print("WELD SHAPE PASS range=",ext," max slope=",slope," wire heating J=",steady.wire_energy," capture=",capture)
 # Reproduce the user-reported operating point, not just the 5 IPM case.
 var device_case=get_script().new()
 device_case.set_speed_ipm(7.1)
 for n in range(552):device_case.advance()
 var dr:Vector2=device_case.surface_range()
 var ds:float=device_case.surface.max_slope()
 print("WELD DEVICE CASE 7.1 IPM 9.2 s range=",dr," slope=",ds," width=",device_case.pool_width," volume=",device_case.deposited)
 if not is_finite(ds) or dr.y>3.0 or ds>3.5 or absf(device_case.volume()-device_case.deposited)>.05:return false
 # Independent servo response: an elevated surface produces a lower
 # sensed voltage, then lifts the torch without jumping to the new height.
 var servo=get_script().new()
 var ix=roundi(servo.torch_x/Fine.DX)
 var iz=floori(float(Fine.NZ)*.5)
 for zz in range(iz-1,iz+2):
  for xx in range(ix-1,ix+2):servo.surface.height[servo.surface.idx(xx,zz)]=1.0
 for n in range(4):servo.update_avc(DT)
 if servo.avc_offset<=0.0 or servo.avc_offset>.06:return false
 for n in range(120):servo.update_avc(DT)
 if absf(servo.arc_gap-ARC_NOMINAL_GAP)>.20:return false
 servo.avc_enabled=false;servo.avc_velocity=0.0
 var height_before:float=servo.avc_offset
 for n in range(60):servo.update_avc(DT)
 if absf(servo.avc_offset-height_before)>.0001:return false
 print("WELD AVC PASS filtered voltage, finite Z response, disable, gap=",servo.arc_gap)
 var oscillation=get_script().new()
 oscillation.weave_enabled=true
 for n in range(160):oscillation.advance()
 if absf(oscillation.torch_z)<.15 or absf(oscillation.volume()-oscillation.deposited)>.02:return false
 print("WELD WEAVE PASS coupled thermal and filler motion; lateral=",oscillation.torch_z)
 print("WELD FINE SURFACE PASS ",Fine.NX,"x",Fine.NZ," spacing=",Fine.DX," mm; persistent frozen height")
 return true
