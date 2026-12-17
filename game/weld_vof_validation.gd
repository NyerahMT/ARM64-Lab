extends RefCounted
const VOF=preload("res://weld_vof_gpu.gd")
const DX:float=.75
const CV:float=DX*DX*DX
const DT:float=.00039
const HL:float=9.26014815
const HS:float=6.84

static func measure(data:PackedFloat32Array,dims:Vector3i)->Dictionary:
 var n:int=dims.x*dims.y*dims.z
 if data.size()!=n*32:return {"valid":false}
 var mass:float=0.0;var energy:float=0.0;var filler:float=0.0
 var input:float=0.0;var loss:float=0.0;var injected:float=0.0
 var min_fill:float=1.0;var max_fill:float=0.0;var peak:float=20.0;var molten:float=0.0
 var vmax:float=0.0;var center:=Vector3.ZERO;var second:=Vector3.ZERO
 for i in range(n):
  var b:int=i*32
  for k in range(32):
   if not is_finite(data[b+k]):return {"valid":false,"nonfinite":i,"channel":k}
  var f:float=data[b];var e:float=data[b+1]
  mass+=f*CV;energy+=e*CV;filler+=data[b+2]*CV
  input+=data[b+28]*CV;loss+=data[b+29]*CV;injected+=data[b+30]*CV
  min_fill=minf(min_fill,f);max_fill=maxf(max_fill,f)
  @warning_ignore("integer_division")
  var q:=Vector3(i%dims.x,(i/dims.x)%dims.y,i/(dims.x*dims.y))*DX+Vector3.ONE*DX*.5
  center+=q*f*CV;second+=q*q*f*CV
  vmax=maxf(vmax,Vector3(data[b+4],data[b+5],data[b+6]).length())
  if f>1e-5:
   var h:float=e/f
   var t:float=20.0+h/.00506666667 if h<HS else (1370.0+80.0*clampf((h-HS)/(HL-HS),0.0,1.0) if h<HL else 1450.0+(h-HL)/.00506666667)
   peak=maxf(peak,t);molten+=f*CV*clampf((h-HS)/(HL-HS),0.0,1.0)
 center/=maxf(mass,1e-12);second=second/maxf(mass,1e-12)-center*center
 return {"valid":min_fill>=-.0001 and max_fill<=1.0001,"mass":mass,"energy":energy,"filler":filler,"input":input,"loss":loss,"injected":injected,"min_fill":min_fill,"max_fill":max_fill,"peak":peak,"molten":molten,"speed":vmax,"aspect":sqrt(maxf(second.x,1e-12)/maxf(second.y,1e-12)),"pressure_residual":data[31],"center":center}

static func initial_measure(initial:PackedFloat32Array,dims:Vector3i)->Dictionary:
 var packed:=PackedFloat32Array();packed.resize(dims.x*dims.y*dims.z*32)
 for i in range(initial.size()/4):
  for k in range(4):packed[i*32+k]=initial[i*4+k]
 return measure(packed,dims)

static func conserved(before:Dictionary,after:Dictionary)->bool:
 if not after.get("valid",false):return false
 var mass_error:float=absf(float(after["mass"])-float(before["mass"])-float(after["injected"]))
 var energy_error:float=absf(float(after["energy"])-float(before["energy"])-float(after["input"])+float(after["loss"]))
 var filler_error:float=absf(float(after["filler"])-float(before["filler"])-float(after["injected"]))
 print("VOF CONSERVATION | volume mm3 ",mass_error," | energy J ",energy_error," | filler mm3 ",filler_error)
 return mass_error<.002 and energy_error<.02 and filler_error<.002

static func sphere(dims:Vector3i,stretch:float)->PackedFloat32Array:
 var data:=PackedFloat32Array();data.resize(dims.x*dims.y*dims.z*4)
 var center:Vector3=Vector3(dims)*DX*.5
 for z in range(dims.z):
  for y in range(dims.y):
   for x in range(dims.x):
    var count:int=0
    for sz in range(4):
     for sy in range(4):
      for sx in range(4):
       var q:Vector3=(Vector3(x,y,z)+(Vector3(sx,sy,sz)+Vector3.ONE*.5)*.25)*DX-center
       q.x/=stretch;q.y*=stretch
       if q.length()<2.0:count+=1
    var f:float=float(count)/64.0
    var i:int=(x+dims.x*(y+dims.y*z))*4
    data[i]=f;data[i+1]=f*(HL+.5);data[i+3]=f
 return data

static func droplet(stretch:float)->bool:
 var dims:=Vector3i(12,12,12)
 var initial:PackedFloat32Array=sphere(dims,stretch)
 var before:Dictionary=initial_measure(initial,dims)
 var solver:=VOF.new()
 if not solver.initialize(dims,initial):print("VOF DEVICE FAIL | ",solver.error);return false
 var maximum:float=0.0;var minimum_aspect:float=float(before["aspect"]);var final:Dictionary={}
 var curvature:float=1000.0 if stretch==1.0 else -1.0
 for b in range(8):
  if not solver.step(DT,DX,0.0,8,0,0,0,0,0,0,0,curvature):solver.close();return false
  final=measure(solver.read(),dims)
  if not final.get("valid",false):break
  maximum=maxf(maximum,float(final["speed"]));minimum_aspect=minf(minimum_aspect,float(final["aspect"]))
 solver.close()
 var ok:bool=conserved(before,final)
 if stretch==1.0:
  var equilibrium:bool=ok and maximum<2.0 and absf(float(final.get("aspect",0.0))-1.0)<.02
  print("VOF MANUFACTURED DROPLET ", "PASS" if equilibrium else "FAIL"," | prescribed curvature 1000 1/m | max speed mm/s ",maximum," | ",final)
  # A prescribed constant curvature tests pressure balance only.
  return equilibrium
 print("VOF OSCILLATION TRACE | initial aspect ",before["aspect"]," | min aspect ",minimum_aspect," | max speed ",maximum," | final ",final)
 # No frequency acceptance criterion yet; record rather than manufacture
 # agreement with Rayleigh-Lamb at this coarse resolution.
 return ok

static func plate(dims:Vector3i)->PackedFloat32Array:
 var data:=PackedFloat32Array();data.resize(dims.x*dims.y*dims.z*4)
 for z in range(1,dims.z-1):
  for y in range(1,4):
   for x in range(1,dims.x-1):data[(x+dims.x*(y+dims.y*z))*4]=1.0
 return data

# Independent boundary-energy fixture: a uniform solid coupon has no
# conductive exchange, no arc and no flow. For one thermal interval
# its ledger must equal the analytical exposed-area heat loss.
static func cooling_boundary()->bool:
 var dims:=Vector3i(14,10,12)
 var initial:PackedFloat32Array=plate(dims)
 var temperature:float=1000.0
 for i in range(dims.x*dims.y*dims.z):
  initial[i*4+1]=initial[i*4]*(temperature-20.0)*.00506666667
 var before:Dictionary=initial_measure(initial,dims)
 var solver:=VOF.new()
 if not solver.initialize(dims,initial):print("VOF COOLING DEVICE FAIL | ",solver.error);return false
 if not solver.step(DT,DX,0.0,8,0.0,0.0,0.0,0.0,0.0,0.0,0.0,-1.0,false,false):
  solver.close();return false
 var after:Dictionary=measure(solver.read(),dims)
 solver.close()
 if not after.get("valid",false):return false
 var area:float=2.0*(12.0*3.0+12.0*10.0+3.0*10.0)*DX*DX
 var kelvin:float=temperature+273.15
 var expected:float=(.35*5.670374419e-14*(pow(kelvin,4.0)-pow(293.15,4.0))+15.e-6*(temperature-20.0))*area*DT*8.0
 var actual:float=float(after["loss"])
 var ok:bool=absf(actual-expected)<maxf(expected*.01,.00001) and conserved(before,after)
 print("VOF COOLING BOUNDARY ", "PASS" if ok else "FAIL"," | expected J ",expected," | actual J ",actual)
 return ok

# A nonuniform solid coupon isolates the coupled arc/thermal boundary
# before phase motion can change exposed area. Match the same analytical
# loss whether the arc is on or off.
static func coupled_cooling_boundary()->bool:
 var dims:=Vector3i(14,10,12)
 var initial:PackedFloat32Array=plate(dims)
 var expected:float=0.0
 for z in range(1,11):
  for y in range(1,4):
   for x in range(1,13):
    var temperature:float=200.0+900.0*exp(-.15*(pow(float(x)-5.0,2.0)+pow(float(z)-5.0,2.0)))*float(y)/3.0
    var index:int=(x+dims.x*(y+dims.y*z))*4
    initial[index+1]=(temperature-20.0)*.00506666667
    var faces:int=int(x==1)+int(x==12)+int(y==1)+int(y==3)+int(z==1)+int(z==10)
    var kelvin:float=temperature+273.15
    expected+=(.35*5.670374419e-14*(pow(kelvin,4.0)-pow(293.15,4.0))+15.e-6*(temperature-20.0))*float(faces)*DX*DX*DT*8.0
 var before:Dictionary=initial_measure(initial,dims)
 for hot in [false,true]:
  var solver:=VOF.new()
  if not solver.initialize(dims,initial):print("VOF COUPLED BOUNDARY DEVICE FAIL | ",solver.error);return false
  if not solver.step(DT,DX,0.0,8,120.0 if hot else 0.0,10.0,3.75,4.5,5.0,0.0,0.0,-1.0,hot,false):
   solver.close();return false
  var after:Dictionary=measure(solver.read(),dims)
  solver.close()
  if not after.get("valid",false):return false
  var actual:float=float(after["loss"])
  var ok:bool=absf(actual-expected)<maxf(expected*.01,.00001) and conserved(before,after)
  print("VOF COUPLED COOLING ", "PASS" if ok else "FAIL"," | arc ",hot," | expected J ",expected," | actual J ",actual)
  if not ok:return false
 return true

# A vanishingly thin layer above solid stock must not intercept the
# complete Gaussian heat flux. Check the actual source ledger, the
# recipient's specific enthalpy, and the entire column energy budget.
static func arc_cut_cell()->bool:
 var dims:=Vector3i(14,10,12)
 var baseline:float=0.0
 for fraction:float in [0.0,.000001,.0001,.01]:
  var initial:PackedFloat32Array=plate(dims)
  for z in range(1,11):
   for x in range(1,13):
    initial[(x+dims.x*(4+dims.y*z))*4]=fraction
  var before:Dictionary=initial_measure(initial,dims)
  var solver:=VOF.new()
  if not solver.initialize(dims,initial):return false
  if not solver.step(DT,DX,0.0,8,120.0,10.0,3.75,4.5,5.0,0.0,0.0,-1.0,true,true):
   print("VOF ARC CUT CELL STEP FAIL | ",solver.error);solver.close();return false
  var field:PackedFloat32Array=solver.read()
  solver.close()
  var after:Dictionary=measure(field,dims)
  if not after.get("valid",false):return false
  var max_specific:float=0.0
  var layer_input:float=0.0
  for z in range(1,11):
   for x in range(1,13):
    var i:int=(x+dims.x*(4+dims.y*z))*32
    layer_input+=float(field[i+28])*CV
    if fraction>0.0:max_specific=maxf(max_specific,float(field[i+28])/fraction)
  if fraction==0.0:baseline=float(after["input"])
  # Minimum permitted Gaussian sigma is .35 mm; even its peak
  # cannot heat a fractional cell by more than this specific energy.
  var bound:float=.60*120.0*10.0*DT*8.0/(TAU*.35*.35*DX)
  var total:float=float(after["input"])
  var ok:bool=conserved(before,after) and max_specific<=bound*1.01 and baseline>0.0 and absf(total-baseline)<baseline*.03 and layer_input<=total*fraction*1.01+.000001
  print("VOF ARC CUT CELL ", "PASS" if ok else "FAIL"," | fraction ",fraction," | input J ",total," | layer J ",layer_input," | specific ",max_specific," | bound ",bound)
  if not ok:return false
 return true

# Recompute the exact explicit boundary flux on the CPU from the old
# cell field, independent of the GPU ledger and without sampling gaps.
static func boundary_energy(data:PackedFloat32Array,dims:Vector3i,cell:int,dt:float)->float:
 var f:float=clampf(data[cell*32],0.0,1.0)
 if f<1e-8:return 0.0
 var h:float=float(data[cell*32+1])/maxf(float(data[cell*32]),1e-12)
 var t:float=20.0+h/.00506666667 if h<HS else (1370.0+80.0*clampf((h-HS)/(HL-HS),0.0,1.0) if h<HL else 1450.0+(h-HL)/.00506666667)
 @warning_ignore("integer_division")
 var q:=Vector3i(cell%dims.x,(cell/dims.x)%dims.y,cell/(dims.x*dims.y))
 var area:float=0.0
 for d:Vector3i in [Vector3i(1,0,0),Vector3i(-1,0,0),Vector3i(0,1,0),Vector3i(0,-1,0),Vector3i(0,0,1),Vector3i(0,0,-1)]:
  var p:Vector3i=q+d
  var neighbor:float=0.0
  if p.x>=0 and p.y>=0 and p.z>=0 and p.x<dims.x and p.y<dims.y and p.z<dims.z:
   neighbor=clampf(data[(p.x+dims.x*(p.y+dims.y*p.z))*32],0.0,1.0)
  area+=maxf(0.0,pow(f,2.0/3.0)-pow(neighbor,2.0/3.0))
 var kelvin:float=t+273.15
 var flux:float=maxf(0.0,.35*5.670374419e-14*(pow(kelvin,4.0)-pow(293.15,4.0))+15.e-6*(t-20.0))
 return flux*area*DX*DX*dt

static func audit_boundary(before:PackedFloat32Array,after:PackedFloat32Array,dims:Vector3i,dt:float,stage:int,batch:int)->bool:
 var n:int=dims.x*dims.y*dims.z
 var expected_total:float=0.0
 var actual_total:float=0.0
 var worst:float=0.0
 var worst_cell:int=-1
 var worst_expected:float=0.0
 var worst_actual:float=0.0
 var max_loss:float=0.0
 var max_cell:int=0
 var max_temp:float=20.0
 var max_temp_cell:int=0
 for i in range(n):
  var expected:float=boundary_energy(before,dims,i,dt)
  var actual:float=(float(after[i*32+29])-float(before[i*32+29]))*CV
  expected_total+=expected
  actual_total+=actual
  if actual>max_loss:max_loss=actual;max_cell=i
  var occupancy:float=float(before[i*32])
  if occupancy>1e-8:
   var h:float=float(before[i*32+1])/occupancy
   var t:float=20.0+h/.00506666667 if h<HS else (1370.0+80.0*clampf((h-HS)/(HL-HS),0.0,1.0) if h<HL else 1450.0+(h-HL)/.00506666667)
   if t>max_temp:max_temp=t;max_temp_cell=i
  var excess:float=actual-expected
  if excess>worst:
   worst=excess;worst_cell=i;worst_expected=expected;worst_actual=actual
 if batch%16==0 or actual_total>.1 or max_temp>2500.0:
  print("VOF BOUNDARY DETAIL | stage ",stage," batch ",batch," expected J ",expected_total," actual J ",actual_total," max C ",max_temp," max temp cell ",max_temp_cell," occupancy ",before[max_temp_cell*32]," energy ",before[max_temp_cell*32+1]," max loss J ",max_loss," cell ",max_cell," occupancy ",before[max_cell*32]," energy ",before[max_cell*32+1])
 # In this moderate-current plate reference, superheated numerical
 # fragments are not acceptable even when the ledger conserves energy.
 if max_temp>4000.0:
  print("VOF CUT CELL THERMAL FAIL | stage ",stage," batch ",batch," | max C ",max_temp," cell ",max_temp_cell)
  return false
 # The GPU may cap cooling by available energy; it cannot exceed the
 # flux computed from the old state. CFL subdivision uses intermediate
 # states, so the caller audits unsplit intervals only.
 if worst>maxf(.00001,worst_expected*.01) or actual_total>expected_total+maxf(.00005,expected_total*.01):
  var old_cell:PackedFloat32Array=before.slice(worst_cell*32,worst_cell*32+32)
  var new_cell:PackedFloat32Array=after.slice(worst_cell*32,worst_cell*32+32)
  print("VOF BOUNDARY AUDIT FAIL | stage ",stage," batch ",batch," | total expected ",expected_total," actual ",actual_total," | cell ",worst_cell," expected ",worst_expected," actual ",worst_actual," | old ",old_cell," | new ",new_cell)
  return false
 return true

static func weld()->bool:
 var dims:=Vector3i(14,10,12)
 var initial:PackedFloat32Array=plate(dims)
 var before:Dictionary=initial_measure(initial,dims)
 var solver:=VOF.new()
 if not solver.initialize(dims,initial):print("VOF DEVICE FAIL | ",solver.error);return false
 var x:float=3.75;var z:float=4.5;var tip:float=5.0
 var stage_name:Array[String]=["STATIONARY","AUTOGENOUS","FILLER","COOLING"]
 var stage_steps:Array[int]=[2048,512,512,512]
 var previous:Dictionary=before
 var old_field:PackedFloat32Array=solver.read()
 var audited:int=0
 var skipped:int=0
 var ok:bool=true
 for stage in range(4):
  var started:int=Time.get_ticks_usec()
  var peak_molten:float=0.0
  var maximum_temp:float=20.0
  var travel:float=2.2 if stage in [1,2] else 0.0
  var feed:float=4.0 if stage==2 else 0.0
  var hot:bool=stage!=3
  for batch in range(stage_steps[stage]/8):
   var retries_before:int=solver.retries
   if not solver.step(DT,DX,9806.65,8,120.0 if hot else 0.0,10.0,x,z,tip,travel,feed,-1.0,hot,false):
    print("VOF STEP FAIL | stage ",stage," batch ",batch," | ",solver.error)
    solver.close();return false
   x+=travel*8.0*DT
   var new_field:PackedFloat32Array=solver.read()
   if solver.retries==retries_before:
    audited+=1
    if not audit_boundary(old_field,new_field,dims,DT*8.0,stage,batch):
     solver.close();return false
   else:skipped+=1
   old_field=new_field
   previous=measure(new_field,dims)
   if not previous.get("valid",false):ok=false;break
   peak_molten=maxf(peak_molten,float(previous["molten"]))
   maximum_temp=maxf(maximum_temp,float(previous["peak"]))
  print("VOF "+stage_name[stage]+" TRACE | peak liquid mm3 ",peak_molten," | peak C ",maximum_temp," | wall ms ",(Time.get_ticks_usec()-started)*.001," | ",previous)
  if not ok or not conserved(before,previous):ok=false;break
  if stage==2:
   var requested:float=feed*float(stage_steps[stage])*DT
   var captured:float=float(previous["injected"])
   print("VOF FILLER CAPTURE | requested mm3 ",requested," | captured mm3 ",captured," | fraction ",captured/requested)
   if captured<requested*.10:ok=false;break
 print("VOF BOUNDARY AUDIT PASS | intervals ",audited," | subdivided intervals ",skipped)
 solver.close()
 # Require meaningful nonzero filler transfer; full bead calibration
 # remains a separate acceptance criterion.
 return ok

static func validate()->bool:
 if not droplet(1.0):return false
 if not droplet(1.15):return false
 if not cooling_boundary():return false
 if not coupled_cooling_boundary():return false
 if not arc_cut_cell():return false
 if not weld():return false
 print("VOF REFERENCE INVARIANTS PASS | diagnostic physics traces above; production backend not promoted")
 return true
