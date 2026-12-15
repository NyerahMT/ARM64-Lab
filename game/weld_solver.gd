extends RefCounted
# Reduced-order bead-on-plate model. All solver lengths in mm, time s,
# enthalpy J/mm^2, temperature K. Effective heated layer, not penetration CFD.
const Fine=preload("res://weld_free_surface.gd")
const Heat=preload("res://weld_heat_game.gd")
const WIRE_DIAMETER_MM:float=.035*25.4
const WIRE_ENTRY_MM:float=1.4
const WIRE_GUIDE_Y_MM:float=10.0
const WIRE_SLOPE:float=10.0/13.6
const WIRE_COS:float=13.6/sqrt(13.6*13.6+10.0*10.0)
# Fixed initial mechanical alignment of actual end rim, not a moving target.
const WIRE_GUIDE_X_MM:float=WIRE_ENTRY_MM+(WIRE_GUIDE_Y_MM-WIRE_DIAMETER_MM*.5*WIRE_COS)*WIRE_COS/Fine.WIRE_SIN-WIRE_DIAMETER_MM*.5*Fine.WIRE_SIN-.35
const WIRE_NOMINAL_LENGTH:float=(WIRE_GUIDE_Y_MM-WIRE_DIAMETER_MM*.5*WIRE_COS)/Fine.WIRE_SIN
# Electrode-to-plate mechanical zero is independent of the AVC target.
const ARC_NOMINAL_GAP:float=2.0
# Ebrahimi et al., J Phys D 54 (2021) 275303, equation 26.
# doi:10.1088/1361-6463/abf808. Argon GTAW correlation, not machine calibration.
const ARC_ELECTRODE_FALL:float=8.0
const ARC_VOLTS_PER_AMP:float=.013
const ARC_VOLTS_PER_MM:float=.75
static func arc_voltage_at(amps:float,gap_mm:float)->float:
 return ARC_ELECTRODE_FALL+ARC_VOLTS_PER_AMP*amps+ARC_VOLTS_PER_MM*gap_mm
static func arc_length_at(amps:float,volts:float)->float:
 return (volts-ARC_ELECTRODE_FALL-ARC_VOLTS_PER_AMP*amps)/ARC_VOLTS_PER_MM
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
var backing_heat:PackedFloat32Array
var backing_scale:PackedFloat32Array
var heat_lost:float=0.0
var backing_exchange:float=0.0
var temp:PackedFloat32Array
var liquid:PackedFloat32Array
var peak:PackedFloat32Array
var freeze_rate:PackedFloat32Array
var freeze_time:PackedFloat32Array
var freeze_revision:int=0
var render_pixels:PackedFloat32Array
var render_dirty:Rect2i=Rect2i()
var surface=Fine.new()
# Periodic ring of unique cells; duplicate endpoint is render-only.
var pipe_cells:int=0
var pipe_wall_mm:float=3.175
var pipe_length_mm:float=101.6
var pipe_bevel_deg:float=37.5
var pipe_land_mm:float=.762
var pipe_hot:PackedByteArray
var pipe_active_columns:int=0
func pipe_mode()->bool:return pipe_cells>0
func circumference()->float:return float(pipe_cells)*DX
func pipe_radius()->float:return circumference()/TAU
func pipe_rpm()->float:return travel*60.0/maxf(circumference(),.001)
func start_coordinate()->float:return 0.0 if pipe_mode() else START
# Machine height limits are relative to the available prepared surface,
# not an arbitrary flat-plate datum. No live snapping of the height motor.
func min_torch_offset()->float:
 return -3.0-surface.groove_depth if pipe_mode() else -3.0
func clamp_torch_offset(value:float)->float:
 return clampf(value,min_torch_offset(),8.0)
func approach_pipe_arc():
 if not pipe_mode() or not avc_enabled or heat_on:return
 var desired:float=clampf(arc_length_at(current,voltage_setpoint),.30,8.0)
 avc_offset=clamp_torch_offset(surface.sample(torch_x,torch_z)+desired-ARC_NOMINAL_GAP)
 avc_velocity=0.0
 arc_gap=ARC_NOMINAL_GAP+avc_offset-surface.sample(torch_x,torch_z)
 avc_feedback=arc_voltage_at(current,arc_gap)
 # A cold setup move changes geometry, not the commanded wire motor.
 advance_wire(0.0)
func configure_pipe(enabled:bool,diameter_in:float=2.0,wall_in:float=.125,length_in:float=4.0,bevel_deg:float=37.5,land_in:float=.030):
 pipe_cells=clampi(roundi(diameter_in*25.4*PI/DX),80,NX-1) if enabled else 0
 pipe_wall_mm=clampf(wall_in*25.4,1.0,maxf(1.0,pipe_radius()*.45)) if enabled else 3.175
 pipe_length_mm=clampf(length_in*25.4,WIDTH+4.0,152.4)
 pipe_bevel_deg=clampf(bevel_deg,0.0,55.0)
 pipe_land_mm=clampf(land_in*25.4,.254,pipe_wall_mm)
 surface.period_x=pipe_cells*Fine.REFINE
 surface.pipe_wall_mm=pipe_wall_mm
 surface.groove_depth=pipe_wall_mm-pipe_land_mm if enabled and pipe_bevel_deg>0.0 else 0.0
 surface.groove_tan=tan(deg_to_rad(maxf(pipe_bevel_deg,1.0)))
 reset();heat_on=false;stopped=true
 approach_pipe_arc()
func periodic_delta(x:float)->float:
 return fposmod(x+circumference()*.5,circumference())-circumference()*.5 if pipe_mode() else x
# Convert a physical tangent-plane offset to the material arc coordinate.
# Deep V roots have a smaller local radius than the nominal OD.
func material_coordinate(x:float,z:float)->float:
 if not pipe_mode():return x
 var dx:float=periodic_delta(x-torch_x)
 var r:float=pipe_radius()
 var s:float=torch_x+r*asin(clampf(dx/r,-.9999,.9999))
 # Fixed point inversion of x=(R+h(s,z))*sin((s-s0)/R).
 for k in range(2):
  var local_radius:float=maxf(.1,r+surface.sample(s,z))
  s=torch_x+r*asin(clampf(dx/local_radius,-.9999,.9999))
 return s
func work_height(x:float,z:float)->float:
 if not pipe_mode():return surface.sample(x,z)
 var dx:float=periodic_delta(x-torch_x)
 var r:float=pipe_radius()
 if absf(dx)>=r:return -r
 var s:float=material_coordinate(x,z)
 var outer:float=r+surface.sample(s,z)
 return sqrt(maxf(0.0,outer*outer-dx*dx))-r
var elapsed:float=0
var pass_started:float=0.0
var pass_origin:float=START
var pass_count:int=0
var cross_center:float=0.0
var pass_deposit_start:float=0.0
var torch_x:float=START
var current:float=160.0 # commanded peak or continuous current
var pulse_enabled:bool=false
var pulse_background:float=80.0
var pulse_hz:float=1.0
var pulse_duty:float=.50
# Exact integral of a rectangular peak-current gate, in seconds.
# Integrating the step prevents frequency aliasing in heat input.
func pulse_peak_time(t:float)->float:
 var cycles=maxf(0.0,t)*maxf(.01,pulse_hz)
 return (floor(cycles)*pulse_duty+minf(fract_cycle(cycles),pulse_duty))/maxf(.01,pulse_hz)
func fract_cycle(t:float)->float:return t-floor(t)
func pulse_fraction(dt:float)->float:
 if not pulse_enabled:return 1.0
 var t=maxf(0.0,pass_time())
 return clampf((pulse_peak_time(t)-pulse_peak_time(maxf(0.0,t-dt)))/maxf(dt,.000001),0.0,1.0)
func actual_current()->float:
 if not pulse_enabled:return current
 return current if fract_cycle(maxf(0.0,pass_time())*pulse_hz)<pulse_duty else minf(current,pulse_background)
func mean_current(dt:float)->float:
 return lerpf(minf(current,pulse_background),current,pulse_fraction(dt))
func rms_current(dt:float)->float:
 var bg=minf(current,pulse_background)
 return sqrt(lerpf(bg*bg,current*current,pulse_fraction(dt)))
# Exact mean I*V over the rectangular pulse at a locally fixed gap.
# E[I*V] = (U0+E*L) E[I] + UI E[I^2], not E[I]*E[V].
func arc_power(dt:float)->float:
 var bg=minf(current,pulse_background)
 var fraction=pulse_fraction(dt)
 return (ARC_ELECTRODE_FALL+ARC_VOLTS_PER_MM*arc_gap)*lerpf(bg,current,fraction)+ARC_VOLTS_PER_AMP*lerpf(bg*bg,current*current,fraction)
var voltage:float=12.0
var avc_feedback:float=12.0
var voltage_setpoint:float=12.0
var preheat_seconds:float=PREHEAT
var program_end:float=END
var avc_enabled:bool=true
var avc_offset:float=0.0
var avc_velocity:float=0.0
var avc_manual_override:bool=false
var operator_torch:Vector2=Vector2.ZERO
var operator_wire:Vector2=Vector2.ZERO
var arc_gap:float=ARC_NOMINAL_GAP
var torch_z:float=0.0
var weave_enabled:bool=false
var weave_phase:float=0.0
var weave_width:float=2.0
var weave_frequency:float=.65
var weave_speed:float=0.0 # mm/s; zero selects legacy frequency-derived traverse speed
var weave_left_hold:float=0.0
var weave_right_hold:float=0.0
var wire_length:float=WIRE_NOMINAL_LENGTH
var wire_commanded:float=0.0
var wire_blocked:float=0.0
var wire_net_fed:float=0.0
var wire_in_contact:bool=false
var wire_actual_feed:float=0.0
var wire_motor_mm:float=0.0
var wire_transfer_rate:float=0.0
# Finite straight filler stock; axial extension is independent of its holder.
const ROD_STOCK_MM:float=330.0 # available as straight-rod program setting
const DEFAULT_SUPPLY_MM:float=10000.0 # mechanized feeder reserve, finite
var filler_supply_mm:float=DEFAULT_SUPPLY_MM
const ROD_K:float=25.0 # nominal hot stainless thermal conductivity W/m/K
const ROD_HEAT_LENGTH_MM:float=1.0
# Fraction of projected plasma heat flux absorbed by a cold/hot wire tip.
# Provisional reduced-order heat-transfer closure, NOT measured absorptivity.
# The previous 1.3 multiplier overestimated interception at long gaps.
const ROD_ARC_ABSORPTION:float=.55
var rod_height:float=0.0
var rod_x:float=0.0
var rod_heat:float=0.0
var rod_temperature:float=AMBIENT
var rod_force:float=0.0
var rod_deflection:Vector2=Vector2.ZERO
var rod_tip_cached:Vector2=Vector2(WIRE_ENTRY_MM,0.0)
var rod_state:String="FREE"
var rod_attached:float=0.0
var rod_falling:float=0.0
var rod_drop_position:Vector3=Vector3.ZERO
var rod_drop_velocity:Vector3=Vector3.ZERO
var rod_spilled:float=0.0
var rod_drops:Array[Vector4]=[]
var rod_arc_power:float=0.0
var rod_drop_count:int=0
var efficiency:float=.68
# Experimental virtual source metric; independent of the stock guard.
var surface_distance_heating:bool=false
var coupled_thermal:bool=true # new game path; plate and legacy fixtures unchanged
# Ebrahimi et al. IJHMT 164 (2021) 120535, eq. 27; SI to mm.
# Pipe-only migration until the plate comparator is calibrated.
static func research_heat_sigma_mm(amps:float,gap_mm:float)->float:
 return 1000.0*(.161*pow(maxf(.00025,gap_mm*.001),.976)+2.23e-4*pow(maxf(1.0,amps),.395))
static func research_efficiency(amps:float)->float:
 return .8-.1*(clampf(amps,50.0,300.0)-50.0)/250.0
func effective_arc_efficiency()->float:
 return research_efficiency(actual_current()) if pipe_mode() else efficiency
var travel:float=3.0
var wire_feed:float=10.0
var wire_diameter:float=WIRE_DIAMETER_MM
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
 jog_target=jog_target+float(direction)*JOG_MM if pipe_mode() else clampf(jog_target+float(direction)*JOG_MM,START,END)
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
 surface.reset();freeze_revision+=1
 backing_heat.resize(N);backing_heat.fill(0.0)
 backing_scale.resize(NZ);backing_scale.fill(1.0)
 for z in range(NZ):
  var zz:float=(float(z)-float(NZ-1)*.5)*DX
  # Backing reservoir is a coarse thermal-memory proxy, not depth CFD.
  if pipe_mode():backing_scale[z]=clampf((pipe_wall_mm+surface.groove_at(zz))/2.2,.45,2.5)
 heat_lost=0.0;backing_exchange=0.0
 pipe_hot.resize(NX);pipe_hot.fill(0);pipe_active_columns=0
 render_pixels.resize(N*4);render_pixels.fill(0.0);render_dirty=Rect2i(0,0,NX,NZ)
 for a in ["enthalpy","temp","liquid","peak","freeze_rate","freeze_time"]:
  var arr=PackedFloat32Array();arr.resize(N)
  arr.fill(AMBIENT if a in ["temp","peak"] else 0.0)
  set(a,arr)
 operator_torch=Vector2.ZERO;operator_wire=Vector2.ZERO;avc_manual_override=false
 avc_offset=0.0;avc_velocity=0.0;arc_gap=ARC_NOMINAL_GAP;voltage=arc_voltage_at(current,arc_gap);avc_feedback=voltage;torch_z=0.0;weave_phase=0.0
 wire_length=WIRE_NOMINAL_LENGTH;wire_commanded=0.0;wire_blocked=0.0;wire_net_fed=0.0;wire_in_contact=false;wire_actual_feed=0.0;wire_motor_mm=0.0;wire_transfer_rate=0.0
 rod_heat=0.0;rod_temperature=AMBIENT;rod_force=0.0;rod_deflection=Vector2.ZERO;rod_tip_cached=rod_free_tip();rod_state="FREE"
 rod_attached=0.0;rod_falling=0.0;rod_spilled=0.0;rod_drops.clear();rod_drop_count=0;rod_arc_power=0.0
 rod_drop_position=Vector3.ZERO;rod_drop_velocity=Vector3.ZERO
 pass_started=0.0;pass_origin=start_coordinate();pass_count=0;cross_center=0.0;pass_deposit_start=0.0
 elapsed=0;torch_x=start_coordinate();heat_on=true;stopped=false;deposited=0;energy_in=0;wire_energy=0;rejected=0;max_temp=AMBIENT;pool_cells=0;pool_width=0;active_lo=NX;active_hi=0;travel_hold=false;jog_target=start_coordinate();jog_pending=false
# Operator X is transverse/cross-slide (world Z); Y is vertical.
# The independent wire stick moves the nozzle relative to the torch.
# Stick magnitude is a rate command in mm/s, not a new absolute target.
func set_operator_axes(torch_input:Vector2,wire_input:Vector2):
 operator_torch=torch_input.limit_length(1.0)
 operator_wire=wire_input.limit_length(1.0)
 avc_manual_override=absf(operator_torch.y)>.001
 if avc_manual_override:avc_velocity=0.0
func apply_operator_axes(dt:float)->bool:
 if operator_torch==Vector2.ZERO and operator_wire==Vector2.ZERO:return false
 var old_cross=cross_center
 cross_center=clampf(cross_center+operator_torch.x*2.0*dt,-8.0,8.0)
 torch_z+=cross_center-old_cross
 avc_offset=clamp_torch_offset(avc_offset+operator_torch.y*1.25*dt)
 rod_x=clampf(rod_x+operator_wire.x*1.5*dt,-5.0,5.0)
 rod_height=clampf(rod_height+operator_wire.y*1.5*dt,-3.0,5.0)
 if not heat_on:
  advance_wire(0.0);update_avc(0.0)
 return true
func pass_time()->float:return elapsed-pass_started
func position_pass(x:float,z:float)->bool:
 if heat_on:return false
 torch_x=x if pipe_mode() else clampf(x,START,END);cross_center=clampf(z,-8.0,8.0);torch_z=cross_center
 jog_target=torch_x;jog_pending=false;travel_hold=true
 advance_wire(0.0);update_avc(0.0)
 return true
func begin_pass(length_mm:float)->bool:
 if heat_on or (not pipe_mode() and torch_x>=END-.5):return false
 pass_origin=torch_x;pass_started=elapsed;pass_deposit_start=deposited
 program_end=torch_x+maxf(.5,length_mm) if pipe_mode() else minf(END,torch_x+maxf(.5,length_mm))
 cross_center=clampf(cross_center,-8.0,8.0);torch_z=cross_center;weave_phase=0.0
 # Simulate the cold setup approach before igniting a deep groove.
 # AVC-off starts keep the operator's actual manual torch position.
 if pipe_mode() and avc_enabled:approach_pipe_arc()
 pass_count+=1;stopped=false;heat_on=true
 arc_gap=ARC_NOMINAL_GAP+avc_offset-surface.sample(torch_x,torch_z)
 voltage=arc_voltage_at(actual_current(),arc_gap);avc_feedback=arc_voltage_at(current,arc_gap)
 resume_travel()
 return true
func index(x:int,z:int)->int:return z*NX+(posmod(x,pipe_cells) if pipe_mode() else x)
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
 # A pulse-aware AVC uses peak-equivalent voltage, not raw background
 # voltage. This avoids driving the height motor at the pulse frequency.
 var peak_equivalent=arc_voltage_at(current,arc_gap)
 avc_feedback=lerpf(avc_feedback,peak_equivalent,1.0-exp(-dt/AVC_FILTER_S))
 var error=voltage_setpoint-avc_feedback
 var command=clampf(error*3.0,-AVC_MAX_RATE,AVC_MAX_RATE) if avc_enabled and not avc_manual_override and absf(error)>AVC_DEADBAND_V else 0.0
 if avc_manual_override:avc_velocity=0.0
 avc_velocity=move_toward(avc_velocity,command,AVC_ACCEL*dt)
 avc_offset=clamp_torch_offset(avc_offset+avc_velocity*dt)
 arc_gap=ARC_NOMINAL_GAP+avc_offset-surface.sample(torch_x,torch_z)
 voltage=arc_voltage_at(actual_current(),arc_gap)
 if arc_gap<.25:
  heat_on=false;stopped=true;avc_velocity=0.0;voltage=0.0
func wire_tip_mm()->Vector2:
 # Actual tip after the finite rod has advanced, melted or deflected.
 return rod_tip_cached
func rod_nozzle_mm()->Vector2:
 return Vector2(WIRE_GUIDE_X_MM+rod_x,WIRE_GUIDE_Y_MM+rod_height)
func rod_axis_mm()->Vector2:
 return Vector2(-WIRE_COS,-Fine.WIRE_SIN)
func rod_tip_at(length_mm:float)->Vector2:
 return rod_nozzle_mm()+rod_axis_mm()*length_mm
func rod_free_tip()->Vector2:
 return rod_tip_at(wire_length)
func rod_rim_height()->float:
 return wire_diameter*.5*WIRE_COS
func rod_contact_x()->float:
 # Lower rim of the oblique end face, not a target toward the arc.
 return rod_tip_cached.x+wire_diameter*.5*Fine.WIRE_SIN
func rod_axis_clearance(length_mm:float)->float:
 var tip=rod_tip_at(length_mm)
 var rim_x=tip.x+wire_diameter*.5*Fine.WIRE_SIN
 if not pipe_mode():return tip.y+avc_offset-rod_rim_height()-work_height(torch_x+rim_x,torch_z)
 return rod_face_contact(tip).x
func rod_remaining_mm()->float:
 return maxf(0.0,filler_supply_mm-(deposited+rod_attached+rod_falling+rod_spilled)/wire_area())
func rod_supply_available()->float:
 return maxf(0.0,rod_remaining_mm()-wire_length)
func rod_radius_mm(volume_mm3:float)->float:
 return pow(maxf(0.0,volume_mm3)*3.0/(4.0*PI),1.0/3.0)
# Contact samples on the actual oblique circular wire end. In a
# sidewall pass the uphill transverse rim can touch before the lower
# centerline rim. Return clearance and contact offsets (x,z) in mm.
func rod_face_contact(tip:Vector2)->Vector3:
 var radius:float=wire_diameter*.5
 var best=Vector3(tip.y+avc_offset-work_height(torch_x+tip.x,torch_z),tip.x,torch_z)
 for j in range(8):
  var angle:float=TAU*float(j)/8.0
  var along:float=radius*cos(angle)
  var rx:float=tip.x+along*Fine.WIRE_SIN
  var rz:float=torch_z+radius*sin(angle)
  var ry:float=tip.y+avc_offset-along*WIRE_COS
  var gap:float=ry-work_height(torch_x+rx,rz)
  if gap<best.x:best=Vector3(gap,rx,rz)
 return best
func rod_clearance()->float:
 if pipe_mode():return rod_face_contact(rod_tip_cached).x
 return rod_tip_cached.y+avc_offset-rod_rim_height()-work_height(torch_x+rod_contact_x(),torch_z)
func rod_phase_at(x_mm:float,z_mm:float)->float:
 var u=fposmod(material_coordinate(x_mm,z_mm)/DX,float(pipe_cells)) if pipe_mode() else clampf(x_mm/DX,0.0,float(NX-1))
 var v=clampf(z_mm/DX+float(NZ-1)*.5,0.0,float(NZ-1))
 var x=floori(u);var z=floori(v)
 var x1=x+1 if pipe_mode() else mini(x+1,NX-1);var z1=mini(z+1,NZ-1)
 return lerpf(lerpf(liquid[index(x,z)],liquid[index(x1,z)],u-x),lerpf(liquid[index(x,z1)],liquid[index(x1,z1)],u-x),v-z)
func rod_wet_fraction()->float:
 # Sample finite projected end face, not a single thermal cell.
 var radius=wire_diameter*.5
 var center=rod_tip_cached
 var total:float=0.0
 for j in range(-1,2):
  for k in range(-1,2):
   var x=center.x+float(j)*radius*Fine.WIRE_SIN*.70710678
   var z=torch_z+float(k)*radius*.70710678
   total+=rod_phase_at(torch_x+x,z)
 return total/9.0
func rod_sensible_capacity()->float:
 return wire_area()*ROD_HEAT_LENGTH_MM*1e-9*WIRE_RHO*WIRE_CP
func update_rod_temperature():
 rod_temperature=clampf(AMBIENT+rod_heat/maxf(rod_sensible_capacity(),1e-8),AMBIENT,TL)
func rod_arc_heating()->float:
 if not heat_on or not filler:return 0.0
 var tip=rod_free_tip()
 var clearance=rod_axis_clearance(wire_length)
 # Liquid contact is heated by the pool; a dry stub can still intercept
 # the arc. Do not make proximity to steel an artificial thermal switch.
 if clearance<=.12 and rod_wet_fraction()>Fine.LIQ:return 0.0
 # Finite projected wire area intercepts a fraction of the arc flux.
 # A tip outside the hot column, below the surface or above the
 # electrode does not receive the full column power. Preserve the
 # independent mechanical nozzle and all wire/energy accounting.
 var radius_mm:float=2.0
 var radial:float=tip.x/radius_mm
 var axial:float=(clearance-arc_gap*.5)/maxf(arc_gap*.65,.5)
 var cross_section:float=clampf(wire_area()/(PI*radius_mm*radius_mm),0.0,1.0)
 var exposure:float=smoothstep(-.10,.12,clearance) if clearance>.12 else .65
 var interception:float=cross_section*ROD_ARC_ABSORPTION*exp(-.5*(radial*radial+axial*axial))*exposure
 return maxf(0.0,arc_power(DT)*effective_arc_efficiency()*interception)
func rod_detach_if_unstable():
 if rod_attached<=0.0 or rod_falling>0.0:return
 var r=rod_radius_mm(rod_attached)
 var gravity=rod_attached*1e-9*Fine.RHO*Fine.G
 # Neck contracts as the pendant drop grows. Capillary retention versus
 # weight and estimated plasma drag; neck law remains a model closure.
 var neck=wire_diameter*.5/(1.0+pow(r/maxf(wire_diameter*.5,.01),3.0))
 var capillary=TAU*neck*.001*Fine.GAMMA_L
 var drag=.20*surface.arc_peak_pa*PI*r*r*1e-6
 if gravity+drag<capillary:return
 rod_falling=rod_attached;rod_attached=0.0
 rod_drop_position=Vector3(torch_x+rod_tip_cached.x,rod_tip_cached.y+avc_offset-r*.55,torch_z)
 rod_drop_velocity=Vector3(0.0,-10.0,0.0)
 rod_drop_count+=1
func advance_rod_drop()->Vector4:
 # Return impact x,z and mass only when the falling drop reaches the plate.
 if rod_falling<=0.0:return Vector4.ZERO
 var r=rod_radius_mm(rod_falling)
 rod_drop_velocity.y-=Fine.G*1000.0*DT
 rod_drop_position+=rod_drop_velocity*DT
 if pipe_mode() and heat_on and not travel_hold and pass_time()>preheat_seconds:rod_drop_position.x+=travel*DT
 var work=work_height(rod_drop_position.x,rod_drop_position.z)
 if rod_drop_position.y-r>work:return Vector4.ZERO
 var hit=Vector4(rod_drop_position.x,work,rod_drop_position.z,rod_falling)
 rod_falling=0.0
 return hit
func store_rod_spatter(hit:Vector4,volume_mm3:float):
 if volume_mm3<=1e-7:return
 rod_spilled+=volume_mm3
 rod_drops.append(Vector4(hit.x,hit.y,hit.z,volume_mm3))
# First collision along the swept nozzle axis, bounded by actual extension.
func rod_contact_limit(extension:float)->float:
 if extension<=0.0:return 0.0
 var stride=Fine.DX*.75
 var previous:float=0.0
 var n=maxi(1,ceili(extension/stride))
 for k in range(1,n+1):
  var length_mm=minf(extension,float(k)*stride)
  if rod_axis_clearance(length_mm)<=0.0:
   var lo=previous
   var hi=length_mm
   for it in range(8):
    var mid=(lo+hi)*.5
    if rod_axis_clearance(mid)<=0.0:hi=mid
    else:lo=mid
   return lo
  previous=length_mm
 return extension
func wire_area()->float:
 return PI*wire_diameter*wire_diameter*.25
func wire_specific_energy()->float:
 return 1e-9*WIRE_RHO*(WIRE_CP*(TL-AMBIENT)+WIRE_FUSION)
# Arc-off manual motor jog is an actual axial move, not nozzle translation.
func jog_filler(mm:float)->float:
 if heat_on or not filler:return 0.0
 var before=wire_length
 if mm>=0.0:
  advance_wire(mm*wire_area())
 else:
  wire_length=maxf(0.0,wire_length+mm)
  rod_tip_cached=rod_free_tip()
  wire_in_contact=rod_clearance()<=.015
  rod_force=0.0;rod_state="STUB" if wire_in_contact else "FREE"
 var delta=wire_length-before
 wire_motor_mm+=delta
 wire_net_fed+=delta*wire_area()
 wire_commanded+=maxf(0.0,mm)*wire_area()
 wire_blocked+=maxf(0.0,mm)*wire_area()-delta*wire_area()
 return delta
func advance_wire(commanded:float)->float:
 # Nozzle position and axis define the tip. A collision stalls feed or
 # pushes stock back through the compliant guide, never pivots the rod.
 var supply_before=rod_supply_available()
 var candidate=minf(rod_remaining_mm(),wire_length+commanded/wire_area())
 var collision_length=rod_contact_limit(candidate)
 var blocked_length=maxf(0.0,candidate-collision_length)
 wire_length=collision_length
 rod_tip_cached=rod_free_tip()
 rod_deflection=rod_axis_mm()*(-blocked_length)
 wire_in_contact=rod_clearance()<=.015
 if commanded>0.0 and supply_before<.0001 and blocked_length<.0001:
  rod_force=0.0;rod_state="STOCK EMPTY"
  return 0.0
 var wet=wire_in_contact and rod_wet_fraction()>Fine.LIQ
 rod_force=blocked_length*1.5 if wire_in_contact and not wet else minf(blocked_length*.35,TAU*wire_diameter*.0005*Fine.GAMMA_L)
 if not wire_in_contact:
  rod_force=0.0
  rod_state="DRIP" if rod_attached>0.0 else "FREE"
  return 0.0
 rod_state="TRANSFER" if wet else "STUB"
 if not wet:return 0.0
 return minf(commanded,blocked_length*wire_area())
# Piecewise linear oscillator; both graph and motion use these functions.
# Dwell is time at the physical end of each traverse, not an extra pause in travel.
static func oscillation_period(width:float,speed:float,left_hold:float,right_hold:float)->float:
 return maxf(.001,2.0*width/maxf(speed,.01)+left_hold+right_hold)
static func oscillation_position(seconds:float,width:float,speed:float,left_hold:float,right_hold:float)->float:
 if width<=.0001:return 0.0
 var traverse=width/maxf(speed,.01)
 var t=fposmod(seconds+left_hold+traverse*.5,oscillation_period(width,speed,left_hold,right_hold))
 if t<left_hold:return -width*.5
 t-=left_hold
 if t<traverse:return -width*.5+width*t/traverse
 t-=traverse
 if t<right_hold:return width*.5
 t-=right_hold
 return width*.5-width*t/traverse
# Allocate the actual contact-energy debit only from the local melt
# enthalpy budget used to authorize filler. Weight the capacities by
# the contact footprint, saturate each cell and redistribute remainder.
# Returns removed J; never spends below-solidus energy from a melt cell.
func debit_contact_energy(nodes:Array[int],fractions:Array[float],required:float)->float:
 var capacity=PackedFloat64Array()
 var weights=PackedFloat64Array()
 capacity.resize(nodes.size());weights.resize(nodes.size())
 var sum_capacity:float=0.0
 for k in range(nodes.size()):
  capacity[k]=maxf(0.0,enthalpy[nodes[k]]-HS)*DX*DX
  sum_capacity+=capacity[k]
  weights[k]=capacity[k]*maxf(fractions[k],.000001)
 var remaining:float=minf(required,sum_capacity)
 var removed_total:float=0.0
 # Bounded weighted allocation: each pass either finishes or exhausts
 # at least one cell, so at most nodes.size()+1 iterations are needed.
 for sweep in range(nodes.size()+1):
  if remaining<.000000001:break
  var total_weight:float=0.0
  for k in range(nodes.size()):
   if capacity[k]>.000000001:total_weight+=weights[k]
  if total_weight<=0.0:break
  var budget:float=remaining
  for k in range(nodes.size()):
   if capacity[k]<=.000000001:continue
   var take:float=minf(capacity[k],budget*weights[k]/total_weight)
   if take<=0.0:continue
   var wi:int=nodes[k]
   var prior:float=enthalpy[wi]
   enthalpy[wi]=maxf(HS,prior-take/(DX*DX))
   var actual:float=maxf(0.0,(prior-enthalpy[wi])*DX*DX)
   capacity[k]=maxf(0.0,capacity[k]-actual)
   remaining-=actual;removed_total+=actual
   temp[wi]=kelvin(enthalpy[wi]);liquid[wi]=phase(enthalpy[wi])
 return removed_total
func thermal_cross_distances()->PackedFloat64Array:
 # Use the evolving virtual cross-section instead of the flat projected
 # grid. This is a geodesic-distance approximation, not an arc solution.
 var path=PackedFloat64Array();path.resize(NZ)
 var prior:float=surface.sample(torch_x,-float(NZ-1)*.5*DX)
 for z in range(1,NZ):
  var zz:float=(float(z)-float(NZ-1)*.5)*DX
  var h:float=surface.sample(torch_x,zz)
  path[z]=path[z-1]+sqrt(DX*DX+(h-prior)*(h-prior))
  prior=h
 var center:float=clampf(torch_z/DX+float(NZ-1)*.5,0.0,float(NZ-1))
 var i:int=floori(center)
 var origin:float=lerpf(path[i],path[mini(i+1,NZ-1)],center-i)
 for z in range(NZ):path[z]-=origin
 return path
func thermal_profile()->PackedFloat32Array:
 var out=PackedFloat32Array()
 var ix:int=posmod(roundi(torch_x/DX),pipe_cells) if pipe_mode() else clampi(roundi(torch_x/DX),0,NX-1)
 for z in range(NZ):out.append(temp[index(ix,z)])
 return out
func advance():
 elapsed+=DT
 if stopped:heat_on=false
 apply_operator_axes(DT)
 if jog_pending:
  torch_x=move_toward(torch_x,jog_target,JOG_RATE*DT)
  if absf(torch_x-jog_target)<.00001:jog_pending=false
 elif heat_on and not travel_hold and pass_time()>preheat_seconds:
  torch_x=minf(program_end,torch_x+travel*DT)
  if torch_x>=program_end:heat_on=false
 if weave_enabled and heat_on and pass_time()>preheat_seconds and not travel_hold:
  if weave_speed<=0.0 and weave_left_hold<=0.0 and weave_right_hold<=0.0:
   weave_phase=fposmod(weave_phase+TAU*weave_frequency*DT,TAU)
   torch_z=cross_center+sin(weave_phase)*weave_width*.5
  else:
   var sweep=weave_speed if weave_speed>0.0 else maxf(.01,2.0*weave_width*weave_frequency)
   weave_phase=fposmod(weave_phase+DT,oscillation_period(weave_width,sweep,weave_left_hold,weave_right_hold))
   torch_z=cross_center+oscillation_position(weave_phase,weave_width,sweep,weave_left_hold,weave_right_hold)
 elif not weave_enabled:
  torch_z=move_toward(torch_z,cross_center,DT*3.0)
 update_avc(DT)
 var cx=int(fposmod(torch_x,circumference())/DX) if pipe_mode() else int(torch_x/DX)
 var target_lo=maxi(1,cx-13)
 var target_hi=mini(NX-2,cx+13)
 # Expand around either direction of travel, retain the entire warm wake.
 # Prune only nearly ambient columns, without resetting any saved state.
 active_lo=mini(active_lo,target_lo);active_hi=maxi(active_hi,target_hi)
 while active_lo<target_lo and column_cold(active_lo):active_lo+=1
 while active_hi>target_hi and column_cold(active_hi):active_hi-=1
 var lo=0 if pipe_mode() else active_lo
 var hi=pipe_cells-1 if pipe_mode() else active_hi
 # Process the warm ring wake and its immediate conduction halo.
 # Dormant cells retain all enthalpy, phase and peak-temperature data.
 var columns=PackedInt32Array()
 var left_columns=PackedInt32Array()
 var right_columns=PackedInt32Array()
 if pipe_mode():
  for x in range(pipe_cells):
   var left=x-1 if x>0 else pipe_cells-1
   var right=x+1 if x+1<pipe_cells else 0
   if absf(periodic_delta(float(x)*DX-torch_x))<=11.05 or pipe_hot[x]>0 or pipe_hot[left]>0 or pipe_hot[right]>0:
    columns.append(x);left_columns.append(left);right_columns.append(right)
  pipe_hot.fill(0);pipe_active_columns=columns.size()
 else:
  for x in range(lo,hi+1):columns.append(x);left_columns.append(x-1);right_columns.append(x+1)
 var a=DIFF*CAP/(DX*DX)
 var coupled:bool=pipe_mode() and coupled_thermal
 surface.record_heat_flow=coupled
 var total_power=arc_power(DT)*effective_arc_efficiency() if heat_on else 0.0
 rod_arc_power=clampf(rod_arc_heating(),0.0,total_power)
 var power=total_power-rod_arc_power
 # Integrate the Gaussian over the finite grid to conserve input energy.
 var sigma:float=research_heat_sigma_mm(rms_current(DT),arc_gap) if pipe_mode() else 2.25
 var radius:float=maxf(8.0,3.6*sigma) if pipe_mode() else 8.0
 var xs=lo if pipe_mode() else maxi(lo,int(floor((torch_x-radius)/DX)))
 var xe=hi if pipe_mode() else mini(hi,int(ceil((torch_x+radius)/DX)))
 # Separable Gaussian: exactly the same normalized heat source, but
 # exponentials scale with row+column count instead of their product.
 var gx=PackedFloat64Array();gx.resize(NX)
 var gz=PackedFloat64Array();gz.resize(NZ)
 var norm=0.0
 if heat_on:
  var sum_x:float=0.0
  var sum_z:float=0.0
  var cross=PackedFloat64Array()
  if pipe_mode() and (surface_distance_heating or coupled_thermal):cross=thermal_cross_distances()
  for x in range(xs,xe+1):
   var px=periodic_delta(float(x)*DX-torch_x)
   if absf(px)>radius:continue
   gx[x]=exp(-px*px/(2.0*sigma*sigma));sum_x+=gx[x]
  for z in range(1,NZ-1):
   var pz=(float(z)-(NZ-1)*.5)*DX-torch_z
   if not cross.is_empty():
    # The pure geodesic experiment over-concentrated the virtual source.
    # Keep it as a comparator; the coupled path uses a bounded blend.
    pz=lerpf(pz,cross[z],.35) if coupled_thermal else cross[z]
   if absf(pz)>radius:continue
   gz[z]=exp(-pz*pz/(2.0*sigma*sigma));sum_z+=gz[z]
  norm=sum_x*sum_z
  energy_in+=total_power*DT
 var power_density=power/(norm*DX*DX) if norm>0.0 else 0.0
 # Explicit finite-difference heat conduction on the previous temperature field.
 for z in range(1,NZ-1):
  var row_power=power_density*gz[z]
  var row=z*NX
  for c in range(columns.size()):
   var x=columns[c]
   var i=row+x
   var t=temp[i]
   var il:int=row+left_columns[c];var ir:int=row+right_columns[c]
   var lap:float=temp[il]+temp[ir]+temp[i-NX]+temp[i+NX]-4.0*t
   var input:float=row_power*gx[x]
   if coupled:
    # Each shared face uses the same coefficient from either endpoint.
    # Fine-grid flow is last-step volume activity, not resolved advection.
    var v:float=DX*DX*2.2
    lap=(temp[il]-t)*Heat.edge_factor(t,temp[il],surface.mix_x[il],v)+(temp[ir]-t)*Heat.edge_factor(t,temp[ir],surface.mix_x[i],v)+(temp[i-NX]-t)*Heat.edge_factor(t,temp[i-NX],surface.mix_z[i-NX],v)+(temp[i+NX]-t)*Heat.edge_factor(t,temp[i+NX],surface.mix_z[i],v)
    var scale:float=backing_scale[z]
    var back_t:float=kelvin(backing_heat[i]/scale)
    var e:float=maxf(0.0,enthalpy[i]+DT*(a*lap+input))
    var q:float=Heat.exchange(e,backing_heat[i],t,back_t,CAP,scale,DT)
    e-=q;backing_heat[i]+=q;backing_exchange+=q*DX*DX
    var loss:float=minf(e,DT*Heat.cooling_rate(t,AMBIENT,CAP,LOSS))
    var back_loss:float=minf(backing_heat[i],DT*CAP*scale*.08*maxf(0.0,back_t-AMBIENT))
    backing_heat[i]-=back_loss;enthalpy[i]=e-loss
    heat_lost+=(loss+back_loss)*DX*DX
   else:
    enthalpy[i]=maxf(0.0,enthalpy[i]+DT*(a*lap+input-LOSS*CAP*(t-AMBIENT)))
 render_dirty=render_dirty.merge(Rect2i(lo,1,hi-lo+1,NZ-2)) if render_dirty.has_area() else Rect2i(lo,1,hi-lo+1,NZ-2)
 max_temp=AMBIENT;pool_cells=0
 var min_z=NZ
 var max_z=-1
 var fine_min_x=NX;var fine_max_x=-1;var fine_min_z=NZ;var fine_max_z=-1
 for z in range(1,NZ-1):
  for x in columns:
   var i=z*NX+x
   var old_t=temp[i]
   var old_phase=liquid[i]
   var t=kelvin(enthalpy[i]);temp[i]=t;peak[i]=maxf(peak[i],t)
   if pipe_mode() and (t>AMBIENT+.1 or (coupled and backing_heat[i]>.0001)):pipe_hot[x]=1
   liquid[i]=phase(enthalpy[i])
   if old_phase>=Fine.LIQ and liquid[i]<Fine.LIQ:
    freeze_rate[i]=maxf(0.0,(old_t-t)/DT)
    freeze_time[i]=elapsed
    freeze_revision+=1
   elif liquid[i]>.50:
    freeze_rate[i]=0.0
    if freeze_time[i]>0.0:
     freeze_time[i]=0.0;freeze_revision+=1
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
 var commanded=wire_area()*wire_feed*DT if heat_on and pass_time()>preheat_seconds and filler else 0.0
 var old_length=wire_length
 var old_other=rod_attached+rod_falling+rod_spilled
 var impact=advance_rod_drop()
 var offered=advance_wire(commanded) if filler else 0.0
 # Conduction up the solid rod and sensible heat of a finite hot tip.
 var cap=rod_sensible_capacity()
 var sensible=cap*(TL-AMBIENT)
 var conduction=ROD_K*wire_area()*1e-6*maxf(rod_temperature-AMBIENT,0.0)/.003
 rod_heat=maxf(0.0,rod_heat+rod_arc_power*DT-conduction*DT)
 if (not wire_in_contact or rod_state=="STUB") and filler and rod_heat>sensible:
  # Burnoff uses actual solid stock. Latent heat plus heating of new cold
  # material entering the tip control the regression of the solid end.
  var melt=minf((rod_heat-sensible)/wire_specific_energy(),minf(wire_length*wire_area(),rod_remaining_mm()*wire_area()))
  rod_heat-=melt*wire_specific_energy()
  wire_length-=melt/wire_area();rod_attached+=melt
  rod_tip_cached=rod_free_tip()
  wire_in_contact=rod_clearance()<=.015
  rod_state="STUB" if wire_in_contact else ("DRIP" if rod_attached>0.0 else "FREE")
 update_rod_temperature()
 if not wire_in_contact:rod_detach_if_unstable()
 # Use geometric end-face center for the finite transfer footprint.
 # Lower rim is for collision only; neither point follows the pool.
 var contact_z:float=torch_z
 var transfer_x:float=rod_tip_cached.x
 if pipe_mode():
  var contact:Vector3=rod_face_contact(rod_tip_cached)
  # The liquid bridge occupies the wire face, with its center shifted
  # toward the actual first-contact rim, not an arbitrary target.
  contact_z=lerpf(torch_z,contact.z,.5)
  transfer_x=material_coordinate(torch_x+lerpf(rod_tip_cached.x,contact.y,.5),contact_z)-torch_x
 # Estimate the energy available for melting wire from the same footprint
 # used by the thermal sink. A cold contact stalls instead of depositing.
 var nodes:Array[int]=[]
 var fractions:Array[float]=[]
 var total:float=0.0
 var available:float=0.0
 if offered>0.0 or (wire_in_contact and rod_attached>0.0):
  var wx=posmod(roundi((torch_x+transfer_x)/DX),pipe_cells) if pipe_mode() else clampi(roundi((torch_x+transfer_x)/DX),1,NX-2)
  var wz=clampi(roundi(float(NZ-1)*.5+contact_z/DX),1,NZ-2)
  for z in range(maxi(1,wz-2),mini(NZ-2,wz+2)+1):
   for x in range(wx-3 if pipe_mode() else maxi(1,wx-3),wx+4 if pipe_mode() else mini(NX-2,wx+3)+1):
    var wi=index(x,z)
    var px=periodic_delta(float(x)*DX-torch_x-transfer_x)*Fine.WIRE_SIN
    var pz=(float(z)-float(NZ-1)*.5)*DX-contact_z
    var r2=px*px+pz*pz
    if r2>=2.25 or liquid[wi]<Fine.LIQ:continue
    var k=1.0-r2/2.25
    var w=liquid[wi]*k*k
    nodes.append(wi);fractions.append(w);total+=w
    available+=maxf(0.0,enthalpy[wi]-HS)*DX*DX
 # Heat transfer from the work at actual liquid contact. A finite
 # preheated end reduces sensible demand; detached molten drops do not
 # need to be melted again. Preserve the energy and stock ledgers.
 var contact_heat=minf(available,150.0*DT)
 if offered>0.0 and rod_heat<sensible:
  var warm=minf(contact_heat,maxf(0.0,sensible-rod_heat))
  rod_heat+=warm;contact_heat-=warm
  # Include this energy in the sink below even before any rod melts.
 var pool_warm=maxf(0.0,minf(available,150.0*DT)-contact_heat)
 var contact_melt=minf(offered,(contact_heat+rod_heat)/wire_specific_energy())
 var attached_offer=rod_attached if wire_in_contact and total>0.0 else 0.0
 var impact_offer=0.0
 var source_x=torch_x+transfer_x
 var source_z=contact_z
 if impact.w>0.0:
  if rod_phase_at(impact.x,impact.z)>Fine.LIQ:
   impact_offer=impact.w
   source_x=material_coordinate(impact.x,impact.z);source_z=impact.z
   # Only one conservative source per step; defer contact transfer.
   contact_melt=0.0;attached_offer=0.0
  else:store_rod_spatter(impact,impact.w)
 var volume_in=contact_melt+attached_offer+impact_offer
 surface.advance(liquid,temp,bounds,torch_x,source_x,volume_in,heat_on,rms_current(DT),DT,wire_diameter*.5,torch_z,rod_force if wire_in_contact and impact_offer<=0.0 and rod_state=="TRANSFER" else 0.0,source_z)
 var retained=surface.last_retained
 deposited+=retained
 var retained_drop=minf(impact_offer,retained)
 if impact_offer>0.0:store_rod_spatter(impact,impact_offer-retained_drop)
 var retained_attached=minf(attached_offer,maxf(0.0,retained-retained_drop))
 rod_attached-=retained_attached
 var retained_solid=maxf(0.0,retained-retained_drop-retained_attached)
 var melt_energy=retained_solid*wire_specific_energy()
 var tip_used=minf(rod_heat,melt_energy)
 rod_heat-=tip_used
 var required=pool_warm+maxf(0.0,melt_energy-tip_used)
 wire_commanded+=commanded
 var stock_delta=(wire_length-old_length)*wire_area()
 var other_delta=rod_attached+rod_falling+rod_spilled-old_other
 var fed=stock_delta+retained+other_delta
 wire_net_fed+=fed
 wire_blocked+=commanded-fed
 wire_actual_feed=maxf(0.0,fed)/(wire_area()*DT)
 wire_motor_mm+=fed/wire_area()
 wire_transfer_rate=retained/DT
 rejected+=commanded-retained
 update_rod_temperature()
 if required>0.0 and total>0.0:
  wire_energy+=debit_contact_energy(nodes,fractions,required)
func volume()->float:return surface.volume()
func surface_range()->Vector2:return surface.surface_range()
func freeze_image()->Image:
 # Time in seconds, retained on cooling; no synthetic periodic ripple field.
 var im=Image.create_from_data(NX,NZ,false,Image.FORMAT_RF,freeze_time.to_byte_array())
 im.convert(Image.FORMAT_RH)
 return im
func image()->Image:
 # Half-float state eliminates visible 8-bit height quantization (~20 microns).
 # Normalize channels exactly as before; conversion is native engine code.
 # Persist the packed render state; only re-encode modified thermal columns.
 for z in range(render_dirty.position.y,render_dirty.end.y):
  for x in range(render_dirty.position.x,render_dirty.end.x):
   var i=z*NX+x
   render_pixels[i*4]=clampf(log(1.0+freeze_rate[i])/log(1001.0),0.0,1.0)
   render_pixels[i*4+1]=clampf((temp[i]-AMBIENT)/2500.0,0.0,1.0)
   render_pixels[i*4+2]=liquid[i]
   render_pixels[i*4+3]=clampf((peak[i]-AMBIENT)/2500.0,0.0,1.0)
 if pipe_mode():
  for z in range(NZ):
   for k in range(4):render_pixels[(z*NX+pipe_cells)*4+k]=render_pixels[z*NX*4+k]
 render_dirty=Rect2i()
 var result=Image.create_from_data(NX,NZ,false,Image.FORMAT_RGBAF,render_pixels.to_byte_array())
 result.convert(Image.FORMAT_RGBAH)
 return result
func validate_pipe()->bool:
 var p=get_script().new()
 var sigma120:float=research_heat_sigma_mm(120.0,1.92)
 var sigma160:float=research_heat_sigma_mm(160.0,2.56)
 if sigma120>=sigma160 or research_heat_sigma_mm(120.0,4.0)<=sigma120 or absf(research_efficiency(120.0)-.772)>.000001:return false
 print("WELD RESEARCH HEAT PASS sigma 120 A mm=",sigma120," sigma 160 A mm=",sigma160," eta 120=",research_efficiency(120.0))
 p.configure_pipe(true,2.0,.125,4.0,37.5,.030)
 if absf(p.surface.sample(0,0)+(.125-.030)*25.4)>.001 or absf(p.surface.sample(0,8.0))>.001 or absf(p.volume())>.001:return false
 if absf(p.surface.groove_at(p.surface.groove_depth*p.surface.groove_tan))>.001:return false
 print("WELD BEVEL PASS physical V preparation, root land and zero initial filler volume")
 if absf(p.circumference()-PI*50.8)>DX*.51 or p.index(-1,17)!=p.index(p.pipe_cells-1,17):return false
 p.heat_on=true;p.stopped=false;p.travel_hold=true;p.avc_enabled=false;p.filler=false
 p.current=160.0;p.avc_offset=-p.surface.groove_depth;p.voltage_setpoint=arc_voltage_at(160.0,2.0)
 for k in range(100):p.advance()
 if p.temp[p.index(1,17)]<1000.0 or absf(p.temp[p.index(1,17)]-p.temp[p.index(-1,17)])>1.0:return false
 if p.pipe_active_columns>=p.pipe_cells:return false
 print("WELD PIPE ACTIVE PASS ",p.pipe_active_columns," / ",p.pipe_cells," thermal columns")
 if absf(p.surface.sample(-.2,0)-p.surface.sample(p.circumference()-.2,0))>.00001:return false
 p.heat_on=false;p.stopped=true
 p.position_pass(p.circumference()-.5,0.0)
 p.preheat_seconds=0.0;p.set_speed_ipm(20.0)
 if not p.begin_pass(p.circumference()):return false
 if absf(p.program_end-p.pass_origin-p.circumference())>.0001:return false
 for k in range(10):p.advance()
 if p.torch_x<=p.circumference():return false
 # Direct periodic free-surface test with a donor on the last unique cell.
 # Neither the duplicate render endpoint nor a disconnected boundary may
 # acquire mass. Test both hydraulic and optical continuity.
 var ring=Fine.new()
 ring.period_x=p.pipe_cells*Fine.REFINE
 var left:int=ring.idx(ring.period_x-1,34);var right:int=ring.idx(0,34)
 ring.phase[left]=1.0;ring.phase[right]=1.0
 ring.thermal[left]=1723.0;ring.thermal[right]=1723.0
 ring.height[left]=.4
 var mass:float=ring.volume()
 if ring.x_right(left)!=right or ring.x_left(right)!=left:return false
 if ring.move_edge(left,right,0.0,.001)<=0.0 or ring.height[right]<=0.0:return false
 if absf(ring.volume()-mass)>.00001:return false
 var optical:Image=ring.optical_image(true)
 if optical.get_pixel(0,34)!=optical.get_pixel(ring.period_x,34):return false
 print("WELD PIPE SEAM PASS mass, momentum and optical endpoint")
 if not p.surface.validate_groove_contact() or not p.surface.validate_filled_optics():return false
 print("WELD PIPE PASS periodic conduction, wrapped contact sampling, unbounded travel and full revolution command; OD in=",2.0*p.pipe_radius()/25.4)
 return validate_deep_groove()
func validate_deep_groove()->bool:
 var g=get_script().new()
 g.configure_pipe(true,2.0,.250,4.0,37.5,.030)
 g.current=160.0;g.voltage_setpoint=12.0;g.set_speed_ipm(7.1);g.wire_feed=23.6*25.4/60.0
 g.preheat_seconds=1.3
 var target:float=arc_length_at(g.current,g.voltage_setpoint)
 var start_z:float=g.surface.sample(0,0)
 g.approach_pipe_arc()
 if g.avc_offset>=-3.0 or absf(g.arc_gap-target)>.0001:return false
 var offset:float=2.0
 var sc:float=g.material_coordinate(offset,0.0)
 if absf((g.pipe_radius()+g.surface.sample(sc,0.0))*sin(sc/g.pipe_radius())-offset)>.001:return false
 if absf(g.work_height(offset,0.0)-(sqrt(pow(g.pipe_radius()+start_z,2.0)-offset*offset)-g.pipe_radius()))>.001:return false
 print("WELD DEEP APPROACH PASS quarter-inch wall; root mm=",start_z," offset mm=",g.avc_offset," gap mm=",g.arc_gap)
 var section_x:float=24.0
 var before:Vector4=g.surface.section_metrics(section_x)
 var previous_mass:float=0.0
 var previous_area:float=0.0
 for pass_index in range(2):
  g.position_pass(18.0,0.0)
  if not g.begin_pass(12.0):return false
  var start_mass:float=g.deposited
  var start_feed:float=g.wire_commanded
  var steps:int=0
  while g.heat_on and steps<500:
   g.advance();steps+=1
  for k in range(90):g.advance()
  var metrics:Vector4=g.surface.section_metrics(section_x)
  var capture:float=(g.deposited-start_mass)/maxf(.00001,g.wire_commanded-start_feed)
  print("WELD DEEP PROFILE pass=",pass_index+1," capture=",capture," deposited mm3=",g.deposited," section=",metrics," samples mm=",g.surface.section_profile(section_x))
  if g.torch_x<29.99 or g.deposited<=previous_mass+.10 or absf(g.volume()-g.deposited)>.05 or not is_finite(metrics.x) or metrics.x<=previous_area:return false
  previous_mass=g.deposited;previous_area=metrics.x
 if before.y<=0.0:return false
 print("WELD DEEP MULTIPASS PASS physical two-pass quarter-inch groove, radial volume and measured cross sections")
 if not validate_side_beads(false):return false
 if not validate_side_beads(true):return false
 if not validate_side_beads(true,false):return false
 return validate_stock_120()
func validate_side_beads(seed_root:bool,geometry_aware:bool=true)->bool:
 # Same root and two offset passes, reverse the order in an independent
 # mirror fixture. Sequential L/R are not physically identical because
 # their thermal and deposited geometry histories differ.
 var profiles:Array[PackedFloat32Array]=[]
 var captures:Array[float]=[]
 for direction in [-1.0,1.0]:
  var g=get_script().new()
  g.configure_pipe(true,2.0,.250,4.0,37.5,.030)
  g.surface.geometry_aware_deposition=geometry_aware
  g.current=120.0;g.voltage_setpoint=11.0;g.set_speed_ipm(7.1)
  g.wire_feed=12.0*25.4/60.0;g.preheat_seconds=1.3
  for offset in [0.0,direction*1.35,-direction*1.35]:
   if seed_root and offset==0.0:
    g.current=160.0;g.voltage_setpoint=12.0;g.wire_feed=23.6*25.4/60.0
   else:
    g.current=120.0;g.voltage_setpoint=11.0;g.wire_feed=12.0*25.4/60.0
   g.position_pass(18.0,offset)
   if not g.begin_pass(12.0):return false
   var mass:float=g.deposited;var feed:float=g.wire_commanded
   var steps:int=0
   while g.heat_on and steps<500:
    g.advance();steps+=1
   for k in range(90):g.advance()
   var capture:float=(g.deposited-mass)/maxf(.00001,g.wire_commanded-feed)
   var section:Vector4=g.surface.section_metrics(24.0)
   print("WELD SIDE PROFILE geometry=",int(geometry_aware)," seeded=",int(seed_root)," order=",direction," offset mm=",offset," capture=",capture," section=",section," samples mm=",g.surface.section_profile(24.0))
   if g.torch_x<29.99 or not is_finite(section.x) or absf(g.volume()-g.deposited)>.05:return false
   captures.append(capture)
  profiles.append(g.surface.section_profile(24.0))
 var rms:float=0.0;var worst:float=0.0
 for k in range(profiles[0].size()):
  var d:float=profiles[0][k]-profiles[1][profiles[1].size()-1-k]
  rms+=d*d;worst=maxf(worst,absf(d))
 rms=sqrt(rms/profiles[0].size())
 print("WELD SIDE AUDIT geometry=",int(geometry_aware)," seeded=",int(seed_root)," mirrored RMS mm=",rms," max mm=",worst," captures=",captures)
 var minimum:float=1.0
 for capture in captures:minimum=minf(minimum,capture)
 print("WELD SIDE QUALITY ", "PASS" if minimum>=.65 and worst<=.15 else "FAIL", " geometry=",int(geometry_aware)," seeded=",int(seed_root)," minimum capture=",minimum," max mirrored mm=",worst)
 # Report-only shape metrics until the research solver is calibrated.
 # Require finite profiles and conserved volume; do not claim tie-in.
 if not is_finite(rms):return false
 print("WELD SIDE FIXTURE PASS mirrored histories; seeded=",int(seed_root))
 if seed_root and geometry_aware:print("WELD SEEDED LAYER PASS 160 A root and 120 A side stringers; numerical integrity only")
 if seed_root and not geometry_aware:print("WELD GEOMETRY COMPARATOR PASS identical fixture with legacy source; compare profiles separately")
 return true
func validate_stock_120()->bool:
 var fixture=get_script().new()
 fixture.configure_pipe(true,2.0,.250,4.0,37.5,.030)
 fixture.torch_z=0.0
 var cross:PackedFloat64Array=fixture.thermal_cross_distances()
 var center:int=floori(float(NZ-1)*.5)
 if absf(cross[center])>1e-8 or absf(cross[center+1]+cross[center-1])>1e-5 or cross[center+1]<=DX:return false
 # Manufactured flat filled surface must recover the flat-grid metric.
 for z in range(Fine.NZ):
  for x in range(fixture.surface.period_x):fixture.surface.height[fixture.surface.idx(x,z)]=0.0
 cross=fixture.thermal_cross_distances()
 for z in range(NZ):
  if absf(cross[z]-(z-center)*DX)>1e-5:return false
 print("WELD SURFACE HEAT PASS virtual path metric symmetry and flat-surface limit")
 # Exact virtual HMI defaults except 120 A. Both wall choices are tested.
 # Offsets and short section length are fixture choices, not user data.
 for wall in [.125,.250]:
  # Compare legacy, stock-only, and stock plus new virtual heat metric.
  for variant in [0,1,2,3]:
   var guarded:bool=variant>0
   var g=get_script().new()
   g.configure_pipe(true,2.0,wall,4.0,37.5,.030)
   g.surface.substrate_guard=guarded
   g.surface_distance_heating=variant==2
   g.coupled_thermal=variant==3
   g.current=120.0;g.voltage_setpoint=12.0;g.set_speed_ipm(7.1);g.wire_feed=23.6*25.4/60.0
   g.preheat_seconds=1.3
   for offset in [0.0,-1.35,1.35]:
    g.position_pass(18.0,offset)
    if not g.begin_pass(12.0):return false
    var before:float=g.deposited;var feed:float=g.wire_commanded
    var steps:int=0
    var sampled:bool=false
    while g.heat_on and steps<500:
     g.advance();steps+=1
     if not sampled and g.torch_x>=24.0:
      sampled=true
      print("WELD LIVE HEAT wall=",wall," variant=",variant," offset=",offset," kelvin=",g.thermal_profile())
    if not sampled:return false
    for k in range(90):g.advance()
    var section:Vector4=g.surface.section_metrics(24.0)
    var capture:float=(g.deposited-before)/maxf(.00001,g.wire_commanded-feed)
    var error:float=absf(g.surface.filler_volume()-g.deposited)
    print("WELD STOCK120 PROFILE wall=",wall," variant=",variant," guard=",int(guarded)," thermal=",int(g.surface_distance_heating)," coupled=",int(g.coupled_thermal)," offset=",offset," capture=",capture," erosion=",section.w," tracer_error=",error," section=",section," samples mm=",g.surface.section_profile(24.0))
    if g.torch_x<29.99 or not is_finite(section.x) or absf(g.volume()-g.deposited)>.05 or error>.0001:return false
 print("WELD STOCK120 PASS both wall fixtures and conservative filler inventory; shape comparison report-only")
 return validate_current_sweep()
func validate_current_sweep()->bool:
 # Short synthetic game sweep with identical geometry and program defaults.
 # Report observed trends, do not imply qualified physical settings.
 for amps in [60.0,90.0,120.0,150.0,180.0]:
  var g=get_script().new()
  g.configure_pipe(true,2.0,.250,4.0,37.5,.030)
  g.current=amps;g.voltage_setpoint=12.0;g.set_speed_ipm(7.1);g.wire_feed=23.6*25.4/60.0
  g.position_pass(18.0,0.0)
  if not g.begin_pass(8.0):return false
  var hot:float=293.0;var width:float=0.0;var steps:int=0
  while g.heat_on and steps<500:
   g.advance();steps+=1;hot=maxf(hot,g.max_temp);width=maxf(width,g.pool_width)
  for k in range(90):g.advance()
  var metric:Vector4=g.surface.section_metrics(22.0)
  var capture:float=g.deposited/maxf(.00001,g.wire_commanded)
  print("WELD CURRENT SWEEP amps=",amps," peak K=",hot," pool mm=",width," capture=",capture," erosion=",metric.w," cooling J=",g.heat_lost," backing J=",g.backing_exchange)
  if not is_finite(hot) or not is_finite(metric.x) or absf(g.volume()-g.deposited)>.05 or absf(g.surface.filler_volume()-g.deposited)>.0001:return false
 print("WELD CURRENT SWEEP PASS numerical integrity only")
 return true
func validate()->bool:
 if not Heat.validate():return false
 var t=get_script().new()
 # A narrow contact with a small central energy reserve must not go
 # below solidus just because neighboring cells have more stored heat.
 var fixture=get_script().new()
 var nodes:Array[int]=[fixture.index(10,17),fixture.index(11,17)]
 var fractions:Array[float]=[1.0,.1]
 fixture.enthalpy[nodes[0]]=HS+.01
 fixture.enthalpy[nodes[1]]=HS+2.0
 var debit:float=fixture.debit_contact_energy(nodes,fractions,.5)
 if absf(debit-.5)>.00001 or fixture.enthalpy[nodes[0]]<HS-.00001 or fixture.enthalpy[nodes[1]]<HS-.00001:return false
 print("WELD CONTACT ENERGY PASS conservative bounded heat debit; J=",debit)
 # Check enthalpy landmarks and stable explicit conduction coefficient.
 if absf(t.kelvin(0)-AMBIENT)>.01 or absf(t.kelvin(HS)-TS)>.01 or absf(t.kelvin(HL)-TL)>.01 or DIFF*DT/(DX*DX)>.25:return false
 for n in range(240):
  t.advance()
  if n%60==59:
   print("WELD FEED TRACE t=",t.elapsed," tip=",t.wire_tip_mm()," clear=",t.rod_clearance()," state=",t.rod_state," wet=",t.rod_wet_fraction()," temp=",t.rod_temperature," deposited=",t.deposited," attached=",t.rod_attached," spilled=",t.rod_spilled," cmd=",t.wire_commanded)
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
 var frozen_rates:int=0
 for rate in t.freeze_rate:
  if rate>0.0:frozen_rates+=1
 if frozen_rates==0:
  print("WELD SOLIDIFICATION FAIL no recorded cooling fronts");return false
 var front_image:Image=t.freeze_image()
 var timestamp_count:int=0
 for stamp in t.freeze_time:
  if stamp>0.0:timestamp_count+=1
 if timestamp_count==0 or front_image.get_format()!=Image.FORMAT_RH or front_image.get_width()!=NX:return false
 print("WELD SOLIDIFICATION PASS frozen surface remains; volume=",t.volume()," mm3; cooling front samples=",frozen_rates)
 print("WELD FREEZE HISTORY PASS timestamp cells=",timestamp_count," image=",front_image.get_size())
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
 if absf(steady.wire_net_fed-steady.deposited-stock-steady.rod_attached-steady.rod_falling-steady.rod_spilled)>.01 or absf(steady.wire_commanded-steady.wire_net_fed-steady.wire_blocked)>.01:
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
 if absf(servo.arc_gap-arc_length_at(servo.current,servo.voltage_setpoint))>.20:return false
 servo.avc_enabled=false;servo.avc_velocity=0.0
 var height_before:float=servo.avc_offset
 for n in range(60):servo.update_avc(DT)
 if absf(servo.avc_offset-height_before)>.0001:return false
 print("WELD AVC PASS filtered voltage, finite Z response, disable, gap=",servo.arc_gap)
 var pulse=get_script().new()
 if absf(pulse.arc_gap-2.0)>.0001:return false
 pulse.current=200.0;pulse.pulse_background=80.0;pulse.pulse_hz=7.0;pulse.pulse_duty=.35;pulse.pulse_enabled=true
 var integrated:float=0.0;var squared:float=0.0
 for k in range(60):
  pulse.elapsed=float(k+1)*DT
  integrated+=pulse.mean_current(DT)*DT
  squared+=pow(pulse.rms_current(DT),2.0)*DT
 if absf(integrated-122.0)>.001 or absf(squared-(.35*40000.0+.65*6400.0))>.02:return false
 pulse.pulse_enabled=false
 if pulse.mean_current(DT)!=200.0 or pulse.actual_current()!=200.0:return false
 print("WELD PULSE PASS integrated mean and RMS current, short nominal arc and continuous mode")
 if absf(arc_length_at(200.0,12.0)-1.8666666667)>.0001 or absf(arc_voltage_at(200.0,2.0)-12.1)>.0001:return false
 var tracked=get_script().new()
 tracked.current=200.0;tracked.pulse_background=80.0;tracked.pulse_hz=2.0;tracked.pulse_duty=.40;tracked.pulse_enabled=true
 tracked.voltage_setpoint=arc_voltage_at(200.0,ARC_NOMINAL_GAP);tracked.avc_feedback=tracked.voltage_setpoint
 var joules:float=0.0
 var v_lo:float=100.0;var v_hi:float=0.0
 for k in range(60):
  tracked.elapsed=float(k+1)*DT;tracked.update_avc(DT)
  joules+=tracked.arc_power(DT)*DT
  v_lo=minf(v_lo,tracked.voltage);v_hi=maxf(v_hi,tracked.voltage)
 if absf(tracked.avc_offset)>.00001 or absf(v_hi-v_lo-1.56)>.0001:return false
 var pulse_expected:float=.4*200.0*arc_voltage_at(200.0,2.0)+.6*80.0*arc_voltage_at(80.0,2.0)
 if absf(joules-pulse_expected)>.001:return false
 print("WELD ARC MODEL PASS published voltage-gap correlation, pulse compensated AVC, correlated I*V energy; gap=",tracked.arc_gap," voltage swing=",v_hi-v_lo," joules=",joules)
 var oscillation=get_script().new()
 oscillation.weave_enabled=true
 for n in range(160):oscillation.advance()
 if absf(oscillation.torch_z)<.15 or absf(oscillation.volume()-oscillation.deposited)>.02:return false
 print("WELD WEAVE PASS coupled thermal and filler motion; lateral=",oscillation.torch_z)
 # Cold work must stop/deflect the rod without creating liquid.
 var cold=get_script().new()
 cold.heat_on=false;cold.rod_height=-1.0
 var cold_length:float=cold.wire_length
 var cold_offer:float=cold.advance_wire(cold.wire_area()*.1)
 if cold_offer!=0.0 or cold.rod_force<=0.0 or cold.rod_state!="STUB" or cold.wire_length>=cold_length or cold.rod_deflection.length()<.01:return false
 if absf((cold.rod_tip_cached-cold.rod_nozzle_mm()).cross(cold.rod_axis_mm()))>.0001:return false
 print("WELD ROD STUB PASS force=",cold.rod_force," axial slip=",cold.rod_deflection)
 var axis_case=get_script().new()
 axis_case.rod_height=4.0
 axis_case.advance_wire(0.0)
 var tip_before:Vector2=axis_case.wire_tip_mm()
 var length_before:float=axis_case.wire_length
 axis_case.rod_x=1.25;axis_case.rod_height+=.75
 axis_case.advance_wire(0.0)
 var tip_delta:Vector2=axis_case.wire_tip_mm()-tip_before
 if tip_delta.distance_to(Vector2(1.25,.75))>.0001 or absf(axis_case.wire_length-length_before)>.0001 or axis_case.wire_in_contact:return false
 axis_case.advance_wire(axis_case.wire_area()*.2)
 if (axis_case.wire_tip_mm()-tip_before-tip_delta).distance_to(axis_case.rod_axis_mm()*.2)>.0001:return false
 if absf(axis_case.wire_diameter-.889)>.000001:return false
 print("WELD NOZZLE PASS exact .035 inch diameter, free translation=",tip_delta," fixed-axis feed and cold axial collision")
 var manual=get_script().new()
 manual.heat_on=false;manual.rod_height=4.0
 var origin:Vector2=manual.rod_free_tip()
 var movement:float=manual.jog_filler(.5)
 if absf(movement-.5)>.001 or (manual.rod_free_tip()-origin).distance_to(manual.rod_axis_mm()*.5)>.001:return false
 if absf(manual.jog_filler(-.5)+.5)>.001 or manual.rod_free_tip().distance_to(origin)>.001:return false
 print("WELD FEED JOG PASS independent axial advance and retract, arc off")
 var dry=get_script().new()
 dry.rod_height=-.1;dry.advance_wire(dry.wire_area()*.1)
 if dry.rod_state!="STUB" or dry.rod_arc_heating()<=0.0:return false
 var intercepted:float=dry.rod_arc_heating()
 var intercepted_bound:float=dry.arc_power(DT)*dry.efficiency*dry.wire_area()/(PI*4.0)*ROD_ARC_ABSORPTION
 if intercepted>intercepted_bound+.00001:return false
 print("WELD ROD INTERCEPTION PASS bounded arc power partition; watts=",intercepted," ceiling=",intercepted_bound)
 print("WELD DRY CONTACT PASS arc heat reaches stalled tip")
 # Independent pendant drop and ballistic test, with volume preserved.
 var drip=get_script().new()
 drip.rod_height=3.0
 drip.rod_tip_cached=drip.rod_free_tip()
 drip.rod_attached=12.0
 drip.rod_detach_if_unstable()
 if drip.rod_falling<=0.0 or drip.rod_attached!=0.0:return false
 var drop_impact=Vector4.ZERO
 for n in range(30):
  drop_impact=drip.advance_rod_drop()
  if drop_impact.w>0.0:break
 if absf(drop_impact.w-12.0)>.001:return false
 drip.store_rod_spatter(drop_impact,drop_impact.w)
 if absf(drip.rod_spilled-12.0)>.001:return false
 print("WELD ROD DROP PASS capillary release, gravity impact and retained spatter volume")
 # Actual arc-driven melting while the solid tip is suspended above work.
 var raised=get_script().new()
 raised.rod_height=3.0
 raised.rod_tip_cached=raised.rod_free_tip()
 var airborne_melt:float=0.0
 for n in range(72):
  raised.advance()
  if not raised.wire_in_contact:airborne_melt=maxf(airborne_melt,raised.rod_attached+raised.rod_falling+raised.rod_spilled)
 if airborne_melt<=.01:
  print("WELD ROD HEAT FAIL airborne volume=",airborne_melt," tip K=",raised.rod_temperature);return false
 print("WELD ROD HEAT PASS arc-driven airborne burnoff=",airborne_melt," mm3")
 # Full-length default program. Prior 330 mm reserve runs out before
 # this 120 mm weld; enforce continuing transfer in every segment.
 var long_run=get_script().new()
 long_run.set_speed_ipm(7.1);long_run.wire_feed=23.6*25.4/60.0
 long_run.program_end=START+120.0
 var mark:float=25.0
 var prior_dep:float=0.0
 var prior_command:float=0.0
 var min_capture:float=1.0
 var nsteps:int=0
 while long_run.heat_on and nsteps<4000:
  long_run.advance();nsteps+=1
  var distance:float=long_run.torch_x-START
  if distance>=mark or not long_run.heat_on:
   var dc:float=long_run.wire_commanded-prior_command
   var dd:float=long_run.deposited-prior_dep
   var capture_segment:float=dd/maxf(dc,.00001)
   min_capture=minf(min_capture,capture_segment)
   print("WELD LONG FEED distance=",distance," segment capture=",capture_segment," reserve=",long_run.rod_supply_available()," state=",long_run.rod_state," tip=",long_run.wire_tip_mm()," wet=",long_run.rod_wet_fraction()," gap=",long_run.arc_gap," clearance=",long_run.rod_clearance()," wire arc W=",long_run.rod_arc_power)
   prior_dep=long_run.deposited;prior_command=long_run.wire_commanded;mark+=25.0
 if long_run.torch_x<START+119.99 or min_capture<.65 or long_run.rod_remaining_mm()>=DEFAULT_SUPPLY_MM-ROD_STOCK_MM or absf(long_run.volume()-long_run.deposited)>.05:
  print("WELD LONG FEED FAIL capture=",min_capture," distance=",long_run.torch_x-START," remaining=",long_run.rod_remaining_mm());return false
 print("WELD LONG FEED PASS 120 mm, minimum segment capture=",min_capture," retained=",long_run.deposited)
 var empty=get_script().new()
 empty.filler_supply_mm=ROD_STOCK_MM
 empty.deposited=(ROD_STOCK_MM-empty.wire_length)*empty.wire_area()
 empty.rod_height=4.0
 var offered_empty:float=empty.advance_wire(empty.wire_area()*.2)
 if offered_empty!=0.0 or empty.rod_state!="STOCK EMPTY" or empty.rod_supply_available()>.001:return false
 print("WELD STOCK PASS finite stock exhaustion reported, no invented feed")
 var multi=get_script().new()
 multi.heat_on=false;multi.preheat_seconds=.4;multi.set_speed_ipm(10.0)
 if not multi.begin_pass(8.0):return false
 for k in range(220):multi.advance()
 var first_volume:float=multi.deposited
 var first_time:float=multi.elapsed
 var first_stock:float=multi.rod_remaining_mm()
 if multi.heat_on or first_volume<=0.0:return false
 if not multi.position_pass(START,2.5) or not multi.begin_pass(8.0):return false
 if multi.pass_count!=2 or multi.pass_time()!=0.0 or multi.deposited!=first_volume or multi.elapsed!=first_time:return false
 for k in range(12):multi.advance()
 if absf(multi.torch_x-START)>.001:return false
 for k in range(220):multi.advance()
 if multi.deposited<=first_volume or multi.rod_remaining_mm()>=first_stock or absf(multi.volume()-multi.deposited)>.05:return false
 print("WELD MULTIPASS PASS retained first pass ",first_volume," mm3; total ",multi.deposited," mm3; fresh preheat, offset, stock and mass preserved")
 var sticks=get_script().new()
 sticks.voltage_setpoint=arc_voltage_at(sticks.current,ARC_NOMINAL_GAP)
 sticks.heat_on=true;sticks.avc_enabled=true
 sticks.set_operator_axes(Vector2(.6,.8),Vector2(-.8,.6))
 if not sticks.apply_operator_axes(.5):return false
 if absf(sticks.cross_center-.6)>.001 or absf(sticks.avc_offset-.5)>.001:return false
 if absf(sticks.rod_x+.6)>.001 or absf(sticks.rod_height-.45)>.001:return false
 if not sticks.avc_manual_override or not sticks.avc_enabled:return false
 var held_height:float=sticks.avc_offset
 sticks.update_avc(.25)
 if absf(sticks.avc_offset-held_height)>.001:return false
 sticks.set_operator_axes(Vector2.ZERO,Vector2.ZERO)
 if sticks.avc_manual_override or sticks.apply_operator_axes(.5) or not sticks.avc_enabled:return false
 sticks.update_avc(.25)
 if sticks.avc_offset>=held_height:return false
 sticks.heat_on=false
 sticks.set_operator_axes(Vector2(1,0),Vector2(0,-1))
 if not sticks.apply_operator_axes(.25) or absf(sticks.cross_center-1.1)>.001:return false
 sticks.set_operator_axes(Vector2.ZERO,Vector2.ZERO)
 print("WELD OPERATOR AXES PASS independent proportional torch and wire motion, live AVC override and release, cold adjustment")
 print("WELD FINE SURFACE PASS ",Fine.NX,"x",Fine.NZ," spacing=",Fine.DX," mm; persistent frozen height")
 return true
