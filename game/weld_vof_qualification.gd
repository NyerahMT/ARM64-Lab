extends RefCounted
const Station=preload("res://weld_vof_station.gd")

# Qualification uses the actual worker model, not a manufactured bead.
# Thresholds are provisional numerical/continuity gates, not certified
# weld procedure or experimental material calibration.
static func run_case(label:String,groove:bool,amps:float,volts:float,travel_ipm:float,feed_ipm:float,distance:float,required:bool)->bool:
 var model=Station.new()
 model.reset(groove,groove)
 model.configure_operator({"avc":true,"gap_mm":2.0,"rod_x":-.9,"rod_y":0.0})
 var start_x:float=model.arc_x
 model.travel_end_mm=start_x+distance
 if model.travel_end_mm>(model.NX-3)*model.DX or absf(model.arc_gap_mm-2.0)>.001 or not model.enable_gpu():
  print("VOF QUALIFICATION ",label," FAIL initialization | ",model.gpu_error," | gap ",model.arc_gap_mm)
  model.close_gpu();return false
 var started:int=Time.get_ticks_usec()
 var speed:float=travel_ipm*25.4/60.0
 var seconds:float=.8+distance/speed
 var frames:int=ceili(seconds*60.0)+2
 var sim:float=0.0;var max_temp:float=20.0;var max_molten:int=0
 for i in range(frames):
  var before:float=model.dropped_time
  model.advance(1.0/60.0,amps,volts,feed_ipm,.889,false,speed,.8)
  sim+=1.0/60.0-(model.dropped_time-before)
  max_temp=maxf(max_temp,model.peak_temp);max_molten=maxi(max_molten,model.liquid_count)
  if not model.healthy or not model.arc_trip_reason.is_empty():break
  if i%120==119:
   print("VOF QUALIFICATION PROGRESS | ",label," | travel mm ",model.arc_x-start_x," / ",distance," | sim s ",sim," | retries ",model.rollback_count)
  if model.arc_x>=model.travel_end_mm-.0001:break
 var actual_distance:float=model.arc_x-start_x
 var capture:float=model.added_volume/maxf(model.feed_requested,1e-8)
 var gaps:int=int(model.column_data.get("gap_columns",-1))
 var unsupported:float=float(model.column_data.get("unsupported",-1.0))
 var positive:int=0;var samples:int=0;var max_jump:float=0.0
 if not groove:
  var heights:PackedFloat32Array=model.column_data.get("height",PackedFloat32Array())
  var z:int=floori(model.arc_z/model.DX)
  var previous:float=0.0
  for x in range(ceili((start_x+model.DX)/model.DX),floori((model.arc_x-3.0*model.DX)/model.DX)+1):
   var h:float=.5*(heights[x+model.NX*z]+heights[x+model.NX*(z-1)])-model.plate_top
   if samples>0:max_jump=maxf(max_jump,absf(h-previous))
   if h>.02:positive+=1
   previous=h;samples+=1
 if groove:
  # Export actual cell occupancy, historical melt and filler fractions
  # across the completed root, excluding the active puddle.
  for x in range(ceili((start_x+model.DX)/model.DX),floori((model.arc_x-model.DX)/model.DX)+1):
   var section:Array=[]
   for y in range(model.NY-1,-1,-1):
    var row:Array=[]
    for z in range(model.NZ):
     var i:int=model.idx(Vector3i(x,y,z))
     var b:int=i*32
     if model.vof_data.size()==model.N*32:
      row.append([snappedf(model.vof_data[b],.001),snappedf(model.vof_data[b+2],.001),snappedf(model.vof_data[b+3],.001)])
    section.append(row)
   print("VOF ROOT SECTION | x mm ",(float(x)+.5)*model.DX," | dx mm ",model.DX," | fill/filler/melt ",JSON.stringify(section))
 var mesh:Array=model.mesh_arrays()
 var wall_ms:float=(Time.get_ticks_usec()-started)*.001
 var okay:bool=model.healthy and model.arc_trip_reason.is_empty() and actual_distance>=distance-.01 and max_molten>0 and model.mass_error<.02 and model.energy_error<.10 and not mesh.is_empty() and capture>.50
 if groove:
  okay=okay and model.backing_melted_mm3>.05 and model.backing_volume_error<.02
 else:
  okay=okay and gaps==0 and unsupported<.0005 and samples>0 and float(positive)/float(maxi(samples,1))>=.8 and max_jump<=model.DX
 print("VOF QUALIFICATION | ",label," | ", "PASS" if okay else "FAIL"," | required ",required," | travel ",actual_distance," / ",distance," | sim ",sim," | wall ms ",wall_ms," | RT ",100000.0*sim/maxf(wall_ms,1.0)," | max C ",max_temp," | liquid ",max_molten," | filler capture ",capture," | mass ",model.mass_error," | energy ",model.energy_error," | backing melted mm3 ",model.backing_melted_mm3," | backing volume error ",model.backing_volume_error," | reinforced ",positive," / ",samples," | max jump ",max_jump," | gaps ",gaps," | unsupported ",unsupported," | retries ",model.rollback_count," | stop ",model.arc_trip_reason," ",model.failure_reason)
 model.close_gpu()
 return okay

static func validate()->bool:
 # Candidate joint is reported separately until actual bonded-interface
 # connectivity and repeatable groove results qualify it for default play.
 var groove_ok:bool=run_case("BACKED ROOT CANDIDATE",true,120.0,10.0,7.1,30.0,6.0,false)
 print("VOF GROOVE CANDIDATE ", "PASS" if groove_ok else "FAIL"," | backing melt is not yet proof of bonded-interface continuity")
 var low_ok:bool=run_case("8V 4IPM 20IPM",false,135.0,8.0,4.0,20.0,7.0,true)
 var long_ok:bool=run_case("TWO INCH PLATE",false,135.0,11.5,5.1,15.0,50.8,true)
 if not low_ok or not long_ok:return false
 print("VOF LONG COUPON QUALIFICATION PASS")
 return true
