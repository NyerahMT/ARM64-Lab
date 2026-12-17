extends RefCounted
# Diagnostic only: no additional GPU readback, forces or mesh changes.
# The immutable worker snapshot contains all necessary scalar fields.
const MAX_FRAMES:int=16
const INTERVAL:float=.125
const PATH:String="user://weld-heightmap.json"
var frames:Array[Dictionary]=[]
var next_time:float=0.0

func reset():
 frames.clear();next_time=0.0

static func rounded(value:float,scale:float=1000.0)->float:
 return round(value*scale)/scale if is_finite(value) else 0.0

static func snapshot(model,seconds:float,settings:Dictionary,mesh_tick:int)->Dictionary:
 var nx:int=model.NX;var ny:int=model.NY;var nz:int=model.NZ
 var dx:float=model.DX
 var is_vof:bool="using_vof" in model and model.using_vof
 var raw:PackedFloat32Array=model.vof_data if is_vof else PackedFloat32Array()
 var has_raw:bool=raw.size()==nx*ny*nz*32
 var height:Array=[];var top:Array=[];var phase_map:Array=[];var temp_map:Array=[];var melt:Array=[];var gap_map:Array=[]
 for z in range(nz):
  var height_row:Array=[];var top_row:Array=[];var phase_row:Array=[];var temp_row:Array=[];var melt_row:Array=[];var gap_row:Array=[]
  for x in range(nx):
   var amount:float=0.0;var liquid:float=0.0;var upper:float=-1.0
   var surface_phase:float=0.0;var surface_temp:float=0.0
   var holes:int=0;var seen:bool=false;var empty_inside:bool=false
   for y in range(ny):
    var i:int=x+nx*(y+ny*z)
    var f:float=clampf(raw[i*32],0.0,1.0) if has_raw else clampf(float(model.density.get(i,0.0))/model.CELL_VOL,0.0,1.0)
    if f<.005:
     if seen:empty_inside=true
     continue
    if empty_inside:holes+=1;empty_inside=false
    seen=true
    var e:float=0.0
    if has_raw:e=raw[i*32+1]/maxf(raw[i*32],1e-8)
    elif model.bins.has(i):
     var volume:float=0.0
     for j in model.bins[i]:e+=model.h[j]*model.vol[j];volume+=model.vol[j]
     e/=maxf(volume,1e-8)
    var live:float=model.phase(e)
    amount+=f*dx;liquid+=f*live*dx
    # This upper bound is a vertical equivalent within the highest
    # occupied cell, not an exact PLIC intersection on tilted surfaces.
    upper=(float(y)+f)*dx
    surface_phase=live;surface_temp=model.temperature(e)
   var h:Variant=null;var t:Variant=null;var p:Variant=null;var temperature:Variant=null
   if seen:
    # Equivalent thickness is valid even when a column has a gap.
    # On a supported flat plate its base is plate_bottom.
    h=rounded(model.plate_bottom+amount-model.plate_top)
    t=rounded(upper-model.plate_top)
    p=rounded(surface_phase);temperature=rounded(surface_temp,10.0)
   height_row.append(h);top_row.append(t);phase_row.append(p);temp_row.append(temperature)
   melt_row.append(rounded(liquid));gap_row.append(holes)
  height.append(height_row);top.append(top_row);phase_map.append(phase_row);temp_map.append(temp_row);melt.append(melt_row);gap_map.append(gap_row)
 var renderer:String="particle_surface_nets"
 if is_vof:renderer="vof_supported_columns" if model.column_data.get("valid",false) else "vof_3d_surface_nets"
 return {"version":1,"sim_s":rounded(seconds),"tick":model.ticks,"mesh_tick":mesh_tick,"backend":"vof" if is_vof else "particle","surface":renderer,"nx":nx,"nz":nz,"dx_mm":dx,"sample_origin_mm":[dx*.5,dx*.5],"plate_top_mm":model.plate_top,"plate_bottom_mm":model.plate_bottom,"groove":model.groove,"arc_x_mm":rounded(model.arc_x),"arc_z_mm":rounded(model.arc_z),"gap_mm":rounded(model.arc_gap_mm),"actual_amps":rounded(model.actual_amps),"settings":settings.duplicate(true),"added_mm3":rounded(model.added_volume),"uncaptured_mm3":rounded(model.uncaptured_volume),"peak_c":rounded(model.peak_temp,10.0),"healthy":model.healthy,"failure":model.failure_reason,"height_equivalent_mm":height,"upper_occupied_mm":top,"surface_liquid_fraction":phase_map,"surface_c":temp_map,"liquid_thickness_mm":melt,"internal_gap_count":gap_map}

func record(model,seconds:float,settings:Dictionary,mesh_tick:int,force:bool=false):
 if not force and seconds+1e-6<next_time:return
 frames.append(snapshot(model,seconds,settings,mesh_tick))
 while frames.size()>MAX_FRAMES:frames.pop_front()
 next_time=seconds+INTERVAL

func save()->bool:
 if frames.is_empty():return false
 var file:=FileAccess.open(PATH,FileAccess.WRITE)
 if file==null:return false
 file.store_string(JSON.stringify({"version":1,"frames":frames}))
 file.close()
 return true

static func print_frame(frame:Dictionary,tag:String):
 # Keep log lines bounded and independently machine-readable.
 var metadata:Dictionary=frame.duplicate()
 var keys:Array[String]=["height_equivalent_mm","upper_occupied_mm","surface_liquid_fraction","surface_c","liquid_thickness_mm","internal_gap_count"]
 for k in keys:metadata.erase(k)
 print("WELD HEIGHTMAP META | ",tag," | ",JSON.stringify(metadata))
 for k in keys:
  var rows:Array=frame[k]
  for z in range(rows.size()):print("WELD HEIGHTMAP ROW | ",tag," | ",k," | ",z," | ",JSON.stringify(rows[z]))

static func validate()->bool:
 var model=preload("res://weld_vof_station.gd").new()
 model.reset(false,false)
 var capture:=new()
 capture.record(model,0.0,{},0,true)
 var frame:Dictionary=capture.frames[0]
 var heights:Array=frame["height_equivalent_mm"]
 var upper:Array=frame["upper_occupied_mm"]
 if heights.size()!=model.NZ or heights[1].size()!=model.NX:return false
 if heights[0][0]!=null or absf(float(heights[5][5]))>.0001 or absf(float(upper[5][5]))>.0001:return false
 print("WELD HEIGHTMAP PASS | flat datum zero, empty cells null, dimensions ",model.NX," x ",model.NZ)
 return true
