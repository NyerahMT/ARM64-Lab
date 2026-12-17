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

# Rasterize the actual topmost rendered triangles at native cell centers.
# Include the shader's current vertex interpolation, not just the target.
static func rendered_map(model,mesh:Mesh,blend:float)->Array:
 var nx:int=model.NX;var nz:int=model.NZ;var dx:float=model.DX
 var rows:Array=[]
 for z in range(nz):
  var row:Array=[];row.resize(nx);rows.append(row)
 if mesh==null or mesh.get_surface_count()==0:return rows
 var arrays:Array=mesh.surface_get_arrays(0)
 var verts:PackedVector3Array=arrays[Mesh.ARRAY_VERTEX]
 var indices:PackedInt32Array=arrays[Mesh.ARRAY_INDEX]
 if verts.is_empty() or indices.is_empty():return rows
 var uv:Variant=arrays[Mesh.ARRAY_TEX_UV];var uv2:Variant=arrays[Mesh.ARRAY_TEX_UV2]
 const SCALE:float=.08/1.5
 var points:=PackedVector3Array();points.resize(verts.size())
 for i in range(verts.size()):
  var q:Vector3=verts[i]
  if uv!=null and uv2!=null and uv.size()==verts.size() and uv2.size()==verts.size():
   q=Vector3(uv[i].x,uv[i].y,uv2[i].x).lerp(q,clampf(blend,0.0,1.0))
  points[i]=q/SCALE+Vector3(nx*dx*.5,0.0,nz*dx*.5)
 for k in range(0,indices.size(),3):
  var a:Vector3=points[indices[k]];var b:Vector3=points[indices[k+1]];var c:Vector3=points[indices[k+2]]
  var ab:=Vector2(b.x-a.x,b.z-a.z);var ac:=Vector2(c.x-a.x,c.z-a.z)
  var det:float=ab.cross(ac)
  if absf(det)<1e-10:continue
  var x0:int=clampi(ceili(minf(a.x,minf(b.x,c.x))/dx-.5-1e-5),0,nx-1)
  var x1:int=clampi(floori(maxf(a.x,maxf(b.x,c.x))/dx-.5+1e-5),0,nx-1)
  var z0:int=clampi(ceili(minf(a.z,minf(b.z,c.z))/dx-.5-1e-5),0,nz-1)
  var z1:int=clampi(floori(maxf(a.z,maxf(b.z,c.z))/dx-.5+1e-5),0,nz-1)
  for z in range(z0,z1+1):
   for x in range(x0,x1+1):
    var q:=Vector2((float(x)+.5)*dx-a.x,(float(z)+.5)*dx-a.z)
    var u:float=q.cross(ac)/det;var v:float=ab.cross(q)/det
    if u<-.00001 or v<-.00001 or u+v>1.00001:continue
    var y:float=a.y+u*(b.y-a.y)+v*(c.y-a.y)
    if rows[z][x]==null or y>float(rows[z][x]):rows[z][x]=rounded(y)
 return rows

func record(model,seconds:float,settings:Dictionary,mesh_tick:int,force:bool=false,mesh:Mesh=null,blend:float=1.0):
 if not force and seconds+1e-6<next_time:return
 var frame:Dictionary=snapshot(model,seconds,settings,mesh_tick)
 frame["render_height_mm"]=rendered_map(model,mesh,blend)
 frame["mesh_blend"]=rounded(blend)
 frames.append(frame)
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
 var keys:Array[String]=["height_equivalent_mm","upper_occupied_mm","surface_liquid_fraction","surface_c","liquid_thickness_mm","internal_gap_count","render_height_mm"]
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
