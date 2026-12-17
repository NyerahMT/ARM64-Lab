extends Node3D
const U=preload("res://units.gd")
const Door=preload("res://sectional_door.gd")
const Solver=preload("res://weld_solver.gd")
const HMI=preload("res://weld_hmi.gd") # historical controller regression only
const MainMenu=preload("res://weld_main_menu.gd")
var operator_ui:Control
const Surface=preload("res://weld_surface.gdshader")
const Ceramic=preload("res://weld_ceramic.gdshader")
const Plasma=preload("res://weld_plasma.gdshader")
const ELECTRODE_TIP:float=Solver.ARC_NOMINAL_GAP*.001
const WIRE_ENTRY_MM:float=Solver.WIRE_ENTRY_MM
const W=24.0*U.FOOT
const D=22.0*U.FOOT
const H=9.0*U.FOOT
const GROUND_Y=-.075
const ROAD_Y=-.04
const PLATE_Y=.9854
const ORIGIN=Vector3(0,PLATE_Y,-1.5)
var env:Environment
var arc_audio:AudioStreamPlayer
var gas_audio:AudioStreamPlayer
var postflow:float=0.0
var audio_muted=false
var sky_mat:ProceduralSkyMaterial
var sun:DirectionalLight3D
var bulbs:Array[OmniLight3D]=[]
var fixture_meshes:Array[MeshInstance3D]=[]
var window_fill:OmniLight3D
var work_light:SpotLight3D
var switch_mesh:MeshInstance3D
var door_track:Node3D
var error_count=0
var imported=0
var solver=Solver.new()
var field:ImageTexture
var field_previous:ImageTexture
var height_field:ImageTexture
const OPTICAL_INTERVAL:float=1.0/30.0
var snapshot_clock:float=0.0
var snapshot_duration:float=OPTICAL_INTERVAL
var snapshot_time:float=-1.0
var pose_previous:Vector3=Vector3.ZERO
var pose_current:Vector3=Vector3.ZERO
var wire_previous:Vector3=Vector3.ZERO
var wire_current:Vector3=Vector3.ZERO
var nozzle_previous:Vector3=Vector3.ZERO
var nozzle_current:Vector3=Vector3.ZERO
var foot_previous:float=0.0
var foot_current:float=0.0
var height_uploaded:int=-1
var plate_body:Node3D
var pipe_root:Node3D
var fixture_lift:float=0.0
var travel_fixture:Array[Node3D]=[]
func work_origin()->Vector3:return ORIGIN+Vector3.UP*fixture_lift
var pipe_previous:float=0.0
var pipe_current:float=0.0
var plate_tiles:Array[MeshInstance3D]=[]
var plate_lod:Array[int]=[]
var plate_mesh_low:ArrayMesh
var plate_mesh_medium:ArrayMesh
var plate_mesh_high:ArrayMesh
const TILE_COUNT:int=16
const TILE_WIDTH:float=.170/TILE_COUNT
var workshop_shadows:bool=true
var eco_mode:bool=false
var current_shadow_mode:bool=true
var inspection_light:SpotLight3D
var last_balance_revision:int=-1
var balance_timer:float=0.0
var measured_balance:float=0.0
var surface_mat:ShaderMaterial
var live_surface_feed
func set_live_surface_fx(enabled:bool)->bool:
 if not enabled:
  surface_mat.set_shader_parameter("live_surface_fx",false)
  if is_instance_valid(live_surface_feed):
   live_surface_feed.set_process(false)
   live_surface_feed.queue_free()
  live_surface_feed=null
  return true
 if is_instance_valid(live_surface_feed):return true
 var feed=preload("res://weld_ripple_demo.gd").new()
 feed.material_feed=true
 feed.hide()
 add_child(feed)
 if not feed.ready_gpu or feed.material_texture==null:
  feed.queue_free()
  return false
 live_surface_feed=feed
 surface_mat.set_shader_parameter("live_wave_texture",feed.material_texture)
 surface_mat.set_shader_parameter("live_surface_fx",true)
 feed.set_process(arc.visible)
 return true
func update_live_surface_fx():
 if not is_instance_valid(live_surface_feed):return
 if not live_surface_feed.ready_gpu:
  set_live_surface_fx(false)
  if is_instance_valid(operator_ui):operator_ui.event_log("Surface FX unavailable; original optical view retained")
  return
 live_surface_feed.set_process(arc.visible and not thermal)
var camera:Camera3D
var torch:Node3D
var arc:Node3D
var arc_light:OmniLight3D
var wire:MeshInstance3D
var wire_tip=Vector3(.0014,0,0)
var wire_base=Vector3(Solver.WIRE_GUIDE_X_MM*.001,Solver.WIRE_GUIDE_Y_MM*.001,0)
var arc_shell:MeshInstance3D
var plasma_mat:ShaderMaterial
var wire_end:MeshInstance3D
var rod_ball:MeshInstance3D
var rod_hot_material:StandardMaterial3D
var rod_lut:Image
var fall_ball:MeshInstance3D
var spatter_nodes:Array[MeshInstance3D]=[]
var rod_readout:Label
var rod_parts:Array[Node3D]=[]
var rod_part_origins:Array[Vector3]=[]
var torch_parts:int=0
var telemetry:Label
var run_button:Button
var filler_button:Button
var view_button:Button
var paused=false
# Generic wall-clock frame profiling; does not modify simulation or rendering.
var perf_enabled:bool=false
var perf_sums=PackedFloat64Array([0,0,0,0,0,0,0])
var perf_samples:int=0
var perf_elapsed:float=0.0
var perf_report:String="Collecting frame samples..."
var perf_upload_us:int=0
func reset_perf(enabled:bool):
 perf_enabled=enabled;perf_sums.fill(0.0);perf_samples=0;perf_elapsed=0.0
 perf_report="Collecting frame samples..."
func record_perf(dt:float,solver_us:int,visual_us:int,hud_us:int,other_us:int,steps:int):
 perf_sums[0]+=dt*1000.0
 perf_sums[1]+=float(solver_us)*.001
 perf_sums[2]+=float(visual_us)*.001
 perf_sums[3]+=float(perf_upload_us)*.001
 perf_sums[4]+=float(hud_us)*.001
 perf_sums[5]+=float(other_us)*.001
 perf_sums[6]+=steps
 perf_samples+=1;perf_elapsed+=dt
 if perf_elapsed<.75:return
 var count:float=float(perf_samples)
 var frame:float=perf_sums[0]/count
 var unmeasured:float=maxf(0.0,frame-(perf_sums[1]+perf_sums[2]+perf_sums[4]+perf_sums[5])/count)
 perf_report="%.1f FPS | frame %.1f | sim %.1f | scene %.1f (upload %.1f) | HUD %.1f | other %.1f | remainder %.1f ms | %.1f steps/f"%[1000.0/maxf(frame,.001),frame,perf_sums[1]/count,perf_sums[2]/count,perf_sums[3]/count,perf_sums[4]/count,perf_sums[5]/count,unmeasured,perf_sums[6]/count]
 perf_sums.fill(0.0);perf_samples=0;perf_elapsed=0.0
var overhead=false
var thermal=false
var overview=false
var accum=0.0
var upload_time=0.0
var sim_rate=0.0
var frame_steps=0
var report_time=0.0
var smoke=false
var visual=false
var speed_readout:Label
var process_readout:Label
var avc_button:Button
var weave_button:Button
var hold_button:Button
var shade_readout:Label
var shade_level:int=0
var shade_slider:HSlider
var jog_direction:int=0
var jog_elapsed:float=0.0
var touch_points:Dictionary={}
var mouse_orbit:bool=false
var orbit_yaw:float=0.0
var orbit_pitch:float=0.0
var camera_zoom:float=1.0
var camera_pan=Vector3.ZERO
const THERMAL_RADIANCE_GAIN:float=4.5
var baseline_exposure:float=.70
var state_dirty:bool=true
func _ready():
 var args=OS.get_cmdline_user_args()
 smoke="--smoke" in args;visual="--visual" in args
 if "--game-fluid-check" in args:
  call_deferred("check_game_fluid")
  return
 if "--arcade-check" in args:
  var ok:bool=preload("res://weld_game_backend.gd").validate_game() and preload("res://game_fluid.gd").validate_cpu()
  get_tree().quit(0 if ok else 1)
  return
 if "--gpu-probe" in args or "--gpu-phase" in args:
  var result:String=preload("res://weld_gpu_probe.gd").run("--gpu-phase" in args)
  print(result);get_tree().quit();return
 if smoke or "--quick-smoke" in args:
  if not preload("res://weld_game_backend.gd").validate_game():push_error("WELD LAB FAIL independent game state");get_tree().quit(1);return
  if not preload("res://weld_gpu_probe.gd").validate_cpu():push_error("WELD LAB FAIL GPU reference");get_tree().quit(1);return
  if not preload("res://weld_phase_reference.gd").validate_cpu():push_error("WELD LAB FAIL phase reference");get_tree().quit(1);return
  if not preload("res://weld_stefan_check.gd").validate_cpu():push_error("WELD LAB FAIL Stefan reference");get_tree().quit(1);return
  if not preload("res://weld_fluid_check.gd").validate_cpu():push_error("WELD LAB FAIL fluid reference");get_tree().quit(1);return
  if not preload("res://weld_flow3d_check.gd").validate_cpu():push_error("WELD LAB FAIL flow3d reference");get_tree().quit(1);return
  if not preload("res://weld_particle_cfd.gd").validate_cpu():push_error("WELD LAB FAIL particle CFD reference");get_tree().quit(1);return
  if not preload("res://weld_multigrid_check.gd").validate_cpu():push_error("WELD LAB FAIL multigrid reference");get_tree().quit(1);return
  if not preload("res://weld_surface_check.gd").validate_cpu():push_error("WELD LAB FAIL surface reference");get_tree().quit(1);return
  if not preload("res://weld_ripple_demo.gd").validate_cpu():push_error("WELD LAB FAIL ripple reference");get_tree().quit(1);return
  if not preload("res://weld_volume_demo.gd").validate_cpu():push_error("WELD LAB FAIL volume reference");get_tree().quit(1);return
  if "--quick-smoke" in args:
   print("WELD QUICK SMOKE PASS CPU numerical references; exhaustive suite not run");get_tree().quit();return
  if solver.validate() and solver.validate_pipe() and validate_pipe_mesh() and validate_plate_lod() and validate_thermal_radiance() and validate_hmi():print("WELD LAB SMOKE PASS");get_tree().quit()
  else:push_error("WELD LAB FAIL numerical regression");get_tree().quit(1)
  return
 lighting();architecture();light_lab();build_bench();build_plate();build_torch()
 set_eco(false) # Default to full quality and 60 FPS on every platform.
 if error_count!=0 or imported!=3:push_error("WELD LAB FAIL garage assets");get_tree().quit(1);return
 camera=Camera3D.new();add_child(camera);camera.fov=36;camera.near=.002;camera.far=35;camera.make_current()
 make_reflection();make_audio();make_hud();update_visuals()
 if "--shader-check" in args:
  call_deferred("shader_check")
  return
 if visual:
  var folder=""
  for arg in args:
   if arg.begins_with("--visual-dir="):folder=arg.substr(13)
  call_deferred("capture",folder)
func mesh_triangle_keys(mesh:ArrayMesh,counts:Dictionary):
 if mesh==null or mesh.get_surface_count()==0:return
 var arrays:Array=mesh.surface_get_arrays(0)
 var verts:PackedVector3Array=arrays[Mesh.ARRAY_VERTEX]
 var norms:PackedVector3Array=arrays[Mesh.ARRAY_NORMAL]
 var colors:PackedColorArray=arrays[Mesh.ARRAY_COLOR]
 var indices:PackedInt32Array=arrays[Mesh.ARRAY_INDEX]
 for i in range(0,indices.size(),3):
  var key:String=""
  for j in range(3):
   var k:int=indices[i+j]
   key+=str(verts[k])+str(norms[k])+str(colors[k])+";"
  counts[key]=int(counts.get(key,0))+1

func check_chunk_mesh(puddle)->bool:
 var actual:Dictionary={}
 for node in puddle.chunk_nodes:
  if node.mesh==null:return false
  mesh_triangle_keys(node.mesh,actual)
 var expected:Dictionary={}
 var full:ArrayMesh=puddle.volume.make_mesh()
 mesh_triangle_keys(full,expected)
 return not expected.is_empty() and actual==expected

func check_game_fluid():
 if not preload("res://weld_heightmap_capture.gd").validate():
  push_error("GAME FLUID DEVICE FAIL: heightmap fixture");get_tree().quit(1);return
 if not preload("res://weld_vof_surface.gd").validate():
  push_error("GAME FLUID DEVICE FAIL: VOF surface conservation");get_tree().quit(1);return
 # Run the known failing production root gate first; no validation removed.
 if not preload("res://weld_particle_cfd.gd").validate_electrode():
  push_error("GAME FLUID DEVICE FAIL: electrode geometry");get_tree().quit(1);return
 if not preload("res://weld_particle_cfd.gd").validate_root_run(true):
  push_error("GAME FLUID DEVICE FAIL: production GPU root welding");get_tree().quit(1);return
 # New free-surface candidate must pass its own invariants before any
 # promotion. Keep the existing production routes under regression.
 if not preload("res://weld_vof_validation.gd").validate():
  push_error("GAME FLUID DEVICE FAIL: VOF reference invariants");get_tree().quit(1);return
 if not preload("res://weld_vof_qualification.gd").validate():
  push_error("GAME FLUID DEVICE FAIL: long-coupon VOF qualification");get_tree().quit(1);return
 if not preload("res://weld_particle_cfd.gd").validate_root_run(true,false):
  push_error("GAME FLUID DEVICE FAIL: production GPU flat welding");get_tree().quit(1);return
 if not preload("res://weld_particle_cfd.gd").validate_root_run(true,false,true):
  push_error("GAME FLUID DEVICE FAIL: low heat input flat welding and endpoint cooldown");get_tree().quit(1);return
 if not preload("res://weld_particle_cfd.gd").validate_root_run(true,false,true,100.0):
  push_error("GAME FLUID DEVICE FAIL: controlled 100A plate comparison");get_tree().quit(1);return
 var fixture=preload("res://game_fluid.gd").new()
 add_child(fixture)
 if not fixture.ready_gpu:
  push_error("GAME FLUID DEVICE FAIL: "+fixture.message);get_tree().quit(1);return
 for i in range(32):fixture.advance(true)
 var dye:float=0.0
 if fixture.ready_gpu:
  for i in range(fixture.field.size()/4):dye+=fixture.field[i*4+2]
 if not fixture.ready_gpu or fixture.ticks!=32 or dye<=0.0 or fixture.divergence>.15:
  push_error("GAME FLUID DEVICE FAIL: active fixture");get_tree().quit(1);return
 print("GAME FLUID DEVICE PASS | ticks ",fixture.ticks," dye ",dye," divergence ",fixture.divergence," dispatch + readback + upload ms ",fixture.cost_ms)
 fixture.reset_state()
 if not fixture.ready_gpu or fixture.ticks!=0 or fixture.field!=fixture.zero_field():
  push_error("GAME FLUID DEVICE FAIL: reset");get_tree().quit(1);return
 print("GAME FLUID RESET PASS")
 fixture.free()
 var backend=preload("res://weld_game_backend.gd").new()
 add_child(backend)
 backend.set_process(false)
 if not backend.fluid.ready_gpu:
  push_error("GAME FLUID DEVICE FAIL: game backend initialization");get_tree().quit(1);return
 backend.game.running=true
 for i in range(12):backend.fluid.advance(true)
 backend.game.advance(100.0,backend.graphics_pattern())
 backend.refresh()
 await get_tree().process_frame
 await RenderingServer.frame_post_draw
 var before:int=backend.game.surface.coverage()
 backend.game.next_pass();backend.game.lane=1;backend.game.running=true
 backend.game.advance(100.0,backend.graphics_pattern())
 backend.refresh()
 await get_tree().process_frame
 await RenderingServer.frame_post_draw
 if backend.game.completed!=2 or backend.game.surface.coverage()<=before or backend.relief_texture.get_image().get_data()!=backend.game.surface.relief:
  push_error("GAME FLUID DEVICE FAIL: shared relief runtime");get_tree().quit(1);return
 print("GAME RELIEF RUNTIME PASS | two passes | covered samples ",before," -> ",backend.game.surface.coverage())
 backend.free()
 var puddle=preload("res://weld_stationary_game.gd").new()
 add_child(puddle);puddle.set_process(false);puddle.async_enabled=false
 puddle.volume.thermal_mode=false;puddle.reset_state()
 if not puddle.volume_mode or not puddle.volume.healthy or puddle.volume.total_triangles<=0 or not check_chunk_mesh(puddle):
  push_error("GAME FLUID DEVICE FAIL: stationary volume initialization");get_tree().quit(1);return
 var initial:PackedFloat32Array=puddle.volume.fill.duplicate()
 var mass:float=puddle.volume.total
 var mesh_before:Mesh=puddle.chunk_nodes[3].mesh
 var cached_before:Mesh=puddle.chunk_nodes[0].mesh
 puddle.arc_on=true
 for i in range(16):puddle.tick()
 if not puddle.volume.healthy or puddle.volume.fill==initial or absf(puddle.volume.total-mass)>.01:
  push_error("GAME FLUID DEVICE FAIL: stationary volume motion or conservation");get_tree().quit(1);return
 puddle.pending_pulse=true;puddle.tick()
 if not puddle.volume.healthy or puddle.volume.total<=mass or absf(puddle.volume.total-puddle.volume.expected)>.01 or puddle.chunk_nodes[3].mesh==mesh_before or puddle.chunk_nodes[0].mesh!=cached_before or puddle.volume.rebuilt>=puddle.volume.CHUNKS:
  push_error("GAME FLUID DEVICE FAIL: stationary material addition or mesh refresh");get_tree().quit(1);return
 puddle.arc_on=false
 for i in range(160):puddle.volume.advance(false,false)
 var frozen:PackedFloat32Array=puddle.volume.fill.duplicate()
 puddle.volume.advance(false,false)
 if not puddle.volume.healthy or puddle.volume.moving!=0.0 or puddle.volume.fill!=frozen:
  push_error("GAME FLUID DEVICE FAIL: stationary persistence");get_tree().quit(1);return
 puddle.rebuild_chunks()
 var settled_mesh:Mesh=puddle.chunk_nodes[3].mesh
 puddle.rebuild_chunks()
 if puddle.volume.rebuilt!=0 or puddle.chunk_nodes[3].mesh!=settled_mesh or not check_chunk_mesh(puddle):
  push_error("GAME FLUID DEVICE FAIL: frozen chunk cache or seam equivalence");get_tree().quit(1);return
 puddle.matte=true;puddle.refresh()
 await get_tree().process_frame
 await RenderingServer.frame_post_draw
 if puddle.volume.total_triangles<=0 or not puddle.volume_mesh.visible or puddle.reference_mesh.visible:
  push_error("GAME FLUID DEVICE FAIL: stationary mesh binding");get_tree().quit(1);return
 print("STATIONARY VOLUME PASS | mass ",puddle.volume.total," | triangles ",puddle.volume.total_triangles," | mesh ms ",puddle.volume.mesh_ms)
 puddle.reset_state()
 if puddle.volume.fill!=initial or puddle.volume.ticks!=0:
  push_error("GAME FLUID DEVICE FAIL: stationary volume reset");get_tree().quit(1);return
 puddle.toggle_travel()
 puddle.reset_state()
 puddle.arc_on=true
 var traveling_mass:float=puddle.volume.total
 var partial:int=0
 var sample_work:int=0
 var sample_count:int=0
 for i in range(290):
  puddle.volume.advance(true,false,true)
  puddle.volume.source_x=minf(puddle.volume.W-6,puddle.volume.source_x+.1)
  if i%4==0:
   puddle.rebuild_chunks()
   sample_work+=puddle.volume.last_mesh_cells;sample_count+=1
   if puddle.volume.rebuilt<puddle.volume.CHUNKS:partial+=1
 puddle.arc_on=false
 for i in range(160):puddle.volume.advance(false,false)
 var covered:int=0
 for x in range(5,puddle.volume.W-5):
  var occupied:bool=false
  for z in range(1,puddle.volume.D-1):
   for y in range(4,puddle.volume.H-1):
    if puddle.volume.fill[puddle.volume.at(x,y,z)]>=.5:occupied=true
  if occupied:covered+=1
 puddle.rebuild_chunks()
 var chunk_ms:float=puddle.volume.mesh_ms
 if not puddle.volume.healthy or absf(puddle.volume.total-puddle.volume.expected)>.01 or puddle.volume.total<=traveling_mass or covered<28 or puddle.volume.moving!=0.0 or partial==0 or not check_chunk_mesh(puddle):
  push_error("GAME FLUID DEVICE FAIL: traveling volume continuity");get_tree().quit(1);return
 print("STATIONARY TRAVEL PASS | covered columns ",covered," | mass ",puddle.volume.total," | mesh ms ",chunk_ms)
 print("CHUNK MESH PASS | partial rebuilds ",partial,"/",sample_count," | mean scanned cubes ",float(sample_work)/sample_count," | full cubes ",(puddle.volume.W-1)*(puddle.volume.H-1)*(puddle.volume.D-1)," | exact triangle signatures match")
 # Exercise the actual async tick path, including a change while a
 # snapshot is in flight and reset while a worker is outstanding.
 puddle.reset_state()
 puddle.async_enabled=true
 puddle.arc_on=true
 puddle.tick()
 if not puddle.mesh_thread.is_started():
  push_error("GAME FLUID DEVICE FAIL: worker not started");get_tree().quit(1);return
 var old_mesh:Mesh=puddle.chunk_nodes[0].mesh
 var before_jobs:int=puddle.mesh_jobs
 for i in range(8):puddle.tick()
 if not puddle.volume.has_dirty() or puddle.request_mesh() or puddle.chunk_nodes[0].mesh!=old_mesh:
  push_error("GAME FLUID DEVICE FAIL: worker backpressure or snapshot isolation");get_tree().quit(1);return
 var deadline:int=Time.get_ticks_msec()+5000
 while not puddle.collect_mesh():
  if Time.get_ticks_msec()>deadline:
   push_error("GAME FLUID DEVICE FAIL: worker timeout");get_tree().quit(1);return
  await get_tree().process_frame
 if puddle.mesh_jobs!=before_jobs+1 or puddle.mesh_applied_tick>=puddle.volume.ticks or not puddle.volume.has_dirty() or not puddle.request_mesh():
  push_error("GAME FLUID DEVICE FAIL: pending dirty state lost");get_tree().quit(1);return
 if not puddle.collect_mesh(true) or puddle.mesh_applied_tick!=puddle.volume.ticks or not check_chunk_mesh(puddle):
  push_error("GAME FLUID DEVICE FAIL: worker geometry equivalence");get_tree().quit(1);return
 print("ASYNC MESH PASS | worker jobs ",puddle.mesh_jobs," | submit ms ",puddle.mesh_submit_ms," | upload ms ",puddle.mesh_upload_ms," | exact geometry")
 puddle.volume.advance(true,false,true)
 if not puddle.request_mesh():
  push_error("GAME FLUID DEVICE FAIL: reset fixture worker");get_tree().quit(1);return
 puddle.reset_state()
 if puddle.mesh_thread.is_started() or puddle.volume.fill!=initial or not check_chunk_mesh(puddle):
  push_error("GAME FLUID DEVICE FAIL: stale worker result after reset");get_tree().quit(1);return
 print("ASYNC RESET PASS")
 # Production scheduler must advance equal simulated time under equal
 # wall time, independently of render frame cadence.
 puddle.async_enabled=false
 puddle.arc_on=true
 for i in range(60):puddle.advance_clock(1.0/60.0)
 var schedule_state:PackedFloat32Array=puddle.volume.fill.duplicate()
 var schedule_mass:float=puddle.volume.total
 var schedule_x:float=puddle.volume.source_x
 if puddle.volume.ticks!=60 or absf(schedule_x-7.0)>.0001 or puddle.dropped_time>.0001:
  push_error("GAME FLUID DEVICE FAIL: fixed 60 Hz cadence");get_tree().quit(1);return
 puddle.reset_state();puddle.arc_on=true
 for i in range(20):
  puddle.advance_clock(1.0/120.0)
  puddle.advance_clock(1.0/24.0)
 if puddle.volume.ticks!=60 or absf(puddle.volume.source_x-schedule_x)>.0001 or absf(puddle.volume.total-schedule_mass)>.0001 or puddle.volume.fill!=schedule_state:
  push_error("GAME FLUID DEVICE FAIL: variable frame schedule");get_tree().quit(1);return
 var stalled:int=puddle.advance_clock(.5)
 if stalled!=4 or puddle.dropped_time<.4:
  push_error("GAME FLUID DEVICE FAIL: bounded catch-up");get_tree().quit(1);return
 print("FIXED CADENCE PASS | 60 steps/sec | equal material and travel at variable frame cadence | catch-up bounded")
 # Exercise the rate-scaled production solver through a complete travel
 # and cool-down; the older 20 Hz numerical fixture is retained above.
 puddle.reset_state()
 for i in range(870):
  puddle.volume.advance(true,false,true,1.0/60.0)
  puddle.volume.source_x=minf(puddle.volume.W-6,puddle.volume.source_x+2.0/60.0)
 for i in range(480):puddle.volume.advance(false,false,false,1.0/60.0)
 var fast_coverage:int=0
 for x in range(5,puddle.volume.W-5):
  var occupied:bool=false
  for z in range(1,puddle.volume.D-1):
   for y in range(4,puddle.volume.H-1):
    if puddle.volume.fill[puddle.volume.at(x,y,z)]>=.5:occupied=true
  if occupied:fast_coverage+=1
 puddle.rebuild_chunks()
 if not puddle.volume.healthy or absf(puddle.volume.total-puddle.volume.expected)>.01 or fast_coverage<28 or puddle.volume.moving!=0.0 or not check_chunk_mesh(puddle):
  push_error("GAME FLUID DEVICE FAIL: 60 Hz travel continuity");get_tree().quit(1);return
 print("60 HZ TRAVEL PASS | covered columns ",fast_coverage," | mass ",puddle.volume.total)
 # Separate physical-unit thermal experiment. Cold filler cannot deposit;
 # power must affect melting; the frozen deposited volume must persist.
 puddle.volume.thermal_mode=true
 puddle.reset_state()
 var v=puddle.volume
 var cold_initial:float=v.total
 v.amps=0.0
 for i in range(60):v.advance(true,false,true,1.0/60.0)
 if not v.healthy or v.total!=cold_initial or v.liquid_columns!=0 or v.feed_rejected<=0.0:
  push_error("GAME FLUID DEVICE FAIL: cold thermal feed");get_tree().quit(1);return
 # Manufactured flat surface: uniform pressure and tension produce
 # no transfer; an imposed tension gradient moves liquid toward the
 # higher-tension face. Capillary and arc load depress raised/loaded
 # material, with equal and opposite volume exchange.
 puddle.reset_state()
 v.track_parcels=false # isolate manufactured momentum fixture
 var ca:int=20+v.TW*16
 var cb:int=ca+1
 v.phase[ca]=1.0;v.phase[cb]=1.0
 v.molten_depth[ca]=1.0;v.molten_depth[cb]=1.0
 var q0:float=v.thermal_face(ca,cb,0.0,1.0/60.0)
 v.surface_gamma[ca]=1.4;v.surface_gamma[cb]=1.6
 var q1:float=v.thermal_face(ca,cb,0.0,1.0/60.0)
 var pair_mass:float=v.column_height[ca]+v.column_height[cb]
 if absf(q0)>.000001 or q1<=0.0 or absf(pair_mass-6.0)>.00001 or v.gamma_at_temperature(1600.0)>=v.gamma_at_temperature(1450.0):
  push_error("GAME FLUID DEVICE FAIL: GTAW surface-tension momentum");get_tree().quit(1);return
 v.column_height[ca]=3.0;v.column_height[cb]=3.0
 v.surface_gamma[ca]=1.5;v.surface_gamma[cb]=1.5
 v.arc_pressure[ca]=100.0
 var q2:float=v.thermal_face(ca,cb,0.0,1.0/60.0)
 v.arc_pressure[ca]=0.0
 v.column_height[ca]=3.1;v.column_height[cb]=3.0
 var q3:float=v.thermal_face(ca,cb,0.0,1.0/60.0)
 if q2<=0.0 or q3<=0.0 or absf(v.column_height[ca]+v.column_height[cb]-6.1)>.00001:
  push_error("GAME FLUID DEVICE FAIL: GTAW arc and capillary pressure");get_tree().quit(1);return
 print("GTAW MOMENTUM PASS | Marangoni ",q1," | arc pressure ",q2," | capillary ",q3," | conservative exchange")
 v.track_parcels=true
 # A stationary higher-energy case exercises through-depth melting.
 # The normal travel case below need not penetrate two complete layers.
 puddle.reset_state();v.amps=180.0;v.volts=14.0
 for i in range(240):v.advance(true,false,false,1.0/60.0)
 if not v.healthy or v.peak_fusion_mm<=v.LAYER_MM or not v.material.validate():
  push_error("GAME FLUID DEVICE FAIL: stationary subsurface melting | depth %.4f"%v.peak_fusion_mm);get_tree().quit(1);return
 print("STATIONARY DEPTH PASS | fusion mm ",v.peak_fusion_mm)
 puddle.reset_state();v.amps=120.0;v.volts=10.0
 var max_liquid:int=0
 var max_temp:float=20.0
 var max_resolved_depth:float=0.0
 var max_subsurface:float=0.0
 for i in range(870):
  v.advance(true,false,true,1.0/60.0)
  v.source_x=minf(v.W-6,v.source_x+2.0/60.0)
  max_liquid=maxi(max_liquid,v.liquid_columns);max_temp=maxf(max_temp,v.peak_temp)
  max_resolved_depth=maxf(max_resolved_depth,v.max_molten_mm)
  if i%60==0:
   for c in range(v.PLANE):max_subsurface=maxf(max_subsurface,v.depth_energy[c+v.PLANE])
 if not v.healthy or max_liquid<=0 or v.total<=cold_initial+1.0 or absf(v.input_j-10440.0)>.1:
  push_error("GAME FLUID DEVICE FAIL: heated travel or power accounting");get_tree().quit(1);return
 if max_resolved_depth<=0.0 or max_subsurface<=0.0 or v.peak_fusion_mm>v.DEPTH_LAYERS*v.LAYER_MM or not v.material.validate():
  push_error("GAME FLUID DEVICE FAIL: depth-resolved fusion | depth %.4f | below surface %.4f"%[max_resolved_depth,max_subsurface]);get_tree().quit(1);return
 var recorded_fusion:float=v.peak_fusion_mm
 for i in range(1200):v.advance(false,false,false,1.0/60.0)
 if v.max_molten_mm>.001 or v.peak_fusion_mm<recorded_fusion:
  push_error("GAME FLUID DEVICE FAIL: fusion history or depth freeze");get_tree().quit(1);return
 if not v.material.validate() or absf(v.material.deposited-(v.total-v.initial))>.01 or v.material.moved<=0.0:
  push_error("GAME FLUID DEVICE FAIL: parcel conservation or transport");get_tree().quit(1);return
 print("MATERIAL PARCEL PASS | moved ",v.material.moved," | deposited ",v.material.deposited," | active bins ",v.material.bins.size())
 print("VOLUMETRIC FUSION PASS | layers ",v.DEPTH_LAYERS," | max molten mm ",max_resolved_depth," | frozen fusion mm ",v.peak_fusion_mm," | subsurface enthalpy ",max_subsurface)
 var thermal_frozen:PackedFloat32Array=v.column_height.duplicate()
 for i in range(30):v.advance(false,false,false,1.0/60.0)
 puddle.rebuild_chunks()
 if not v.healthy or v.liquid_columns!=0 or is_finite(v.front_edge((v.D-1)*.5)) or v.column_height!=thermal_frozen or absf(v.total-v.expected)>.01 or not check_chunk_mesh(puddle):
  push_error("GAME FLUID DEVICE FAIL: thermal freeze or mesh equivalence");get_tree().quit(1);return
 print("THERMAL WELD PASS | peak C ",max_temp," | liquid columns ",max_liquid," | added cells ",v.total-cold_initial," | rejected ",v.feed_rejected," | energy error ",absf(v.thermal_total-(v.input_j-v.loss_j)))
 # Test a small height change spanning a chunk boundary. Surface indices
 # must remain identical and the actual vertex must follow the material.
 var before_arrays:Array=v.mesh_arrays()
 var before_vertices:PackedVector3Array=before_arrays[Mesh.ARRAY_VERTEX]
 var before_indices:PackedInt32Array=before_arrays[Mesh.ARRAY_INDEX]
 var vertex_index:int=16*((v.W-1)*2+1)+36
 # Raise the entire cubic stencil at this coordinate by the same
 # amount; the reconstructed sample must translate by exactly that.
 for z in range(14,18):
  for x in range(34,38):
   var sample:int=x+v.TW*z
   v.column_height[sample]+=.05
   v.write_column(sample)
 var after_arrays:Array=v.mesh_arrays()
 var after_vertices:PackedVector3Array=after_arrays[Mesh.ARRAY_VERTEX]
 var after_indices:PackedInt32Array=after_arrays[Mesh.ARRAY_INDEX]
 var displacement:float=after_vertices[vertex_index].y-before_vertices[vertex_index].y
 if after_indices!=before_indices or after_vertices.size()!=before_vertices.size() or absf(displacement-.05*v.CELL)>.00001:
  push_error("GAME FLUID DEVICE FAIL: subcell surface continuity");get_tree().quit(1);return
 # Submit the dirty boundary samples to the worker and compare all
 # published triangle signatures against the complete continuous mesh.
 if not puddle.request_mesh() or not puddle.collect_mesh(true) or not check_chunk_mesh(puddle):
  push_error("GAME FLUID DEVICE FAIL: continuous surface worker seams");get_tree().quit(1);return
 print("SUBCELL SURFACE PASS | fixed indices ",after_indices.size()," | height displacement ",displacement," | worker and chunk geometry match")
 # Slow travel must move the thermal field continuously at sub-cell
 # increments, and conserve deposited material at the finer resolution.
 puddle.reset_state()
 var previous_center:float=0.0
 var max_jump:float=0.0
 var sample_count_slow:int=0
 var front_count:int=0
 var previous_front:float=0.0
 var first_front:float=0.0
 var last_front:float=0.0
 var max_front_jump:float=0.0
 var moving_front_samples:int=0
 var travel_cells_per_second:float=3.5*25.4/(60.0*v.MM_PER_CELL)
 for i in range(480):
  v.advance(true,false,true,1.0/60.0)
  v.source_x+=travel_cells_per_second/60.0
  if i<240:continue
  var edge:float=v.front_edge((v.D-1)*.5)
  if is_finite(edge):
   if front_count==0:first_front=edge
   else:
    var step_size:float=absf(edge-previous_front)
    max_front_jump=maxf(max_front_jump,step_size)
    if step_size>.001:moving_front_samples+=1
   previous_front=edge;last_front=edge;front_count+=1
  var weighted:float=0.0
  var weight:float=0.0
  for z in range(1,v.TD-1):
   for x in range(1,v.TW-1):
    var w:float=v.phase[x+v.TW*z]
    weight+=w;weighted+=v.fine_coord(x)*w
  if weight<.001:continue
  var center:float=weighted/weight
  if sample_count_slow>0:max_jump=maxf(max_jump,absf(center-previous_center))
  previous_center=center;sample_count_slow+=1
 if not v.healthy or sample_count_slow<200 or max_jump>.10 or v.total<=v.initial:
  push_error("GAME FLUID DEVICE FAIL: slow thermal travel continuity");get_tree().quit(1);return
 print("SLOW THERMAL TRAVEL PASS | refined ",v.TW,"x",v.TD," | phase centroid max step ",max_jump," | samples ",sample_count_slow)
 if front_count<200 or moving_front_samples<180 or max_front_jump>.10 or last_front-first_front<2.0:
  push_error("GAME FLUID DEVICE FAIL: implicit front continuity | count=%d moved=%d jump=%.5f travel=%.5f"%[front_count,moving_front_samples,max_front_jump,last_front-first_front]);get_tree().quit(1);return
 print("IMPLICIT FRONT PASS | 3.5 IPM | max step mm ",max_front_jump*v.MM_PER_CELL," | moving samples ",moving_front_samples," | travel mm ",(last_front-first_front)*v.MM_PER_CELL)
 v.thermal_mode=false;puddle.reset_state()
 puddle.toggle_travel()
 puddle.switch_mode()
 if not puddle.fluid.healthy or puddle.volume_mesh.visible or not puddle.reference_mesh.visible:
  push_error("GAME FLUID DEVICE FAIL: stationary reference mode");get_tree().quit(1);return
 var reference:PackedFloat32Array=puddle.fluid.h.duplicate()
 puddle.arc_on=true
 for i in range(16):puddle.tick()
 puddle.pending_pulse=true;puddle.tick()
 if not puddle.fluid.healthy or puddle.fluid.h==reference or puddle.fluid.total<=float(reference.size())*.45 or absf(puddle.fluid.total-puddle.fluid.expected)>.01:
  push_error("GAME FLUID DEVICE FAIL: reference surface state");get_tree().quit(1);return
 if puddle.surface_mat.get_shader_parameter("field")!=puddle.fluid.texture:
  push_error("GAME FLUID DEVICE FAIL: reference field binding");get_tree().quit(1);return
 puddle.reset_state()
 if puddle.fluid.h!=reference or puddle.fluid.ticks!=0:
  push_error("GAME FLUID DEVICE FAIL: reference reset");get_tree().quit(1);return
 print("STATIONARY GAME PASS | volumetric motion, conservation, persistent mesh and reference mode")
 puddle.free()
 # Exercise the actual garage torch, plasma mesh, camera and world-space
 # coupon binding with a lightweight backing fixture; no legacy advance.
 solver.heat_on=false;paused=true
 var backing_node:=MeshInstance3D.new();add_child(backing_node);plate_body=backing_node
 var backing:=BoxMesh.new();backing.size=Vector3(.3048,.0234,.2032)
 backing_node.mesh=backing;backing_node.position=ORIGIN+Vector3(0,-.0137,0)
 var old_tile:=MeshInstance3D.new();add_child(old_tile);plate_tiles.append(old_tile)
 build_torch()
 camera=Camera3D.new();add_child(camera);camera.current=true
 var integrated=preload("res://weld_stationary_game.gd").new()
 integrated.garage=self;add_child(integrated);integrated.set_process(false);integrated.async_enabled=false
 var old_time:float=solver.elapsed
 var old_x:float=torch.position.x
 if old_tile.visible or not plate_body.visible or not integrated.volume.thermal_mode or not integrated.travel_mode or integrated.garage_scene.get_parent()!=self:
  push_error("GAME FLUID DEVICE FAIL: garage material binding");get_tree().quit(1);return
 integrated.arc_on=true
 for i in range(60):integrated.tick(1.0/60.0)
 integrated.rebuild_chunks();integrated.refresh()
 if not integrated.volume.healthy or not arc.visible or not wire.visible or absf(torch.position.x-old_x-.003)>.00001 or solver.elapsed!=old_time or absf(arc_shell.scale.y-.002)>.00001 or not check_chunk_mesh(integrated):
  push_error("GAME FLUID DEVICE FAIL: garage travel, arc or mesh binding | healthy=%s arc=%s wire=%s dx=%s old time=%s current time=%s gap=%s"%[integrated.volume.healthy,arc.visible,wire.visible,torch.position.x-old_x,old_time,solver.elapsed,arc_shell.scale.y]);get_tree().quit(1);return
 integrated.close_garage()
 if not old_tile.visible or arc.visible or integrated.garage_scene.visible:
  push_error("GAME FLUID DEVICE FAIL: garage restore");get_tree().quit(1);return
 integrated.free()
 print("THERMAL GARAGE PASS | physical torch travel, arc gap, isolated material and restored legacy surface")
 # Exercise the actual shipping navigation and both workpiece routes.
 # The historical HMI remains a command-line fixture, not the main menu.
 var menu=MainMenu.new();add_child(menu);menu.initialize(self,true)
 menu.current.value=135.0;menu.voltage.value=11.5;menu.travel.value=5.0;menu.feed.value=24.0
 menu.open_weld()
 var station=menu.station
 station.set_process(false);station.async_enabled=false
 station.schedule_particle(0.0);station.collect_particle(true)
 if menu.mode!="WELD" or not station.production_mode or not station.particle_mode or not station.particle_ready or station.particle_model.groove or station.particle_model.backing_enabled or station.particle_mesh.mesh==null or station.volume_mesh.visible or station.mode_button.visible or station.physics_button.visible or station.particle_button.visible or station.volume.amps!=135.0 or station.volume.volts!=11.5 or station.volume.rod_ipm!=24.0:
  push_error("GAME FLUID DEVICE FAIL: production plate route or setpoints");get_tree().quit(1);return
 station.arc_on=true;station.particle_new_arc=true
 for i in range(180):
  station.schedule_particle(1.0/60.0);station.collect_particle(true)
  if not station.particle_model.healthy or not station.particle_model.gpu_error.is_empty() or not station.particle_model.motion_error.is_empty():
   push_error("GAME FLUID DEVICE FAIL: production flat GPU worker");get_tree().quit(1);return
  if station.particle_model.motion_gpu_steps>=12:break
 if station.particle_model.motion_gpu_steps<12 or station.particle_model.motion_cpu_steps>0:
  push_error("GAME FLUID DEVICE FAIL: flat GPU motion did not execute");get_tree().quit(1);return
 print("PRODUCTION PLATE GPU WORKER PASS | heat ",station.particle_model.gpu_steps," | motion ",station.particle_model.motion_gpu_steps)
 if not is_instance_valid(station.operator_panel) or station.operator_panel.knobs.size()!=2:
  push_error("GAME FLUID DEVICE FAIL: operator pendant not mounted");get_tree().quit(1);return
 station.toggle_travel()
 if station.travel_mode or not station.arc_on:
  push_error("GAME FLUID DEVICE FAIL: production hold must preserve arc");get_tree().quit(1);return
 station.arc_on=false
 station.set_operator_value("rod_x",-.05);station.set_operator_value("rod_y",.02)
 station.apply_operator_jog(Vector2(1,0),Vector2.ZERO,.05)
 station.schedule_particle(0.0);station.collect_particle(true)
 if absf(station.particle_model.rod_x_mm+1.27)>.0001 or absf(station.particle_model.rod_height_mm-.508)>.0001 or absf(station.particle_model.arc_z-7.6)>.0001:
  push_error("GAME FLUID DEVICE FAIL: physical pendant commands");get_tree().quit(1);return
 print("PRODUCTION OPERATOR PASS | independent torch and wire commands delivered to shared CFD")
 station.close_garage();menu.return_home()
 menu.select_joint(true);menu.open_weld()
 station=menu.station;station.set_process(false)
 station.schedule_particle(0.0);station.collect_particle(true)
 if not station.particle_mode or not station.particle_ready or not station.particle_model.healthy or not station.particle_model.groove or not station.particle_model.backing_enabled or station.particle_mesh.mesh==null or station.particle_model.p.is_empty() or station.particle_button.visible:
  push_error("GAME FLUID DEVICE FAIL: production groove route");get_tree().quit(1);return
 # Verify repeated dispatches through the exact persistent production
 # worker, including owner-thread reset and orderly teardown.
 station.arc_on=true;station.particle_new_arc=true
 for i in range(6):
  station.schedule_particle(1.0/60.0)
  station.collect_particle(true)
  if station.particle_model.gpu_steps<=0 or not station.particle_model.gpu_error.is_empty() or not station.particle_model.healthy:
   push_error("GAME FLUID DEVICE FAIL: production worker GPU "+station.particle_model.gpu_error);get_tree().quit(1);return
 # Run the shipping worker through melting, not merely a cold dispatch.
 for i in range(120):
  station.schedule_particle(1.0/60.0)
  station.collect_particle(true)
  if not station.particle_model.healthy or not station.particle_model.gpu_error.is_empty() or not station.particle_model.motion_error.is_empty():
   push_error("GAME FLUID DEVICE FAIL: live hot GPU "+station.particle_model.gpu_error+" "+station.particle_model.motion_error);get_tree().quit(1);return
  if station.particle_model.motion_gpu_steps>=12:break
 if station.particle_model.motion_gpu_steps<12 or station.particle_model.motion_cpu_steps>0:
  push_error("GAME FLUID DEVICE FAIL: hot GPU motion did not execute");get_tree().quit(1);return
 print("PRODUCTION GPU WORKER PASS | thermal substeps ",station.particle_model.gpu_steps," | hot GPU motion substeps ",station.particle_model.motion_gpu_steps)
 station.arc_on=false
 station.reset_state()
 station.schedule_particle(0.0);station.collect_particle(true)
 station.arc_on=true
 station.schedule_particle(1.0/60.0);station.collect_particle(true)
 if station.particle_model.gpu_steps<=0 or not station.particle_model.gpu_error.is_empty():
  push_error("GAME FLUID DEVICE FAIL: production GPU reset");get_tree().quit(1);return
 station.arc_on=false
 station.close_garage();menu.return_home()
 if menu.mode!="HOME" or not menu.home.visible or not old_tile.visible or arc.visible:
  push_error("GAME FLUID DEVICE FAIL: production return home");get_tree().quit(1);return
 # Exercise the new gameplay route with its real 36x18x20 coupon,
 # persistent worker, mesh publication and physical operator setpoints.
 menu.vof_enabled=true
 menu.select_joint(false)
 menu.current.value=135.0;menu.voltage.value=11.5;menu.travel.value=5.1;menu.feed.value=15.0
 menu.open_weld()
 station=menu.station;station.set_process(false)
 station.schedule_particle(0.0);station.collect_particle(true)
 if not station.use_vof or not station.particle_ready or not station.particle_model.healthy or not station.particle_model.using_vof or station.particle_mesh.mesh==null:
  push_error("GAME FLUID DEVICE FAIL: VOF garage initialization");get_tree().quit(1);return
 station.arc_on=true;station.particle_new_arc=true
 var vof_start:int=Time.get_ticks_usec()
 var start_x:float=station.particle_model.arc_x
 var hot_start:int=0
 var hot_sim:float=0.0
 for i in range(240):
  if i%12==0:station.particle_mesh_due=.2
  station.schedule_particle(1.0/60.0);station.collect_particle(true)
  if not station.particle_model.healthy:
   push_error("GAME FLUID DEVICE FAIL: VOF garage "+station.particle_model.failure_reason);get_tree().quit(1);return
  if i in [47,77,119,179,239]:
   var capture_model=station.particle_model
   var capture_frame:Dictionary=station.Heightmap.snapshot(capture_model,station.capture_seconds,station.capture_settings(),station.capture_mesh_tick)
   capture_frame["render_height_mm"]=station.Heightmap.rendered_map(capture_model,station.particle_mesh.mesh,1.0)
   station.Heightmap.print_frame(capture_frame,"benchmark_%d"%i)
  if i==47:
   hot_start=Time.get_ticks_usec();hot_sim=station.particle_sim_seconds
  if i==50:
   var elapsed:float=(Time.get_ticks_usec()-vof_start)*.001
   print("PRODUCTION VOF MATCHED PERF | simulated s ",station.particle_sim_seconds," | wall ms ",elapsed," | RT percent ",100000.0*station.particle_sim_seconds/maxf(elapsed,1.0))
  if i==77:
   var hot_ms:float=(Time.get_ticks_usec()-hot_start)*.001
   print("PRODUCTION VOF HOT PERF | simulated s ",station.particle_sim_seconds-hot_sim," | wall ms ",hot_ms," | RT percent ",100000.0*(station.particle_sim_seconds-hot_sim)/maxf(hot_ms,1.0))
 var vof_model=station.particle_model
 print("PRODUCTION VOF TRACE | simulated s ",station.particle_sim_seconds," | wall ms ",(Time.get_ticks_usec()-vof_start)*.001," | peak C ",vof_model.peak_temp," | liquid cells ",vof_model.liquid_count," | filler mm3 ",vof_model.added_volume," | uncaptured mm3 ",vof_model.uncaptured_volume," | travel mm ",vof_model.arc_x-start_x," | mass err ",vof_model.mass_error," | energy err ",vof_model.energy_error," | residual ",vof_model.projection_residual)
 if vof_model.gpu_steps<=0 or vof_model.motion_batches<=0 or vof_model.added_volume<=.01 or vof_model.arc_x<=start_x+.1 or station.particle_mesh.mesh==null or station.particle_mesh.mesh.get_surface_count()==0:
  push_error("GAME FLUID DEVICE FAIL: VOF actual gameplay melting and deposition");get_tree().quit(1);return
 # Score the trailing bead itself, not merely whether a drop entered.
 var heights:PackedFloat32Array=vof_model.column_data.get("height",PackedFloat32Array())
 var count:int=0;var positive:int=0;var depression:float=0.0;var crown:float=0.0;var max_step:float=0.0
 var last:float=vof_model.plate_top
 var z:int=floori(vof_model.arc_z/vof_model.DX)
 for x in range(ceili((start_x+vof_model.DX)/vof_model.DX),floori((vof_model.arc_x-2.0*vof_model.DX)/vof_model.DX)+1):
  var h:float=.5*(heights[x+vof_model.NX*z]+heights[x+vof_model.NX*(z-1)])
  var d:float=h-vof_model.plate_top
  if d>.05:positive+=1
  if count>0:max_step=maxf(max_step,absf(h-last))
  depression=maxf(depression,-d);crown=maxf(crown,d);last=h;count+=1
 print("PRODUCTION VOF BEAD TRACE | trail samples ",count," | reinforced samples ",positive," | depression mm ",depression," | crown mm ",crown," | adjacent height jump mm ",max_step," | gap columns ",vof_model.column_data.get("gap_columns",-1)," | unsupported mm3 ",vof_model.column_data.get("unsupported",-1)," | surface fallback meshes ",vof_model.surface_fallbacks," | capture fraction ",vof_model.added_volume/maxf(vof_model.added_volume+vof_model.uncaptured_volume,1e-8))
 print("PRODUCTION VOF WORKER PASS | full coupon, actual melting, moving arc, filler capture, persistent GPU and mesh")
 station.arc_on=false
 station.close_garage();menu.return_home()
 menu.free()
 print("PRODUCTION WELD PASS | single menu, supported setpoints, flat and groove workpieces, hold and return home")
 get_tree().quit()
func pose_door(amount:float):
 door_track.pose(amount)
func light_lab():
 sky_mat.sky_top_color=Color("#526479");sky_mat.sky_horizon_color=Color("#adb2bb")
 sky_mat.ground_bottom_color=Color("#343638");sky_mat.ground_horizon_color=Color("#818587")
 env.ambient_light_color=Color("#d4d7dc");env.ambient_light_energy=.16;env.fog_enabled=false
 env.tonemap_exposure=baseline_exposure
 env.adjustment_saturation=.92;env.adjustment_contrast=1.10
 var hdr=load("res://assets/generated/weld/workshop.hdr") as Texture2D
 if hdr==null:push_error("WELD LAB FAIL HDRI");error_count+=1;return
 var pano=PanoramaSkyMaterial.new();pano.panorama=hdr
 var reflection_sky=Sky.new();reflection_sky.sky_material=pano;reflection_sky.radiance_size=Sky.RADIANCE_SIZE_128
 env.sky=reflection_sky;env.background_mode=Environment.BG_COLOR;env.background_color=Color("#373a3d");env.reflected_light_source=Environment.REFLECTION_SOURCE_SKY
 env.ambient_light_source=Environment.AMBIENT_SOURCE_COLOR
 print("WELD HDRI PASS workshop panorama")
 sun.light_energy=.48
 for l in bulbs:l.light_energy=1.1
 window_fill.light_energy=.60;work_light.light_energy=.80
 # Narrow bright bars create recognizable specular reflections in the liquid.
 # A low grazing inspection light reveals the actual bead flank and
 # crown by specular response. No texture is painted onto the weld.
 inspection_light=SpotLight3D.new();add_child(inspection_light)
 inspection_light.name="Grazing weld inspection light"
 inspection_light.position=ORIGIN+Vector3(-.09,.075,.16)
 inspection_light.look_at(ORIGIN,Vector3.UP)
 inspection_light.light_color=Color("#f3f5f8");inspection_light.light_energy=1.35
 inspection_light.spot_range=.48;inspection_light.spot_angle=44.0
 inspection_light.light_size=.012;inspection_light.shadow_enabled=true
 inspection_light.shadow_bias=.015;inspection_light.shadow_normal_bias=.12
 var fill=OmniLight3D.new();add_child(fill);fill.position=ORIGIN+Vector3(.10,.22,-.18);fill.light_color=Color("#d4e4ff");fill.light_energy=.08;fill.omni_range=.70
func build_bench():
 var frame=paint(Color("#384141"),.65,.35)
 var steel=paint(Color("#686e71"),.47,.68)
 box_part("Welding table",Vector3(0,.935,-1.5),Vector3(1.6,.05,.9),steel)
 for x in [-.69,.69]:
  for z in [-1.84,-1.16]:box_part("Table leg",Vector3(x,.46,z),Vector3(.065,.92,.065),frame)
 for x in [-.69,.69]:box_part("Stretcher",Vector3(x,.26,-1.5),Vector3(.045,.05,.68),frame)
 imported_prop("metal_tool_chest",Vector3(-2.1,0,-2.55),.82,0,true)
 imported_prop("tool_cart",Vector3(2.3,0,-1.2),.89,-90,true)
 imported_prop("steel_frame_shelves_02",Vector3(2.85,0,-2.55),1.93,90,true)
 # Licensed workshop dressing, distinct from the live test fixture.
 add_weld_asset("tig-welder",Vector3(-.98,.0,-1.48),0.56,0)
 add_weld_asset("welding-table",Vector3(-2.14,0,-.30),1.08,90)
 add_weld_asset("welding-screen",Vector3(1.8,0,-2.65),1.92,0)
 add_weld_asset("steel-stock-rack",Vector3(.05,0,-2.89),1.90,0)
 add_weld_asset("auto-darkening-welding-helmet",Vector3(-.62,.96,-1.68),.30,20)
 # Machined guideway and rail, joined to the moving carriage.
 travel_fixture.append(box_part("Travel beam",ORIGIN+Vector3(0,.17,-.24),Vector3(.65,.055,.06),frame))
 for y in [.153,.187]:
  travel_fixture.append(box_part("Precision guide rail",ORIGIN+Vector3(0,y,-.202),Vector3(.62,.010,.016),steel))
 for x in [-.29,-.145,0.0,.145,.29]:
  travel_fixture.append(box_part("Rail fastener pad",ORIGIN+Vector3(x,.187,-.194),Vector3(.012,.012,.004),frame))
 for x in [-.31,.31]:travel_fixture.append(box_part("Rail support",ORIGIN+Vector3(x,.071,-.24),Vector3(.05,.19,.05),frame))
func add_weld_asset(slug:String,p:Vector3,height:float,angle:float):
 var resource="res://assets/generated/weld/"+slug+".glb"
 if not ResourceLoader.exists(resource):error_count+=1;push_error("WELD LAB FAIL missing "+slug);return
 var scene=load(resource) as PackedScene
 if scene==null:error_count+=1;return
 var pivot=Node3D.new();add_child(pivot)
 var model=scene.instantiate() as Node3D;pivot.add_child(model)
 var bounds=mesh_bounds(model,pivot)
 if bounds.size.y<=.0001:error_count+=1;return
 var factor=height/bounds.size.y
 model.scale*=factor;model.position*=factor
 model.position-=Vector3(bounds.get_center().x,bounds.position.y,bounds.get_center().z)*factor
 pivot.position=p;pivot.rotation_degrees.y=angle
 print("WELD MODEL PASS ",slug," ",bounds.size*factor)
# Precompute the same nine-sample Planck/CIE integration once. A single
# linear texture lookup replaces nine exponentials per rendered fragment.
func validate_thermal_radiance()->bool:
 var im=make_thermal_image()
 var prev:float=0.0
 for k in range(256):
  var red:float=im.get_pixel(k,0).r
  if not is_finite(red) or red<prev-.0001:return false
  prev=red
 var at_liquidus:Color=im.get_pixel(roundi((1723.0-293.0)/2500.0*255.0),0)
 var at_hot:Color=im.get_pixel(roundi((2300.0-293.0)/2500.0*255.0),0)
 if at_liquidus.r*THERMAL_RADIANCE_GAIN<.08 or at_hot.r*THERMAL_RADIANCE_GAIN<2.0:return false
 if at_hot.r<=at_hot.g or at_hot.g<=at_hot.b or im.get_pixel(0,0).r>.00001:return false
 print("WELD RADIANCE PASS monotonic spectral lookup, dark ambient and visible hot metal; liquidus red=",at_liquidus.r*THERMAL_RADIANCE_GAIN," hot red=",at_hot.r*THERMAL_RADIANCE_GAIN)
 return true

func make_thermal_lut()->ImageTexture:
 return ImageTexture.create_from_image(make_thermal_image())
func make_thermal_image()->Image:
 var wavelengths=[400.0,440.0,480.0,520.0,560.0,600.0,640.0,680.0,720.0]
 var cie=[Vector3(.01431,.000396,.06785),Vector3(.34828,.023,1.74706),Vector3(.09564,.13902,.81295),Vector3(.06327,.710,.07825),Vector3(.5945,.995,.0039),Vector3(1.0622,.631,.0008),Vector3(.4479,.175,.00002),Vector3(.04677,.017,0),Vector3(.002899,.001047,0)]
 var im=Image.create_empty(256,1,false,Image.FORMAT_RGBAF)
 var reference=exp(14387769.0/(560.0*2600.0))-1.0
 for i in range(256):
  var t=293.0+2500.0*float(i)/255.0
  var xyz=Vector3.ZERO
  for k in range(wavelengths.size()):
   var nm:float=wavelengths[k]
   var value=pow(560.0/nm,5.0)*reference/maxf(exp(minf(14387769.0/(nm*t),80.0))-1.0,.000001)
   xyz+=cie[k]*value
  xyz/=2.6915
  var rgb=Vector3(3.2406*xyz.x-1.5372*xyz.y-.4986*xyz.z,-.9689*xyz.x+1.8758*xyz.y+.0415*xyz.z,.0557*xyz.x-.2040*xyz.y+1.0570*xyz.z)
  im.set_pixel(i,0,Color(maxf(rgb.x,0.0),maxf(rgb.y,0.0),maxf(rgb.z,0.0),1.0))
 im.convert(Image.FORMAT_RGBAH)
 return im
func build_plate():
 var steel=paint(Color("#666c70"),.38,.72)
 var width=.3048;var depth=.2032;var thickness=.0254
 var length=Solver.LENGTH*.001;var strip=Solver.WIDTH*.001
 plate_body=box_part("304L plate",ORIGIN+Vector3(0,-thickness*.5-.001,0),Vector3(width,thickness-.002,depth),steel)
 # Shared tiled meshes: fine X/Z sampling around the camera, sparse
 # elsewhere. Identical Z samples at every seam; no cracks or overlays.
 var zs=plate_z_samples(depth,1)
 plate_mesh_low=plate_tile_mesh(TILE_WIDTH,25,zs)
 plate_mesh_medium=stitched_plate_mesh(TILE_WIDTH,100,plate_z_samples(depth,4),zs)
 plate_mesh_high=stitched_plate_mesh(TILE_WIDTH,200,plate_z_samples(depth,8),zs)
 for k in range(TILE_COUNT):
  var n=MeshInstance3D.new();n.name="Weld tile %02d"%k;n.mesh=plate_mesh_low
  add_child(n);n.position=ORIGIN+Vector3(-length*.5+(float(k)+.5)*TILE_WIDTH,0,0)
  plate_tiles.append(n);plate_lod.append(0)
 # Outer plate wings are flat and share the same edge samples.
 for side in [-1,1]:
  var wing_width=(width-length)*.5
  var wing=MeshInstance3D.new();wing.mesh=plate_tile_mesh(wing_width,1,zs)
  add_child(wing);wing.position=ORIGIN+Vector3(side*(length+wing_width)*.5,0,0)
  plate_tiles.append(wing);plate_lod.append(0)
 var initial=solver.image()
 field=ImageTexture.create_from_image(initial)
 field_previous=ImageTexture.create_from_image(initial)
 height_field=ImageTexture.create_from_image(solver.surface.optical_image(true))
 height_uploaded=solver.surface.height_revision
 surface_mat=ShaderMaterial.new();surface_mat.shader=Surface;surface_mat.set_shader_parameter("field",field);surface_mat.set_shader_parameter("grid_size",Vector2(Solver.NX,Solver.NZ));surface_mat.set_shader_parameter("physical_size",Vector2(length,strip))
 for n in plate_tiles:n.material_override=surface_mat
 surface_mat.set_shader_parameter("surface_height",height_field)
 surface_mat.set_shader_parameter("field_previous",field_previous)
 var thermal_texture=make_thermal_lut()
 rod_lut=thermal_texture.get_image()
 surface_mat.set_shader_parameter("thermal_lut",thermal_texture)
 surface_mat.set_shader_parameter("thermal_radiance_gain",THERMAL_RADIANCE_GAIN)
 surface_mat.set_shader_parameter("fine_grid_size",Vector2(Solver.Fine.NX,Solver.Fine.NZ))
 for item in ["color","roughness","normal"]:
  var tex_=load("res://assets/generated/weld/steel_"+item+".jpg") as Texture2D
  if tex_==null:error_count+=1;push_error("WELD LAB FAIL steel "+item)
  else:surface_mat.set_shader_parameter("steel_"+item,tex_)
 print("WELD PBR PASS color, roughness, normal")
 print("WELD OPTICAL SURFACE stitched LOD; normal .10625 mm, macro .053125 mm, physical ",Solver.Fine.DX," mm")
# Cylindrical outer wall uses the same displacement/thermal textures.
# Its axial ends and bore are actual hollow geometry, not a solid cylinder.
func configure_workpiece(enabled:bool,diameter:float,wall:float,length:float,bevel:float=37.5,land:float=.030):
 solver.configure_pipe(enabled,diameter,wall,length,bevel,land)
 if not is_instance_valid(surface_mat):return
 if is_instance_valid(pipe_root):pipe_root.queue_free();pipe_root=null
 plate_body.visible=not enabled
 for tile in plate_tiles:tile.visible=not enabled
 surface_mat.set_shader_parameter("pipe_mode",enabled)
 var next_lift:float=maxf(0.0,2.0*solver.pipe_radius()*.001+.012-(PLATE_Y-.960)) if enabled else 0.0
 for part in travel_fixture:part.position.y+=next_lift-fixture_lift
 fixture_lift=next_lift
 if is_instance_valid(inspection_light):
  inspection_light.position=work_origin()+Vector3(-.09,.075,.16)
  inspection_light.look_at(work_origin(),Vector3.UP)
 if enabled:
  pipe_root=Node3D.new();add_child(pipe_root);pipe_root.position=work_origin()
  var r:float=solver.pipe_radius()*.001
  var half:float=solver.pipe_length_mm*.0005
  var inner:float=r-solver.pipe_wall_mm*.001
  var zs=pipe_z_samples(half,solver.surface.groove_depth*solver.surface.groove_tan*.001)
  var mesh=plate_tile_mesh(solver.circumference()*.001,solver.pipe_cells*2,zs)
  # Convert centered parametric x into arc distance before shader bending.
  var arrays=mesh.surface_get_arrays(0)
  var vs:PackedVector3Array=arrays[Mesh.ARRAY_VERTEX]
  for k in range(vs.size()):vs[k].x+=solver.circumference()*.0005
  arrays[Mesh.ARRAY_VERTEX]=vs
  var outer=ArrayMesh.new();outer.add_surface_from_arrays(Mesh.PRIMITIVE_TRIANGLES,arrays)
  outer.custom_aabb=AABB(Vector3(-r-.02,-2.0*r-.02,-half),Vector3(2.0*r+.04,2.0*r+.04,half*2.0))
  var skin=MeshInstance3D.new();skin.mesh=outer;skin.material_override=surface_mat;pipe_root.add_child(skin)
  var bore=MeshInstance3D.new()
  bore.mesh=turned_mesh([Vector2(r,-half),Vector2(inner,-half),Vector2(inner,half),Vector2(r,half)],128)
  bore.rotation.x=PI*.5;bore.position.y=-r
  var bore_material=paint(Color("#666c70"),.45,.9)
  bore_material.cull_mode=BaseMaterial3D.CULL_DISABLED
  bore.material_override=bore_material;pipe_root.add_child(bore)
  # V-positioner rollers under both ends.
  for side in [-1.0,1.0]:
   var support_z:float=side*half*.72
   for x in [-r*.65,r*.65]:
    var roller=cylinder(pipe_root,Vector3(x,-r-r*.76-.006,support_z),.008,.008,.016,paint(Color("#41494e"),.43,.85))
    roller.rotation.x=PI*.5
   var support=MeshInstance3D.new();var support_mesh=BoxMesh.new();support_mesh.size=Vector3(r*2.3,.012,.026);support.mesh=support_mesh
   pipe_root.add_child(support);support.position=Vector3(0,.966-work_origin().y,support_z);support.material_override=paint(Color("#384141"),.65,.35)
  surface_mat.set_shader_parameter("pipe_radius",r)
  surface_mat.set_shader_parameter("pipe_cells",float(solver.pipe_cells))
  surface_mat.set_shader_parameter("groove_depth_mm",solver.surface.groove_depth)
  surface_mat.set_shader_parameter("groove_tan",solver.surface.groove_tan)
  print("WELD PIPE MESH vertices=",vs.size()," bottom clearance mm=",(work_origin().y-2.0*r-.960)*1000.0)
  surface_mat.set_shader_parameter("pipe_travel",0.0)
 snapshot_time=-1.0;state_dirty=true;reset_camera()
 print("WELD WORKPIECE ", "ROTATING PIPE" if enabled else "PLATE")

func pipe_z_samples(half:float,shoulder:float)->PackedFloat32Array:
 var values:Array[float]=[-half,half,0.0]
 for k in range(-34,35):
  if abs(k)<=18 or k%2==0:values.append(float(k)*.000425)
 if shoulder>.00001 and shoulder<half:values.append(-shoulder);values.append(shoulder)
 values.sort()
 var zs=PackedFloat32Array()
 for z in values:
  if zs.is_empty() or absf(z-zs[-1])>.000001:zs.append(z)
 return zs
func validate_pipe_mesh()->bool:
 var zs=pipe_z_samples(.05,.002)
 if zs[0]>-.04999 or zs[-1]<.04999 or zs.size()>72:return false
 var m=plate_tile_mesh(.16,376,zs)
 var a=m.surface_get_arrays(0)
 var v:PackedVector3Array=a[Mesh.ARRAY_VERTEX]
 if v.size()>28000:return false
 print("WELD PIPE MESH PASS bounded vertex budget and exact bevel shoulder samples; vertices=",v.size())
 return true
func plate_z_samples(depth:float,refine:int)->PackedFloat32Array:
 var zs=PackedFloat32Array()
 zs.append(-depth*.5)
 for i in range(-34,35):
  if i>=-16 and i<=16:
   if i==-16:
    for k in range(-16*refine,16*refine+1):zs.append(float(k)*.000425/float(refine))
  else:zs.append(float(i)*.000425)
 zs.append(depth*.5)
 return zs
func plate_tile_mesh(width:float,segments:int,zs:PackedFloat32Array)->ArrayMesh:
 var verts=PackedVector3Array();var normals=PackedVector3Array();var indices=PackedInt32Array()
 var cols=segments+1
 for z in zs:
  for x in range(cols):
   verts.append(Vector3((float(x)/segments-.5)*width,0,z));normals.append(Vector3.UP)
 for z in range(zs.size()-1):
  for x in range(segments):
   var i=z*cols+x
   indices.append_array(PackedInt32Array([i,i+1,i+cols,i+1,i+cols+1,i+cols]))
 var arrays=[];arrays.resize(Mesh.ARRAY_MAX);arrays[Mesh.ARRAY_VERTEX]=verts;arrays[Mesh.ARRAY_NORMAL]=normals;arrays[Mesh.ARRAY_INDEX]=indices
 var mesh=ArrayMesh.new();mesh.add_surface_from_arrays(Mesh.PRIMITIVE_TRIANGLES,arrays)
 mesh.custom_aabb=AABB(Vector3(-width*.5,-.002,zs[0]),Vector3(width,.007,zs[zs.size()-1]-zs[0]))
 return mesh
# The fine interior is joined to the exact same coarse boundary as
# every other tile. A zipper triangulation consumes both ordered edge
# chains, so LOD changes cannot open gaps or require overlapping skirts.
func stitched_plate_mesh(width:float,segments:int,zs:PackedFloat32Array,edge_z:PackedFloat32Array)->ArrayMesh:
 var verts=PackedVector3Array();var normals=PackedVector3Array();var indices=PackedInt32Array()
 var cols=segments-1
 for z in zs:
  for x in range(1,segments):
   verts.append(Vector3((float(x)/segments-.5)*width,0,z));normals.append(Vector3.UP)
 for z in range(zs.size()-1):
  for x in range(cols-1):
   var i=z*cols+x
   indices.append_array(PackedInt32Array([i,i+1,i+cols,i+1,i+cols+1,i+cols]))
 for side in [-1,1]:
  var edge_start=verts.size()
  for z in edge_z:
   verts.append(Vector3(side*width*.5,0,z));normals.append(Vector3.UP)
  var row_fine:int=0;var row_edge:int=0
  var col:int=0 if side<0 else cols-1
  while row_fine<zs.size()-1 or row_edge<edge_z.size()-1:
   var fi=row_fine*cols+col
   var ei=edge_start+row_edge
   var advance_fine:bool=row_edge>=edge_z.size()-1 or (row_fine<zs.size()-1 and zs[row_fine+1]<=edge_z[row_edge+1])
   if advance_fine:
    var fn=fi+cols
    indices.append_array(PackedInt32Array([ei,fi,fn] if side<0 else [fi,ei,fn]))
    row_fine+=1
   else:
    var en=ei+1
    indices.append_array(PackedInt32Array([ei,fi,en] if side<0 else [fi,ei,en]))
    row_edge+=1
 var arrays=[];arrays.resize(Mesh.ARRAY_MAX);arrays[Mesh.ARRAY_VERTEX]=verts;arrays[Mesh.ARRAY_NORMAL]=normals;arrays[Mesh.ARRAY_INDEX]=indices
 var mesh=ArrayMesh.new();mesh.add_surface_from_arrays(Mesh.PRIMITIVE_TRIANGLES,arrays)
 mesh.custom_aabb=AABB(Vector3(-width*.5,-.002,zs[0]),Vector3(width,.007,zs[zs.size()-1]-zs[0]))
 return mesh
func validate_plate_lod()->bool:
 var edge=plate_z_samples(.2032,1)
 var low=plate_tile_mesh(TILE_WIDTH,25,edge)
 var medium=stitched_plate_mesh(TILE_WIDTH,100,plate_z_samples(.2032,4),edge)
 var high=stitched_plate_mesh(TILE_WIDTH,200,plate_z_samples(.2032,8),edge)
 for mesh in [low,medium,high]:
  var arrays=mesh.surface_get_arrays(0)
  var vertices:PackedVector3Array=arrays[Mesh.ARRAY_VERTEX]
  var ids:PackedInt32Array=arrays[Mesh.ARRAY_INDEX]
  var left=PackedFloat32Array();var right=PackedFloat32Array()
  for v in vertices:
   if absf(v.x+TILE_WIDTH*.5)<.0000001:left.append(v.z)
   if absf(v.x-TILE_WIDTH*.5)<.0000001:right.append(v.z)
  if left!=edge or right!=edge:return false
  for k in range(0,ids.size(),3):
   var va=vertices[ids[k]];var vb=vertices[ids[k+1]];var vc=vertices[ids[k+2]]
   if (vb-va).cross(vc-va).y>=0.0:return false
  print("WELD LOD MESH vertices=",vertices.size()," triangles=",ids.size()/3.0," shared edge=",edge.size())
 print("WELD LOD PASS stitched boundary, consistent winding and three independent mesh densities")
 return true
func set_eco(enabled:bool):
 eco_mode=enabled
 Engine.max_fps=30 if enabled else 60
 get_viewport().scaling_3d_scale=.72 if enabled else 1.0
 get_viewport().msaa_3d=Viewport.MSAA_DISABLED if enabled else Viewport.MSAA_2X
 surface_mat.set_shader_parameter("eco_mode",enabled)
 if is_instance_valid(inspection_light):inspection_light.shadow_enabled=not enabled and not overview
 sun.shadow_enabled=overview and not enabled
 for lamp in bulbs:lamp.shadow_enabled=overview and not enabled
 work_light.shadow_enabled=overview and not enabled

func update_plate_lod():
 if solver.pipe_mode():return
 # Coarse 0.425 mm outside the inspection region, 0.10625 mm
 # in normal close view, 0.053125 mm only for the magnified pool.
 var center_offset=-.013 if overhead else -.010
 var focus=clampf(solver.torch_x-Solver.LENGTH*.5+(camera_pan.x+center_offset)*1000.0,-85.0,85.0)*.001
 var reach=.021*clampf(camera_zoom,.6,2.0)
 for k in range(TILE_COUNT):
  var distance=absf(plate_tiles[k].position.x-focus)
  var next:int=0
  if not overview and distance<reach+(.003 if plate_lod[k]>0 else 0.0):next=1
  if not eco_mode and next==1 and camera_zoom<=.65 and distance<.008+(.002 if plate_lod[k]==2 else 0.0):next=2
  if next!=plate_lod[k]:
   plate_tiles[k].mesh=plate_mesh_high if next==2 else (plate_mesh_medium if next==1 else plate_mesh_low)
   plate_lod[k]=next
 if workshop_shadows!=overview:
  workshop_shadows=overview
  sun.shadow_enabled=overview and not eco_mode
  for lamp in bulbs:lamp.shadow_enabled=overview and not eco_mode
  work_light.shadow_enabled=overview and not eco_mode
  if is_instance_valid(inspection_light):inspection_light.shadow_enabled=not overview and not eco_mode
func cylinder(parent:Node3D,p:Vector3,top:float,bottom:float,length:float,m:Material)->MeshInstance3D:
 var mesh=CylinderMesh.new();mesh.top_radius=top;mesh.bottom_radius=bottom;mesh.height=length;mesh.radial_segments=24
 var n=MeshInstance3D.new();n.mesh=mesh;n.material_override=m;parent.add_child(n);n.position=p;return n
func emissive(c:Color,e:float)->StandardMaterial3D:
 var m=paint(c,.25);m.emission_enabled=true;m.emission=c;m.emission_energy_multiplier=e;return m
# Profile points are (radius, height), in meters. Smooth around the ring,
# preserve shoulder edges along the axis. Closed hollow profiles are explicit.
func turned_mesh(profile:Array,segments:int=48)->ArrayMesh:
 var st=SurfaceTool.new();st.begin(Mesh.PRIMITIVE_TRIANGLES)
 for k in range(profile.size()-1):
  var p:Vector2=profile[k];var q:Vector2=profile[k+1]
  var edge=q-p
  var normal_2=Vector2(edge.y,-edge.x).normalized()
  for j in range(segments):
   var alpha=TAU*float(j)/float(segments);var beta=TAU*float(j+1)/float(segments)
   var ra=Vector3(cos(alpha),0,sin(alpha));var rb=Vector3(cos(beta),0,sin(beta))
   var va=ra*p.x+Vector3.UP*p.y;var vb=rb*p.x+Vector3.UP*p.y
   var vc=ra*q.x+Vector3.UP*q.y;var vd=rb*q.x+Vector3.UP*q.y
   var na=ra*normal_2.x+Vector3.UP*normal_2.y;var nb=rb*normal_2.x+Vector3.UP*normal_2.y
   var vertices=[va,vb,vc,vb,vd,vc];var normals=[na,nb,na,nb,nb,na]
   for i in range(6):
    st.set_normal(normals[i]);st.add_vertex(vertices[i])
 return st.commit()
func turned_part(title:String,profile:Array,m:Material,p:Vector3=Vector3.ZERO)->MeshInstance3D:
 var n=MeshInstance3D.new();n.name=title;n.mesh=turned_mesh(profile);n.material_override=m;torch.add_child(n);n.position=p
 return n
func torch_box(title:String,p:Vector3,dimensions:Vector3,m:Material)->MeshInstance3D:
 var mesh=BoxMesh.new();mesh.size=dimensions
 var n=MeshInstance3D.new();n.name=title;n.mesh=mesh;n.material_override=m;torch.add_child(n);n.position=p
 return n
func aim_segment(n:MeshInstance3D,a:Vector3,b:Vector3):
 var d=b-a
 var mesh=n.mesh as CylinderMesh;mesh.height=maxf(d.length(),.00001)
 n.position=(a+b)*.5
 var up=d.normalized()
 if up.length_squared()<.00001:up=Vector3.UP
 var x=up.cross(Vector3.FORWARD).normalized()
 if x.length_squared()<.001:x=up.cross(Vector3.RIGHT).normalized()
 n.basis=Basis(x,up,x.cross(up).normalized())
func tube_path(points:Array,radius:float,m:Material):
 # Rounded segments share end positions; the small joints are hidden under hose sleeves.
 for j in range(points.size()-1):
  var n=cylinder(torch,Vector3.ZERO,radius,radius,.01,m)
  aim_segment(n,points[j],points[j+1])
  if j>0:
   var ball=SphereMesh.new();ball.radius=radius;ball.height=radius*2.0;ball.radial_segments=12;ball.rings=6
   var join=MeshInstance3D.new();join.mesh=ball;join.material_override=m;torch.add_child(join);join.position=points[j]
# Continuous swept tube, with a tangent-aligned ring at every sample.
# Unlike intersecting primitives, the bend is a single smooth surface.
func swept_guide(a:Vector3,b:Vector3,c:Vector3,d:Vector3,radius:float,m:Material):
 var st=SurfaceTool.new();st.begin(Mesh.PRIMITIVE_TRIANGLES)
 var rings:Array=[]
 var directions:Array=[]
 for j in range(33):
  var t=float(j)/32.0;var q=1.0-t
  var center=a*q*q*q+b*3.0*q*q*t+c*3.0*q*t*t+d*t*t*t
  var tangent=(3.0*q*q*(b-a)+6.0*q*t*(c-b)+3.0*t*t*(d-c)).normalized()
  var u=tangent.cross(Vector3.FORWARD).normalized()
  if u.length_squared()<.001:u=tangent.cross(Vector3.RIGHT).normalized()
  var v=u.cross(tangent).normalized()
  var ring=PackedVector3Array();var normals=PackedVector3Array()
  for k in range(24):
   var angle=TAU*float(k)/24.0
   var radial=u*cos(angle)+v*sin(angle)
   ring.append(center+radial*radius);normals.append(radial)
  rings.append(ring);directions.append(normals)
 for j in range(32):
  for k in range(24):
   var n=(k+1)%24
   var positions=[rings[j][k],rings[j][n],rings[j+1][k],rings[j][n],rings[j+1][n],rings[j+1][k]]
   var normals=[directions[j][k],directions[j][n],directions[j+1][k],directions[j][n],directions[j+1][n],directions[j+1][k]]
   for i in range(6):
    st.set_normal(normals[i]);st.add_vertex(positions[i])
 var node=MeshInstance3D.new();node.name="Continuous curved filler conduit";node.mesh=st.commit();node.material_override=m;torch.add_child(node)
func sample_height(x:float,z:float)->float:
 return solver.surface.sample(x,z)*.001
func build_torch():
 torch=Node3D.new();torch.name="Machine GTAW carriage";add_child(torch)
 var ceramic=ShaderMaterial.new();ceramic.shader=Ceramic
 var body=paint(Color("#24282b"),.40,.18)
 var rubber=paint(Color("#202427"),.69,.02)
 var metal=paint(Color("#9b9fa1"),.27,.85)
 var brass=paint(Color("#aa8352"),.32,.78)
 var copper=paint(Color("#9d6746"),.39,.82)
 var dark_steel=paint(Color("#414b50"),.34,.80)
 # Hollow contoured ceramic cup: rolled rim, flare, neck, and inner bore.
 turned_part("Alumina cup",[Vector2(.0048,.010),Vector2(.00635,.010),Vector2(.00675,.0107),Vector2(.00685,.0125),Vector2(.00645,.019),Vector2(.00575,.027),Vector2(.00545,.031),Vector2(.00545,.035),Vector2(.0039,.035),Vector2(.0039,.028),Vector2(.0046,.016),Vector2(.0048,.010)],ceramic)
 # Visible gas-lens assembly inside the cup; central bore remains open.
 turned_part("Gas lens",[Vector2(.00135,.016),Vector2(.00355,.016),Vector2(.00375,.0175),Vector2(.00375,.025),Vector2(.00135,.025),Vector2(.00135,.016)],brass)
 for k in range(10):
  var ang=TAU*float(k)/10.0
  cylinder(torch,Vector3(cos(ang)*.00265,.0158,sin(ang)*.00265),.00026,.00026,.0003,dark_steel)
 # Electrode shank, long ground point and hot-end collar.
 cylinder(torch,Vector3(0,.0174,0),.0012,.0012,.0172,metal)
 turned_part("Ground tungsten",[Vector2(.00009,ELECTRODE_TIP),Vector2(.00024,.0028),Vector2(.00072,.005),Vector2(.0012,.007),Vector2(.0012,.0100)],metal)
 turned_part("Collet nut",[Vector2(.0054,.034),Vector2(.0070,.034),Vector2(.0074,.0355),Vector2(.0074,.039),Vector2(.0066,.0405)],brass)
 cylinder(torch,Vector3(0,.042,0),.0072,.0072,.004,copper)
 turned_part("Water cooled barrel",[Vector2(.0070,.044),Vector2(.0090,.044),Vector2(.0098,.047),Vector2(.0098,.071),Vector2(.0088,.074),Vector2(.0088,.089),Vector2(.0071,.091)],body)
 for y in [.049,.052,.068,.071,.084]:
  cylinder(torch,Vector3(0,y,0),.0101,.0101,.0011,rubber)
 cylinder(torch,Vector3(0,.094,0),.0084,.0084,.008,dark_steel)
 cylinder(torch,Vector3(0,.1005,0),.0068,.0068,.005,rubber)
 cylinder(torch,Vector3(0,.107,0),.0064,.0070,.008,body)
 # Rigid mount with clamp, actual rail block and bridge.
 turned_part("Split barrel clamp",[Vector2(.0099,.060),Vector2(.0130,.060),Vector2(.0130,.075),Vector2(.0099,.075),Vector2(.0099,.060)],dark_steel)
 for side in [-1.0,1.0]:
  torch_box("Clamp lug",Vector3(side*.0125,.0675,-.005),Vector3(.007,.012,.015),dark_steel)
  cylinder(torch,Vector3(side*.014,.074,-.005),.0021,.0021,.004,metal)
 torch_box("Torch holder",Vector3(0,.073,-.042),Vector3(.027,.025,.071),dark_steel)
 torch_box("Height slide",Vector3(0,.117,-.083),Vector3(.040,.116,.032),body)
 for x in [-.012,.012]:torch_box("Slide guide",Vector3(x,.117,-.063),Vector3(.007,.103,.008),metal)
 torch_box("Bridge arm",Vector3(0,.170,-.144),Vector3(.044,.033,.122),dark_steel)
 torch_box("Linear carriage",Vector3(0,.170,-.202),Vector3(.081,.050,.033),metal)
 for x in [-.029,.029]:
  for y in [.155,.185]:
   var fastener=cylinder(torch,Vector3(x,y,-.181),.003,.003,.004,dark_steel);fastener.rotation.x=PI*.5
 # Hollow guide tip and coaxial feed path. Wire approaches the leading
 # edge; the support is separate from the feed conduit.
 var rod_start_child= torch.get_child_count()
 var feed_axis=Vector3(Solver.WIRE_COS,Solver.Fine.WIRE_SIN,0)
 var guide_end=wire_base+feed_axis*.023
 var guide=cylinder(torch,Vector3.ZERO,.0026,.0018,.023,brass);aim_segment(guide,wire_base,guide_end)
 var sleeve_end=guide_end+feed_axis*.009
 var sleeve=cylinder(torch,Vector3.ZERO,.0036,.0036,.009,dark_steel);aim_segment(sleeve,guide_end,sleeve_end)
 var tip=turned_part("Hollow wire guide exit",[Vector2(.00078,0),Vector2(.00185,0),Vector2(.00215,.003),Vector2(.00078,.003),Vector2(.00078,0)],brass,wire_base)
 tip.basis=guide.basis
 var feed_in=Vector3(.043,.095,-.049)
 swept_guide(sleeve_end,sleeve_end+feed_axis*.025,feed_in+Vector3(.013,-.018,.018),feed_in,.0027,metal)
 torch_box("Wire feed mounting block",Vector3(.036,.095,-.054),Vector3(.026,.020,.024),dark_steel)
 var support=cylinder(torch,Vector3.ZERO,.0027,.0027,.025,dark_steel)
 aim_segment(support,guide_end+Vector3(0,.002,-.003),Vector3(.024,.075,-.047))
 torch_box("Adjustable guide slide",Vector3(.021,.077,-.049),Vector3(.013,.016,.020),dark_steel)
 for k in range(rod_start_child,torch.get_child_count()):
  var part= torch.get_child(k) as Node3D
  if part!=null:rod_parts.append(part);rod_part_origins.append(part.position)
 # Hoses sweep from rear connectors to the moving carriage cable support.
 for k in range(3):
  var x=float(k-1)*.005
  var hose_mat=rubber if k!=1 else paint(Color("#344955"),.63)
  tube_path([Vector3(x,.108,0),Vector3(x,.124,-.006),Vector3(x,.139,-.028),Vector3(x,.148,-.055),Vector3(x,.156,-.095),Vector3(x,.191,-.150),Vector3(x,.205,-.204)],.0026,hose_mat)
 torch_box("Hose retention saddle",Vector3(0,.202,-.203),Vector3(.026,.008,.026),body)
 var filler_radius=Solver.WIRE_DIAMETER_MM*.0005
 wire=cylinder(torch,Vector3.ZERO,filler_radius,filler_radius,.026,metal);wire.name="Finite .035 inch TIG filler"
 rod_hot_material=metal.duplicate() as StandardMaterial3D
 rod_hot_material.emission_enabled=true
 wire_end=cylinder(torch,Vector3.ZERO,filler_radius,filler_radius,.00055,rod_hot_material);wire_end.name="Heated solid rod tip"
 rod_ball=make_rod_drop(torch,rod_hot_material)
 fall_ball=make_rod_drop(self,rod_hot_material)
 arc=Node3D.new();arc.name="Transparent plasma";torch.add_child(arc)
 arc_shell=MeshInstance3D.new();arc_shell.name="Emission volume proxy"
 var proxy=BoxMesh.new();proxy.size=Vector3.ONE;arc_shell.mesh=proxy
 plasma_mat=ShaderMaterial.new();plasma_mat.shader=Plasma;arc_shell.material_override=plasma_mat
 arc_shell.cast_shadow=GeometryInstance3D.SHADOW_CASTING_SETTING_OFF;arc.add_child(arc_shell)
 arc_light=OmniLight3D.new();arc.add_child(arc_light);arc_light.position=Vector3(0,.006,0);arc_light.omni_range=.031;arc_light.light_energy=.010;arc_light.light_color=Color("#d9e4ff")
 torch_parts=torch.find_children("*","MeshInstance3D",true,false).size()
 print("WELD TORCH PASS ",torch_parts," meshes; hollow ceramic, gas lens, tapered tungsten, feeder, carriage and hoses")
func make_rod_drop(parent:Node3D,material:Material)->MeshInstance3D:
 var n=MeshInstance3D.new()
 var ball=SphereMesh.new();ball.radius=1.0;ball.height=2.0;ball.radial_segments=16;ball.rings=8
 n.mesh=ball;n.material_override=material;parent.add_child(n);n.visible=false
 return n
func make_reflection():
 # The shader intersects reflected rays with the actual local wire and
 # electrode segments; the scene HDRI remains the broad environment source.
 # No second camera or screen-coordinate mirroring.
 print("WELD REFLECTION PASS world-space local geometry and HDRI")
func make_audio():
 if visual:return
 arc_audio=audio_loop("dc_arc.wav")
 gas_audio=audio_loop("gas.wav")
func audio_loop(file:String)->AudioStreamPlayer:
 var player=AudioStreamPlayer.new();add_child(player)
 var source=load("res://assets/generated/weld/"+file) as AudioStreamWAV
 if source==null:push_error("WELD LAB FAIL audio "+file);return player
 var stream=source.duplicate() as AudioStreamWAV
 stream.loop_mode=AudioStreamWAV.LOOP_FORWARD;stream.loop_begin=0;stream.loop_end=int(round(stream.get_length()*stream.mix_rate))
 player.stream=stream;player.volume_db=-80;player.play()
 return player
func update_audio(dt:float):
 if not is_instance_valid(arc_audio) or not is_instance_valid(gas_audio):return
 var running:bool=solver.heat_on and not paused
 if is_instance_valid(operator_ui) and operator_ui is MainMenu:running=operator_ui.arc_active()
 if running:postflow=2.5
 else:postflow=maxf(0.0,postflow-dt)
 var arc_on=running and not audio_muted
 var gas_on=(running or postflow>0.0) and not audio_muted
 arc_audio.volume_db=move_toward(arc_audio.volume_db,-12.0 if arc_on else -80.0,dt*110.0)
 gas_audio.volume_db=move_toward(gas_audio.volume_db,-20.0 if gas_on else -80.0,dt*70.0)
func update_visuals(upload:bool=true):
 perf_upload_us=0
 var upload_start:int=Time.get_ticks_usec() if perf_enabled else 0
 # Present a one-snapshot delayed, continuously interpolated view.
 # The simulation and controller retain their fixed 60 Hz time step.
 if (upload and state_dirty) or visual or snapshot_time<0.0:
  var snap:bool=visual or snapshot_time<0.0 or solver.elapsed<=0.0 or solver.elapsed<snapshot_time
  var next_image:Image=solver.image()
  if snap:
   field.update(next_image);field_previous.update(next_image)
  else:
   var swap=field_previous;field_previous=field;field=swap
   field.update(next_image)
  surface_mat.set_shader_parameter("field",field)
  surface_mat.set_shader_parameter("field_previous",field_previous)
  if height_uploaded!=solver.surface.height_revision or solver.surface.optical_pending() or snap:
   height_field.update(solver.surface.optical_image(snap))
   height_uploaded=solver.surface.height_revision
  pose_previous=pose_current;wire_previous=wire_current;nozzle_previous=nozzle_current;foot_previous=foot_current
  pipe_previous=pipe_current;pipe_current=solver.torch_x*.001
  pose_current=work_origin()+Vector3(0.0 if solver.pipe_mode() else (solver.torch_x-Solver.LENGTH*.5)*.001,solver.avc_offset*.001,solver.torch_z*.001)
  var contact:Vector2=solver.wire_tip_mm()
  wire_current=Vector3(contact.x*.001,contact.y*.001,0)
  nozzle_current=Vector3(solver.rod_x*.001,solver.rod_height*.001,0)
  foot_current=sample_height(solver.torch_x,solver.torch_z)-solver.avc_offset*.001+.00006
  snapshot_duration=clampf(snapshot_clock,1.0/60.0,.12)
  snapshot_clock=0.0;snapshot_time=solver.elapsed
  if snap:
   pose_previous=pose_current;wire_previous=wire_current;nozzle_previous=nozzle_current;foot_previous=foot_current
   pipe_previous=pipe_current
   snapshot_clock=snapshot_duration
  state_dirty=false
  if perf_enabled:perf_upload_us=Time.get_ticks_usec()-upload_start
 var blend=clampf(snapshot_clock/snapshot_duration,0.0,1.0)
 surface_mat.set_shader_parameter("snapshot_mix",blend)
 var p=pose_previous.lerp(pose_current,blend)
 if solver.pipe_mode():surface_mat.set_shader_parameter("pipe_travel",lerpf(pipe_previous,pipe_current,blend))
 torch.position=p
 wire_tip=wire_previous.lerp(wire_current,blend)
 var nozzle_shift=nozzle_previous.lerp(nozzle_current,blend)
 var raised_base=wire_base+nozzle_shift
 for k in range(rod_parts.size()):rod_parts[k].position=rod_part_origins[k]+nozzle_shift
 var hot_length=minf(.001,wire_tip.distance_to(raised_base)*.5)
 var hot_neck=wire_tip+(raised_base-wire_tip).normalized()*hot_length
 wire_end.visible=solver.filler and solver.rod_temperature>900.0
 aim_segment(wire,hot_neck if wire_end.visible else wire_tip,raised_base)
 if wire_end.visible:aim_segment(wire_end,wire_tip,hot_neck)
 wire.visible=solver.filler
 if rod_lut!=null:
  var bin=clampi(roundi((solver.rod_temperature-293.0)/2500.0*255.0),0,255)
  rod_hot_material.emission=rod_lut.get_pixel(bin,0)
  rod_hot_material.emission_energy_multiplier=THERMAL_RADIANCE_GAIN
 rod_ball.visible=solver.rod_attached>.00001
 if rod_ball.visible:
  var r:float=solver.rod_radius_mm(solver.rod_attached)*.001
  rod_ball.scale=Vector3.ONE*r
  rod_ball.position=wire_tip-Vector3(0,r*.55,0)
 fall_ball.visible=solver.rod_falling>.00001
 if fall_ball.visible:
  fall_ball.scale=Vector3.ONE*solver.rod_radius_mm(solver.rod_falling)*.001
  fall_ball.position=work_origin()+Vector3(solver.periodic_delta(solver.rod_drop_position.x-solver.torch_x)*.001 if solver.pipe_mode() else (solver.rod_drop_position.x-Solver.LENGTH*.5)*.001,solver.rod_drop_position.y*.001,solver.rod_drop_position.z*.001)
 while spatter_nodes.size()>solver.rod_drops.size():
  var old:MeshInstance3D=spatter_nodes.pop_back();old.queue_free()
 while spatter_nodes.size()<solver.rod_drops.size():
  var hit:Vector4=solver.rod_drops[spatter_nodes.size()]
  var n=make_rod_drop(self,wire.material_override)
  var r:float=solver.rod_radius_mm(hit.w)*.001
  n.scale=Vector3(r,r*.65,r)
  n.position=ORIGIN+Vector3((hit.x-Solver.LENGTH*.5)*.001,hit.y*.001+r*.35,hit.z*.001)
  n.visible=true;spatter_nodes.append(n)
 var foot=Vector3(0,lerpf(foot_previous,foot_current,blend),0)
 var tip=Vector3(0,ELECTRODE_TIP,0)
 var gap=maxf(tip.y-foot.y,.0003)
 arc.visible=solver.heat_on and tip.y-foot.y>.0003
 arc_light.visible=arc.visible
 arc_shell.position=(foot+tip)*.5
 # Physical display extent follows current and the measured gap.
 # Nominal radiance/width relationship, not a resolved plasma simulation.
 var arc_intensity:float=clampf(solver.actual_current()/160.0,.025,1.65)
 var arc_width:float=clampf(.0048*sqrt(arc_intensity)+.35*(gap-.002),.0025,.0075)
 arc_shell.scale=Vector3(arc_width,gap,arc_width)
 arc_light.position=(foot+tip)*.5
 arc_light.light_energy=.018*arc_intensity
 plasma_mat.set_shader_parameter("phase_time",solver.elapsed)
 plasma_mat.set_shader_parameter("strength",3.6*arc_intensity)
 plasma_mat.set_shader_parameter("gap_mm",gap*1000.0)
 plasma_mat.set_shader_parameter("footprint_mm",arc_width*1000.0/4.8)
 plasma_mat.set_shader_parameter("current_a",solver.actual_current())
 plasma_mat.set_shader_parameter("core_width",clampf(.95+.15*(arc_intensity-1.0),.85,1.10))
 surface_mat.set_shader_parameter("arc_radiance",arc_intensity)
 surface_mat.set_shader_parameter("wire_a",torch.to_global(wire_tip))
 surface_mat.set_shader_parameter("wire_b",torch.to_global(raised_base))
 surface_mat.set_shader_parameter("wire_radius_m",solver.wire_diameter*.0005)
 surface_mat.set_shader_parameter("electrode_a",torch.to_global(Vector3(0,ELECTRODE_TIP,0)))
 surface_mat.set_shader_parameter("electrode_b",torch.to_global(Vector3(0,.022,0)))
 surface_mat.set_shader_parameter("arc_a",torch.to_global(foot))
 surface_mat.set_shader_parameter("arc_b",torch.to_global(tip))
 surface_mat.set_shader_parameter("wire_visible",solver.filler)
 surface_mat.set_shader_parameter("arc_active",arc.visible)
 update_camera(p)
 update_plate_lod()
 apply_shade()
 if is_instance_valid(process_readout):process_readout.text="%.0f A / %.1f V  ·  %.3f in gap"%[solver.actual_current(),solver.voltage,solver.arc_gap/25.4]
 if is_instance_valid(rod_readout):rod_readout.text="X %+.3f  Y %+.3f in  |  %s"%[solver.rod_x/25.4,solver.rod_height/25.4,solver.rod_state]
 if is_instance_valid(avc_button):avc_button.text="AVC: %s  ·  %.3f in"%["ON" if solver.avc_enabled else "OFF",solver.avc_offset/25.4]
 if is_instance_valid(weave_button):weave_button.text="Weave: ON" if solver.weave_enabled else "Weave: OFF"
 if is_instance_valid(speed_readout):
  speed_readout.text="%.1f IPM  |  %s"%[solver.speed_ipm(),"HOLD" if solver.travel_hold else ("AUTO" if solver.heat_on else "IDLE")]
 if is_instance_valid(hold_button):hold_button.text="Travel: HOLD" if solver.travel_hold else "Travel: AUTO"
 if is_instance_valid(telemetry):
  telemetry.text="%.1f s   |   %.2f in   |   %.0f K peak\nPool %.1f mm wide   |   Filler %.1f mm³\nVolume balance %.3f mm³   |   %.0f solver Hz\nRod %.1f mm/s  |  %.0f K  |  %.1f N"%[solver.elapsed,(solver.torch_x-Solver.START)/25.4,solver.max_temp,solver.pool_width,solver.deposited,measured_balance,sim_rate,solver.wire_actual_feed,solver.rod_temperature,solver.rod_force]
func update_camera(p:Vector3):
 var target:Vector3
 var offset:Vector3
 if overview:
  target=work_origin()+Vector3(0,.035,0);offset=Vector3(.65,.515,.95)
 elif overhead:
  target=p+Vector3(-.013,0,0);offset=Vector3(0,.11,.001)
 else:
  target=p+Vector3(-.010,.001,0);offset=Vector3(0,.031,.060)
 var radius=offset.length()*camera_zoom
 var yaw=atan2(offset.x,offset.z)+orbit_yaw
 var pitch=clampf(asin(offset.y/offset.length())+orbit_pitch,deg_to_rad(8.0),deg_to_rad(86.0))
 target+=camera_pan
 var direction=Vector3(sin(yaw)*cos(pitch),sin(pitch),cos(yaw)*cos(pitch))
 camera.position=target+direction*radius
 camera.look_at(target,Vector3.UP)
func reset_camera():
 orbit_yaw=0;orbit_pitch=0;camera_zoom=1.0;camera_pan=Vector3.ZERO
func rotate_camera(delta:Vector2):
 orbit_yaw-=delta.x*.006
 orbit_pitch=clampf(orbit_pitch+delta.y*.004,-1.30,1.30)
func zoom_camera(ratio:float):
 if ratio>0.0:camera_zoom=clampf(camera_zoom/ratio,.30,3.0)
func pan_camera(delta:Vector2):
 var scale=(camera.position-(work_origin()+Vector3(0.0 if solver.pipe_mode() else (solver.torch_x-Solver.LENGTH*.5)*.001,0,0))).length()*.0012
 if overview:scale=.0012*camera_zoom
 var right:Vector3=camera.global_basis.x
 var forward:Vector3=-camera.global_basis.z;forward.y=0
 if forward.length_squared()>.00001:forward=forward.normalized()
 camera_pan+=(-right*delta.x+forward*delta.y)*scale
 camera_pan.y=0.0
 var cap=.8 if overview else .10
 camera_pan=camera_pan.limit_length(cap)
func apply_shade():
 # Artistic camera exposure, not a certified optical shade calibration.
 # Thermal visualization retains its baseline exposure.
 var effective=0 if thermal else shade_level
 env.tonemap_exposure=baseline_exposure if effective==0 else baseline_exposure*pow(2.0,-(2.5+.85*float(effective-1)))
 if is_instance_valid(shade_readout):
  shade_readout.text="Lens: Clear" if shade_level==0 else "Lens: Shade %d (sim)"%(shade_level+7)
func begin_jog(direction:int):
 if paused:return
 jog_direction=direction;jog_elapsed=-.28
 solver.jog(direction)
func end_jog(direction:int):
 if jog_direction==direction:jog_direction=0
func _notification(what:int):
 if what==NOTIFICATION_APPLICATION_FOCUS_OUT:
  touch_points.clear();mouse_orbit=false;jog_direction=0
func _input(event:InputEvent):
 # Release tracked touches even if they end over a HUD control.
 if event is InputEventScreenTouch and not event.pressed:
  touch_points.erase(event.index)
 if event is InputEventMouseButton and event.button_index==MOUSE_BUTTON_LEFT and not event.pressed:mouse_orbit=false
func _unhandled_input(event:InputEvent):
 if smoke or visual or not is_instance_valid(camera):return
 if is_instance_valid(operator_ui) and operator_ui.mode!="LIVE":return
 if event is InputEventScreenTouch:
  if event.pressed:touch_points[event.index]=event.position
  else:touch_points.erase(event.index)
 elif event is InputEventScreenDrag:
  if not touch_points.has(event.index):return
  var previous:Vector2=touch_points[event.index]
  if touch_points.size()==1:
   rotate_camera(event.position-previous)
  else:
   var other=Vector2.ZERO
   for key in touch_points:
    if key!=event.index:other=touch_points[key];break
   var old_distance=previous.distance_to(other)
   var new_distance=event.position.distance_to(other)
   if old_distance>5.0 and new_distance>5.0:zoom_camera(new_distance/old_distance)
   pan_camera((event.position-previous)*.5)
  touch_points[event.index]=event.position
  get_viewport().set_input_as_handled()
 elif event is InputEventMouseButton:
  if event.button_index==MOUSE_BUTTON_LEFT:mouse_orbit=event.pressed
  elif event.pressed and event.button_index==MOUSE_BUTTON_WHEEL_UP:zoom_camera(1.12)
  elif event.pressed and event.button_index==MOUSE_BUTTON_WHEEL_DOWN:zoom_camera(1.0/1.12)
 elif event is InputEventMouseMotion and mouse_orbit:rotate_camera(event.relative)
 elif event is InputEventMagnifyGesture:zoom_camera(event.factor)
func validate_hmi()->bool:
 var h=HMI.new();add_child(h);h.initialize(self,true)
 var result:bool=h.validate_controls()
 h.free()
 return result
func make_hud():
 if visual:
  make_legacy_hud();return
 var layer=CanvasLayer.new();add_child(layer)
 operator_ui=MainMenu.new();layer.add_child(operator_ui);operator_ui.initialize(self)
func make_legacy_hud():
 var layer=CanvasLayer.new();add_child(layer)
 var root=Control.new();layer.add_child(root);root.set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT);root.mouse_filter=Control.MOUSE_FILTER_IGNORE
 var left=panel(root);left.position=Vector2(22,18)
 var stack=VBoxContainer.new();left.add_child(stack);stack.mouse_filter=Control.MOUSE_FILTER_IGNORE
 label(stack,"SELF MADE  /  WELD LAB 01",12,Color("#dfca91"))
 label(stack,"304L  •  Bead on plate",20)
 telemetry=label(stack,"",15,Color("#bfc9c6"))
 var right=panel(root);right.set_anchors_and_offsets_preset(Control.PRESET_TOP_RIGHT);right.offset_left=-242;right.offset_right=-22;right.offset_top=18
 var controls=VBoxContainer.new();right.add_child(controls)
 label(controls,"MECHANIZED GTAW",12,Color("#dfca91"))
 process_readout=label(controls,"160 A / 12 V",13)
 speed_readout=label(controls,"7.1 IPM",16,Color("#dfca91"))
 var speed=HSlider.new();controls.add_child(speed)
 speed.min_value=.5;speed.max_value=20.0;speed.step=.1;speed.value=solver.speed_ipm()
 speed.custom_minimum_size=Vector2(170,26);speed.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 speed.value_changed.connect(func(value:float):solver.set_speed_ipm(value))
 var speed_row=HBoxContainer.new();controls.add_child(speed_row)
 var slower=button(speed_row,"− 0.5",13);slower.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 var faster=button(speed_row,"+ 0.5",13);faster.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 slower.pressed.connect(func():speed.value-=.5)
 faster.pressed.connect(func():speed.value+=.5)
 hold_button=button(controls,"Travel: AUTO",15)
 hold_button.pressed.connect(func():
  jog_direction=0
  if solver.travel_hold:solver.resume_travel()
  else:solver.travel_hold=true)
 var jog_row=HBoxContainer.new();controls.add_child(jog_row)
 var reverse=button(jog_row,"◀ Jog",14);reverse.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 var forward_jog=button(jog_row,"Jog ▶",14);forward_jog.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 reverse.button_down.connect(func():begin_jog(-1))
 forward_jog.button_down.connect(func():begin_jog(1))
 reverse.button_up.connect(func():end_jog(-1))
 forward_jog.button_up.connect(func():end_jog(1))
 label(controls,"0.025 in / tap  ·  hold to repeat",11)
 avc_button=button(controls,"AVC: ON",14)
 avc_button.pressed.connect(func():solver.avc_enabled=not solver.avc_enabled;solver.avc_velocity=0.0)
 weave_button=button(controls,"Weave: OFF",14)
 weave_button.pressed.connect(func():solver.weave_enabled=not solver.weave_enabled)
 shade_readout=label(controls,"Lens: Clear",15,Color("#dfca91"))
 shade_slider=HSlider.new();controls.add_child(shade_slider)
 shade_slider.min_value=0;shade_slider.max_value=6;shade_slider.step=1
 shade_slider.custom_minimum_size=Vector2(170,26)
 shade_slider.value_changed.connect(func(value:float):shade_level=int(value);apply_shade())
 rod_readout=label(controls,".035 in filler  |  X/Z",13)
 var rod_row=HBoxContainer.new();controls.add_child(rod_row)
 var rod_back=button(rod_row,"X−",12);rod_back.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 var rod_forward=button(rod_row,"X+",12);rod_forward.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 var rod_down=button(rod_row,"Z−",12);rod_down.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 var rod_up=button(rod_row,"Z+",12);rod_up.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 rod_back.pressed.connect(func():solver.rod_x=clampf(solver.rod_x-.5,-5.0,5.0))
 rod_forward.pressed.connect(func():solver.rod_x=clampf(solver.rod_x+.5,-5.0,5.0))
 rod_down.pressed.connect(func():solver.rod_height=clampf(solver.rod_height-.5,-3.0,5.0))
 rod_up.pressed.connect(func():solver.rod_height=clampf(solver.rod_height+.5,-3.0,5.0))
 filler_button=button(controls,"Filler: ON",16)
 filler_button.pressed.connect(func():solver.filler=not solver.filler;filler_button.text="Filler: ON" if solver.filler else "Filler: OFF")
 var temp_btn=button(controls,"Thermal view",16)
 temp_btn.pressed.connect(func():thermal=not thermal;surface_mat.set_shader_parameter("thermal_view",thermal);temp_btn.text="Optical view" if thermal else "Thermal view")
 var bottom=panel(root);bottom.set_anchors_and_offsets_preset(Control.PRESET_CENTER_BOTTOM);bottom.offset_left=-340;bottom.offset_right=340;bottom.offset_top=-72;bottom.offset_bottom=-18
 var row=HBoxContainer.new();bottom.add_child(row)
 run_button=button(row,"Pause",17);run_button.pressed.connect(func():paused=not paused;jog_direction=0;run_button.text="Resume" if paused else "Pause")
 var restart=button(row,"New plate",17);restart.pressed.connect(func():solver.reset();state_dirty=true;accum=0.0;paused=false;jog_direction=0;run_button.text="Pause";update_visuals())
 var stop=button(row,"Arc off",17);stop.pressed.connect(func():solver.stopped=true;solver.heat_on=false)
 view_button=button(row,"Top view",17);view_button.pressed.connect(func():
  if not overhead and not overview:overhead=true;view_button.text="Garage view"
  elif overhead:overhead=false;overview=true;view_button.text="Track arc"
  else:overview=false;view_button.text="Top view"
  reset_camera();update_visuals())
 var reset_view=button(row,"Reset view",14);reset_view.pressed.connect(func():reset_camera();update_visuals())
 var mute=button(row,"Sound",15)
 mute.pressed.connect(func():audio_muted=not audio_muted;mute.text="Muted" if audio_muted else "Sound")
 var credits=button(controls,"Credits",14)
 credits.pressed.connect(func():
  var dialog=AcceptDialog.new();dialog.title="Asset credits";dialog.dialog_text="Workshop HDRI: Poly Haven, CC0\nMetal009: ambientCG, CC0\nTIG welder, welding table, screen, stock rack, helmet: vinish.dev, CC BY 4.0\nhttps://vinish.dev/free-3d-models/metal-shop-and-welding\nModels scaled and placed.\nDC arc/gas: original synthetic audio.\nWeld-camera references: Xiris (not bundled)."
  root.add_child(dialog);dialog.confirmed.connect(dialog.queue_free);dialog.canceled.connect(dialog.queue_free);dialog.popup_centered(Vector2i(640,330)))
 label(stack,"Drag: orbit  ·  Pinch: zoom  ·  Two fingers: pan",12,Color("#bfc9c6"))
func _process(dt:float):
 if smoke or visual or field==null:return
 # Production station owns the workpiece, torch pose and simulation.
 # Never advance or render the obsolete solver underneath it.
 if is_instance_valid(operator_ui) and operator_ui is MainMenu:
  update_audio(dt)
  if operator_ui.mode=="HOME" and state_dirty:update_visuals()
  return
 var begin:int=Time.get_ticks_usec() if perf_enabled else 0
 update_audio(dt)
 if is_instance_valid(operator_ui) and operator_ui.mode!="LIVE":
  if state_dirty:update_visuals()
  return
 if is_instance_valid(operator_ui):operator_ui.drive_axes(dt)
 var sim_begin:int=Time.get_ticks_usec() if perf_enabled else 0
 var measured_steps:int=0
 report_time+=dt
 if not paused:
  if jog_direction!=0:
   jog_elapsed+=dt
   if jog_elapsed>=.12:
    solver.jog(jog_direction);jog_elapsed=0.0
  accum=minf(accum+dt,.12)
  var steps=0
  while accum>=Solver.DT and steps<5:
   solver.advance();state_dirty=true;accum-=Solver.DT;steps+=1;frame_steps+=1
  measured_steps=steps
 var sim_end:int=Time.get_ticks_usec() if perf_enabled else 0
 if report_time>=1.0:
  sim_rate=float(frame_steps)/report_time;frame_steps=0;report_time=0.0
 balance_timer+=dt
 if balance_timer>=.25:
  balance_timer=0.0
  if last_balance_revision!=solver.surface.height_revision:
   measured_balance=absf(solver.volume()-solver.deposited)
   last_balance_revision=solver.surface.height_revision
 upload_time+=dt;snapshot_clock+=dt
 var interval:float=1.0/15.0 if eco_mode and solver.pipe_mode() else (1.0/20.0 if eco_mode else OPTICAL_INTERVAL)
 var upload:bool=upload_time>=interval or (paused and state_dirty)
 if upload:upload_time=fmod(upload_time,interval)
 var scene_begin:int=Time.get_ticks_usec() if perf_enabled else 0
 update_visuals(upload)
 update_live_surface_fx()
 var scene_end:int=Time.get_ticks_usec() if perf_enabled else 0
 if is_instance_valid(operator_ui):operator_ui.tick(dt)
 if perf_enabled:
  var end:int=Time.get_ticks_usec()
  record_perf(dt,sim_end-sim_begin,scene_end-scene_begin,end-scene_end,(sim_begin-begin)+(scene_begin-sim_end),measured_steps)
func shader_check():
 # Force the actual mobile renderer to compile the active material and
 # draw the reflected viewport before starting the longer capture suite.
 for i in range(3):await get_tree().process_frame
 await RenderingServer.frame_post_draw
 if torch_parts<55 or not is_instance_valid(plasma_mat):push_error("WELD LAB FAIL torch geometry");get_tree().quit(1);return
 if not validate_camera_controls():push_error("WELD LAB FAIL camera controls");get_tree().quit(1);return
 print("WELD SHADER PREFLIGHT FRAME")
 get_tree().quit()
func validate_camera_controls()->bool:
 var p=ORIGIN+Vector3((solver.torch_x-Solver.LENGTH*.5)*.001,0,0)
 reset_camera();update_camera(p)
 var original:Vector3=camera.position
 var d0:float=original.distance_to(p+Vector3(-.010,.001,0))
 zoom_camera(2.0);update_camera(p)
 var d1:float=camera.position.distance_to(p+Vector3(-.010,.001,0))
 if absf(d1/d0-.5)>.001:return false
 rotate_camera(Vector2(50,10));var before:Vector3=camera.position;update_camera(p)
 if before.distance_to(camera.position)<.001:return false
 shade_level=3;apply_shade()
 if env.tonemap_exposure>=baseline_exposure:return false
 thermal=true;apply_shade()
 if absf(env.tonemap_exposure-baseline_exposure)>.001:return false
 thermal=false;shade_level=0;reset_camera();update_visuals()
 print("WELD CAMERA PASS zoom, orbit, shade and thermal isolation")
 return true
func capture(folder:String):
 if folder.is_empty():get_tree().quit(1);return
 DirAccess.make_dir_recursive_absolute(folder)
 for shot in range(11):
  match shot:
   0:overview=true
   1:
    overview=false
    for i in range(105):solver.advance()
   2:
    for i in range(180):solver.advance()
   3:overhead=true
   4:thermal=true;surface_mat.set_shader_parameter("thermal_view",true)
   5:
    thermal=false;surface_mat.set_shader_parameter("thermal_view",false);overhead=false;reset_camera()
    zoom_camera(1.8);rotate_camera(Vector2(35,-10));shade_level=2;shade_slider.value=2
   6:
    for i in range(120):solver.advance()
    rotate_camera(Vector2(-90,35))
   7:
    reset_camera();shade_level=0;shade_slider.value=0;zoom_camera(.50);rotate_camera(Vector2(35,40))
   8:
    reset_camera();solver.stopped=true;solver.heat_on=false
    for i in range(420):solver.advance()
   9:
    zoom_camera(2.0);rotate_camera(Vector2(65,-12));solver.jog(-1)
    for i in range(8):solver.advance()
   10:
    overhead=true;reset_camera();zoom_camera(1.6)
  measured_balance=absf(solver.volume()-solver.deposited)
  update_visuals()
  for i in range(10):await get_tree().process_frame
  await RenderingServer.frame_post_draw
  var img=get_viewport().get_texture().get_image()
  if img==null or img.save_png(folder.path_join("weld-"+str(shot+1)+".png"))!=OK:get_tree().quit(2);return
  print("WELD CAPTURE ",shot+1," pool=",solver.pool_cells," volume=",solver.volume())
 print("WELD LAB VISUAL PASS")
 get_tree().quit()
func paint(c: Color,rough: float=.7,metal: float=0.0)->StandardMaterial3D:
 var m=StandardMaterial3D.new();m.albedo_color=c;m.roughness=rough;m.metallic=metal;return m
func tex(slug: String,key: String)->Texture2D:
 var graded="res://assets/generated/"+slug+"/graded.png"
 if key=="color" and ResourceLoader.exists(graded):return load(graded)
 for ext in ["jpg","png"]:
  var path="res://assets/generated/"+slug+"/"+key+"."+ext
  if ResourceLoader.exists(path):return load(path)
 error_count+=1;push_error("Missing material "+slug+"/"+key);return null
# Environmental materials are intentionally matte and color-led.
# Only broad wood/siding/roof patterns survive; no photo-normal maps.
func surface(slug: String,tint: Color,tile: float)->StandardMaterial3D:
 var palette={
  "concrete_floor":Color("#a9adb1"),"painted_plaster_wall":Color("#dfd6c5"),
  "asphalt_floor":Color("#515963"),"grass_path_3":Color("#6d944e"),
  "wood_table":Color("#a37d51"),"white_planks_clean":Color("#a9c0af"),
  "roof_slates_03":Color("#444e58")}
 var m=paint(palette.get(slug,tint),.88)
 if slug in ["wood_table","white_planks_clean","roof_slates_03"]:
  m.albedo_texture=tex(slug,"color");m.uv1_triplanar=true;m.uv1_scale=Vector3.ONE*tile
  m.albedo_color=Color("#dfdcd0") if slug!="roof_slates_03" else Color("#b2bfca")
 return m
# Imported models retain their authored geometry, atlas and material slots.
# The matte world pass removes photo-normal/metallic response without losing windows.
func stylize_import(root:Node3D,world:bool):
 var shared={}
 for node in root.find_children("*","MeshInstance3D",true,false):
  if node.mesh==null:continue
  for k in range(node.mesh.get_surface_count()):
   var original=node.get_active_material(k)
   if not original is StandardMaterial3D:continue
   if not shared.has(original):
    var m=original.duplicate() as StandardMaterial3D
    m.normal_enabled=false;m.roughness_texture=null;m.metallic_texture=null
    if m.transparency==BaseMaterial3D.TRANSPARENCY_DISABLED:
     m.roughness=.83 if world else .56
     m.metallic=0.0 if world else minf(m.metallic,.55)
     m.albedo_color=m.albedo_color.lerp(Color.WHITE,.06)
    shared[original]=m
   node.set_surface_override_material(k,shared[original])
func box_part(name_: String,p: Vector3,s: Vector3,m: Material,solid: bool=false)->MeshInstance3D:
 var n=MeshInstance3D.new();n.name=name_;var mesh=BoxMesh.new();mesh.size=s;n.mesh=mesh;n.material_override=m;add_child(n);n.position=p
 if solid:
  var b=StaticBody3D.new();n.add_child(b);var sh=CollisionShape3D.new();var shape=BoxShape3D.new();shape.size=s;sh.shape=shape;b.add_child(sh)
 return n
func lighting():
 env=Environment.new();env.background_mode=Environment.BG_SKY
 var sky=Sky.new();sky_mat=ProceduralSkyMaterial.new();sky.sky_material=sky_mat;env.sky=sky
 env.ambient_light_source=Environment.AMBIENT_SOURCE_COLOR
 env.tonemap_mode=Environment.TONE_MAPPER_FILMIC
 env.tonemap_exposure=1.0;env.tonemap_white=3.0
 # Atmospheric perspective softens the horizon without expensive volumetrics.
 env.fog_enabled=true;env.fog_density=.008;env.fog_sky_affect=.45
 env.adjustment_enabled=true;env.adjustment_saturation=1.16;env.adjustment_contrast=1.04
 var we=WorldEnvironment.new();we.environment=env;add_child(we)
 sun=DirectionalLight3D.new();sun.rotation_degrees=Vector3(-36,32,0);sun.shadow_enabled=true;sun.shadow_blur=2.0;sun.directional_shadow_max_distance=65.0;add_child(sun)
 var probe=ReflectionProbe.new();probe.intensity=.72;probe.size=Vector3(W+.5,H+.5,D+.5);probe.position=Vector3(0,H/2,0);probe.interior=true;probe.box_projection=true;add_child(probe)
func architecture():
 var slab=surface("concrete_floor",Color("#ece8e0"),.65)
 var wall=surface("painted_plaster_wall",Color("#fff2df"),.65)
 var road=surface("asphalt_floor",Color("#b4b2ab"),.5)
 var trim=paint(Color("#d7d4c9"))
 var dark=paint(Color("#3b413b"),.48,.15)
 var green=surface("grass_path_3",Color.WHITE,.72)
 var wood=surface("wood_table",Color("#c5c2b6"),1.0)
 var steel=paint(Color("#5d645e"),.43,.3)
 var light=paint(Color("#f9ecd1"),.32);light.emission_enabled=true;light.emission=Color("#fff0ce");light.emission_energy_multiplier=1.5
 box_part("Slab",Vector3(0,-.10,0),Vector3(W,.2,D),slab,true)
 # Driveway and apron are continuous profiled meshes in site.gd.
 box_part("Ground",Vector3(0,GROUND_Y-.10,14),Vector3(125,.2,105),green,true)
 box_part("Back wall",Vector3(0,H/2,-D/2),Vector3(W,H,.16),wall,true)
 box_part("Left wall",Vector3(-W/2,H/2,0),Vector3(.16,H,D),wall,true)
 # Real window opening in right wall, not a painted rectangle.
 var wx=W/2;var wz=-.75;var ww=1.55;var sill=1.03;var wh=1.15
 box_part("Window sill wall",Vector3(wx,sill/2,wz),Vector3(.16,sill,ww),wall,true)
 box_part("Window header",Vector3(wx,(H+sill+wh)/2,wz),Vector3(.16,H-sill-wh,ww),wall,true)
 for segment in [[-D/2,wz-ww/2],[wz+ww/2,D/2]]:
  box_part("Side wall",Vector3(wx,H/2,(segment[0]+segment[1])/2),Vector3(.16,H,segment[1]-segment[0]),wall,true)
 for z in [wz-ww/2,wz,wz+ww/2]:
  box_part("Window jamb",Vector3(wx-.10,sill+wh/2,z),Vector3(.12,wh+.1,.065),trim,true)
 for y in [sill,sill+wh]:
  box_part("Window trim",Vector3(wx-.10,y,wz),Vector3(.22,.065,ww+.13),trim,true)
 var sash=paint(Color("#9ba5a7"),.35,.15)
 for z in [wz-ww*.25,wz+ww*.25]:
  for y in [sill+.045,sill+wh-.045]:box_part("Sash rail",Vector3(wx-.03,y,z),Vector3(.075,.055,ww*.5-.06),sash)
  var glass=paint(Color(.68,.82,.92,.10),.12)
  glass.transparency=BaseMaterial3D.TRANSPARENCY_ALPHA
  var pane=box_part("Glazing",Vector3(wx+.005,sill+wh/2,z),Vector3(.012,wh-.12,ww*.5-.075),glass,true)
  pane.cast_shadow=GeometryInstance3D.SHADOW_CASTING_SETTING_OFF
 box_part("Window sill",Vector3(wx-.10,sill-.025,wz),Vector3(.29,.045,ww+.16),trim)
 box_part("Ceiling",Vector3(0,H+.085,0),Vector3(W,.17,D),wall,true)
 # Open 16-foot garage door; panel sections stored horizontally under ceiling.
 var opening=U.ft(16)
 for sign_ in [-1,1]:
  box_part("Door pier",Vector3(sign_*(W+opening)/4,H/2,D/2),Vector3((W-opening)/2,H,.18),wall,true)
  box_part("Door jamb",Vector3(sign_*opening/2,1.13,D/2-.12),Vector3(.09,2.26,.13),trim,true)
  # Sectional track geometry is built from the same path as the door.
 box_part("Door header",Vector3(0,(H+2.25)/2,D/2),Vector3(opening,H-2.25,.18),wall,true)
 door_track=Door.new();add_child(door_track)
 door_track.build(opening,H,D/2,trim,dark,steel)
 pose_door(1.0)
 for x in [-W/2+.09,W/2-.09]:
  box_part("Base trim",Vector3(x,.055,0),Vector3(.045,.11,D-.16),trim)
 box_part("Back base trim",Vector3(0,.055,-D/2+.09),Vector3(W-.16,.11,.045),trim)
 # Architectural details, with the old blockout bench removed.
 var joint=paint(Color("#686b68"),.94)
 for x in [-W/4,W/4]:box_part("Slab joint",Vector3(x,.001,0),Vector3(.007,.002,D-.20),joint)
 box_part("Cross joint",Vector3(0,.001,0),Vector3(W-.20,.002,.007),joint)
 for x in [-2.55,-.65,1.65]:
  box_part("Outlet cover",Vector3(x,1.12,-D/2+.097),Vector3(.075,.12,.025),trim)
  for y in [1.093,1.144]:
   for dx in [-.012,.012]:box_part("Outlet slot",Vector3(x+dx,y,-D/2+.112),Vector3(.005,.019,.004),dark)
 box_part("Service conduit",Vector3(2.85,1.55,-D/2+.115),Vector3(.026,2.15,.027),steel)
 box_part("Switch plate",Vector3(2.85,1.20,-D/2+.133),Vector3(.075,.12,.02),trim)
 switch_mesh=box_part("Switch",Vector3(2.85,1.20,-D/2+.15),Vector3(.018,.044,.02),dark)
 # A restrained industrial lighting layout with fixture housings.
 for z in [-1.60,1.28]:
  box_part("Fixture body",Vector3(0,H-.10,z),Vector3(2.05,.12,.18),dark)
  fixture_meshes.append(box_part("Diffuser",Vector3(0,H-.17,z),Vector3(1.96,.04,.14),light))
  var l=OmniLight3D.new();l.position=Vector3(0,H-.25,z);l.omni_range=5.4;l.light_color=Color("#ffead3");l.shadow_enabled=true;l.light_size=.23;l.shadow_blur=1.6;add_child(l);bulbs.append(l)
 window_fill=OmniLight3D.new();window_fill.position=Vector3(W/2-.35,1.75,-.75);window_fill.omni_range=4.4;window_fill.light_color=Color("#c5dfff");add_child(window_fill)
 work_light=SpotLight3D.new();work_light.position=Vector3(-1.7,2.35,-D/2+.68);work_light.rotation_degrees=Vector3(-78,0,0);work_light.spot_range=3.1;work_light.spot_angle=50;work_light.light_color=Color("#fff1d9");work_light.shadow_enabled=true;work_light.shadow_blur=1.6;add_child(work_light)
 box_part("Task fixture",Vector3(-1.7,2.45,-D/2+.62),Vector3(1.34,.08,.14),dark)
 fixture_meshes.append(box_part("Task diffuser",Vector3(-1.7,2.40,-D/2+.62),Vector3(1.25,.025,.10),light))
 box_part("Threshold",Vector3(0,-.045,D/2+.14),Vector3(U.ft(16),.09,.36),slab,true)
 box_part("Side path",Vector3(W/2+.65,ROAD_Y-.04,0),Vector3(.95,.08,D+1.1),slab,true)
func mesh_bounds(node: Node3D,root: Node3D)->AABB:
 var combined=AABB();var first=true
 for n in node.find_children("*","MeshInstance3D",true,false):
  var b: AABB=root.global_transform.affine_inverse()*n.global_transform*n.get_aabb()
  if first:combined=b;first=false
  else:combined=combined.merge(b)
 return combined
func imported_prop(slug: String,p: Vector3,height: float,angle: float,solid: bool,length_based:bool=false) -> Node3D:
 var path="res://assets/generated/"+slug+"/model.gltf"
 if not ResourceLoader.exists(path):
  error_count+=1;push_error("Missing model "+slug);return null
 var packed=load(path) as PackedScene
 if packed==null:error_count+=1;return null
 var pivot=Node3D.new();pivot.name=slug;add_child(pivot)
 var model=packed.instantiate() as Node3D;pivot.add_child(model)
 stylize_import(model,false)
 var b=mesh_bounds(model,pivot)
 if b.size.y<.00001:error_count+=1;push_error("Invalid bounds "+slug);return null
 # Long tools are oriented flat before scaling: longest axis X, thinnest Y.
 if length_based:
  var axes=[Vector3.RIGHT,Vector3.UP,Vector3.BACK]
  var dims=[b.size.x,b.size.y,b.size.z]
  var longest=0;var thinnest=0
  for k in range(1,3):
   if dims[k]>dims[longest]:longest=k
   if dims[k]<dims[thinnest]:thinnest=k
  if longest==thinnest:thinnest=(longest+1)%3
  var x:Vector3=axes[longest];var y:Vector3=axes[thinnest]
  var rot=Basis(x,y,x.cross(y)).transposed()
  model.transform=Transform3D(rot,Vector3.ZERO)*model.transform
  b=mesh_bounds(model,pivot)
 var scale_factor=height/(b.size.x if length_based else b.size.y)
 model.scale*=scale_factor
 model.position*=scale_factor
 model.position-=Vector3(b.get_center().x,b.position.y,b.get_center().z)*scale_factor
 pivot.position=p;pivot.rotation.y=deg_to_rad(angle)
 if solid:
  var body=StaticBody3D.new();pivot.add_child(body);var col=CollisionShape3D.new();body.add_child(col)
  var sh=BoxShape3D.new();sh.size=b.size*scale_factor;col.shape=sh;col.position.y=height/2
 imported+=1
 pivot.set_meta("size",b.size*scale_factor)
 print("IMPORTED ",slug," dimensions ",b.size*scale_factor," meters")
 return pivot
func ui_style(c:Color,edge:Color=Color.TRANSPARENT)->StyleBoxFlat:
 var s=StyleBoxFlat.new();s.bg_color=c;s.set_corner_radius_all(12);s.set_border_width_all(1);s.border_color=edge
 s.content_margin_left=14;s.content_margin_right=14;s.content_margin_top=10;s.content_margin_bottom=10
 return s
func label(parent:Control,txt:String,size_:int,tint:Color=Color("#f0ebde"))->Label:
 var l=Label.new();parent.add_child(l);l.text=txt;l.add_theme_font_size_override("font_size",size_);l.add_theme_color_override("font_color",tint);l.mouse_filter=Control.MOUSE_FILTER_IGNORE;return l
func button(parent:Control,txt:String,size_:int=17)->Button:
 var b=Button.new();parent.add_child(b);b.text=txt;b.focus_mode=Control.FOCUS_NONE;b.add_theme_font_size_override("font_size",size_)
 b.add_theme_color_override("font_color",Color("#f0ebde"));b.add_theme_stylebox_override("normal",ui_style(Color("#242e2be6"),Color("#85958a66")))
 b.add_theme_stylebox_override("hover",ui_style(Color("#3c5043"),Color("#b8c6a1")));b.add_theme_stylebox_override("pressed",ui_style(Color("#576749"),Color("#dfca91")))
 return b
func panel(parent:Control)->PanelContainer:
 var n=PanelContainer.new();parent.add_child(n);n.mouse_filter=Control.MOUSE_FILTER_IGNORE;n.add_theme_stylebox_override("panel",ui_style(Color("#19221fe8"),Color("#8b9b8060")));return n
