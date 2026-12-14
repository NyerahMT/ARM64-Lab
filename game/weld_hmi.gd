extends Control
# Generic simulator HMI. All controls operate the simulated machine only.
const Solver=preload("res://weld_solver.gd")
const SAVE_PATH="user://weld_programs.json"
const CHANNELS=[
 ["current","CURRENT","A",40.0,250.0,1.0,160.0,Color("#963f40")],
 ["voltage","ARC VOLTAGE","V",9.0,16.0,.1,12.0,Color("#365e9b")],
 ["travel","TRAVEL","IPM",.5,20.0,.1,7.1,Color("#367951")],
 ["feed","FILLER FEED","IPM",0.0,60.0,.5,23.6,Color("#287b80")],
 ["width","OSC WIDTH","mm",0.0,6.0,.1,2.0,Color("#75609b")],
 ["frequency","OSC SPEED","Hz",.1,2.0,.05,.65,Color("#75609b")]
]
var lab
var mode:String="HOME"
var stage:String="READY"
var live:Control
var home:Control
var setup:Control
var review:Control
var editor:Dictionary={}
var overrides:Dictionary={}
var meters:Dictionary={}
var settings:Dictionary={}
var saved:Dictionary={}
var program_name:LineEdit
var program_picker:OptionButton
var setup_notice:Label
var machine_state:Label
var log_view:Label
var readout:Label
var review_text:Label
var start_button:Button
var stop_button:Button
var hold_button:Button
var avc_button:Button
var osc_button:Button
var filler_button:Button
var estop_button:Button
var graph:Trend
var log_lines:Array[String]=[]
var trace_clock:float=0.0
var emergency:bool=false
var test_mode:bool=false
var active_program:String="Bead on plate"
var shade:SpinBox
var manual_axis:String="TRAVEL"

class Trend extends Control:
 var samples:Array[Vector3]=[]
 func add_sample(v:Vector3):
  samples.append(v)
  if samples.size()>100:samples.pop_front()
  queue_redraw()
 func _draw():
  draw_rect(Rect2(Vector2.ZERO,size),Color("#101820"))
  for j in range(1,4):
   var y=size.y*float(j)/4.0
   draw_line(Vector2(0,y),Vector2(size.x,y),Color("#30404c"),1.0)
  if samples.size()<2:return
  var colors=[Color("#ef7779"),Color("#72aaff"),Color("#75d79a")]
  for k in range(3):
   var points=PackedVector2Array()
   for i in range(samples.size()):
    var v=samples[i][k]
    points.append(Vector2(float(i)/99.0*size.x,(1.0-clampf(v,0.0,1.0))*size.y))
   draw_polyline(points,colors[k],1.5,true)

func initialize(owner_lab,testing:bool=false):
 lab=owner_lab;test_mode=testing
 set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT)
 mouse_filter=Control.MOUSE_FILTER_IGNORE
 for c in CHANNELS:settings[c[0]]=c[6]
 settings["avc"]=true;settings["osc"]=false;settings["filler"]=true
 settings["preheat"]=Solver.PREHEAT
 settings["length"]=120.0
 if not test_mode:load_programs()
 build_home();build_setup();build_live();build_review()
 lab.solver.heat_on=false;lab.solver.stopped=true;lab.paused=true
 show_page("HOME")
 event_log("Simulator ready. Select a program.")

func style(color:Color,edge:Color=Color("#465564"),padding:float=6.0)->StyleBoxFlat:
 var s=StyleBoxFlat.new()
 s.bg_color=color;s.border_color=edge;s.set_border_width_all(1);s.set_corner_radius_all(3)
 s.content_margin_left=padding;s.content_margin_right=padding;s.content_margin_top=padding;s.content_margin_bottom=padding
 return s

func page()->Control:
 var p=Control.new();add_child(p);p.set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT)
 p.mouse_filter=Control.MOUSE_FILTER_IGNORE
 return p

func region(parent:Control,x:float,y:float,w:float,h:float,opaque:bool=true)->PanelContainer:
 var p=PanelContainer.new();parent.add_child(p)
 p.anchor_left=x;p.anchor_top=y;p.anchor_right=x+w;p.anchor_bottom=y+h
 p.offset_left=4;p.offset_top=4;p.offset_right=-4;p.offset_bottom=-4
 p.add_theme_stylebox_override("panel",style(Color("#202a35") if opaque else Color("#202a35e8")))
 return p

func stack(parent:Control)->VBoxContainer:
 var v=VBoxContainer.new();parent.add_child(v);v.add_theme_constant_override("separation",5);return v

func row(parent:Control)->HBoxContainer:
 var h=HBoxContainer.new();parent.add_child(h);h.add_theme_constant_override("separation",5);return h

func txt(parent:Control,value:String,sz:int=15,color:Color=Color("#e5ebef"))->Label:
 var l=Label.new();parent.add_child(l);l.text=value;l.add_theme_font_size_override("font_size",sz);l.add_theme_color_override("font_color",color)
 l.mouse_filter=Control.MOUSE_FILTER_IGNORE
 return l

func key(parent:Control,value:String,action:Callable,color:Color=Color("#35434f"),height:float=33.0)->Button:
 var b=Button.new();parent.add_child(b);b.text=value;b.custom_minimum_size.y=height;b.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 b.focus_mode=Control.FOCUS_NONE;b.add_theme_font_size_override("font_size",15)
 b.add_theme_stylebox_override("normal",style(color));b.add_theme_stylebox_override("hover",style(color.lightened(.12)))
 b.add_theme_stylebox_override("pressed",style(color.darkened(.18),Color("#e9bb65")))
 b.add_theme_stylebox_override("disabled",style(Color("#28313a")))
 b.pressed.connect(action)
 return b

func background(p:Control):
 var bg=ColorRect.new();p.add_child(bg);bg.set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT);bg.color=Color("#131b24")

func header(p:Control,title:String)->HBoxContainer:
 var h=row(region(p,0,0,1,.105))
 txt(h,"SELF MADE   /   "+title,23)
 var spacer=Control.new();h.add_child(spacer);spacer.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 return h

func build_home():
 home=page();background(home);header(home,"WELDING SIMULATOR")
 var v=stack(region(home,.12,.18,.76,.69))
 txt(v,"MECHANIZED GTAW",28,Color("#e5bb68"))
 txt(v,"Select an operating mode. The arc remains off until START.",17)
 var r=row(v)
 key(r,"NEW WELD",func():open_setup(),Color("#35664b"),72)
 key(r,"PROGRAMS",func():open_setup(),Color("#365e83"),72)
 r=row(v)
 key(r,"MANUAL CONTROL",func():enter_manual(),Color("#35434f"),72)
 key(r,"LAST RESULT",func():show_review(),Color("#35434f"),72)
 txt(v,"304L stainless  •  Bead on plate  •  0.035 in filler",17)
 txt(v,"Program setup, live control and review use the same physical simulation.",14,Color("#a5b6c6"))

func number(parent:Control,minimum:float,maximum:float,step:float,value:float)->SpinBox:
 var s=SpinBox.new();parent.add_child(s);s.min_value=minimum;s.max_value=maximum;s.step=step;s.value=value
 s.custom_minimum_size=Vector2(90,32);s.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 s.get_line_edit().add_theme_font_size_override("font_size",16)
 return s

func build_setup():
 setup=page();background(setup)
 var h=header(setup,"PROGRAM SETUP")
 key(h,"HOME",func():go_home())
 var v=stack(region(setup,.04,.12,.92,.84))
 var r=row(v)
 txt(r,"PROGRAM",15)
 program_name=LineEdit.new();r.add_child(program_name);program_name.text=active_program;program_name.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 program_picker=OptionButton.new();r.add_child(program_picker);program_picker.custom_minimum_size.x=190
 program_picker.item_selected.connect(func(i:int):select_program(i))
 key(r,"SAVE",func():save_program())
 var grid=GridContainer.new();v.add_child(grid);grid.columns=3;grid.add_theme_constant_override("h_separation",8)
 for c in CHANNELS:
  var panel=PanelContainer.new();grid.add_child(panel);panel.size_flags_horizontal=Control.SIZE_EXPAND_FILL
  panel.add_theme_stylebox_override("panel",style(Color("#283644"),c[7]))
  var cell=stack(panel);txt(cell,c[1]+"   "+c[2],14,c[7].lightened(.45))
  editor[c[0]]=number(cell,c[3],c[4],c[5],settings[c[0]])
 r=row(v)
 txt(r,"Preheat (s)",15);editor["preheat"]=number(r,.2,5.0,.1,settings["preheat"])
 txt(r,"Length (mm)",15);editor["length"]=number(r,10.0,152.0,1.0,settings["length"])
 r=row(v)
 for item in [["avc","AVC"],["osc","Oscillation"],["filler","Filler"]]:
  var check=CheckButton.new();r.add_child(check);check.text=item[1];check.button_pressed=settings[item[0]];editor[item[0]]=check
 setup_notice=txt(v,"0.035 in (0.889 mm) filler • units shown explicitly",14,Color("#afc1d0"))
 r=row(v)
 key(r,"LOAD TO CONTROLLER",func():arm_program(),Color("#35664b"),42)
 key(r,"CANCEL",func():go_home())
 refresh_program_picker()

func build_live():
 live=page()
 var top=stack(region(live,0,0,1,.205))
 var h=row(top)
 txt(h,"SELF MADE  /  OPERATOR",19,Color("#e5bb68"))
 machine_state=txt(h,"READY",19,Color("#d9e5ef"));machine_state.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 key(h,"HOME",func():go_home(),Color("#35434f"),28)
 key(h,"SETUP",func():open_setup(),Color("#35434f"),28)
 var strip=row(top)
 for c in CHANNELS:
  var p=PanelContainer.new();strip.add_child(p);p.size_flags_horizontal=Control.SIZE_EXPAND_FILL
  p.add_theme_stylebox_override("panel",style(c[7],c[7].lightened(.25),4))
  var v=stack(p);v.add_theme_constant_override("separation",1)
  txt(v,c[1]+"  "+c[2],12)
  meters[c[0]]=txt(v,"Actual —",15)
  var spin=number(v,c[3],c[4],c[5],settings[c[0]])
  overrides[c[0]]=spin
  var channel:String=c[0]
  spin.value_changed.connect(func(value:float):set_parameter(channel,value))
 var left=stack(region(live,0,.21,.205,.61))
 txt(left,"WELD SEQUENCE",14,Color("#e5bb68"))
 var r=row(left)
 start_button=key(r,"START",func():start_run(),Color("#277144"),42)
 stop_button=key(r,"STOP",func():stop_run(),Color("#983b3e"),42)
 estop_button=key(left,"E-STOP",func():toggle_emergency(),Color("#9c4431"),35)
 hold_button=key(left,"TRAVEL HOLD",func():toggle_hold())
 avc_button=key(left,"AVC",func():toggle_avc())
 osc_button=key(left,"OSCILLATION",func():toggle_osc())
 filler_button=key(left,"FILLER",func():toggle_filler())
 txt(left,"MANUAL AXIS",14,Color("#e5bb68"))
 var selector=OptionButton.new();left.add_child(selector)
 for item in ["TRAVEL","TORCH Z","FILLER X","FILLER Z"]:selector.add_item(item)
 selector.item_selected.connect(func(i:int):manual_axis=selector.get_item_text(i))
 r=row(left)
 key(r,"− JOG",func():jog_axis(-1))
 key(r,"+ JOG",func():jog_axis(1))
 var right=stack(region(live,.795,.21,.205,.61))
 txt(right,"PROCESS MONITOR",14,Color("#e5bb68"))
 readout=txt(right,"",14);readout.autowrap_mode=TextServer.AUTOWRAP_WORD_SMART
 txt(right,"TREND  A / V / IPM",13)
 graph=Trend.new();right.add_child(graph);graph.custom_minimum_size.y=70;graph.size_flags_vertical=Control.SIZE_EXPAND_FILL
 r=row(right)
 key(r,"VIEW",func():cycle_view())
 key(r,"THERMAL",func():toggle_thermal())
 r=row(right);txt(r,"SHADE",13);shade=number(r,0,6,1,0)
 shade.value_changed.connect(func(v:float):lab.shade_level=int(v))
 var bottom=stack(region(live,0,.825,1,.175))
 r=row(bottom)
 txt(r,"EVENT LOG",13,Color("#e5bb68"))
 key(r,"RESET VIEW",func():lab.reset_camera(),Color("#35434f"),26)
 key(r,"SOUND",func():lab.audio_muted=not lab.audio_muted,Color("#35434f"),26)
 key(r,"REVIEW",func():show_review(),Color("#35434f"),26)
 log_view=txt(bottom,"",13,Color("#b9c9d7"))

func build_review():
 review=page();background(review)
 var h=header(review,"WELD REVIEW")
 key(h,"HOME",func():go_home())
 var v=stack(region(review,.16,.16,.68,.70))
 txt(v,"LAST SIMULATION RESULT",24,Color("#e5bb68"))
 review_text=txt(v,"No result yet.",19)
 review_text.autowrap_mode=TextServer.AUTOWRAP_WORD_SMART
 key(v,"INSPECT PLATE",func():show_page("LIVE"),Color("#365e83"),44)
 key(v,"EDIT PROGRAM",func():open_setup(),Color("#35434f"),44)
 key(v,"NEW RUN",func():arm_program(),Color("#35664b"),44)

func show_page(next:String):
 mode=next
 home.visible=next=="HOME";setup.visible=next=="SETUP";live.visible=next=="LIVE";review.visible=next=="REVIEW"

func event_log(message:String):
 log_lines.append("%.1fs  %s"%[lab.solver.elapsed,message])
 if log_lines.size()>40:log_lines.pop_front()
 if is_instance_valid(log_view):
  var lines=PackedStringArray()
  for i in range(maxi(0,log_lines.size()-3),log_lines.size()):lines.append(log_lines[i])
  log_view.text="\n".join(lines)

func halt():
 lab.solver.heat_on=false;lab.solver.stopped=true;lab.solver.travel_hold=true
 lab.solver.jog_pending=false;lab.solver.avc_velocity=0.0
 lab.solver.wire_actual_feed=0.0;lab.jog_direction=0

func go_home():
 halt();lab.paused=true
 if stage=="WELD" or stage=="PREHEAT" or stage=="HOLD":stage="STOPPED"
 show_page("HOME")

func open_setup():
 halt();lab.paused=true
 if stage=="WELD" or stage=="PREHEAT" or stage=="HOLD":stage="STOPPED"
 for k in editor:
  if editor[k] is SpinBox:editor[k].set_value_no_signal(settings[k])
  else:editor[k].set_pressed_no_signal(settings[k])
 program_name.text=active_program
 show_page("SETUP")

func read_editor():
 for k in editor:
  if editor[k] is SpinBox:settings[k]=editor[k].value
  else:settings[k]=editor[k].button_pressed
 active_program=program_name.text.strip_edges()
 if active_program.is_empty():active_program="Untitled weld"

func apply_program():
 for c in CHANNELS:
  var k:String=c[0]
  set_parameter(k,float(settings[k]))
  overrides[k].set_value_no_signal(settings[k])
 lab.solver.preheat_seconds=settings["preheat"];lab.solver.program_end=Solver.START+settings["length"]
 lab.solver.avc_enabled=settings["avc"];lab.solver.weave_enabled=settings["osc"];lab.solver.filler=settings["filler"]

func arm_program():
 if mode=="SETUP":read_editor()
 halt();lab.solver.reset();apply_program();halt()
 lab.paused=true;lab.accum=0.0;lab.state_dirty=true
 graph.samples.clear();graph.queue_redraw()
 stage="E-STOP" if emergency else "READY"
 show_page("LIVE");event_log("Program loaded: "+active_program)

func enter_manual():
 halt();lab.paused=false;stage="E-STOP" if emergency else "MANUAL"
 show_page("LIVE");event_log("Manual control / arc disabled")

func start_run():
 if emergency or stage=="WELD" or stage=="PREHEAT" or stage=="HOLD":return
 lab.solver.reset();apply_program()
 lab.solver.heat_on=true;lab.solver.stopped=false;lab.solver.resume_travel()
 lab.paused=false;lab.accum=0.0;lab.state_dirty=true
 stage="PREHEAT";graph.samples.clear();graph.queue_redraw();event_log("START / preheat")

func stop_run():
 halt();lab.paused=false;stage="COOLING";event_log("STOP / arc and travel off")

func toggle_emergency():
 emergency=not emergency
 halt();lab.paused=emergency
 stage="E-STOP" if emergency else "STOPPED"
 event_log("Emergency stop latched" if emergency else "Emergency stop reset / START required")

func toggle_hold():
 if emergency or stage not in ["WELD","HOLD"]:return
 if lab.solver.travel_hold:lab.solver.resume_travel();stage="WELD";event_log("Travel resumed")
 else:lab.solver.travel_hold=true;stage="HOLD";event_log("Travel held / arc remains on")

func toggle_avc():
 lab.solver.avc_enabled=not lab.solver.avc_enabled;lab.solver.avc_velocity=0.0
 settings["avc"]=lab.solver.avc_enabled;event_log("AVC "+("on" if settings["avc"] else "off"))
func toggle_osc():
 lab.solver.weave_enabled=not lab.solver.weave_enabled;settings["osc"]=lab.solver.weave_enabled
 event_log("Oscillation "+("on" if settings["osc"] else "off"))
func toggle_filler():
 lab.solver.filler=not lab.solver.filler;settings["filler"]=lab.solver.filler
 event_log("Filler "+("on" if settings["filler"] else "off"))

func jog_axis(direction:int):
 if emergency:return
 var s=lab.solver
 match manual_axis:
  "TRAVEL":
   s.jog(direction);lab.paused=false
   if stage=="WELD":stage="HOLD"
  "TORCH Z":
   if s.avc_enabled:event_log("Disable AVC before manual torch Z");return
   s.avc_offset=clampf(s.avc_offset+direction*.254,-3.0,8.0)
  "FILLER X":s.rod_x=clampf(s.rod_x+direction*.5,-5.0,5.0)
  "FILLER Z":s.rod_height=clampf(s.rod_height+direction*.5,-3.0,5.0)
 if manual_axis!="TRAVEL":
  # Position changes must update even with the feed motor stopped.
  if not s.heat_on:s.advance_wire(0.0)
  lab.state_dirty=true

func set_parameter(channel:String,value:float):
 settings[channel]=value
 var s=lab.solver
 match channel:
  "current":s.current=value
  "voltage":s.voltage_setpoint=value
  "travel":s.set_speed_ipm(value)
  "feed":s.wire_feed=value*25.4/60.0
  "width":s.weave_width=value
  "frequency":s.weave_frequency=value

func cycle_view():
 if not lab.overhead and not lab.overview:lab.overhead=true
 elif lab.overhead:lab.overhead=false;lab.overview=true
 else:lab.overview=false
 lab.reset_camera()
func toggle_thermal():
 lab.thermal=not lab.thermal
 if lab.surface_mat!=null:lab.surface_mat.set_shader_parameter("thermal_view",lab.thermal)

func show_review():
 if stage in ["PREHEAT","WELD","HOLD"]:stop_run()
 halt();lab.paused=true
 var s=lab.solver
 review_text.text="Program: %s\nTravel: %.2f in   |   Filler deposited: %.2f mm³\nPeak currently: %.0f K   |   Spilled filler: %.2f mm³\nVolume balance: %.4f mm³\nResult is simulated, not a weld qualification."%[active_program,(s.torch_x-Solver.START)/25.4,s.deposited,s.max_temp,s.rod_spilled,absf(s.volume()-s.deposited)]
 show_page("REVIEW")

func tick(dt:float):
 if mode!="LIVE":return
 var s=lab.solver
 if stage=="PREHEAT" and s.elapsed>=s.preheat_seconds and s.heat_on:stage="WELD";event_log("Preheat complete / travel enabled")
 if stage in ["WELD","PREHEAT","HOLD"] and not s.heat_on:stage="COOLING";halt();event_log("Arc ended / cooling")
 if stage=="COOLING" and s.pool_cells==0:stage="COMPLETE";lab.paused=true;event_log("Cooling complete")
 machine_state.text=stage+"  |  "+active_program
 meters["current"].text="Actual %.0f"%(s.current if s.heat_on else 0.0)
 meters["voltage"].text="Actual %.1f"%(s.voltage if s.heat_on else 0.0)
 meters["travel"].text="Actual %.1f"%(s.speed_ipm() if s.heat_on and not s.travel_hold and s.elapsed>s.preheat_seconds else 0.0)
 meters["feed"].text="Actual %.1f"%(s.wire_actual_feed*60.0/25.4)
 meters["width"].text="Set %.1f"%s.weave_width
 meters["frequency"].text="Set %.2f"%s.weave_frequency
 avc_button.text="AVC: "+("ON" if s.avc_enabled else "OFF")
 osc_button.text="OSC: "+("ON" if s.weave_enabled else "OFF")
 filler_button.text="FILLER: "+("ON" if s.filler else "OFF")
 hold_button.text="RESUME TRAVEL" if s.travel_hold else "TRAVEL HOLD"
 estop_button.text="RESET E-STOP" if emergency else "E-STOP"
 start_button.disabled=emergency or stage in ["PREHEAT","WELD","HOLD","COOLING"]
 stop_button.disabled=emergency or stage not in ["PREHEAT","WELD","HOLD"]
 readout.text="Gap %.2f mm  |  Z %+.2f\nTravel %.2f in  |  %.0f Hz\nPool %.2f mm  |  %.0f K\nFiller .035 in  |  %s\nNozzle X %+.1f  Z %+.1f\nDeposit %.2f mm³"%[s.arc_gap,s.avc_offset,(s.torch_x-Solver.START)/25.4,lab.sim_rate,s.pool_width,s.max_temp,s.rod_state,s.rod_x,s.rod_height,s.deposited]
 trace_clock+=dt
 if trace_clock>=.20:
  trace_clock=0.0
  graph.add_sample(Vector3(s.current/250.0 if s.heat_on else 0.0,s.voltage/16.0 if s.heat_on else 0.0,s.speed_ipm()/20.0 if stage=="WELD" else 0.0))

func load_programs():
 if not FileAccess.file_exists(SAVE_PATH):return
 var file=FileAccess.open(SAVE_PATH,FileAccess.READ)
 if file==null:return
 var data=JSON.parse_string(file.get_as_text())
 if data is Dictionary:saved=data

func refresh_program_picker():
 program_picker.clear();program_picker.add_item("Saved programs")
 for name_ in saved:program_picker.add_item(str(name_))

func select_program(i:int):
 if i<=0:return
 var name_=program_picker.get_item_text(i)
 var values=saved.get(name_,{})
 if not values is Dictionary:return
 for c in CHANNELS:
  if values.has(c[0]) and (values[c[0]] is float or values[c[0]] is int):editor[c[0]].value=clampf(float(values[c[0]]),c[3],c[4])
 for k in ["preheat","length"]:
  if values.has(k) and (values[k] is float or values[k] is int):editor[k].value=float(values[k])
 for k in ["avc","osc","filler"]:
  if values.has(k) and values[k] is bool:editor[k].button_pressed=values[k]
 program_name.text=name_;setup_notice.text="Loaded "+name_

func save_program():
 read_editor();saved[active_program]=settings.duplicate(true)
 if not test_mode:
  var f=FileAccess.open(SAVE_PATH,FileAccess.WRITE)
  if f==null:setup_notice.text="Save failed";return
  f.store_string(JSON.stringify(saved))
 refresh_program_picker();setup_notice.text="Saved "+active_program

func validate_controls()->bool:
 if mode!="HOME" or lab.solver.heat_on:return false
 open_setup()
 editor["current"].value=145.0;editor["voltage"].value=13.0;editor["travel"].value=6.0;editor["feed"].value=18.0
 editor["length"].value=50.0;editor["preheat"].value=.8
 program_name.text="Regression";save_program();editor["current"].value=90.0;select_program(1)
 if editor["current"].value!=145.0:return false
 arm_program()
 if stage!="READY" or lab.solver.heat_on or absf(lab.solver.current-145.0)>.001 or absf(lab.solver.wire_feed-7.62)>.001:return false
 start_run()
 if stage!="PREHEAT" or not lab.solver.heat_on or absf(lab.solver.preheat_seconds-.8)>.001:return false
 set_parameter("current",155.0)
 if lab.solver.current!=155.0:return false
 toggle_emergency();start_run()
 if not emergency or lab.solver.heat_on:return false
 toggle_emergency();enter_manual();manual_axis="FILLER X";jog_axis(1)
 if absf(lab.solver.rod_x-.5)>.001 or lab.solver.heat_on:return false
 go_home()
 print("WELD HMI PASS menu, program save/load, parameter binding, start, emergency latch and manual jog")
 return true
