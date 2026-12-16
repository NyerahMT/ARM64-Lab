extends Control
# Generic simulator HMI. All controls operate the simulated machine only.
const Solver=preload("res://weld_solver.gd")
const SAVE_PATH="user://weld_programs.json"
const CHANNELS=[
 ["current","CURRENT","A",40.0,250.0,1.0,160.0,Color("#963f40")],
 ["voltage","ARC VOLTAGE","V",9.0,16.0,.1,12.0,Color("#365e9b")],
 ["travel","TRAVEL","IPM",.5,20.0,.1,7.1,Color("#367951")],
 ["feed","FILLER FEED","IPM",0.0,60.0,.5,23.6,Color("#287b80")],
 ["width","OSC WIDTH","in",0.0,.240,.001,.079,Color("#75609b")],
 ["osc_speed","OSC SPEED","in/s",.004,.790,.001,.102,Color("#75609b")]
]
const MODULES=[
 ["POWER SUPPLY",["current","pulse","background","pulse_hz","pulse_duty"]],
 ["AVC / HEIGHT",["voltage","avc"]],
 ["TRAVEL AXIS",["travel","length"]],
 ["FILLER FEED",["feed","supply","filler"]],
 ["OSCILLATION",["width","osc_speed","left_hold","right_hold","osc"]],
 ["SEQUENCE",["preheat"]]
]
const EXTRA={
 "preheat":["PREHEAT","s",.2,5.0,.1],
 "supply":["FILLER STOCK","in",4.0,3937.0,.1],
 "length":["WELD LENGTH","in",.4,6.0,.01],
 "pulse":["PULSE ENABLE","",0,1,1],
 "background":["BACKGROUND","A",5.0,250.0,1.0],
 "pulse_hz":["PULSE RATE","pps",.1,30.0,.1],
 "pulse_duty":["PEAK TIME","%",5.0,95.0,1.0],
 "left_hold":["LEFT HOLD","s",0.0,2.0,.05],
 "right_hold":["RIGHT HOLD","s",0.0,2.0,.05],
 "avc":["AVC ENABLE","",0,1,1],
 "osc":["OSC ENABLE","",0,1,1],
 "filler":["FILLER ENABLE","",0,1,1]
}
var lab
var module_list:VBoxContainer
var param_list:VBoxContainer
var detail_title:Label
var detail_info:Label
var profile:Profile
var edit_rows:Dictionary={}
var selected_module:int=-1
var selected_param:String=""
var monitor_panel:PanelContainer
var live_details:PanelContainer
var live_detail_title:Label
var live_detail_spin:SpinBox
var live_channel:String=""
var mode:String="HOME"
var stage:String="READY"
var live:Control
var live_gpu_panel:PanelContainer
var performance_label:Label
var home:Control
var workpiece_label:Label
var pipe_dialog:ConfirmationDialog
var pipe_diameter:SpinBox
var pipe_wall:SpinBox
var pipe_length:SpinBox
var pipe_bevel:SpinBox
var pipe_land:SpinBox
var setup:Control
var review:Control
var editor:Dictionary={}
var overrides:Dictionary={}
var meters:Dictionary={}
var program_meters:Dictionary={}
var live_values:Dictionary={}
var live_detail_base:Label
var live_power_tabs:HBoxContainer
var live_osc_tabs:HBoxContainer
var live_status:Label
var travel_controls:Array[Button]=[]
var edit_button:Button
var setup_button:Button
var weld_button:Button
var home_button:Button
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
var pulse_button:Button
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
var torch_knob:AxisKnob
var wire_knob:AxisKnob
var torch_position_label:Label
var wire_position_label:Label
var stock_alarm:bool=false
var meter_clock:float=0.0
var new_plate_dialog:ConfirmationDialog
var feed_stall_time:float=0.0
var feed_stall_logged:bool=false

# Spring-centered two-axis jog knob. Touch and mouse are both captured;
# the global release path also stops a drag that ends off the control.
class AxisKnob extends Control:
 var deflection:Vector2=Vector2.ZERO
 var owner_touch:int=-1
 var mouse_active:bool=false
 func _ready():
  mouse_filter=Control.MOUSE_FILTER_STOP
  custom_minimum_size=Vector2(72,72)
  size_flags_horizontal=Control.SIZE_EXPAND_FILL
 func center():
  owner_touch=-1;mouse_active=false;deflection=Vector2.ZERO;queue_redraw()
 func set_point(point:Vector2):
  var radius=maxf(1.0,minf(size.x,size.y)*.39)
  var raw=((point-size*.5)/radius).limit_length(1.0)
  var magnitude=raw.length()
  deflection=Vector2.ZERO if magnitude<.10 else Vector2(raw.x,-raw.y).normalized()*((magnitude-.10)/.90)
  queue_redraw()
 func _gui_input(event:InputEvent):
  if event is InputEventScreenTouch:
   if event.pressed and owner_touch<0 and not mouse_active:
    owner_touch=event.index;set_point(event.position);accept_event()
   elif not event.pressed and event.index==owner_touch:
    center();accept_event()
  elif event is InputEventScreenDrag and event.index==owner_touch:
   set_point(event.position);accept_event()
  elif event is InputEventMouseButton and event.button_index==MOUSE_BUTTON_LEFT:
   if owner_touch>=0:accept_event();return
   if event.pressed:
    mouse_active=true;set_point(event.position)
   else:center()
   accept_event()
  elif event is InputEventMouseMotion and mouse_active:
   set_point(event.position);accept_event()
 func _input(event:InputEvent):
  if event is InputEventScreenTouch and not event.pressed and event.index==owner_touch:center()
  elif event is InputEventMouseButton and not event.pressed and event.button_index==MOUSE_BUTTON_LEFT and mouse_active:center()
 func _notification(what:int):
  if what==NOTIFICATION_APPLICATION_FOCUS_OUT:center()
  if what==NOTIFICATION_VISIBILITY_CHANGED and not is_visible_in_tree():center()
 func _draw():
  var c=size*.5
  var r=minf(size.x,size.y)*.42
  draw_rect(Rect2(Vector2.ZERO,size),Color("#242729"))
  draw_circle(c,r,Color("#111416"))
  draw_arc(c,r,0.0,TAU,40,Color("#777d80"),1.5,true)
  draw_line(c-Vector2(r,0),c+Vector2(r,0),Color("#51575a"),1.0)
  draw_line(c-Vector2(0,r),c+Vector2(0,r),Color("#51575a"),1.0)
  for a in [0.0,PI*.5,PI,PI*1.5]:
   var d=Vector2(cos(a),sin(a))
   draw_line(c+d*(r-5.0),c+d*r,Color("#bfc3c4"),2.0)
  var p=c+Vector2(deflection.x,-deflection.y)*r*.68
  draw_line(c,p,Color("#a6acaf"),3.0,true)
  draw_circle(p,r*.32,Color("#646a6d"))
  draw_arc(p,r*.32,0.0,TAU,24,Color("#d5d8d9"),1.2,true)
  draw_circle(p,r*.11,Color("#303436"))

class Profile extends Control:
 var points:PackedVector2Array=PackedVector2Array()
 var x_label:String=""
 var y_label:String=""
 var low:float=0.0
 var high:float=1.0
 var duration:float=1.0
 func update_profile(p:PackedVector2Array,x:String,y:String,lo:float,hi:float,seconds:float):
  points=p;x_label=x;y_label=y;low=lo;high=hi;duration=seconds;queue_redraw()
 func _draw():
  draw_rect(Rect2(Vector2.ZERO,size),Color("#e0e2df"))
  var area=Rect2(48,20,maxf(10.0,size.x-64),maxf(10.0,size.y-55))
  var font=ThemeDB.fallback_font
  for i in range(5):
   var f=float(i)/4.0
   var yy=area.position.y+area.size.y*(1.0-f)
   var xx=area.position.x+area.size.x*f
   draw_line(Vector2(area.position.x,yy),Vector2(area.end.x,yy),Color("#b7bbb7"),1.0)
   draw_line(Vector2(xx,area.position.y),Vector2(xx,area.end.y),Color("#b7bbb7"),1.0)
   draw_string(font,Vector2(4,yy+4),"%.2f"%lerpf(low,high,f),HORIZONTAL_ALIGNMENT_LEFT,-1,11,Color("#363a38"))
   draw_string(font,Vector2(xx-10,area.end.y+15),"%.1f"%(duration*f),HORIZONTAL_ALIGNMENT_LEFT,-1,11,Color("#363a38"))
  draw_rect(area,Color("#5e6660"),false,1.0)
  draw_string(font,Vector2(5,13),y_label,HORIZONTAL_ALIGNMENT_LEFT,-1,11,Color("#363a38"))
  draw_string(font,Vector2(area.get_center().x-30,size.y-4),x_label,HORIZONTAL_ALIGNMENT_LEFT,-1,11,Color("#363a38"))
  if points.size()<2:return
  var path=PackedVector2Array()
  for p in points:path.append(area.position+Vector2(p.x/maxf(duration,.001)*area.size.x,(1.0-(p.y-low)/maxf(high-low,.001))*area.size.y))
  draw_polyline(path,Color("#303b36"),2.0,true)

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
 settings["length"]=4.72
 settings["supply"]=393.7
 settings["pulse"]=false;settings["background"]=80.0;settings["pulse_hz"]=1.0;settings["pulse_duty"]=50.0
 settings["left_hold"]=0.0;settings["right_hold"]=0.0
 if not test_mode:load_programs()
 build_home();build_setup();build_live();build_review()
 lab.solver.heat_on=false;lab.solver.stopped=true;lab.paused=true
 show_page("HOME")
 event_log("Simulator ready. Select a program.")

func style(color:Color,edge:Color=Color("#676b6d"),padding:float=3.0)->StyleBoxFlat:
 var s=StyleBoxFlat.new()
 s.bg_color=color;s.border_color=edge;s.set_border_width_all(1);s.set_corner_radius_all(0)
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
 p.add_theme_stylebox_override("panel",style(Color("#292d30") if opaque else Color("#292d30ee")))
 return p

func stack(parent:Control)->VBoxContainer:
 var v=VBoxContainer.new();parent.add_child(v);v.add_theme_constant_override("separation",3);return v

func row(parent:Control)->HBoxContainer:
 var h=HBoxContainer.new();parent.add_child(h);h.add_theme_constant_override("separation",3);return h

func txt(parent:Control,value:String,sz:int=13,color:Color=Color("#e5ebef"))->Label:
 var l=Label.new();parent.add_child(l);l.text=value;l.add_theme_font_size_override("font_size",sz);l.add_theme_color_override("font_color",color)
 l.mouse_filter=Control.MOUSE_FILTER_IGNORE
 return l

func key(parent:Control,value:String,action:Callable,color:Color=Color("#44484a"),height:float=27.0)->Button:
 var b=Button.new();parent.add_child(b);b.text=value;b.custom_minimum_size.y=height;b.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 b.focus_mode=Control.FOCUS_NONE;b.add_theme_font_size_override("font_size",12)
 b.add_theme_stylebox_override("normal",style(color));b.add_theme_stylebox_override("hover",style(color.lightened(.12)))
 b.add_theme_stylebox_override("pressed",style(color.darkened(.18),Color("#d5d7d6")))
 b.add_theme_stylebox_override("disabled",style(Color("#303234")))
 b.pressed.connect(action)
 return b

func background(p:Control):
 var bg=ColorRect.new();p.add_child(bg);bg.set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT);bg.color=Color("#1c1f21")

func header(p:Control,title:String)->HBoxContainer:
 var h=row(region(p,0,0,1,.105))
 txt(h,"SELF MADE   /   "+title,17)
 var spacer=Control.new();h.add_child(spacer);spacer.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 return h

func build_home():
 home=page();background(home);header(home,"WELDING SIMULATOR")
 var v=stack(region(home,.22,.20,.56,.59))
 txt(v,"MECHANIZED GTAW",21,Color("#c8cbca"))
 txt(v,"Select an operating mode. The arc remains off until START.",17)
 var r=row(v)
 key(r,"WELD / LEGACY",func():arm_program(),Color("#44484a"),42)
 key(r,"WELD / THERMAL",func():open_thermal_weld(),Color("#31583e"),42)
 key(r,"PUDDLE LAB",func():open_stationary_game(),Color("#31583e"),42)
 key(r,"EDIT PROGRAM",func():open_setup(),Color("#44484a"),42)
 r=row(v)
 key(r,"SETUP / JOG",func():enter_manual(),Color("#44484a"),42)
 key(r,"LAST RESULT",func():show_review(),Color("#44484a"),42)
 r=row(v)
 key(r,"NEW WORKPIECE",func():select_workpiece(false),Color("#44484a"),34)
 key(r,"NEW ROTATING PIPE",func():open_pipe_setup(),Color("#44484a"),34)
 workpiece_label=txt(v,"304L stainless  /  Plate  /  .035 in filler",15)
 txt(v,"Program setup, live control and review use the same physical simulation.",14,Color("#a5b6c6"))

func open_thermal_weld():
 if test_mode or emergency or lab.solver.heat_on:return
 if lab.solver.pipe_mode():
  event_log("Thermal weld currently supports flat plate only");return
 halt();lab.paused=true
 show_page("EXPERIMENTAL_GAME")
 var backend=preload("res://weld_stationary_game.gd").new()
 backend.garage=lab
 add_child(backend)
 backend.exit_requested.connect(func():
  backend.hide();backend.process_mode=Node.PROCESS_MODE_DISABLED;backend.queue_free()
  show_page("HOME")
 )

func open_experimental_game():
 if test_mode or lab.solver.heat_on:return
 halt();lab.paused=true
 show_page("EXPERIMENTAL_GAME")
 var backend=preload("res://weld_game_backend.gd").new()
 add_child(backend)
 backend.exit_requested.connect(func():
  backend.hide();backend.process_mode=Node.PROCESS_MODE_DISABLED;backend.queue_free()
  show_page("HOME")
 )

func open_stationary_game():
 if test_mode or lab.solver.heat_on:return
 halt();lab.paused=true
 show_page("EXPERIMENTAL_GAME")
 var backend=preload("res://weld_stationary_game.gd").new()
 add_child(backend)
 backend.exit_requested.connect(func():
  backend.hide();backend.process_mode=Node.PROCESS_MODE_DISABLED;backend.queue_free()
  show_page("HOME")
 )

func open_pipe_setup():
 if emergency or lab.solver.heat_on:return
 if not is_instance_valid(pipe_dialog):
  pipe_dialog=ConfirmationDialog.new();add_child(pipe_dialog)
  pipe_dialog.title="Rotating pipe / 1G"
  pipe_dialog.dialog_text="New workpiece clears previous deposits."
  var v=VBoxContainer.new();pipe_dialog.add_child(v)
  v.add_theme_constant_override("separation",8)
  var r=row(v);txt(r,"Outside diameter (in)");pipe_diameter=number(r,.86,2.13,.01,2.0)
  r=row(v);txt(r,"Wall thickness (in)");pipe_wall=number(r,.04,.25,.005,.125)
  r=row(v);txt(r,"Pipe length (in)");pipe_length=number(r,1.4,6.0,.1,4.0)
  r=row(v);txt(r,"Bevel per side (deg)");pipe_bevel=number(r,0.0,55.0,.5,37.5)
  r=row(v);txt(r,"Root land (in)");pipe_land=number(r,.01,.125,.005,.030)
  txt(v,"Closed root / 0.000 in gap",12)
  pipe_dialog.confirmed.connect(func():select_workpiece(true))
 pipe_dialog.popup_centered(Vector2i(480,320))

func select_workpiece(enabled:bool):
 if emergency or lab.solver.heat_on:return
 if test_mode:lab.solver.configure_pipe(enabled)
 else:lab.configure_workpiece(enabled,pipe_diameter.value if enabled else 2.0,pipe_wall.value if enabled else .125,pipe_length.value if enabled else 4.0,pipe_bevel.value if enabled else 37.5,pipe_land.value if enabled else .030)
 halt();apply_program();lab.paused=true;lab.accum=0.0;lab.state_dirty=true;stage="READY"
 workpiece_label.text=("304L pipe / %.3f in OD / %.3f in wall"%[2.0*lab.solver.pipe_radius()/25.4,lab.solver.pipe_wall_mm/25.4]) if enabled else "304L stainless / Plate / .035 in filler"
 event_log("New workpiece / prior passes cleared")
 show_page("HOME")

func number(parent:Control,minimum:float,maximum:float,step:float,value:float)->SpinBox:
 var s=SpinBox.new();parent.add_child(s);s.min_value=minimum;s.max_value=maximum;s.step=step;s.value=value
 s.custom_minimum_size=Vector2(70,24);s.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 s.get_line_edit().add_theme_font_size_override("font_size",13)
 return s

func spec(k:String)->Array:
 for c in CHANNELS:
  if c[0]==k:return [c[1],c[2],c[3],c[4],c[5]]
 return EXTRA[k]

func editor_value(k:String)->float:
 if editor[k] is SpinBox:return editor[k].value
 return 1.0 if editor[k].button_pressed else 0.0

func refresh_profile():
 if selected_param.is_empty() or not is_instance_valid(profile):return
 var k=selected_param
 var config=spec(k)
 var duration=maxf(.1,editor_value("preheat")+editor_value("length")/maxf(.001,editor_value("travel")/60.0))
 var pre=editor_value("preheat")
 var value=editor_value(k)
 var lo:float=0.0
 var hi:float=maxf(1.0,value*1.2)
 var points=PackedVector2Array()
 if selected_module==4:
  var width=editor_value("width");var speed=editor_value("osc_speed")
  var left=editor_value("left_hold");var right=editor_value("right_hold")
  duration=Solver.oscillation_period(width,speed,left,right)*2.0
  lo=-maxf(.01,width*.6);hi=-lo
  for i in range(241):
   var t=duration*float(i)/240.0
   points.append(Vector2(t,Solver.oscillation_position(t,width,speed,left,right)))
  profile.update_profile(points,"Time (s)","Cross position (in)",lo,hi,duration)
  detail_info.text="Cycle %.2f s   |   Traverse %.2f s   |   L %.2f s / R %.2f s   |   %s"%[duration*.5,width/maxf(.01,speed),left,right,"Enabled" if editor_value("osc")>0.0 else "Preview / disabled"]
  return
 if selected_module==0 and editor_value("pulse")>0.0:
  var hz=editor_value("pulse_hz");var duty=editor_value("pulse_duty")*.01
  var peak=editor_value("current");var bg=minf(peak,editor_value("background"))
  duration=2.0/hz
  hi=maxf(1.0,peak*1.15)
  for cycle in range(2):
   var t=float(cycle)/hz
   points.append(Vector2(t,peak));points.append(Vector2(t+duty/hz,peak))
   points.append(Vector2(t+duty/hz,bg));points.append(Vector2(t+1.0/hz,bg))
  profile.update_profile(points,"Time (s)","Current (A)",0.0,hi,duration)
  detail_info.text="%.1f pps   |   Peak %.0f A / background %.0f A   |   %.0f%% peak"%[hz,peak,bg,duty*100.0]
  return
 if k=="supply":
  hi=maxf(1.0,value*1.1)
  var exposed=Solver.WIRE_NOMINAL_LENGTH/25.4
  var consumed=maxf(0.0,duration-pre)*editor_value("feed")/60.0 if editor_value("filler")>0.0 else 0.0
  points=PackedVector2Array([Vector2(0,maxf(0.0,value-exposed)),Vector2(pre,maxf(0.0,value-exposed)),Vector2(duration,maxf(0.0,value-exposed-consumed))])
  profile.update_profile(points,"Time (s)","Stock reserve (in)",0.0,hi,duration)
  detail_info.text="Estimated reserve at program end: %.1f in   |   Straight rod: 13 in"%maxf(0.0,value-exposed-consumed)
  return
 if k=="length":
  hi=maxf(1.0,value*1.1)
  points=PackedVector2Array([Vector2(0,0),Vector2(pre,0),Vector2(duration,value)])
 elif k=="preheat":
  hi=1.1
  points=PackedVector2Array([Vector2(0,1),Vector2(pre,1),Vector2(pre,0),Vector2(duration,0)])
 elif k in ["travel","feed","filler"]:
  points=PackedVector2Array([Vector2(0,0),Vector2(pre,0),Vector2(pre,value),Vector2(duration,value),Vector2(duration,0)])
 else:
  points=PackedVector2Array([Vector2(0,value),Vector2(duration,value),Vector2(duration,0)])
 profile.update_profile(points,"Time (s)",str(config[0])+" "+str(config[1]),lo,hi,duration)
 detail_info.text="Program command profile   |   Total %.1f s   |   Preheat %.1f s"%[duration,pre]

func choose_module(index:int):
 selected_module=index;selected_param=""
 for n in param_list.get_children():param_list.remove_child(n);n.queue_free()
 for k in MODULES[index][1]:
  var channel:String=k
  var config=spec(channel)
  key(param_list,str(config[0]),func():choose_parameter(channel))
 choose_parameter(MODULES[index][1][0])

func choose_parameter(channel:String):
 selected_param=channel
 for k in edit_rows:edit_rows[k].visible=k==channel
 var config=spec(channel)
 detail_title.text=MODULES[selected_module][0]+" / "+str(config[0])
 refresh_profile()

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
 var body=row(v);body.size_flags_vertical=Control.SIZE_EXPAND_FILL
 var mp=PanelContainer.new();body.add_child(mp);mp.custom_minimum_size.x=170;mp.add_theme_stylebox_override("panel",style(Color("#34383a")))
 module_list=stack(mp);txt(module_list,"MODULES",13)
 for idx in range(MODULES.size()):
  var module_index:int=idx
  key(module_list,MODULES[idx][0],func():choose_module(module_index))
 var pp=PanelContainer.new();body.add_child(pp);pp.custom_minimum_size.x=155;pp.add_theme_stylebox_override("panel",style(Color("#34383a")))
 param_list=stack(pp)
 var dp=PanelContainer.new();body.add_child(dp);dp.size_flags_horizontal=Control.SIZE_EXPAND_FILL;dp.add_theme_stylebox_override("panel",style(Color("#34383a")))
 var detail=stack(dp);detail_title=txt(detail,"PARAMETER PROFILE",15)
 profile=Profile.new();detail.add_child(profile);profile.custom_minimum_size.y=145;profile.size_flags_vertical=Control.SIZE_EXPAND_FILL
 detail_info=txt(detail,"",12)
 for m in MODULES:
  for k in m[1]:
   var config=spec(k)
   var line=row(detail);edit_rows[k]=line
   txt(line,str(config[0])+"   "+str(config[1]),14)
   if k in ["avc","osc","filler","pulse"]:
    var check=CheckButton.new();line.add_child(check);check.text="Enabled";check.button_pressed=settings[k];editor[k]=check
    check.toggled.connect(func(_on:bool):refresh_profile())
   else:
    var spin=number(line,config[2],config[3],config[4],settings[k]);editor[k]=spin
    spin.value_changed.connect(func(_v:float):refresh_profile())
   line.visible=false
 choose_module(4)
 setup_notice=txt(v,"0.035 in filler • units shown explicitly",14,Color("#afc1d0"))
 r=row(v)
 key(r,"LOAD TO CONTROLLER",func():arm_program(),Color("#44484a"),42)
 key(r,"CANCEL",func():cancel_edit())
 refresh_program_picker()

func build_live():
 live=page()
 var top=stack(region(live,0,0,1,.19))
 var h=row(top)
 txt(h,"SELF MADE  /  OPERATOR",14,Color("#c8cbca"))
 machine_state=txt(h,"READY",14,Color("#d9e5ef"));machine_state.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 home_button=key(h,"HOME",func():go_home(),Color("#44484a"),24)
 weld_button=key(h,"WELD",func():arm_program(),Color("#44484a"),24)
 edit_button=key(h,"EDIT",func():open_setup(),Color("#44484a"),24)
 setup_button=key(h,"SETUP",func():enter_manual(),Color("#44484a"),24)
 key(h,"METERS",func():monitor_panel.visible=not monitor_panel.visible,Color("#44484a"),24)
 var strip=row(top)
 for c in CHANNELS:
  var p=PanelContainer.new();strip.add_child(p);p.size_flags_horizontal=Control.SIZE_EXPAND_FILL
  p.add_theme_stylebox_override("panel",style(Color("#34383a"),Color("#777b7d"),2))
  var v=stack(p);v.add_theme_constant_override("separation",1)
  var channel:String=c[0]
  key(v,c[1]+"  "+c[2],func():open_override(channel),Color("#44484a"),20)
  var read=PanelContainer.new();v.add_child(read)
  read.add_theme_stylebox_override("panel",style(Color("#e0e3de"),Color("#777b7d"),2))
  meters[c[0]]=txt(read,"—",18,Color("#202623"))
  meters[c[0]].horizontal_alignment=HORIZONTAL_ALIGNMENT_RIGHT
  program_meters[c[0]]=txt(v,"PGM —  OVR —",10,Color("#d2d6d3"))
  # Keep actual setpoint editors in a single on-demand panel.
  overrides[c[0]]=number(v,c[3],c[4],c[5],settings[c[0]])
  overrides[c[0]].visible=false
  overrides[c[0]].value_changed.connect(func(value:float):set_parameter(channel,value))
 var left=stack(region(live,0,.195,.14,.70))
 txt(left,"WELD SEQUENCE",14,Color("#c8cbca"))
 var r=row(left)
 start_button=key(r,"START",func():start_run(),Color("#31583e"),32)
 stop_button=key(r,"STOP",func():stop_run(),Color("#743538"),32)
 estop_button=key(left,"E-STOP",func():toggle_emergency(),Color("#743538"),29)
 hold_button=key(left,"TRAVEL HOLD",func():toggle_hold())
 avc_button=key(left,"AVC",func():toggle_avc())
 pulse_button=key(left,"PULSE",func():toggle_pulse())
 osc_button=key(left,"OSCILLATION",func():toggle_osc())
 filler_button=key(left,"FILLER",func():toggle_filler())
 txt(left,"SEQUENCE / STATUS",11,Color("#c8cbca"))
 live_status=txt(left,"READY",13);live_status.autowrap_mode=TextServer.AUTOWRAP_WORD_SMART
 key(left,"RETURN TRAVEL",func():return_start(),Color("#44484a"),24)
 key(left,"NEW WORKPIECE",func():request_new_plate(),Color("#44484a"),24)
 var pendant=stack(region(live,.82,.195,.18,.70))
 txt(pendant,"POSITION CONTROL",12,Color("#c8cbca"))
 var sticks=row(pendant)
 var torch_group=stack(sticks);torch_group.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 txt(torch_group,"TORCH X/Y",11)
 torch_knob=AxisKnob.new();torch_group.add_child(torch_knob)
 torch_position_label=txt(torch_group,"X 0.0  Y 0.0",10)
 var wire_group=stack(sticks);wire_group.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 txt(wire_group,"WIRE X/Y",11)
 wire_knob=AxisKnob.new();wire_group.add_child(wire_knob)
 wire_position_label=txt(wire_group,"X 0.0  Y 0.0",10)
 txt(pendant,"TRAVEL",11)
 r=row(pendant)
 travel_controls.append(key(r,"−",func():manual_axis="TRAVEL";jog_axis(-1),Color("#44484a"),28))
 travel_controls.append(key(r,"+",func():manual_axis="TRAVEL";jog_axis(1),Color("#44484a"),28))
 txt(pendant,"WIRE MOTOR",11)
 r=row(pendant)
 key(r,"IN",func():manual_axis="FILLER FEED";jog_axis(1),Color("#44484a"),28)
 key(r,"OUT",func():manual_axis="FILLER FEED";jog_axis(-1),Color("#44484a"),28)
 r=row(pendant)
 key(r,"VIEW",func():cycle_view(),Color("#44484a"),24)
 key(r,"THERMAL",func():toggle_thermal(),Color("#44484a"),24)
 r=row(pendant);txt(r,"SHADE",11);shade=number(r,0,6,1,0)
 shade.value_changed.connect(func(v:float):lab.shade_level=int(v))
 key(pendant,"QUALITY / ECO",func():toggle_quality(),Color("#44484a"),24)
 monitor_panel=region(live,.59,.195,.23,.70)
 var right=stack(monitor_panel)
 monitor_panel.visible=false
 txt(right,"PROCESS MONITOR",14,Color("#c8cbca"))
 readout=txt(right,"",14);readout.autowrap_mode=TextServer.AUTOWRAP_WORD_SMART
 txt(right,"TREND  A / V / IPM",13)
 graph=Trend.new();right.add_child(graph);graph.custom_minimum_size.y=70;graph.size_flags_vertical=Control.SIZE_EXPAND_FILL
 var bottom=stack(region(live,0,.90,1,.10))
 r=row(bottom)
 txt(r,"EVENT LOG",13,Color("#c8cbca"))
 key(r,"RESET VIEW",func():lab.reset_camera(),Color("#44484a"),26)
 key(r,"SOUND",func():lab.audio_muted=not lab.audio_muted,Color("#44484a"),26)
 key(r,"GPU PREVIEW",func():toggle_live_gpu_preview(),Color("#44484a"),26)
 key(r,"PERF",func():toggle_perf(),Color("#44484a"),26)
 key(r,"SURFACE FX",func():toggle_surface_fx(),Color("#44484a"),26)
 key(r,"REVIEW",func():show_review(),Color("#44484a"),26)
 log_view=txt(bottom,"",11,Color("#b9c9d7"))
 performance_label=txt(bottom,"",11,Color("#b9c9d7"))
 performance_label.hide()
 live_details=region(live,.46,.195,.35,.32)
 var detail=stack(live_details)
 var dh=row(detail)
 live_detail_title=txt(dh,"OVERRIDE",14);live_detail_title.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 key(dh,"CLOSE",func():live_details.visible=false)
 live_power_tabs=row(detail)
 for item in [["PEAK","current"],["BASE","background"],["PPS","pulse_hz"],["DUTY","pulse_duty"]]:
  var channel:String=item[1]
  key(live_power_tabs,item[0],func():open_override(channel),Color("#44484a"),22)
 live_osc_tabs=row(detail)
 for item in [["WIDTH","width"],["SPEED","osc_speed"],["L DWELL","left_hold"],["R DWELL","right_hold"]]:
  var channel:String=item[1]
  key(live_osc_tabs,item[0],func():open_override(channel),Color("#44484a"),22)
 live_detail_base=txt(detail,"PROGRAM —  /  OVERRIDE —",13)
 var adjust=row(detail)
 key(adjust,"−",func():
  if not live_channel.is_empty():live_detail_spin.value-=live_detail_spin.step)
 live_detail_spin=number(adjust,0,250,.1,0)
 key(adjust,"+",func():
  if not live_channel.is_empty():live_detail_spin.value+=live_detail_spin.step)
 key(detail,"RESET TO PROGRAM",func():
  if not live_channel.is_empty():live_detail_spin.value=float(settings[live_channel]))
 live_detail_spin.value_changed.connect(func(value:float):
  if live_channel.is_empty():return
  if overrides.has(live_channel):overrides[live_channel].set_value_no_signal(value)
  set_parameter(live_channel,value)
  refresh_override_label())
 live_details.visible=false

func refresh_override_label():
 if live_channel.is_empty():return
 var base_value:float=float(settings[live_channel])
 var value:float=float(live_values.get(live_channel,base_value))
 live_detail_base.text=("PROGRAM %.3f / OVERRIDE %+.3f" if live_channel in ["width","osc_speed"] else "PROGRAM %.2f / OVERRIDE %+.2f")%[base_value,value-base_value]

func open_override(channel:String):
 live_channel=""
 var c=spec(channel)
 live_detail_title.text=str(c[0])+"  ("+str(c[1])+")"
 live_detail_spin.min_value=c[2];live_detail_spin.max_value=c[3];live_detail_spin.step=c[4]
 live_detail_spin.set_value_no_signal(live_values.get(channel,settings[channel]))
 live_channel=channel
 live_power_tabs.visible=channel in ["current","background","pulse_hz","pulse_duty"]
 live_osc_tabs.visible=channel in ["width","osc_speed","left_hold","right_hold"]
 refresh_override_label()
 live_details.visible=true

func build_review():
 review=page();background(review)
 var h=header(review,"WELD REVIEW")
 key(h,"GPU TEST",func():run_gpu_probe())
 key(h,"PHASE TEST",func():run_gpu_probe(true))
 key(h,"HOME",func():go_home())
 var v=stack(region(review,.16,.16,.68,.70))
 txt(v,"LAST SIMULATION RESULT",24,Color("#c8cbca"))
 review_text=txt(v,"No result yet.",19)
 review_text.autowrap_mode=TextServer.AUTOWRAP_WORD_SMART
 var diagnostics=row(v)
 key(diagnostics,"STEFAN TEST",func():run_stefan_check(),Color("#44484a"),36)
 key(diagnostics,"ENDURANCE",func():run_endurance_check(),Color("#44484a"),36)
 key(diagnostics,"FLUID TEST",func():run_fluid_check(),Color("#44484a"),36)
 key(diagnostics,"FLOW 3D",func():run_flow3d_check(),Color("#44484a"),36)
 var advanced=row(v)
 key(advanced,"CUBIC TEST",func():run_cubic_check(),Color("#44484a"),36)
 key(advanced,"MULTIGRID",func():run_multigrid_check(),Color("#44484a"),36)
 key(advanced,"SURFACE TEST",func():run_surface_check(),Color("#44484a"),36)
 key(advanced,"RIPPLE DEMO",func():run_ripple_demo(),Color("#44484a"),36)
 key(h,"VOLUME LAB",func():run_volume_lab())
 key(v,"INSPECT PLATE",func():show_page("LIVE"),Color("#44484a"),44)
 key(v,"EDIT PROGRAM",func():open_setup(),Color("#44484a"),44)
 key(v,"NEXT PASS",func():arm_program(),Color("#44484a"),44)

func run_gpu_probe(phase_mode:bool=false):
 if test_mode or lab.solver.heat_on:return
 # Explicit diagnostic only: synchronous GPU readback is not production physics.
 var result:String=preload("res://weld_gpu_probe.gd").run(phase_mode)
 review_text.text=result
 event_log(result.get_slice("\n",0))
var endurance_running:bool=false
func run_cubic_check():
 if test_mode or lab.solver.heat_on or endurance_running:return
 review_text.add_theme_font_size_override("font_size",14)
 var result:String=preload("res://weld_flow3d_check.gd").run(true)
 review_text.text=result if not result.is_empty() else "CUBIC FAIL: diagnostic returned no report; inspect engine log"
 event_log(review_text.text.get_slice("\n",0))
func run_volume_lab():
 if test_mode or lab.solver.heat_on or endurance_running:return
 endurance_running=true
 lab.paused=true
 review.hide()
 var overlay:Control=page()
 background(overlay)
 var demo=preload("res://weld_volume_demo.gd").new()
 overlay.add_child(demo)
 demo.anchor_left=.035;demo.anchor_top=.13;demo.anchor_right=.965;demo.anchor_bottom=.96
 var header_row=header(overlay,"GPU VOLUME LAB")
 key(header_row,"RESET",func():demo.reset_volume())
 key(header_row,"REVERSE",func():demo.reverse_motion())
 key(header_row,"PAUSE / PLAY",func():demo.toggle_pause())
 key(header_row,"DETAIL",func():demo.toggle_detail())
 key(header_row,"ROTATE",func():demo.rotate_view())
 key(header_row,"ROUND TRIP",func():demo.round_trip_test())
 key(header_row,"METHOD",func():demo.toggle_transport())
 key(header_row,"BACK",func():
  overlay.queue_free()
  endurance_running=false
  review.show()
 )
func run_ripple_demo():
 if test_mode or lab.solver.heat_on or endurance_running:return
 endurance_running=true
 lab.paused=true
 review.hide()
 var overlay:Control=page()
 background(overlay)
 var demo=preload("res://weld_ripple_demo.gd").new()
 overlay.add_child(demo)
 demo.anchor_left=.035;demo.anchor_top=.13;demo.anchor_right=.965;demo.anchor_bottom=.96
 var h=header(overlay,"GPU SURFACE LAB")
 key(h,"NEW RIPPLE",func():demo.new_ripple())
 key(h,"CLEAR",func():demo.clear_surface())
 key(h,"BACK",func():
  overlay.queue_free()
  endurance_running=false
  review.show()
 )
func run_surface_check():
 if test_mode or lab.solver.heat_on or endurance_running:return
 review_text.add_theme_font_size_override("font_size",14)
 var result:String=preload("res://weld_surface_check.gd").run()
 review_text.text=result if not result.is_empty() else "SURFACE FAIL: diagnostic returned no report"
 event_log(review_text.text.get_slice("\n",0))
func run_multigrid_check():
 if test_mode or lab.solver.heat_on or endurance_running:return
 review_text.add_theme_font_size_override("font_size",14)
 var result:String=preload("res://weld_multigrid_check.gd").run()
 review_text.text=result if not result.is_empty() else "MULTIGRID FAIL: diagnostic returned no report"
 event_log(review_text.text.get_slice("\n",0))
func run_flow3d_check():
 if test_mode or lab.solver.heat_on or endurance_running:return
 review_text.add_theme_font_size_override("font_size",14)
 review_text.text=preload("res://weld_flow3d_check.gd").run()
 event_log(review_text.text.get_slice("\n",0))
func run_fluid_check():
 if test_mode or lab.solver.heat_on or endurance_running:return
 review_text.text=preload("res://weld_fluid_check.gd").run()
 event_log(review_text.text.get_slice("\n",0))
func run_stefan_check():
 if test_mode or lab.solver.heat_on or endurance_running:return
 review_text.text=preload("res://weld_stefan_check.gd").run()
 event_log(review_text.text.get_slice("\n",0))
func run_endurance_check():
 if test_mode or lab.solver.heat_on or endurance_running:return
 endurance_running=true
 lab.paused=true
 review.hide()
 var notice=Label.new()
 notice.text="GPU ENDURANCE: baseline and 600 loaded frames"
 add_child(notice);notice.position=Vector2(12,12)
 var result:String=await preload("res://weld_gpu_endurance.gd").run(get_tree())
 notice.queue_free()
 review.show()
 review_text.text=result
 endurance_running=false
 event_log(result.get_slice("\n",0))
func toggle_surface_fx():
 if test_mode or mode!="LIVE":return
 var enable:bool=not is_instance_valid(lab.live_surface_feed)
 if lab.set_live_surface_fx(enable):
  event_log("Live surface FX "+("ON" if enable else "OFF")+" / optical detail only")
 else:event_log("Surface FX unavailable; original optical view retained")

func toggle_perf():
 if test_mode:return
 lab.reset_perf(not lab.perf_enabled)
 performance_label.visible=lab.perf_enabled
 log_view.visible=not lab.perf_enabled
 performance_label.text=lab.perf_report

func close_live_gpu_preview():
 if not is_instance_valid(live_gpu_panel):return
 live_gpu_panel.hide()
 live_gpu_panel.process_mode=Node.PROCESS_MODE_DISABLED
 live_gpu_panel.queue_free()
 live_gpu_panel=null

func toggle_live_gpu_preview():
 if test_mode or mode!="LIVE":return
 if is_instance_valid(live_gpu_panel):
  close_live_gpu_preview();event_log("Independent GPU graphics preview off");return
 live_gpu_panel=region(live,.145,.195,.28,.36)
 var content:VBoxContainer=stack(live_gpu_panel)
 txt(content,"EXPERIMENTAL SURFACE / GRAPHICS ONLY",10,Color("#c8cbca"))
 var demo=preload("res://weld_ripple_demo.gd").new()
 demo.compact_preview=true
 demo.size_flags_vertical=Control.SIZE_EXPAND_FILL
 demo.clip_contents=true
 content.add_child(demo)
 var controls:HBoxContainer=row(content)
 key(controls,"CLEAR",func():demo.clear_surface(),Color("#44484a"),20)
 key(controls,"RIPPLE",func():demo.new_ripple(),Color("#44484a"),20)
 key(controls,"CLOSE",func():close_live_gpu_preview(),Color("#44484a"),20)
 event_log("Independent GPU graphics preview on; game solver unchanged")

func show_page(next:String):
 if next!="LIVE":
  close_live_gpu_preview()
  if not test_mode and is_instance_valid(lab.live_surface_feed):lab.set_live_surface_fx(false)
  if not test_mode and lab.perf_enabled:toggle_perf()
 mode=next
 home.visible=next=="HOME";setup.visible=next=="SETUP";live.visible=next=="LIVE";review.visible=next=="REVIEW"

func event_log(message:String):
 log_lines.append("%.1fs  %s"%[lab.solver.elapsed,message])
 if log_lines.size()>40:log_lines.pop_front()
 if is_instance_valid(log_view):
  var lines=PackedStringArray()
  for i in range(maxi(0,log_lines.size()-1),log_lines.size()):lines.append(log_lines[i])
  log_view.text="\n".join(lines)

func release_knobs():
 if is_instance_valid(torch_knob):torch_knob.center()
 if is_instance_valid(wire_knob):wire_knob.center()
 lab.solver.set_operator_axes(Vector2.ZERO,Vector2.ZERO)

func drive_axes(dt:float):
 if emergency or mode!="LIVE":
  release_knobs();return
 var torch_input:Vector2=torch_knob.deflection if is_instance_valid(torch_knob) else Vector2.ZERO
 var wire_input:Vector2=wire_knob.deflection if is_instance_valid(wire_knob) else Vector2.ZERO
 lab.solver.set_operator_axes(torch_input,wire_input)
 # While paused, cold manual positioning must not require a running
 # thermal simulation. Active runs consume the commands at solver DT.
 if lab.paused and not lab.solver.heat_on:
  if lab.solver.apply_operator_axes(clampf(dt,0.0,.05)):lab.state_dirty=true

func halt():
 release_knobs()
 lab.solver.heat_on=false;lab.solver.stopped=true;lab.solver.travel_hold=true
 lab.solver.jog_pending=false;lab.solver.avc_velocity=0.0
 lab.solver.wire_actual_feed=0.0;lab.jog_direction=0

func go_home():
 if lab.solver.heat_on:event_log("STOP weld before leaving WELD mode");return
 halt();lab.paused=true
 if stage=="WELD" or stage=="PREHEAT" or stage=="HOLD":stage="STOPPED"
 show_page("HOME")

func open_setup():
 if lab.solver.heat_on:event_log("STOP weld before entering EDIT");return
 halt();lab.paused=true
 if stage=="WELD" or stage=="PREHEAT" or stage=="HOLD":stage="STOPPED"
 for k in editor:
  if editor[k] is SpinBox:editor[k].set_value_no_signal(settings[k])
  else:editor[k].set_pressed_no_signal(settings[k])
 program_name.text=active_program
 choose_module(4)
 show_page("SETUP")

func cancel_edit():
 show_page("LIVE")
 if live_values.is_empty():apply_program()

func read_editor():
 for k in editor:
  if editor[k] is SpinBox:settings[k]=editor[k].value
  else:settings[k]=editor[k].button_pressed
 active_program=program_name.text.strip_edges()
 if active_program.is_empty():active_program="Untitled weld"

func apply_program():
 live_values.clear()
 for c in CHANNELS:
  var k:String=c[0]
  set_parameter(k,float(settings[k]))
  overrides[k].set_value_no_signal(settings[k])
 lab.solver.preheat_seconds=settings["preheat"];lab.solver.program_end=Solver.START+float(settings["length"])*25.4
 lab.solver.avc_enabled=settings["avc"];lab.solver.weave_enabled=settings["osc"];lab.solver.filler=settings["filler"]
 lab.solver.weave_left_hold=settings["left_hold"];lab.solver.weave_right_hold=settings["right_hold"]
 lab.solver.filler_supply_mm=float(settings["supply"])*25.4
 lab.solver.pulse_enabled=settings["pulse"]
 for k in ["background","pulse_hz","pulse_duty","left_hold","right_hold"]:set_parameter(k,float(settings[k]))

func arm_program():
 if lab.solver.heat_on:return
 if mode=="SETUP":read_editor()
 halt();apply_program()
 lab.paused=true;lab.accum=0.0;lab.state_dirty=true
 graph.samples.clear();graph.queue_redraw()
 stage="E-STOP" if emergency else "READY"
 show_page("LIVE");event_log("Program loaded: "+active_program)

func enter_manual():
 if lab.solver.heat_on:return
 halt();lab.paused=false;stage="E-STOP" if emergency else "MANUAL"
 show_page("LIVE");event_log("Manual control / arc disabled")

func start_run():
 if emergency or stage=="WELD" or stage=="PREHEAT" or stage=="HOLD" or stage=="COOLING" or stage=="MANUAL":return
 if live_values.is_empty():apply_program()
 var run_length:float=lab.solver.circumference() if lab.solver.pipe_mode() else float(settings["length"])*25.4
 if not lab.solver.begin_pass(run_length):
  event_log("Reposition travel before START");return
 lab.paused=false;lab.accum=0.0;lab.state_dirty=true
 stock_alarm=false;feed_stall_time=0.0;feed_stall_logged=false
 stage="PREHEAT";graph.samples.clear();graph.queue_redraw();event_log("PASS %d / preheat"%lab.solver.pass_count)

func return_start():
 if emergency or lab.solver.heat_on or stage=="COOLING":return
 lab.solver.position_pass(lab.solver.start_coordinate(),lab.solver.cross_center)
 lab.state_dirty=true;lab.paused=true;stage="READY"
 event_log("Return X / plate preserved")

func request_new_plate():
 if emergency or lab.solver.heat_on:return
 if test_mode:return
 if not is_instance_valid(new_plate_dialog):
  new_plate_dialog=ConfirmationDialog.new();add_child(new_plate_dialog)
  new_plate_dialog.dialog_text="Discard all passes and replace this workpiece?"
  new_plate_dialog.confirmed.connect(new_plate)
 new_plate_dialog.popup_centered()

func new_plate():
 if emergency or lab.solver.heat_on:return
 halt();lab.solver.reset();apply_program();halt()
 lab.paused=true;lab.accum=0.0;lab.state_dirty=true
 stage="READY";graph.samples.clear();graph.queue_redraw()
 event_log("New workpiece / previous passes cleared")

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

func toggle_pulse():
 if emergency:return
 lab.solver.pulse_enabled=not lab.solver.pulse_enabled
 event_log("Pulse "+("on" if lab.solver.pulse_enabled else "off"))
func toggle_avc():
 lab.solver.avc_enabled=not lab.solver.avc_enabled;lab.solver.avc_velocity=0.0
 event_log("AVC "+("on" if lab.solver.avc_enabled else "off"))
func toggle_osc():
 lab.solver.weave_enabled=not lab.solver.weave_enabled
 event_log("Oscillation "+("on" if lab.solver.weave_enabled else "off"))
func toggle_filler():
 lab.solver.filler=not lab.solver.filler
 event_log("Filler "+("on" if lab.solver.filler else "off"))

func jog_axis(direction:int):
 if emergency:return
 var s=lab.solver
 match manual_axis:
  "TRAVEL":
   s.jog(direction);lab.paused=false
   if stage=="WELD":stage="HOLD"
  "CROSS SLIDE":
   if s.heat_on:event_log("Stop arc before cross slide reposition");return
   s.position_pass(s.torch_x,s.cross_center+direction*.5)
  "TORCH Z":
   if s.avc_enabled:event_log("Disable AVC before manual torch Z");return
   s.avc_offset=s.clamp_torch_offset(s.avc_offset+direction*.254)
  "FILLER X":s.rod_x=clampf(s.rod_x+direction*.5,-5.0,5.0)
  "FILLER Z":s.rod_height=clampf(s.rod_height+direction*.5,-3.0,5.0)
  "FILLER FEED":
   if s.heat_on:event_log("Stop arc for manual filler feed jog");return
   var moved:float=s.jog_filler(direction*.5)
   event_log("Feed jog %+.3f in / %s"%[moved/25.4,s.rod_state])
 if manual_axis!="TRAVEL":
  # Position changes must update even with the feed motor stopped.
  if not s.heat_on:s.advance_wire(0.0)
  lab.state_dirty=true

func set_parameter(channel:String,value:float):
 live_values[channel]=value
 var s=lab.solver
 match channel:
  "current":s.current=value
  "voltage":s.voltage_setpoint=value
  "travel":s.set_speed_ipm(value)
  "feed":s.wire_feed=value*25.4/60.0
  "width":s.weave_width=value*25.4
  "osc_speed":s.weave_speed=value*25.4
  "background":s.pulse_background=value
  "pulse_hz":s.pulse_hz=value
  "pulse_duty":s.pulse_duty=value*.01
  "left_hold":s.weave_left_hold=value
  "right_hold":s.weave_right_hold=value

func cycle_view():
 if not lab.overhead and not lab.overview:lab.overhead=true
 elif lab.overhead:lab.overhead=false;lab.overview=true
 else:lab.overview=false
 lab.reset_camera()
func toggle_quality():
 if not test_mode:lab.set_eco(not lab.eco_mode)
var thermal_mode:int=0
func toggle_thermal():
 thermal_mode=(thermal_mode+1)%3
 lab.thermal=thermal_mode!=0
 if lab.surface_mat!=null:
  lab.surface_mat.set_shader_parameter("thermal_view",lab.thermal)
  lab.surface_mat.set_shader_parameter("phase_view",thermal_mode==2)
 event_log(["Optical view","Temperature view","Material phase view"][thermal_mode])

func show_review():
 if lab.solver.heat_on:event_log("STOP weld before review");return
 halt();lab.paused=true
 var s=lab.solver
 review_text.text="Program: %s\nTravel: %.2f in   |   Filler deposited: %.4f in³\nPeak currently: %.0f °F   |   Spilled filler: %.4f in³\nVolume balance: %.6f in³\nResult is simulated, not a weld qualification."%[active_program,(s.torch_x-s.pass_origin)/25.4,s.deposited/16387.064,s.max_temp*1.8-459.67,s.rod_spilled/16387.064,absf(s.volume()-s.deposited)/16387.064]
 if s.pipe_mode():
  var section:Vector4=s.surface.section_metrics((s.pass_origin+s.torch_x)*.5)
  review_text.text+="\nMid-pass section: %.5f in² added / %.5f in² below OD\nAbove OD: %.5f in² / maximum local erosion %.3f in"%[section.x/645.16,section.y/645.16,section.z/645.16,section.w/25.4]
 show_page("REVIEW")

func tick(dt:float):
 if mode!="LIVE":return
 if not test_mode and lab.perf_enabled:performance_label.text=lab.perf_report
 var s=lab.solver
 if stage=="PREHEAT" and s.pass_time()>=s.preheat_seconds and s.heat_on:stage="WELD";event_log("Preheat complete / travel enabled")
 if stage in ["WELD","PREHEAT","HOLD"] and not s.heat_on:stage="COOLING";halt();event_log("Arc ended / cooling")
 if stage=="COOLING" and s.pool_cells==0:stage="COMPLETE";lab.paused=true;event_log("Cooling complete")
 if s.rod_state=="STOCK EMPTY" and not stock_alarm:
  stock_alarm=true;event_log("FILLER STOCK EMPTY / supply exhausted")
 meter_clock+=dt
 if meter_clock<.15:return
 var meter_dt=meter_clock
 meter_clock=0.0
 machine_state.text=stage+"  |  P"+str(s.pass_count)+"  |  "+("Pipe 1G" if s.pipe_mode() else active_program)+("  |  FILLER EMPTY" if stock_alarm else "")
 meters["current"].text="%.0f"%(s.actual_current() if s.heat_on else 0.0)
 meters["voltage"].text="%.1f"%(s.voltage if s.heat_on else 0.0)
 meters["travel"].text="%.1f"%(s.speed_ipm() if s.heat_on and not s.travel_hold and s.pass_time()>s.preheat_seconds else 0.0)
 meters["feed"].text="%.1f"%(s.wire_actual_feed*60.0/25.4)
 if stage in ["WELD","HOLD"] and s.filler and s.wire_feed>0.0 and s.wire_actual_feed<.1:
  feed_stall_time+=meter_dt
  if feed_stall_time>=1.0 and not feed_stall_logged:
   feed_stall_logged=true;event_log("FILLER STALLED / "+s.rod_state)
 else:
  feed_stall_time=0.0
  if feed_stall_logged:event_log("Filler movement restored");feed_stall_logged=false
 meters["width"].text="CMD %.3f"%(s.weave_width/25.4)
 meters["osc_speed"].text="CMD %.3f"%(s.weave_speed/25.4)
 for c in CHANNELS:
  var k:String=c[0]
  var base_value:float=float(settings[k])
  var override_value:float=float(live_values.get(k,base_value))-base_value
  program_meters[k].text=("PGM %.3f  OVR %+.3f" if k in ["width","osc_speed"] else "PGM %.1f  OVR %+.1f")%[base_value,override_value]
 live_status.text=stage+"\n"+("ARC ON" if s.heat_on else "ARC OFF")+"  /  "+("AVC OVERRIDE" if s.avc_manual_override else ("AVC AUTO" if s.avc_enabled else "AVC OFF"))
 live_status.text+="\nGAP %.3f in"%(s.arc_gap/25.4)
 if s.pulse_enabled and s.heat_on:live_status.text+="\nAVC REF %.1f V"%s.avc_feedback
 if s.pipe_mode():live_status.text+="\nPIPE %.2f RPM / %.0f°"%[s.pipe_rpm() if s.heat_on and not s.travel_hold else 0.0,fposmod(s.torch_x/s.circumference()*360.0,360.0)]
 live_status.add_theme_color_override("font_color",Color("#ef9a94") if emergency else (Color("#a5d7b1") if s.heat_on else Color("#d2d6d3")))
 home_button.disabled=s.heat_on;edit_button.disabled=s.heat_on;setup_button.disabled=s.heat_on;weld_button.disabled=s.heat_on
 avc_button.text="AVC: MANUAL Y" if s.avc_manual_override else ("AVC: "+("ON" if s.avc_enabled else "OFF"))
 torch_position_label.text="%+.3f / %+.3f in"%[s.cross_center/25.4,s.avc_offset/25.4]
 wire_position_label.text="%+.3f / %+.3f in"%[s.rod_x/25.4,s.rod_height/25.4]
 pulse_button.text=("PULSE %.1f pps"%s.pulse_hz) if s.pulse_enabled else "PULSE: OFF"
 osc_button.text="OSC: "+("ON" if s.weave_enabled else "OFF")
 filler_button.text="FILLER: "+("ON" if s.filler else "OFF")
 hold_button.text="RESUME TRAVEL" if s.travel_hold else "TRAVEL HOLD"
 estop_button.text="RESET E-STOP" if emergency else "E-STOP"
 start_button.disabled=emergency or stage in ["PREHEAT","WELD","HOLD","COOLING","MANUAL"]
 stop_button.disabled=emergency or stage not in ["PREHEAT","WELD","HOLD"]
 readout.text="Gap %.3f in  |  Y %+.3f in\nTravel %.2f in  |  %.0f steps/s\nPool %.3f in  |  %.0f °F\nFiller .035 in  |  %s\nNozzle X %+.3f  Y %+.3f in\nDeposit %.4f in³\nStock %.1f in\nFed %.2f in / %.5f in³/s\nCross %+.3f in"%[s.arc_gap/25.4,s.avc_offset/25.4,(s.torch_x-s.pass_origin)/25.4,lab.sim_rate,s.pool_width/25.4,s.max_temp*1.8-459.67,s.rod_state,s.rod_x/25.4,s.rod_height/25.4,s.deposited/16387.064,s.rod_supply_available()/25.4,s.wire_motor_mm/25.4,s.wire_transfer_rate/16387.064,s.cross_center/25.4]
 trace_clock+=meter_dt
 if trace_clock>=.20:
  trace_clock=0.0
  graph.add_sample(Vector3(s.actual_current()/250.0 if s.heat_on else 0.0,s.voltage/16.0 if s.heat_on else 0.0,s.speed_ipm()/20.0 if stage=="WELD" else 0.0))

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
 values=values.duplicate(true)
 if values.get("units","metric")!="imperial":
  for k in ["width","osc_speed","length","supply"]:
   if values.has(k):values[k]=float(values[k])/25.4
 for c in CHANNELS:
  if values.has(c[0]) and (values[c[0]] is float or values[c[0]] is int):editor[c[0]].value=clampf(float(values[c[0]]),c[3],c[4])
 if not values.has("osc_speed") and values.has("frequency"):
  editor["osc_speed"].value=2.0*editor["width"].value*float(values["frequency"])
 for k in ["background","pulse_hz","pulse_duty"]:
  if not values.has(k):values[k]={"background":80.0,"pulse_hz":1.0,"pulse_duty":50.0}[k]
 if not values.has("pulse"):values["pulse"]=false
 for k in ["preheat","length","left_hold","right_hold","supply","background","pulse_hz","pulse_duty"]:
  if values.has(k) and (values[k] is float or values[k] is int):editor[k].value=float(values[k])
 for k in ["avc","osc","filler","pulse"]:
  if values.has(k) and values[k] is bool:editor[k].button_pressed=values[k]
 program_name.text=name_;setup_notice.text="Loaded "+name_;refresh_profile()

func save_program():
 var draft:Dictionary={"units":"imperial"}
 for k in editor:
  if editor[k] is SpinBox:draft[k]=editor[k].value
  else:draft[k]=editor[k].button_pressed
 var name_:String=program_name.text.strip_edges()
 if name_.is_empty():name_="Untitled weld"
 saved[name_]=draft
 if not test_mode:
  var f=FileAccess.open(SAVE_PATH,FileAccess.WRITE)
  if f==null:setup_notice.text="Save failed";return
  f.store_string(JSON.stringify(saved))
 refresh_program_picker();setup_notice.text="Saved "+name_

func validate_controls()->bool:
 if mode!="HOME" or lab.solver.heat_on:return false
 open_setup()
 editor["current"].value=145.0;editor["voltage"].value=13.0;editor["travel"].value=6.0;editor["feed"].value=18.0
 editor["length"].value=1.97;editor["preheat"].value=.8;editor["supply"].value=393.7
 choose_module(4);choose_parameter("left_hold")
 editor["width"].value=.160;editor["osc_speed"].value=.200
 editor["left_hold"].value=.3;editor["right_hold"].value=.5;editor["osc"].button_pressed=true
 refresh_profile()
 if selected_param!="left_hold" or absf(profile.duration-4.8)>.001:return false
 if absf(Solver.oscillation_position(.4,4.0,5.0,.3,.5)-2.0)>.001 or absf(Solver.oscillation_position(.8,4.0,5.0,.3,.5)-2.0)>.001:return false
 program_name.text="Regression";save_program();editor["current"].value=90.0;select_program(1)
 if editor["current"].value!=145.0:return false
 arm_program()
 if stage!="READY" or lab.solver.heat_on or absf(lab.solver.current-145.0)>.001 or absf(lab.solver.wire_feed-7.62)>.001:return false
 if absf(lab.solver.filler_supply_mm-393.7*25.4)>.001:return false
 if absf(lab.solver.weave_speed-.200*25.4)>.001 or absf(lab.solver.weave_left_hold-.3)>.001 or absf(lab.solver.weave_right_hold-.5)>.001:return false
 if absf(lab.solver.weave_width-.160*25.4)>.001:return false
 editor["pulse"].button_pressed=true;editor["pulse_hz"].value=2.0;editor["background"].value=75.0;editor["pulse_duty"].value=40.0
 choose_module(0);refresh_profile()
 if absf(profile.duration-1.0)>.001:return false
 editor["pulse"].button_pressed=false
 open_override("pulse_hz");live_detail_spin.value=3.0
 if absf(lab.solver.pulse_hz-3.0)>.001 or settings["pulse_hz"]!=1.0:return false
 live_details.visible=false
 print("WELD IMPERIAL PASS inch settings, unit conversion, pulse editor and oscillator profile")
 print("WELD PROFILE PASS module navigation, shared oscillator graph, dwell and program persistence")
 start_run()
 if stage!="PREHEAT" or not lab.solver.heat_on or absf(lab.solver.preheat_seconds-.8)>.001:return false
 set_parameter("current",155.0)
 if lab.solver.current!=155.0 or settings["current"]!=145.0 or live_values["current"]!=155.0:return false
 open_setup()
 if mode!="LIVE" or not lab.solver.heat_on:return false
 print("WELD CONTROLLER PASS program values isolated from live overrides; edit cannot interrupt an active weld")
 toggle_emergency();start_run()
 if not emergency or lab.solver.heat_on:return false
 toggle_emergency();enter_manual();manual_axis="FILLER X";jog_axis(1)
 if absf(lab.solver.rod_x-.5)>.001 or lab.solver.heat_on:return false
 lab.solver.surface.height[100]=.25;lab.solver.deposited=.25*Solver.Fine.AREA
 var preserved:float=lab.solver.deposited
 return_start();manual_axis="CROSS SLIDE";jog_axis(1);arm_program()
 if absf(lab.solver.cross_center-.5)>.001 or lab.solver.deposited!=preserved:return false
 start_run()
 if lab.solver.pass_count!=2 or lab.solver.deposited!=preserved:return false
 torch_knob.deflection=Vector2(.6,.8);wire_knob.deflection=Vector2(-.8,.6)
 drive_axes(.05)
 if not lab.solver.avc_manual_override or lab.solver.operator_torch.distance_to(Vector2(.6,.8))>.001 or lab.solver.operator_wire.distance_to(Vector2(-.8,.6))>.001:return false
 release_knobs();drive_axes(.05)
 if lab.solver.avc_manual_override or lab.solver.operator_torch!=Vector2.ZERO or lab.solver.operator_wire!=Vector2.ZERO:return false
 torch_knob.deflection=Vector2.UP;drive_axes(.05);toggle_emergency()
 if torch_knob.deflection!=Vector2.ZERO or lab.solver.operator_torch!=Vector2.ZERO or lab.solver.heat_on:return false
 toggle_emergency();new_plate()
 print("WELD KNOBS PASS independent HMI command bindings, spring release and emergency interlock")
 if lab.solver.deposited!=0.0 or lab.solver.pass_count!=0:return false
 go_home()
 print("WELD HMI PASS menu, program save/load, parameter binding, start, emergency latch and manual jog")
 return true
