extends VBoxContainer
const CFD=preload("res://weld_particle_cfd.gd")
# Reuse the original operator widgets without reviving the legacy solver.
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


const SPECS={
 "current":["CURRENT","A",40.0,250.0,1.0],
 "voltage":["VOLTAGE CMD","V",8.0,16.0,.1],
 "background":["BACKGROUND","A",5.0,250.0,1.0],
 "pps":["PULSE RATE","pps",.1,30.0,.1],
 "duty":["PEAK TIME","%",5.0,95.0,1.0],
 "gap":["TORCH Y DATUM","in",.03,.16,.005],
 "travel":["TRAVEL","IPM",.5,20.0,.1],
 "feed":["FILLER FEED","IPM",0.0,60.0,.5],
 "rod_x":["WIRE X","in",-.2,.2,.001],
 "rod_y":["WIRE Y","in",-.12,.2,.001],
 "width":["OSC WIDTH","in",0.0,.24,.001],
 "osc_speed":["OSC SPEED","in/s",.004,.79,.001],
 "left":["LEFT HOLD","s",0.0,2.0,.05],
 "right":["RIGHT HOLD","s",0.0,2.0,.05],
 "preheat":["PREHEAT","s",.2,5.0,.1]
}
const MODULES=[["POWER SUPPLY",["current","voltage","background","pps","duty"]],["HEIGHT",["gap"]],["TRAVEL",["travel"]],["FILLER",["feed","rod_x","rod_y"]],["OSCILLATION",["width","osc_speed","left","right"]],["SEQUENCE",["preheat"]]]
const PROGRAM_PATH="user://cfd_operator_programs.json"
var station
var knobs:Array[AxisKnob]=[]
var meters:Dictionary={}
var sequence:Label
var axes:Label
var avc_key:Button
var start_key:Button
var stop_key:Button
var hold_key:Button
var pulse_key:Button
var osc_key:Button
var feed_key:Button
var estop_key:Button
var emergency:bool=false
var editor:AcceptDialog
var module_select:OptionButton
var channel_select:OptionButton
var value_spin:SpinBox
var plot:Profile
var program_name:LineEdit
var program_picker:OptionButton
var saved:Dictionary={}
var editing:String="current"
var edit_guard:bool=false
var read_clock:float=0.0

func style_box(color:Color,padding:float=3.0)->StyleBoxFlat:
 var s:=StyleBoxFlat.new();s.bg_color=color;s.border_color=Color("#717779");s.set_border_width_all(1)
 s.content_margin_left=padding;s.content_margin_right=padding;s.content_margin_top=padding;s.content_margin_bottom=padding
 return s
func panel(parent:Control)->VBoxContainer:
 var p:=PanelContainer.new();parent.add_child(p);p.add_theme_stylebox_override("panel",style_box(Color("#292d30")))
 var v:=VBoxContainer.new();p.add_child(v);v.add_theme_constant_override("separation",3);return v
func row(parent:Control)->HBoxContainer:
 var h:=HBoxContainer.new();parent.add_child(h);h.add_theme_constant_override("separation",3);return h
func txt(parent:Control,value:String,sz:int=12,color:Color=Color("#e5ebef"))->Label:
 var l:=Label.new();parent.add_child(l);l.text=value;l.add_theme_font_size_override("font_size",sz);l.add_theme_color_override("font_color",color);l.mouse_filter=Control.MOUSE_FILTER_IGNORE;return l
func key(parent:Control,value:String,fn:Callable,color:Color=Color("#44484a"))->Button:
 var b:=Button.new();parent.add_child(b);b.text=value;b.size_flags_horizontal=Control.SIZE_EXPAND_FILL;b.custom_minimum_size.y=24;b.focus_mode=Control.FOCUS_NONE;b.add_theme_font_size_override("font_size",12)
 b.add_theme_stylebox_override("normal",style_box(color));b.add_theme_stylebox_override("hover",style_box(color.lightened(.12)));b.add_theme_stylebox_override("pressed",style_box(color.darkened(.15)));b.add_theme_stylebox_override("disabled",style_box(Color("#303234")))
 b.pressed.connect(fn);return b
func begin():
 if not emergency and not station.arc_on and station.particle_ready and station.particle_model.healthy:station.toggle_arc()
func stop():
 station.arc_on=false;station.pending_pulse=false
func emergency_stop():
 emergency=not emergency;stop()
 for knob in knobs:knob.center()
func toggle_avc():
 station.operator_settings["avc"]=not bool(station.operator_settings.get("avc",true))
 station.operator_dirty=true

func initialize(owner,view:Control):
 station=owner
 size_flags_vertical=Control.SIZE_EXPAND_FILL
 add_theme_constant_override("separation",3)
 var top:=panel(self);var h:=row(top)
 txt(h,"SELF MADE  /  OPERATOR",15)
 sequence=txt(h,"READY",13);sequence.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 key(h,"HOME",func():station.request_exit())
 key(h,"PROGRAM / EDIT",func():open_editor("current"))
 var strip:=row(top)
 for channel in ["current","voltage","travel","feed","width","osc_speed"]:
  var group:=panel(strip)
  var container:=group.get_parent() as Control
  container.size_flags_horizontal=Control.SIZE_EXPAND_FILL
  var k:String=channel
  key(group,str(SPECS[k][0])+" "+str(SPECS[k][1]),func():open_editor(k))
  var box:=PanelContainer.new();group.add_child(box);box.add_theme_stylebox_override("panel",style_box(Color("#e0e3de")))
  var l:=txt(box,"0",19,Color("#202623"));l.horizontal_alignment=HORIZONTAL_ALIGNMENT_RIGHT
  meters[k]=l
 var center:=row(self);center.size_flags_vertical=Control.SIZE_EXPAND_FILL
 var left:=panel(center)
 txt(left,"WELD SEQUENCE",13)
 var run:=row(left)
 start_key=key(run,"START",begin,Color("#31583e"))
 stop_key=key(run,"STOP",stop,Color("#743538"))
 estop_key=key(left,"E-STOP",emergency_stop,Color("#743538"))
 hold_key=key(left,"TRAVEL HOLD",func():station.toggle_travel())
 avc_key=key(left,"AVC: ON",toggle_avc)
 pulse_key=key(left,"PULSE",func():station.operator_settings["pulse"]=not bool(station.operator_settings["pulse"]))
 osc_key=key(left,"OSCILLATION",func():station.operator_settings["osc"]=not bool(station.operator_settings["osc"]))
 feed_key=key(left,"FILLER",func():station.toggle_feed())
 key(left,"RETURN TRAVEL",func():station.return_travel())
 key(left,"NEW WORKPIECE",func():station.request_reset())
 view.reparent(center);view.size_flags_horizontal=Control.SIZE_EXPAND_FILL;center.move_child(view,1)
 var right:=panel(center);txt(right,"POSITION CONTROL",13)
 var sticks:=row(right)
 for title in ["TORCH X/Y","WIRE X/Y"]:
  var group:=VBoxContainer.new();sticks.add_child(group)
  txt(group,title,11)
  var knob:=AxisKnob.new();group.add_child(knob);knobs.append(knob)
 axes=txt(right,"",11)
 var jog:=row(right)
 key(jog,"- TRAVEL",func():station.jog_travel(-.25))
 key(jog,"+ TRAVEL",func():station.jog_travel(.25))
 key(right,"SECTION / HEAT",func():station.toggle_section())
 var capture_key:=key(right,"CAPTURE PUDDLE",func():pass)
 capture_key.pressed.connect(func():capture_key.text="CAPTURE SAVED" if station.save_heightmap() else "CAPTURE UNAVAILABLE")
 key(right,"RESET VIEW",func():station.garage.reset_camera())
 var bottom:=row(right)
 key(bottom,"SOUND",func():station.garage.audio_muted=not station.garage.audio_muted)
 var shade:=SpinBox.new();bottom.add_child(shade);shade.min_value=0;shade.max_value=6;shade.step=1;shade.tooltip_text="Shade"
 shade.value_changed.connect(func(value:float):station.garage.shade_level=int(value);station.garage.apply_shade())
 load_programs()

func drive(dt:float):
 if emergency or (is_instance_valid(editor) and editor.visible):
  for knob in knobs:knob.center()
  return
 if knobs.size()==2:station.apply_operator_jog(knobs[0].deflection,knobs[1].deflection,dt)
func refresh(dt:float):
 read_clock+=dt
 if read_clock<.12:return
 read_clock=0.0
 var model=station.particle_model
 sequence.text=("E-STOP" if emergency else ("PREHEAT" if station.arc_on and model.arc_elapsed<station.particle_preheat else ("WELD" if station.arc_on and station.travel_mode else ("HOLD" if station.arc_on else "READY"))))+"  |  "+("V-GROOVE" if station.initial_groove else "PLATE")
 meters["current"].text="%.0f A"%(model.actual_amps if station.arc_on else 0.0)
 if station.arc_on:
  var measured:float=float(model.avc_measured_voltage)
  var commanded:float=float(station.volume.volts)
  meters["voltage"].text="%.1f / %.1f"%[measured,commanded]
 else:
  meters["voltage"].text="CMD %.1f"%station.volume.volts
 avc_key.text="AVC: ON" if station.operator_settings["avc"] else "AVC: OFF"
 meters["travel"].text="CMD %.1f"%station.operator_value("travel")
 meters["feed"].text="CMD %.1f"%station.volume.rod_ipm
 meters["width"].text="%.3f"%station.operator_value("width")
 meters["osc_speed"].text="%.3f"%station.operator_value("osc_speed")
 axes.text="TORCH %+.3f / %.3f in\nARC GAP %.3f in\nWIRE %+.3f / %+.3f in"%[float(station.operator_settings["cross"])/25.4,station.garage_gap_mm/25.4,model.arc_gap_mm/25.4,station.operator_value("rod_x"),station.operator_value("rod_y")]
 start_key.disabled=emergency or station.arc_on or not station.particle_ready or not model.healthy or model.arc_contact or model.arc_x>=model.travel_end_mm-.0001
 stop_key.disabled=not station.arc_on
 hold_key.text="TRAVEL HOLD" if station.travel_mode else "RESUME"
 pulse_key.text="PULSE: ON" if station.operator_settings["pulse"] else "PULSE: OFF"
 osc_key.text="OSC: ON" if station.operator_settings["osc"] else "OSC: OFF"
 feed_key.text="FILLER: ON" if station.feed_on else "FILLER: OFF"
 estop_key.text="RESET E-STOP" if emergency else "E-STOP"

func load_programs():
 if not FileAccess.file_exists(PROGRAM_PATH):return
 var f:=FileAccess.open(PROGRAM_PATH,FileAccess.READ)
 if f==null:return
 var data:Variant=JSON.parse_string(f.get_as_text())
 if data is Dictionary:saved=data
func save_program():
 var name:String=program_name.text.strip_edges()
 if name.is_empty():return
 var data:Dictionary={}
 for k in SPECS:data[k]=station.operator_value(k)
 data["pulse"]=station.operator_settings["pulse"];data["osc"]=station.operator_settings["osc"]
 saved[name]=data
 var f:=FileAccess.open(PROGRAM_PATH,FileAccess.WRITE)
 if f!=null:f.store_string(JSON.stringify(saved))
 refresh_programs()
func refresh_programs():
 program_picker.clear()
 for k in saved:program_picker.add_item(str(k))
func apply_program():
 if station.arc_on or program_picker.selected<0:return
 var name:String=program_picker.get_item_text(program_picker.selected)
 var data:Dictionary=saved[name]
 for k in SPECS:
  if data.has(k):station.set_operator_value(k,float(data[k]))
 station.operator_settings["pulse"]=bool(data.get("pulse",false));station.operator_settings["osc"]=bool(data.get("osc",false))
 program_name.text=name;select_channel(editing)
func make_editor():
 editor=AcceptDialog.new();add_child(editor);editor.title="PROGRAM / LIVE OVERRIDE";editor.ok_button_text="CLOSE"
 var content:=VBoxContainer.new();editor.add_child(content);content.custom_minimum_size=Vector2(480,265)
 var program:=row(content);program_name=LineEdit.new();program.add_child(program_name);program_name.placeholder_text="Program name";program_name.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 program_picker=OptionButton.new();program.add_child(program_picker);program_picker.custom_minimum_size.x=100
 key(program,"SAVE",save_program);key(program,"LOAD",apply_program);refresh_programs()
 var choices:=row(content)
 module_select=OptionButton.new();choices.add_child(module_select)
 channel_select=OptionButton.new();choices.add_child(channel_select);channel_select.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 for m in MODULES:module_select.add_item(m[0])
 module_select.item_selected.connect(func(i:int):show_module(i))
 channel_select.item_selected.connect(func(i:int):select_channel(str(MODULES[module_select.selected][1][i])))
 plot=Profile.new();content.add_child(plot);plot.custom_minimum_size.y=145;plot.size_flags_vertical=Control.SIZE_EXPAND_FILL
 value_spin=SpinBox.new();content.add_child(value_spin);value_spin.custom_minimum_size.y=36
 value_spin.value_changed.connect(func(value:float):
  if not edit_guard:station.set_operator_value(editing,value);refresh_plot())
func show_module(i:int):
 channel_select.clear()
 for k in MODULES[i][1]:channel_select.add_item(str(SPECS[k][0]))
 channel_select.select(0);select_channel(str(MODULES[i][1][0]))
func select_channel(k:String):
 editing=k
 var spec:Array=SPECS[k]
 edit_guard=true;value_spin.min_value=spec[2];value_spin.max_value=spec[3];value_spin.step=spec[4];value_spin.set_value_no_signal(station.operator_value(k));value_spin.suffix=str(spec[1]);edit_guard=false
 refresh_plot()
func open_editor(k:String):
 if not is_instance_valid(editor):make_editor()
 for i in range(MODULES.size()):
  var channels:Array=MODULES[i][1]
  if k in channels:
   module_select.select(i);show_module(i);channel_select.select(channels.find(k));select_channel(k);break
 editor.popup_centered(Vector2i(500,310))
func refresh_plot():
 var points:=PackedVector2Array()
 var v:float=station.operator_value(editing)
 var duration:float=2.0
 var low:float=minf(0.0,v*1.2);var high:float=maxf(1.0,v*1.2)
 var unit:String=str(SPECS[editing][1])
 if editing in ["width","osc_speed","left","right"]:
  var w:float=station.operator_value("width")
  var speed:float=station.operator_value("osc_speed")
  var l:float=station.operator_value("left");var r:float=station.operator_value("right")
  duration=maxf(.1,2.0*(2.0*w/maxf(speed,.004)+l+r));low=-maxf(.01,w*.6);high=-low;unit="in"
  for i in range(121):
   var t:float=duration*float(i)/120.0
   points.append(Vector2(t,CFD.weave_position(t,w,speed,l,r)))
 elif editing in ["current","background","pps","duty"] and station.operator_settings["pulse"]:
  var hz:float=station.operator_value("pps");var duty:float=station.operator_value("duty")*.01
  var peak:float=station.volume.amps;var base:float=minf(peak,station.operator_value("background"))
  duration=2.0/hz;low=0.0;high=peak*1.15;unit="A"
  for i in range(2):
   var t:float=float(i)/hz
   points.append_array(PackedVector2Array([Vector2(t,peak),Vector2(t+duty/hz,peak),Vector2(t+duty/hz,base),Vector2(t+1.0/hz,base)]))
 else:points=PackedVector2Array([Vector2(0,v),Vector2(duration,v)])
 plot.update_profile(points,"Time (s)",unit,low,high,duration)
