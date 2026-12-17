extends Control
# The shipping game has one weld workflow. The diagnostic HMI and
# numerical fixtures remain available to the command-line regression suite.
const Station=preload("res://weld_stationary_game.gd")
var lab
var mode:String="HOME"
var home:Control
var station
var plate_button:Button
var groove_button:Button
var start_button:Button
var selected_groove:bool=false
var current:SpinBox
var voltage:SpinBox
var travel:SpinBox
var feed:SpinBox
var joint_label:Label
var status:Label
var saved_settings:Dictionary={}
var testing:bool=false
var vof_enabled:bool=false
const SETTINGS_PATH:String="user://weld_station_settings.json"

func initialize(owner_lab,testing_mode:bool=false):
 lab=owner_lab;testing=testing_mode
 vof_enabled=not testing and not OS.get_cmdline_user_args().has("--particle-player")
 set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT)
 mouse_filter=Control.MOUSE_FILTER_IGNORE
 lab.solver.heat_on=false;lab.solver.stopped=true;lab.paused=true
 if not testing:load_settings()
 build_home()

func frame(parent:Control,color:Color)->PanelContainer:
 var panel:=PanelContainer.new();parent.add_child(panel)
 var style:=StyleBoxFlat.new();style.bg_color=color;style.border_color=Color("#545b60");style.set_border_width_all(1)
 style.content_margin_left=16;style.content_margin_right=16;style.content_margin_top=12;style.content_margin_bottom=12
 panel.add_theme_stylebox_override("panel",style)
 return panel

func label(parent:Control,value:String,points:int=16)->Label:
 var l:=Label.new();parent.add_child(l);l.text=value;l.add_theme_font_size_override("font_size",points)
 l.add_theme_color_override("font_color",Color("#e2e6e8"));l.mouse_filter=Control.MOUSE_FILTER_IGNORE
 return l

func action(parent:Control,value:String,fn:Callable)->Button:
 var b:=Button.new();parent.add_child(b);b.text=value;b.custom_minimum_size.y=42;b.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 b.focus_mode=Control.FOCUS_NONE;b.pressed.connect(fn)
 return b

func number(parent:Control,name:String,min_value:float,max_value:float,step:float,value:float)->SpinBox:
 var v:=VBoxContainer.new();parent.add_child(v);v.size_flags_horizontal=Control.SIZE_EXPAND_FILL
 label(v,name,14)
 var s:=SpinBox.new();v.add_child(s);s.min_value=min_value;s.max_value=max_value;s.step=step;s.value=value
 s.custom_minimum_size.y=42
 return s

func build_home():
 home=Control.new();add_child(home);home.set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT)
 var background:=ColorRect.new();home.add_child(background);background.set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT);background.color=Color("#202427")
 var header:=frame(home,Color("#2b3033"));header.anchor_right=1.0;header.anchor_bottom=.105
 label(header,"SELF MADE  /  WELDING GARAGE",21)
 var center:=frame(home,Color("#2b3033"))
 center.anchor_left=.18;center.anchor_right=.82;center.anchor_top=.17;center.anchor_bottom=.88
 var body:=VBoxContainer.new();center.add_child(body);body.add_theme_constant_override("separation",12)
 label(body,"MECHANIZED GTAW",24)
 label(body,"01   WORKPIECE",14)
 var joints:=HBoxContainer.new();body.add_child(joints)
 plate_button=action(joints,"BEAD ON PLATE",func():select_joint(false))
 groove_button=action(joints,"STRAIGHT V-GROOVE",func():select_joint(true))
 plate_button.toggle_mode=true;groove_button.toggle_mode=true
 joint_label=label(body,"",14)
 label(body,"02   WELD PARAMETERS",14)
 var row:=HBoxContainer.new();body.add_child(row)
 current=number(row,"CURRENT / A",40,250,1,float(saved_settings.get("current",120.0)))
 voltage=number(row,"VOLTAGE / V",8,16,.1,float(saved_settings.get("voltage",10.0)))
 travel=number(row,"TRAVEL / IPM",.5,20,.1,float(saved_settings.get("travel",7.1)))
 feed=number(row,"FILLER / IPM",0,60,.5,float(saved_settings.get("feed",30.0)))
 status=label(body,"304L stainless   /   0.035 in filler",14)
 var spacer:=Control.new();body.add_child(spacer);spacer.size_flags_vertical=Control.SIZE_EXPAND_FILL
 start_button=action(body,"ENTER GARAGE",func():open_weld())
 select_joint(bool(saved_settings.get("groove",false)))

func select_joint(groove:bool):
 selected_groove=groove
 plate_button.set_pressed_no_signal(not groove);groove_button.set_pressed_no_signal(groove)
 joint_label.text="4.5 mm plate / bead-on-plate" if not groove else "60 degree V / 1 mm root gap / 0.75 mm land / 6 x 1.5 mm backing"
 if is_instance_valid(status):status.text="304L stainless / 0.035 in filler / "+("VOF GPU" if vof_enabled and not groove else "Particle GPU")

func load_settings():
 if not FileAccess.file_exists(SETTINGS_PATH):return
 var file:=FileAccess.open(SETTINGS_PATH,FileAccess.READ)
 if file==null:return
 var data:Variant=JSON.parse_string(file.get_as_text())
 if data is Dictionary:saved_settings=data

func store_settings():
 saved_settings={"current":current.value,"voltage":voltage.value,"travel":travel.value,"feed":feed.value,"groove":selected_groove}
 if testing:return
 var file:=FileAccess.open(SETTINGS_PATH,FileAccess.WRITE)
 if file!=null:file.store_string(JSON.stringify(saved_settings))

func open_weld():
 if mode!="HOME":return
 store_settings()
 lab.solver.heat_on=false;lab.solver.stopped=true;lab.paused=true
 mode="WELD";home.hide()
 station=Station.new()
 station.garage=lab;station.production_mode=true;station.initial_groove=selected_groove
 station.use_vof=vof_enabled and not selected_groove
 station.capture_enabled=not testing
 station.initial_amps=current.value;station.initial_volts=voltage.value
 station.initial_travel_ipm=travel.value;station.initial_rod_ipm=feed.value
 add_child(station)
 station.exit_requested.connect(return_home)

func return_home():
 if is_instance_valid(station):
  current.set_value_no_signal(station.volume.amps);voltage.set_value_no_signal(station.volume.volts)
  travel.set_value_no_signal(station.travel_speed*Station.VolumeFluid.MM_PER_CELL*60.0/25.4)
  feed.set_value_no_signal(station.volume.rod_ipm)
  station.arc_on=false;station.hide();station.process_mode=Node.PROCESS_MODE_DISABLED
  station.queue_free();station=null
 store_settings();mode="HOME";home.show()

func arc_active()->bool:
 return is_instance_valid(station) and station.arc_on and (station.particle_ready and station.particle_model.healthy if station.particle_mode else station.volume.healthy)
