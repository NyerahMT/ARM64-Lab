extends Node3D
const Facility=preload("res://facility.gd")
const Art=preload("res://art.gd")
const Route=preload("res://routing.gd")
var cable_layer="floor"
var manual_route=false
var editing_link=-1
var manual_btn: Button
var cable_caption: Label
var cable_panel: PanelContainer
var cable_meter: ProgressBar
var category_filter="Compute"
var feedback=""
var feedback_time=0.0
var layer_btn: Button
var rotate_btn: Button
var undo_btn: Button
var model=Facility.new()
var art=Art.new()
var gear: Node3D
var wiring: Node3D
var preview: Node3D
var player: CharacterBody3D
var camera: Camera3D
var plan=false
var yaw=0.0
var pitch=-.16
var ui: CanvasLayer
var root: Control
var hud: Label
var status: Label
var action_btn: Button
var task: Label
var task_bar: HBoxContainer
var menu: PanelContainer
var menu_col: VBoxContainer
var menu_open=false
var held={}
var bends: Array=[]
var placing=""
var rotation_index=0
var target_point=Vector3.ZERO
var has_point=false
var joy=Vector2.ZERO
var joy_touch=-1
var look_touch=-1
var touch_start=Vector2.ZERO
var drag=false
var clock=0.0
var last_preview=0.0
var previous_status={}
var preview_mesh: MeshInstance3D
var smoke=false
var target_hit={}
var style=preload("res://ui_design.gd").new()
var joy_origin=Vector2.ZERO
var smooth_joy=Vector2.ZERO
var plan_center=Vector3.ZERO
var ceiling: Node3D
var hud_layer: Control
var menu_back: ColorRect
var aim_card: PanelContainer
var aim_name: Label
var aim_detail: Label
var stick: Control
var reticle: Control
var sim_cache={}
var sim_time=0.0
var route_key=""
var visual=false
var screen_dir=""
func _ready():
 smoke="--smoke" in OS.get_cmdline_user_args()
 visual="--visual" in OS.get_cmdline_user_args()
 model.reset()
 if not smoke and not visual:model.restore()
 make_room()
 make_player()
 rebuild()
 make_ui()
 if visual:
  for arg in OS.get_cmdline_user_args():
   if arg.begins_with("--visual-dir="):screen_dir=arg.substr(13)
  call_deferred("capture_visuals")
 if smoke:
  var s=model.tick()
  if s.online!=2 or s.total!=4:
   push_error("STARTER FAILED");get_tree().quit(1);return
  for l in model.links:
   if not Route.validate(Route.decode(l.route),Route.boxes_for(model.objects,Facility.TYPES),l.k):
    push_error("STARTER CABLE COLLISION");get_tree().quit(6);return
  var blocked=Route.bounds(model.object(9),Facility.TYPES)
  if Route.validate(PackedVector3Array([blocked.position-Vector3(.5,-.1,0),blocked.end+Vector3(.5,0,0)]),[blocked],"power"):
   push_error("INTERSECTION GATE FAILED");get_tree().quit(7);return
  var fs=model.free_slot(12,"supply",true)
  if model.connect_ports(12,9,"supply",fs,0,[[model.object(10).x,model.object(10).z]]):
   push_error("BLOCKED BEND ACCEPTED");get_tree().quit(8);return
  if not model.connect_ports(12,9,"supply",fs,0,[]):
   if not model.connect_ports(12,9,"supply",fs,0,[],0,"over"):
    push_error("CONNECT FAILED "+model.last_error);get_tree().quit(2);return
  if model.tick().online!=2:
   push_error("RETURN GATE FAILED");get_tree().quit(3);return
  if not model.connect_ports(9,13,"return",0,model.free_slot(13,"return",false),[]):
   if not model.connect_ports(9,13,"return",0,model.free_slot(13,"return",false),[],0,"over"):
    push_error("RETURN CONNECTION FAILED");get_tree().quit(4);return
  if model.tick().online!=3:
   push_error("SIM FAILED");get_tree().quit(5);return
  var saved=model.links.duplicate(true)
  model.links=model.links.filter(func(l):return not (l.k=="soft" and int(l.to)==7))
  if model.tick().online!=0:
   push_error("WATER DEPENDENCY FAILED");get_tree().quit(9);return
  model.links=saved
  model.links=model.links.filter(func(l):return l.k!="mv")
  if model.tick().online!=0:
   push_error("VOLTAGE DEPENDENCY FAILED");get_tree().quit(10);return
  model.links=saved
  var l=model.links[0];var pts=Route.decode(l.route);var mid=pts[int(pts.size()/2.0)]
  var obstacle={"type":"rack","x":mid.x,"z":mid.z,"rot":0}
  if mid.y<2.0 and model.cable_clear_for(obstacle):
   push_error("PLACEMENT INTERSECTION FAILED");get_tree().quit(11);return
  print("CLEARANCE PASS: routed cable volumes, forbidden bends, placement guards, voltage conversion and treated water")
  var old: Dictionary=model.links[0].duplicate(true);var old_id=int(old.id);var balance=model.cash
  if model.connect_ports(old.from,old.to,old.k,old.fs,old.ts,[[model.object(10).x,model.object(10).z]],-1,"floor",false,old_id):
   push_error("BLOCKED EDIT ACCEPTED");get_tree().quit(22);return
  if model.link_by_id(old_id)!=old or model.cash!=balance:
   push_error("EDIT TRANSACTION FAILED");get_tree().quit(23);return
  var quote=model.prepare_connection(old.from,old.to,old.k,old.fs,old.ts,old.points,old.layer,false,old_id)
  if not quote.ok or not model.connect_ports(old.from,old.to,old.k,old.fs,old.ts,old.points,-1,old.layer,false,old_id):
   push_error("EDIT COMMIT FAILED");get_tree().quit(24);return
  if model.link_by_id(old_id).route!=Route.encode(quote.route) or absf(model.cash-(balance-quote.cost))>.01:
   push_error("PREVIEW COMMIT MISMATCH");get_tree().quit(25);return
  var aa=Vector3(-2,.05,0);var bb=Vector3(2,.05,0)
  var occupied=[{"a":aa,"b":bb,"r":.035}]
  var lane=Route.leg(aa,bb,[],occupied,"power",false)
  if lane.size()<4 or Route.cost_path(lane,occupied,"power")>=Route.cost_path([aa,bb],occupied,"power"):
   push_error("PARALLEL LANE FAILED");get_tree().quit(26);return
  var barrier=[AABB(Vector3(-.4,0,-.5),Vector3(.8,1,1))]
  if not Route.leg(aa,bb,barrier,[],"power",true).is_empty() or Route.leg(aa,bb,barrier,[],"power",false).is_empty():
   push_error("MANUAL ROUTE GATE FAILED");get_tree().quit(27);return
  print("WIRING PASS: lane separation, manual obstacle gate, stable ID, transactional edit, preview and price parity")
  rebuild()
  await get_tree().process_frame
  print("GODOT NATIVE SMOKE PASS: scene, meshes, UI, physical sockets, starter, closed cooling loop")
  get_tree().quit()
func make_room():
 var env=WorldEnvironment.new();var e=Environment.new()
 e.background_mode=Environment.BG_COLOR;e.background_color=Color("#bbc9d1")
 e.ambient_light_source=Environment.AMBIENT_SOURCE_COLOR;e.ambient_light_color=Color("#c3d4e4");e.ambient_light_energy=.72
 e.tonemap_mode=Environment.TONE_MAPPER_FILMIC;env.environment=e;add_child(env)
 var room=Node3D.new();add_child(room)
 ceiling=Node3D.new();room.add_child(ceiling)
 var slate=art.mat(Color("#49545e"),.07,.76);var grout=art.mat(Color("#26323d"),0,.8)
 var white=art.mat(Color("#d3dce1"),.15,.65);var dark=art.mat(Color("#1b2937"),.3,.48)
 var steel=art.mat(Color("#73858c"),.6,.43);var lightmat=art.mat(Color("#d4f6ff"),.05,.3,2.0)
 var cyan=art.mat(Color("#54d8ed"),.1,.4,1.2);var amber=art.mat(Color("#c59c38"),.05,.7)
 art.box(room,Vector3(0,-.10,0),Vector3(12,.18,10),grout)
 for x in range(12):
  for z in range(10):
   art.box(room,Vector3(x-5.5,-.017,z-4.5),Vector3(.986,.03,.986),slate if (x+z)%2==0 else art.mat(Color("#46515b"),.07,.76))
 art.collision(room,Vector3(0,-.1,0),Vector3(12,.2,10),4)
 for side in [-1,1]:
  art.box(room,Vector3(side*6,1.8,0),Vector3(.18,3.6,10),white)
  art.box(room,Vector3(0,1.8,side*5),Vector3(12,3.6,.18),white)
  art.collision(room,Vector3(side*6,1.8,0),Vector3(.18,3.6,10),1)
  art.collision(room,Vector3(0,1.8,side*5),Vector3(12,3.6,.18),1)
  art.box(room,Vector3(side*5.86,.17,0),Vector3(.09,.25,10),dark)
  art.box(room,Vector3(0,.17,side*4.86),Vector3(12,.25,.09),dark)
  for i in range(-4,5,2):
   art.box(room,Vector3(side*5.88,1.8,i),Vector3(.04,3.6,.025),steel)
   art.box(room,Vector3(i,1.8,side*4.88),Vector3(.025,3.6,.04),steel)
  for i in [-3.3,3.3]:art.box(room,Vector3(i,1.8,side*4.84),Vector3(.035,3.3,.04),cyan)
 art.box(room,Vector3(0,1.9,-4.85),Vector3(4.5,2.7,.08),dark)
 art.text3(room,Vector3(0,2.88,-4.79),"RACKROOM   /   FACILITY 01",.15,Color("#c3e5ec"))
 art.box(room,Vector3(0,1.75,-4.76),Vector3(2.3,1.04,.07),art.mat(Color("#0b1825"),.1,.25))
 art.text3(room,Vector3(0,2.08,-4.71),"FACILITY OPERATIONS",.11,Color("#59d6e9"))
 art.text3(room,Vector3(0,1.72,-4.71),"POWER   /   COOLING   /   NETWORK",.085,Color("#aec9d0"))
 for i in range(8):
  art.box(room,Vector3(-.82+i*.23,1.45,-4.70),Vector3(.15,.15,.018),cyan if i<5 else steel)
 for x in [-3.5,3.5]:
  art.box(room,Vector3(x,.007,0),Vector3(.035,.008,7.5),amber)
 art.box(ceiling,Vector3(0,3.64,0),Vector3(12,.18,10),white)
 for x in [-4.0,0.0,4.0]:
  for z in [-3.0,2.0]:
   art.box(ceiling,Vector3(x,3.50,z),Vector3(1.8,.07,.42),steel)
   art.box(ceiling,Vector3(x,3.45,z),Vector3(1.65,.035,.34),lightmat)
   var l=OmniLight3D.new();l.light_color=Color("#d6f2ff");l.light_energy=1.55;l.omni_range=6.0;l.shadow_enabled=(x==0.0)
   room.add_child(l);l.position=Vector3(x,3.3,z)
 # Open roof keeps plan construction usable. The fixtures cast real native-engine shadows.
 for x in [-2.1,2.1]:
  for side in [-1,1]:art.box(ceiling,Vector3(x+side*.24,2.90,0),Vector3(.04,.13,8.2),steel)
  for z in range(-8,9):art.box(ceiling,Vector3(x,2.82,z*.48),Vector3(.48,.035,.045),steel)
  for z in [-3.8,0.0,3.8]:art.box(ceiling,Vector3(x,3.18,z),Vector3(.035,.52,.035),steel)
 var key=DirectionalLight3D.new();key.rotation_degrees=Vector3(-65,-30,0);key.light_energy=.72;key.shadow_enabled=true;add_child(key)
 art.batch_static(room);art.batch_static(ceiling)
func make_player():
 player=CharacterBody3D.new();player.collision_layer=8;player.collision_mask=1;add_child(player);player.position=Vector3(0,0,3.4)
 var sh=CollisionShape3D.new();var cap=CapsuleShape3D.new();cap.radius=.22;cap.height=1.6;sh.shape=cap;player.add_child(sh);sh.position.y=.82
 camera=Camera3D.new();player.add_child(camera);camera.position.y=1.64;camera.fov=75;camera.current=true
 camera.rotation.x=pitch
func rebuild():
 for n in [gear,wiring,preview]:
  if is_instance_valid(n):remove_child(n);n.queue_free()
 gear=Node3D.new();wiring=Node3D.new();preview=Node3D.new();add_child(gear);add_child(wiring);add_child(preview)
 var s=model.tick();sim_cache=s;previous_status=s.status;route_key=""
 for o in model.objects:art.device(gear,o,model,s.status.get(int(o.id),false))
 for l in model.links:
  art.tube(wiring,Route.decode(l.route),l.k,false,int(l.id))
func ui_label(text: String,sz: int=19) -> Label:
 var l=Label.new();l.text=text;l.add_theme_font_size_override("font_size",sz);l.add_theme_color_override("font_color",Color("#edf7fa"));return l
func btn(text: String,cb: Callable) -> Button:
 var b=Button.new();b.text=text;b.custom_minimum_size=Vector2(104,48);b.focus_mode=Control.FOCUS_NONE;b.pressed.connect(cb);return b
func make_ui():
 ui=CanvasLayer.new();add_child(ui);root=Control.new();ui.add_child(root);root.set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT);root.mouse_filter=Control.MOUSE_FILTER_IGNORE;root.theme=style.make_theme()
 hud_layer=Control.new();root.add_child(hud_layer);hud_layer.set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT);hud_layer.mouse_filter=Control.MOUSE_FILTER_IGNORE
 var top=HBoxContainer.new();hud_layer.add_child(top);top.set_anchors_and_offsets_preset(Control.PRESET_TOP_WIDE);top.offset_left=44;top.offset_right=-44;top.offset_top=18;top.mouse_filter=Control.MOUSE_FILTER_IGNORE
 var wallet=PanelContainer.new();wallet.add_theme_stylebox_override("panel",style.panel(Color("#13202be8"),10));top.add_child(wallet);wallet.mouse_filter=Control.MOUSE_FILTER_IGNORE
 var info=VBoxContainer.new();wallet.add_child(info);info.mouse_filter=Control.MOUSE_FILTER_IGNORE
 hud=ui_label("$8,500",26);info.add_child(hud);status=ui_label("FACILITY 01",13);status.modulate=Color("#90c3c8");info.add_child(status)
 var spacer=Control.new();spacer.size_flags_horizontal=Control.SIZE_EXPAND_FILL;spacer.mouse_filter=Control.MOUSE_FILTER_IGNORE;top.add_child(spacer)
 for item in [["build",show_catalog],["view",toggle_plan],["menu",show_menu]]:
  top.add_child(style.icon_button(item[0],"",item[1],Vector2(56,52)))
 reticle=style.reticle();hud_layer.add_child(reticle);reticle.set_anchors_and_offsets_preset(Control.PRESET_CENTER);reticle.offset_left=-15;reticle.offset_right=15;reticle.offset_top=-15;reticle.offset_bottom=15
 aim_card=PanelContainer.new();hud_layer.add_child(aim_card);aim_card.set_anchors_and_offsets_preset(Control.PRESET_CENTER);aim_card.offset_left=-125;aim_card.offset_right=125;aim_card.offset_top=22;aim_card.add_theme_stylebox_override("panel",style.panel(Color("#13202bd8"),8));aim_card.mouse_filter=Control.MOUSE_FILTER_IGNORE
 var aim_col=VBoxContainer.new();aim_card.add_child(aim_col);aim_col.mouse_filter=Control.MOUSE_FILTER_IGNORE
 aim_name=ui_label("",16);aim_name.horizontal_alignment=HORIZONTAL_ALIGNMENT_CENTER;aim_col.add_child(aim_name)
 aim_detail=ui_label("",13);aim_detail.modulate=Color("#91cbd0");aim_detail.horizontal_alignment=HORIZONTAL_ALIGNMENT_CENTER;aim_col.add_child(aim_detail);aim_card.hide()
 action_btn=style.icon_button("hand","",interact,Vector2(112,82));hud_layer.add_child(action_btn);action_btn.set_anchors_and_offsets_preset(Control.PRESET_BOTTOM_RIGHT);action_btn.offset_left=-157;action_btn.offset_top=-116;action_btn.offset_right=-45;action_btn.offset_bottom=-34
 task=ui_label("",17);hud_layer.add_child(task);task.set_anchors_and_offsets_preset(Control.PRESET_CENTER_BOTTOM);task.offset_left=-245;task.offset_right=245;task.offset_top=-112;task.offset_bottom=-80;task.horizontal_alignment=HORIZONTAL_ALIGNMENT_CENTER;task.mouse_filter=Control.MOUSE_FILTER_IGNORE
 task_bar=HBoxContainer.new();hud_layer.add_child(task_bar);task_bar.set_anchors_and_offsets_preset(Control.PRESET_CENTER_BOTTOM);task_bar.offset_left=-225;task_bar.offset_right=225;task_bar.offset_top=-65;task_bar.offset_bottom=-18;task_bar.alignment=BoxContainer.ALIGNMENT_CENTER;task_bar.mouse_filter=Control.MOUSE_FILTER_IGNORE
 rotate_btn=style.icon_button("rotate","Rotate",func():rotation_index=(rotation_index+1)%4,Vector2(112,48));task_bar.add_child(rotate_btn)
 undo_btn=style.icon_button("undo","Undo",func():if not bends.is_empty():bends.pop_back(),Vector2(112,48));task_bar.add_child(undo_btn)
 layer_btn=style.icon_button("layers","Floor",toggle_cable_layer,Vector2(135,48));task_bar.add_child(layer_btn)
 manual_btn=style.icon_button("layers","Auto",toggle_route_mode,Vector2(112,48));task_bar.add_child(manual_btn)
 task_bar.add_child(style.icon_button("close","Cancel",cancel_task,Vector2(112,48)));task_bar.hide()
 cable_panel=PanelContainer.new();hud_layer.add_child(cable_panel);cable_panel.set_anchors_and_offsets_preset(Control.PRESET_CENTER_BOTTOM);cable_panel.offset_left=-245;cable_panel.offset_right=245;cable_panel.offset_top=-197;cable_panel.offset_bottom=-119
 cable_panel.mouse_filter=Control.MOUSE_FILTER_IGNORE;cable_panel.add_theme_stylebox_override("panel",style.panel(Color("#13202bef"),9))
 var cable_col=VBoxContainer.new();cable_panel.add_child(cable_col);cable_col.mouse_filter=Control.MOUSE_FILTER_IGNORE
 cable_caption=ui_label("",14);cable_caption.mouse_filter=Control.MOUSE_FILTER_IGNORE;cable_col.add_child(cable_caption)
 cable_meter=ProgressBar.new();cable_meter.min_value=0;cable_meter.max_value=45;cable_meter.show_percentage=false;cable_meter.custom_minimum_size=Vector2(0,7);cable_meter.mouse_filter=Control.MOUSE_FILTER_IGNORE;cable_col.add_child(cable_meter)
 cable_panel.hide()
 stick=style.joystick();hud_layer.add_child(stick);stick.set_anchors_and_offsets_preset(Control.PRESET_BOTTOM_LEFT);stick.offset_left=46;stick.offset_top=-174;stick.offset_right=184;stick.offset_bottom=-36
 menu_back=ColorRect.new();menu_back.color=Color("#071018a8");root.add_child(menu_back);menu_back.set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT);menu_back.mouse_filter=Control.MOUSE_FILTER_STOP;menu_back.hide()
 menu=PanelContainer.new();root.add_child(menu);menu.set_anchors_and_offsets_preset(Control.PRESET_CENTER);menu.offset_left=-460;menu.offset_right=460;menu.offset_top=-252;menu.offset_bottom=252;menu.add_theme_stylebox_override("panel",style.panel(Color("#15232fff"),16))
 var scroll=ScrollContainer.new();menu.add_child(scroll);scroll.custom_minimum_size=Vector2(870,460);scroll.horizontal_scroll_mode=ScrollContainer.SCROLL_MODE_DISABLED
 menu_col=VBoxContainer.new();scroll.add_child(menu_col);menu_col.size_flags_horizontal=Control.SIZE_EXPAND_FILL;menu_col.add_theme_constant_override("separation",10);menu.hide()
func clear_menu(title: String):
 for n in menu_col.get_children():menu_col.remove_child(n);n.queue_free()
 var header=HBoxContainer.new();menu_col.add_child(header)
 var t=ui_label(title,27);t.size_flags_horizontal=Control.SIZE_EXPAND_FILL;header.add_child(t)
 header.add_child(style.icon_button("close","",close_menu,Vector2(46,46)))
 menu_back.show();menu.show();menu_open=true;joy=Vector2.ZERO;smooth_joy=Vector2.ZERO;joy_touch=-1;look_touch=-1;hud_layer.hide()
func close_menu():
 menu.hide();menu_back.hide();menu_open=false;hud_layer.show()
func show_catalog():
 clear_menu("Equipment")
 var tabs=HBoxContainer.new();menu_col.add_child(tabs)
 for cat in ["Compute","Electrical","Network","Water & cooling","Construction"]:
  var tab=btn(cat,select_category.bind(cat));tab.custom_minimum_size=Vector2(0,40);tab.size_flags_horizontal=Control.SIZE_EXPAND_FILL;tabs.add_child(tab);tab.disabled=cat==category_filter
 var grid=GridContainer.new();grid.columns=3;grid.add_theme_constant_override("h_separation",10);grid.add_theme_constant_override("v_separation",10);menu_col.add_child(grid)
 for k in Facility.TYPES:
  var f=Facility.TYPES[k]
  if f.cost==0 or model.category(k)!=category_filter:continue
  var b=btn("",choose_equipment.bind(k));b.custom_minimum_size=Vector2(274,154);b.disabled=model.cash<f.cost;grid.add_child(b)
  var col=VBoxContainer.new();b.add_child(col);col.set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT);col.offset_left=12;col.offset_right=-12;col.offset_top=7;col.offset_bottom=-7;col.mouse_filter=Control.MOUSE_FILTER_IGNORE
  var pic=TextureRect.new();pic.texture=style.equipment_picture(k,model.category(k));pic.expand_mode=TextureRect.EXPAND_IGNORE_SIZE;pic.stretch_mode=TextureRect.STRETCH_KEEP_ASPECT_CENTERED;pic.custom_minimum_size=Vector2(0,72);pic.mouse_filter=Control.MOUSE_FILTER_IGNORE;col.add_child(pic)
  var title=ui_label(f.name,16);title.mouse_filter=Control.MOUSE_FILTER_IGNORE;col.add_child(title)
  var bar=HBoxContainer.new();bar.mouse_filter=Control.MOUSE_FILTER_IGNORE;col.add_child(bar)
  for res in f.get("in",[])+f.get("out",[]):
   var sw=ColorRect.new();sw.color=Art.PORT_COLORS[res];sw.custom_minimum_size=Vector2(16,6);sw.mouse_filter=Control.MOUSE_FILTER_IGNORE;bar.add_child(sw)
  var price=ui_label("$"+str(f.cost)+("  •  "+str(f.kw)+" kW" if f.has("kw") else ""),15);price.modulate=Color("#9bd9c4");price.mouse_filter=Control.MOUSE_FILTER_IGNORE;col.add_child(price)
func select_category(cat: String):
 category_filter=cat;show_catalog()
func choose_equipment(k: String):
 cancel_task();placing=k;rotation_index=0;close_menu();task_bar.show()
 if not plan:toggle_plan()
func show_menu():
 clear_menu("Facility operations")
 var s=model.tick();menu_col.add_child(ui_label("%d / %d racks online   •   %d kW   •   %d Gb/s"%[s.online,s.total,s.kw,s.gb]))
 menu_col.add_child(btn("Save facility",func():model.persist();close_menu()))
 menu_col.add_child(btn("Start new commissioned facility",confirm_reset))
func confirm_reset():
 clear_menu("Replace current layout?")
 menu_col.add_child(btn("Reset facility",func():model.reset();model.persist();cancel_task();rebuild();close_menu()))
func show_device(id: int):
 var o=model.object(id)
 if o.is_empty():return
 clear_menu(Facility.TYPES[o.type].name+"   /   %02d"%id)
 var summary=model.tick();var info=ui_label(summary.reason.get(id,"Infrastructure component"),19);info.modulate=Color("#79c8be");menu_col.add_child(info)
 var directions=HBoxContainer.new();directions.add_theme_constant_override("separation",16);menu_col.add_child(directions)
 for out in [false,true]:
  var col=VBoxContainer.new();col.size_flags_horizontal=Control.SIZE_EXPAND_FILL;directions.add_child(col);col.add_child(ui_label("OUTPUTS" if out else "INPUTS",14))
  for k in Facility.TYPES[o.type].get("out" if out else "in",[]):
   var label=ui_label(style.resource_name(k),16);label.modulate=Art.PORT_COLORS[k];col.add_child(label)
   var grid=GridContainer.new();grid.columns=4;grid.add_theme_constant_override("h_separation",6);col.add_child(grid)
   for slot in range(model.slots(o,k,out)):
    var s={"id":id,"k":k,"out":out,"slot":slot}
    var b=style.icon_button("plug",str(slot+1),grab.bind(s),Vector2(78,49));b.modulate=Art.PORT_COLORS[k].lightened(.22) if is_occupied(s) else Color.WHITE;grid.add_child(b)
func toggle_route_mode():
 manual_route=not manual_route;manual_btn.text="Manual" if manual_route else "Auto";route_key=""
func toggle_cable_layer():
 cable_layer="over" if cable_layer=="floor" else "floor";layer_btn.text="Overhead" if cable_layer=="over" else "Floor";route_key=""
func is_occupied(s: Dictionary) -> bool:
 return not model.port_link(s,editing_link).is_empty()
func grab(s: Dictionary):
 if not held.is_empty():finish(s);return
 var l=model.port_link(s)
 if not l.is_empty():show_link(l);return
 begin_wire(s)
func begin_wire(s: Dictionary):
 held=s.duplicate();bends=[];placing="";editing_link=-1;manual_route=false;cable_layer="floor"
 manual_btn.text="Auto";layer_btn.text="Floor";close_menu();task_bar.show();cable_panel.show();route_key=""
func show_link(l: Dictionary):
 if l.is_empty():return
 clear_menu(style.resource_name(l.k)+" cable")
 var src=model.object(int(l.from));var dst=model.object(int(l.to))
 menu_col.add_child(ui_label("%s %02d / %d  →  %s %02d / %d"%[Facility.TYPES[src.type].name,int(src.id),int(l.fs)+1,Facility.TYPES[dst.type].name,int(dst.id),int(l.ts)+1],18))
 menu_col.add_child(ui_label("%.2f m  •  %s  •  %d bends"%[Route.length(Route.decode(l.route)),"Overhead" if l.layer=="over" else "Floor",l.points.size()],16))
 menu_col.add_child(btn("Edit route",edit_wire.bind(int(l.id))))
 menu_col.add_child(btn("Disconnect cable",disconnect_link.bind(l)))
func edit_wire(id: int):
 var l=model.link_by_id(id)
 if l.is_empty():return
 begin_wire(model.socket_from(l,true));editing_link=id;bends=l.points.duplicate(true);cable_layer=l.layer;manual_route=l.get("manual",false)
 manual_btn.text="Manual" if manual_route else "Auto";layer_btn.text="Overhead" if cable_layer=="over" else "Floor"
func disconnect_link(l: Dictionary):
 model.links.erase(l);model.persist();cancel_task();rebuild();close_menu()
func cancel_task():
 held={};bends=[];placing="";has_point=false;editing_link=-1;route_key=""
 if is_instance_valid(task_bar):task_bar.hide()
 if is_instance_valid(cable_panel):cable_panel.hide()
 if is_instance_valid(task):task.text=""
func toggle_plan():
 plan=not plan
 joy=Vector2.ZERO;smooth_joy=Vector2.ZERO;joy_touch=-1;look_touch=-1
 if plan:
  camera.top_level=true;plan_center=Vector3(clampf(player.position.x,-2,2),0,clampf(player.position.z,-2,2))
  camera.projection=Camera3D.PROJECTION_ORTHOGONAL;camera.size=10.8
  camera.global_position=plan_center+Vector3(0,11.2,0);camera.global_rotation=Vector3(-PI/2,0,0);ceiling.hide()
 else:
  camera.top_level=false;camera.projection=Camera3D.PROJECTION_PERSPECTIVE
  camera.position=Vector3(0,1.64,0);camera.rotation=Vector3(pitch,0,0);player.rotation.y=yaw;ceiling.show()
 stick.visible=not plan;route_key=""
func ray(pos: Vector2,mask: int) -> Dictionary:
 var origin=camera.project_ray_origin(pos);var dir=camera.project_ray_normal(pos);var q=PhysicsRayQueryParameters3D.create(origin,origin+dir*35,mask);q.exclude=[player.get_rid()]
 return get_world_3d().direct_space_state.intersect_ray(q)
func floor_at(pos: Vector2) -> Dictionary:
 var hit=ray(pos,4)
 if hit.is_empty():return {}
 var p:Vector3=hit.position
 return {"p":Vector3(snappedf(p.x,.25),0,snappedf(p.z,.25))}
func socket_data(hit: Dictionary) -> Dictionary:
 if hit.is_empty():return {}
 var b=hit.collider
 if not b.has_meta("slot"):return {}
 return {"id":int(b.get_meta("id")),"k":str(b.get_meta("k")),"out":bool(b.get_meta("out")),"slot":int(b.get_meta("slot"))}
func usable(s: Dictionary) -> bool:
 if held.is_empty() or s.is_empty() or s.k!=held.k or s.out==held.out or s.id==held.id or is_occupied(s):return false
 if editing_link>=0:return s==model.socket_from(model.link_by_id(editing_link),not held.out)
 return true
func quote_wire(s: Dictionary) -> Dictionary:
 if not usable(s):return {"ok":false,"error":"Choose the matching free socket","route":PackedVector3Array(),"length":0.0,"cost":0.0}
 var a=held if held.out else s;var b=s if held.out else held;var pts=bends.duplicate(true)
 if not held.out:pts.reverse()
 return model.prepare_connection(a.id,b.id,a.k,a.slot,b.slot,pts,cable_layer,manual_route,editing_link)
func finish(s: Dictionary):
 var q=quote_wire(s)
 if not q.ok:feedback=q.error;feedback_time=2.5;return
 var a=held if held.out else s;var b=s if held.out else held;var pts=bends.duplicate(true)
 if not held.out:pts.reverse()
 if model.connect_ports(a.id,b.id,a.k,a.slot,b.slot,pts,-1,cable_layer,manual_route,editing_link):
  cancel_task();model.persist();rebuild()
 else:feedback=model.last_error;feedback_time=2.5
func cable_at(pos: Vector2) -> Dictionary:
 var hit=ray(pos,16)
 if hit.is_empty() or (not plan and camera.global_position.distance_to(hit.position)>3.6):return {}
 var obstruction=ray(pos,1)
 if not obstruction.is_empty() and camera.global_position.distance_to(obstruction.position)+.025<camera.global_position.distance_to(hit.position):return {}
 return model.link_by_id(int(hit.collider.get_meta("cable_id",-1)))
func valid_pos(p: Vector3) -> bool:
 if placing.is_empty():return false
 var s=Facility.TYPES[placing].size;var w:float=s[2] if rotation_index%2 else s[0];var d:float=s[0] if rotation_index%2 else s[2]
 if absf(p.x)+w/2>5.8 or absf(p.z)+d/2>4.8:return false
 for o in model.objects:
  var q=Facility.TYPES[o.type].size;var ow:float=q[2] if int(o.rot)%2 else q[0];var od:float=q[0] if int(o.rot)%2 else q[2]
  if absf(p.x-o.x)<(w+ow)/2+.06 and absf(p.z-o.z)<(d+od)/2+.06:return false
 return model.cable_clear_for({"type":placing,"x":p.x,"z":p.z,"rot":rotation_index})
func place():
 if not has_point or not valid_pos(target_point):feedback="Placement blocked by equipment or cable";feedback_time=2.5;return
 var cost=Facility.TYPES[placing].cost
 if model.cash<cost:return
 model.add(model.next_id,placing,target_point.x,target_point.z,rotation_index);model.next_id+=1;model.cash-=cost;cancel_task();model.persist();rebuild()
func socket_at(pos: Vector2) -> Dictionary:
 var direct=ray(pos,2);var body=ray(pos,1)
 if not direct.is_empty():
  var s=socket_data(direct)
  if not s.is_empty() and (plan or camera.global_position.distance_to(direct.position)<3.6):
   if body.is_empty() or camera.global_position.distance_to(body.position)+.12>=camera.global_position.distance_to(direct.position):return s
 var best={};var score=22.0
 for o in model.objects:
  for out in [false,true]:
   for k in Facility.TYPES[o.type].get("out" if out else "in",[]):
    if not held.is_empty() and (k!=held.k or out==held.out or o.id==held.id):continue
    for i in range(model.slots(o,k,out)):
     var q=model.port_world(o,k,out,i)-model.normal(o,out)*.10
     if camera.is_position_behind(q) or (not plan and camera.global_position.distance_to(q)>3.6):continue
     var px=camera.unproject_position(q);var d=px.distance_to(pos)
     if d>=score:continue
     if not plan and (camera.global_position-q).normalized().dot(model.normal(o,out))<.10:continue
     var obstruction=ray(px,1)
     if not obstruction.is_empty() and camera.global_position.distance_to(obstruction.position)+.16<camera.global_position.distance_to(q):continue
     score=d;best={"id":int(o.id),"k":k,"out":out,"slot":i}
 return best
func interact_at(pos: Vector2):
 if menu_open:return
 if not placing.is_empty():
  var f=floor_at(pos)
  if not f.is_empty():target_point=f.p;has_point=true;route_key=""
  return
 var s=socket_at(pos)
 if not s.is_empty():
  if held.is_empty():grab(s)
  else:finish(s)
  return
 if not held.is_empty():
  var f=floor_at(pos)
  if not f.is_empty() and bends.size()<48:
   var point:Vector3=f.p;point.y=Route.height(held.k,cable_layer)
   if not Route.usable(point,Route.boxes_for(model.objects,Facility.TYPES),Route.EDGE):feedback="Bend blocked by equipment";feedback_time=2.5;return
   var proposed=bends+[[point.x,point.z]]
   var origin=model.object(held.id)
   var trial=Route.make(model.port_world(origin,held.k,held.out,held.slot),model.normal(origin,held.out),point,Vector3.ZERO,held.k,proposed,cable_layer,Route.boxes_for(model.objects,Facility.TYPES),Route.occupied_runs(model.links,cable_layer,editing_link),manual_route)
   if trial.is_empty():feedback="No clear route to bend";feedback_time=2.5;return
   if bends.is_empty() or bends.back()!=proposed.back():bends=proposed;route_key=""
  return
 var selected=cable_at(pos)
 if not selected.is_empty():show_link(selected);return
 var body=ray(pos,1)
 if not body.is_empty() and body.collider.has_meta("equipment") and (plan or camera.global_position.distance_to(body.position)<3.6):show_device(int(body.collider.get_meta("equipment")))
func interact():
 if not placing.is_empty():place()
 else:interact_at(get_viewport().get_visible_rect().size*.5)
func _unhandled_input(event):
 if menu_open:return
 if event is InputEventScreenTouch:
  if event.pressed:
   var size=get_viewport().get_visible_rect().size
   if not plan and event.position.x<size.x*.29 and event.position.y>size.y*.48 and joy_touch==-1:
    joy_touch=event.index;joy_origin=event.position;joy=Vector2.ZERO
   elif look_touch==-1:
    look_touch=event.index;touch_start=event.position;drag=false
  else:
   if event.index==joy_touch:joy_touch=-1;joy=Vector2.ZERO
   elif event.index==look_touch:
    if not drag:interact_at(event.position)
    look_touch=-1
 if event is InputEventScreenDrag:
  if event.index==joy_touch:
   var raw=(event.position-joy_origin).limit_length(66)/66
   joy=Vector2.ZERO if raw.length()<.10 else raw.normalized()*((raw.length()-.10)/.90)
  elif event.index==look_touch:
   if event.position.distance_to(touch_start)>7:drag=true
   if drag:look_delta(event.relative)
 if event is InputEventMouseButton and not OS.has_feature("mobile"):
  if event.button_index==MOUSE_BUTTON_LEFT and event.pressed:interact_at(event.position)
 if event is InputEventMouseMotion and Input.is_mouse_button_pressed(MOUSE_BUTTON_RIGHT):look_delta(event.relative)
 if event is InputEventKey and event.pressed:
  if event.keycode==KEY_E:interact()
  if event.keycode==KEY_ESCAPE:cancel_task()
func look_delta(delta: Vector2):
 if plan:
  plan_center.x=clampf(plan_center.x-delta.x*.012,-4,4);plan_center.z=clampf(plan_center.z-delta.y*.012,-4,4);camera.global_position=plan_center+Vector3(0,11.2,0)
 else:
  yaw-=delta.x*.004;pitch=clampf(pitch-delta.y*.004,-1.35,1.1);player.rotation.y=yaw;camera.rotation.x=pitch
func _physics_process(dt):
 if smoke or visual or menu_open or plan:return
 smooth_joy=smooth_joy.lerp(joy,1.0-exp(-dt*18.0))
 var movement=smooth_joy
 movement.x+=float(Input.is_physical_key_pressed(KEY_D))-float(Input.is_physical_key_pressed(KEY_A))
 movement.y+=float(Input.is_physical_key_pressed(KEY_S))-float(Input.is_physical_key_pressed(KEY_W))
 var v=Vector3(movement.x,0,movement.y).limit_length(1).rotated(Vector3.UP,yaw)*2.6
 player.velocity=player.velocity.lerp(v,1.0-exp(-dt*16.0));player.move_and_slide()
func _process(dt):
 if smoke or not is_instance_valid(hud):return
 stick.set_meta("value",joy);stick.queue_redraw()
 sim_time+=dt
 clock+=dt;last_preview+=dt;feedback_time=maxf(0,feedback_time-dt)
 rotate_btn.visible=not placing.is_empty();undo_btn.visible=not held.is_empty();layer_btn.visible=not held.is_empty();manual_btn.visible=not held.is_empty()
 cable_panel.visible=not held.is_empty()
 if sim_time>=.25 or sim_cache.is_empty():sim_cache=model.tick();sim_time=0.0
 var s=sim_cache
 if not menu_open and not visual:model.cash+=dt*s.net
 if clock>=3:
  clock=0
  if not visual:model.persist()
 if s.status!=previous_status:rebuild()
 hud.text="$%s"%str(int(model.cash))
 status.text="%d/%d ONLINE   •   $%.1f/s"%[s.online,s.total,s.net]
 action_btn.text="" if held.is_empty() else "Lay"
 if last_preview<.12:return
 last_preview=0
 var center=get_viewport().get_visible_rect().size*.5
 var sock=socket_at(center) if placing.is_empty() and not menu_open else {}
 var body=ray(center,1) if placing.is_empty() and not menu_open else {}
 aim_card.hide();reticle.modulate=Color.WHITE
 if not sock.is_empty():
  aim_name.text=style.resource_name(sock.k)+"  "+str(sock.slot+1)
  aim_detail.text="Connected" if is_occupied(sock) else ("Output" if sock.out else "Input")+" • "+("Tap to connect" if usable(sock) else "Tap to pick up")
  aim_card.show();reticle.modulate=Art.PORT_COLORS[sock.k]
 elif held.is_empty() and not cable_at(center).is_empty():
  var l=cable_at(center);aim_name.text=style.resource_name(l.k)+" cable";aim_detail.text="%.2f m • Edit / disconnect"%Route.length(Route.decode(l.route));aim_card.show();reticle.modulate=Art.PORT_COLORS[l.k]
 elif held.is_empty() and not body.is_empty() and body.collider.has_meta("equipment") and (plan or camera.global_position.distance_to(body.position)<3.6):
  var o=model.object(int(body.collider.get_meta("equipment")));aim_name.text=Facility.TYPES[o.type].name;aim_detail.text="Inspect equipment";aim_card.show()
 action_btn.visible=not placing.is_empty() or not held.is_empty() or aim_card.visible
 action_btn.icon=style.icon("check" if not placing.is_empty() or usable(sock) else "plug" if not sock.is_empty() or not held.is_empty() else "hand")
 action_btn.disabled=not placing.is_empty() and (not has_point or not valid_pos(target_point))
 if not held.is_empty():action_btn.text="Plug" if usable(sock) else "Lay";action_btn.expand_icon=false
 else:action_btn.expand_icon=true
 var key=str([held,bends,cable_layer,manual_route,editing_link,placing,rotation_index,target_point,has_point,sock,floor_at(center) if not held.is_empty() else {},feedback if feedback_time>0 else ""])
 if key==route_key and feedback_time<=0:return
 route_key=key
 for n in preview.get_children():preview.remove_child(n);n.queue_free()
 if not held.is_empty():
  var o=model.object(held.id)
  var start=model.port_world(o,held.k,held.out,held.slot)
  var hit=floor_at(center)
  var end=start;var normal=Vector3.ZERO
  var points=PackedVector3Array();var price=0.0;var error=""
  if usable(sock):
   var quote=quote_wire(sock);points=quote.route;price=quote.cost;error=quote.error
  else:
   if not hit.is_empty():end=hit.p+Vector3(0,Route.height(held.k,cable_layer),0)
   elif not bends.is_empty():end=Vector3(bends.back()[0],Route.height(held.k,cable_layer),bends.back()[1])
   points=Route.make(start,model.normal(o,held.out),end,normal,held.k,bends,cable_layer,Route.boxes_for(model.objects,Facility.TYPES),Route.occupied_runs(model.links,cable_layer,editing_link),manual_route)
   var old=model.link_by_id(editing_link)
   var previous=Route.length(Route.decode(old.route)) if not old.is_empty() else 0.0
   price=ceilf(maxf(0,Route.length(points)-previous)*Facility.PRICE[held.k])
  var distance=Route.length(points)
  if not points.is_empty():art.tube(preview,points,held.k,true)
  for bend in bends:
   art.cylinder(preview,Vector3(bend[0],Route.height(held.k,cable_layer)+.012,bend[1]),.045,.018,art.mat(Art.PORT_COLORS[held.k],.05,.45,.9))
  cable_caption.text="%s  /  %s %02d   ·   %.2f / %.0f m"%[("EDIT" if editing_link>=0 else style.resource_name(held.k).to_upper()),Facility.TYPES[o.type].name,int(o.id),distance,Route.limit(held.k)]
  cable_meter.max_value=Route.limit(held.k);cable_meter.value=distance;cable_meter.modulate=Art.PORT_COLORS[held.k]
  task.text=(error if not error.is_empty() else "Route blocked" if points.is_empty() else "Tap to plug  •  $%d"%price if usable(sock) else "%d bends  •  $%d"%[bends.size(),price])
  if feedback_time>0:task.text=feedback
 elif not placing.is_empty():
  task.text="Tap floor • "+Facility.TYPES[placing].name+" • $"+str(Facility.TYPES[placing].cost)
  if has_point:
   var f=Facility.TYPES[placing].size;var mesh=art.box(preview,target_point+Vector3(0,.014,0),Vector3(f[0],.028,f[2]),art.mat(Color("#38db86") if valid_pos(target_point) else Color("#e15c46"),0,.6,.25));mesh.rotation.y=-rotation_index*PI/2
   art.device(preview,{"id":0,"type":placing,"x":target_point.x,"z":target_point.z,"rot":rotation_index},model,false,false)
 else:task.text=feedback if feedback_time>0 else ""

func capture_frame(name: String) -> bool:
 for i in range(24):await get_tree().process_frame
 await RenderingServer.frame_post_draw
 var image=get_viewport().get_texture().get_image()
 if image==null or image.is_empty():
  push_error("VISUAL FRAME EMPTY "+name);return false
 # Always preserve the actual failing screenshot for diagnosis.
 if image.save_png(screen_dir.path_join(name+".png"))!=OK:
  push_error("VISUAL SAVE FAILED "+name);return false
 var colors={};var dark=0;var bright=0;var samples=0
 for x in range(0,image.get_width(),6):
  for y in range(0,image.get_height(),6):
   var c=image.get_pixel(x,y);colors[c.to_html(false)]=true;samples+=1
   var luma=c.r*.2126+c.g*.7152+c.b*.0722
   if luma<.25:dark+=1
   if luma>.50:bright+=1
 print("VISUAL FRAME METRICS ",name," ",image.get_size()," colors=",colors.size()," dark=",dark," bright=",bright," samples=",samples)
 # A sparse 48px sample grid misses fine text and icons on intentionally flat menus.
 # Check dense sampling, real foreground contrast, and the actual menu tree.
 if colors.size()<20 or dark<samples*.005 or bright<samples*.005:
  push_error("VISUAL FRAME INSUFFICIENT CONTENT "+name);return false
 if name in ["04-catalog","05-ports"]:
  if not menu.visible or not menu_back.visible or menu_col.get_child_count()<3:
   push_error("VISUAL MENU CONTENT MISSING "+name);return false
 print("VISUAL FRAME PASS ",name," ",image.get_size()," ",colors.size()," sample colors")
 return true
func capture_visuals():
 if screen_dir.is_empty():get_tree().quit(21);return
 DirAccess.make_dir_recursive_absolute(screen_dir)
 var passed=await capture_frame("01-facility")
 player.position=Vector3(-.45,0,.15);yaw=.4;pitch=-.23;player.rotation.y=yaw;camera.rotation.x=pitch
 passed=(await capture_frame("02-equipment")) and passed
 toggle_plan()
 passed=(await capture_frame("03-plan")) and passed
 show_catalog()
 passed=(await capture_frame("04-catalog")) and passed
 close_menu();show_device(5)
 passed=(await capture_frame("05-ports")) and passed
 close_menu();begin_wire({"id":5,"k":"power","out":true,"slot":6});bends=[[-.8,1.0],[.5,1.0]]
 passed=(await capture_frame("06-wiring")) and passed
 if not passed:get_tree().quit(19);return
 print("RACKROOM VISUAL CAPTURE PASS");get_tree().quit()
