extends RefCounted
var textures={}
func panel(color: Color,r: int=10) -> StyleBoxFlat:
 var s=StyleBoxFlat.new();s.bg_color=color;s.set_corner_radius_all(r);s.content_margin_left=14;s.content_margin_right=14;s.content_margin_top=9;s.content_margin_bottom=9
 return s
func make_theme() -> Theme:
 var t=Theme.new();t.default_font_size=17
 for state in ["normal","hover","pressed","disabled"]:
  var c=Color("#233441") if state=="normal" else Color("#345762") if state=="hover" else Color("#3d757d") if state=="pressed" else Color("#1b2832")
  var s=panel(c,10);s.set_border_width_all(1);s.border_color=Color("#37515c");t.set_stylebox(state,"Button",s)
 t.set_color("font_color","Button",Color("#e4f0f3"));t.set_color("font_disabled_color","Button",Color("#8fbcc2"));return t
func tex(id: String,svg: String) -> Texture2D:
 if textures.has(id):return textures[id]
 var im=Image.new()
 if im.load_svg_from_string(svg)!=OK:return null
 var tx=ImageTexture.create_from_image(im);textures[id]=tx;return tx
func icon(id: String) -> Texture2D:
 var paths={"build":"<path d='M5 11 16 5l11 6-11 6z M5 11v12l11 6 11-6V11 M16 17v12'/>","view":"<rect x='5' y='5' width='22' height='22' rx='4'/><path d='M16 5v22M5 16h22'/>","menu":"<path d='M6 9h20M6 16h20M6 23h20'/>","hand":"<path d='M11 17V8q0-3 3-3t3 3v7-3q3-3 5 0v4q5-2 5 2v5q0 6-6 6h-5q-4 0-7-5l-4-6q-1-4 3-3z'/>","plug":"<path d='M11 5v8M21 5v8M8 13h16v4q0 7-8 7v5M8 17q0 7 8 7'/>","rotate":"<path d='M6 13a11 11 0 1 1 2 13M6 5v8h8'/>","undo":"<path d='m12 6-7 7 7 7M5 13h14q9 0 9 12'/>","layers":"<path d='m4 11 12-6 12 6-12 6zM4 17l12 6 12-6M4 23l12 6 12-6'/>","close":"<path d='m8 8 16 16M24 8 8 24'/>","check":"<path d='m6 16 7 7L27 9'/>"}
 return tex(id,"<svg xmlns='http://www.w3.org/2000/svg' width='32' height='32' viewBox='0 0 32 32'><g fill='none' stroke='#e1eff0' stroke-width='2.2' stroke-linecap='round' stroke-linejoin='round'>"+paths.get(id,paths.hand)+"</g></svg>")
func icon_button(id: String,label: String,cb: Callable,s: Vector2) -> Button:
 var b=Button.new();b.icon=icon(id);b.text=label;b.expand_icon=label.is_empty();b.custom_minimum_size=s;b.focus_mode=Control.FOCUS_NONE;b.pressed.connect(cb);return b
func resource_name(k: String) -> String:
 return {"power":"Low voltage","hv":"High voltage","mv":"Medium voltage","data":"Network","supply":"Coolant supply","return":"Coolant return","drain":"Drain","water":"Raw water","soft":"Treated water"}.get(k,k.capitalize())
func equipment_picture(k: String,cat: String) -> Texture2D:
 var shape=""
 if cat=="Compute":
  shape="<path d='M86 9 127 3 153 15v65l-26 10-41-7z' fill='#81949e'/><path d='M86 9h41v81l-41-7z' fill='#c9d6d9'/><rect x='91' y='14' width='31' height='63' rx='2' fill='#172a35'/>"
  for i in range(8):shape+="<rect x='94' y='%d' width='25' height='5' rx='1' fill='#536b77'/><circle cx='97' cy='%d' r='1.3' fill='#64e3a8'/>"%[17+i*7,19+i*7]
 elif k in ["buffer","filter","treatment"]:
  shape="<ellipse cx='119' cy='18' rx='24' ry='9' fill='#c6d4d9'/><path d='M95 18v52q24 18 48 0V18' fill='#769ba9'/><ellipse cx='119' cy='70' rx='24' ry='8' fill='#567d8b'/><rect x='93' y='32' width='52' height='5' rx='2' fill='#b9c7cc'/><rect x='93' y='60' width='52' height='5' rx='2' fill='#b9c7cc'/>"
 elif k in ["chiller","cooling_tower","cdu"]:
  shape="<path d='M63 22 146 12l28 17v48l-28 12-83-10z' fill='#8799a2'/><path d='M63 22 146 30v59L63 79z' fill='#c4d1d4'/><rect x='70' y='33' width='69' height='31' rx='3' fill='#20343f'/><ellipse cx='107' cy='21' rx='17' ry='6' fill='#283d48'/><ellipse cx='145' cy='20' rx='15' ry='5' fill='#283d48'/>"
 elif k in ["pdu","pdu3","switch","switch3","pump","returner","water_manifold","drain_collector","power_repeater","network_repeater"]:
  var color="#d0ac50" if cat=="Electrical" else "#65cecc" if cat=="Network" else "#7aa8d0"
  shape="<path d='m58 42 89-13 35 16v25l-35 17-89-18z' fill='#72848c'/><path d='m58 42 89 17 35-14-35-16z' fill='#cad7da'/><path d='m58 42 89 17v28L58 69z' fill='#e1e6e7'/>"
  for i in range(5):shape+="<ellipse cx='%d' cy='%d' rx='6' ry='7' fill='%s'/><ellipse cx='%d' cy='%d' rx='3' ry='4' fill='#1a2830'/>"%[70+i*15,58+i*3,color,70+i*15,58+i*3]
 elif cat=="Construction":
  shape="<path d='M73 13 151 3l16 11v66l-16 9-78-11z' fill='#7d929e'/><path d='M73 13l78 3v73L73 78z' fill='#c5d1d5'/><path d='M113 15v69' stroke='#81959c'/>"
 else:
  shape="<path d='M83 9 140 3l25 17v59l-25 10-57-9z' fill='#8397a0'/><path d='M83 9l57 10v70l-57-9z' fill='#c4d0d3'/><rect x='89' y='20' width='43' height='13' rx='2' fill='#243c48'/><path d='M90 44h40M90 51h40M90 58h40M90 65h40' stroke='#657d89' stroke-width='3'/>"
 return tex("equip:"+k,"<svg xmlns='http://www.w3.org/2000/svg' width='240' height='96' viewBox='0 0 240 96'><ellipse cx='120' cy='88' rx='61' ry='5' fill='#0d1720' opacity='.6'/>"+shape+"</svg>")
class Reticle extends Control:
 func _draw():
  var c=size*.5
  draw_arc(c,10,0,TAU,32,Color("#e1f0f4a8"),1.3,true);draw_circle(c,1.8,Color.WHITE)
class Stick extends Control:
 func _draw():
  var c=size*.5;var v:Vector2=get_meta("value",Vector2.ZERO)
  draw_circle(c,64,Color("#10233065"));draw_arc(c,64,0,TAU,48,Color("#d9eced65"),2,true)
  draw_arc(c,45,0,TAU,48,Color("#d9eced30"),1,true);draw_circle(c+v*36,23,Color("#bddee0a0"));draw_arc(c+v*36,23,0,TAU,32,Color("#e8f3f5"),1.5,true)
func reticle() -> Control:
 var c=Reticle.new();c.mouse_filter=Control.MOUSE_FILTER_IGNORE;return c
func joystick() -> Control:
 var c=Stick.new();c.mouse_filter=Control.MOUSE_FILTER_IGNORE;return c
