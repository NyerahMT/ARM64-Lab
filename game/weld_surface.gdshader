shader_type spatial;
render_mode cull_disabled;
uniform sampler2D field : filter_linear, repeat_disable;
uniform vec2 grid_size = vec2(201.0,35.0);
uniform vec2 physical_size = vec2(0.17,0.0289);
uniform bool thermal_view=false;
varying vec2 field_uv;
float height_m(vec2 uv){
 return (texture(field,clamp(uv,vec2(0.0),vec2(1.0))).r*5.0-1.0)*0.001;
}
void vertex(){
 field_uv=UV;
 vec2 d=1.0/grid_size;
 VERTEX.y+=height_m(UV);
 float dx=(height_m(UV+vec2(d.x,0.0))-height_m(UV-vec2(d.x,0.0)))/(2.0*physical_size.x*d.x);
 float dz=(height_m(UV+vec2(0.0,d.y))-height_m(UV-vec2(0.0,d.y)))/(2.0*physical_size.y*d.y);
 NORMAL=normalize(vec3(-dx,1.0,-dz));
}
void fragment(){
 vec4 state=texture(field,field_uv);
 float t=state.g*2500.0+293.0;
 float peak=state.a*2500.0+293.0;
 float liquid=state.b;
 float h=state.r*5.0-1.0;
 float tint=smoothstep(560.0,1050.0,peak)*(1.0-liquid);
 float grain=sin(field_uv.y*1100.0+sin(field_uv.x*109.0)*0.25)*0.018;
 vec3 steel=vec3(0.40+grain,0.43+grain,0.45+grain);
 vec3 oxide=mix(vec3(.38,.27,.12),vec3(.18,.24,.33),smoothstep(660.0,900.0,peak));
 float bead=smoothstep(.02,.12,abs(h));
 ALBEDO=mix(mix(steel,oxide,tint*.70),vec3(.50,.53,.55),bead*.55);
 ALBEDO=mix(ALBEDO,vec3(.58,.60,.61),liquid);
 METALLIC=mix(.72,.95,liquid);
 ROUGHNESS=mix(.42,.12,max(liquid,bead*.45));
 float hot=smoothstep(900.0,1900.0,t);
 vec3 incandescent=mix(vec3(.8,.08,.009),vec3(1.0,.60,.18),smoothstep(1300.0,2050.0,t));
 EMISSION=incandescent*hot*hot*1.8;
 if(thermal_view){
  ALBEDO=mix(vec3(.015,.04,.13),mix(vec3(.98,.16,.02),vec3(1.0,1.0,.65),smoothstep(1450.0,2100.0,t)),smoothstep(293.0,1500.0,t));
  EMISSION=ALBEDO*.65;
  METALLIC=0.0;ROUGHNESS=.85;
 }
}
