shader_type spatial;
render_mode cull_disabled;
uniform sampler2D field : filter_linear, repeat_disable;
uniform vec2 grid_size = vec2(201.0,35.0);
uniform vec2 physical_size = vec2(0.17,0.0289);
uniform bool thermal_view=false;
uniform sampler2D steel_color : source_color, filter_linear_mipmap_anisotropic, repeat_enable;
uniform sampler2D steel_roughness : filter_linear_mipmap, repeat_enable;
uniform sampler2D steel_normal : hint_normal, filter_linear_mipmap, repeat_enable;
uniform sampler2D local_reflection : filter_linear, repeat_disable;
uniform bool local_reflection_enabled=false;
uniform vec3 wire_a;
uniform vec3 wire_b;
uniform vec3 electrode_a;
uniform vec3 electrode_b;
uniform vec3 arc_a;
uniform vec3 arc_b;
uniform bool wire_visible=true;
uniform bool arc_active=true;
varying vec2 field_uv;
varying vec2 plate_pos;
float height_m(vec2 uv){
 return (texture(field,clamp(uv,vec2(0.0),vec2(1.0))).r*5.0-1.0)*0.001;
}
void vertex(){
 field_uv=UV;
 plate_pos=VERTEX.xz;
 vec2 d=1.0/grid_size;
 vec2 spacing=physical_size/(grid_size-vec2(1.0));
 VERTEX.y+=height_m(UV);
 float dx=(height_m(UV+vec2(d.x,0.0))-height_m(UV-vec2(d.x,0.0)))/(2.0*spacing.x);
 float dz=(height_m(UV+vec2(0.0,d.y))-height_m(UV-vec2(0.0,d.y)))/(2.0*spacing.y);
 NORMAL=normalize(vec3(-dx,1.0,-dz));
}
// Analytic local cylindrical reflection approximation. Test the reflected
// viewing ray against the actual world-space torch/wire segments.
float segment_glint(vec3 o,vec3 d,vec3 a,vec3 b,float radius){
 vec3 ab=b-a;
 float len=max(length(ab),0.00001);
 vec3 e=ab/len;
 vec3 w=o-a;
 float de=dot(d,e);
 float dw=dot(d,w);
 float ew=dot(e,w);
 float t=(de*ew-dw)/max(1.0-de*de,0.0001);
 float s=clamp(ew+de*t,0.0,len);
 vec3 point=a+e*s;
 t=dot(point-o,d);
 float miss=length(o+d*max(t,0.0)-point);
 return (1.0-smoothstep(radius*.65,radius*1.5,miss))*step(0.0001,t);
}
void fragment(){
 vec4 state=texture(field,clamp(field_uv,vec2(0.0),vec2(1.0)));
 float t=state.g*2500.0+293.0;
 float peak=state.a*2500.0+293.0;
 float liquid=state.b;
 float h=state.r*5.0-1.0;
 float melted=smoothstep(1620.0,1730.0,peak);
 float bead=max(smoothstep(.025,.18,abs(h)),melted*.7);
 float melt=smoothstep(.07,.86,liquid);
 float front=4.0*liquid*(1.0-liquid)*melted;
 float tint=smoothstep(530.0,1030.0,peak)*(1.0-melt)*(1.0-melted*.82);
 float grain=sin(plate_pos.y*81000.0+sin(plate_pos.x*1300.0)*.65)*.008;
 float brushed=sin(plate_pos.y*12000.0+sin(plate_pos.x*470.0)*.4)*.012;
 vec2 material_uv=plate_pos/.13;
 vec3 source=texture(steel_color,material_uv).rgb;
 vec3 steel=mix(vec3(.25,.27,.29),source,.68)+vec3(grain+brushed)*(1.0-liquid)*(1.0-bead*.8);
 vec3 straw=vec3(.38,.26,.105);
 vec3 violet=vec3(.19,.12,.24);
 vec3 blue=vec3(.11,.18,.29);
 vec3 oxide=mix(mix(straw,violet,smoothstep(650.0,835.0,peak)),blue,smoothstep(850.0,1080.0,peak));
 vec3 frozen=vec3(.37,.39,.405);
 vec3 wet=vec3(.55,.57,.59);
 ALBEDO=mix(mix(steel,oxide,tint*.58),frozen,bead*.86);
 ALBEDO=mix(ALBEDO,wet,melt);
 ALBEDO*=1.0-.09*front;
 METALLIC=mix(.85,1.0,melt);
 float solid_rough=mix(clamp(texture(steel_roughness,material_uv).r,.34,.68),.28,bead);
 ROUGHNESS=mix(solid_rough,.055,melt)+front*.085;
 // Apply authored normal only to the solid plate; never bake ripple shapes.
 vec3 detail=texture(steel_normal,material_uv).rgb*2.0-1.0;
 vec3 tangent=normalize((VIEW_MATRIX*vec4(1.0,0.0,0.0,0.0)).xyz);
 vec3 bitangent=normalize((VIEW_MATRIX*vec4(0.0,0.0,1.0,0.0)).xyz);
 if(!thermal_view){NORMAL=normalize(NORMAL+(tangent*detail.x+bitangent*detail.y)*.18*(1.0-melt)*(1.0-bead));}
 // Keep incandescence restrained, let reflection define the liquid.
 float hot=smoothstep(950.0,2300.0,t);
 vec3 inc=mix(vec3(.46,.025,.002),vec3(.83,.38,.10),smoothstep(1400.0,2200.0,t));
 EMISSION=inc*hot*hot*.20+vec3(.27,.08,.014)*front*smoothstep(1400.0,1720.0,t)*.18;
 if(melt>.01 && !thermal_view){
  vec3 o=(INV_VIEW_MATRIX*vec4(VERTEX,1.0)).xyz;
  vec3 ray=normalize((INV_VIEW_MATRIX*vec4(reflect(-normalize(VIEW),normalize(NORMAL)),0.0)).xyz);
  float w=0.0;
  if(wire_visible){w=segment_glint(o,ray,wire_a,wire_b,.00065);}
  float e=segment_glint(o,ray,electrode_a,electrode_b,.00115);
  float a=0.0;
  if(arc_active){a=segment_glint(o,ray,arc_a,arc_b,.0011);}
  float fresnel=.30+.70*pow(1.0-clamp(dot(normalize(NORMAL),normalize(VIEW)),0.0,1.0),3.0);
  EMISSION+=melt*fresnel*(w*vec3(.76,.79,.80)*.80+e*vec3(.36,.40,.44)*.47+a*vec3(.74,.82,1.0)*.66);
  if(local_reflection_enabled){
   vec3 plane_normal_view=normalize((VIEW_MATRIX*vec4(0.0,1.0,0.0,0.0)).xyz);
   vec2 shift=clamp((NORMAL-plane_normal_view).xy*.13,vec2(-.10),vec2(.10));
   vec2 uv=clamp(vec2(1.0-SCREEN_UV.x,SCREEN_UV.y)+shift,vec2(.002),vec2(.998));
   vec4 reflected=texture(local_reflection,uv);
   EMISSION+=reflected.rgb*reflected.a*melt*fresnel*.90;
  }
 }
 if(thermal_view){
  ALBEDO=mix(vec3(.015,.04,.13),mix(vec3(.98,.16,.02),vec3(1.0,1.0,.65),smoothstep(1450.0,2100.0,t)),smoothstep(293.0,1500.0,t));
  EMISSION=ALBEDO*.65;METALLIC=0.0;ROUGHNESS=.85;
 }
}
