shader_type spatial;
render_mode cull_disabled;
uniform sampler2D field : filter_linear, repeat_disable;
uniform sampler2D surface_height : filter_linear, repeat_disable;
uniform sampler2D freeze_field : filter_linear, repeat_disable;
uniform sampler2D weld_grain : filter_linear_mipmap_anisotropic, repeat_enable;
uniform vec2 fine_grid_size=vec2(401.0,69.0);
uniform sampler2D thermal_lut : filter_linear, repeat_disable;
uniform vec2 grid_size = vec2(201.0,35.0);
uniform vec2 physical_size = vec2(0.17,0.0289);
uniform bool thermal_view=false;
uniform sampler2D steel_color : source_color, filter_linear_mipmap_anisotropic, repeat_enable;
uniform sampler2D steel_roughness : filter_linear_mipmap, repeat_enable;
uniform sampler2D steel_normal : hint_normal, filter_linear_mipmap, repeat_enable;
uniform vec3 wire_a;
uniform vec3 wire_b;
uniform vec3 electrode_a;
uniform vec3 electrode_b;
uniform vec3 arc_a;
uniform vec3 arc_b;
uniform bool wire_visible=true;
uniform float wire_radius_m=.0004445;
uniform bool arc_active=true;
varying vec2 field_uv;
varying vec2 plate_pos;
float height_m(vec2 uv){
 vec2 domain=(uv*grid_size-vec2(.5))/(grid_size-vec2(1.0));
 vec2 fine_uv=(clamp(domain,vec2(0.0),vec2(1.0))*(fine_grid_size-vec2(1.0))+vec2(.5))/fine_grid_size;
 return texture(surface_height,fine_uv).r*.001;
}
void vertex(){
 field_uv=UV;
 plate_pos=VERTEX.xz;
 vec2 d=(grid_size-vec2(1.0))/(grid_size*(fine_grid_size-vec2(1.0)));
 vec2 spacing=physical_size/(fine_grid_size-vec2(1.0));
 VERTEX.y+=height_m(UV);
 float dx=(height_m(UV+vec2(d.x,0.0))-height_m(UV-vec2(d.x,0.0)))/(2.0*spacing.x);
 float dz=(height_m(UV+vec2(0.0,d.y))-height_m(UV-vec2(0.0,d.y)))/(2.0*spacing.y);
 NORMAL=normalize(vec3(-dx,1.0,-dz));
}
// Closest point between a half-ray and a finite segment. Integrate a
// continuous angular footprint rather than drawing a binary white silhouette.
// Distances are world meters. The soft radius represents finite BRDF width.
float reflected_profile(vec3 o,vec3 d,vec3 a,vec3 b,float radius){
 vec3 v=b-a;
 vec3 w=o-a;
 float vv=max(dot(v,v),1e-12);
 float dv=dot(d,v);
 float dw=dot(d,w);
 float vw=dot(v,w);
 float denom=max(vv-dv*dv,1e-12);
 float u=clamp((vw-dv*dw)/denom,0.0,1.0);
 vec3 delta=a+v*u-o;
 float along=dot(delta,d);
 if(along<=0.0){return 0.0;}
 vec3 miss=delta-d*along;
 float width=radius+along*.08;
 return exp(-dot(miss,miss)/max(width*width,1e-12));
}
void fragment(){
 vec4 state=texture(field,clamp(field_uv,vec2(0.0),vec2(1.0)));
 float t=state.g*2500.0+293.0;
 float peak=state.a*2500.0+293.0;
 float liquid=state.b;
 float h=height_m(field_uv)*1000.0;
 float melted=smoothstep(1620.0,1730.0,peak);
 float bead=max(smoothstep(.025,.18,abs(h)),melted*.7);
 float melt=smoothstep(.07,.86,liquid);
 float front=4.0*liquid*(1.0-liquid)*melted;
 float tint=smoothstep(530.0,1030.0,peak)*(1.0-melted)*(1.0-melt);
 // Use mipmapped physical surface texture, not subpixel sine patterns.
 vec2 material_uv=plate_pos/.13;
 vec3 source=texture(steel_color,material_uv).rgb;
 vec3 steel=mix(vec3(.25,.27,.29),source,.68);
 vec3 straw=vec3(.38,.26,.105);
 vec3 violet=vec3(.19,.12,.24);
 vec3 blue=vec3(.11,.18,.29);
 vec3 oxide=mix(mix(straw,violet,smoothstep(650.0,835.0,peak)),blue,smoothstep(850.0,1080.0,peak));
 // Nominal dark neutral stainless conductor; surface finish is not measured.
 vec3 frozen=vec3(.36,.37,.38);
 // Nominal neutral conductor reflectance, pending measured n,k of liquid 304L.
 vec3 wet=vec3(.46,.47,.48);
 ALBEDO=mix(mix(steel,oxide,tint*.32),frozen,bead*.86);
 ALBEDO=mix(ALBEDO,wet,melt);
 ALBEDO*=1.0-.025*front;
 METALLIC=mix(.95,1.0,melt);
 // Cooling history controls a reduced-order solid microfacet finish.
 float frozen_finish=mix(.24,.43,state.r);
 float solid_rough=mix(clamp(texture(steel_roughness,material_uv).r,.34,.68),frozen_finish,bead);
 ROUGHNESS=mix(solid_rough,.11,melt)+front*.025;
 SPECULAR=.5;
 // The frozen material has its own optical relief; do not reuse the
 // brushed plate normal on the bead. Freeze-time contours determine the
 // local front direction. The microstructure is a nominal texture,
 // not a resolved metallurgical simulation or stamped weld geometry.
 vec3 detail=texture(steel_normal,material_uv).rgb*2.0-1.0;
 vec3 tangent=normalize((VIEW_MATRIX*vec4(1.0,0.0,0.0,0.0)).xyz);
 vec3 bitangent=normalize((VIEW_MATRIX*vec4(0.0,0.0,1.0,0.0)).xyz);
 if(!thermal_view){
  vec2 micro=detail.xy*.18*(1.0-bead);
  float frozen_mask=bead*(1.0-melt)*melted;
  if(frozen_mask>.015){
   vec2 step_uv=1.0/grid_size;
   vec2 fuv=clamp(field_uv,vec2(0.0),vec2(1.0));
   float fc=texture(freeze_field,fuv).r;
   float fx0=texture(freeze_field,fuv-vec2(step_uv.x,0.0)).r;
   float fx1=texture(freeze_field,fuv+vec2(step_uv.x,0.0)).r;
   float fz0=texture(freeze_field,fuv-vec2(0.0,step_uv.y)).r;
   float fz1=texture(freeze_field,fuv+vec2(0.0,step_uv.y)).r;
   if(fx0<=0.0){fx0=fc;} if(fx1<=0.0){fx1=fc;}
   if(fz0<=0.0){fz0=fc;} if(fz1<=0.0){fz1=fc;}
   vec2 grad=vec2(fx1-fx0,fz1-fz0);
   vec2 growth=length(grad)>.005?normalize(grad):vec2(1.0,0.0);
   vec2 across=vec2(-growth.y,growth.x);
   // Elongation along the heat-flow/solidification direction.
   vec2 grain_uv=vec2(dot(plate_pos,growth)/.0032,dot(plate_pos,across)/.0015);
   vec3 grain=texture(weld_grain,grain_uv).rgb;
   vec2 relief=(grain.rg*2.0-1.0);
   micro+=(growth*relief.x*.16+across*relief.y*.32)*frozen_mask;
   float variation=(grain.b-.5)*2.0;
   ROUGHNESS=clamp(ROUGHNESS+variation*.14*frozen_mask,.12,.65);
   ALBEDO*=1.0+variation*.085*frozen_mask;
  }
  NORMAL=normalize(NORMAL+(tangent*micro.x+bitangent*micro.y)*(1.0-melt));
 }
 // Restrained thermal radiance; no opaque brown/orange liquid paint.
 // Grey-body approximation: emissivity and scene exposure are not yet calibrated.
 EMISSION=texture(thermal_lut,vec2((clamp(state.g,0.0,1.0)*255.0+.5)/256.0,.5)).rgb*.30*.32;
 if(melt>.01 && !thermal_view){
  vec3 o=(INV_VIEW_MATRIX*vec4(VERTEX,1.0)).xyz;
  vec3 ray=normalize((INV_VIEW_MATRIX*vec4(reflect(-normalize(VIEW),normalize(NORMAL)),0.0)).xyz);
  // Rough specular lobes: finite projected wire and arc, continuous
  // coverage across the surface. No binary ray-hit emission boundaries.
  float w=wire_visible?reflected_profile(o,ray,wire_a,wire_b,wire_radius_m):0.0;
  float e=reflected_profile(o,ray,electrode_a,electrode_b,.0008);
  float a=arc_active?reflected_profile(o,ray,arc_a,arc_b,.0005):0.0;
  float fresnel=.56+.44*pow(1.0-clamp(dot(normalize(NORMAL),normalize(VIEW)),0.0,1.0),5.0);
  float occlusion=max(w,e);
  ALBEDO*=1.0-.24*occlusion*melt*fresnel;
  EMISSION+=vec3(.65,.78,1.0)*a*melt*fresnel*.18*(1.0-occlusion*.7);
 }
 if(thermal_view){
  ALBEDO=mix(vec3(.015,.04,.13),mix(vec3(.98,.16,.02),vec3(1.0,1.0,.65),smoothstep(1450.0,2100.0,t)),smoothstep(293.0,1500.0,t));
  EMISSION=ALBEDO*.65;METALLIC=0.0;ROUGHNESS=.85;
 }
}
