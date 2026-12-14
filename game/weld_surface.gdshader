shader_type spatial;
render_mode cull_disabled;
uniform sampler2D field : filter_linear, repeat_disable;
uniform sampler2D surface_height : filter_linear, repeat_disable;
uniform vec2 fine_grid_size=vec2(801.0,137.0);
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
// Exact finite tapered-cylinder side intersection in world coordinates.
// Return nearest hit distance; the surface normal determines the reflected ray.
float segment_hit(vec3 o,vec3 d,vec3 a,vec3 b,float ra,float rb){
 vec3 axis=b-a;
 float len=max(length(axis),.00001);
 vec3 e=axis/len;
 vec3 m=o-a;
 float dz=dot(d,e);
 float mz=dot(m,e);
 vec3 dp=d-dz*e;
 vec3 mp=m-mz*e;
 float k=(rb-ra)/len;
 float r=ra+k*mz;
 float qa=dot(dp,dp)-k*k*dz*dz;
 float qb=dot(mp,dp)-r*k*dz;
 float qc=dot(mp,mp)-r*r;
 float disc=qb*qb-qa*qc;
 float best=1000.0;
 if(disc>=0.0 && abs(qa)>.000001){
  float root=sqrt(disc);
  float t0=(-qb-root)/qa;
  float t1=(-qb+root)/qa;
  float z0=mz+t0*dz;
  float z1=mz+t1*dz;
  if(t0>.00005 && z0>=0.0 && z0<=len){best=t0;}
  if(t1>.00005 && z1>=0.0 && z1<=len){best=min(best,t1);}
 }
 if(abs(dz)>.00001){
  float ca=-mz/dz;
  float cb=(len-mz)/dz;
  if(ca>.00005 && length(mp+ca*dp)<=ra){best=min(best,ca);}
  if(cb>.00005 && length(mp+cb*dp)<=rb){best=min(best,cb);}
 }
 return best;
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
 float grain=sin(plate_pos.y*81000.0+sin(plate_pos.x*1300.0)*.65)*.008;
 float brushed=sin(plate_pos.y*12000.0+sin(plate_pos.x*470.0)*.4)*.012;
 vec2 material_uv=plate_pos/.13;
 vec3 source=texture(steel_color,material_uv).rgb;
 vec3 steel=mix(vec3(.25,.27,.29),source,.68)+vec3(grain+brushed)*(1.0-liquid)*(1.0-bead*.8);
 vec3 straw=vec3(.38,.26,.105);
 vec3 violet=vec3(.19,.12,.24);
 vec3 blue=vec3(.11,.18,.29);
 vec3 oxide=mix(mix(straw,violet,smoothstep(650.0,835.0,peak)),blue,smoothstep(850.0,1080.0,peak));
 vec3 frozen=vec3(.43,.45,.47);
 vec3 wet=vec3(.66,.68,.70);
 ALBEDO=mix(mix(steel,oxide,tint*.58),frozen,bead*.86);
 ALBEDO=mix(ALBEDO,wet,melt);
 ALBEDO*=1.0-.025*front;
 METALLIC=mix(.85,1.0,melt);
 float solid_rough=mix(clamp(texture(steel_roughness,material_uv).r,.34,.68),.34,bead);
 ROUGHNESS=mix(solid_rough,.075,melt)+front*.025;
 // Apply authored normal only to the solid plate; never bake ripple shapes.
 vec3 detail=texture(steel_normal,material_uv).rgb*2.0-1.0;
 vec3 tangent=normalize((VIEW_MATRIX*vec4(1.0,0.0,0.0,0.0)).xyz);
 vec3 bitangent=normalize((VIEW_MATRIX*vec4(0.0,0.0,1.0,0.0)).xyz);
 if(!thermal_view){NORMAL=normalize(NORMAL+(tangent*detail.x+bitangent*detail.y)*.18*(1.0-melt)*(1.0-bead));}
 // Restrained thermal radiance; no opaque brown/orange liquid paint.
 float hot=smoothstep(1300.0,2600.0,t);
 EMISSION=mix(vec3(.45,.08,.02),vec3(1.0,.68,.43),hot)*hot*hot*.10;
 if(melt>.01 && !thermal_view){
  vec3 o=(INV_VIEW_MATRIX*vec4(VERTEX,1.0)).xyz;
  vec3 ray=normalize((INV_VIEW_MATRIX*vec4(reflect(-normalize(VIEW),normalize(NORMAL)),0.0)).xyz);
  float w=1000.0;
  if(wire_visible){w=segment_hit(o,ray,wire_a,wire_b,.0006,.0006);}
  vec3 shoulder=mix(electrode_a,electrode_b,.34);
  float e=min(segment_hit(o,ray,electrode_a,shoulder,.00009,.0012),segment_hit(o,ray,shoulder,electrode_b,.0012,.0012));
  float a=1000.0;
  if(arc_active){a=segment_hit(o,ray,arc_a,arc_b,.0015,.00018);}
  float fresnel=.63+.37*pow(1.0-clamp(dot(normalize(NORMAL),normalize(VIEW)),0.0,1.0),5.0);
  // Scene HDRI supplies the general reflection. Local geometry replaces its
  // contribution along intersecting reflected rays; arc remains emissive.
  float hit=min(w,e);
  if(hit<100.0){
   float amount=melt*fresnel*.80;
   ALBEDO*=1.0-amount;
   vec3 object_color=w<e?vec3(.54,.57,.60):vec3(.13,.15,.18);
   EMISSION+=object_color*amount;
  }
  if(a<100.0 && a<hit){EMISSION+=vec3(.67,.79,1.0)*melt*fresnel*1.6;}
 }
 if(thermal_view){
  ALBEDO=mix(vec3(.015,.04,.13),mix(vec3(.98,.16,.02),vec3(1.0,1.0,.65),smoothstep(1450.0,2100.0,t)),smoothstep(293.0,1500.0,t));
  EMISSION=ALBEDO*.65;METALLIC=0.0;ROUGHNESS=.85;
 }
}
