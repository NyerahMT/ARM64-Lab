shader_type spatial;
render_mode cull_disabled;
uniform sampler2D field : filter_linear, repeat_disable;
uniform sampler2D field_previous : filter_linear, repeat_disable;
uniform float snapshot_mix : hint_range(0.0,1.0)=1.0;
uniform sampler2D surface_height : filter_linear, repeat_disable;
uniform vec2 fine_grid_size=vec2(401.0,69.0);
uniform sampler2D thermal_lut : filter_linear, repeat_disable;
uniform vec2 grid_size = vec2(201.0,35.0);
uniform vec2 physical_size = vec2(0.17,0.0289);
uniform bool thermal_view=false;
uniform bool phase_view=false;
uniform bool eco_mode=false;
uniform bool pipe_mode=false;
uniform float pipe_radius=.0254;
uniform float pipe_travel=0.0;
uniform float pipe_cells=200.0;
uniform float groove_depth_mm=0.0;
uniform float groove_tan=.767326988;
varying vec2 pipe_radial;
uniform float thermal_radiance_gain=4.5;
uniform float arc_radiance=1.0;
varying vec3 eco_shape;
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
// Optional game-only optical detail. Does not modify the mesh or state fields.
uniform bool live_surface_fx=false;
uniform sampler2D live_wave_texture : filter_linear, repeat_enable;
varying vec2 field_uv;
varying vec2 plate_pos;
varying float surface_y;
// A single C1 reconstruction drives both mesh height and optical normals.
 // A majority positive B-spline basis suppresses lattice ringing without
 // painting ripples, changing physical height, or filtering solver state.
const float RECON_SMOOTH=0.55;
vec4 bspline_weights(float t){
 float t2=t*t;float t3=t2*t;
 return vec4(1.0-3.0*t+3.0*t2-t3,4.0-6.0*t2+3.0*t3,1.0+3.0*t+3.0*t2-3.0*t3,t3)/6.0;
}
vec4 cubic_weights(float t){
 float t2=t*t;float t3=t2*t;
 vec4 cardinal=vec4(-.5*t+t2-.5*t3,1.0-2.5*t2+1.5*t3,.5*t+2.0*t2-1.5*t3,-.5*t2+.5*t3);
 return mix(cardinal,bspline_weights(t),RECON_SMOOTH);
}
vec4 cubic_derivative(float t){
 float t2=t*t;
 vec4 cardinal=vec4(-.5+2.0*t-1.5*t2,-5.0*t+4.5*t2,.5+4.0*t-4.5*t2,-t+1.5*t2);
 vec4 spline=vec4(-3.0+6.0*t-3.0*t2,-12.0*t+9.0*t2,3.0+6.0*t-9.0*t2,3.0*t2)/6.0;
 return mix(cardinal,spline,RECON_SMOOTH);
}
vec2 height_coordinate(vec2 uv){
 vec2 domain=(uv*grid_size-vec2(.5))/(grid_size-vec2(1.0));
 return clamp(domain,vec2(0.0),vec2(1.0))*(fine_grid_size-vec2(1.0));
}
float height_read(vec2 uv){
 vec2 pair=textureLod(surface_height,uv,0.0).rg;
 return mix(pair.r,pair.g,snapshot_mix);
}
float height_fetch(ivec2 uv){
 if(pipe_mode){int n=int(pipe_cells*2.0);uv.x=((uv.x%n)+n)%n;}
 vec2 pair=texelFetch(surface_height,uv,0).rg;
 return mix(pair.r,pair.g,snapshot_mix);
}
vec4 state_read(vec2 uv){
 return mix(textureLod(field_previous,uv,0.0),textureLod(field,uv,0.0),snapshot_mix);
}
// Nine bilinear reads evaluate the same four-by-four cubic patch at vertices.
float height_m(vec2 uv){
 vec2 p=height_coordinate(uv);
 vec2 b=floor(p);vec2 f=p-b;
 vec4 wx=cubic_weights(f.x);vec4 wz=cubic_weights(f.y);
 vec2 w0=vec2(wx.x,wz.x);vec2 w3=vec2(wx.w,wz.w);
 vec2 w12=vec2(wx.y+wx.z,wz.y+wz.z);
 vec2 a=(b-vec2(.5))/fine_grid_size;
 vec2 m=(b+vec2(.5)+vec2(wx.z,wz.z)/max(w12,vec2(.00001)))/fine_grid_size;
 vec2 c=(b+vec2(2.5))/fine_grid_size;
 float h=height_read(vec2(a.x,a.y))*w0.x*w0.y
 +height_read(vec2(m.x,a.y))*w12.x*w0.y
 +height_read(vec2(c.x,a.y))*w3.x*w0.y
 +height_read(vec2(a.x,m.y))*w0.x*w12.y
 +height_read(vec2(m.x,m.y))*w12.x*w12.y
 +height_read(vec2(c.x,m.y))*w3.x*w12.y
 +height_read(vec2(a.x,c.y))*w0.x*w3.y
 +height_read(vec2(m.x,c.y))*w12.x*w3.y
 +height_read(vec2(c.x,c.y))*w3.x*w3.y;
 return h*.001;
}
// Evaluate height and exact partial derivatives from the same cubic basis.
// Sixteen point reads are shared by height and both slopes, rather than
// sampling four whole patches or using flat per-triangle derivatives.
vec3 reconstructed_surface(vec2 uv){
 vec2 p=height_coordinate(uv);
 ivec2 b=ivec2(floor(p));
 vec2 f=fract(p);
 vec4 wx=cubic_weights(f.x);vec4 wz=cubic_weights(f.y);
 vec4 dx=cubic_derivative(f.x);vec4 dz=cubic_derivative(f.y);
 ivec2 lo=ivec2(0);ivec2 hi=ivec2(fine_grid_size)-ivec2(1);
 vec3 result=vec3(0.0);
 for(int k=0;k<4;k++){
  vec4 row=vec4(
   height_fetch(ivec2(pipe_mode?b.x-1:clamp(b.x-1,lo.x,hi.x),clamp(b.y+k-1,lo.y,hi.y))),
   height_fetch(ivec2(pipe_mode?b.x:clamp(b.x,lo.x,hi.x),clamp(b.y+k-1,lo.y,hi.y))),
   height_fetch(ivec2(pipe_mode?b.x+1:clamp(b.x+1,lo.x,hi.x),clamp(b.y+k-1,lo.y,hi.y))),
   height_fetch(ivec2(pipe_mode?b.x+2:clamp(b.x+2,lo.x,hi.x),clamp(b.y+k-1,lo.y,hi.y))));
  float h=dot(row,wx);
  result+=vec3(h*wz[k],dot(row,dx)*wz[k],h*dz[k]);
 }
 vec2 spacing_mm=physical_size*1000.0/(fine_grid_size-vec2(1.0));
 return vec3(result.x,result.y/spacing_mm.x,result.z/spacing_mm.y);
}
// Positive cubic interpolation for optical thermal/phase data. This is
// deliberately separate from physics and cannot introduce overshoot.
vec4 smooth_state(vec2 uv){
 vec2 p=clamp(uv*grid_size-vec2(.5),vec2(0.0),grid_size-vec2(1.0));
 vec2 b=floor(p);vec2 f=fract(p);
 vec4 wx=bspline_weights(f.x);vec4 wz=bspline_weights(f.y);
 vec2 g0=vec2(wx.x+wx.y,wz.x+wz.y);
 vec2 g1=vec2(wx.z+wx.w,wz.z+wz.w);
 vec2 a=(b-vec2(.5)+vec2(wx.y,wz.y)/g0)/grid_size;
 vec2 c=(b+vec2(1.5)+vec2(wx.w,wz.w)/g1)/grid_size;
 return state_read(vec2(a.x,a.y))*g0.x*g0.y
 +state_read(vec2(c.x,a.y))*g1.x*g0.y
 +state_read(vec2(a.x,c.y))*g0.x*g1.y
 +state_read(vec2(c.x,c.y))*g1.x*g1.y;
}
// Five periodic bilinear samples per welded vertex instead of sixteen.
float pipe_height(vec2 p){
 p.x=mod(p.x,pipe_cells*2.0);
 p.y=clamp(p.y,0.0,fine_grid_size.y-1.0);
 float z_mm=(p.y/(fine_grid_size.y-1.0)-.5)*physical_size.y*1000.0;
 float prep=min(0.0,-groove_depth_mm+abs(z_mm)/max(groove_tan,.01));
 return height_read((p+vec2(.5))/fine_grid_size)+prep;
}
vec3 pipe_shape(vec2 uv){
 vec2 p=height_coordinate(uv);
 float h=pipe_height(p);
 vec2 ds=physical_size*1000.0/(fine_grid_size-vec2(1.0));
 return vec3(h,(pipe_height(p+vec2(1,0))-pipe_height(p-vec2(1,0)))/(2.0*ds.x),(pipe_height(p+vec2(0,1))-pipe_height(p-vec2(0,1)))/(2.0*ds.y));
}
void vertex(){
 plate_pos=VERTEX.xz+vec2(MODEL_MATRIX[3].x,0.0);
 vec2 domain=plate_pos/physical_size+vec2(.5);
 field_uv=(domain*(grid_size-vec2(1.0))+vec2(.5))/grid_size;
 if(pipe_mode){
  field_uv=vec2((VERTEX.x/(6.28318530718*pipe_radius)*pipe_cells+.5)/grid_size.x,(domain.y*(grid_size.y-1.0)+.5)/grid_size.y);
  float z_mm=VERTEX.z*1000.0;
  eco_shape=abs(z_mm)<=physical_size.y*500.0?pipe_shape(field_uv):vec3(0.0);
  // Derive the normal from total reconstructed height, including the
  // prepared substrate. Never add a separate sharp V normal to a bead.
  surface_y=eco_shape.x*.001;
  float theta=(VERTEX.x-pipe_travel)/pipe_radius;
  pipe_radial=vec2(sin(theta),cos(theta));
  VERTEX.x=pipe_radial.x*(pipe_radius+surface_y);
  VERTEX.y=pipe_radial.y*(pipe_radius+surface_y)-pipe_radius;
  NORMAL=vec3(pipe_radial,0.0);
 }else if(eco_mode){
  eco_shape=reconstructed_surface(field_uv);
  surface_y=eco_shape.x*.001;
 }else{
  surface_y=height_m(field_uv);
  eco_shape=vec3(surface_y*1000.0,0.0,0.0);
 }
 if(!pipe_mode){VERTEX.y+=surface_y;NORMAL=vec3(0.0,1.0,0.0);pipe_radial=vec2(0.0,1.0);}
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
// Short-range horizon estimate from the actual reconstructed relief.
 // No baked stripe or outline: raised metal occludes its surroundings.
float contact_occlusion(vec2 uv,vec3 shape){
 vec2 p=(height_coordinate(uv)+vec2(.5))/fine_grid_size;
 vec2 stride=vec2(2.0)/fine_grid_size;
 float radius=2.0*physical_size.x*1000.0/(fine_grid_size.x-1.0);
 float hx0=height_read(p-vec2(stride.x,0.0));
 float hx1=height_read(p+vec2(stride.x,0.0));
 float hz0=height_read(p-vec2(0.0,stride.y));
 float hz1=height_read(p+vec2(0.0,stride.y));
 float a=max(0.0,(hx0-shape.x)/radius+shape.y);
 float b=max(0.0,(hx1-shape.x)/radius-shape.y);
 float c=max(0.0,(hz0-shape.x)/radius+shape.z);
 float d=max(0.0,(hz1-shape.x)/radius-shape.z);
 return clamp(1.0-.85*(a+b+c+d),.48,1.0);
}
void fragment(){
 vec4 state=state_read(clamp(field_uv,vec2(0.0),vec2(1.0)));
 // Avoid additional reads on the untouched plate. The branch is below
 // any visible oxidation threshold, so it cannot create a color seam.
 if(!pipe_mode && (thermal_view || state.a>.015)){
  vec4 filtered=smooth_state(field_uv);
  // Thermal emission is strongly nonlinear in temperature. Do not
  // erase the hot center by averaging temperature across cold cells.
  filtered.g=mix(state.g,filtered.g,.30);
  state=filtered;
 }
 float t=state.g*2500.0+293.0;
 float peak=state.a*2500.0+293.0;
 float liquid=state.b;
 vec3 reconstructed=pipe_mode?eco_shape:vec3(surface_y*1000.0,0.0,0.0);
 if(!thermal_view && (peak>800.0 || abs(surface_y)>.000001)){
  // Mobile computes the same continuous slopes per vertex and interpolates
  // them across the dense mesh, avoiding 16 reads for every covered pixel.
  reconstructed=(eco_mode||pipe_mode)?eco_shape:reconstructed_surface(field_uv);
 }
 float h=reconstructed.x;
 if(pipe_mode){
  float z_mm=plate_pos.y*1000.0;
  h-=min(0.0,-groove_depth_mm+abs(z_mm)/max(groove_tan,.01));
 }
 float melted=smoothstep(1450.0,1760.0,peak);
 float bead=max(smoothstep(.008,.08,abs(h)),melted*.30);
 float melt=smoothstep(.07,.86,liquid);
 // Peak-temperature proxy for oxide hue, not a calibrated oxide film.
 // Limit heavy tint to the HAZ; a shielded bead keeps its metallic finish.
 float tint=smoothstep(510.0,700.0,peak)*(1.0-smoothstep(1170.0,1600.0,peak))*(1.0-melt);
 vec2 material_uv=plate_pos/.13;
 vec3 source=texture(steel_color,material_uv).rgb;
 vec3 steel=mix(vec3(.23,.24,.25),source,.46);
 vec3 straw=vec3(.36,.24,.095);
 vec3 violet=vec3(.19,.105,.21);
 vec3 blue=vec3(.075,.13,.23);
 vec3 oxide=mix(mix(straw,violet,smoothstep(650.0,800.0,peak)),blue,smoothstep(810.0,1020.0,peak));
 // Darker, nearly neutral stainless conductor with subtle warm response.
 // These are finish approximations, not measured optical n,k.
 vec3 frozen=vec3(.205,.216,.221);
 vec3 wet=vec3(.28,.29,.30);
 vec3 base=mix(steel,oxide,tint*.50);
 ALBEDO=mix(base,frozen,bead);
 ALBEDO=mix(ALBEDO,wet,melt);
 METALLIC=mix(.92,1.0,melt);
 // Preserve computed relief and ripples; no grain or artificial bead pattern.
 float solid_rough=mix(clamp(texture(steel_roughness,material_uv).r,.42,.72),.47,bead);
 ROUGHNESS=mix(solid_rough,.12,melt);
 SPECULAR=.5;
 // Analytic height-field normals are continuous across mesh triangles
 // and stitched LOD boundaries. Plate texture stays off the deposited metal.
 vec3 detail=texture(steel_normal,material_uv).rgb*2.0-1.0;
 vec3 tangent=normalize((VIEW_MATRIX*vec4(pipe_mode?vec3(pipe_radial.y,-pipe_radial.x,0.0):vec3(1.0,0.0,0.0),0.0)).xyz);
 vec3 bitangent=normalize((VIEW_MATRIX*vec4(0.0,0.0,1.0,0.0)).xyz);
 if(!thermal_view){
  vec3 world_normal=normalize(vec3(-reconstructed.y,1.0,-reconstructed.z));
  if(pipe_mode){vec2 r=normalize(pipe_radial);world_normal=normalize(vec3(r.x-reconstructed.y*r.y,r.y+reconstructed.y*r.x,-reconstructed.z));}
  NORMAL=normalize((VIEW_MATRIX*vec4(world_normal,0.0)).xyz);
  NORMAL=normalize(NORMAL+(tangent*detail.x+bitangent*detail.y)*.085*(1.0-melt)*(1.0-bead));
  if(live_surface_fx && arc_active && melt>.01){
   // Dimensionless animated normal detail, masked to the rendered pool.
   vec2 wave_uv=field_uv*vec2(7.0,2.0);
   float dx=texture(live_wave_texture,wave_uv+vec2(1.0/32.0,0.0)).r-texture(live_wave_texture,wave_uv-vec2(1.0/32.0,0.0)).r;
   float dy=texture(live_wave_texture,wave_uv+vec2(0.0,1.0/32.0)).r-texture(live_wave_texture,wave_uv-vec2(0.0,1.0/32.0)).r;
   NORMAL=normalize(NORMAL-(tangent*dx+bitangent*dy)*(.40*melt));
  }
  if(!pipe_mode && (peak>800.0 || abs(h)>.001)){
   AO=contact_occlusion(field_uv,reconstructed);
   AO_LIGHT_AFFECT=.60;
  }
 }
 // Planck/CIE spectral shape, with a single scene radiance scale.
 // 4.5 = nominal emissivity .30 * exposure calibration 15.
 // This is a visual exposure choice; no temperature or liquid state is changed.
 EMISSION=texture(thermal_lut,vec2((clamp(state.g,0.0,1.0)*255.0+.5)/256.0,.5)).rgb*thermal_radiance_gain;
 if(arc_active && !thermal_view){
  vec3 world=(INV_VIEW_MATRIX*vec4(VERTEX,1.0)).xyz;
  vec3 mid_arc=mix(arc_a,arc_b,.45);
  float r2=dot(world-mid_arc,world-mid_arc);
  // Low-cost localized reflected arc fill; falls off outside the pool.
  float irradiance=arc_radiance*.0000018/max(r2,.0000018);
  EMISSION+=ALBEDO*vec3(.56,.70,1.0)*irradiance*.30;
 }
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
  EMISSION+=vec3(.65,.78,1.0)*a*melt*fresnel*.95*arc_radiance*(1.0-occlusion*.7);
 }
 if(thermal_view){
  ALBEDO=mix(vec3(.015,.04,.13),mix(vec3(.98,.16,.02),vec3(1.0,1.0,.65),smoothstep(1450.0,2100.0,t)),smoothstep(293.0,1500.0,t));
  if(phase_view){
   ALBEDO=mix(vec3(.10,.17,.24),mix(vec3(.85,.40,.08),vec3(.95,.96,.84),smoothstep(.5,1.0,liquid)),smoothstep(.01,.5,liquid));
  }
  EMISSION=ALBEDO*.65;METALLIC=0.0;ROUGHNESS=.85;
 }
}
