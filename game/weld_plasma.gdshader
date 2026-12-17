shader_type spatial;
render_mode unshaded, blend_add, depth_draw_never, cull_back, shadows_disabled;
uniform float phase_time=0.0;
uniform float strength=1.0;
uniform float core_width=1.0;
uniform float gap_mm=2.0;
uniform float footprint_mm=1.4;
uniform float current_a=120.0;
varying vec3 proxy_point;
varying vec3 proxy_eye;
void vertex(){
 proxy_point=VERTEX;
 proxy_eye=(inverse(MODEL_MATRIX)*vec4(CAMERA_POSITION_WORLD,1.0)).xyz;
}
void fragment(){
 // Integrate spatially varying optically thin emissivity along the
 // actual camera ray, not a textured billboard. The proxy merely bounds
 // integration; its geometry never emits as an opaque surface.
 vec3 ray=normalize(proxy_point-proxy_eye);
 vec3 safe_ray=mix(vec3(-1.0),vec3(1.0),step(vec3(0.0),ray))*max(abs(ray),vec3(.0001));
 vec3 b0=(vec3(-.5)-proxy_eye)/safe_ray;
 vec3 b1=(vec3(.5)-proxy_eye)/safe_ray;
 vec3 near_axis=min(b0,b1),far_axis=max(b0,b1);
 float entry=max(max(near_axis.x,near_axis.y),max(near_axis.z,0.0));
 float exit_dist=min(min(far_axis.x,far_axis.y),far_axis.z);
 float ds=max(exit_dist-entry,0.0)/24.0;
 vec3 dimensions=vec3(4.8*footprint_mm,gap_mm,4.8*footprint_mm);
 float ds_mm=length(ray*dimensions)*ds;
 vec3 glow=vec3(0.0);
 float current_scale=sqrt(clamp(current_a/120.0,.08,2.1));
 for(int k=0;k<24;k++){
  vec3 q=proxy_eye+ray*(entry+(float(k)+.5)*ds);
  float axial=clamp(q.y+.5,0.0,1.0);
  float distance_from_tip=gap_mm*(1.0-axial);
  float sigma=(.2+.6*max(distance_from_tip,.25))*core_width;
  float radial=length(q.xz*dimensions.xz);
  float narrow=max(.075,.28*sigma*current_scale);
  float mantle_radius=max(.15,.61*sigma*current_scale);
  float core=exp(-.5*radial*radial/(narrow*narrow));
  float mantle=exp(-.5*radial*radial/(mantle_radius*mantle_radius));
  float halo=exp(-.5*radial*radial/(sigma*sigma));
  float envelope=smoothstep(0.0,.018,axial)*(1.0-smoothstep(.985,1.0,axial));
  // Local emissivity changes only. No lateral arc wobble or sliding
  // image: the column remains attached to both physical endpoints.
  float detail=sin(43.0*q.x+35.0*q.z+28.0*axial-73.0*phase_time)*sin(19.0*q.z-31.0*axial+51.0*phase_time);
  float fluctuation=1.0+.075*detail;
  float cathode=exp(-pow((1.0-axial)/.085,2.0))*exp(-pow(radial/.13,2.0));
  float anode=exp(-pow(axial/.055,2.0))*exp(-pow(radial/max(.15,sigma*.65),2.0));
  vec3 emission=vec3(.20,.34,1.0)*halo*.20+vec3(.40,.60,1.0)*mantle*.85+vec3(.92,.97,1.0)*core*3.4;
  emission+=vec3(.92,.97,1.0)*cathode*2.5+vec3(.50,.65,1.0)*anode*.65;
  glow+=emission*envelope*fluctuation*ds_mm;
 }
 ALBEDO=glow*strength;
 ALPHA=1.0;
}
