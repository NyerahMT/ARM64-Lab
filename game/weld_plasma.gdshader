shader_type spatial;
render_mode unshaded, blend_add, depth_draw_never, cull_back, shadows_disabled;
uniform float phase_time=0.0;
uniform float strength=1.0;
uniform float core_width=1.0;
varying vec3 proxy_point;
varying vec3 proxy_eye;
void vertex(){
 proxy_point=VERTEX;
 proxy_eye=(inverse(MODEL_MATRIX)*vec4(CAMERA_POSITION_WORLD,1.0)).xyz;
}
void fragment(){
 // Integrate a tapered translucent emission field inside a unit box.
 // No opaque cone or visible proxy surface. Local space is scaled to arc gap.
 vec3 ray=normalize(proxy_point-proxy_eye);
 vec3 safe_ray=mix(vec3(-1.0),vec3(1.0),step(vec3(0.0),ray))*max(abs(ray),vec3(.0001));
 vec3 b0=(vec3(-.5)-proxy_eye)/safe_ray;
 vec3 b1=(vec3(.5)-proxy_eye)/safe_ray;
 vec3 near_axis=min(b0,b1);
 vec3 far_axis=max(b0,b1);
 float entry=max(max(near_axis.x,near_axis.y),max(near_axis.z,0.0));
 float exit_dist=min(min(far_axis.x,far_axis.y),far_axis.z);
 float span=max(exit_dist-entry,0.0);
 float ds=span/16.0;
 vec3 glow=vec3(0.0);
 for(int k=0;k<16;k++){
  vec3 q=proxy_eye+ray*(entry+(float(k)+.5)*ds);
  float axial=clamp(q.y+.5,0.0,1.0);
  vec2 bend=vec2(sin(phase_time*34.0+axial*5.0),cos(phase_time*27.0-axial*4.0))*.019*sin(axial*3.14159);
  float rad=length(q.xz-bend);
  float broad=mix(.30,.065,pow(axial,.75))*core_width;
  float shape=smoothstep(0.0,.025,axial)*(1.0-smoothstep(.98,1.0,axial));
  float core=exp(-rad*rad/max(broad*broad*.11,.0001));
  float mantle=exp(-rad*rad/max(broad*broad*.50,.0001));
  float halo=exp(-rad*rad/max(broad*broad*1.50,.0001))*(1.0-smoothstep(.30,.49,rad));
  float envelope=shape*(.96+.04*sin(phase_time*48.0+axial*9.0));
  glow+=(vec3(.25,.38,1.0)*halo*.48+vec3(.47,.62,1.0)*mantle*1.10+vec3(.93,.97,1.0)*core*7.0)*envelope*ds;
 }
 // Additive source already contains the integrated emission density.
 // Applying density again as alpha suppressed the optically thin halo.
 ALBEDO=glow*strength;
 ALPHA=1.0;
}
