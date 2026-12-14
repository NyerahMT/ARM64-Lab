shader_type spatial;
render_mode unshaded, blend_add, depth_draw_never, cull_back, shadows_disabled;
uniform float phase_time=0.0;
uniform float strength=1.0;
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
 float ds=span/20.0;
 vec3 glow=vec3(0.0);
 float density_sum=0.0;
 for(int k=0;k<20;k++){
  vec3 q=proxy_eye+ray*(entry+(float(k)+.5)*ds);
  float axial=clamp(q.y+.5,0.0,1.0);
  vec2 bend=vec2(sin(phase_time*34.0+axial*5.0),cos(phase_time*27.0-axial*4.0))*.019*sin(axial*3.14159);
  float rad=length(q.xz-bend);
  float broad=mix(.43,.065,pow(axial,.62));
  float shape=smoothstep(0.0,.018,axial)*(1.0-smoothstep(.975,1.0,axial));
  float core=exp(-rad*rad/max(broad*broad*.10,.0001));
  float veil=exp(-rad*rad/max(broad*broad*.52,.0001));
  float envelope=shape*(.92+.08*sin(phase_time*48.0+axial*9.0));
  glow+=(vec3(.33,.46,1.0)*veil*.42+vec3(.88,.94,1.0)*core*3.4)*envelope*ds;
  density_sum+=(veil*.48+core*.72)*envelope*ds;
 }
 ALBEDO=glow*strength*3.2;
 ALPHA=clamp(density_sum*3.0,0.0,1.0);
}
