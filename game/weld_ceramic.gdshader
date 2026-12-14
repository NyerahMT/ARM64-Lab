shader_type spatial;
render_mode cull_disabled;
varying vec3 local_surface;
void vertex(){local_surface=VERTEX;}
float hash_noise(vec3 p){
 p=fract(p*.1031);
 p+=dot(p,p.yzx+33.33);
 return fract((p.x+p.y)*p.z);
}
void fragment(){
 float grain=hash_noise(floor(local_surface*18000.0))-.5;
 float fine=sin(local_surface.y*8500.0+sin(local_surface.x*1800.0))*.006;
 float lip=1.0-smoothstep(.011,.018,local_surface.y);
 float band=smoothstep(.030,.031,local_surface.y)*(1.0-smoothstep(.033,.034,local_surface.y));
 vec3 clay=mix(vec3(.46,.23,.19),vec3(.63,.36,.29),smoothstep(.012,.034,local_surface.y));
 ALBEDO=clay*(1.0-.18*lip-.12*band)+vec3(grain*.023+fine);
 ROUGHNESS=.52+grain*.08;
 METALLIC=0.0;
}
