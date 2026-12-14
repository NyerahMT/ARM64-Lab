shader_type spatial;
render_mode cull_disabled;
uniform vec4 grime = vec4(1.0);
uniform vec3 part_origin;
varying vec3 local_p;
void vertex(){
 local_p=(MODEL_MATRIX*vec4(VERTEX,1.0)).xyz-part_origin;
}
void fragment(){
 float angle=atan(local_p.x,local_p.z);
 if(angle<0.0){angle+=6.2831853;}
 int section=int(floor(angle/1.5707963));
 float d=grime.x;
 if(section==1){d=grime.y;}
 else if(section==2){d=grime.z;}
 else if(section>=3){d=grime.w;}
 float broad=0.5+0.5*sin(local_p.x*73.0+sin(local_p.z*39.0))*sin(local_p.z*59.0+local_p.y*43.0);
 float stain=smoothstep(0.0,0.17,d-broad*0.85+0.02);
 vec3 steel=mix(vec3(0.42,0.45,0.46),vec3(0.61,0.62,0.59),broad*0.45);
 vec3 oil=mix(vec3(0.17,0.12,0.075),vec3(0.29,0.22,0.14),broad);
 ALBEDO=mix(steel,oil,stain);
 METALLIC=mix(0.62,0.04,stain);
 ROUGHNESS=mix(0.38,0.83,stain);
}
