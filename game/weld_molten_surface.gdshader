shader_type spatial;
render_mode cull_back;
uniform float snapshot_mix : hint_range(0.0,1.0)=1.0;
uniform bool interpolate_normals=false;
varying float liquid_phase;
void vertex(){
 // UV history stores the preceding solved position for the same
 // surface-net cube. No procedural waves or displacement are added.
 vec3 previous=vec3(UV,UV2.x);
 float t=clamp(snapshot_mix,0.0,1.0);
 VERTEX=mix(previous,VERTEX,t);
 if(interpolate_normals){vec3 prior=COLOR.rgb*2.0-1.0;NORMAL=normalize(mix(prior,NORMAL,t));}
 liquid_phase=mix(UV2.y,COLOR.a,t);
}
void fragment(){
 float liquid=smoothstep(.02,.98,liquid_phase);
 // A continuous phase transition changes reflectivity rather than
 // simply brightening the material. Environment/arc lights supply
 // the actual moving highlights.
 ALBEDO=vec3(.43,.45,.47);
 METALLIC=mix(.87,.98,liquid);
 ROUGHNESS=mix(.42,.075,liquid);
 SPECULAR=.5;
}
