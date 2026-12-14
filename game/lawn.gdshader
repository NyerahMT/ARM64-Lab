shader_type spatial;
render_mode cull_disabled, diffuse_lambert, specular_disabled;
varying float blade_height;
varying float variation;
varying vec2 ground_pos;
void vertex() {
  vec2 p = MODEL_MATRIX[3].xz;
  float sway = sin(TIME * 1.45 + p.x * 0.62 + p.y * 0.41);
  VERTEX.x += (0.006 * sway + 0.003 * sin(TIME * 2.2 + p.y)) * UV.y * UV.y;
  VERTEX.z += 0.004 * sway * UV.y * UV.y;
  NORMAL = vec3(0.0, 1.0, 0.0);
  blade_height = UV.y;
  variation = COLOR.r;
  ground_pos = p;
}
void fragment() {
  // Explicit linear color palette, matched to the graded lawn base.
  float patch = 0.94 + 0.06 * sin(ground_pos.x * 0.9 + sin(ground_pos.y * 0.75));
  vec3 root = vec3(0.105,0.195,0.058);
  vec3 tip = vec3(0.185,0.310,0.095);
  ALBEDO = mix(root,tip,smoothstep(0.0,1.0,blade_height)) * variation * patch;
  ROUGHNESS = 1.0;
}
