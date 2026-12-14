shader_type spatial;
render_mode cull_disabled, diffuse_lambert, specular_disabled;
varying vec3 blade_color;
void vertex() {
  vec2 p = MODEL_MATRIX[3].xz;
  float sway = sin(TIME * 1.65 + p.x * 0.62 + p.y * 0.41);
  VERTEX.x += (0.013 * sway + 0.006 * sin(TIME * 2.4 + p.y)) * UV.y * UV.y;
  VERTEX.z += 0.009 * sway * UV.y * UV.y;
  NORMAL = vec3(0.0, 1.0, 0.0);
  blade_color = COLOR.rgb;
}
void fragment() {
  ALBEDO = blade_color;
  ROUGHNESS = 1.0;
}
