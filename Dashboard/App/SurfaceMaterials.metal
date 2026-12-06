#include <metal_stdlib>
using namespace metal;

// Original, low-contrast brushed finish. No texture assets or animated noise.
// Work in premultiplied colour and preserve the input alpha.
[[ stitchable ]] half4 brushedSurface(float2 p, half4 color, float4 bounds,
                                      float2 tilt, float strength) {
    float2 uv = (p - bounds.xy) / max(bounds.zw, float2(1.0));
    float row = floor(p.y * 3.0);
    float grain = fract(sin(row * 12.9898 + floor(p.x / 17.0) * 3.713) * 43758.5453) - 0.5;
    float band = sin(p.y * 2.8 + sin(p.x * 0.025) * 0.3);
    float center = 0.36 + tilt.x * 0.18;
    float specular = exp(-pow((uv.x + uv.y * 0.16 - center) * 3.1, 2.0));
    float edge = exp(-uv.y * 24.0);
    float delta = strength * (grain * 0.012 + band * 0.003 + specular * 0.022 + edge * 0.012);
    float3 rgb = clamp(float3(color.rgb) + float3(delta * float(color.a)), 0.0, float(color.a));
    return half4(half3(rgb), color.a);
}

[[ stitchable ]] half4 surfaceLight(float2 p, half4 color, float4 bounds,
                                   float2 tilt, float strength) {
    float2 uv = (p - bounds.xy) / max(bounds.zw, float2(1.0));
    float2 center = float2(0.35 + tilt.x * 0.23, -0.10 + tilt.y * 0.10);
    float2 d = (uv - center) * float2(1.4, 2.5);
    float highlight = exp(-dot(d,d) * 2.1);
    float edge = exp(-uv.y * 42.0) * exp(-pow((uv.x - center.x) * 2.7, 2.0));
    float a = clamp((highlight * 0.038 + edge * 0.07) * strength * float(color.a), 0.0, 1.0);
    return half4(half3(a), half(a));
}
