/* Generic fixed-function compatibility shader. Input positions are
 * homogeneous GL clip coordinates; offscreen orientation is chosen by
 * the caller. Public GL texture-environment and comparison semantics. */
#ifndef COMPAT_METAL_SOURCE_H
#define COMPAT_METAL_SOURCE_H
static const char compat_metal_source[] =
"#include <metal_stdlib>\nusing namespace metal;\n"
"struct V {packed_float4 p;packed_float4 c;packed_float2 uv;};\n"
"struct O {float4 p [[position]];float4 c;float2 uv;float fog;float pointSize [[point_size]];};\n"
"struct U {uint kind,mode,af;float ref;float4 env;};\n"
"struct F {uint enabled,mode;float density,start;float4 color;float4 eyeZ;float end;};\n"
"vertex O vs(uint i [[vertex_id]],const device V*v [[buffer(0)]],constant F&f [[buffer(1)]]){\n"
" O o;float4 p=float4(v[i].p);o.fog=f.enabled?abs(dot(p,f.eyeZ)):0;o.p=float4(p.xy,0.5*(p.z+p.w),p.w);o.c=float4(v[i].c);o.uv=float2(v[i].uv);o.pointSize=1;return o;}\n"
"bool alpha_compare(float a,float ref,uint op){switch(op){case 512:return false;case 513:return a<ref;case 514:return a==ref;case 515:return a<=ref;case 516:return a>ref;case 517:return a!=ref;case 518:return a>=ref;default:return true;}}\n"
"fragment float4 fs(O i [[stage_in]],texture2d<float> tex [[texture(0)]],sampler s [[sampler(0)]],constant U&u [[buffer(0)]],constant F&f [[buffer(1)]]){\n"
" float4 c=i.c; if(u.kind!=6){float4 t=tex.sample(s,i.uv);"
" bool rgb=u.kind!=1;bool a=u.kind==0||u.kind==1||u.kind==3||u.kind==4;"
" if(u.kind==1)t=float4(1,1,1,t.a);else if(u.kind==2)t=float4(t.rrr,1);else if(u.kind==3)t=float4(t.rrr,t.a);else if(u.kind==4)t=float4(t.rrrr);else if(u.kind==5)t.a=1;"
" switch(u.mode){"
" case 7681:if(rgb)c.rgb=t.rgb;if(a)c.a=t.a;break;"
" case 8449:if(u.kind==0)c.rgb=mix(c.rgb,t.rgb,t.a);else if(rgb)c.rgb=t.rgb;break;"
" case 3042:if(rgb)c.rgb=mix(c.rgb,u.env.rgb,t.rgb);if(u.kind==4)c.a=mix(c.a,u.env.a,t.a);else if(a)c.a*=t.a;break;"
" case 260:if(rgb)c.rgb+=t.rgb;if(u.kind==4)c.a+=t.a;else if(a)c.a*=t.a;break;"
" default:if(rgb)c.rgb*=t.rgb;if(a)c.a*=t.a;break;}}\n"
" c=clamp(c,0.0,1.0);if(!alpha_compare(c.a,u.ref,u.af))discard_fragment();"
" if(f.enabled){float z=i.fog;float q=f.density*z;float k=f.mode==9729?(f.end-z)/(f.end-f.start):f.mode==2049?exp(-q*q):exp(-q);c.rgb=mix(f.color.rgb,c.rgb,clamp(k,0.0,1.0));}return c;}\n"
"struct B {float4 p [[position]];float2 uv;};\n"
"vertex B copy_vs(uint i [[vertex_id]],constant float4&r [[buffer(0)]]){float2 q=float2(float(i&1u),float(i>>1u));B o;o.p=float4(2*q.x-1,1-2*q.y,0,1);o.uv=mix(r.xy,r.zw,q);return o;}\n"
"fragment float4 copy_fs(B i [[stage_in]],texture2d<float> t [[texture(0)]],sampler s [[sampler(0)]]){return t.sample(s,i.uv);}\n";
#endif
