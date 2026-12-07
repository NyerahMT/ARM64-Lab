#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "compat_render.h"
#include "compat_metal_source.h"
typedef struct {float p[4],c[4],uv[2];} Vertex;
typedef struct {uint32_t kind,mode,af;float ref,env[4];} Uniform;
typedef struct {uint32_t enabled,mode;float density,start,color[4],eyeZ[4],end,pad[3];} Fog;
_Static_assert(sizeof(Vertex)==40 && sizeof(Uniform)==32 && sizeof(Fog)==64,"portable shader ABI");
static MTLViewport vp(CompatViewport v){return (MTLViewport){v.x,v.y,v.w,v.h,v.z0,v.z1};}
static id<MTLTexture> texture(id<MTLDevice>d,unsigned w,unsigned h,MTLPixelFormat fmt,MTLTextureUsage usage,MTLStorageMode storage){
 MTLTextureDescriptor*t=[MTLTextureDescriptor texture2DDescriptorWithPixelFormat:fmt width:w height:h mipmapped:NO];t.usage=usage;t.storageMode=storage;return [d newTextureWithDescriptor:t];
}
static id<MTLRenderPipelineState> pipeline(id<MTLDevice>d,id<MTLLibrary>l,NSString*v,NSString*f,BOOL depth,BOOL blend){
 MTLRenderPipelineDescriptor*p=[MTLRenderPipelineDescriptor new];p.vertexFunction=[l newFunctionWithName:v];p.fragmentFunction=[l newFunctionWithName:f];
 MTLRenderPipelineColorAttachmentDescriptor*c=p.colorAttachments[0];c.pixelFormat=MTLPixelFormatRGBA8Unorm;
 if(depth)p.depthAttachmentPixelFormat=MTLPixelFormatDepth32Float;
 if(blend){unsigned op=0,s=compat_blend_factor(0x302),t=compat_blend_factor(0x303);if(!compat_blend_equation(0x8006,&op))return nil;
 compat_blend_normalize(op,&s,&t);c.blendingEnabled=YES;c.rgbBlendOperation=op;c.alphaBlendOperation=op;c.sourceRGBBlendFactor=s;c.destinationRGBBlendFactor=t;c.sourceAlphaBlendFactor=s;c.destinationAlphaBlendFactor=t;}
 NSError*e=nil;id<MTLRenderPipelineState>r=[d newRenderPipelineStateWithDescriptor:p error:&e];if(!r)fprintf(stderr,"pipeline: %s\n",e.localizedDescription.UTF8String);return r;
}
static MTLRenderPassDescriptor*pass(id<MTLTexture>c,id<MTLTexture>z){
 MTLRenderPassDescriptor*p=[MTLRenderPassDescriptor renderPassDescriptor];p.colorAttachments[0].texture=c;p.colorAttachments[0].loadAction=MTLLoadActionClear;p.colorAttachments[0].storeAction=MTLStoreActionStore;p.colorAttachments[0].clearColor=MTLClearColorMake(0,0,0,1);
 if(z){p.depthAttachment.texture=z;p.depthAttachment.loadAction=MTLLoadActionClear;p.depthAttachment.storeAction=MTLStoreActionDontCare;p.depthAttachment.clearDepth=1;}return p;
}
static void quad(id<MTLRenderCommandEncoder>e,id<MTLTexture>image,id<MTLSamplerState>s,float z,float r,float g,float b,float a,Uniform u,int offscreen){
 // GL full-screen triangle. The orientation convention matches the shared renderer.
 Vertex v[3]={{{-1,-1,z,1},{r,g,b,a},{.5,.5}},{{3,-1,z,1},{r,g,b,a},{.5,.5}},{{-1,3,z,1},{r,g,b,a},{.5,.5}}};
 if(offscreen)for(int i=0;i<3;i++)v[i].p[1]=-v[i].p[1];
 Fog fog={0};
 [e setVertexBytes:v length:sizeof v atIndex:0];[e setVertexBytes:&fog length:sizeof fog atIndex:1];[e setFragmentBytes:&u length:sizeof u atIndex:0];[e setFragmentBytes:&fog length:sizeof fog atIndex:1];[e setFragmentTexture:image atIndex:0];[e setFragmentSamplerState:s atIndex:0];
 [e drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
}
static int pixel(id<MTLTexture>t,unsigned x,unsigned y,unsigned r,unsigned g,unsigned b){
 uint8_t p[4]={0};[t getBytes:p bytesPerRow:4 fromRegion:MTLRegionMake2D(x,y,1,1) mipmapLevel:0];
 int ok=abs((int)p[0]-(int)r)<=2&&abs((int)p[1]-(int)g)<=2&&abs((int)p[2]-(int)b)<=2;
 if(!ok)fprintf(stderr,"pixel %u,%u expected %u,%u,%u actual %u,%u,%u,%u\n",x,y,r,g,b,p[0],p[1],p[2],p[3]);return ok;
}
/* Independent asymmetric fixture exercises the direct BGRA drawable path:
 * texture row orientation, actual viewport mapping, clear/load/store, and
 * the same fixed shader and 40-byte vertex/32-byte uniform/64-byte fog ABI.
 * No game-derived geometry, texture, state or data. */
static int bgra_pixel(id<MTLTexture>t,unsigned x,unsigned y,unsigned r,unsigned g,unsigned b){
 uint8_t p[4]={0};[t getBytes:p bytesPerRow:4 fromRegion:MTLRegionMake2D(x,y,1,1) mipmapLevel:0];
 int ok=abs((int)p[2]-(int)r)<=2&&abs((int)p[1]-(int)g)<=2&&abs((int)p[0]-(int)b)<=2;
 if(!ok)fprintf(stderr,"direct pixel %u,%u wanted %u,%u,%u got %u,%u,%u\n",x,y,r,g,b,p[2],p[1],p[0]);
 return ok;
}
static int direct_screen(id<MTLDevice>d,id<MTLLibrary>l,id<MTLCommandQueue>q){
 id<MTLTexture>screen=texture(d,64,48,MTLPixelFormatBGRA8Unorm,MTLTextureUsageRenderTarget,MTLStorageModeShared);
 id<MTLTexture>z=texture(d,64,48,MTLPixelFormatDepth32Float,MTLTextureUsageRenderTarget,MTLStorageModePrivate);
 id<MTLTexture>image=texture(d,2,2,MTLPixelFormatRGBA8Unorm,MTLTextureUsageShaderRead,MTLStorageModeShared);
 if(!screen||!z||!image)return 0;
 const uint8_t rgba[]={255,0,0,255, 0,255,0,255, 0,0,255,255, 255,255,0,255};
 [image replaceRegion:MTLRegionMake2D(0,0,2,2) mipmapLevel:0 withBytes:rgba bytesPerRow:8];
 MTLRenderPipelineDescriptor*p=[MTLRenderPipelineDescriptor new];
 p.vertexFunction=[l newFunctionWithName:@"vs"];p.fragmentFunction=[l newFunctionWithName:@"fs"];
 p.colorAttachments[0].pixelFormat=MTLPixelFormatBGRA8Unorm;p.depthAttachmentPixelFormat=MTLPixelFormatDepth32Float;
 NSError*err=nil;id<MTLRenderPipelineState>ps=[d newRenderPipelineStateWithDescriptor:p error:&err];
 if(!ps){fprintf(stderr,"direct pipeline: %s\n",err.localizedDescription.UTF8String);return 0;}
 MTLSamplerDescriptor*sd=[MTLSamplerDescriptor new];sd.minFilter=MTLSamplerMinMagFilterNearest;sd.magFilter=MTLSamplerMinMagFilterNearest;
 id<MTLSamplerState>sampler=[d newSamplerStateWithDescriptor:sd];
 MTLDepthStencilDescriptor*dd=[MTLDepthStencilDescriptor new];dd.depthCompareFunction=MTLCompareFunctionAlways;
 id<MTLDepthStencilState>ds=[d newDepthStencilStateWithDescriptor:dd];
 Vertex v[6]={{{-1,-1,0,1},{1,1,1,1},{0,0}},{{1,-1,0,1},{1,1,1,1},{1,0}},{{-1,1,0,1},{1,1,1,1},{0,1}},
 {{-1,1,0,1},{1,1,1,1},{0,1}},{{1,-1,0,1},{1,1,1,1},{1,0}},{{1,1,0,1},{1,1,1,1},{1,1}}};
 Uniform u={0,0x2100,0x207,0,{0}};Fog f={0};
 CompatRect fit=compat_aspect_fit(64,48,64,32);int rect[4]={8,4,48,24};CompatViewport viewport;
 if(!compat_viewport(&viewport,fit,0,64,32,rect))return 0;
 id<MTLCommandBuffer>cmd=[q commandBuffer];MTLRenderPassDescriptor*pd=pass(screen,z);
 pd.depthAttachment.storeAction=MTLStoreActionStore;
 id<MTLRenderCommandEncoder>e=[cmd renderCommandEncoderWithDescriptor:pd];
 [e setRenderPipelineState:ps];[e setDepthStencilState:ds];[e setViewport:vp(viewport)];
 [e setCullMode:MTLCullModeNone];[e setFrontFacingWinding:compat_winding(0x901,0)];
 id<MTLBuffer>vb=[d newBufferWithBytes:v length:sizeof v options:MTLResourceStorageModeShared];
 [e setVertexBuffer:vb offset:0 atIndex:0];[e setVertexBytes:&f length:sizeof f atIndex:1];[e setFragmentBytes:&u length:sizeof u atIndex:0];[e setFragmentBytes:&f length:sizeof f atIndex:1];[e setFragmentTexture:image atIndex:0];[e setFragmentSamplerState:sampler atIndex:0];[e drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:6];[e endEncoding];
 /* Restart the pass with a load action and modify only a small viewport. */
 pd.colorAttachments[0].loadAction=MTLLoadActionLoad;pd.depthAttachment.loadAction=MTLLoadActionLoad;
 e=[cmd renderCommandEncoderWithDescriptor:pd];[e setRenderPipelineState:ps];[e setDepthStencilState:ds];[e setViewport:(MTLViewport){0,0,4,4,0,1}];
 Uniform plain={6,0x2100,0x207,0,{0}};
 quad(e,image,sampler,0,1,0,1,1,plain,0);[e endEncoding];
 [cmd commit];[cmd waitUntilCompleted];if(cmd.status!=MTLCommandBufferStatusCompleted){fprintf(stderr,"direct GPU: %s\n",cmd.error.localizedDescription.UTF8String);return 0;}
 int ok=bgra_pixel(screen,12,16,0,0,255)&&bgra_pixel(screen,48,16,255,255,0)&&bgra_pixel(screen,12,32,255,0,0)&&bgra_pixel(screen,48,32,0,255,0)&&bgra_pixel(screen,32,2,0,0,0)&&bgra_pixel(screen,1,1,255,0,255);
 printf("PORTABLE_DIRECT_BGRA viewport_texture_orientation_load_store=%s\n",ok?"PASS":"FAIL");return ok;
}
int main(void){@autoreleasepool{
 id<MTLDevice>d=MTLCreateSystemDefaultDevice();if(!d){puts("PORTABLE_GPU_UNAVAILABLE");return 1;}
 NSError*error=nil;id<MTLLibrary>l=[d newLibraryWithSource:@(compat_metal_source) options:nil error:&error];if(!l){fprintf(stderr,"shader: %s\n",error.localizedDescription.UTF8String);return 2;}
 id<MTLRenderPipelineState>fixed=pipeline(d,l,@"vs",@"fs",YES,NO),mixed=pipeline(d,l,@"vs",@"fs",YES,YES),copy=pipeline(d,l,@"copy_vs",@"copy_fs",NO,NO);
 id<MTLCommandQueue>q=[d newCommandQueue];id<MTLTexture>off=texture(d,32,32,MTLPixelFormatRGBA8Unorm,MTLTextureUsageRenderTarget|MTLTextureUsageShaderRead,MTLStorageModeShared),screen=texture(d,64,40,MTLPixelFormatRGBA8Unorm,MTLTextureUsageRenderTarget,MTLStorageModeShared),z=texture(d,32,32,MTLPixelFormatDepth32Float,MTLTextureUsageRenderTarget,MTLStorageModePrivate),image=texture(d,1,1,MTLPixelFormatRGBA8Unorm,MTLTextureUsageShaderRead,MTLStorageModeShared);
 uint8_t green[]={0,255,0,255};[image replaceRegion:MTLRegionMake2D(0,0,1,1) mipmapLevel:0 withBytes:green bytesPerRow:4];
 MTLSamplerDescriptor*sd=[MTLSamplerDescriptor new];id<MTLSamplerState>s=[d newSamplerStateWithDescriptor:sd];MTLDepthStencilDescriptor*dd=[MTLDepthStencilDescriptor new];dd.depthCompareFunction=MTLCompareFunctionLess;dd.depthWriteEnabled=YES;id<MTLDepthStencilState>ds=[d newDepthStencilStateWithDescriptor:dd];
 if(!fixed||!mixed||!copy||!q||!off||!screen||!z||!image||!s||!ds)return 3;
 int rect[4]={0,0,32,32};CompatRect fit=compat_aspect_fit(64,40,32,32);CompatViewport v;
 if(!compat_viewport(&v,fit,1,32,32,rect)||fit.x!=12||fit.w!=40)return 4;
 Uniform plain={6,0x2100,0x207,0,{0}},textured={0,0x2100,0x207,0,{0}},discard={6,0x2100,0x204,.75,{0}};
 // Three deterministic scene transitions: primary screen, texture-based scene,
 // then alpha/depth/blend composition. All render via the production shader.
 unsigned passed=0;
 for(unsigned scene=0;scene<3;scene++){
  id<MTLCommandBuffer>cmd=[q commandBuffer];id<MTLRenderCommandEncoder>e=[cmd renderCommandEncoderWithDescriptor:pass(off,z)];
  [e setViewport:vp(v)];[e setFrontFacingWinding:compat_winding(0x901,1)];[e setCullMode:MTLCullModeNone];[e setDepthStencilState:ds];[e setRenderPipelineState:fixed];
  if(scene==0)quad(e,image,s,0,1,0,0,1,plain,1);
  else{
   quad(e,image,s,0,1,1,1,1,textured,1);
   quad(e,image,s,.5,1,0,0,1,plain,1); // depth rejection
   quad(e,image,s,-.5,1,0,0,.5,discard,1); // alpha rejection
   if(scene==2){[e setRenderPipelineState:mixed];quad(e,image,s,-.5,0,0,1,.5,plain,1);}
  }
  [e endEncoding];
  float uv[4];CompatViewport dst;if(!compat_transfer(&dst,uv,fit,64,40,0,1,32,32,32,32,rect,rect))return 5;
  e=[cmd renderCommandEncoderWithDescriptor:pass(screen,nil)];[e setViewport:vp(dst)];[e setRenderPipelineState:copy];[e setVertexBytes:uv length:sizeof uv atIndex:0];[e setFragmentTexture:off atIndex:0];[e setFragmentSamplerState:s atIndex:0];[e drawPrimitives:MTLPrimitiveTypeTriangleStrip vertexStart:0 vertexCount:4];[e endEncoding];
  [cmd commit];[cmd waitUntilCompleted];if(cmd.status!=MTLCommandBufferStatusCompleted){fprintf(stderr,"GPU command failed: %s\n",cmd.error.localizedDescription.UTF8String);return 6;}
  unsigned r=scene==0?255:0,g=scene==0?0:scene==1?255:128,b=scene==2?128:0;
  int ok=pixel(off,16,16,r,g,b)&&pixel(screen,32,20,r,g,b)&&pixel(screen,0,0,0,0,0);
  printf("PORTABLE_SCENE scene=%u offscreen_to_drawable=%s\n",scene,ok?"PASS":"FAIL");passed+=ok;
 }
 printf("PORTABLE_RUNTIME_RESULT native_scenes=%u/3 shared_shader=1 shared_state=1\n",passed);
 int direct=direct_screen(d,l,q);return passed==3&&direct?0:7;
}}
