#import <UIKit/UIKit.h>
#import <QuartzCore/CAMetalLayer.h>
#import <Metal/Metal.h>
#include "native_gl_bridge.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <math.h>
typedef unsigned G;
typedef int I;
typedef unsigned char B;
typedef float F;
#define GL_CALLS(X) \
 X(const B*,glGetString,(G)) \
 X(G,glGetError,(void)) \
 X(void,glGetIntegerv,(G,I*)) \
 X(void,glViewport,(I,I,I,I)) \
 X(void,glClearColor,(F,F,F,F)) \
 X(void,glClear,(G)) \
 X(void,glBegin,(G)) \
 X(void,glEnd,(void)) \
 X(void,glColor3f,(F,F,F)) \
 X(void,glVertex2f,(F,F)) \
 X(void,glMatrixMode,(G)) \
 X(void,glLoadIdentity,(void)) \
 X(void,glReadPixels,(I,I,I,I,G,G,void*)) \
 X(void,glFinish,(void)) \
 X(void,glGenTextures,(I,G*)) \
 X(void,glActiveTexture,(G)) \
 X(void,glBindTexture,(G,G)) \
 X(void,glTexParameteri,(G,G,I)) \
 X(void,glTexImage2D,(G,I,I,I,I,I,G,G,const void*)) \
 X(void,glDeleteTextures,(I,const G*)) \
 X(G,glCreateShader,(G)) \
 X(void,glShaderSource,(G,I,const char*const*,const I*)) \
 X(void,glCompileShader,(G)) \
 X(void,glGetShaderiv,(G,G,I*)) \
 X(void,glGetShaderInfoLog,(G,I,I*,char*)) \
 X(G,glCreateProgram,(void)) \
 X(void,glAttachShader,(G,G)) \
 X(void,glBindAttribLocation,(G,G,const char*)) \
 X(void,glLinkProgram,(G)) \
 X(void,glGetProgramiv,(G,G,I*)) \
 X(void,glGetProgramInfoLog,(G,I,I*,char*)) \
 X(void,glUseProgram,(G)) \
 X(I,glGetUniformLocation,(G,const char*)) \
 X(void,glUniform1i,(I,I)) \
 X(void,glDeleteShader,(G)) \
 X(void,glDeleteProgram,(G)) \
 X(void,glGenBuffers,(I,G*)) \
 X(void,glBindBuffer,(G,G)) \
 X(void,glBufferData,(G,ptrdiff_t,const void*,G)) \
 X(void*,glMapBuffer,(G,G)) \
 X(B,glUnmapBuffer,(G)) \
 X(void,glEnableVertexAttribArray,(G)) \
 X(void,glDisableVertexAttribArray,(G)) \
 X(void,glVertexAttribPointer,(G,I,G,B,I,const void*)) \
 X(void,glDrawRangeElements,(G,G,G,I,G,const void*)) \
 X(void,glDeleteBuffers,(I,const G*)) \
 X(void,glGenFramebuffers,(I,G*)) \
 X(void,glBindFramebuffer,(G,G)) \
 X(void,glGenRenderbuffers,(I,G*)) \
 X(void,glBindRenderbuffer,(G,G)) \
 X(void,glRenderbufferStorage,(G,G,I,I)) \
 X(void,glFramebufferRenderbuffer,(G,G,G,G)) \
 X(G,glCheckFramebufferStatus,(G)) \
 X(void,glBlitFramebuffer,(I,I,I,I,I,I,I,I,G,G)) \
 X(void,glDeleteFramebuffers,(I,const G*)) \
 X(void,glDeleteRenderbuffers,(I,const G*))
#define DECL(r,n,args) static r (*p_##n) args;
GL_CALLS(DECL)
static char diagnostic[4096];
static unsigned passed;
static int failed(const char *step,G error) {
    snprintf(diagnostic,sizeof diagnostic,"%s (0x%x)",step,error);
    printf("NATIVE_GL_FAIL %s\n",diagnostic);return 0;
}
static int noerr(const char *step) {
    G e=p_glGetError();return e?failed(step,e):1;
}
static int pass(const char *step) {
    if(!noerr(step))return 0;
    ++passed;printf("NATIVE_GL_PASS %s\n",step);return 1;
}
static int pixel(const char *step,int r,int g,int b,int a) {
    B p[4]={0};p_glFinish();p_glReadPixels(16,16,1,1,0x1908,0x1401,p);
    printf("NATIVE_GL_PIXEL %s actual=%u,%u,%u,%u expected=%d,%d,%d,%d\n",step,p[0],p[1],p[2],p[3],r,g,b,a);
    if(abs(p[0]-r)>2||abs(p[1]-g)>2||abs(p[2]-b)>2||abs(p[3]-a)>2)return failed(step,0);
    return pass(step);
}
static G shader(G kind,const char*src) {
    G s=p_glCreateShader(kind);I ok=0;
    p_glShaderSource(s,1,&src,NULL);p_glCompileShader(s);p_glGetShaderiv(s,0x8b81,&ok);
    if(!ok){p_glGetShaderInfoLog(s,sizeof diagnostic,NULL,diagnostic);printf("NATIVE_GL_SHADER_FAIL %s\n",diagnostic);return 0;}
    return s;
}
static int tests(void) {
#define LOAD(r,n,args) p_##n=(__typeof__(p_##n))native_gl_proc(#n);if(!p_##n)return failed("Missing " #n,0);
    GL_CALLS(LOAD)
#undef LOAD
    const char *renderer=(const char*)p_glGetString(0x1f01);
    const char *version=(const char*)p_glGetString(0x1f02);
    printf("NATIVE_GL_RENDERER %s version=%s\n",renderer?renderer:"null",version?version:"null");
    I profile=0;p_glGetIntegerv(0x9126,&profile);
    if(!renderer||(!strstr(renderer,"zink")&&!strstr(renderer,"Zink"))||!(profile&2))return failed("Not Zink compatibility profile",0);
    if(!pass("real Zink compatibility context"))return 0;
    p_glViewport(0,0,32,32);
    p_glClearColor(0,0,0,1);p_glClear(0x4000);
    p_glMatrixMode(0x1701);p_glLoadIdentity();p_glMatrixMode(0x1700);p_glLoadIdentity();
    p_glBegin(4);p_glColor3f(1,0,0);p_glVertex2f(-1,-1);p_glVertex2f(3,-1);p_glVertex2f(-1,3);p_glEnd();
    if(!pixel("fixed-function immediate geometry",255,0,0,255))return 0;

    G cube=0;p_glGenTextures(1,&cube);p_glActiveTexture(0x84c2);p_glBindTexture(0x8513,cube);
    p_glTexParameteri(0x8513,0x2801,0x2700);p_glTexParameteri(0x8513,0x2800,0x2600);
    p_glTexParameteri(0x8513,0x2802,0x812f);p_glTexParameteri(0x8513,0x2803,0x812f);p_glTexParameteri(0x8513,0x8072,0x812f);
    for(unsigned f=0;f<6;f++){
        B tex[16];for(unsigned j=0;j<4;j++){tex[4*j]=f?255:0;tex[4*j+1]=f?0:255;tex[4*j+2]=0;tex[4*j+3]=255;}
        p_glTexImage2D(0x8515+f,0,0x8058,2,2,0,0x1908,0x1401,tex);
        p_glTexImage2D(0x8515+f,1,0x8058,1,1,0,0x1908,0x1401,tex);
    }
    if(!pass("cube map six faces plus mip chain"))return 0;
    p_glActiveTexture(0x84c4);p_glBindTexture(0x0de1,0);
    G vs=shader(0x8b31,"#version 120\nattribute vec4 position; void main(){gl_Position=position;}\n");
    if(!vs)return 0;
    G fs=shader(0x8b30,"#version 120\nuniform samplerCube env; uniform sampler2D missing; void main(){vec4 c=textureCube(env,vec3(1,0,0)); vec4 t=texture2D(missing,vec2(0.5)); gl_FragColor=vec4(c.rgb+t.rgb,t.a);}\n");
    if(!fs)return 0;
    G program=p_glCreateProgram();p_glAttachShader(program,vs);p_glAttachShader(program,fs);p_glBindAttribLocation(program,1,"position");p_glLinkProgram(program);
    I linked=0;p_glGetProgramiv(program,0x8b82,&linked);
    if(!linked){p_glGetProgramInfoLog(program,sizeof diagnostic,NULL,diagnostic);printf("NATIVE_GL_LINK_FAIL %s\n",diagnostic);return 0;}
    p_glUseProgram(program);I env=p_glGetUniformLocation(program,"env"),missing=p_glGetUniformLocation(program,"missing");
    if(env<0||missing<0)return failed("sampler uniform missing",0);
    p_glUniform1i(env,2);p_glUniform1i(missing,4);
    if(!pass("GLSL 1.20 program and sampler uniforms"))return 0;
    G buf[2]={0};p_glGenBuffers(2,buf);
    const F positions[]={-1,-1,0,1, 3,-1,0,1, -1,3,0,1};
    const uint16_t indices[]={0,1,2};
    p_glBindBuffer(0x8892,buf[0]);p_glBufferData(0x8892,sizeof positions,NULL,0x88e4);
    void *mapped=p_glMapBuffer(0x8892,0x88b9);
    if(!mapped)return failed("glMapBuffer",0);
    memcpy(mapped,positions,sizeof positions);if(!p_glUnmapBuffer(0x8892))return failed("glUnmapBuffer",0);
    p_glBindBuffer(0x8893,buf[1]);p_glBufferData(0x8893,sizeof indices,indices,0x88e4);
    p_glVertexAttribPointer(1,4,0x1406,0,0,NULL);p_glEnableVertexAttribArray(1);
    p_glDrawRangeElements(4,0,2,3,0x1403,NULL);
    if(!pixel("indexed VBO draw + cube sampler + default incomplete 2D sampler",0,255,0,255))return 0;
    p_glDisableVertexAttribArray(1);p_glBindBuffer(0x8892,0);p_glBindBuffer(0x8893,0);p_glUseProgram(0);
    p_glDeleteBuffers(2,buf);p_glDeleteProgram(program);p_glDeleteShader(vs);p_glDeleteShader(fs);
    p_glActiveTexture(0x84c2);p_glDeleteTextures(1,&cube);p_glActiveTexture(0x84c0);
    G fbo=0,rb=0;p_glGenFramebuffers(1,&fbo);p_glGenRenderbuffers(1,&rb);
    p_glBindRenderbuffer(0x8d41,rb);p_glRenderbufferStorage(0x8d41,0x8058,32,32);
    p_glBindFramebuffer(0x8d40,fbo);p_glFramebufferRenderbuffer(0x8d40,0x8ce0,0x8d41,rb);
    if(p_glCheckFramebufferStatus(0x8d40)!=0x8cd5)return failed("framebuffer incomplete",0);
    p_glClearColor(0,0,1,1);p_glClear(0x4000);
    p_glBindFramebuffer(0x8ca8,fbo);p_glBindFramebuffer(0x8ca9,0);
    p_glBlitFramebuffer(0,0,32,32,0,0,32,32,0x4000,0x2600);
    p_glBindFramebuffer(0x8d40,0);
    if(!pixel("framebuffer renderbuffer blit and readback",0,0,255,255))return 0;
    p_glDeleteFramebuffers(1,&fbo);p_glDeleteRenderbuffers(1,&rb);
    return noerr("cleanup");
}
@interface MetalSurface:UIView
@end
@implementation MetalSurface
+ (Class)layerClass{return CAMetalLayer.class;}
@end
@interface ProbeDelegate:UIResponder<UIApplicationDelegate>
@property(nonatomic,strong) UIWindow *window;
@end
@implementation ProbeDelegate {
    NativeGL _gl;
    UILabel *_status;
    MetalSurface *_surface;
}
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options {
    (void)application;(void)options;
    self.window=[[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    UIViewController *vc=[UIViewController new];vc.view.backgroundColor=UIColor.blackColor;
    _status=[[UILabel alloc]initWithFrame:CGRectZero];_status.textColor=UIColor.whiteColor;_status.numberOfLines=0;
    _status.font=[UIFont monospacedSystemFontOfSize:15 weight:UIFontWeightRegular];_status.text=@"Native Mesa validation\nNo JIT helper included.";
    _surface=[MetalSurface new];_surface.translatesAutoresizingMaskIntoConstraints=NO;_status.translatesAutoresizingMaskIntoConstraints=NO;
    [vc.view addSubview:_status];[vc.view addSubview:_surface];
    UILayoutGuide *safe=vc.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
      [_status.topAnchor constraintEqualToAnchor:safe.topAnchor constant:16],[_status.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:16],[_status.trailingAnchor constraintEqualToAnchor:safe.trailingAnchor constant:-16],
      [_surface.topAnchor constraintEqualToAnchor:_status.bottomAnchor constant:12],[_surface.leadingAnchor constraintEqualToAnchor:safe.leadingAnchor constant:16],[_surface.widthAnchor constraintEqualToConstant:256],[_surface.heightAnchor constraintEqualToConstant:256]]];
    self.window.rootViewController=vc;[self.window makeKeyAndVisible];
    dispatch_async(dispatch_get_main_queue(),^{
      [vc.view layoutIfNeeded];
      CAMetalLayer *layer=(CAMetalLayer*)self->_surface.layer;
      layer.device=MTLCreateSystemDefaultDevice();layer.pixelFormat=MTLPixelFormatBGRA8Unorm;layer.drawableSize=CGSizeMake(256,256);layer.opaque=YES;
      if(!native_gl_open(&self->_gl)){self->_status.text=[NSString stringWithFormat:@"EGL FAILED: %s",self->_gl.error];native_gl_close(&self->_gl);return;}
      if(!tests()){self->_status.text=[NSString stringWithFormat:@"FAIL after %u tests: %s",passed,diagnostic];native_gl_close(&self->_gl);return;}
      if(!native_gl_window(&self->_gl,(__bridge void*)layer)){self->_status.text=[NSString stringWithFormat:@"%u offscreen passes; window FAILED: %s",passed,self->_gl.error];native_gl_close(&self->_gl);return;}
      p_glViewport(0,0,256,256);p_glClearColor(0.05,0.65,0.3,1);p_glClear(0x4000);
      if(!noerr("window draw")||!native_gl_swap(&self->_gl)){self->_status.text=[NSString stringWithFormat:@"Present FAILED: %s %s",diagnostic,self->_gl.error];return;}
      self->_status.text=[NSString stringWithFormat:@"%u GPU checks PASS\nEGL swap accepted.\nGreen square = visible presentation.",passed];
      printf("NATIVE_GL_RESULT tests=%u swap_accepted=1\n",passed);
    });
    return YES;
}
@end
int main(int argc,char **argv){@autoreleasepool{return UIApplicationMain(argc,argv,nil,NSStringFromClass(ProbeDelegate.class));}}
