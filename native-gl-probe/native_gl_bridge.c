#include "native_gl_bridge.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
enum {
    EGL_NONE=0x3038, EGL_SURFACE_TYPE=0x3033, EGL_PBUFFER_BIT=1,
    EGL_WINDOW_BIT=4, EGL_RENDERABLE_TYPE=0x3040, EGL_OPENGL_BIT=8,
    EGL_OPENGL_API=0x30a2, EGL_PLATFORM_SURFACELESS_MESA=0x31dd,
    EGL_RED_SIZE=0x3024,EGL_GREEN_SIZE=0x3023,EGL_BLUE_SIZE=0x3022,
    EGL_ALPHA_SIZE=0x3021,EGL_DEPTH_SIZE=0x3025,
    EGL_WIDTH=0x3057,EGL_HEIGHT=0x3056,
    EGL_CONTEXT_MAJOR_VERSION=0x3098,EGL_CONTEXT_MINOR_VERSION=0x30fb,
    EGL_CONTEXT_OPENGL_PROFILE_MASK=0x30fd,EGL_CONTEXT_OPENGL_COMPATIBILITY_PROFILE_BIT=2
};
typedef EGLDisplay (*GetPlatformDisplay)(uint32_t,void*,const EGLint*);
static int fail(NativeGL *g,const char *step) {
    snprintf(g->error,sizeof g->error,"%s: EGL error 0x%04x",step,(unsigned)eglGetError());
    return 0;
}
GLProc native_gl_proc(const char *name) { return eglGetProcAddress(name); }
int native_gl_open(NativeGL *g) {
    memset(g,0,sizeof *g);
    if(setenv("MESA_LOADER_DRIVER_OVERRIDE","zink",1)!=0)return fail(g,"setenv");
    GetPlatformDisplay get=(GetPlatformDisplay)eglGetProcAddress("eglGetPlatformDisplayEXT");
    if(!get)return fail(g,"eglGetPlatformDisplayEXT");
    g->display=get(EGL_PLATFORM_SURFACELESS_MESA,NULL,NULL);
    EGLint major=0,minor=0,count=0;
    if(!g->display||!eglInitialize(g->display,&major,&minor))return fail(g,"eglInitialize");
    if(!eglBindAPI(EGL_OPENGL_API))return fail(g,"eglBindAPI");
    const EGLint cfg[]={EGL_SURFACE_TYPE,EGL_PBUFFER_BIT|EGL_WINDOW_BIT,EGL_RENDERABLE_TYPE,EGL_OPENGL_BIT,
      EGL_RED_SIZE,8,EGL_GREEN_SIZE,8,EGL_BLUE_SIZE,8,EGL_ALPHA_SIZE,8,EGL_DEPTH_SIZE,24,EGL_NONE};
    if(!eglChooseConfig(g->display,cfg,&g->config,1,&count)||!count)return fail(g,"eglChooseConfig");
    const EGLint pb[]={EGL_WIDTH,32,EGL_HEIGHT,32,EGL_NONE};
    g->offscreen=eglCreatePbufferSurface(g->display,g->config,pb);
    if(!g->offscreen)return fail(g,"eglCreatePbufferSurface");
    const EGLint ca[]={EGL_CONTEXT_MAJOR_VERSION,3,EGL_CONTEXT_MINOR_VERSION,3,
      EGL_CONTEXT_OPENGL_PROFILE_MASK,EGL_CONTEXT_OPENGL_COMPATIBILITY_PROFILE_BIT,EGL_NONE};
    g->context=eglCreateContext(g->display,g->config,NULL,ca);
    if(!g->context)return fail(g,"eglCreateContext (desktop GL compatibility)");
    if(!eglMakeCurrent(g->display,g->offscreen,g->offscreen,g->context))return fail(g,"eglMakeCurrent");
    printf("NATIVE_GL_EGL %d.%d context=compatibility\n",major,minor);
    return 1;
}
int native_gl_window(NativeGL *g,void *layer) {
    const EGLint attrs[]={EGL_NONE};
    if(!g->context||!layer||g->window)return 0;
    g->window=eglCreateWindowSurface(g->display,g->config,layer,attrs);
    if(!g->window)return fail(g,"eglCreateWindowSurface");
    if(!eglMakeCurrent(g->display,g->window,g->window,g->context))return fail(g,"eglMakeCurrent window");
    return 1;
}
int native_gl_swap(NativeGL *g) {
    return g->window&&eglSwapBuffers(g->display,g->window)?1:fail(g,"eglSwapBuffers");
}
void native_gl_close(NativeGL *g) {
    if(g->display) {
        eglMakeCurrent(g->display,NULL,NULL,NULL);
        if(g->context)eglDestroyContext(g->display,g->context);
        if(g->window)eglDestroySurface(g->display,g->window);
        if(g->offscreen)eglDestroySurface(g->display,g->offscreen);
        eglTerminate(g->display);
    }
    memset(g,0,sizeof *g);
}
