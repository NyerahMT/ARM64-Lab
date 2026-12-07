#ifndef NATIVE_GL_BRIDGE_H
#define NATIVE_GL_BRIDGE_H
#include <stddef.h>
#include <stdint.h>
/* EGL native ABI: opaque objects, 32-bit EGLint/EGLBoolean, native
 * CAMetalLayer pointer. No Windows ABI, FEX, or executable memory here. */
typedef void *EGLDisplay;
typedef void *EGLConfig;
typedef void *EGLContext;
typedef void *EGLSurface;
typedef int32_t EGLint;
typedef uint32_t EGLBoolean;
typedef void (*GLProc)(void);
extern GLProc eglGetProcAddress(const char*);
extern EGLint eglGetError(void);
extern EGLBoolean eglInitialize(EGLDisplay,EGLint*,EGLint*);
extern EGLBoolean eglBindAPI(uint32_t);
extern EGLBoolean eglChooseConfig(EGLDisplay,const EGLint*,EGLConfig*,EGLint,EGLint*);
extern EGLSurface eglCreatePbufferSurface(EGLDisplay,EGLConfig,const EGLint*);
extern EGLSurface eglCreateWindowSurface(EGLDisplay,EGLConfig,void*,const EGLint*);
extern EGLContext eglCreateContext(EGLDisplay,EGLConfig,EGLContext,const EGLint*);
extern EGLBoolean eglMakeCurrent(EGLDisplay,EGLSurface,EGLSurface,EGLContext);
extern EGLBoolean eglDestroyContext(EGLDisplay,EGLContext);
extern EGLBoolean eglDestroySurface(EGLDisplay,EGLSurface);
extern EGLBoolean eglTerminate(EGLDisplay);
extern EGLBoolean eglSwapBuffers(EGLDisplay,EGLSurface);
typedef struct {
    EGLDisplay display;
    EGLConfig config;
    EGLContext context;
    EGLSurface offscreen,window;
    char error[256];
} NativeGL;
int native_gl_open(NativeGL*);
int native_gl_window(NativeGL*,void*);
int native_gl_swap(NativeGL*);
GLProc native_gl_proc(const char*);
void native_gl_close(NativeGL*);
#endif
