/* Source-only desktop OpenGL host adapter. OSMesa is a CPU renderer.
 * Single owning thread; all GL calls resolve against the actual context.
 * No guest pointers, game assets, or platform authorization logic here. */
#ifndef MXB_SESSION_OSMESA_H
#define MXB_SESSION_OSMESA_H
#define GL_GLEXT_PROTOTYPES 1
#include <GL/osmesa.h>
#include <GL/glext.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
typedef struct { OSMesaContext context; unsigned char *pixels; } MXBHostGL;
static MXBHostGL *mxb_gl_active;
static __typeof__(&glActiveTexture) mxb_osm_glActiveTexture;
static __typeof__(&glAlphaFunc) mxb_osm_glAlphaFunc;
static __typeof__(&glAttachShader) mxb_osm_glAttachShader;
static __typeof__(&glBegin) mxb_osm_glBegin;
static __typeof__(&glBindAttribLocation) mxb_osm_glBindAttribLocation;
static __typeof__(&glBindFramebufferEXT) mxb_osm_glBindFramebufferEXT;
static __typeof__(&glBindTexture) mxb_osm_glBindTexture;
static __typeof__(&glBlendFunc) mxb_osm_glBlendFunc;
static __typeof__(&glCheckFramebufferStatusEXT) mxb_osm_glCheckFramebufferStatusEXT;
static __typeof__(&glClear) mxb_osm_glClear;
static __typeof__(&glClearColor) mxb_osm_glClearColor;
static __typeof__(&glClientActiveTexture) mxb_osm_glClientActiveTexture;
static __typeof__(&glColor4f) mxb_osm_glColor4f;
static __typeof__(&glColor4fv) mxb_osm_glColor4fv;
static __typeof__(&glColorMask) mxb_osm_glColorMask;
static __typeof__(&glColorMaterial) mxb_osm_glColorMaterial;
static __typeof__(&glCompileShader) mxb_osm_glCompileShader;
static __typeof__(&glCreateProgram) mxb_osm_glCreateProgram;
static __typeof__(&glCreateShader) mxb_osm_glCreateShader;
static __typeof__(&glCullFace) mxb_osm_glCullFace;
static __typeof__(&glDeleteFramebuffersEXT) mxb_osm_glDeleteFramebuffersEXT;
static __typeof__(&glDeleteProgram) mxb_osm_glDeleteProgram;
static __typeof__(&glDeleteShader) mxb_osm_glDeleteShader;
static __typeof__(&glDeleteTextures) mxb_osm_glDeleteTextures;
static __typeof__(&glDepthFunc) mxb_osm_glDepthFunc;
static __typeof__(&glDepthMask) mxb_osm_glDepthMask;
static __typeof__(&glDetachShader) mxb_osm_glDetachShader;
static __typeof__(&glDisable) mxb_osm_glDisable;
static __typeof__(&glDrawBuffers) mxb_osm_glDrawBuffers;
static __typeof__(&glEnable) mxb_osm_glEnable;
static __typeof__(&glEnd) mxb_osm_glEnd;
static __typeof__(&glFogf) mxb_osm_glFogf;
static __typeof__(&glFogfv) mxb_osm_glFogfv;
static __typeof__(&glFogi) mxb_osm_glFogi;
static __typeof__(&glFramebufferTexture2DEXT) mxb_osm_glFramebufferTexture2DEXT;
static __typeof__(&glFrontFace) mxb_osm_glFrontFace;
static __typeof__(&glGenFramebuffersEXT) mxb_osm_glGenFramebuffersEXT;
static __typeof__(&glGenTextures) mxb_osm_glGenTextures;
static __typeof__(&glGetActiveAttrib) mxb_osm_glGetActiveAttrib;
static __typeof__(&glGetActiveUniform) mxb_osm_glGetActiveUniform;
static __typeof__(&glGetAttachedShaders) mxb_osm_glGetAttachedShaders;
static __typeof__(&glGetAttribLocation) mxb_osm_glGetAttribLocation;
static __typeof__(&glGetError) mxb_osm_glGetError;
static __typeof__(&glGetIntegerv) mxb_osm_glGetIntegerv;
static __typeof__(&glGetProgramInfoLog) mxb_osm_glGetProgramInfoLog;
static __typeof__(&glGetProgramiv) mxb_osm_glGetProgramiv;
static __typeof__(&glGetShaderInfoLog) mxb_osm_glGetShaderInfoLog;
static __typeof__(&glGetShaderSource) mxb_osm_glGetShaderSource;
static __typeof__(&glGetShaderiv) mxb_osm_glGetShaderiv;
static __typeof__(&glGetString) mxb_osm_glGetString;
static __typeof__(&glGetUniformLocation) mxb_osm_glGetUniformLocation;
static __typeof__(&glGetUniformfv) mxb_osm_glGetUniformfv;
static __typeof__(&glIsProgram) mxb_osm_glIsProgram;
static __typeof__(&glIsShader) mxb_osm_glIsShader;
static __typeof__(&glLightModelfv) mxb_osm_glLightModelfv;
static __typeof__(&glLightModeli) mxb_osm_glLightModeli;
static __typeof__(&glLightf) mxb_osm_glLightf;
static __typeof__(&glLightfv) mxb_osm_glLightfv;
static __typeof__(&glLineWidth) mxb_osm_glLineWidth;
static __typeof__(&glLinkProgram) mxb_osm_glLinkProgram;
static __typeof__(&glLoadIdentity) mxb_osm_glLoadIdentity;
static __typeof__(&glLoadMatrixf) mxb_osm_glLoadMatrixf;
static __typeof__(&glMaterialf) mxb_osm_glMaterialf;
static __typeof__(&glMaterialfv) mxb_osm_glMaterialfv;
static __typeof__(&glMatrixMode) mxb_osm_glMatrixMode;
static __typeof__(&glMultiTexCoord2fv) mxb_osm_glMultiTexCoord2fv;
static __typeof__(&glNormal3fv) mxb_osm_glNormal3fv;
static __typeof__(&glPixelStorei) mxb_osm_glPixelStorei;
static __typeof__(&glPolygonMode) mxb_osm_glPolygonMode;
static __typeof__(&glPopAttrib) mxb_osm_glPopAttrib;
static __typeof__(&glPopClientAttrib) mxb_osm_glPopClientAttrib;
static __typeof__(&glPopMatrix) mxb_osm_glPopMatrix;
static __typeof__(&glPushAttrib) mxb_osm_glPushAttrib;
static __typeof__(&glPushClientAttrib) mxb_osm_glPushClientAttrib;
static __typeof__(&glPushMatrix) mxb_osm_glPushMatrix;
static __typeof__(&glReadBuffer) mxb_osm_glReadBuffer;
static __typeof__(&glReadPixels) mxb_osm_glReadPixels;
static __typeof__(&glScissor) mxb_osm_glScissor;
static __typeof__(&glShadeModel) mxb_osm_glShadeModel;
static __typeof__(&glShaderSource) mxb_osm_glShaderSource;
static __typeof__(&glTexEnvfv) mxb_osm_glTexEnvfv;
static __typeof__(&glTexEnvi) mxb_osm_glTexEnvi;
static __typeof__(&glTexGenfv) mxb_osm_glTexGenfv;
static __typeof__(&glTexGeni) mxb_osm_glTexGeni;
static __typeof__(&glTexImage2D) mxb_osm_glTexImage2D;
static __typeof__(&glTexParameteri) mxb_osm_glTexParameteri;
static __typeof__(&glUniform1fv) mxb_osm_glUniform1fv;
static __typeof__(&glUniform1iv) mxb_osm_glUniform1iv;
static __typeof__(&glUniform2fv) mxb_osm_glUniform2fv;
static __typeof__(&glUniform2iv) mxb_osm_glUniform2iv;
static __typeof__(&glUniform3fv) mxb_osm_glUniform3fv;
static __typeof__(&glUniform3iv) mxb_osm_glUniform3iv;
static __typeof__(&glUniform4fv) mxb_osm_glUniform4fv;
static __typeof__(&glUniform4iv) mxb_osm_glUniform4iv;
static __typeof__(&glUniformMatrix2fv) mxb_osm_glUniformMatrix2fv;
static __typeof__(&glUniformMatrix3fv) mxb_osm_glUniformMatrix3fv;
static __typeof__(&glUniformMatrix4fv) mxb_osm_glUniformMatrix4fv;
static __typeof__(&glUseProgram) mxb_osm_glUseProgram;
static __typeof__(&glValidateProgram) mxb_osm_glValidateProgram;
static __typeof__(&glVertex3f) mxb_osm_glVertex3f;
static __typeof__(&glVertex3fv) mxb_osm_glVertex3fv;
static __typeof__(&glViewport) mxb_osm_glViewport;
static unsigned mxb_osmesa_loaded;
static int mxb_osmesa_load(void){
    unsigned count=0;
    mxb_osm_glActiveTexture=(__typeof__(&glActiveTexture))OSMesaGetProcAddress("glActiveTexture");
    if(!mxb_osm_glActiveTexture){fprintf(stderr,"MXB_OSMESA_MISSING glActiveTexture\n");return 0;}++count;
    mxb_osm_glAlphaFunc=(__typeof__(&glAlphaFunc))OSMesaGetProcAddress("glAlphaFunc");
    if(!mxb_osm_glAlphaFunc){fprintf(stderr,"MXB_OSMESA_MISSING glAlphaFunc\n");return 0;}++count;
    mxb_osm_glAttachShader=(__typeof__(&glAttachShader))OSMesaGetProcAddress("glAttachShader");
    if(!mxb_osm_glAttachShader){fprintf(stderr,"MXB_OSMESA_MISSING glAttachShader\n");return 0;}++count;
    mxb_osm_glBegin=(__typeof__(&glBegin))OSMesaGetProcAddress("glBegin");
    if(!mxb_osm_glBegin){fprintf(stderr,"MXB_OSMESA_MISSING glBegin\n");return 0;}++count;
    mxb_osm_glBindAttribLocation=(__typeof__(&glBindAttribLocation))OSMesaGetProcAddress("glBindAttribLocation");
    if(!mxb_osm_glBindAttribLocation){fprintf(stderr,"MXB_OSMESA_MISSING glBindAttribLocation\n");return 0;}++count;
    mxb_osm_glBindFramebufferEXT=(__typeof__(&glBindFramebufferEXT))OSMesaGetProcAddress("glBindFramebufferEXT");
    if(!mxb_osm_glBindFramebufferEXT)mxb_osm_glBindFramebufferEXT=(__typeof__(&glBindFramebufferEXT))OSMesaGetProcAddress("glBindFramebuffer");
    if(!mxb_osm_glBindFramebufferEXT){fprintf(stderr,"MXB_OSMESA_MISSING glBindFramebufferEXT\n");return 0;}++count;
    mxb_osm_glBindTexture=(__typeof__(&glBindTexture))OSMesaGetProcAddress("glBindTexture");
    if(!mxb_osm_glBindTexture){fprintf(stderr,"MXB_OSMESA_MISSING glBindTexture\n");return 0;}++count;
    mxb_osm_glBlendFunc=(__typeof__(&glBlendFunc))OSMesaGetProcAddress("glBlendFunc");
    if(!mxb_osm_glBlendFunc){fprintf(stderr,"MXB_OSMESA_MISSING glBlendFunc\n");return 0;}++count;
    mxb_osm_glCheckFramebufferStatusEXT=(__typeof__(&glCheckFramebufferStatusEXT))OSMesaGetProcAddress("glCheckFramebufferStatusEXT");
    if(!mxb_osm_glCheckFramebufferStatusEXT)mxb_osm_glCheckFramebufferStatusEXT=(__typeof__(&glCheckFramebufferStatusEXT))OSMesaGetProcAddress("glCheckFramebufferStatus");
    if(!mxb_osm_glCheckFramebufferStatusEXT){fprintf(stderr,"MXB_OSMESA_MISSING glCheckFramebufferStatusEXT\n");return 0;}++count;
    mxb_osm_glClear=(__typeof__(&glClear))OSMesaGetProcAddress("glClear");
    if(!mxb_osm_glClear){fprintf(stderr,"MXB_OSMESA_MISSING glClear\n");return 0;}++count;
    mxb_osm_glClearColor=(__typeof__(&glClearColor))OSMesaGetProcAddress("glClearColor");
    if(!mxb_osm_glClearColor){fprintf(stderr,"MXB_OSMESA_MISSING glClearColor\n");return 0;}++count;
    mxb_osm_glClientActiveTexture=(__typeof__(&glClientActiveTexture))OSMesaGetProcAddress("glClientActiveTexture");
    if(!mxb_osm_glClientActiveTexture){fprintf(stderr,"MXB_OSMESA_MISSING glClientActiveTexture\n");return 0;}++count;
    mxb_osm_glColor4f=(__typeof__(&glColor4f))OSMesaGetProcAddress("glColor4f");
    if(!mxb_osm_glColor4f){fprintf(stderr,"MXB_OSMESA_MISSING glColor4f\n");return 0;}++count;
    mxb_osm_glColor4fv=(__typeof__(&glColor4fv))OSMesaGetProcAddress("glColor4fv");
    if(!mxb_osm_glColor4fv){fprintf(stderr,"MXB_OSMESA_MISSING glColor4fv\n");return 0;}++count;
    mxb_osm_glColorMask=(__typeof__(&glColorMask))OSMesaGetProcAddress("glColorMask");
    if(!mxb_osm_glColorMask){fprintf(stderr,"MXB_OSMESA_MISSING glColorMask\n");return 0;}++count;
    mxb_osm_glColorMaterial=(__typeof__(&glColorMaterial))OSMesaGetProcAddress("glColorMaterial");
    if(!mxb_osm_glColorMaterial){fprintf(stderr,"MXB_OSMESA_MISSING glColorMaterial\n");return 0;}++count;
    mxb_osm_glCompileShader=(__typeof__(&glCompileShader))OSMesaGetProcAddress("glCompileShader");
    if(!mxb_osm_glCompileShader){fprintf(stderr,"MXB_OSMESA_MISSING glCompileShader\n");return 0;}++count;
    mxb_osm_glCreateProgram=(__typeof__(&glCreateProgram))OSMesaGetProcAddress("glCreateProgram");
    if(!mxb_osm_glCreateProgram){fprintf(stderr,"MXB_OSMESA_MISSING glCreateProgram\n");return 0;}++count;
    mxb_osm_glCreateShader=(__typeof__(&glCreateShader))OSMesaGetProcAddress("glCreateShader");
    if(!mxb_osm_glCreateShader){fprintf(stderr,"MXB_OSMESA_MISSING glCreateShader\n");return 0;}++count;
    mxb_osm_glCullFace=(__typeof__(&glCullFace))OSMesaGetProcAddress("glCullFace");
    if(!mxb_osm_glCullFace){fprintf(stderr,"MXB_OSMESA_MISSING glCullFace\n");return 0;}++count;
    mxb_osm_glDeleteFramebuffersEXT=(__typeof__(&glDeleteFramebuffersEXT))OSMesaGetProcAddress("glDeleteFramebuffersEXT");
    if(!mxb_osm_glDeleteFramebuffersEXT)mxb_osm_glDeleteFramebuffersEXT=(__typeof__(&glDeleteFramebuffersEXT))OSMesaGetProcAddress("glDeleteFramebuffers");
    if(!mxb_osm_glDeleteFramebuffersEXT){fprintf(stderr,"MXB_OSMESA_MISSING glDeleteFramebuffersEXT\n");return 0;}++count;
    mxb_osm_glDeleteProgram=(__typeof__(&glDeleteProgram))OSMesaGetProcAddress("glDeleteProgram");
    if(!mxb_osm_glDeleteProgram){fprintf(stderr,"MXB_OSMESA_MISSING glDeleteProgram\n");return 0;}++count;
    mxb_osm_glDeleteShader=(__typeof__(&glDeleteShader))OSMesaGetProcAddress("glDeleteShader");
    if(!mxb_osm_glDeleteShader){fprintf(stderr,"MXB_OSMESA_MISSING glDeleteShader\n");return 0;}++count;
    mxb_osm_glDeleteTextures=(__typeof__(&glDeleteTextures))OSMesaGetProcAddress("glDeleteTextures");
    if(!mxb_osm_glDeleteTextures){fprintf(stderr,"MXB_OSMESA_MISSING glDeleteTextures\n");return 0;}++count;
    mxb_osm_glDepthFunc=(__typeof__(&glDepthFunc))OSMesaGetProcAddress("glDepthFunc");
    if(!mxb_osm_glDepthFunc){fprintf(stderr,"MXB_OSMESA_MISSING glDepthFunc\n");return 0;}++count;
    mxb_osm_glDepthMask=(__typeof__(&glDepthMask))OSMesaGetProcAddress("glDepthMask");
    if(!mxb_osm_glDepthMask){fprintf(stderr,"MXB_OSMESA_MISSING glDepthMask\n");return 0;}++count;
    mxb_osm_glDetachShader=(__typeof__(&glDetachShader))OSMesaGetProcAddress("glDetachShader");
    if(!mxb_osm_glDetachShader){fprintf(stderr,"MXB_OSMESA_MISSING glDetachShader\n");return 0;}++count;
    mxb_osm_glDisable=(__typeof__(&glDisable))OSMesaGetProcAddress("glDisable");
    if(!mxb_osm_glDisable){fprintf(stderr,"MXB_OSMESA_MISSING glDisable\n");return 0;}++count;
    mxb_osm_glDrawBuffers=(__typeof__(&glDrawBuffers))OSMesaGetProcAddress("glDrawBuffers");
    if(!mxb_osm_glDrawBuffers){fprintf(stderr,"MXB_OSMESA_MISSING glDrawBuffers\n");return 0;}++count;
    mxb_osm_glEnable=(__typeof__(&glEnable))OSMesaGetProcAddress("glEnable");
    if(!mxb_osm_glEnable){fprintf(stderr,"MXB_OSMESA_MISSING glEnable\n");return 0;}++count;
    mxb_osm_glEnd=(__typeof__(&glEnd))OSMesaGetProcAddress("glEnd");
    if(!mxb_osm_glEnd){fprintf(stderr,"MXB_OSMESA_MISSING glEnd\n");return 0;}++count;
    mxb_osm_glFogf=(__typeof__(&glFogf))OSMesaGetProcAddress("glFogf");
    if(!mxb_osm_glFogf){fprintf(stderr,"MXB_OSMESA_MISSING glFogf\n");return 0;}++count;
    mxb_osm_glFogfv=(__typeof__(&glFogfv))OSMesaGetProcAddress("glFogfv");
    if(!mxb_osm_glFogfv){fprintf(stderr,"MXB_OSMESA_MISSING glFogfv\n");return 0;}++count;
    mxb_osm_glFogi=(__typeof__(&glFogi))OSMesaGetProcAddress("glFogi");
    if(!mxb_osm_glFogi){fprintf(stderr,"MXB_OSMESA_MISSING glFogi\n");return 0;}++count;
    mxb_osm_glFramebufferTexture2DEXT=(__typeof__(&glFramebufferTexture2DEXT))OSMesaGetProcAddress("glFramebufferTexture2DEXT");
    if(!mxb_osm_glFramebufferTexture2DEXT)mxb_osm_glFramebufferTexture2DEXT=(__typeof__(&glFramebufferTexture2DEXT))OSMesaGetProcAddress("glFramebufferTexture2D");
    if(!mxb_osm_glFramebufferTexture2DEXT){fprintf(stderr,"MXB_OSMESA_MISSING glFramebufferTexture2DEXT\n");return 0;}++count;
    mxb_osm_glFrontFace=(__typeof__(&glFrontFace))OSMesaGetProcAddress("glFrontFace");
    if(!mxb_osm_glFrontFace){fprintf(stderr,"MXB_OSMESA_MISSING glFrontFace\n");return 0;}++count;
    mxb_osm_glGenFramebuffersEXT=(__typeof__(&glGenFramebuffersEXT))OSMesaGetProcAddress("glGenFramebuffersEXT");
    if(!mxb_osm_glGenFramebuffersEXT)mxb_osm_glGenFramebuffersEXT=(__typeof__(&glGenFramebuffersEXT))OSMesaGetProcAddress("glGenFramebuffers");
    if(!mxb_osm_glGenFramebuffersEXT){fprintf(stderr,"MXB_OSMESA_MISSING glGenFramebuffersEXT\n");return 0;}++count;
    mxb_osm_glGenTextures=(__typeof__(&glGenTextures))OSMesaGetProcAddress("glGenTextures");
    if(!mxb_osm_glGenTextures){fprintf(stderr,"MXB_OSMESA_MISSING glGenTextures\n");return 0;}++count;
    mxb_osm_glGetActiveAttrib=(__typeof__(&glGetActiveAttrib))OSMesaGetProcAddress("glGetActiveAttrib");
    if(!mxb_osm_glGetActiveAttrib){fprintf(stderr,"MXB_OSMESA_MISSING glGetActiveAttrib\n");return 0;}++count;
    mxb_osm_glGetActiveUniform=(__typeof__(&glGetActiveUniform))OSMesaGetProcAddress("glGetActiveUniform");
    if(!mxb_osm_glGetActiveUniform){fprintf(stderr,"MXB_OSMESA_MISSING glGetActiveUniform\n");return 0;}++count;
    mxb_osm_glGetAttachedShaders=(__typeof__(&glGetAttachedShaders))OSMesaGetProcAddress("glGetAttachedShaders");
    if(!mxb_osm_glGetAttachedShaders){fprintf(stderr,"MXB_OSMESA_MISSING glGetAttachedShaders\n");return 0;}++count;
    mxb_osm_glGetAttribLocation=(__typeof__(&glGetAttribLocation))OSMesaGetProcAddress("glGetAttribLocation");
    if(!mxb_osm_glGetAttribLocation){fprintf(stderr,"MXB_OSMESA_MISSING glGetAttribLocation\n");return 0;}++count;
    mxb_osm_glGetError=(__typeof__(&glGetError))OSMesaGetProcAddress("glGetError");
    if(!mxb_osm_glGetError){fprintf(stderr,"MXB_OSMESA_MISSING glGetError\n");return 0;}++count;
    mxb_osm_glGetIntegerv=(__typeof__(&glGetIntegerv))OSMesaGetProcAddress("glGetIntegerv");
    if(!mxb_osm_glGetIntegerv){fprintf(stderr,"MXB_OSMESA_MISSING glGetIntegerv\n");return 0;}++count;
    mxb_osm_glGetProgramInfoLog=(__typeof__(&glGetProgramInfoLog))OSMesaGetProcAddress("glGetProgramInfoLog");
    if(!mxb_osm_glGetProgramInfoLog){fprintf(stderr,"MXB_OSMESA_MISSING glGetProgramInfoLog\n");return 0;}++count;
    mxb_osm_glGetProgramiv=(__typeof__(&glGetProgramiv))OSMesaGetProcAddress("glGetProgramiv");
    if(!mxb_osm_glGetProgramiv){fprintf(stderr,"MXB_OSMESA_MISSING glGetProgramiv\n");return 0;}++count;
    mxb_osm_glGetShaderInfoLog=(__typeof__(&glGetShaderInfoLog))OSMesaGetProcAddress("glGetShaderInfoLog");
    if(!mxb_osm_glGetShaderInfoLog){fprintf(stderr,"MXB_OSMESA_MISSING glGetShaderInfoLog\n");return 0;}++count;
    mxb_osm_glGetShaderSource=(__typeof__(&glGetShaderSource))OSMesaGetProcAddress("glGetShaderSource");
    if(!mxb_osm_glGetShaderSource){fprintf(stderr,"MXB_OSMESA_MISSING glGetShaderSource\n");return 0;}++count;
    mxb_osm_glGetShaderiv=(__typeof__(&glGetShaderiv))OSMesaGetProcAddress("glGetShaderiv");
    if(!mxb_osm_glGetShaderiv){fprintf(stderr,"MXB_OSMESA_MISSING glGetShaderiv\n");return 0;}++count;
    mxb_osm_glGetString=(__typeof__(&glGetString))OSMesaGetProcAddress("glGetString");
    if(!mxb_osm_glGetString){fprintf(stderr,"MXB_OSMESA_MISSING glGetString\n");return 0;}++count;
    mxb_osm_glGetUniformLocation=(__typeof__(&glGetUniformLocation))OSMesaGetProcAddress("glGetUniformLocation");
    if(!mxb_osm_glGetUniformLocation){fprintf(stderr,"MXB_OSMESA_MISSING glGetUniformLocation\n");return 0;}++count;
    mxb_osm_glGetUniformfv=(__typeof__(&glGetUniformfv))OSMesaGetProcAddress("glGetUniformfv");
    if(!mxb_osm_glGetUniformfv){fprintf(stderr,"MXB_OSMESA_MISSING glGetUniformfv\n");return 0;}++count;
    mxb_osm_glIsProgram=(__typeof__(&glIsProgram))OSMesaGetProcAddress("glIsProgram");
    if(!mxb_osm_glIsProgram){fprintf(stderr,"MXB_OSMESA_MISSING glIsProgram\n");return 0;}++count;
    mxb_osm_glIsShader=(__typeof__(&glIsShader))OSMesaGetProcAddress("glIsShader");
    if(!mxb_osm_glIsShader){fprintf(stderr,"MXB_OSMESA_MISSING glIsShader\n");return 0;}++count;
    mxb_osm_glLightModelfv=(__typeof__(&glLightModelfv))OSMesaGetProcAddress("glLightModelfv");
    if(!mxb_osm_glLightModelfv){fprintf(stderr,"MXB_OSMESA_MISSING glLightModelfv\n");return 0;}++count;
    mxb_osm_glLightModeli=(__typeof__(&glLightModeli))OSMesaGetProcAddress("glLightModeli");
    if(!mxb_osm_glLightModeli){fprintf(stderr,"MXB_OSMESA_MISSING glLightModeli\n");return 0;}++count;
    mxb_osm_glLightf=(__typeof__(&glLightf))OSMesaGetProcAddress("glLightf");
    if(!mxb_osm_glLightf){fprintf(stderr,"MXB_OSMESA_MISSING glLightf\n");return 0;}++count;
    mxb_osm_glLightfv=(__typeof__(&glLightfv))OSMesaGetProcAddress("glLightfv");
    if(!mxb_osm_glLightfv){fprintf(stderr,"MXB_OSMESA_MISSING glLightfv\n");return 0;}++count;
    mxb_osm_glLineWidth=(__typeof__(&glLineWidth))OSMesaGetProcAddress("glLineWidth");
    if(!mxb_osm_glLineWidth){fprintf(stderr,"MXB_OSMESA_MISSING glLineWidth\n");return 0;}++count;
    mxb_osm_glLinkProgram=(__typeof__(&glLinkProgram))OSMesaGetProcAddress("glLinkProgram");
    if(!mxb_osm_glLinkProgram){fprintf(stderr,"MXB_OSMESA_MISSING glLinkProgram\n");return 0;}++count;
    mxb_osm_glLoadIdentity=(__typeof__(&glLoadIdentity))OSMesaGetProcAddress("glLoadIdentity");
    if(!mxb_osm_glLoadIdentity){fprintf(stderr,"MXB_OSMESA_MISSING glLoadIdentity\n");return 0;}++count;
    mxb_osm_glLoadMatrixf=(__typeof__(&glLoadMatrixf))OSMesaGetProcAddress("glLoadMatrixf");
    if(!mxb_osm_glLoadMatrixf){fprintf(stderr,"MXB_OSMESA_MISSING glLoadMatrixf\n");return 0;}++count;
    mxb_osm_glMaterialf=(__typeof__(&glMaterialf))OSMesaGetProcAddress("glMaterialf");
    if(!mxb_osm_glMaterialf){fprintf(stderr,"MXB_OSMESA_MISSING glMaterialf\n");return 0;}++count;
    mxb_osm_glMaterialfv=(__typeof__(&glMaterialfv))OSMesaGetProcAddress("glMaterialfv");
    if(!mxb_osm_glMaterialfv){fprintf(stderr,"MXB_OSMESA_MISSING glMaterialfv\n");return 0;}++count;
    mxb_osm_glMatrixMode=(__typeof__(&glMatrixMode))OSMesaGetProcAddress("glMatrixMode");
    if(!mxb_osm_glMatrixMode){fprintf(stderr,"MXB_OSMESA_MISSING glMatrixMode\n");return 0;}++count;
    mxb_osm_glMultiTexCoord2fv=(__typeof__(&glMultiTexCoord2fv))OSMesaGetProcAddress("glMultiTexCoord2fv");
    if(!mxb_osm_glMultiTexCoord2fv){fprintf(stderr,"MXB_OSMESA_MISSING glMultiTexCoord2fv\n");return 0;}++count;
    mxb_osm_glNormal3fv=(__typeof__(&glNormal3fv))OSMesaGetProcAddress("glNormal3fv");
    if(!mxb_osm_glNormal3fv){fprintf(stderr,"MXB_OSMESA_MISSING glNormal3fv\n");return 0;}++count;
    mxb_osm_glPixelStorei=(__typeof__(&glPixelStorei))OSMesaGetProcAddress("glPixelStorei");
    if(!mxb_osm_glPixelStorei){fprintf(stderr,"MXB_OSMESA_MISSING glPixelStorei\n");return 0;}++count;
    mxb_osm_glPolygonMode=(__typeof__(&glPolygonMode))OSMesaGetProcAddress("glPolygonMode");
    if(!mxb_osm_glPolygonMode){fprintf(stderr,"MXB_OSMESA_MISSING glPolygonMode\n");return 0;}++count;
    mxb_osm_glPopAttrib=(__typeof__(&glPopAttrib))OSMesaGetProcAddress("glPopAttrib");
    if(!mxb_osm_glPopAttrib){fprintf(stderr,"MXB_OSMESA_MISSING glPopAttrib\n");return 0;}++count;
    mxb_osm_glPopClientAttrib=(__typeof__(&glPopClientAttrib))OSMesaGetProcAddress("glPopClientAttrib");
    if(!mxb_osm_glPopClientAttrib){fprintf(stderr,"MXB_OSMESA_MISSING glPopClientAttrib\n");return 0;}++count;
    mxb_osm_glPopMatrix=(__typeof__(&glPopMatrix))OSMesaGetProcAddress("glPopMatrix");
    if(!mxb_osm_glPopMatrix){fprintf(stderr,"MXB_OSMESA_MISSING glPopMatrix\n");return 0;}++count;
    mxb_osm_glPushAttrib=(__typeof__(&glPushAttrib))OSMesaGetProcAddress("glPushAttrib");
    if(!mxb_osm_glPushAttrib){fprintf(stderr,"MXB_OSMESA_MISSING glPushAttrib\n");return 0;}++count;
    mxb_osm_glPushClientAttrib=(__typeof__(&glPushClientAttrib))OSMesaGetProcAddress("glPushClientAttrib");
    if(!mxb_osm_glPushClientAttrib){fprintf(stderr,"MXB_OSMESA_MISSING glPushClientAttrib\n");return 0;}++count;
    mxb_osm_glPushMatrix=(__typeof__(&glPushMatrix))OSMesaGetProcAddress("glPushMatrix");
    if(!mxb_osm_glPushMatrix){fprintf(stderr,"MXB_OSMESA_MISSING glPushMatrix\n");return 0;}++count;
    mxb_osm_glReadBuffer=(__typeof__(&glReadBuffer))OSMesaGetProcAddress("glReadBuffer");
    if(!mxb_osm_glReadBuffer){fprintf(stderr,"MXB_OSMESA_MISSING glReadBuffer\n");return 0;}++count;
    mxb_osm_glReadPixels=(__typeof__(&glReadPixels))OSMesaGetProcAddress("glReadPixels");
    if(!mxb_osm_glReadPixels){fprintf(stderr,"MXB_OSMESA_MISSING glReadPixels\n");return 0;}++count;
    mxb_osm_glScissor=(__typeof__(&glScissor))OSMesaGetProcAddress("glScissor");
    if(!mxb_osm_glScissor){fprintf(stderr,"MXB_OSMESA_MISSING glScissor\n");return 0;}++count;
    mxb_osm_glShadeModel=(__typeof__(&glShadeModel))OSMesaGetProcAddress("glShadeModel");
    if(!mxb_osm_glShadeModel){fprintf(stderr,"MXB_OSMESA_MISSING glShadeModel\n");return 0;}++count;
    mxb_osm_glShaderSource=(__typeof__(&glShaderSource))OSMesaGetProcAddress("glShaderSource");
    if(!mxb_osm_glShaderSource){fprintf(stderr,"MXB_OSMESA_MISSING glShaderSource\n");return 0;}++count;
    mxb_osm_glTexEnvfv=(__typeof__(&glTexEnvfv))OSMesaGetProcAddress("glTexEnvfv");
    if(!mxb_osm_glTexEnvfv){fprintf(stderr,"MXB_OSMESA_MISSING glTexEnvfv\n");return 0;}++count;
    mxb_osm_glTexEnvi=(__typeof__(&glTexEnvi))OSMesaGetProcAddress("glTexEnvi");
    if(!mxb_osm_glTexEnvi){fprintf(stderr,"MXB_OSMESA_MISSING glTexEnvi\n");return 0;}++count;
    mxb_osm_glTexGenfv=(__typeof__(&glTexGenfv))OSMesaGetProcAddress("glTexGenfv");
    if(!mxb_osm_glTexGenfv){fprintf(stderr,"MXB_OSMESA_MISSING glTexGenfv\n");return 0;}++count;
    mxb_osm_glTexGeni=(__typeof__(&glTexGeni))OSMesaGetProcAddress("glTexGeni");
    if(!mxb_osm_glTexGeni){fprintf(stderr,"MXB_OSMESA_MISSING glTexGeni\n");return 0;}++count;
    mxb_osm_glTexImage2D=(__typeof__(&glTexImage2D))OSMesaGetProcAddress("glTexImage2D");
    if(!mxb_osm_glTexImage2D){fprintf(stderr,"MXB_OSMESA_MISSING glTexImage2D\n");return 0;}++count;
    mxb_osm_glTexParameteri=(__typeof__(&glTexParameteri))OSMesaGetProcAddress("glTexParameteri");
    if(!mxb_osm_glTexParameteri){fprintf(stderr,"MXB_OSMESA_MISSING glTexParameteri\n");return 0;}++count;
    mxb_osm_glUniform1fv=(__typeof__(&glUniform1fv))OSMesaGetProcAddress("glUniform1fv");
    if(!mxb_osm_glUniform1fv){fprintf(stderr,"MXB_OSMESA_MISSING glUniform1fv\n");return 0;}++count;
    mxb_osm_glUniform1iv=(__typeof__(&glUniform1iv))OSMesaGetProcAddress("glUniform1iv");
    if(!mxb_osm_glUniform1iv){fprintf(stderr,"MXB_OSMESA_MISSING glUniform1iv\n");return 0;}++count;
    mxb_osm_glUniform2fv=(__typeof__(&glUniform2fv))OSMesaGetProcAddress("glUniform2fv");
    if(!mxb_osm_glUniform2fv){fprintf(stderr,"MXB_OSMESA_MISSING glUniform2fv\n");return 0;}++count;
    mxb_osm_glUniform2iv=(__typeof__(&glUniform2iv))OSMesaGetProcAddress("glUniform2iv");
    if(!mxb_osm_glUniform2iv){fprintf(stderr,"MXB_OSMESA_MISSING glUniform2iv\n");return 0;}++count;
    mxb_osm_glUniform3fv=(__typeof__(&glUniform3fv))OSMesaGetProcAddress("glUniform3fv");
    if(!mxb_osm_glUniform3fv){fprintf(stderr,"MXB_OSMESA_MISSING glUniform3fv\n");return 0;}++count;
    mxb_osm_glUniform3iv=(__typeof__(&glUniform3iv))OSMesaGetProcAddress("glUniform3iv");
    if(!mxb_osm_glUniform3iv){fprintf(stderr,"MXB_OSMESA_MISSING glUniform3iv\n");return 0;}++count;
    mxb_osm_glUniform4fv=(__typeof__(&glUniform4fv))OSMesaGetProcAddress("glUniform4fv");
    if(!mxb_osm_glUniform4fv){fprintf(stderr,"MXB_OSMESA_MISSING glUniform4fv\n");return 0;}++count;
    mxb_osm_glUniform4iv=(__typeof__(&glUniform4iv))OSMesaGetProcAddress("glUniform4iv");
    if(!mxb_osm_glUniform4iv){fprintf(stderr,"MXB_OSMESA_MISSING glUniform4iv\n");return 0;}++count;
    mxb_osm_glUniformMatrix2fv=(__typeof__(&glUniformMatrix2fv))OSMesaGetProcAddress("glUniformMatrix2fv");
    if(!mxb_osm_glUniformMatrix2fv){fprintf(stderr,"MXB_OSMESA_MISSING glUniformMatrix2fv\n");return 0;}++count;
    mxb_osm_glUniformMatrix3fv=(__typeof__(&glUniformMatrix3fv))OSMesaGetProcAddress("glUniformMatrix3fv");
    if(!mxb_osm_glUniformMatrix3fv){fprintf(stderr,"MXB_OSMESA_MISSING glUniformMatrix3fv\n");return 0;}++count;
    mxb_osm_glUniformMatrix4fv=(__typeof__(&glUniformMatrix4fv))OSMesaGetProcAddress("glUniformMatrix4fv");
    if(!mxb_osm_glUniformMatrix4fv){fprintf(stderr,"MXB_OSMESA_MISSING glUniformMatrix4fv\n");return 0;}++count;
    mxb_osm_glUseProgram=(__typeof__(&glUseProgram))OSMesaGetProcAddress("glUseProgram");
    if(!mxb_osm_glUseProgram){fprintf(stderr,"MXB_OSMESA_MISSING glUseProgram\n");return 0;}++count;
    mxb_osm_glValidateProgram=(__typeof__(&glValidateProgram))OSMesaGetProcAddress("glValidateProgram");
    if(!mxb_osm_glValidateProgram){fprintf(stderr,"MXB_OSMESA_MISSING glValidateProgram\n");return 0;}++count;
    mxb_osm_glVertex3f=(__typeof__(&glVertex3f))OSMesaGetProcAddress("glVertex3f");
    if(!mxb_osm_glVertex3f){fprintf(stderr,"MXB_OSMESA_MISSING glVertex3f\n");return 0;}++count;
    mxb_osm_glVertex3fv=(__typeof__(&glVertex3fv))OSMesaGetProcAddress("glVertex3fv");
    if(!mxb_osm_glVertex3fv){fprintf(stderr,"MXB_OSMESA_MISSING glVertex3fv\n");return 0;}++count;
    mxb_osm_glViewport=(__typeof__(&glViewport))OSMesaGetProcAddress("glViewport");
    if(!mxb_osm_glViewport){fprintf(stderr,"MXB_OSMESA_MISSING glViewport\n");return 0;}++count;
    mxb_osmesa_loaded=count;
    printf("MXB_OSMESA_RESOLVED %u/102\n",count);
    return count==102;
}
static inline void mxb_gl_context_destroy(MXBHostGL *g){
    if(!g)return;
    if(mxb_gl_active==g){mxb_gl_active=NULL;mxb_osmesa_loaded=0;}
    if(g->context)OSMesaDestroyContext(g->context);
    free(g->pixels);free(g);
}
static inline int mxb_gl_context_current(MXBHostGL *g){
    if(!g||!g->context||!g->pixels)return 0;
    if(OSMesaGetCurrentContext()!=g->context&&!OSMesaMakeCurrent(g->context,g->pixels,GL_UNSIGNED_BYTE,64,64))return 0;
    if(mxb_gl_active!=g){if(!mxb_osmesa_load())return 0;mxb_gl_active=g;}
    return 1;
}
static inline MXBHostGL *mxb_gl_context_create(void){
    MXBHostGL *g=calloc(1,sizeof *g);if(!g)return NULL;
    const int attrs[]={OSMESA_FORMAT,OSMESA_RGBA,OSMESA_DEPTH_BITS,24,OSMESA_STENCIL_BITS,8,
        OSMESA_PROFILE,OSMESA_COMPAT_PROFILE,OSMESA_CONTEXT_MAJOR_VERSION,2,OSMESA_CONTEXT_MINOR_VERSION,1,0};
    g->context=OSMesaCreateContextAttribs(attrs,NULL);
    g->pixels=calloc(64*64,4);
    if(!mxb_gl_context_current(g))goto fail;
    const GLubyte *version=mxb_osm_glGetString(GL_VERSION),*renderer=mxb_osm_glGetString(GL_RENDERER);
    if(!version||strstr((const char*)version,"OpenGL ES"))goto fail;
    mxb_osm_glMatrixMode(GL_MODELVIEW);mxb_osm_glLoadIdentity();
    if(mxb_osm_glGetError()!=GL_NO_ERROR)goto fail;
    printf("HOST_GL_CONTEXT backend=osmesa version=%s renderer=%s\n",version,renderer?renderer:(const GLubyte*)"unknown");
    return g;
fail:
    mxb_gl_context_destroy(g);return NULL;
}
#define MXB_GL_BACKEND "osmesa"
#define glActiveTexture mxb_osm_glActiveTexture
#define glAlphaFunc mxb_osm_glAlphaFunc
#define glAttachShader mxb_osm_glAttachShader
#define glBegin mxb_osm_glBegin
#define glBindAttribLocation mxb_osm_glBindAttribLocation
#define glBindFramebufferEXT mxb_osm_glBindFramebufferEXT
#define glBindTexture mxb_osm_glBindTexture
#define glBlendFunc mxb_osm_glBlendFunc
#define glCheckFramebufferStatusEXT mxb_osm_glCheckFramebufferStatusEXT
#define glClear mxb_osm_glClear
#define glClearColor mxb_osm_glClearColor
#define glClientActiveTexture mxb_osm_glClientActiveTexture
#define glColor4f mxb_osm_glColor4f
#define glColor4fv mxb_osm_glColor4fv
#define glColorMask mxb_osm_glColorMask
#define glColorMaterial mxb_osm_glColorMaterial
#define glCompileShader mxb_osm_glCompileShader
#define glCreateProgram mxb_osm_glCreateProgram
#define glCreateShader mxb_osm_glCreateShader
#define glCullFace mxb_osm_glCullFace
#define glDeleteFramebuffersEXT mxb_osm_glDeleteFramebuffersEXT
#define glDeleteProgram mxb_osm_glDeleteProgram
#define glDeleteShader mxb_osm_glDeleteShader
#define glDeleteTextures mxb_osm_glDeleteTextures
#define glDepthFunc mxb_osm_glDepthFunc
#define glDepthMask mxb_osm_glDepthMask
#define glDetachShader mxb_osm_glDetachShader
#define glDisable mxb_osm_glDisable
#define glDrawBuffers mxb_osm_glDrawBuffers
#define glEnable mxb_osm_glEnable
#define glEnd mxb_osm_glEnd
#define glFogf mxb_osm_glFogf
#define glFogfv mxb_osm_glFogfv
#define glFogi mxb_osm_glFogi
#define glFramebufferTexture2DEXT mxb_osm_glFramebufferTexture2DEXT
#define glFrontFace mxb_osm_glFrontFace
#define glGenFramebuffersEXT mxb_osm_glGenFramebuffersEXT
#define glGenTextures mxb_osm_glGenTextures
#define glGetActiveAttrib mxb_osm_glGetActiveAttrib
#define glGetActiveUniform mxb_osm_glGetActiveUniform
#define glGetAttachedShaders mxb_osm_glGetAttachedShaders
#define glGetAttribLocation mxb_osm_glGetAttribLocation
#define glGetError mxb_osm_glGetError
#define glGetIntegerv mxb_osm_glGetIntegerv
#define glGetProgramInfoLog mxb_osm_glGetProgramInfoLog
#define glGetProgramiv mxb_osm_glGetProgramiv
#define glGetShaderInfoLog mxb_osm_glGetShaderInfoLog
#define glGetShaderSource mxb_osm_glGetShaderSource
#define glGetShaderiv mxb_osm_glGetShaderiv
#define glGetString mxb_osm_glGetString
#define glGetUniformLocation mxb_osm_glGetUniformLocation
#define glGetUniformfv mxb_osm_glGetUniformfv
#define glIsProgram mxb_osm_glIsProgram
#define glIsShader mxb_osm_glIsShader
#define glLightModelfv mxb_osm_glLightModelfv
#define glLightModeli mxb_osm_glLightModeli
#define glLightf mxb_osm_glLightf
#define glLightfv mxb_osm_glLightfv
#define glLineWidth mxb_osm_glLineWidth
#define glLinkProgram mxb_osm_glLinkProgram
#define glLoadIdentity mxb_osm_glLoadIdentity
#define glLoadMatrixf mxb_osm_glLoadMatrixf
#define glMaterialf mxb_osm_glMaterialf
#define glMaterialfv mxb_osm_glMaterialfv
#define glMatrixMode mxb_osm_glMatrixMode
#define glMultiTexCoord2fv mxb_osm_glMultiTexCoord2fv
#define glNormal3fv mxb_osm_glNormal3fv
#define glPixelStorei mxb_osm_glPixelStorei
#define glPolygonMode mxb_osm_glPolygonMode
#define glPopAttrib mxb_osm_glPopAttrib
#define glPopClientAttrib mxb_osm_glPopClientAttrib
#define glPopMatrix mxb_osm_glPopMatrix
#define glPushAttrib mxb_osm_glPushAttrib
#define glPushClientAttrib mxb_osm_glPushClientAttrib
#define glPushMatrix mxb_osm_glPushMatrix
#define glReadBuffer mxb_osm_glReadBuffer
#define glReadPixels mxb_osm_glReadPixels
#define glScissor mxb_osm_glScissor
#define glShadeModel mxb_osm_glShadeModel
#define glShaderSource mxb_osm_glShaderSource
#define glTexEnvfv mxb_osm_glTexEnvfv
#define glTexEnvi mxb_osm_glTexEnvi
#define glTexGenfv mxb_osm_glTexGenfv
#define glTexGeni mxb_osm_glTexGeni
#define glTexImage2D mxb_osm_glTexImage2D
#define glTexParameteri mxb_osm_glTexParameteri
#define glUniform1fv mxb_osm_glUniform1fv
#define glUniform1iv mxb_osm_glUniform1iv
#define glUniform2fv mxb_osm_glUniform2fv
#define glUniform2iv mxb_osm_glUniform2iv
#define glUniform3fv mxb_osm_glUniform3fv
#define glUniform3iv mxb_osm_glUniform3iv
#define glUniform4fv mxb_osm_glUniform4fv
#define glUniform4iv mxb_osm_glUniform4iv
#define glUniformMatrix2fv mxb_osm_glUniformMatrix2fv
#define glUniformMatrix3fv mxb_osm_glUniformMatrix3fv
#define glUniformMatrix4fv mxb_osm_glUniformMatrix4fv
#define glUseProgram mxb_osm_glUseProgram
#define glValidateProgram mxb_osm_glValidateProgram
#define glVertex3f mxb_osm_glVertex3f
#define glVertex3fv mxb_osm_glVertex3fv
#define glViewport mxb_osm_glViewport
#endif
