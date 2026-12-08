#include "mxb_session_osmesa.h"
static GLuint compile_shader(GLenum type,const char *src){
    GLuint s=glCreateShader(type);if(!s)return 0;
    glShaderSource(s,1,&src,NULL);glCompileShader(s);
    GLint ok=0;glGetShaderiv(s,GL_COMPILE_STATUS,&ok);
    if(!ok){glDeleteShader(s);return 0;}return s;
}
static void triangle(void){
    glBegin(GL_TRIANGLES);glVertex3f(-.8f,-.8f,0);glVertex3f(.8f,-.8f,0);glVertex3f(0,.8f,0);glEnd();
}
int mxb_host_gl_smoke(unsigned *resolved){
    MXBHostGL *g=mxb_gl_context_create();
    if(!g)return 1;
    *resolved=mxb_osmesa_loaded;
    int rc=2;GLuint v=0,f=0,p=0,t=0,b=0;
    const char *vs="#version 120\nvoid main(){gl_Position=gl_Vertex;}";
    const char *fs="#version 120\nuniform vec4 tint;void main(){gl_FragColor=tint;}";
    v=compile_shader(GL_VERTEX_SHADER,vs);f=compile_shader(GL_FRAGMENT_SHADER,fs);
    if(!v||!f)goto done;
    p=glCreateProgram();glAttachShader(p,v);glAttachShader(p,f);glLinkProgram(p);
    GLint ok=0;glGetProgramiv(p,GL_LINK_STATUS,&ok);if(!ok){rc=3;goto done;}
    glUseProgram(p);
    GLint tint=glGetUniformLocation(p,"tint");float blue[]={0,0,1,1},actual[4]={0};
    if(tint<0){rc=4;goto done;}
    glUniform4fv(tint,1,blue);glGetUniformfv(p,tint,actual);
    if(actual[2]!=1){rc=5;goto done;}
    glGenTextures(1,&t);glBindTexture(GL_TEXTURE_2D,t);
    glTexParameteri(GL_TEXTURE_2D,GL_TEXTURE_MIN_FILTER,GL_NEAREST);
    glTexParameteri(GL_TEXTURE_2D,GL_TEXTURE_MAG_FILTER,GL_NEAREST);
    glTexImage2D(GL_TEXTURE_2D,0,GL_RGBA8,32,32,0,GL_RGBA,GL_UNSIGNED_BYTE,NULL);
    glGenFramebuffersEXT(1,&b);glBindFramebufferEXT(GL_FRAMEBUFFER_EXT,b);
    glFramebufferTexture2DEXT(GL_FRAMEBUFFER_EXT,GL_COLOR_ATTACHMENT0_EXT,GL_TEXTURE_2D,t,0);
    if(glCheckFramebufferStatusEXT(GL_FRAMEBUFFER_EXT)!=GL_FRAMEBUFFER_COMPLETE_EXT){rc=6;goto done;}
    glViewport(0,0,32,32);glClearColor(1,0,0,1);glClear(GL_COLOR_BUFFER_BIT);triangle();
    unsigned char px[4]={0};glReadPixels(16,16,1,1,GL_RGBA,GL_UNSIGNED_BYTE,px);
    if(px[0]>4||px[1]>4||px[2]<251||glGetError()!=GL_NO_ERROR){rc=7;goto done;}
    glUseProgram(0);glClear(GL_COLOR_BUFFER_BIT);
    glMatrixMode(GL_PROJECTION);glLoadIdentity();glMatrixMode(GL_MODELVIEW);glLoadIdentity();
    glColor4f(0,1,0,1);triangle();glReadPixels(16,16,1,1,GL_RGBA,GL_UNSIGNED_BYTE,px);
    if(px[0]>4||px[1]<251||px[2]>4||glGetError()!=GL_NO_ERROR){rc=8;goto done;}
    rc=0;
done:
    glUseProgram(0);glBindFramebufferEXT(GL_FRAMEBUFFER_EXT,0);
    if(b)glDeleteFramebuffersEXT(1,&b);if(t)glDeleteTextures(1,&t);
    if(p)glDeleteProgram(p);if(v)glDeleteShader(v);if(f)glDeleteShader(f);
    mxb_gl_context_destroy(g);
    return rc;
}
