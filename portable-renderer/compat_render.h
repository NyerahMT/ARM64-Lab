/* Independently authored OpenGL compatibility policy, shared by host and
 * device renderers. No application-specific data or executable content. */
#ifndef COMPAT_RENDER_H
#define COMPAT_RENDER_H
typedef struct {double x,y,w,h,z0,z1;} CompatViewport;
typedef struct {double x,y,w,h;} CompatRect;
static inline CompatRect compat_aspect_fit(double dw,double dh,unsigned gw,unsigned gh){
 if(dw<=0||dh<=0||!gw||!gh)return (CompatRect){0,0,0,0};
 double w=dw,h=dh;
 if(w/h>(double)gw/gh)w=h*gw/gh;else h=w*gh/gw;
 return (CompatRect){(dw-w)/2,(dh-h)/2,w,h};
}
static inline int compat_viewport(CompatViewport*out,CompatRect fit,int offscreen,unsigned tw,unsigned th,const int *rect){
 if(!out||!tw||!th||!rect||rect[2]<0||rect[3]<0)return 0;
 if(offscreen)*out=(CompatViewport){rect[0],rect[1],rect[2],rect[3],0,1};
 else *out=(CompatViewport){fit.x+rect[0]*fit.w/tw,fit.y+((double)th-rect[1]-rect[3])*fit.h/th,rect[2]*fit.w/tw,rect[3]*fit.h/th,0,1};
 return 1;
}
static inline unsigned compat_winding(unsigned gl_front,int offscreen){
 return gl_front==0x901?(offscreen?1:0):(offscreen?0:1);
}
static inline unsigned compat_blend_factor(unsigned gl){
 switch(gl){
 case 0:return 0;case 1:return 1;case 0x300:return 2;case 0x301:return 3;
 case 0x302:return 4;case 0x303:return 5;case 0x306:return 6;case 0x307:return 7;
 case 0x304:return 8;case 0x305:return 9;default:return ~0u;
 }
}
static inline int compat_blend_equation(unsigned gl,unsigned*out){
 if(!out)return 0;
 switch(gl){case 0x8006:*out=0;return 1;case 0x800a:*out=1;return 1;case 0x800b:*out=2;return 1;case 0x8007:*out=3;return 1;case 0x8008:*out=4;return 1;default:return 0;}
}
static inline void compat_blend_normalize(unsigned operation,unsigned*src,unsigned*dst){
 if(operation==3||operation==4)*src=*dst=1;
}
/* Destination/source rectangles are GL edge coordinates. The offscreen
 * texture convention uses bottom-origin storage, the drawable top-origin. */
static inline int compat_transfer(CompatViewport *out,float uv[4],CompatRect fit,double dw,double dh,
 int dst_off,int src_off,unsigned dst_w,unsigned dst_h,unsigned src_w,unsigned src_h,
 const int *dst,const int *src){
 if(!out||!uv||!dst||!src||!dst_w||!dst_h||!src_w||!src_h||dw<=0||dh<=0)return 0;
 double x0=dst_off?dst[0]:fit.x+dst[0]*fit.w/dst_w;
 double x1=dst_off?dst[2]:fit.x+dst[2]*fit.w/dst_w;
 double y0=dst_off?dst[1]:fit.y+((double)dst_h-dst[1])*fit.h/dst_h;
 double y1=dst_off?dst[3]:fit.y+((double)dst_h-dst[3])*fit.h/dst_h;
 double u0=src_off?(double)src[0]/src_w:(fit.x+src[0]*fit.w/src_w)/dw;
 double u1=src_off?(double)src[2]/src_w:(fit.x+src[2]*fit.w/src_w)/dw;
 double v0=src_off?(double)src[1]/src_h:(fit.y+((double)src_h-src[1])*fit.h/src_h)/dh;
 double v1=src_off?(double)src[3]/src_h:(fit.y+((double)src_h-src[3])*fit.h/src_h)/dh;
 if(x1<x0){double t=x0;x0=x1;x1=t;t=u0;u0=u1;u1=t;}
 if(y1<y0){double t=y0;y0=y1;y1=t;t=v0;v0=v1;v1=t;}
 if(x1<=x0||y1<=y0)return 0;
 *out=(CompatViewport){x0,y0,x1-x0,y1-y0,0,1};
 uv[0]=(float)u0;uv[1]=(float)v0;uv[2]=(float)u1;uv[3]=(float)v1;return 1;
}
#endif
