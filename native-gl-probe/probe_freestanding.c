#include "freestanding.h"
#include "native_gl_bridge.h"
#include "probe_tests.inc"
typedef void *Obj;
typedef void *Sel;
typedef _Bool Bool;
typedef struct {double x,y,w,h;} Rect;
typedef struct {double w,h;} Size;
extern Obj objc_getClass(const char*);
extern Obj objc_getProtocol(const char*);
extern Sel sel_registerName(const char*);
extern Obj objc_allocateClassPair(Obj,const char*,unsigned long);
extern void objc_registerClassPair(Obj);
extern Bool class_addMethod(Obj,Sel,void(*)(void),const char*);
extern Bool class_addProtocol(Obj,Obj);
extern void objc_msgSend(void);
extern void *objc_autoreleasePoolPush(void);
extern void objc_autoreleasePoolPop(void*);
extern int UIApplicationMain(int,char**,Obj,Obj);
extern Obj MTLCreateSystemDefaultDevice(void);
extern char ns_string_class __asm__("_OBJC_CLASS_$_NSString");
extern char ns_object_class __asm__("_OBJC_CLASS_$_NSObject");
extern char metal_layer_class __asm__("_OBJC_CLASS_$_CAMetalLayer");
#define SEND(T,...) ((T(*)(Obj,Sel, ##__VA_ARGS__))(void*)objc_msgSend)
static Obj msg(Obj o,const char*s){return SEND(Obj)(o,sel_registerName(s));}
static Obj arg(Obj o,const char*s,Obj a){return SEND(Obj,Obj)(o,sel_registerName(s),a);}
static void set(Obj o,const char*s,Obj a){SEND(void,Obj)(o,sel_registerName(s),a);}
static Obj str(const char*s){return SEND(Obj,const char*)((Obj)&ns_string_class,sel_registerName("stringWithUTF8String:"),s);}
static Obj window,label,scene_class,surface_class;
static NativeGL gl;
static void status(const char*s){set(label,"setText:",str(s));printf("%s\n",s);}
static Obj layer_class(Obj self,Sel cmd){(void)self;(void)cmd;return (Obj)&metal_layer_class;}
static Obj get_window(Obj self,Sel cmd){(void)self;(void)cmd;return window;}
static void set_window(Obj self,Sel cmd,Obj value){(void)self;(void)cmd;window=value;}
static Bool launch(Obj self,Sel cmd,Obj app,Obj options){(void)self;(void)cmd;(void)app;(void)options;return 1;}
static Obj config(Obj self,Sel cmd,Obj app,Obj session,Obj options){
 (void)self;(void)cmd;(void)app;(void)options;
 Obj cfg=SEND(Obj,Obj,Obj)(msg(objc_getClass("UISceneConfiguration"),"alloc"),sel_registerName("initWithName:sessionRole:"),str("Default Configuration"),msg(session,"role"));
 set(cfg,"setDelegateClass:",scene_class);return msg(cfg,"autorelease");
}
static void connect(Obj self,Sel cmd,Obj scene,Obj session,Obj options){
 (void)self;(void)cmd;(void)session;(void)options;
 window=arg(msg(objc_getClass("UIWindow"),"alloc"),"initWithWindowScene:",scene);
 Obj vc=msg(objc_getClass("UIViewController"),"new"),view=msg(vc,"view");
 set(view,"setBackgroundColor:",msg(objc_getClass("UIColor"),"blackColor"));
 label=SEND(Obj,Rect)(msg(objc_getClass("UILabel"),"alloc"),sel_registerName("initWithFrame:"),(Rect){16,80,300,160});
 SEND(void,long)(label,sel_registerName("setNumberOfLines:"),0);
 set(label,"setTextColor:",msg(objc_getClass("UIColor"),"whiteColor"));
 set(view,"addSubview:",label);status("Native Mesa probe: starting");
 Obj surface=SEND(Obj,Rect)(msg(surface_class,"alloc"),sel_registerName("initWithFrame:"),(Rect){16,250,256,256});
 set(view,"addSubview:",surface);set(window,"setRootViewController:",vc);msg(window,"makeKeyAndVisible");
 Obj layer=msg(surface,"layer"),device=MTLCreateSystemDefaultDevice();
 if(!layer||!device){status("Metal layer/device missing");return;}
 set(layer,"setDevice:",device);
 SEND(void,unsigned long)(layer,sel_registerName("setPixelFormat:"),80);
 SEND(void,Size)(layer,sel_registerName("setDrawableSize:"),(Size){256,256});
 SEND(void,Bool)(layer,sel_registerName("setOpaque:"),1);
 if(!native_gl_open(&gl)){status(gl.error);native_gl_close(&gl);return;}
 if(!tests()){status(diagnostic);native_gl_close(&gl);return;}
 if(!native_gl_window(&gl,layer)){status(gl.error);native_gl_close(&gl);return;}
 p_glViewport(0,0,256,256);p_glClearColor(.05f,.65f,.3f,1);p_glClear(0x4000);
 if(!noerr("window draw")||!native_gl_swap(&gl)){status(gl.error);return;}
 char result[128];snprintf(result,sizeof result,"%u GPU tests PASS; EGL swap accepted",passed);status(result);
 printf("NATIVE_GL_RESULT tests=%u swap_accepted=1\n",passed);
}
#define METHOD(c,n,f,t) do{if(!class_addMethod(c,sel_registerName(n),(void(*)(void))f,t))return 2;}while(0)
int main(int argc,char**argv){
 void *pool=objc_autoreleasePoolPush();
 Obj app=objc_allocateClassPair((Obj)&ns_object_class,"NativeGLAppDelegate",0);
 scene_class=objc_allocateClassPair((Obj)&ns_object_class,"NativeGLSceneDelegate",0);
 surface_class=objc_allocateClassPair(objc_getClass("UIView"),"NativeGLSurface",0);
 if(!app||!scene_class||!surface_class)return 1;
 Obj ap=objc_getProtocol("UIApplicationDelegate"),sp=objc_getProtocol("UIWindowSceneDelegate");
 if(ap)class_addProtocol(app,ap);if(sp)class_addProtocol(scene_class,sp);
 METHOD(app,"application:didFinishLaunchingWithOptions:",launch,"B@:@@");
 METHOD(app,"application:configurationForConnectingSceneSession:options:",config,"@@:@@@");
 METHOD(scene_class,"window",get_window,"@@:");
 METHOD(scene_class,"setWindow:",set_window,"v@:@");
 METHOD(scene_class,"scene:willConnectToSession:options:",connect,"v@:@@@");
 /* Class methods live on the metaclass, not the ordinary class. */
 extern Obj object_getClass(Obj);
 METHOD(object_getClass(surface_class),"layerClass",layer_class,"#@:");
 objc_registerClassPair(surface_class);objc_registerClassPair(scene_class);objc_registerClassPair(app);
 int result=UIApplicationMain(argc,argv,0,str("NativeGLAppDelegate"));objc_autoreleasePoolPop(pool);return result;
}
