extends RefCounted
# Batched mechanical projection for the production particle solver.
# One workgroup owns a bounded active region so all iterations can
# synchronize on-device. No CPU round trip between mechanical substeps.
# Units: mm, seconds, Pa, J/mm^3. Frozen stock remains a separate phase.
const SOURCE:String="""#version 450
layout(local_size_x=64) in;
struct Point { vec4 pv; vec4 vh; ivec4 info; };
struct Cell { vec4 mass; vec4 oldv; vec4 vel; vec4 normal; vec4 a; vec4 b; vec4 pa; vec4 pb; vec4 eq; ivec4 info; };
layout(set=0,binding=0,std430) coherent buffer Points { Point pt[]; };
layout(set=0,binding=1,std430) readonly buffer Fixed { vec4 stock[]; };
layout(set=0,binding=2,std430) coherent buffer Grid { Cell g[]; };
layout(set=0,binding=3,std430) buffer Result { vec4 result; vec4 contact_stats; };
layout(push_constant,std430) uniform Params {
 ivec4 dims; // local grid nx,ny,nz, cell count
 ivec4 offset; // origin in full grid, number of points
 vec4 timing; // dx, elapsed interval, initial max speed, amps
 vec4 arc; // x,z, travel mm/s, start preheat flag unused
 vec4 mat; // cell volume, CAP, HS, HL
 vec4 electrode; // authoritative tip y (mm), contact flag, reserved, reserved
} p;
const ivec3 dirs[6]=ivec3[6](ivec3(1,0,0),ivec3(-1,0,0),ivec3(0,1,0),ivec3(0,-1,0),ivec3(0,0,1),ivec3(0,0,-1));
const float rho=7000.0, dg=-.00049, gamma0=1.5;
// Nominal stainless liquid viscosity in Pa*s. Arrhenius interpolation
// anchored near liquidus and superheated liquid; provisional alloy fit.
float viscosity(float c){
 return .0076*exp(5500.*(1./(max(c,1435.)+273.15)-1./1708.15));
}
// Effective mushy permeability closure, provisional at the resolved scale.
const float mushy_constant=5e6;
shared float vmax[64];
shared float remaining;
shared float stepdt;
shared float speedmax;
shared int iterations;
shared int failed;
shared int liquid_n;
shared int normal_n;
shared int contacts;
shared int angle_error_scaled;
shared float pressure_residual;
shared float worst_residual;
shared float pressure_scale;
shared int pressure_sweeps;
int idx(ivec3 c) {
 if(any(lessThan(c,ivec3(0)))||any(greaterThanEqual(c,p.dims.xyz)))return -1;
 return c.x+p.dims.x*(c.y+p.dims.y*c.z);
}
ivec3 coord(int i){return ivec3(i%p.dims.x,(i/p.dims.x)%p.dims.y,i/(p.dims.x*p.dims.y));}
int cell(vec3 q){return idx(ivec3(floor(q/p.timing.x))-p.offset.xyz);}
vec3 center(int i){return (vec3(coord(i)+p.offset.xyz)+.5)*p.timing.x;}
float phase(float h){return clamp((h-p.mat.z)/(p.mat.w-p.mat.z),0.,1.);}
float temp(float h){if(h<p.mat.z)return 20.+h/p.mat.y;if(h<p.mat.w)return 1370.+80.*phase(h);return 1450.+(h-p.mat.w)/p.mat.y;}
bool liquid(int i){return i>=0&&g[i].info.y==1;}
bool wall(int i){return i<0||(g[i].mass.x>1e-9&&!liquid(i));}
float fraction(int i){return i<0?0.:clamp(g[i].mass.x/p.mat.x,0.,1.);}
// The mechanical surface uses continuous particle support, not the
// discontinuous nearest-bin membership used for thermal accounting.
float support_fraction(int i){return i<0?0.:clamp(g[i].oldv.w,0.,1.);}
float smooth_fraction(int i){
 if(i<0)return 0.;
 ivec3 c=coord(i);float q=.5*support_fraction(i);
 for(int a=0;a<6;a++)q+=support_fraction(idx(c+dirs[a]))/12.;
 return q;
}
// Static wall adhesion closure. Wall normal points from the frozen
// solid into the melt; contact angle is measured through the liquid.
vec3 contact_normal(int i,vec3 n){
 ivec3 c=coord(i);vec3 nw=vec3(0),air=vec3(0);
 for(int a=0;a<6;a++){
  int j=idx(c+dirs[a]);if(j<0)continue;
  if(wall(j))nw-=vec3(dirs[a])*fraction(j);
  else if(!liquid(j))air+=vec3(dirs[a]);
 }
 if(length(nw)<1e-5||length(air)<1e-5)return n;
 nw=normalize(nw);
 // Construct an orthonormal tangent using cross products instead of
 // subtracting nearly parallel vectors, which magnifies FP32 error.
 vec3 side=cross(nw,n);
 if(dot(side,side)<1e-8)side=cross(nw,air);
 if(dot(side,side)<1e-8){
  vec3 axis=abs(nw.x)<.8?vec3(1,0,0):vec3(0,1,0);
  side=cross(nw,axis);
 }
 vec3 tangent=normalize(cross(normalize(side),nw));
 float theta=p.arc.w;
 vec3 corrected=normalize(nw*cos(theta)+tangent*sin(theta));
 atomicAdd(contacts,1);
 atomicMax(angle_error_scaled,int(abs(dot(corrected,nw)-cos(theta))*1e7));
 return corrected;
}
float trilinear(vec3 q,ivec3 c){
 vec3 r=abs(q/p.timing.x-.5-vec3(c+p.offset.xyz));
 vec3 w=max(vec3(0),vec3(1)-r);return w.x*w.y*w.z;
}
float mobility(int i,int j){
 float mi=g[i].normal.w;
 if(wall(j))return 0.;
 if(!liquid(j))return mi;
 float mj=g[j].normal.w;
 return 2.*mi*mj/max(mi+mj,1e-12);
}
// Velocity gradients in mm/s per mm, hence 1/s. Mirrored wall
// velocity enforces no slip; gas faces carry prescribed traction.
vec3 velocity_gradient(int i,int axis){
 ivec3 c=coord(i);vec3 u=g[i].oldv.xyz;
 int a=idx(c+dirs[axis*2]),b=idx(c+dirs[axis*2+1]);
 vec3 plus=liquid(a)?g[a].oldv.xyz:(wall(a)?-u:u);
 vec3 minus=liquid(b)?g[b].oldv.xyz:(wall(b)?-u:u);
 return (plus-minus)/(2.*p.timing.x);
}
vec3 cached_gradient(int i,int axis){return axis==0?g[i].pa.xyz:(axis==1?g[i].pb.xyz:g[i].eq.xyz);}
vec3 viscous_flux(int i,int j,int a){
 vec3 u=g[i].oldv.xyz;
 float mui=g[i].eq.w;
 if(wall(j))return -2.*mui*u/p.timing.x;
 if(!liquid(j))return vec3(0);
 vec3 other=g[j].oldv.xyz;
 float muj=g[j].eq.w;
 float muf=2.*mui*muj/(mui+muj);
 int ax=a/2;float signv=(a%2==0)?1.:-1.;
 vec3 transposed=vec3(0);
 for(int k=0;k<3;k++){
  if(k==ax)transposed[k]=(other[k]-u[k])/p.timing.x;
  else transposed[k]=signv*.5*(cached_gradient(i,k)[ax]+cached_gradient(j,k)[ax]);
 }
 return muf*((other-u)/p.timing.x+transposed);
}
float packing_target(int i){
 // A deficit only generates compression in a fully surrounded interior
 // cell; a real free surface must not be filled by numerical pressure.
 bool interior=true;ivec3 c=coord(i);
 for(int a=0;a<6;a++){
  int j=idx(c+dirs[a]);
  if(!wall(j)&&support_fraction(j)<.85)interior=false;
 }
 float error=g[i].oldv.w-1.;
 return clamp(interior?error:max(error,0.),-.25,.25)*p.timing.x/.020;
}
float face(int i,int a){return a<4?g[i].a[a]:g[i].b[a-4];}
float ext(int i,int a){return a<4?g[i].pa[a]:g[i].pb[a-4];}
// Lowest-order H(div) reconstruction: normal velocity is shared across
// each cell face, and the within-cell divergence equals the projected
// face flux. Do not transport material using a collocated FLIP residual.
vec3 transport_velocity(vec3 q,int i){
 vec3 f=clamp(q/p.timing.x-vec3(coord(i)+p.offset.xyz),0.,1.);
 return vec3(mix(-face(i,1),face(i,0),f.x),mix(-face(i,3),face(i,2),f.y),mix(-face(i,5),face(i,4),f.z));
}
void syncgrid(){memoryBarrierBuffer();barrier();}
void main(){
 int lane=int(gl_LocalInvocationID.x),n=p.dims.w,m=p.offset.w;
 if(lane==0){remaining=p.timing.y;speedmax=max(p.timing.z,0.);iterations=0;failed=0;contacts=0;angle_error_scaled=0;worst_residual=0.;pressure_sweeps=0;}
 barrier();
 while(remaining>1e-8&&iterations<96&&failed==0){
  if(lane==0){
   // Explicit geometry-dependent surface tension: shortest resolved
   // capillary wave imposes a stricter limit than the advective CFL.
   float capdt=sqrt(rho*pow(p.timing.x*.001,3.)/(4.*3.14159265*1.54));
   stepdt=min(remaining,min(capdt,.35*p.timing.x/max(speedmax,1.)));
  }
  barrier();
  float dt=stepdt,dx=p.timing.x;
  for(int i=lane;i<n;i+=64){g[i].info=ivec4(-1,0,0,0);}
  syncgrid();
  // Build exact cell membership of mobile particles on-device.
  for(int j=lane;j<m;j+=64){
   int i=cell(pt[j].pv.xyz);pt[j].info.x=i;
   pt[j].info.y=i>=0?atomicExchange(g[i].info.x,j):-1;
   if(i<0)atomicOr(failed,1);
  }
  syncgrid();
  for(int i=lane;i<n;i+=64){
   vec4 base_stock=stock[i];float movable=0.,energy=base_stock.y;
   vec3 momentum=vec3(0);
   for(int j=g[i].info.x;j>=0;j=pt[j].info.y){
    float w=pt[j].pv.w;movable+=w;energy+=w*pt[j].vh.w;
    momentum+=w*pt[j].vh.xyz;
   }
   float total=base_stock.x+movable;
   g[i].mass=vec4(total,movable,energy,total>1e-12?temp(energy/total):20.);
   g[i].info.y=movable>1e-9&&movable>=base_stock.x?1:0;
   g[i].oldv=vec4(movable>1e-12?momentum/movable:vec3(0),0);
  }
  syncgrid();
  // Scatter conservative trilinear mobile volume to nearby cell centers.
  // Integer atomics avoid requiring a device-specific float-atomic extension.
  // Keep cold stock in its original exact cell volume; normalize truncated
  // support at real domain edges. info.w is reused only after this barrier.
  for(int j=lane;j<m;j+=64){
   vec3 gridq=pt[j].pv.xyz/dx-.5-vec3(p.offset.xyz);
   ivec3 b=ivec3(floor(gridq));
   vec3 f=fract(gridq);
   float total=0.;
   for(int z=0;z<2;z++)for(int y=0;y<2;y++)for(int x=0;x<2;x++){
    if(idx(b+ivec3(x,y,z))<0)continue;
    vec3 w=mix(1.-f,f,vec3(x,y,z));total+=w.x*w.y*w.z;
   }
   float amount=pt[j].pv.w/p.mat.x*1048576./max(total,1e-8);
   for(int z=0;z<2;z++)for(int y=0;y<2;y++)for(int x=0;x<2;x++){
    int i=idx(b+ivec3(x,y,z));if(i<0)continue;
    vec3 w=mix(1.-f,f,vec3(x,y,z));
    atomicAdd(g[i].info.w,int(round(amount*w.x*w.y*w.z)));
   }
  }
  syncgrid();
  for(int i=lane;i<n;i+=64){
   g[i].oldv.w=stock[i].x/p.mat.x+float(g[i].info.w)/1048576.;
   g[i].info.w=0;
  }
  syncgrid();
  // Compact liquid rows once; pressure sweeps skip all cold/air cells.
  if(lane==0)liquid_n=0;
  barrier();
  for(int i=lane;i<n;i+=64)if(liquid(i)){
   int row=atomicAdd(liquid_n,1);g[row].info.z=i;
  }
  syncgrid();
  // Gather trilinear momentum from adjacent bins. No float atomics.
  for(int row=lane;row<liquid_n;row+=64){
   int i=g[row].info.z;
   ivec3 c=coord(i);vec3 u=vec3(0);float total=0.;
   for(int z=-1;z<=1;z++)for(int y=-1;y<=1;y++)for(int x=-1;x<=1;x++){
    int k=idx(c+ivec3(x,y,z));if(!liquid(k))continue;
    for(int j=g[k].info.x;j>=0;j=pt[j].info.y){
     float w=trilinear(pt[j].pv.xyz,c)*pt[j].pv.w;
     u+=pt[j].vh.xyz*w;total+=w;
    }
   }
   if(total>1e-12)g[i].oldv.xyz=u/total;
  }
  syncgrid();
  // Smooth the volume-fraction gradient at the grid scale before
  // evaluating curvature. Cold and liquid metal both occupy volume.
  // Only liquid cells and their immediate neighbors need normals.
  // Build a unique compact list; b.w is scratch until face assembly.
  if(lane==0)normal_n=0;
  barrier();
  for(int row=lane;row<liquid_n;row+=64){
   int i=g[row].info.z;
   if(atomicCompSwap(g[i].info.w,0,1)==0){
    int k=atomicAdd(normal_n,1);g[k].b.w=float(i);
   }
   ivec3 c=coord(i);
   for(int a=0;a<6;a++){
    int j=idx(c+dirs[a]);if(j<0)continue;
    if(atomicCompSwap(g[j].info.w,0,1)==0){
     int k=atomicAdd(normal_n,1);g[k].b.w=float(j);
    }
   }
  }
  syncgrid();
  for(int row=lane;row<normal_n;row+=64){
   int i=int(g[row].b.w);ivec3 c=coord(i);
   vec3 grad=vec3(0);
   for(int a=0;a<6;a++)grad+=vec3(dirs[a])*smooth_fraction(idx(c+dirs[a]));
   vec3 normal=length(grad)>1e-6?-normalize(grad):vec3(0);
   g[i].normal.xyz=liquid(i)?contact_normal(i,normal):normal;
  }
  syncgrid();
  // Cache the three velocity gradients and viscosity once per liquid
  // cell. These scratch channels are reused only after the stress pass.
  for(int row=lane;row<liquid_n;row+=64){
   int i=g[row].info.z;
   g[i].pa=vec4(velocity_gradient(i,0),0.);
   g[i].pb=vec4(velocity_gradient(i,1),0.);
   g[i].eq=vec4(velocity_gradient(i,2),viscosity(g[i].mass.w));
  }
  syncgrid();
  for(int row=lane;row<liquid_n;row+=64){
   int i=g[row].info.z;
   vec3 u=g[i].oldv.xyz,stress=vec3(0),grad=vec3(0);
   float t=g[i].mass.w,f=phase(g[i].mass.z/max(g[i].mass.x,1e-12));
   bool exposed=false;ivec3 c=coord(i);
   for(int a=0;a<6;a++){
    int j=idx(c+dirs[a]);
    stress+=viscous_flux(i,j,a);
    if(!wall(j)&&!liquid(j))exposed=true;
    float tj=j>=0&&g[j].mass.x>0.?g[j].mass.w:t;
    grad+=vec3(dirs[a])*(tj-t)/(2.*dx);
   }
   vec3 normal=g[i].normal.xyz;
   vec3 shear=exposed?(grad-normal*dot(grad,normal))*(dg*1000.):vec3(0);
   float drag=mushy_constant*(1.-f)*(1.-f)/(f*f*f+.001)/rho;
   g[i].normal.w=1./(1.+drag*dt);
   vec3 accel=vec3(0,-9806.65,0)+stress*(1e6/(rho*dx))+shear*(1e6/(rho*dx));
   g[i].vel=vec4((u+accel*dt)*g[i].normal.w,0);
  }
  syncgrid();
  float alpha=dt*1e6/(rho*dx);
  for(int row=lane;row<liquid_n;row+=64){
   int i=g[row].info.z;
   ivec3 c=coord(i);vec3 u=g[i].vel.xyz,norm=g[i].normal.xyz;
   float curvature=0.;
   for(int a=0;a<6;a++){int j=idx(c+dirs[a]);if(j>=0){vec3 nn=wall(j)?norm:g[j].normal.xyz;curvature+=dot(nn,vec3(dirs[a]));}}
   curvature=clamp(curvature/(2.*dx*.001),-2./(dx*.001),2./(dx*.001));
   float ax=p.arc.x+p.arc.z*(p.timing.y-remaining+dt*.5);
   vec2 q=center(i).xz-vec2(ax,p.arc.y);
   float gap=p.electrode.x-center(i).y-.5*dx;
   float sigma=.2+.6*max(gap,.25);
   float arcpressure=(gap>0.&&p.electrode.y<.5)?1.25663706212e-6*p.timing.w*p.timing.w/(8.*3.14159265*3.14159265*pow(sigma*.001,2.))*exp(-dot(q,q)/(2.*sigma*sigma)):0.;
   float boundary=0.,div=0.,count=0.;
   for(int a=0;a<6;a++){
    int j=idx(c+dirs[a]);float speed=0.,boundary_pressure=0.;
    if(!wall(j)){
     float mob=mobility(i,j);count+=mob;speed=dot(u,vec3(dirs[a]));
     if(liquid(j))speed=.5*dot(u+g[j].vel.xyz,vec3(dirs[a]));
     else {boundary_pressure=max(.6,gamma0+dg*(g[i].mass.w-1450.))*curvature+(a==2?arcpressure*max(norm.y,0.):0.);boundary+=mob*boundary_pressure;}
    }
    div+=speed;
    if(a<4){g[i].a[a]=speed;g[i].pa[a]=boundary_pressure;}
    else{g[i].b[a-4]=speed;g[i].pb[a-4]=boundary_pressure;}
   }
   float target=packing_target(i);
   g[i].eq=vec4(boundary-(div-target)/alpha,count>0.?1./count:0.,0.,0.);
  }
  syncgrid();
  // Red-black Gauss-Seidel on the six-neighbor stencil; check the
  // actual pressure equation residual, not a fixed iteration count.
  float local_scale=0.;
  for(int row=lane;row<liquid_n;row+=64){
   int i=g[row].info.z;local_scale=max(local_scale,abs(g[i].eq.x));
  }
  vmax[lane]=local_scale;barrier();
  for(int stride=32;stride>0;stride/=2){if(lane<stride)vmax[lane]=max(vmax[lane],vmax[lane+stride]);barrier();}
  if(lane==0)pressure_scale=max(vmax[0],1.);
  barrier();
  for(int k=0;k<64;k++){
   for(int color=0;color<2;color++){
    for(int row=lane;row<liquid_n;row+=64){
     int i=g[row].info.z;ivec3 c=coord(i);
     if(((c.x+c.y+c.z)&1)!=color)continue;
     float sum=g[i].eq.x;
     for(int a=0;a<6;a++){int j=idx(c+dirs[a]);if(liquid(j))sum+=mobility(i,j)*g[j].eq.z;}
     g[i].eq.z=mix(g[i].eq.z,sum*g[i].eq.y,1.35);
    }
    syncgrid();
   }
   if((k&3)==3){
    float err=0.;
    for(int row=lane;row<liquid_n;row+=64){
     int i=g[row].info.z;ivec3 c=coord(i);float sum=g[i].eq.x;
     for(int a=0;a<6;a++){int j=idx(c+dirs[a]);if(liquid(j))sum+=mobility(i,j)*g[j].eq.z;}
     if(g[i].eq.y>0.)err=max(err,abs(sum-g[i].eq.z/g[i].eq.y));
    }
    vmax[lane]=err;barrier();
    for(int stride=32;stride>0;stride/=2){if(lane<stride)vmax[lane]=max(vmax[lane],vmax[lane+stride]);barrier();}
    if(lane==0){pressure_residual=vmax[0]/pressure_scale;pressure_sweeps+=4;}
    barrier();
    if(pressure_residual<.005)break;
   }
  }
  if(lane==0)worst_residual=max(worst_residual,pressure_residual);
  barrier();
  for(int row=lane;row<liquid_n;row+=64){
   int i=g[row].info.z;
   vec3 u=vec3(0);ivec3 c=coord(i);
   for(int a=0;a<6;a++){
    int j=idx(c+dirs[a]);
    float speed=0.;
    if(!wall(j)){
     float pj=liquid(j)?g[j].eq.z:ext(i,a);
     speed=face(i,a)-alpha*mobility(i,j)*(pj-g[i].eq.z);
    }
    // Store the actual projected face velocity for material transport.
    if(a<4)g[i].a[a]=speed;else g[i].b[a-4]=speed;
    u+=vec3(dirs[a])*speed*.5;
   }
   g[i].vel.xyz=u;
  }
  syncgrid();
  float localmax=0.;
  for(int j=lane;j<m;j+=64){
   int here=pt[j].info.x;
   if(!liquid(here)){pt[j].vh.xyz=vec3(0);continue;}
   vec3 q=pt[j].pv.xyz,gridq=q/dx-.5-vec3(p.offset.xyz);
   ivec3 b=ivec3(floor(gridq));
   vec3 pic=vec3(0),old=vec3(0);float weight=0.;
   for(int z=0;z<2;z++)for(int y=0;y<2;y++)for(int x=0;x<2;x++){
    ivec3 c=b+ivec3(x,y,z);int i=idx(c);if(!liquid(i))continue;
    float w=trilinear(q,c);pic+=g[i].vel.xyz*w;old+=g[i].oldv.xyz*w;weight+=w;
   }
   if(weight>1e-8){pic/=weight;old/=weight;}
   // PIC/FLIP with increased PIC damping at exposed free surfaces,
   // where under-resolved particle noise otherwise persists.
   float blend=.75;
   ivec3 hc=coord(here);
   for(int a=0;a<6;a++)if(!wall(idx(hc+dirs[a]))&&!liquid(idx(hc+dirs[a])))blend=.25;
   // As material solidifies, suppress the FLIP residual, not the projected
   // velocity. The pressure solve already includes implicit porous drag.
   blend*=g[here].normal.w;
   vec3 speed=mix(pic,pt[j].vh.xyz+pic-old,blend);
   vec3 transport=transport_velocity(q,here);
   vec3 midpoint=q+.5*dt*transport;
   int midcell=cell(midpoint);
   if(liquid(midcell))transport=transport_velocity(midpoint,midcell);
   vec3 next=q+transport*dt;
   for(int a=0;a<3;a++){
    vec3 candidate=q;candidate[a]=next[a];
    if(wall(cell(candidate))){speed[a]=0.;transport[a]=0.;}else q=candidate;
   }
   if(any(isnan(q))||any(isinf(q))||any(isnan(speed))||any(isinf(speed)))atomicOr(failed,1);
   pt[j].pv.xyz=q;pt[j].vh.xyz=speed;
   localmax=max(localmax,max(length(speed),length(transport)));
  }
  syncgrid();
  // Conservative subcell particle regularization: only separate
  // overlapping, substantially liquid packets still sharing their old
  // cell. Each pair preserves its volume-weighted centroid exactly.
  // No position is moved into a neighboring cell or solid stock.
  for(int row=lane;row<liquid_n;row+=64){
   int i=g[row].info.z;
   if(phase(g[i].mass.z/max(g[i].mass.x,1e-12))<.5)continue;
   for(int a=g[i].info.x;a>=0;a=pt[a].info.y){
    if(cell(pt[a].pv.xyz)!=i||phase(pt[a].vh.w)<.5)continue;
    int count=0;
    for(int b=pt[a].info.y;b>=0&&count<12;b=pt[b].info.y,count++){
     if(cell(pt[b].pv.xyz)!=i||phase(pt[b].vh.w)<.5)continue;
     float ma=pt[a].pv.w,mb=pt[b].pv.w;
     vec3 d=pt[a].pv.xyz-pt[b].pv.xyz;
     float dist=length(d),spacing=.65*.5*(pow(ma,1./3.)+pow(mb,1./3.));
     if(dist>=spacing)continue;
     vec3 dir=dist>1e-7?d/dist:vec3(1,0,0);
     vec3 shift=dir*min(.025*dx,.25*(spacing-dist));
     vec3 qa=pt[a].pv.xyz+shift*(mb/(ma+mb));
     vec3 qb=pt[b].pv.xyz-shift*(ma/(ma+mb));
     if(cell(qa)==i&&cell(qb)==i){pt[a].pv.xyz=qa;pt[b].pv.xyz=qb;}
    }
   }
  }
  syncgrid();
  vmax[lane]=localmax;barrier();
  for(int stride=32;stride>0;stride/=2){if(lane<stride)vmax[lane]=max(vmax[lane],vmax[lane+stride]);barrier();}
  if(lane==0){speedmax=vmax[0];remaining=max(0.,remaining-dt);iterations++;}
  barrier();
 }
 if(lane==0){result=vec4(remaining,speedmax,float(iterations),float(failed));contact_stats=vec4(float(contacts),float(angle_error_scaled)*1e-7,worst_residual,float(pressure_sweeps));}
}
"""
var rd:RenderingDevice
var shader:RID
var pipeline:RID
var buffers:Array[RID]=[]
var bindings:RID
var capacity:int=0
var point_capacity:int=0
var error:String=""
var last_ms:float=0.0
var owner_thread:int=0
var domain:Vector3i=Vector3i.ZERO

func initialize(full_domain:Vector3i=Vector3i(36,18,20))->bool:
 if full_domain.x<=0 or full_domain.y<=0 or full_domain.z<=0:
  error="Mechanical invalid domain";return false
 domain=full_domain
 if pipeline.is_valid():return true
 owner_thread=OS.get_thread_caller_id()
 if RenderingServer.get_rendering_device()==null:
  error="RenderingDevice unavailable";return false
 rd=RenderingServer.create_local_rendering_device()
 if rd==null:error="Mechanical compute unavailable";return false
 var src:=RDShaderSource.new();src.source_compute=SOURCE
 var spirv:RDShaderSPIRV=rd.shader_compile_spirv_from_source(src)
 if spirv==null:error="Mechanical shader compiler unavailable";close();return false
 if not spirv.compile_error_compute.is_empty():
  error=spirv.compile_error_compute;close();return false
 shader=rd.shader_create_from_spirv(spirv)
 if not shader.is_valid():error="Mechanical shader creation";close();return false
 pipeline=rd.compute_pipeline_create(shader)
 if not pipeline.is_valid():error="Mechanical pipeline creation";close();return false
 return true

func release_buffers():
 if rd==null:return
 if bindings.is_valid():rd.free_rid(bindings)
 bindings=RID()
 for rid in buffers:
  if rid.is_valid():rd.free_rid(rid)
 buffers.clear();capacity=0;point_capacity=0

func allocate(n:int,m:int)->bool:
 if n<=capacity and m<=point_capacity and bindings.is_valid():return true
 release_buffers()
 capacity=maxi(256,ceili(float(n)/256.)*256)
 point_capacity=maxi(128,ceili(float(m)/128.)*128)
 for size in [point_capacity*48,capacity*16,capacity*160,32]:
  var bytes:=PackedByteArray();bytes.resize(size)
  buffers.append(rd.storage_buffer_create(size,bytes))
 var uniforms:Array[RDUniform]=[]
 for i in range(4):
  if not buffers[i].is_valid():error="Mechanical buffer allocation";release_buffers();return false
  var u:=RDUniform.new();u.uniform_type=RenderingDevice.UNIFORM_TYPE_STORAGE_BUFFER
  u.binding=i;u.add_id(buffers[i]);uniforms.append(u)
 bindings=rd.uniform_set_create(uniforms,shader,0)
 if not bindings.is_valid():error="Mechanical uniform binding";release_buffers();return false
 return true

func solve(points:PackedByteArray,fixed:PackedFloat32Array,dimensions:Vector3i,offset:Vector3i,m:int,dt:float,dx:float,max_speed:float,amps:float,arc_x:float,arc_z:float,travel:float,cv:float,cap:float,hs:float,hl:float,contact_angle:float,electrode_y:float=8.75,arc_contact:bool=false)->Dictionary:
 error=""
 if rd==null or OS.get_thread_caller_id()!=owner_thread:
  error="Mechanical GPU ownership";return {}
 var n:int=dimensions.x*dimensions.y*dimensions.z
 # Allocate for the complete production grid if the molten region grows.
 # Cell indices are 32-bit and buffers are dynamically sized; no 8192-cell
 # algorithmic limit exists. Bound allocation by the actual domain.
 if dimensions.x<=0 or dimensions.y<=0 or dimensions.z<=0 or offset.x<0 or offset.y<0 or offset.z<0 or offset.x+dimensions.x>domain.x or offset.y+dimensions.y>domain.y or offset.z+dimensions.z>domain.z or m<=0 or m>65536:
  error="Mechanical active region outside domain: %s at %s in %s, %d particles"%[dimensions,offset,domain,m];return {}
 if points.size()!=m*48 or fixed.size()!=n*4:
  error="Mechanical input buffer size mismatch";return {}
 if not allocate(n,m):return {}
 var begin:int=Time.get_ticks_usec()
 var data:PackedByteArray=fixed.to_byte_array()
 if rd.buffer_update(buffers[0],0,points.size(),points)!=OK or rd.buffer_update(buffers[1],0,data.size(),data)!=OK:
  error="Mechanical upload";return {}
 var constants:PackedByteArray=PackedInt32Array([dimensions.x,dimensions.y,dimensions.z,n,offset.x,offset.y,offset.z,m]).to_byte_array()
 constants.append_array(PackedFloat32Array([dx,dt,max_speed,amps,arc_x,arc_z,travel,contact_angle,cv,cap,hs,hl,electrode_y,1.0 if arc_contact else 0.0,0.0,0.0]).to_byte_array())
 var list:int=rd.compute_list_begin()
 rd.compute_list_bind_compute_pipeline(list,pipeline)
 rd.compute_list_bind_uniform_set(list,bindings,0)
 rd.compute_list_set_push_constant(list,constants,constants.size())
 rd.compute_list_dispatch(list,1,1,1)
 rd.compute_list_end();rd.submit();rd.sync()
 var stats:PackedFloat32Array=rd.buffer_get_data(buffers[3],0,32).to_float32_array()
 if stats.size()!=8 or stats[3]!=0. or stats[0]>1e-6 or not is_finite(stats[1]):
  error="Mechanical incomplete or nonfinite batch";return {}
 var output:PackedByteArray=rd.buffer_get_data(buffers[0],0,m*48)
 if output.size()!=m*48:error="Mechanical readback";return {}
 last_ms=float(Time.get_ticks_usec()-begin)*.001
 return {"points":output,"speed":stats[1],"steps":int(stats[2]),"contacts":int(stats[4]),"angle_error":stats[5],"pressure_residual":stats[6],"pressure_sweeps":int(stats[7])}

func close():
 if rd==null:return
 release_buffers()
 if pipeline.is_valid():rd.free_rid(pipeline)
 if shader.is_valid():rd.free_rid(shader)
 rd.free();rd=null;pipeline=RID();shader=RID()
