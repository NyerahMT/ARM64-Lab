extends RefCounted
# Persistent GPU finite-volume reference for metal/void free-surface flow.
# State: occupied fraction, enthalpy per full cell volume, filler fraction,
# ever-molten material fraction. Momentum lives on positive cell faces.
# Geometric swept-slab VOF with a bounded multidimensional limiter.
# Reference implementation, not a calibrated production welding model. All fields remain device-resident
# between batches; only the diagnostic readback is exposed.
const SOURCE:String="""#version 450
layout(local_size_x=64) in;
struct Cell {
 vec4 state; // occupied fraction, energy J/mm3(cell), filler, fused
 vec4 face;  // u at +x,+y,+z faces, mm/s
 vec4 next;
 vec4 normal;
 vec4 flux;
 vec4 work; // donor/receiver factors
 vec4 pressure; // p, rhs, inverse diag, curvature
 vec4 ledger; // cumulative input/loss/filler and maximum pressure residual
};
layout(set=0,binding=0,std430) coherent buffer Field { Cell c[]; };
layout(set=0,binding=1,std430) coherent buffer Active { int active_ids[]; };
// Separate transported backing provenance; never infer backing fusion
// merely from a hot nearby base-metal cell.
layout(set=0,binding=2,std430) coherent buffer Joint { vec4 joint[]; };
layout(push_constant,std430) uniform Params {
 ivec4 dims; // xyz, n
 vec4 step; // dt, dx, gravity, substeps
 vec4 heat; // current A, voltage V, arc x, arc z
 vec4 process; // electrode y, travel mm/s, rod mm3/s, constant curvature (-1: estimated)
 vec4 options; // rod height relative to contact, heat on, adiabatic, wire x
 ivec4 schedule; // 0 heat, 1 commit, 2 mechanics, 3 reconstruct, 6 boundary cooling, 7 arc columns; gap bits in y
 vec4 groove; // bottom, top, root gap, land
 vec4 shape; // bevel tangent, backing width, backing thickness, joint z
} p;
const float hs=6.84,hl=9.26014815,cap=.00506666667,rho=7000.,latent=2.014814815;
const ivec3 dirs[6]=ivec3[6](ivec3(1,0,0),ivec3(-1,0,0),ivec3(0,1,0),ivec3(0,-1,0),ivec3(0,0,1),ivec3(0,0,-1));
shared float residual[64];
shared float rhs_scale;
shared int converged;
shared int mobile_count;
shared int active_count;
shared int limiting;
int at(ivec3 q){if(any(lessThan(q,ivec3(0)))||any(greaterThanEqual(q,p.dims.xyz)))return -1;return q.x+p.dims.x*(q.y+p.dims.y*q.z);}
ivec3 xyz(int i){return ivec3(i%p.dims.x,(i/p.dims.x)%p.dims.y,i/(p.dims.x*p.dims.y));}
int nb(int i,int a){return at(xyz(i)+dirs[a]);}
float fill(int i){return i<0?0.:clamp(c[i].state.x,0.,1.);}
float enthalpy(int i){return i<0?0.:c[i].state.y/max(c[i].state.x,1e-12);}
float phase(int i){return clamp((enthalpy(i)-hs)/(hl-hs),0.,1.);}
float temp(int i){float e=enthalpy(i);return e<hs?20.+e/cap:(e<hl?1370.+80.*phase(i):1450.+(e-hl)/cap);}
bool fluid(int i){return i>=0&&fill(i)>1e-6&&phase(i)>.01;}
bool solid(int i){return i<0||(fill(i)>1e-6&&!fluid(i));}
float mobility(int i){float f=phase(i);return 1./(1.+p.step.x*5e6*(1.-f)*(1.-f)/(rho*(f*f*f+.001)));}
float face_mob(int a,int b){if(solid(a)||solid(b)||(!fluid(a)&&!fluid(b)))return 0.;if(fluid(a)&&fluid(b)){float x=mobility(a),y=mobility(b);return 2.*x*y/max(x+y,1e-12);}return fluid(a)?mobility(a):mobility(b);}
float projected_mob(int i,int a){if((a&1)==0)return c[i].work[a/2];int j=nb(i,a);return j>=0?c[j].work[a/2]:0.;}
bool active_liquid(int i){return i>=0&&active_ids[2*p.dims.w+i]==2;}
float F(int i,int a){if(i<0)return 0.;if((a&1)==0)return c[i].face[a/2];int j=nb(i,a);return j>=0?-c[j].face[a/2]:0.;}
float flux_at(int i,int a){if(i<0)return 0.;if((a&1)==0)return c[i].flux[a/2];int j=nb(i,a);return j>=0?-c[j].flux[a/2]:0.;}
void sync_field(){memoryBarrierBuffer();barrier();}
float conductivity(float t){float k=t+273.15;return .001*mix(10.865+.014*k,5.5357+.0131*k,clamp((t-1370.)/80.,0.,1.));}
float gamma(float t){return max(.6,1.5-.00049*(t-1450.));}
float smooth_fill(int i){if(i<0)return 0.;float v=.5*fill(i);for(int a=0;a<6;a++)v+=fill(nb(i,a))/12.;return v;}
vec3 gradient(int i){vec3 v=vec3(0);for(int a=0;a<6;a++)v+=vec3(dirs[a])*smooth_fill(nb(i,a));return v/(2.*p.step.y);}
// Volume below a plane in a unit cube. Reflect negative normal axes
// before evaluating the inclusion-exclusion CDF of a weighted sum of
// three independent uniform coordinates. Degenerate planes use the
// exact lower-dimensional formula rather than divide by tiny numbers.
float sqpos(float x){return max(x,0.)*max(x,0.);}
float cubepos(float x){return sqpos(x)*max(x,0.);}
float plane_volume(vec3 weights,float b){
 vec3 a=abs(weights);
 float lo=min(a.x,min(a.y,a.z)),hi=max(a.x,max(a.y,a.z));
 float mid=a.x+a.y+a.z-lo-hi;
 float total=lo+mid+hi;
 if(total<1e-8)return b>=0.?1.:0.;
 if(b<=0.)return 0.;if(b>=total)return 1.;
 bool flip=b>total*.5;float t=flip?total-b:b;
 float v=0.;
 if(mid<1e-5)v=t/hi;
 else if(lo<1e-5)v=(sqpos(t)-sqpos(t-mid)-sqpos(t-hi)+sqpos(t-mid-hi))/(2.*mid*hi);
 else v=(cubepos(t)-cubepos(t-lo)-cubepos(t-mid)-cubepos(t-hi)+cubepos(t-lo-mid)+cubepos(t-lo-hi)+cubepos(t-mid-hi)-cubepos(t-total))/(6.*lo*mid*hi);
 return clamp(flip?1.-v:v,0.,1.);
}
float plane_offset(vec3 n,float f){
 vec3 a=abs(n);float lo=0.,hi=a.x+a.y+a.z;
 for(int k=0;k<18;k++){float mid=.5*(lo+hi);if(plane_volume(a,mid)<f)lo=mid;else hi=mid;}
 return .5*(lo+hi);
}
float swept_volume(int donor,int axis,float u,float distance){
 float f=fill(donor);
 if(f<1e-8)return 0.;if(f>1.-1e-6)return distance;
 vec3 n=c[donor].normal.xyz;
 if(length(n)<1e-6)return f*distance;
 vec3 a=abs(n);
 bool high=(u>=0.)==(n[axis]>=0.);
 float start=high?1.-distance:0.;
 float b=c[donor].normal.w-start*a[axis];
 a[axis]*=distance;
 return distance*plane_volume(a,b);
}
// Local height-function curvature where a single-valued, resolved
// interface exists. Under-resolved corners use the normal divergence.
float column_height(ivec3 q,int axis,int orientation,out bool valid){
 ivec3 d=dirs[2*axis]*orientation;
 int low=at(q-3*d),high=at(q+3*d);
 valid=low>=0&&high>=0&&fill(low)>.99&&fill(high)<.01;
 float h=0.;for(int k=-3;k<=3;k++)h+=fill(at(q+k*d));
 return h*p.step.y;
}
float interface_curvature(int i){
 vec3 n=c[i].normal.xyz;
 if(length(n)<1e-7)return 0.;
 vec3 an=abs(n);int axis=an.x>=an.y&&an.x>=an.z?0:(an.y>=an.z?1:2);
 int t1=(axis+1)%3,t2=(axis+2)%3;
 int orientation=n[axis]>=0.?1:-1;
 ivec3 q=xyz(i);float h[9];bool valid=true;
 for(int b=-1;b<=1;b++)for(int a=-1;a<=1;a++){
  bool column_ok;
  h[(a+1)+3*(b+1)]=column_height(q+a*dirs[2*t1]+b*dirs[2*t2],axis,orientation,column_ok);
  valid=valid&&column_ok;
 }
 float dx=p.step.y;
 if(valid){
  float hx=(h[5]-h[3])/(2.*dx),hy=(h[7]-h[1])/(2.*dx);
  float hxx=(h[5]-2.*h[4]+h[3])/(dx*dx),hyy=(h[7]-2.*h[4]+h[1])/(dx*dx);
  float hxy=(h[8]-h[6]-h[2]+h[0])/(4.*dx*dx);
  return -1000.*((1.+hy*hy)*hxx-2.*hx*hy*hxy+(1.+hx*hx)*hyy)/pow(1.+hx*hx+hy*hy,1.5);
 }
 float k=0.;for(int a=0;a<6;a++){int j=nb(i,a);if(j>=0)k+=dot(c[j].normal.xyz,vec3(dirs[a]));}
 return k/(2.*dx*.001);
}
vec3 center_velocity(int i){
 if(i<0)return vec3(0);
 return vec3(.5*(F(i,0)-F(i,1)),.5*(F(i,2)-F(i,3)),.5*(F(i,4)-F(i,5)));
}
// Current PLIC intersection with a vertical subcell ray. Untouched
// groove stock uses the exact manufactured bevel and backing geometry.
float ray_surface(int i,vec2 uv){
 if(i<0||fill(i)<1e-7)return -1.;
 ivec3 q=xyz(i);float dx=p.step.y,y0=float(q.y)*dx;
 float f=fill(i);
 if(p.groove.z>0.&&c[i].state.w<1e-7&&c[i].state.z<1e-7){
  float az=abs((float(q.z)+uv.y)*dx-p.shape.w);
  float top=0.,bottom=0.;
  if(y0>=p.groove.x-1e-6){
   bottom=p.groove.x;
   if(az>=p.groove.z*.5)top=min(p.groove.y,p.groove.x+p.groove.w+(az-p.groove.z*.5)/max(p.shape.x,1e-6));
  }else if(p.shape.y>0.&&az<p.shape.y*.5){top=p.groove.x;bottom=p.groove.x-p.shape.z;}
  return top>max(y0,bottom)+1e-7?min(top,y0+dx):-1.;
 }
 if(f>1.-1e-6)return y0+dx;
 vec3 n=c[i].normal.xyz;
 if(length(n)<1e-6)return y0+f*dx;
 vec3 a=abs(n);
 float b=c[i].normal.w-a.x*(n.x>=0.?uv.x:1.-uv.x)-a.z*(n.z>=0.?uv.y:1.-uv.y);
 if(b<0.)return -1.;
 return n.y<=0.||a.y<1e-8?y0+dx:y0+clamp(b/a.y,0.,1.)*dx;
}
float arc_sigma(float gap){float command=intBitsToFloat(p.schedule.y);return .2+.6*max(command>0.?command:gap,.25);}
float gas_p(int i,float ax){vec3 q=(vec3(xyz(i))+.5)*p.step.y;float gap=p.process.x-q.y-.5*p.step.y;float sig=arc_sigma(gap);vec2 r=q.xz-vec2(ax,p.heat.w);float arc=p.options.y>.5&&gap>0.?1.25663706212e-6*p.heat.x*p.heat.x/(8.*3.14159265*3.14159265*pow(sig*.001,2.))*exp(-dot(r,r)/(2.*sig*sig))*max(c[i].normal.y,0.):0.;return gamma(temp(i))*c[i].pressure.w+arc;}
// Marangoni traction acts on the metal/gas interface, not exclusively
// on cells with fractional occupancy. A full top cell can be exposed.
vec3 surface_acceleration(int i){
 if(!fluid(i))return vec3(0.);
 float t=temp(i),dx=p.step.y;
 vec3 grad=vec3(0.),exposure=vec3(0.);
 float area=0.,f=fill(i);
 for(int d=0;d<6;d++){
  int j=nb(i,d);
  if(j<0)continue; // closed outer computational boundary
  float fj=fill(j);
  float exposed=max(f-fj,0.);
  exposure+=vec3(dirs[d])*exposed;
  area+=exposed;
  float tj=fj>1e-6?temp(j):t;
  grad+=vec3(dirs[d])*(tj-t)/(2.*dx);
 }
 if(area<1e-6)return vec3(0.);
 vec3 n=c[i].normal.xyz;
 if(length(n)<1e-5)n=length(exposure)>1e-6?normalize(exposure):vec3(0,1,0);
 vec3 tangential=grad-n*dot(grad,n);
 // The liquid surface stress is applied over the resolved occupied
 // control volume. The area proxy is bounded for small cut cells.
 float area_per_volume=min(area/max(f,.25),3.);
 return (-.00049*1000.)*tangential*area_per_volume*1e6/(rho*dx);
}
float signed_flux(int i,int a){return flux_at(i,a);}
void mark_active(int i,int n){
 if(atomicCompSwap(active_ids[2*n+i],0,1)==0){int row=atomicAdd(active_count,1);active_ids[n+row]=i;}
}
void heat_cell(int i,float dt,float dx){
 float cv=dx*dx*dx;
   vec4 u=c[i].state;float f=fill(i);
   if(f<1e-8){c[i].next=u;return;}
   float t=temp(i),delta=0.;
   for(int a=0;a<6;a++){
    int j=nb(i,a);float fj=fill(j);
    if(fj<1e-8)continue;
    float k=conductivity(t),kj=conductivity(temp(j));
    float contact_area=dx*dx*pow(min(f,fj),2./3.);
    float bulk=2.*k*kj/(k+kj)*contact_area/dx;
    float mismatch=abs(joint[i].x/f-joint[j].x/fj);
    float bonded=max(min(c[i].state.w/f,c[j].state.w/fj),min(phase(i),phase(j)));
    // Provisional dry thermal contact conductance 3000 W/m2/K;
    // resistance disappears as the two sides melt together.
    float resistance=mismatch*(1.-clamp(bonded,0.,1.))/max(.003*contact_area,1e-12);
    // Homogeneous stock uses the original harmonic face conductance.
    // Apply contact resistance only across a material-provenance boundary.
    float effective= mismatch>1e-7 ? bulk/(1.+bulk*resistance) : bulk;
    float conduct=min(effective,.12*min(f,fj)*cv*cap/dt);
    delta+=conduct*(temp(j)-t)*dt/cv;
   }
   c[i].next=vec4(u.x,max(0.,u.y+delta),u.z,max(u.w,u.x*phase(i)));
}
// One invocation owns an entire vertical column: the same ray budget
// is shared by all intersected metal. An unresolved cut cell cannot
// intercept the full incident power with vanishing thermal mass.
// Opacity=f is a coarse-grid subcell heat-sharing closure, not a
// calibrated optical absorption model. The remainder reaches the
// underlying stock; a true void or open joint does not create heat.
void arc_column(int col,float dt,float dx,float ax){
 if(p.options.y<=.5||col>=p.dims.x*p.dims.z)return;
 int x=col%p.dims.x,z=col/p.dims.x;
 vec2 center=(vec2(x,z)+.5)*dx-vec2(ax,p.heat.w);
 float maxsig=arc_sigma(max(p.process.x,.25));
 if(length(center)>6.*maxsig+dx)return;
 int top=min(p.dims.y-1,int(ceil(p.process.x/dx))-1);
 float cv=dx*dx*dx;
 for(int iz=0;iz<2;iz++)for(int ix=0;ix<2;ix++){
  vec2 uv=(vec2(ix,iz)+.5)*.5;
  float transmission=1.,absorbed=0.,height=0.;
  // Find the shared effective receiving surface of this ray.
  for(int h=top;h>=0;h--){
   int i=at(ivec3(x,h,z));
   float y=ray_surface(i,uv);
   if(y<0.||y>=p.process.x)continue;
   float share=transmission*fill(i);
   height+=share*y;absorbed+=share;
   transmission*=1.-fill(i);
   if(transmission<=0.)break;
  }
  if(absorbed<=0.)continue;
  float sig=arc_sigma(p.process.x-height/absorbed);
  vec2 r=(vec2(x,z)+uv)*dx-vec2(ax,p.heat.w);
  float incident=.60*p.heat.x*p.heat.y*.25*dx*dx/(6.28318530718*sig*sig)*exp(-dot(r,r)/(2.*sig*sig))*dt/cv;
  transmission=1.;
  // All recipients use the same incident energy, not a separate
  // Gaussian evaluated for each layer. No duplicated ray power.
  for(int h=top;h>=0;h--){
   int i=at(ivec3(x,h,z));
   float y=ray_surface(i,uv);
   if(y<0.||y>=p.process.x)continue;
   float f=fill(i);
   float source=incident*transmission*f;
   c[i].next.y+=source;
   c[i].ledger.x+=source;
   transmission*=1.-f;
   if(transmission<=0.)break;
  }
 }
}
// Boundary flux is a separate global dispatch. Read only the old
// thermal state and write only this cell's next energy and loss ledger.
// Arc exposure and conduction cannot share its temporary variables.
void cool_cell(int i,float dt,float dx){
 float f=fill(i);
 if(f<1e-8||p.options.z>=.5)return;
 float t=temp(i);
 float area=0.;
 float coverage=pow(f,2./3.);
 for(int a=0;a<6;a++){
  float neighbor=fill(nb(i,a));
  area+=max(0.,coverage-pow(neighbor,2./3.));
 }
 float tk=t+273.15;
 float ambient=293.15;
 float radiation=.35*5.670374419e-14*(tk-ambient)*(tk+ambient)*(tk*tk+ambient*ambient);
 float convection=15.e-6*(t-20.);
 float loss=max(0.,radiation+convection)*area*dt/dx;
 loss=min(max(0.,c[i].next.y),loss);
 c[i].next.y-=loss;
 c[i].ledger.y+=loss;
}
void main(){
 if(p.schedule.x!=2){
  int i=int(gl_GlobalInvocationID.x);
  if(i>=p.dims.w)return;
  if(p.schedule.x==0)heat_cell(i,p.step.x,p.step.y);
  else if(p.schedule.x==7)arc_column(i,p.step.x,p.step.y,p.heat.z+.5*p.process.y*p.step.x);
  else if(p.schedule.x==6)cool_cell(i,p.step.x,p.step.y);
  else if(p.schedule.x==1){
   c[i].state=c[i].next;joint[i].y=max(joint[i].y,joint[i].x*phase(i));
   if(fluid(i)){
    ivec3 q=xyz(i);int n=p.dims.w;
    for(int k=0;k<3;k++){atomicMin(active_ids[3*n+2+2*k],q[k]);atomicMax(active_ids[3*n+3+2*k],q[k]);}
   }
  }
  else if(p.schedule.x==3){
   float f=fill(i);
   if(f>1e-7&&f<1.-1e-6){vec3 g=gradient(i);vec3 nrm=length(g)>1e-8?-normalize(g):vec3(0.);c[i].normal=vec4(nrm,plane_offset(nrm,f));}
   else c[i].normal=vec4(0.);
  }else if(p.schedule.x==4&&i==0){
   for(int k=0;k<3;k++){active_ids[3*p.dims.w+2+2*k]=p.dims[k];active_ids[3*p.dims.w+3+2*k]=-1;}
  }else if(p.schedule.x==5){
   active_ids[2*p.dims.w+i]=0;
   bool near=fluid(i);for(int a=0;a<6;a++)near=near||fluid(nb(i,a));
   if(!near){c[i].face=vec4(0.);c[i].flux=vec4(0.);}
  }
  return;
 }
 int lane=int(gl_LocalInvocationID.x),n=p.dims.w;
 float dt=p.step.x,dx=p.step.y,cv=dx*dx*dx;
 for(int iteration=0;iteration<int(p.step.w);iteration++){
  float ax=p.heat.z+p.process.y*(float(iteration)+.5)*dt;
  // Thermal commit computes the actual molten bounding box in
  // parallel. During a heat/mechanics split, material can move at
  // most one face per geometric substep. Expand the box accordingly.
  // This is an active computational stencil, not a moving workpiece.
  int previous_count=iteration==0?0:active_count;
  for(int row=lane;row<previous_count;row+=64){
   int i=active_ids[n+row];active_ids[2*n+i]=0;
   active_ids[3*n+8+row]=i;
  }
  sync_field();
  if(lane==0){mobile_count=0;active_count=0;}
  barrier();
  ivec3 low=ivec3(active_ids[3*n+2],active_ids[3*n+4],active_ids[3*n+6]);
  ivec3 high=ivec3(active_ids[3*n+3],active_ids[3*n+5],active_ids[3*n+7]);
  if(any(greaterThan(low,high)))break;
  low=max(ivec3(0),low-ivec3(iteration+1));
  high=min(p.dims.xyz-1,high+ivec3(iteration+1));
  ivec3 width=high-low+1;int region=width.x*width.y*width.z;
  for(int k=lane;k<region;k+=64){
   int i=at(low+ivec3(k%width.x,(k/width.x)%width.y,k/(width.x*width.y)));
   if(fluid(i)){int row=atomicAdd(mobile_count,1);active_ids[row]=i;}
  }
  sync_field();
  for(int row=lane;row<mobile_count;row+=64){
   int i=active_ids[row];mark_active(i,n);
   for(int d=0;d<6;d++){int j=nb(i,d);if(j>=0)mark_active(j,n);}
  }
  sync_field();
  for(int row=lane;row<mobile_count;row+=64)active_ids[2*n+active_ids[row]]=2;
  sync_field();
  for(int row=lane;row<previous_count;row+=64){
   int i=active_ids[3*n+8+row];
   if(active_ids[2*n+i]==0){c[i].face=vec4(0.);c[i].flux=vec4(0.);}
  }
  sync_field();
  if(mobile_count==0)break;
  // A separate phase field controls porous resistance; occupied metal
  // remains metal when it freezes. Only the liquid fraction can leave.
  for(int row=lane;row<active_count;row+=64){
   int i=active_ids[n+row];
   vec3 g=gradient(i);vec3 nrm=length(g)>1e-8?-normalize(g):vec3(0);
   float f=fill(i);float offset=fluid(i)&&f<1.-1e-6?plane_offset(nrm,f):0.;
   c[i].normal=vec4(nrm,offset);
  }
  sync_field();
  for(int row=lane;row<active_count;row+=64){
   int i=active_ids[n+row];
   float k=fluid(i)?clamp(interface_curvature(i),-2./(dx*.001),2./(dx*.001)):0.;
   c[i].pressure=vec4(0,0,0,p.process.w>=0.?p.process.w:k);
   // Staggered predictor. The old face field is read before any face is
   // replaced. Viscous diffusion is explicit and applied on face DOFs.
   vec3 v=c[i].face.xyz;
   for(int a=0;a<3;a++){
    int j=nb(i,a*2);float mob=face_mob(i,j);
    c[i].work[a]=mob;
    if(mob<=0.){v[a]=0.;continue;}
    float lap=0.;for(int d=0;d<6;d++){int kidx=nb(i,d);lap+=(kidx>=0?c[kidx].face[a]:0.)-c[i].face[a];}
    float t=fluid(i)?temp(i):temp(j);
    float mu=.0076*exp(5500.*(1./(max(t,1435.)+273.15)-1./1708.15));
    // Advection is performed with the accepted geometric metal flux below.
    float force=(a==1?-p.step.z:0.)+mu/rho*1e6*lap/(dx*dx);
    // Interpolate cell-centered surface traction to the shared MAC
    // face; use the liquid side on a metal/gas face.
    float wi=fluid(i)?1.:0.,wj=fluid(j)?1.:0.;
    force+=(surface_acceleration(i)[a]+surface_acceleration(j)[a])/max(wi+wj,1.);
    v[a]=(v[a]+dt*force)*mob;
   }
   c[i].next=vec4(v,0.);
  }
  sync_field();
  for(int row=lane;row<active_count;row+=64){int i=active_ids[n+row];c[i].face=c[i].next;}
  sync_field();
  // Pressure on cell centers, velocity at shared faces. A free-surface
  // pressure jump and projection use the identical face coefficient.
  float alpha=dt*1e6/(rho*dx);
  float scale=0.;
  for(int row=lane;row<mobile_count;row+=64){
   int i=active_ids[row];
   float div=0.,diag=0.,boundary=0.;
   for(int a=0;a<6;a++){
    int j=nb(i,a);float mob=projected_mob(i,a);diag+=mob;div+=F(i,a);
    if(mob>0.&&!active_liquid(j))boundary+=mob*gas_p(i,ax);
   }
   c[i].pressure.y=boundary-div/alpha;c[i].pressure.z=diag>0.?1./diag:0.;
   scale=max(scale,abs(c[i].pressure.y));
  }
  residual[lane]=scale;barrier();
  for(int st=32;st>0;st/=2){if(lane<st)residual[lane]=max(residual[lane],residual[lane+st]);barrier();}
  if(lane==0){rhs_scale=max(residual[0],1.);converged=0;}barrier();
  for(int sweep=0;sweep<96;sweep++){
   for(int parity=0;parity<2;parity++){
    for(int row=lane;row<mobile_count;row+=64){
     int i=active_ids[row];
     ivec3 q=xyz(i);if(((q.x+q.y+q.z)&1)!=parity)continue;
     float sum=c[i].pressure.y;
     for(int a=0;a<6;a++){int j=nb(i,a);if(active_liquid(j))sum+=projected_mob(i,a)*c[j].pressure.x;}
     c[i].pressure.x=mix(c[i].pressure.x,sum*c[i].pressure.z,1.35);
    }sync_field();
   }
   if((sweep&7)==7){
    float err=0.;
    for(int row=lane;row<mobile_count;row+=64){
     int i=active_ids[row];if(c[i].pressure.z<=0.)continue;
     float sum=c[i].pressure.y;
     for(int a=0;a<6;a++){int j=nb(i,a);if(active_liquid(j))sum+=projected_mob(i,a)*c[j].pressure.x;}
     err=max(err,abs(sum-c[i].pressure.x/c[i].pressure.z)/rhs_scale);
    }
    residual[lane]=err;barrier();
    for(int st=32;st>0;st/=2){if(lane<st)residual[lane]=max(residual[lane],residual[lane+st]);barrier();}
    if(lane==0)converged=residual[0]<.001?1:0;barrier();if(converged==1)break;
   }
  }
  if(lane==0)c[0].ledger.w=max(c[0].ledger.w,residual[0]);
  for(int row=lane;row<active_count;row+=64)for(int a=0;a<3;a++){
   int i=active_ids[n+row];
   int j=nb(i,2*a);float mob=c[i].work[a];
   if(mob<=0.){c[i].face[a]=0.;c[i].flux[a]=0.;continue;}
   float pi=active_liquid(i)?c[i].pressure.x:gas_p(j,ax);
   float pj=active_liquid(j)?c[j].pressure.x:gas_p(i,ax);
   float u=c[i].face[a]-alpha*mob*(pj-pi);
   c[i].face[a]=u;
   int donor=u>=0.?i:j;
   // PLIC swept slab through the donor cell. All subsequent limiters
   // operate on the shared signed flux, not independent cell values.
   float courant=abs(u)*dt/dx;
   atomicMax(active_ids[3*n],floatBitsToInt(isnan(courant)||isinf(courant)?1e10:courant));
   float distance=min(courant,.35);
   c[i].flux[a]=fluid(donor)?sign(u)*swept_volume(donor,a,u,distance):0.;
  }
  sync_field();
  // Limit donor budgets first. Receiver capacity must be computed
  // from the actual remaining outgoing flux, not the original flux
  // before its donor limit. All faces have one signed shared value.
  for(int row=lane;row<active_count;row+=64){
   int i=active_ids[n+row];
   float outgoing=0.;
   for(int a=0;a<6;a++)outgoing+=max(signed_flux(i,a),0.);
   float available=max(c[i].state.x,0.)*phase(i);
   c[i].work.x=outgoing>0.?min(1.,available/outgoing):1.;
  }
  sync_field();
  for(int row=lane;row<active_count;row+=64)for(int a=0;a<3;a++){
   int i=active_ids[n+row];int j=nb(i,a*2);
   if(j<0||active_ids[2*n+j]==0)continue;
   float f=c[i].flux[a];int donor=f>=0.?i:j;
   c[i].flux[a]=f*c[donor].work.x;
  }
  sync_field();
  // Receiver limiting propagates upstream when an initially full
  // receiver loses its outgoing capacity. Iterate to an absolute
  // volume residual, not a relative factor (tiny fluxes are harmless).
  // Use raw occupancy so previous roundoff cannot accumulate as fill.
  // No state clipping, invented metal, or pressure-tolerance relaxation.
  for(int limiter=0;limiter<128;limiter++){
   if(lane==0)limiting=0;
   barrier();
   for(int row=lane;row<active_count;row+=64){
    int i=active_ids[n+row];
    float outgoing=0.,incoming=0.;
    for(int a=0;a<6;a++){float f=signed_flux(i,a);outgoing+=max(f,0.);incoming+=max(-f,0.);}
    float capacity=max(0.,1.-c[i].state.x+outgoing);
    c[i].work.y=incoming>0.?min(1.,capacity/incoming):1.;
    if(incoming-capacity>2e-7)atomicOr(limiting,1);
   }
   sync_field();
   if(limiting==0)break;
   for(int row=lane;row<active_count;row+=64)for(int a=0;a<3;a++){
    int i=active_ids[n+row];int j=nb(i,a*2);
    if(j<0||active_ids[2*n+j]==0)continue;
    float f=c[i].flux[a];int receiver=f>=0.?j:i;
    c[i].flux[a]=f*c[receiver].work.y;
   }
   sync_field();
  }
  // Same antisymmetric face flux transports volume, enthalpy and
  // material provenance. Frozen material is never advected by itself.
  for(int row=lane;row<active_count;row+=64){
   int i=active_ids[n+row];
   vec4 u=c[i].state;
   vec3 momentum=fill(i)*center_velocity(i);
   vec2 backing=joint[i].xy;
   for(int a=0;a<6;a++){
    int j=nb(i,a);float f=signed_flux(i,a);
    if(abs(f)<1e-14||j<0)continue;
    int donor=f>=0.?i:j;
    vec4 d=c[donor].state/max(c[donor].state.x,1e-12);
    // Transfer liquid enthalpy, not a homogeneous solid/liquid mixture.
    d.y+=latent*(1.-phase(donor));
    u-=f*d;
    momentum-=f*center_velocity(donor);
    backing-=f*joint[donor].xy/max(c[donor].state.x,1e-12);
   }
   c[i].next=u;
   c[i].pressure.xyz=momentum;
   joint[i].zw=backing;
   if(any(isnan(u))||any(isinf(u))||u.x<-.0001||u.x>1.0001||u.y<-.0001)atomicOr(active_ids[3*n+1],1);
  }
  sync_field();
  for(int row=lane;row<active_count;row+=64){int i=active_ids[n+row];c[i].state=c[i].next;joint[i].xy=joint[i].zw;}
  sync_field();
  // Map flux-transported cell momentum to staggered velocity DOFs.
  // This is a collocated-to-MAC approximation, not a fully conservative
  // staggered dual-volume momentum discretization.
  for(int row=lane;row<active_count;row+=64){
   int i=active_ids[n+row];
   for(int a=0;a<3;a++){
    int j=nb(i,2*a);
    if(j<0||active_ids[2*n+j]==0||face_mob(i,j)<=0.){c[i].face[a]=0.;continue;}
    float fi=fluid(i)?fill(i):0.,fj=fluid(j)?fill(j):0.;
    float mi=fi>0.?c[i].pressure[a]:0.,mj=fj>0.?c[j].pressure[a]:0.;
    c[i].face[a]=(mi+mj)/max(fi+fj,1e-8);
   }
  }
  sync_field();
  // One rod, one budget. Subcell bilinear weighting removes the
  // nearest-column discontinuity as the moving wire crosses a cell.
  // Uncontacted portions remain uncaptured, never teleport to a more
  // convenient molten cell. This is still a reduced contact model.
  if(lane==0&&p.options.y>.5&&p.process.z>0.&&abs(p.options.x)<=dx*.75){
   vec2 tip=vec2(ax+p.options.w,p.heat.w);
   vec2 g=tip/dx-.5;ivec2 base=ivec2(floor(g));vec2 blend=g-vec2(base);
   for(int dz=0;dz<2;dz++)for(int xx=0;xx<2;xx++){
    ivec2 col=base+ivec2(xx,dz);
    float weight=(xx==0?1.-blend.x:blend.x)*(dz==0?1.-blend.y:blend.y);
    if(weight<1e-8)continue;
    int donor=-1;
    for(int y=p.dims.y-2;y>=1;y--){
     int i=at(ivec3(col.x,y,col.y));
     if(fill(i)<1e-5)continue;
     int j=nb(i,2);
     if(fluid(i)&&phase(i)>.15&&fill(j)<.9999&&c[i].state.y-fill(i)*hs>1e-6){donor=i;break;}
     // For an untouched cut cell, test the actual wire axis against
     // the analytic bevel instead of treating partial stock as opaque.
     float halfwidth=p.groove.z*.5+max(0.,float(y)*dx-p.groove.x-p.groove.w)*p.shape.x;
     bool open_cut=p.groove.z>0.&&float(y)*dx>=p.groove.x-1e-6&&abs(tip.y-p.shape.w)<halfwidth&&fill(i)<.9999&&c[i].state.w<1e-6;
     if(!open_cut)break;
    }
    if(donor<0)continue;
    float amount=weight*p.process.z*dt/cv;
    // Preserve at least the solidus energy in the donor. The energy
    // used to melt filler comes from the metal already in the pool.
    float available=max(0.,c[donor].state.y-fill(donor)*hs);
    float local=min(amount,min(max(0.,1.-c[donor].state.x),available/hs));
    c[donor].state.x+=local;c[donor].state.z+=local;c[donor].ledger.z+=local;
    amount-=local;
    int receiver=nb(donor,2);
    if(receiver>=0&&amount>0.&&(!solid(receiver)||fill(receiver)<1e-5)){
     float melt_h=hs+.1*(hl-hs);
     available=max(0.,c[donor].state.y-fill(donor)*hs);
     float transferred=min(amount,min(max(0.,1.-c[receiver].state.x),available/melt_h));
     float energy=transferred*melt_h;
     c[donor].state.y-=energy;
     c[receiver].state.x+=transferred;c[receiver].state.y+=energy;
     c[receiver].state.z+=transferred;c[receiver].ledger.z+=transferred;
    }
   }
  }
  sync_field();
 }
}
"""
var rd:RenderingDevice
var shader:RID
var pipeline:RID
var buffer:RID
var active_buffer:RID
var checkpoint:RID
var joint_buffer:RID
var joint_checkpoint:RID
var has_backing:bool=false
var retries:int=0
var last_cfl:float=0.0
var bindings:RID
var dims:Vector3i
var cells:int=0
var error:String=""
var last_ms:float=0.0
var owner_thread:int=0

func initialize(size:Vector3i,initial:PackedFloat32Array,backing_initial:PackedFloat32Array=PackedFloat32Array())->bool:
 dims=size;cells=size.x*size.y*size.z;owner_thread=OS.get_thread_caller_id()
 if initial.size()!=cells*4:error="VOF initial state size";return false
 rd=RenderingServer.create_local_rendering_device()
 if rd==null:error="VOF device unavailable";return false
 var src:=RDShaderSource.new();src.source_compute=SOURCE
 var spirv:RDShaderSPIRV=rd.shader_compile_spirv_from_source(src)
 if spirv==null:error="VOF shader compilation unavailable";close();return false
 if not spirv.compile_error_compute.is_empty():error=spirv.compile_error_compute;close();return false
 shader=rd.shader_create_from_spirv(spirv)
 if not shader.is_valid():error="VOF shader creation";close();return false
 pipeline=rd.compute_pipeline_create(shader)
 var packed:=PackedFloat32Array();packed.resize(cells*32)
 for i in range(cells):
  for j in range(4):packed[i*32+j]=initial[i*4+j]
 buffer=rd.storage_buffer_create(packed.size()*4,packed.to_byte_array())
 checkpoint=rd.storage_buffer_create(packed.size()*4)
 var u:=RDUniform.new();u.uniform_type=RenderingDevice.UNIFORM_TYPE_STORAGE_BUFFER;u.binding=0;u.add_id(buffer)
 var active_zero:=PackedByteArray();active_zero.resize((cells*4+8)*4)
 active_buffer=rd.storage_buffer_create(active_zero.size(),active_zero)
 var active_uniform:=RDUniform.new();active_uniform.uniform_type=RenderingDevice.UNIFORM_TYPE_STORAGE_BUFFER;active_uniform.binding=1;active_uniform.add_id(active_buffer)
 var joints:=PackedFloat32Array();joints.resize(cells*4)
 has_backing=backing_initial.size()==cells
 if has_backing:
  for i in range(cells):joints[i*4]=backing_initial[i]
 joint_buffer=rd.storage_buffer_create(joints.size()*4,joints.to_byte_array())
 joint_checkpoint=rd.storage_buffer_create(joints.size()*4)
 var ju:=RDUniform.new();ju.uniform_type=RenderingDevice.UNIFORM_TYPE_STORAGE_BUFFER;ju.binding=2;ju.add_id(joint_buffer)
 var uniforms:Array[RDUniform]=[u,active_uniform,ju]
 bindings=rd.uniform_set_create(uniforms,shader,0)
 if not pipeline.is_valid() or not buffer.is_valid() or not active_buffer.is_valid() or not checkpoint.is_valid() or not joint_buffer.is_valid() or not joint_checkpoint.is_valid() or not bindings.is_valid():error="VOF allocation";close();return false
 return true

func step(dt:float,dx:float,gravity:float,steps:int,amps:float=0.0,volts:float=0.0,arc_x:float=0.0,arc_z:float=0.0,electrode_y:float=0.0,travel:float=0.0,feed:float=0.0,curvature:float=-1.0,heat:bool=false,adiabatic:bool=true,rod_x:float=-.9,rod_y:float=0.0,gap_mm:float=-1.0,geometry:PackedFloat32Array=PackedFloat32Array())->bool:
 if rd==null or OS.get_thread_caller_id()!=owner_thread or steps<1 or steps>32 or dt<=0.0:error="VOF dispatch arguments";return false
 var start:int=Time.get_ticks_usec()
 var bytes:int=cells*32*4
 if rd.buffer_copy(buffer,checkpoint,0,0,bytes)!=OK:error="VOF checkpoint copy";return false
 if rd.buffer_copy(joint_buffer,joint_checkpoint,0,0,cells*16)!=OK:error="VOF joint checkpoint";return false
 for attempt in range(5):
  if attempt>0:
   if rd.buffer_copy(checkpoint,buffer,0,0,bytes)!=OK:error="VOF rollback copy";return false
   if rd.buffer_copy(joint_checkpoint,joint_buffer,0,0,cells*16)!=OK:error="VOF joint rollback";return false
   retries+=1
  if rd.buffer_clear(active_buffer,cells*3*4,8)!=OK:error="VOF diagnostic clear";return false
  var subdivisions:int=1<<attempt
  dispatch_interval(dt/float(subdivisions),dx,gravity,steps*subdivisions,amps,volts,arc_x,arc_z,electrode_y,travel,feed,curvature,heat,adiabatic,rod_x,rod_y,gap_mm,geometry)
  var diagnostics:PackedByteArray=rd.buffer_get_data(active_buffer,cells*3*4,8)
  if diagnostics.size()!=8:error="VOF diagnostic readback";return false
  last_cfl=diagnostics.decode_float(0)
  if diagnostics.decode_s32(4)==0 and is_finite(last_cfl) and last_cfl<=.35:
   last_ms=float(Time.get_ticks_usec()-start)*.001
   error="";return true
  print("VOF ROLLBACK | attempt ",attempt+1," | CFL ",last_cfl," | bounds flag ",diagnostics.decode_s32(4))
 if rd.buffer_copy(checkpoint,buffer,0,0,bytes)!=OK:error="VOF terminal rollback copy";return false
 if rd.buffer_copy(joint_checkpoint,joint_buffer,0,0,cells*16)!=OK:error="VOF terminal joint rollback";return false
 rd.submit();rd.sync()
 error="VOF adaptive step rejected after five attempts (CFL %.5f)"%last_cfl
 return false

func dispatch_interval(dt:float,dx:float,gravity:float,steps:int,amps:float,volts:float,arc_x:float,arc_z:float,electrode_y:float,travel:float,feed:float,curvature:float,heat:bool,adiabatic:bool,rod_x:float,rod_y:float,gap_mm:float,geometry:PackedFloat32Array):
 var list:int=rd.compute_list_begin()
 rd.compute_list_bind_compute_pipeline(list,pipeline);rd.compute_list_bind_uniform_set(list,bindings,0)
 # Thermal diffusion has a separate stability limit. Couple every
 # <=3.12 ms while retaining all original 0.39 ms capillary steps.
 # Parallel heat uses one invocation per cell and global dispatch
 # barriers; mechanical pressure stays local to one workgroup.
 var done:int=0
 while done<steps:
  var count:int=mini(steps-done,mini(8,maxi(1,floori(.00312/dt+1e-6))))
  var x:float=arc_x+travel*done*dt
  var constants:PackedByteArray=PackedInt32Array([dims.x,dims.y,dims.z,cells]).to_byte_array()
  constants.append_array(PackedFloat32Array([dt*count,dx,gravity,1.0,amps,volts,x,arc_z,electrode_y,travel,feed,curvature,rod_y,1.0 if heat else 0.0,1.0 if adiabatic else 0.0,rod_x]).to_byte_array())
  constants.append_array(PackedInt32Array([3,0,0,0]).to_byte_array())
  constants.encode_float(84,gap_mm)
  var geom:PackedFloat32Array=geometry if geometry.size()==8 else PackedFloat32Array([0,0,0,0,0,0,0,0])
  constants.append_array(geom.to_byte_array())
  if heat:
   rd.compute_list_set_push_constant(list,constants,constants.size());rd.compute_list_dispatch(list,ceili(float(cells)/64.0),1,1);rd.compute_list_add_barrier(list)
  constants.encode_s32(80,0)
  rd.compute_list_set_push_constant(list,constants,constants.size());rd.compute_list_dispatch(list,ceili(float(cells)/64.0),1,1);rd.compute_list_add_barrier(list)
  if heat:
   constants.encode_s32(80,7)
   rd.compute_list_set_push_constant(list,constants,constants.size());rd.compute_list_dispatch(list,ceili(float(dims.x*dims.z)/64.0),1,1);rd.compute_list_add_barrier(list)
  if not adiabatic:
   constants.encode_s32(80,6)
   rd.compute_list_set_push_constant(list,constants,constants.size());rd.compute_list_dispatch(list,ceili(float(cells)/64.0),1,1);rd.compute_list_add_barrier(list)
  constants.encode_s32(80,4)
  rd.compute_list_set_push_constant(list,constants,constants.size());rd.compute_list_dispatch(list,1,1,1);rd.compute_list_add_barrier(list)
  constants.encode_s32(80,1)
  rd.compute_list_set_push_constant(list,constants,constants.size());rd.compute_list_dispatch(list,ceili(float(cells)/64.0),1,1);rd.compute_list_add_barrier(list)
  constants.encode_s32(80,5)
  rd.compute_list_set_push_constant(list,constants,constants.size());rd.compute_list_dispatch(list,ceili(float(cells)/64.0),1,1);rd.compute_list_add_barrier(list)
  constants.encode_float(16,dt);constants.encode_float(28,float(count));constants.encode_s32(80,2)
  rd.compute_list_set_push_constant(list,constants,constants.size());rd.compute_list_dispatch(list,1,1,1);rd.compute_list_add_barrier(list)
  done+=count
 rd.compute_list_end();rd.submit();rd.sync()

func read()->PackedFloat32Array:
 if rd==null:return PackedFloat32Array()
 return rd.buffer_get_data(buffer).to_float32_array()

func read_joint()->PackedFloat32Array:
 return rd.buffer_get_data(joint_buffer).to_float32_array() if rd!=null and has_backing else PackedFloat32Array()

func close():
 if rd==null:return
 if bindings.is_valid():rd.free_rid(bindings)
 if buffer.is_valid():rd.free_rid(buffer)
 if active_buffer.is_valid():rd.free_rid(active_buffer)
 if checkpoint.is_valid():rd.free_rid(checkpoint)
 if joint_buffer.is_valid():rd.free_rid(joint_buffer)
 if joint_checkpoint.is_valid():rd.free_rid(joint_checkpoint)
 if pipeline.is_valid():rd.free_rid(pipeline)
 if shader.is_valid():rd.free_rid(shader)
 rd.free();rd=null
