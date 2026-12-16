extends RefCounted
# Conservative material parcels coupled to the existing CFD face flux.
# Volumes are equivalent coarse-cell heights per fine-cell footprint.
# This first coupling is column-binned: parcels have 3D positions, mass,
# origin and composition, but lateral transfers follow the existing
# conservative face flux and vertical motion is not independently solved.
# The next backend can reuse these parcels in a general 3D PIC/FLIP grid.
const MAX_PACKETS:int=12
const EPS:float=1e-10
var width:int
var depth:int
var layer_count:int
var cell_mm:float
var area_scale:float
var heights:=PackedFloat64Array()
var filler:=PackedFloat64Array()
var bins:Dictionary={}
var moved:float=0.0
var deposited:float=0.0

# Packet stride: volume, filler volume, original x/y/z (mm).
# Current position is evaluated from the packet's actual volume centroid.
func reset(w:int,d:int,layers:int,mm:float,refine:int):
 width=w;depth=d;layer_count=layers;cell_mm=mm;area_scale=1.0/(refine*refine)
 heights.resize(w*d);heights.fill(0.0)
 filler.resize(w*d);filler.fill(0.0)
 bins.clear();moved=0.0;deposited=0.0
 for z in range(1,d-1):
  for x in range(1,w-1):heights[x+w*z]=3.0

func center(c:int)->Vector2:
 var x:float=.5+(float(c%width)-.5)*sqrt(area_scale)
 var z:float=.5+(floorf(float(c)/width)-.5)*sqrt(area_scale)
 return Vector2(x,z)*cell_mm

func get_bin(c:int)->PackedFloat64Array:
 if bins.has(c):return bins[c]
 var p:=PackedFloat64Array()
 var xz:Vector2=center(c)
 var h:float=heights[c]/layer_count
 if h>EPS:
  for i in range(layer_count):
   p.append_array(PackedFloat64Array([h,0.0,xz.x,(float(i)+.5)*h*cell_mm,xz.y]))
 bins[c]=p
 return p

func compact(p:PackedFloat64Array)->PackedFloat64Array:
 while p.size()>MAX_PACKETS*5:
  # Merge the smallest adjacent pair while retaining both species and
  # mass-weighted original location. No packet mass disappears.
  var best:int=0
  var smallest:float=INF
  for j in range(0,p.size()-5,5):
   var sum:float=p[j]+p[j+5]
   if sum<smallest:smallest=sum;best=j
  var va:float=p[best];var vb:float=p[best+5]
  var v:float=va+vb
  for k in range(2,5):p[best+k]=(p[best+k]*va+p[best+5+k]*vb)/maxf(v,EPS)
  p[best]=v;p[best+1]+=p[best+6]
  for k in range(5):p.remove_at(best+5)
 return p

func add_filler(c:int,v:float):
 if v<=0.0:return
 var p:PackedFloat64Array=get_bin(c)
 var xz:Vector2=center(c)
 p.append_array(PackedFloat64Array([v,v,xz.x,(heights[c]+v*.5)*cell_mm,xz.y]))
 bins[c]=compact(p)
 heights[c]+=v;filler[c]+=v;deposited+=v*area_scale

func transfer(a:int,b:int,request:float)->float:
 if request==0.0:return 0.0
 var source:int=a if request>0.0 else b
 var target:int=b if request>0.0 else a
 var amount:float=minf(absf(request),heights[source])
 if amount<=EPS:return 0.0
 var sp:PackedFloat64Array=get_bin(source)
 var tp:PackedFloat64Array=get_bin(target)
 var remain:float=amount
 var moved_filler:float=0.0
 while remain>EPS and sp.size()>=5:
  var j:int=sp.size()-5
  var old:float=sp[j]
  var take:float=minf(remain,old)
  var f:float=sp[j+1]*take/maxf(old,EPS)
  tp.append_array(PackedFloat64Array([take,f,sp[j+2],sp[j+3],sp[j+4]]))
  sp[j]-=take;sp[j+1]-=f
  moved_filler+=f;remain-=take
  if sp[j]<=EPS:sp.resize(j)
 var actual:float=amount-remain
 bins[source]=sp;bins[target]=compact(tp)
 heights[source]-=actual;heights[target]+=actual
 filler[source]-=moved_filler;filler[target]+=moved_filler
 moved+=actual*area_scale
 return actual if request>0.0 else -actual

func points(c:int)->PackedVector3Array:
 var p:PackedFloat64Array=get_bin(c)
 var xz:Vector2=center(c)
 var y:float=0.0
 var result:=PackedVector3Array()
 for i in range(0,p.size(),5):
  result.append(Vector3(xz.x,(y+p[i]*.5)*cell_mm,xz.y))
  y+=p[i]
 return result

func validate()->bool:
 var actual:float=0.0
 var added:float=0.0
 for c in bins:
  var p:PackedFloat64Array=bins[c]
  var sum:float=0.0;var species:float=0.0
  for i in range(0,p.size(),5):
   if p[i]<0.0 or p[i+1]<-EPS or p[i+1]>p[i]+EPS:return false
   sum+=p[i];species+=p[i+1]
  if absf(sum-heights[c])>1e-7 or absf(species-filler[c])>1e-7:return false
 for c in range(heights.size()):
  actual+=heights[c]*area_scale;added+=filler[c]*area_scale
 var initial:float=float((width-2)*(depth-2))*3.0*area_scale
 return absf(actual-initial-deposited)<1e-6 and absf(added-deposited)<1e-6
