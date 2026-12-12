extends RefCounted
# All geometry is original. Same route is used for validation, price and rendering.
const EDGE=.18
const LANE=.13
const BEND_COST=.18
const XMIN=-5.72
const XMAX=5.72
const ZMIN=-4.72
const ZMAX=4.72
static func bounds(o: Dictionary,types: Dictionary) -> AABB:
 var s: Array=types[o.type].size
 var w:float=s[2] if int(o.rot)%2 else s[0]
 var d:float=s[0] if int(o.rot)%2 else s[2]
 return AABB(Vector3(o.x-w/2,0,o.z-d/2),Vector3(w,s[1],d))
static func radius(k: String) -> float:
 return .017 if k=="data" else .035 if k in ["power","mv","hv"] else .045
static func height(k: String,layer: String) -> float:
 return 2.98 if layer=="over" else radius(k)+.012
static func limit(k: String) -> float:
 return 45.0 if k in ["data","power","hv","mv"] else 40.0
static func intersects(a: Vector3,b: Vector3,box: AABB) -> bool:
 var lo=0.0;var hi=1.0;var v=b-a
 for i in range(3):
  if absf(v[i])<.000001:
   if a[i]<box.position[i] or a[i]>box.end[i]:return false
  else:
   var u=(box.position[i]-a[i])/v[i];var w=(box.end[i]-a[i])/v[i]
   lo=maxf(lo,minf(u,w));hi=minf(hi,maxf(u,w))
   if lo>hi:return false
 return true
static func clear(a: Vector3,b: Vector3,boxes: Array,margin: float) -> bool:
 for box in boxes:
  if intersects(a,b,box.grow(margin)):return false
 return true
static func boxes_for(objects: Array,types: Dictionary) -> Array:
 var result=[]
 for o in objects:
  if not types[o.type].get("routing_support",false):result.append(bounds(o,types))
 return result
static func usable(p: Vector3,boxes: Array,margin: float) -> bool:
 return p.x>=XMIN and p.x<=XMAX and p.z>=ZMIN and p.z<=ZMAX and clear(p,p,boxes,margin)
# Prefer separated, parallel cable lanes; crossings are currently permitted.
# Project actual installed horizontal segments rather than using arbitrary color offsets.
static func occupied_runs(links: Array,layer: String,skip: int=-1) -> Array:
 var runs=[]
 for l in links:
  if int(l.get("id",-2))==skip or l.get("layer","floor")!=layer:continue
  var pts=decode(l.get("route",[]))
  var y=height(l.k,layer)
  for i in range(1,pts.size()):
   var a=pts[i-1];var b=pts[i]
   if absf(a.y-y)>.025 or absf(b.y-y)>.025:continue
   var delta=b-a
   if delta.length()<.12:continue
   if absf(delta.x)<.005 or absf(delta.z)<.005:
    runs.append({"a":a,"b":b,"r":radius(l.k)})
 return runs
static func separation_cost(a: Vector3,b: Vector3,runs: Array,k: String) -> float:
 var delta=b-a;var horizontal=absf(delta.x)>absf(delta.z)
 var ax=0 if horizontal else 2;var side=2 if horizontal else 0
 var total=0.0
 for r in runs:
  var p:Vector3=r.a;var q:Vector3=r.b
  if absf(p[side]-q[side])>.005:continue
  var gap=absf(p[side]-a[side]);var required=radius(k)+float(r.r)+.025
  if gap>=required:continue
  var overlap=maxf(0.0,minf(maxf(a[ax],b[ax]),maxf(p[ax],q[ax]))-maxf(minf(a[ax],b[ax]),minf(p[ax],q[ax])))
  total+=overlap*12.0*(1.0-gap/required)
 return total
static func cost_path(p: Array,runs: Array,k: String) -> float:
 var c=0.0
 for i in range(1,p.size()):
  c+=p[i-1].distance_to(p[i])+separation_cost(p[i-1],p[i],runs,k)+BEND_COST
 return c
static func leg(a: Vector3,b: Vector3,boxes: Array,runs: Array=[],k: String="power",manual: bool=false) -> Array:
 if not usable(a,boxes,EDGE) or not usable(b,boxes,EDGE):return []
 if a.distance_to(b)<.0001:return [a]
 var best_path=[];var best_cost=INF
 var candidates=[]
 # Two direct orthogonal routes, plus separated parallel lanes.
 for m in [Vector3(b.x,a.y,a.z),Vector3(a.x,a.y,b.z)]:candidates.append([a,m,b])
 if not manual:
  for offset in [-LANE,LANE,-2*LANE,2*LANE,-3*LANE,3*LANE]:
   for x in [a.x+offset,b.x+offset,(a.x+b.x)*.5+offset]:
    candidates.append([a,Vector3(x,a.y,a.z),Vector3(x,a.y,b.z),b])
   for z in [a.z+offset,b.z+offset,(a.z+b.z)*.5+offset]:
    candidates.append([a,Vector3(a.x,a.y,z),Vector3(b.x,a.y,z),b])
 for candidate in candidates:
  var good=true
  for i in range(1,candidate.size()):
   if not usable(candidate[i],boxes,EDGE) or not clear(candidate[i-1],candidate[i],boxes,EDGE):good=false;break
  if not good:continue
  var clean=simplify(candidate)
  var score=cost_path(clean,runs,k)
  if score<best_cost:best_cost=score;best_path=clean
 if not best_path.is_empty() or manual:return best_path
 # If both elbows are blocked, search obstruction-edge lanes.
 var xs=[a.x,b.x,XMIN,XMAX];var zs=[a.z,b.z,ZMIN,ZMAX]
 for box in boxes:
  if a.y<box.position.y-EDGE or a.y>box.end.y+EDGE:continue
  for x in [box.position.x-EDGE-.025,box.end.x+EDGE+.025]:
   if x>XMIN and x<XMAX:xs.append(x)
  for z in [box.position.z-EDGE-.025,box.end.z+EDGE+.025]:
   if z>ZMIN and z<ZMAX:zs.append(z)
 xs.sort();zs.sort()
 var start=Vector2i(xs.find(a.x),zs.find(a.z));var goal=Vector2i(xs.find(b.x),zs.find(b.z))
 var frontier=[start];var cost={start:0.0};var parent={};var closed={}
 var directions=[Vector2i(1,0),Vector2i(-1,0),Vector2i(0,1),Vector2i(0,-1)]
 while not frontier.is_empty():
  var best=0;var best_score=INF
  for i in range(frontier.size()):
   var q:Vector2i=frontier[i]
   var score:float=cost[q]+absf(xs[q.x]-b.x)+absf(zs[q.y]-b.z)
   if score<best_score:best_score=score;best=i
  var cur:Vector2i=frontier.pop_at(best)
  if cur==goal:
   var result=[]
   while true:
    result.push_front(Vector3(xs[cur.x],a.y,zs[cur.y]))
    if cur==start:break
    cur=parent[cur]
   return simplify(result)
  if closed.has(cur):continue
  closed[cur]=true
  var pos=Vector3(xs[cur.x],a.y,zs[cur.y])
  for dir in directions:
   var n:Vector2i=cur+dir
   if n.x<0 or n.y<0 or n.x>=xs.size() or n.y>=zs.size() or closed.has(n):continue
   var next=Vector3(xs[n.x],a.y,zs[n.y])
   if not clear(pos,next,boxes,EDGE):continue
   var bend=0.0
   if parent.has(cur) and cur-parent[cur]!=dir:bend=BEND_COST
   var g:float=cost[cur]+pos.distance_to(next)+separation_cost(pos,next,runs,k)+bend
   if g<cost.get(n,INF):
    cost[n]=g;parent[n]=cur
    if not frontier.has(n):frontier.append(n)
 return []
static func simplify(raw: Array) -> Array:
 var clean=[]
 for p in raw:
  if clean.is_empty() or p.distance_to(clean.back())>.0001:clean.append(p)
 var i=1
 while i<clean.size()-1:
  var a:Vector3=clean[i]-clean[i-1];var b:Vector3=clean[i+1]-clean[i]
  if a.normalized().dot(b.normalized())>.999:clean.remove_at(i)
  else:i+=1
 return clean
static func smooth(raw: Array) -> PackedVector3Array:
 var clean=simplify(raw);var result=PackedVector3Array()
 if clean.is_empty():return result
 result.append(clean[0])
 for i in range(1,clean.size()-1):
  var a:Vector3=clean[i-1];var b:Vector3=clean[i];var c:Vector3=clean[i+1]
  var r=minf(.13,minf(a.distance_to(b),c.distance_to(b))*.35)
  var u=b+(a-b).normalized()*r;var v=b+(c-b).normalized()*r
  result.append(u)
  for j in range(1,7):
   var t=j/6.0;result.append(u.lerp(b,t).lerp(b.lerp(v,t),t))
 if clean.size()>1:result.append(clean.back())
 return result
static func validate(points: PackedVector3Array,boxes: Array,k: String) -> bool:
 if points.size()<2:return false
 for i in range(1,points.size()):
  if points[i].y<radius(k)-.002 or not clear(points[i-1],points[i],boxes,radius(k)+.018):return false
 return true
static func make(a: Vector3,an: Vector3,b: Vector3,bn: Vector3,k: String,bends: Array,layer: String,boxes: Array,runs: Array=[],manual: bool=false) -> PackedVector3Array:
 var y=height(k,layer)
 var la=a+an*.28;var lb=b+bn*.28 if bn!=Vector3.ZERO else b
 var sa=Vector3(la.x,y,la.z);var sb=Vector3(lb.x,y,lb.z)
 var raw=[a,la,sa];var prev=sa
 var way=bends.duplicate()
 way.append([sb.x,sb.z])
 for q in way:
  var dest=Vector3(float(q[0]),y,float(q[1]))
  var path=leg(prev,dest,boxes,runs,k,manual)
  if path.is_empty():return PackedVector3Array()
  raw.append_array(path);prev=dest
 raw.append(lb);raw.append(b)
 var points=smooth(raw)
 return points if validate(points,boxes,k) and length(points)<=limit(k) else PackedVector3Array()
static func encode(p: PackedVector3Array) -> Array:
 var out=[]
 for v in p:out.append([v.x,v.y,v.z])
 return out
static func decode(p: Array) -> PackedVector3Array:
 var out=PackedVector3Array()
 for v in p:out.append(Vector3(v[0],v[1],v[2]))
 return out
static func length(p: PackedVector3Array) -> float:
 var n=0.0
 for i in range(1,p.size()):n+=p[i].distance_to(p[i-1])
 return n
