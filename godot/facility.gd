extends RefCounted
const Route=preload("res://routing.gd")
const TYPES = {
 "utility":{"name":"Utility switchgear","size":[1.30,2.0,.70],"cost":0,"out":["power","hv"],"cap":{"power":120,"hv":250}},
 "isp":{"name":"Fiber demarcation","size":[.75,1.6,.5],"cost":0,"out":["data"],"cap":{"data":100}},
 "drain":{"name":"Facility drain","size":[.65,.20,.60],"cost":0,"in":["drain"],"cap":{"drain":100}},
 "rack":{"name":"42U compute rack","size":[.72,2.15,1.10],"cost":650,"in":["power","data","supply"],"out":["return"],"kw":8,"gb":10,"heat":8,"revenue":5},
 "dense":{"name":"GPU compute rack","size":[.85,2.15,1.20],"cost":1450,"in":["power","data","supply"],"out":["return"],"kw":18,"gb":25,"heat":18,"revenue":13},
 "pdu":{"name":"Power distributor","size":[1.3,.23,.48],"cost":300,"in":["power"],"out":["power"],"cap":{"power":40}},
 "ups":{"name":"UPS cabinet","size":[.90,1.95,.80],"cost":600,"in":["power"],"out":["power"],"cap":{"power":65}},
 "switch":{"name":"Network distributor","size":[1.30,.23,.48],"cost":280,"in":["data"],"out":["data"],"cap":{"data":40}},
 "chiller":{"name":"Liquid chiller","size":[1.6,1.50,.95],"cost":900,"in":["power","return","soft"],"out":["supply","drain"],"cap":{"supply":48,"return":48,"drain":48,"soft":30},"kw":5,"plant":true,"water":4},
 "pump":{"name":"Supply manifold","size":[1.2,.27,.50],"cost":220,"in":["supply"],"out":["supply"],"cap":{"supply":32}},
 "returner":{"name":"Return manifold","size":[1.2,.27,.50],"cost":220,"in":["return"],"out":["return"],"cap":{"return":32}},
 "substation":{"name":"Utility substation","size":[1.3,1.8,0.8],"cost":850,"in":["hv"],"out":["mv"],"cap":{"hv":250,"mv":250},"category":"Electrical","convert":"hv"},
 "transformer":{"name":"Step-down transformer","size":[1.1,1.5,0.85],"cost":550,"in":["mv"],"out":["power"],"cap":{"mv":160,"power":160},"category":"Electrical","convert":"mv"},
 "pdu3":{"name":"3-way power distributor","size":[0.85,0.24,0.52],"cost":160,"in":["power"],"out":["power"],"cap":{"power":24},"ports":3},
 "power_repeater":{"name":"Power junction","size":[0.48,0.25,0.45],"cost":110,"in":["power"],"out":["power"],"cap":{"power":65},"ports":1},
 "ups_large":{"name":"High-capacity UPS","size":[1.3,2.05,0.9],"cost":1250,"in":["power"],"out":["power"],"cap":{"power":120}},
 "switch3":{"name":"3-port network switch","size":[0.85,0.24,0.52],"cost":150,"in":["data"],"out":["data"],"cap":{"data":25},"ports":3},
 "hub":{"name":"Fiber aggregation hub","size":[0.9,1.7,0.7],"cost":550,"in":["data"],"out":["data"],"cap":{"data":100}},
 "network_repeater":{"name":"Network junction","size":[0.48,0.25,0.45],"cost":100,"in":["data"],"out":["data"],"cap":{"data":80},"ports":1},
 "water_main":{"name":"Mains water inlet","size":[0.7,0.75,0.5],"cost":0,"out":["water"],"cap":{"water":80}},
 "filter":{"name":"Water filtration skid","size":[1,0.95,0.65],"cost":320,"in":["water"],"out":["soft"],"cap":{"water":45,"soft":45},"convert":"water","category":"Water & cooling"},
 "treatment":{"name":"Water softener","size":[1.15,1.25,0.75],"cost":520,"in":["water"],"out":["soft"],"cap":{"water":75,"soft":75},"convert":"water"},
 "buffer":{"name":"Treated water buffer","size":[0.85,1.25,0.8],"cost":300,"in":["soft"],"out":["soft"],"cap":{"soft":65}},
 "water_manifold":{"name":"Water manifold","size":[1.2,0.27,0.5],"cost":200,"in":["soft"],"out":["soft"],"cap":{"soft":55}},
 "drain_collector":{"name":"Drain collector","size":[1.2,0.27,0.5],"cost":180,"in":["drain"],"out":["drain"],"cap":{"drain":100}},
 "cooling_tower":{"name":"Cooling tower","size":[1.55,1.85,1.1],"cost":1500,"in":["power","return","soft"],"out":["supply","drain"],"cap":{"supply":75,"return":75,"drain":80,"soft":35},"kw":8,"plant":true,"water":7},
 "cdu":{"name":"Coolant distribution unit","size":[0.95,1.55,0.85],"cost":650,"in":["supply"],"out":["supply"],"cap":{"supply":60}},
 "cooling_pump":{"name":"Coolant circulation pump","size":[0.85,0.7,0.65],"cost":290,"in":["supply"],"out":["supply"],"cap":{"supply":48}},
 "wall":{"name":"Partition wall","size":[1.6,2.7,0.16],"cost":90,"category":"Construction"},
 "rack3":{"name":"High-density compute rack","size":[0.85,2.15,1.2],"cost":2300,"in":["power","data","supply"],"out":["return"],"kw":24,"gb":30,"heat":24,"revenue":19},
 "rack4":{"name":"Accelerator rack","size":[0.95,2.25,1.25],"cost":3500,"in":["power","data","supply"],"out":["return"],"kw":34,"gb":40,"heat":34,"revenue":29}
}
const KINDS = ["power","data","supply","return","drain","hv","mv","water","soft"]
const PRICE = {"power":3,"data":2,"supply":5,"return":5,"drain":3,"hv":7,"mv":5,"water":4,"soft":4}
var cash: float = 6500.0
var objects: Array = []
var links: Array = []
var next_id: int = 20
var last_error=""
var next_link_id=1
func object(id: int) -> Dictionary:
 for o in objects:
  if int(o.id)==id: return o
 return {}
func add(id: int, kind: String, x: float, z: float, rot: int=0):
 objects.append({"id":id,"type":kind,"x":x,"z":z,"rot":rot})
func category(k: String) -> String:
 var f=TYPES[k]
 if f.has("category"):return f.category
 if f.has("revenue"):return "Compute"
 if f.get("in",[]).has("data") or f.get("out",[]).has("data"):return "Network"
 if f.get("in",[]).has("supply") or f.get("out",[]).has("supply") or f.get("in",[]).has("return") or f.get("out",[]).has("return") or f.get("in",[]).has("soft") or f.get("out",[]).has("soft") or f.get("in",[]).has("drain"):return "Water & cooling"
 return "Electrical"
func slots(o: Dictionary,k: String,out: bool) -> int:
 if o.is_empty() or not TYPES[o.type].get("out" if out else "in",[]).has(k): return 0
 var f=TYPES[o.type]
 if out and f.has("ports"):return int(f.ports)
 if out and (k in ["power","data","supply","water","soft","hv","mv"] and (f.has("cap") and not f.has("revenue"))):return 8
 if not out and k in ["return","drain"]:return 8
 return 1
func port_local(o: Dictionary,k: String,out: bool,slot: int) -> Vector3:
 var f=TYPES[o.type];var w:float=f.size[0];var h:float=f.size[1];var d:float=f.size[2]
 var index=0
 if h<.4:
  for res in f.get("out" if out else "in",[]):
   if res==k:break
   index+=slots(o,res,out)
  index+=slot
  var count=slots(o,k,out)
  return Vector3((index%4-1.5)*w*.21 if count>1 else 0.0,.065+floorf(index/4.0)*.105,(d/2+.065)*(1 if out or o.type=="drain" else -1))
 for direction in [false,true]:
  for res in f.get("out" if direction else "in",[]):
   if direction==out and res==k:
    var n=index+slot
    return Vector3((n%4-1.5)*w*.205,.22+floorf(n/4.0)*.135,d/2+.065)
   index+=slots(o,res,direction)
 return Vector3.ZERO
func normal(o: Dictionary,out: bool) -> Vector3:
 var z=-1.0 if TYPES[o.type].size[1]<.4 and not out and o.type!="drain" else 1.0
 return Vector3(0,0,z).rotated(Vector3.UP,-int(o.rot)*PI/2).snapped(Vector3.ONE*.001)
func port_world(o: Dictionary,k: String,out: bool,slot: int) -> Vector3:
 return Vector3(o.x,0,o.z)+port_local(o,k,out,slot).rotated(Vector3.UP,-int(o.rot)*PI/2)+normal(o,out)*.10
func route(a: int,b: int,k: String,fs: int,ts: int,points: Array,layer: String="floor",manual: bool=false,skip: int=-1) -> PackedVector3Array:
 var x=object(a);var y=object(b)
 if x.is_empty() or y.is_empty():return PackedVector3Array()
 return Route.make(port_world(x,k,true,fs),normal(x,true),port_world(y,k,false,ts),normal(y,false),k,points,layer,Route.boxes_for(objects,TYPES),Route.occupied_runs(links,layer,skip),manual)
func link_by_id(id: int) -> Dictionary:
 for l in links:
  if int(l.get("id",-1))==id:return l
 return {}
func port_link(s: Dictionary,skip: int=-1) -> Dictionary:
 if s.is_empty():return {}
 for l in links:
  if int(l.get("id",-2))==skip or l.k!=s.k:continue
  if (s.out and int(l.from)==s.id and int(l.fs)==s.slot) or (not s.out and int(l.to)==s.id and int(l.ts)==s.slot):return l
 return {}
func socket_from(l: Dictionary,out: bool) -> Dictionary:
 return {"id":int(l.from if out else l.to),"k":l.k,"out":out,"slot":int(l.fs if out else l.ts)}
func cable_clear_for(o: Dictionary) -> bool:
 var box=Route.bounds(o,TYPES)
 for l in links:
  var pts=Route.decode(l.get("route",[]))
  for i in range(1,pts.size()):
   if Route.intersects(pts[i-1],pts[i],box.grow(Route.radius(l.k)+.018)):return false
 return true
func free_slot(id: int,k: String,out: bool) -> int:
 var field = "from" if out else "to"
 var sf = "fs" if out else "ts"
 var used = []
 for l in links:
  if int(l[field])==id and l.k==k: used.append(int(l[sf]))
 for i in range(slots(object(id),k,out)):
  if not used.has(i): return i
 return -1
func path(k: String,a: int,b: int) -> Array:
 var queue: Array = [[a]]
 var seen = {a:true}
 while not queue.is_empty():
  var p: Array = queue.pop_front()
  if p.back()==b: return p
  for l in links:
   if l.k==k and int(l.from)==p.back() and not seen.has(int(l.to)):
    seen[int(l.to)]=true
    queue.append(p+[int(l.to)])
 return []
func prepare_connection(a: int,b: int,k: String,fs: int,ts: int,points: Array,layer: String="floor",manual: bool=false,edit: int=-1) -> Dictionary:
 var result={"ok":false,"error":"Socket occupied or incompatible","route":PackedVector3Array(),"length":0.0,"cost":0.0}
 if not KINDS.has(k) or not layer in ["floor","over"] or a==b or fs<0 or ts<0 or fs>=slots(object(a),k,true) or ts>=slots(object(b),k,false):return result
 if not path(k,b,a).is_empty():result.error="Connection creates a loop";return result
 for l in links:
  if int(l.get("id",-2))==edit:continue
  if l.k==k and ((int(l.from)==a and int(l.fs)==fs) or (int(l.to)==b and int(l.ts)==ts)):return result
  if l.k==k and int(l.from)==a and int(l.to)==b:result.error="Devices already connected";return result
 var old=link_by_id(edit)
 if edit>=0 and (old.is_empty() or int(old.from)!=a or int(old.to)!=b or old.k!=k or int(old.fs)!=fs or int(old.ts)!=ts):
  result.error="Cable edit cannot change endpoints";return result
 var routed=route(a,b,k,fs,ts,points,layer,manual,edit)
 if routed.is_empty():result.error="Route blocked or cable length exceeded";return result
 var distance=Route.length(routed)
 var prior=Route.length(Route.decode(old.route)) if not old.is_empty() else 0.0
 result.route=routed;result.length=distance;result.cost=ceilf(maxf(0,distance-prior)*PRICE[k]);result.error=""
 result.ok=true
 return result
func connect_ports(a: int,b: int,k: String,fs: int,ts: int,points: Array,fee: float=0.0,layer: String="floor",manual: bool=false,edit: int=-1) -> bool:
 var candidate=prepare_connection(a,b,k,fs,ts,points,layer,manual,edit)
 last_error=candidate.error
 if not candidate.ok:return false
 var amount=float(candidate.cost) if fee<0 else fee
 if cash<amount:last_error="Insufficient funds";return false
 var record={"id":next_link_id if edit<0 else edit,"from":a,"to":b,"k":k,"fs":fs,"ts":ts,"points":points.duplicate(true),"route":Route.encode(candidate.route),"layer":layer,"manual":manual,"length":candidate.length}
 if edit>=0:
  var old=link_by_id(edit);var ix=links.find(old)
  if ix<0:last_error="Cable no longer exists";return false
  links[ix]=record
 else:
  next_link_id+=1;links.append(record)
 cash-=amount;last_error=""
 return true
func seed_link(a: int,b: int,k: String,points: Array=[]):
 var fs=free_slot(a,k,true);var ts=free_slot(b,k,false)
 if not connect_ports(a,b,k,fs,ts,points):
  if not connect_ports(a,b,k,fs,ts,[]):
   if not connect_ports(a,b,k,fs,ts,[],0,"over"):push_warning("Seed route blocked "+str(a)+" "+str(b)+" "+k)
func reset():
 cash=8500;objects.clear();links.clear();next_id=20;next_link_id=1
 add(1,"utility",-4.9,-4.15);add(2,"isp",4.9,-4.15);add(3,"drain",-4.95,4.0,2)
 add(4,"ups",-4.8,-1.65);add(5,"pdu",-1.75,.35);add(6,"switch",1.75,.35)
 add(7,"chiller",-4.65,1.9)
 for i in range(4):add(8+i,"rack",-2.1+i*1.6,-1.9)
 add(12,"pump",-2.7,2.05);add(13,"returner",-2.7,3.7,2)
 add(14,"substation",-3.15,-4.15);add(15,"transformer",-1.35,-4.15)
 add(16,"water_main",4.8,3.8,2);add(17,"treatment",3.1,2.9,2);add(18,"buffer",1.25,3.35,2)
 seed_link(1,14,"hv");seed_link(14,15,"mv");seed_link(15,4,"power");seed_link(4,5,"power")
 seed_link(2,6,"data");seed_link(5,7,"power");seed_link(7,3,"drain")
 seed_link(16,17,"water");seed_link(17,18,"soft");seed_link(18,7,"soft")
 seed_link(7,12,"supply");seed_link(13,7,"return")
 for i in range(4):
  var id=8+i
  seed_link(5,id,"power");seed_link(6,id,"data")
  if i==0 or i==2:seed_link(12,id,"supply");seed_link(id,13,"return")
func supply_chain(k: String,target: int,seen: Array=[]) -> Array:
 if seen.has(str(target)+k):return []
 var visited=seen+[str(target)+k]
 for o in objects:
  var f=TYPES[o.type]
  if not f.get("out",[]).has(k):continue
  var p=path(k,int(o.id),target)
  if p.is_empty():continue
  if f.has("convert"):
   var upstream=supply_chain(f.convert,int(o.id),visited)
   if not upstream.is_empty():return upstream+[{"k":k,"path":p}]
  elif o.type in ["utility","isp","water_main"]:return [{"k":k,"path":p}]
 return []
func chain_fits(chain: Array,n: float,load: Dictionary) -> bool:
 if chain.is_empty():return false
 for x in chain:
  if not fits(x.k,x.path,n,load):return false
 return true
func chain_reserve(chain: Array,n: float,load: Dictionary):
 for x in chain:reserve(x.k,x.path,n,load)
func fits(k: String,p: Array,n: float,loads: Dictionary) -> bool:
 if p.is_empty(): return false
 for id in p:
  var cap = TYPES[object(id).type].get("cap",{}).get(k,100000.0)
  if loads.get(k+":"+str(id),0.0)+n>cap: return false
 return true
func reserve(k: String,p: Array,n: float,loads: Dictionary):
 for id in p:
  var key=k+":"+str(id)
  loads[key]=loads.get(key,0.0)+n
func tick() -> Dictionary:
 var load={};var status={};var reason={};var chillers=[];var kw=0.0;var gb=0.0;var heat=0.0;var gross=0.0;var online=0;var total=0;var water=0.0
 for o in objects:
  var f=TYPES[o.type]
  if not f.get("plant",false):continue
  var id=int(o.id);var p=supply_chain("power",id);var w=supply_chain("soft",id)
  var power_ok=chain_fits(p,f.kw,load);var water_ok=chain_fits(w,f.water,load);var drain_ok=not path("drain",id,3).is_empty()
  var good=power_ok and water_ok and drain_ok
  status[id]=good;reason[id]="Operating" if good else "Power unavailable" if not power_ok else "Treated water missing" if not water_ok else "Drain missing"
  if good:
   chillers.append(id);chain_reserve(p,f.kw,load);chain_reserve(w,f.water,load);kw+=f.kw;water+=f.water
 for o in objects:
  var f=TYPES[o.type]
  if not f.has("revenue"):continue
  total+=1
  var id=int(o.id);var p=supply_chain("power",id);var d=supply_chain("data",id);var ok=false
  var power_ok=chain_fits(p,f.kw,load);var data_ok=chain_fits(d,f.gb,load)
  if power_ok and data_ok:
   for c in chillers:
    var s=path("supply",c,id);var r=path("return",id,c)
    if fits("supply",s,f.heat,load) and fits("return",r,f.heat,load):
     chain_reserve(p,f.kw,load);chain_reserve(d,f.gb,load);reserve("supply",s,f.heat,load);reserve("return",r,f.heat,load)
     ok=true;kw+=f.kw;gb+=f.gb;heat+=f.heat;gross+=f.revenue;online+=1;break
  status[id]=ok;reason[id]="Operating" if ok else "Power unavailable / capacity" if not power_ok else "Network unavailable / capacity" if not data_ok else "Coolant supply or return missing / capacity"
 return {"online":online,"total":total,"kw":kw,"gb":gb,"heat":heat,"water":water,"net":maxf(0,gross-kw*.045-water*.02),"status":status,"reason":reason,"load":load}
func persist():
 var f=FileAccess.open("user://facility.json",FileAccess.WRITE)
 if f: f.store_string(JSON.stringify({"schema":2,"cash":cash,"objects":objects,"links":links,"next_id":next_id,"next_link_id":next_link_id}))
func restore() -> bool:
 if not FileAccess.file_exists("user://facility.json"): return false
 var f=FileAccess.open("user://facility.json",FileAccess.READ)
 var d=JSON.parse_string(f.get_as_text()) if f else null
 if not d is Dictionary or not d.has("objects") or not d.has("links"): return false
 cash=float(d.cash); objects=d.objects; links=d.links; next_id=int(d.next_id)
 for o in objects:
  o.id=int(o.id); o.rot=int(o.rot)
 var prior=links.duplicate();links=[];next_link_id=1
 for l in prior:
  var a=int(l.from);var b=int(l.to);var fs=int(l.fs);var ts=int(l.ts);var layer=str(l.get("layer","floor"))
  var manual=bool(l.get("manual",false))
  var x=object(a);var y=object(b)
  if x.is_empty() or y.is_empty() or fs<0 or ts<0 or fs>=slots(x,l.k,true) or ts>=slots(y,l.k,false):continue
  var pts=Route.decode(l.get("route",[]))
  # Preserve the exact installed route rather than auto-rerouting on every launch.
  if pts.size()>=2 and pts[0].distance_to(port_world(x,l.k,true,fs))<.005 and pts[pts.size()-1].distance_to(port_world(y,l.k,false,ts))<.005 and Route.validate(pts,Route.boxes_for(objects,TYPES),l.k) and Route.length(pts)<=Route.limit(l.k):
   if port_link({"id":a,"k":l.k,"out":true,"slot":fs}).is_empty() and port_link({"id":b,"k":l.k,"out":false,"slot":ts}).is_empty() and path(l.k,b,a).is_empty():
    var id=int(l.get("id",next_link_id))
    if id<1 or not link_by_id(id).is_empty():id=next_link_id
    l.id=id;l.from=a;l.to=b;l.fs=fs;l.ts=ts;l.length=Route.length(pts);l.manual=manual
    next_link_id=maxi(next_link_id,id+1);links.append(l);continue
  if not connect_ports(a,b,l.k,fs,ts,l.get("points",[]),0,layer,manual):
   if not connect_ports(a,b,l.k,fs,ts,[],0,layer):connect_ports(a,b,l.k,fs,ts,[],0,"over")
 next_link_id=maxi(next_link_id,int(d.get("next_link_id",1)))
 return true
