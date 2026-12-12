extends RefCounted
const TYPES = {
 "utility":{"name":"Utility switchgear","size":[1.30,2.0,.70],"cost":0,"out":["power"],"cap":{"power":120}},
 "isp":{"name":"Fiber demarcation","size":[.75,1.6,.5],"cost":0,"out":["data"],"cap":{"data":100}},
 "drain":{"name":"Facility drain","size":[.65,.20,.60],"cost":0,"in":["drain"],"cap":{"drain":100}},
 "rack":{"name":"42U compute rack","size":[.72,2.15,1.10],"cost":650,"in":["power","data","supply"],"out":["return"],"kw":8,"gb":10,"heat":8,"revenue":5},
 "dense":{"name":"GPU compute rack","size":[.85,2.15,1.20],"cost":1450,"in":["power","data","supply"],"out":["return"],"kw":18,"gb":25,"heat":18,"revenue":13},
 "pdu":{"name":"Power distributor","size":[1.3,.23,.48],"cost":300,"in":["power"],"out":["power"],"cap":{"power":40}},
 "ups":{"name":"UPS cabinet","size":[.90,1.95,.80],"cost":600,"in":["power"],"out":["power"],"cap":{"power":65}},
 "switch":{"name":"Network distributor","size":[1.30,.23,.48],"cost":280,"in":["data"],"out":["data"],"cap":{"data":40}},
 "chiller":{"name":"Liquid chiller","size":[1.6,1.50,.95],"cost":900,"in":["power","return"],"out":["supply","drain"],"cap":{"supply":48,"return":48,"drain":48},"kw":5},
 "pump":{"name":"Supply manifold","size":[1.2,.27,.50],"cost":220,"in":["supply"],"out":["supply"],"cap":{"supply":32}},
 "returner":{"name":"Return manifold","size":[1.2,.27,.50],"cost":220,"in":["return"],"out":["return"],"cap":{"return":32}}
}
const KINDS = ["power","data","supply","return","drain"]
const PRICE = {"power":3,"data":2,"supply":5,"return":5,"drain":3}
var cash: float = 6500.0
var objects: Array = []
var links: Array = []
var next_id: int = 14
func object(id: int) -> Dictionary:
 for o in objects:
  if int(o.id)==id: return o
 return {}
func add(id: int, kind: String, x: float, z: float, rot: int=0):
 objects.append({"id":id,"type":kind,"x":x,"z":z,"rot":rot})
func slots(o: Dictionary,k: String,out: bool) -> int:
 if o.is_empty() or not TYPES[o.type].get("out" if out else "in",[]).has(k): return 0
 if out and (o.type in ["utility","pdu","switch","pump","isp","ups"] or (o.type=="chiller" and k=="supply")): return 8
 if not out and k in ["return","drain"]: return 8
 return 1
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
func connect_ports(a: int,b: int,k: String,fs: int,ts: int,points: Array,fee: float=0.0) -> bool:
 if a==b or fs<0 or ts<0 or fs>=slots(object(a),k,true) or ts>=slots(object(b),k,false) or cash<fee: return false
 if not path(k,b,a).is_empty(): return false
 for l in links:
  if l.k==k and ((int(l.from)==a and int(l.fs)==fs) or (int(l.to)==b and int(l.ts)==ts)): return false
  if l.k==k and int(l.from)==a and int(l.to)==b: return false
 links.append({"from":a,"to":b,"k":k,"fs":fs,"ts":ts,"points":points})
 cash-=fee
 return true
func seed_link(a: int,b: int,k: String,points: Array=[]):
 connect_ports(a,b,k,free_slot(a,k,true),free_slot(b,k,false),points)
func reset():
 cash=6500; objects.clear(); links.clear(); next_id=14
 add(1,"utility",-4.9,-4.3); add(2,"isp",4.9,-4.3); add(3,"drain",-5.0,3.9)
 add(4,"ups",-4.9,-2.8); add(5,"pdu",-1.9,-.25); add(6,"switch",1.9,-.25)
 add(7,"chiller",-4.7,2.1,1)
 for i in range(4): add(8+i,"rack",-2.4+i*1.6,-2.8)
 add(12,"pump",-3.9,0.7); add(13,"returner",-3.9,1.5)
 seed_link(1,4,"power",[[-5.3,-3.6]])
 seed_link(4,5,"power",[[-5.35,-1.0],[-1.9,-1.0]])
 seed_link(2,6,"data",[[5.1,-1.0],[1.9,-1.0]])
 seed_link(5,7,"power",[[-2.7,.5],[-2.7,2.3]])
 seed_link(7,3,"drain",[[-5.1,3.5]])
 seed_link(7,12,"supply",[[-3.4,2.3],[-3.4,.7]])
 seed_link(13,7,"return",[[-3.1,2.5]])
 for i in range(4):
  var id=8+i
  var x=-2.4+i*1.6
  seed_link(5,id,"power",[[-1.9+i*.12,-1.05-i*.14],[x,-1.05-i*.14]])
  seed_link(6,id,"data",[[1.9-i*.12,-.8-i*.12],[x+.15,-.8-i*.12]])
  if i==0 or i==2:
   seed_link(12,id,"supply",[[-3.3,.05+i*.15],[x-.18,.05+i*.15]])
   seed_link(id,13,"return",[[x+.18,.55+i*.14],[-3.1,.55+i*.14]])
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
 var load={}; var status={}; var chillers=[]; var kw=0.0; var gb=0.0; var heat=0.0; var gross=0.0; var online=0; var total=0
 for o in objects:
  if o.type!="chiller": continue
  var p=path("power",1,int(o.id))
  var good=fits("power",p,5,load) and not path("drain",int(o.id),3).is_empty()
  status[int(o.id)]=good
  if good:
   chillers.append(int(o.id)); reserve("power",p,5,load); kw+=5
 for o in objects:
  var f=TYPES[o.type]
  if not f.has("revenue"): continue
  total+=1
  var id=int(o.id); var p=path("power",1,id); var d=path("data",2,id); var ok=false
  if fits("power",p,f.kw,load) and fits("data",d,f.gb,load):
   for c in chillers:
    var s=path("supply",c,id); var r=path("return",id,c)
    if fits("supply",s,f.heat,load) and fits("return",r,f.heat,load):
     reserve("power",p,f.kw,load); reserve("data",d,f.gb,load); reserve("supply",s,f.heat,load); reserve("return",r,f.heat,load)
     ok=true; kw+=f.kw; gb+=f.gb; heat+=f.heat; gross+=f.revenue; online+=1; break
  status[id]=ok
 return {"online":online,"total":total,"kw":kw,"gb":gb,"heat":heat,"net":maxf(0,gross-kw*.045),"status":status,"load":load}
func persist():
 var f=FileAccess.open("user://facility.json",FileAccess.WRITE)
 if f: f.store_string(JSON.stringify({"cash":cash,"objects":objects,"links":links,"next_id":next_id}))
func restore() -> bool:
 if not FileAccess.file_exists("user://facility.json"): return false
 var f=FileAccess.open("user://facility.json",FileAccess.READ)
 var d=JSON.parse_string(f.get_as_text()) if f else null
 if not d is Dictionary or not d.has("objects") or not d.has("links"): return false
 cash=float(d.cash); objects=d.objects; links=d.links; next_id=int(d.next_id)
 for o in objects:
  o.id=int(o.id); o.rot=int(o.rot)
 for l in links:
  l.from=int(l.from); l.to=int(l.to); l.fs=int(l.fs); l.ts=int(l.ts)
 return true
