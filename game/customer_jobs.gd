extends RefCounted
# A small deterministic job ledger. Only a verified delivery earns money.
const PAY=[35,65]
const START=250
var cash=START
var solvent=2
var brush=false
var completed=0
var reputation=0
var kind=-1
var phase="idle"
var dirt:Array[float]=[0.0,0.0,0.0,0.0]
var inspected:Array[bool]=[false,false,false,false]
var verified:Array[bool]=[false,false,false,false]
func reset():
 cash=START;solvent=2;brush=false;completed=0;reputation=0;clear_job()
func clear_job():
 kind=-1;phase="idle";dirt.assign([0.0,0.0,0.0,0.0]);inspected.assign([false,false,false,false]);verified.assign([false,false,false,false])
func active()->bool:return phase!="idle"
func customer_name()->String:return "MIKE" if kind==0 else "DANA"
func can_accept(k:int)->bool:
 return k in [0,1] and not active() and solvent>0 and (k==0 or (brush and completed>=1))
func accept(k:int)->bool:
 if not can_accept(k):return false
 kind=k;phase="inspect";solvent-=1
 dirt.assign([1.0,.82,.94,.75] if k==0 else [1.0,1.0,.98,.96])
 inspected.assign([false,false,false,false]);verified.assign([false,false,false,false]);return true
func buy(item:String)->bool:
 match item:
  "solvent":
   if cash<10 or solvent>=20:return false
   cash-=10;solvent+=2;return true
  "brush":
   if cash<70 or brush:return false
   cash-=70;brush=true;return true
 return false
func inspect_section(i:int)->bool:
 if phase!="inspect" or i<0 or i>=4 or inspected[i]:return false
 inspected[i]=true
 if inspected.all(func(v):return v):phase="clean"
 return true
func scrub(i:int,dt:float)->bool:
 if phase!="clean" or i<0 or i>=4 or dirt[i]<=.001 or dt<=0:return false
 var rate=.46 if not brush else .72
 if kind==1:rate*=.72
 dirt[i]=maxf(0.0,dirt[i]-dt*rate)
 if dirt.all(func(v):return v<=.001):phase="verify"
 return true
func verify_section(i:int)->bool:
 if phase!="verify" or i<0 or i>=4 or verified[i] or dirt[i]>.001:return false
 verified[i]=true
 if verified.all(func(v):return v):phase="ready"
 return true
func finish()->int:
 if phase!="ready" or kind not in [0,1] or not verified.all(func(v):return v) or not dirt.all(func(v):return v<=.001):return 0
 var amount:int=PAY[kind];cash+=amount;completed+=1;reputation+=1;clear_job();return amount
func next_sector()->int:
 for i in range(4):
  if phase=="inspect" and not inspected[i]:return i
  if phase=="clean" and dirt[i]>.001:return i
  if phase=="verify" and not verified[i]:return i
 return 0
func short_status()->String:
 match phase:
  "inspect":return "Inspect all four sections"
  "clean":return "Scrub the grime off"
  "verify":return "Check all four sections"
  "ready":return "Return part through phone"
 return "No active job"
func work_text(i:int)->String:
 var pct=roundi(dirt[i]*100.0)
 if phase=="inspect":return "Section "+str(i+1)+"  /  Visual contamination"
 if phase=="clean":return "Section "+str(i+1)+"  /  Grime "+str(pct)+"%"
 if phase=="verify":return "Section "+str(i+1)+"  /  Check cleaned surface"
 return "Part verified  /  Return through phone"
func phone_summary()->String:
 var line="$"+str(cash)+"  •  Solvent "+str(solvent)+"  •  Jobs "+str(completed)+"\n"
 if active():return line+customer_name()+": "+short_status()+"\nPayment on verified return: $"+str(PAY[kind])
 return line+"Mike: clean a greasy flange. Dana: heavy deposits (brush kit + one completed job).\nOrders and customer drop-off are instant for this first pass."
func write(cfg:ConfigFile):
 for key in ["cash","solvent","brush","completed","reputation","kind","phase","dirt","inspected","verified"]:
  cfg.set_value("jobs",key,get(key))
 cfg.set_value("jobs","version",1)
func read(cfg:ConfigFile)->bool:
 if cfg.get_value("jobs","version",0)!=1:return false
 var c=cfg.get_value("jobs","cash",-1);var s=cfg.get_value("jobs","solvent",-1);var b=cfg.get_value("jobs","brush",false)
 var n=cfg.get_value("jobs","completed",0);var r=cfg.get_value("jobs","reputation",0);var k=cfg.get_value("jobs","kind",-1);var ph=cfg.get_value("jobs","phase","idle")
 var d=cfg.get_value("jobs","dirt",[]);var ins=cfg.get_value("jobs","inspected",[]);var ver=cfg.get_value("jobs","verified",[])
 if not c is int or c<0 or not s is int or s<0 or not b is bool or not n is int or n<0 or not r is int or r<0 or not k is int:return false
 if ph not in ["idle","inspect","clean","verify","ready"] or (ph=="idle" and k!=-1) or (ph!="idle" and k not in [0,1]):return false
 if not d is Array or not ins is Array or not ver is Array or d.size()!=4 or ins.size()!=4 or ver.size()!=4:return false
 for i in range(4):
  if not (d[i] is float or d[i] is int) or d[i]<0.0 or d[i]>1.0 or not ins[i] is bool or not ver[i] is bool:return false
 if ph in ["clean","verify","ready"] and not ins.all(func(v):return v):return false
 if ph in ["verify","ready"] and not d.all(func(v):return v<=.001):return false
 if ph=="ready" and not ver.all(func(v):return v):return false
 cash=c;solvent=s;brush=b;completed=n;reputation=r;kind=k;phase=ph
 dirt.assign(d);inspected.assign(ins);verified.assign(ver);return true
func validate()->bool:
 var t=get_script().new()
 if t.can_accept(1) or not t.accept(0) or t.accept(0) or t.finish()!=0 or t.scrub(0,10.0) or t.verify_section(0):return false
 for i in range(4):
  if not t.inspect_section(i):return false
 if t.phase!="clean" or not t.scrub(0,.5):return false
 var cfg=ConfigFile.new();t.write(cfg)
 var restored=get_script().new()
 if not restored.read(cfg) or restored.cash!=250 or restored.solvent!=1 or absf(restored.dirt[0]-t.dirt[0])>.0001:return false
 for i in range(4):
  if not restored.scrub(i,5.0):return false
 if restored.phase!="verify" or restored.finish()!=0:return false
 for i in range(4):
  if not restored.verify_section(i):return false
 if restored.finish()!=35 or restored.finish()!=0 or restored.cash!=285 or restored.completed!=1:return false
 if restored.can_accept(1) or not restored.buy("brush") or restored.buy("brush") or not restored.can_accept(1):return false
 if not restored.accept(1) or restored.solvent!=0 or restored.cash!=215:return false
 for i in range(4):restored.inspect_section(i)
 for i in range(4):restored.scrub(i,6.0)
 for i in range(4):restored.verify_section(i)
 if restored.finish()!=65 or restored.cash!=280 or restored.can_accept(0):return false
 if not restored.buy("solvent") or restored.cash!=270 or restored.solvent!=2:return false
 var file="user://customer-regression.cfg";var cfg2=ConfigFile.new();restored.write(cfg2)
 if cfg2.save(file)!=OK:return false
 var disk=ConfigFile.new()
 if disk.load(file)!=OK:return false
 var after=get_script().new()
 var ok=after.read(disk) and after.cash==270 and after.brush and after.completed==2
 DirAccess.remove_absolute(ProjectSettings.globalize_path(file))
 if ok:print("CUSTOMER LOOP PASS two contracts, phase gates, no duplicate payment, stock and upgrade, disk roundtrip")
 return ok
