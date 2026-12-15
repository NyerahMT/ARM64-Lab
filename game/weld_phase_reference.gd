extends RefCounted
# Dimensionless verification model for a pure material with an isothermal
# phase transition. Equal constant heat capacity and conductivity, unit latent
# heat. No real alloy, heat source, process settings, or weld prediction.
# Basis: Voller, Cross & Markatos (1987), DOI 10.1002/nme.1620240119;
# Voller et al. (1990), DOI 10.1002/nme.1620300419.
# This explicit control-volume discretization is our implementation, not a
# reproduction of either paper's numerical experiments.
const ALPHA:float=.125 # Fourier number; <=1/6 for this 3D stencil
static func theta(h:float)->float:
 if h<1.0:return h
 if h<=2.0:return 1.0
 return h-1.0
static func liquid_fraction(h:float)->float:
 return clampf(h-1.0,0.0,1.0)
static func phase_fixture_initial(n:int)->PackedFloat32Array:
 var a=PackedFloat32Array();a.resize(n*n*n);a.fill(0.0)
 var c:int=n>>1
 a[c+n*(c+n*c)]=12.0
 return a
# Independent CPU oracle: accumulate each shared face exactly once with
# opposite signs, rather than gathering six neighbors per GPU invocation.
static func cpu_step(a:PackedFloat32Array,n:int)->PackedFloat32Array:
 var d=PackedFloat64Array();d.resize(a.size());d.fill(0.0)
 for z in range(n):
  for y in range(n):
   for x in range(n):
    var i:int=x+n*(y+n*z)
    var t:float=theta(a[i])
    if x+1<n:
     var q:float=ALPHA*(theta(a[i+1])-t)
     d[i]+=q;d[i+1]-=q
    if y+1<n:
     var q:float=ALPHA*(theta(a[i+n])-t)
     d[i]+=q;d[i+n]-=q
    if z+1<n:
     var q:float=ALPHA*(theta(a[i+n*n])-t)
     d[i]+=q;d[i+n*n]-=q
 var b=PackedFloat32Array();b.resize(a.size())
 for i in range(a.size()):b[i]=a[i]+d[i]
 return b
static func cpu_run(n:int,steps:int)->PackedFloat32Array:
 var a:PackedFloat32Array=phase_fixture_initial(n)
 for k in range(steps):a=cpu_step(a,n)
 return a
static func max_difference(a:PackedFloat32Array,b:PackedFloat32Array)->float:
 if a.size()!=b.size():return INF
 var err:float=0.0
 for i in range(a.size()):
  if not is_finite(a[i]) or not is_finite(b[i]):return INF
  err=maxf(err,absf(a[i]-b[i]))
 return err
static func inspect_state(a:PackedFloat32Array)->Dictionary:
 var total:float=0.0;var low:float=INF;var high:float=-INF
 var molten:int=0
 var fully_liquid:int=0
 for h in a:
  if not is_finite(h):return {"valid":false}
  total+=h;low=minf(low,h);high=maxf(high,h)
  if liquid_fraction(h)>0.0:molten+=1
  if liquid_fraction(h)>=1.0:fully_liquid+=1
 return {"valid":true,"energy":total,"low":low,"high":high,"molten":molten,"liquid":fully_liquid}
static func validate_cpu()->bool:
 if ALPHA>1.0/6.0 or theta(0.5)!=0.5 or theta(1.5)!=1.0 or theta(2.5)!=1.5 or liquid_fraction(1.5)!=.5:return false
 # Exact discrete phase equilibrium: unequal enthalpies at the same
 # melting temperature must NOT diffuse latent heat on their own.
 var equilibrium=PackedFloat32Array()
 for i in range(64):equilibrium.append(1.0+float(i%5)*.25)
 if max_difference(equilibrium,cpu_step(equilibrium,4))>1e-7:return false
 # Below phase change the discrete insulated-domain cosine eigenmode has
 # known decay. This check is independent of our face implementation.
 var n:int=8
 var wave=PackedFloat32Array();wave.resize(n*n*n)
 var expected=PackedFloat32Array();expected.resize(wave.size())
 var decay:float=pow(1.0-4.0*ALPHA*pow(sin(PI/(2.0*n)),2.0),4.0)
 for z in range(n):
  for y in range(n):
   for x in range(n):
    var i:int=x+n*(y+n*z)
    var mode:float=.2*cos(PI*(float(x)+.5)/n)
    wave[i]=.5+mode;expected[i]=.5+mode*decay
 for k in range(4):wave=cpu_step(wave,n)
 if max_difference(wave,expected)>1e-6:return false
 # Hand-derived first step: six neighboring cells enter the latent heat
 # plateau; the hot center later freezes as energy spreads in a closed box.
 var first:PackedFloat32Array=cpu_run(16,1)
 var last:PackedFloat32Array=cpu_run(16,16)
 var a:Dictionary=inspect_state(first);var b:Dictionary=inspect_state(last)
 if not bool(a["valid"]) or not bool(b["valid"]):return false
 if int(a["molten"])!=7 or int(a["liquid"])!=1 or absf(float(a["high"])-3.75)>1e-6:return false
 if int(b["molten"])!=0 or absf(float(b["energy"])-12.0)>1e-5 or float(b["low"])<0.0:return false
 print("GPU PHASE CPU PASS exact equilibrium, cosine decay, conservative melting and freezing")
 return true
static func assess(n:int,steps:int,output:PackedFloat32Array,elapsed:float)->Dictionary:
 var s:Dictionary=inspect_state(output)
 if not bool(s["valid"]):return {"ok":false,"text":"nonfinite enthalpy"}
 var energy_error:float=absf(float(s["energy"])-12.0)/12.0
 var error:float=0.0
 if n==16:error=max_difference(output,cpu_run(n,steps))
 var expected_molten:int=7 if steps==1 else 0
 var expected_liquid:int=1 if steps==1 else 0
 var ok:bool=energy_error<1e-5 and error<1e-5 and float(s["low"])>=-1e-7 and int(s["molten"])==expected_molten and int(s["liquid"])==expected_liquid
 var line:String="%d³ / %d steps: %.2f ms | E err %.8f | molten %d"%[n,steps,elapsed,energy_error,int(s["molten"])]
 if n==16:line+=" | CPU %.8f"%error
 print("GPU PHASE ","PASS " if ok else "FAIL ",line)
 return {"ok":ok,"text":line}
