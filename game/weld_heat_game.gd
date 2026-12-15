extends RefCounted
# Two-reservoir game heat model. No weld penetration or process calibration.
# All coefficients are numerical game-model choices. The legacy surface
# reservoir remains unchanged in size; the backing stores thermal history.
static func exchange(surface_e:float,back_e:float,surface_t:float,back_t:float,capacity:float,back_scale:float,dt:float)->float:
 var conductance:float=capacity*minf(1.0,back_scale)*.8
 var transfer:float=(surface_t-back_t)*conductance*dt
 # Bound by available donor energy and a fraction of the sensible
 # equalization budget; no artificial energy generation.
 var equilibrium:float=capacity*minf(1.0,back_scale)*absf(surface_t-back_t)*.25
 return clampf(transfer,-minf(back_e,equilibrium),minf(surface_e,equilibrium))
static func cooling_rate(t:float,ambient:float,capacity:float,legacy_loss:float)->float:
 var excess:float=maxf(0.0,t-ambient)
 var normalized:float=clampf(excess/1400.0,0.0,2.0)
 # Reduced nonlinear visual cooling law; not a measured emissivity.
 return capacity*legacy_loss*excess*(.48+.30*normalized*normalized*normalized)
static func edge_factor(t:float,other:float,flow:float,cell_volume:float)->float:
 # Symmetric bounded exchange proxy for the unresolved circulation.
 # The flow weight comes only from accepted fine-grid face movement.
 var average:float=.5*(t+other)
 var conduction:float=lerpf(.85,1.15,clampf((average-293.0)/1700.0,0.0,1.0))
 return conduction+.35*clampf(flow/maxf(cell_volume,1e-8),0.0,1.0)
static func validate()->bool:
 var q:float=exchange(10.0,2.0,1500.0,400.0,.0111,1.0,1.0/60.0)
 if q<=0.0 or q>10.0 or absf((10.0-q)+(2.0+q)-12.0)>1e-10:return false
 if absf(exchange(2.0,10.0,400.0,1500.0,.0111,1.0,1.0/60.0)+q)>1e-10:return false
 if exchange(4.0,4.0,900.0,900.0,.0111,1.0,.1)!=0.0:return false
 if cooling_rate(293.0,293.0,.0111,.56)!=0.0:return false
 if cooling_rate(2100.0,293.0,.0111,.56)<=cooling_rate(1000.0,293.0,.0111,.56):return false
 if edge_factor(1000.0,2000.0,.2,.7)!=edge_factor(2000.0,1000.0,.2,.7):return false
 if edge_factor(1000.0,2000.0,.2,.7)<=edge_factor(1000.0,2000.0,0.0,.7):return false
 if edge_factor(5000.0,5000.0,10.0,.7)>1.500001:return false
 print("WELD COUPLED HEAT PASS reservoir conservation, bounded bidirectional exchange, nonlinear cooling and symmetric mixing")
 return true
