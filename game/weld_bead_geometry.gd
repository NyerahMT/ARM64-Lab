extends RefCounted
# Experimental game-geometry allocator inspired by implicit digital bead
# modelling and uneven-substrate profile recursion. Not a trained physical
# model. Coordinates and heights are in the game's millimetre units.
# The existing thermal/contact solver determines support and retained mass.
# This module only ranks eligible samples; it cannot create or reject filler.
static func allocate(points:PackedVector3Array, weights:PackedFloat64Array, scale:float)->PackedFloat64Array:
 var result=weights.duplicate()
 var count:int=points.size()
 if count<3 or weights.size()!=count:return result
 var total:float=0.0
 var mean_x:float=0.0;var mean_z:float=0.0;var mean_h:float=0.0
 for i in range(count):
  var w:float=maxf(0.0,weights[i])
  total+=w
  mean_x+=w*points[i].x;mean_z+=w*points[i].y;mean_h+=w*points[i].z
 if total<=1e-12:return result
 mean_x/=total;mean_z/=total;mean_h/=total
 # Remove a local weighted tangent plane: an inclined but flat substrate
 # should not itself push the virtual deposit toward the low end.
 var xx:float=0.0;var zz:float=0.0;var xz:float=0.0
 var xh:float=0.0;var zh:float=0.0
 for i in range(count):
  var w:float=maxf(0.0,weights[i])
  var x:float=points[i].x-mean_x
  var z:float=points[i].y-mean_z
  var h:float=points[i].z-mean_h
  xx+=w*x*x;zz+=w*z*z;xz+=w*x*z;xh+=w*x*h;zh+=w*z*h
 var a:float=0.0;var b:float=0.0
 var determinant:float=xx*zz-xz*xz
 if determinant>maxf(1e-12,1e-7*xx*zz):
  a=(xh*zz-zh*xz)/determinant
  b=(zh*xx-xh*xz)/determinant
 elif xx>=zz and xx>1e-10:
  a=xh/xx
 elif zz>1e-10:
  b=zh/zz
 # A bounded soft preference for low relief, not hard filling, smoothing
 # or a forced ideal bead. Preserve the entire existing support.
 var adjusted:float=0.0
 for i in range(count):
  var p:Vector3=points[i]
  var relief:float=p.z-mean_h-a*(p.x-mean_x)-b*(p.y-mean_z)
  result[i]=maxf(0.0,weights[i])*exp(clampf(-relief/maxf(scale,1e-4),-.7,.7))
  adjusted+=result[i]
 if adjusted<=1e-12:return weights.duplicate()
 for i in range(count):result[i]*=total/adjusted
 return result

static func validate()->bool:
 var points=PackedVector3Array([Vector3(-1,-1,0),Vector3(1,-1,0),Vector3(0,0,0),Vector3(-1,1,0),Vector3(1,1,0),Vector3(0,2,9)])
 var w=PackedFloat64Array([1.0,2.0,3.0,2.0,1.0,0.0])
 var flat=allocate(points,w,.8)
 for i in range(w.size()):
  if absf(flat[i]-w[i])>1e-8:return false
 for i in range(points.size()):
  var p:Vector3=points[i]
  points[i]=Vector3(p.x,p.y,p.z+2.0+.5*p.x-.25*p.y)
 var tilted=allocate(points,w,.8)
 for i in range(w.size()):
  if absf(tilted[i]-w[i])>1e-6:return false
 var center:Vector3=points[2]
 center.z+=.6;points[2]=center
 var ridge=allocate(points,w,.8)
 if ridge[2]>=w[2] or ridge[5]!=0.0:return false
 var sum:float=0.0
 for i in range(ridge.size()):
  if ridge[i]<0.0 or not is_finite(ridge[i]):return false
  sum+=ridge[i]
 if absf(sum-9.0)>1e-8:return false
 var mirrored=PackedVector3Array()
 for p in points:mirrored.append(Vector3(p.x,-p.y,p.z))
 var reverse=allocate(mirrored,w,.8)
 for i in range(w.size()):
  if absf(reverse[i]-ridge[i])>1e-6:return false
 print("WELD GEOMETRY ALLOCATOR PASS volume, affine relief, mirror symmetry, cold support and ridge response")
 return true
