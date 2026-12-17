extends RefCounted
# Conservative height representation for connected, supported columns
# on a flat coupon. This is a rendering reconstruction, not a new
# physical evolution law. Reject disconnected or unsupported topology
# and let the full three-dimensional interface renderer handle it.
var history:Dictionary={}
var normal_history:Dictionary={}
var last_volume:float=0.0
var last_error:float=0.0

static func columns(field:PackedFloat32Array,hot:PackedFloat32Array,nx:int,ny:int,nz:int,dx:float,bottom:float)->Dictionary:
 var base:int=roundi(bottom/dx)
 var h:=PackedFloat32Array();h.resize(nx*nz)
 var live:=PackedFloat32Array();live.resize(nx*nz)
 var total:float=0.0
 var unsupported:float=0.0
 var gap_columns:int=0
 for z in range(nz):
  for x in range(nx):
   var col:int=x+nx*z
   var amount:float=0.0;var seen_gap:bool=false;var invalid:bool=false
   var is_stock:bool=x>0 and x<nx-1 and z>0 and z<nz-1
   for y in range(ny):
    var f:float=clampf(field[x+nx*(y+ny*z)],0.0,1.0)
    total+=f*dx*dx*dx
    if not is_stock or y<base:
     unsupported+=f*dx*dx*dx
     continue
    if f<.005:seen_gap=true
    elif seen_gap and f>.02:invalid=true
    amount+=f
   if not is_stock:continue
   if invalid or field[x+nx*(base+ny*z)]<.95:gap_columns+=1
   h[col]=bottom+amount*dx
   # The liquid state of the upper occupied layer, rather than a
   # maximum phase or an average over the complete stock thickness.
   var remaining:float=1.0
   var melted:float=0.0;var weight:float=0.0
   for y in range(ny-1,base-1,-1):
    var i:int=x+nx*(y+ny*z)
    var f:float=clampf(field[i],0.0,1.0)
    if f<=1e-8:continue
    var w:float=minf(f,remaining)
    melted+=w*clampf(hot[i]/f,0.0,1.0)
    weight+=w;remaining-=w
    if remaining<=1e-6:break
   live[col]=melted/maxf(weight,1e-8)
 return {"valid":unsupported<.0005 and gap_columns==0,"height":h,"live":live,"volume":total,"unsupported":unsupported,"gap_columns":gap_columns}

static func sample(field:PackedFloat32Array,nx:int,nz:int,x:float,z:float,dx:float)->float:
 var u:float=clampf(x/dx-.5,1.0,float(nx-2))
 var v:float=clampf(z/dx-.5,1.0,float(nz-2))
 var a:int=floori(u);var b:int=floori(v)
 var c:int=mini(a+1,nx-2);var d:int=mini(b+1,nz-2)
 return lerpf(lerpf(field[a+nx*b],field[c+nx*b],u-a),lerpf(field[a+nx*d],field[c+nx*d],u-a),v-b)

static func axis_points(n:int,dx:float)->PackedFloat32Array:
 var a:=PackedFloat32Array([dx])
 for i in range(1,n-1):a.append((float(i)+.5)*dx)
 a.append((n-1)*dx)
 return a

func build(data:Dictionary,nx:int,nz:int,dx:float,plate_top:float,bottom:float)->Array:
 if not data["valid"]:history.clear();normal_history.clear();return []
 var heights:PackedFloat32Array=data["height"]
 var live:PackedFloat32Array=data["live"]
 var xs:PackedFloat32Array=axis_points(nx,dx)
 var zs:PackedFloat32Array=axis_points(nz,dx)
 var verts:=PackedVector3Array();var normals:=PackedVector3Array();var colors:=PackedColorArray()
 var indices:=PackedInt32Array();var uv:=PackedVector2Array();var uv2:=PackedVector2Array()
 var scale:float=.08/1.5
 var center:=Vector3(nx*dx*.5,plate_top,nz*dx*.5)
 # Fixed vertex ordering: interpolation history is stable even when
 # a partial fill crosses the old half-full threshold.
 for z in zs:
  for x in xs:
   var y:float=sample(heights,nx,nz,x,z,dx)
   var hx:float=(sample(heights,nx,nz,x+dx*.5,z,dx)-sample(heights,nx,nz,x-dx*.5,z,dx))/dx
   var hz:float=(sample(heights,nx,nz,x,z+dx*.5,dx)-sample(heights,nx,nz,x,z-dx*.5,dx))/dx
   verts.append((Vector3(x,y,z)-center)*scale)
   normals.append(Vector3(-hx,1.0,-hz).normalized())
   colors.append(Color(.43,.45,.47,sample(live,nx,nz,x,z,dx)))
 var w:int=xs.size();var depth:int=zs.size()
 var integrated:float=0.0
 for z in range(depth-1):
  for x in range(w-1):
   var a:int=x+w*z;var b:int=a+1;var c:int=a+w;var d:int=c+1
   # Four triangles through the bilinear midpoint integrate exactly
   # to the average of the four corner heights.
   var m:int=verts.size()
   verts.append((verts[a]+verts[b]+verts[c]+verts[d])*.25)
   normals.append((normals[a]+normals[b]+normals[c]+normals[d]).normalized())
   colors.append((colors[a]+colors[b]+colors[c]+colors[d])*.25)
   indices.append_array(PackedInt32Array([a,b,m,b,d,m,d,c,m,c,a,m]))
   var avg:float=verts[m].y/scale+plate_top
   integrated+=(avg-bottom)*(xs[x+1]-xs[x])*(zs[z+1]-zs[z])
 # Four vertical outside walls and bottom, using distinct wall normals.
 var border:=PackedInt32Array()
 for x in range(w):border.append(x)
 for z in range(1,depth):border.append(w-1+w*z)
 for x in range(w-2,-1,-1):border.append(x+w*(depth-1))
 for z in range(depth-2,0,-1):border.append(w*z)
 var bottom_y:float=(bottom-plate_top)*scale
 for j in range(border.size()):
  var a:int=border[j];var b:int=border[(j+1)%border.size()]
  var va:Vector3=verts[a];var vb:Vector3=verts[b]
  var n:Vector3=Vector3(0,1,0).cross(vb-va).normalized()
  var k:int=verts.size()
  verts.append_array(PackedVector3Array([va,vb,Vector3(va.x,bottom_y,va.z),Vector3(vb.x,bottom_y,vb.z)]))
  for unused in range(4):normals.append(n);colors.append(Color(.43,.45,.47,0.0))
  indices.append_array(PackedInt32Array([k,k+2,k+1,k+1,k+2,k+3]))
 var k:int=verts.size()
 for id in [0,w-1,w*(depth-1),w*depth-1]:
  var v:Vector3=verts[id]
  verts.append(Vector3(v.x,bottom_y,v.z));normals.append(Vector3.DOWN);colors.append(Color(.43,.45,.47,0.0))
 indices.append_array(PackedInt32Array([k,k+2,k+1,k+1,k+2,k+3]))
 var next:Dictionary={};var next_normals:Dictionary={}
 for i in range(verts.size()):
  var current:=Vector4(verts[i].x,verts[i].y,verts[i].z,colors[i].a)
  var prior:Vector4=history.get(i,current)
  uv.append(Vector2(prior.x,prior.y));uv2.append(Vector2(prior.z,prior.w));next[i]=current
  var prior_normal:Vector3=normal_history.get(i,normals[i])
  var encoded:Vector3=prior_normal*.5+Vector3.ONE*.5
  colors[i]=Color(encoded.x,encoded.y,encoded.z,colors[i].a)
  next_normals[i]=normals[i]
 history=next;normal_history=next_normals
 last_volume=integrated;last_error=absf(integrated-float(data["volume"]))
 var arrays:Array=[];arrays.resize(Mesh.ARRAY_MAX)
 arrays[Mesh.ARRAY_VERTEX]=verts;arrays[Mesh.ARRAY_NORMAL]=normals;arrays[Mesh.ARRAY_COLOR]=colors
 arrays[Mesh.ARRAY_INDEX]=indices;arrays[Mesh.ARRAY_TEX_UV]=uv;arrays[Mesh.ARRAY_TEX_UV2]=uv2
 return arrays

static func validate()->bool:
 const NX:int=8
 const NY:int=8
 const NZ:int=8
 const DX:float=.75
 var f:=PackedFloat32Array();f.resize(NX*NY*NZ)
 var hot:=PackedFloat32Array();hot.resize(f.size())
 for z in range(1,NZ-1):
  for x in range(1,NX-1):
   for y in range(1,4):f[x+NX*(y+NY*z)]=1.0
   var i:int=x+NX*(4+NY*z)
   f[i]=.20+.05*float(x-1);hot[i]=f[i]
 var data:Dictionary=columns(f,hot,NX,NY,NZ,DX,DX)
 if not data["valid"]:return false
 var renderer:=new()
 if renderer.build(data,NX,NZ,DX,3.0,DX).is_empty() or renderer.last_error>.0001:return false
 var h:PackedFloat32Array=data["height"]
 if absf(h[1+NX]-(4.2*DX))>.00001:return false
 f[1+NX*(2+NY)]=0.0
 if columns(f,hot,NX,NY,NZ,DX,DX)["valid"]:return false
 print("VOF SURFACE PASS | fractional-layer volume exact within ",renderer.last_error," mm3; disconnected topology rejected")
 return true
