"""Reference regression for the optical cubic reconstruction.
Tests math, not GPU execution. Physics height data is never modified."""
from math import floor, isclose
from pathlib import Path

SMOOTH = .55

def weights(t):
    q, r = t*t, t*t*t
    a = (-.5*t+q-.5*r, 1-2.5*q+1.5*r, .5*t+2*q-1.5*r, -.5*q+.5*r)
    b = ((1-t)**3/6, (4-6*q+3*r)/6, (1+3*t+3*q-3*r)/6, r/6)
    return tuple((1-SMOOTH)*x+SMOOTH*y for x,y in zip(a,b))

def derivative(t):
    q=t*t
    a=(-.5+2*t-1.5*q,-5*t+4.5*q,.5+4*t-4.5*q,-t+1.5*q)
    b=((-3+6*t-3*q)/6,(-12*t+9*q)/6,(3+6*t-9*q)/6,3*q/6)
    return tuple((1-SMOOTH)*x+SMOOTH*y for x,y in zip(a,b))

def evaluate(grid,x,z):
    ix,iz=floor(x),floor(z)
    wx,wz=weights(x-ix),weights(z-iz)
    dx,dz=derivative(x-ix),derivative(z-iz)
    h=sx=sz=0.
    for j in range(4):
        for i in range(4):
            v=grid[iz+j-1][ix+i-1]
            h+=v*wx[i]*wz[j]
            sx+=v*dx[i]*wz[j]
            sz+=v*wx[i]*dz[j]
    return h,sx,sz

def bilinear(grid,x,z):
    ix,iz=floor(x),floor(z)
    tx,tz=x-ix,z-iz
    return ((1-tz)*((1-tx)*grid[iz][ix]+tx*grid[iz][ix+1])+
            tz*((1-tx)*grid[iz+1][ix]+tx*grid[iz+1][ix+1]))

def nine_taps(grid,x,z):
    def taps(v):
        b=floor(v)
        w=weights(v-b)
        c=w[1]+w[2]
        return ((b-1,w[0]),(b+w[2]/c,c),(b+2,w[3]))
    return sum(bilinear(grid,i,j)*wx*wz for i,wx in taps(x) for j,wz in taps(z))

for n in range(101):
    t=n/100
    assert abs(sum(weights(t))-1)<1e-12
    assert abs(sum(derivative(t)))<1e-12

plane=[[.2*x-.3*z+.6 for x in range(16)] for z in range(16)]
crown=[[.6*max(0,1-((z-7)/4)**2)*(1+.1*((x%3)-1)) for x in range(16)] for z in range(16)]
for n in range(101):
    x=3.13+n*.075
    z=4.21+n*.048
    h,dx,dz=evaluate(plane,x,z)
    assert isclose(h,.2*x-.3*z+.6,abs_tol=1e-12)
    assert isclose(dx,.2,abs_tol=1e-12) and isclose(dz,-.3,abs_tol=1e-12)
    h,dx,dz=evaluate(crown,x,z)
    e=1e-5
    assert abs(dx-(evaluate(crown,x+e,z)[0]-evaluate(crown,x-e,z)[0])/(2*e))<1e-5
    assert abs(dz-(evaluate(crown,x,z+e)[0]-evaluate(crown,x,z-e)[0])/(2*e))<1e-5
    assert abs(h-nine_taps(crown,x,z))<1e-12

for k in range(3,12):
    for a,b in zip(evaluate(crown,k-1e-7,7.23),evaluate(crown,k+1e-7,7.23)):
        assert abs(a-b)<1e-6
    for a,b in zip(evaluate(crown,7.23,k-1e-7),evaluate(crown,7.23,k+1e-7)):
        assert abs(a-b)<1e-6

shader=(Path(__file__).resolve().parents[1]/"game"/"weld_surface.gdshader").read_text()
assert "RECON_SMOOTH=0.55" in shader
assert "reconstructed_surface(field_uv)" in shader and "smooth_state(field_uv)" in shader
assert "dFdx(VERTEX)" not in shader and "dFdy(VERTEX)" not in shader
print("WELD RECONSTRUCTION PASS planar reproduction, C1 cell continuity, analytic slopes and nine-tap equivalence (CPU reference)")
