"""Independent research reference, SI units throughout.
Not the live Godot solver. No real weld qualification implied.
Ebrahimi et al. IJHMT 164 (2021) 120535, Table 1 and eqs. 11, 13-29.
Sahoo et al. Metall. Trans. B 19 (1988) 483-491; Fe-S activity closure.
"""
import math

RHO = 7200.0
CP_SOLID = 702.24
CP_LIQUID = 806.74
TS, TL, T0 = 1673.0, 1723.0, 293.0
LATENT = 247000.0
MU = 0.0067
CP_MUSH = (CP_SOLID + CP_LIQUID) / 2
HS = CP_SOLID * (TS - T0)
HL = HS + CP_MUSH * (TL - TS) + LATENT

def enthalpy(t):
    """Specific enthalpy J/kg, with linear liquid fraction in mush."""
    if t <= TS:
        return CP_SOLID * (t - T0)
    if t < TL:
        return HS + (CP_MUSH + LATENT / (TL - TS)) * (t - TS)
    return HL + CP_LIQUID * (t - TL)

def temperature(e):
    if e <= HS:
        return T0 + e / CP_SOLID
    if e < HL:
        return TS + (e - HS) / (CP_MUSH + LATENT / (TL - TS))
    return TL + (e - HL) / CP_LIQUID

def liquid_fraction(t):
    return min(1.0, max(0.0, (t - TS) / (TL - TS)))

def conductivity(t):
    f = liquid_fraction(t)
    return (1-f)*(10.865 + .014*t) + f*(5.5357 + .0131*t)

def arc_efficiency(i):
    # Published linear interpolation only in 50-300 A domain.
    if not 50 <= i <= 300:
        raise ValueError("current outside reference range")
    return .8 - .1*(i-50)/250

def heat_sigma(i, gap):
    """Eq. 27, gap in m and returned Gaussian standard deviation in m."""
    if i <= 0 or gap <= 0:
        raise ValueError("positive current and gap required")
    return .161*gap**.976 + 2.23e-4*i**.395

def pressure_sigma(i, gap):
    """Eq. 14 interpreted as SI based on magnitude; source unit wording
    is inconsistent. Must be checked against pressure measurements."""
    if i <= 0 or gap <= 0:
        raise ValueError("positive current and gap required")
    return .0703*gap**.823 + 2.04e-4*i**.376

def gaussian(radius, sigma, integrated):
    return integrated/(2*math.pi*sigma*sigma)*math.exp(-.5*(radius/sigma)**2)

def plasma_pressure_force(i):
    return (3+.008*i)*1e-7*i*i

def surface_tension(t, sulfur_activity_wt_pct):
    """Sahoo Fe-S adsorption relation. Activity is not automatically
    identical to sulfur concentration in stainless; explicit assumption.
    Constants use mol (not kmol) units. Not a fixed stainless heat chemistry."""
    if t <= 0 or sulfur_activity_wt_pct < 0:
        raise ValueError("invalid temperature or activity")
    return 1.943-4.3e-4*(t-1809.0)-8.314*t*1.3e-5*math.log1p(
        .00318*sulfur_activity_wt_pct*math.exp(166200/(8.314*t)))

def surface_loss(t, ambient=T0):
    """Eq. 29, W/m2, excluding conduction to surrounding material."""
    return .45*5.670374419e-8*(t**4-ambient**4)+25*(t-ambient)

def advance_column(h, dz, dt, heat_flux=0.0, radiate=False):
    """Conservative 1D finite-volume depth reference (adiabatic back).
    h: J/kg. dz: m. Surface heating W/m2. Positive flow inward.
    First-order explicit time integration; enforce diffusion stability.
    This is a thermal reference, NOT a free-surface CFD simulation.
    """
    ts=[temperature(v) for v in h]
    ks=[conductivity(t) for t in ts]
    if dt*max(ks)/(RHO*CP_SOLID*dz*dz) > .45:
        raise ValueError("unstable explicit timestep")
    faces=[heat_flux-(surface_loss(ts[0]) if radiate else 0.0)]
    for j in range(len(h)-1):
        k=2*ks[j]*ks[j+1]/(ks[j]+ks[j+1])
        faces.append(k*(ts[j]-ts[j+1])/dz)
    faces.append(0.0)
    return [v+dt*(faces[j]-faces[j+1])/(RHO*dz) for j,v in enumerate(h)]

def main():
    for t in (293,1000,1673,1698,1723,2300):
        assert abs(temperature(enthalpy(t))-t)<1e-9
    assert abs(liquid_fraction(1698)-.5)<1e-12
    assert abs((HL-HS)-LATENT-CP_MUSH*(TL-TS))<1e-8
    assert heat_sigma(160,.004)>heat_sigma(160,.002)
    assert pressure_sigma(200,.002)>pressure_sigma(100,.002)
    assert abs(arc_efficiency(50)-.8)<1e-12
    assert abs(arc_efficiency(300)-.7)<1e-12
    for sigma in (heat_sigma(160,.00256),pressure_sigma(160,.00256)):
        dr=sigma/500
        integ=sum(gaussian((j+.5)*dr,sigma,1)*2*math.pi*(j+.5)*dr*dr for j in range(4000))
        assert abs(integ-1)<1e-6
    # Pure-metal slope is negative; adsorbed sulfur changes the slope.
    assert surface_tension(1900,0)<surface_tension(1800,0)
    assert surface_tension(1900,.024)>surface_tension(1800,.024)
    assert surface_tension(2700,.024)<surface_tension(2500,.024)
    # Energy check at two physical wall thicknesses, using the SAME
    # properties and boundary flux; no hand-tuned heat-capacity multiplier.
    for wall in (.003175,.00635):
        n=32
        dz=wall/n
        dt=.0002
        h=[0.0]*n
        q=2e6
        for _ in range(1000):
            h=advance_column(h,dz,dt,q)
        total=sum(h)*RHO*dz
        assert abs(total-q*dt*1000)<1e-6
        assert temperature(h[0])>temperature(h[-1])
        print("REFERENCE COLUMN",wall,"m", "surface K",temperature(h[0]),"back K",temperature(h[-1]),"J/m2",total)
    print("WELD REFERENCE PASS thermophysical inversion, normalized arc sources, sulfur-dependent slope and depth energy conservation")
if __name__=="__main__":
    main()
