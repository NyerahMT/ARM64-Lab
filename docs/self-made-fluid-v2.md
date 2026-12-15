# Fluid dynamics V2 — increment 1

## Governing reduced-order model

At each active face, use depth-averaged momentum, with pressure from nonlinear
surface area, hydrostatic head and the existing arc pressure. Use the
existing Marangoni term and local mobile layer above the solid floor.

rho du/dt = (p_i-p_j)/dx + 1.5 (gamma_j-gamma_i)/(d dx)
            - (3 mu/d^2 + A_mush) u

A_mush = C (1-f)^2/(f^3+epsilon).

Face history is stored as an equivalent height transfer rate (mm/s).
Backward Euler couples momentum to the updated height and preserves pairwise
volume exactly up to floating-point rounding. Donor constraints protect the
solid floor. An edge touching a frozen cell is cleared.

## References / parameter provenance

- Ebrahimi et al., A simulation-based approach to characterise melt-pool
  oscillations during gas tungsten arc welding, IJHMT (2021).
  https://doi.org/10.1016/j.ijheatmasstransfer.2020.120535
  Table 1: nominal AISI 304 liquid viscosity 0.0067 Pa s.
- The Effect of Groove Shape on Molten Metal Flow Behaviour in Gas Metal Arc
  Welding, Materials 14 (2021), 7444.
  https://doi.org/10.3390/ma14237444
  Enthalpy-porosity momentum sink formulation. This is GMAW, not a
  calibration dataset for our GTAW process.
- Ansys Fluent melting theory, momentum equations:
  https://ansyshelp.ansys.com/public/Views/Secured/corp/v271/en/flu_th/flu_th_sec_melt_theory_momentum.html

Mushy constant 1e4 kg/m^3/s and the rational viscosity-temperature slope are
provisional closure choices, not experimentally fitted values. The density,
nominal mobile depth and arc model remain as in the previous revision.

## Limitations / validation

This is a reduced-order inertial face solver, NOT full Navier–Stokes.
It does not yet solve convective momentum advection, depth-resolved flow,
energy-dependent melt depth, solute transport, or dynamic contact-angle
boundary conditions. Backward Euler is dissipative and does not establish
physical ripple amplitude or capillary oscillation frequency.

Tests: zero-pressure retained momentum, progressive mushy damping, frozen
face blocking, mass conservation, substrate invariance, long filler capture,
multipass and HMI. No claim of experimental or iOS performance validation.
