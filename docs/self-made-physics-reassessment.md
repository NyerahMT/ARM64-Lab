# Self Made: research-driven solver reassessment

## Evidence from build 49454725808
Quarter-inch wall, .030 in land, 37.5-degree bevel, 160 A, 12 V,
7.1 IPM travel, .035 in filler, 23.6 IPM feed. Short two-pass fixture,
not a full circumference. First capture 0.9392969; second 0.5826245.
Added cross-sectional areas 2.63159 and 3.601385 mm2. Maximum local
erosion 0.555178 and 0.590144 mm. Center cell protrudes approximately
0.393 and 0.319 mm above its immediate neighbors. All old smoke checks
passed despite these shape defects. The new audit reports these separately.

## Published evidence and model decisions
- Ebrahimi et al. (2021), DOI 10.1016/j.ijheatmasstransfer.2020.120535:
  Table 1 supplies AISI304 rho, cp, k(T), viscosity, latent heat, solidus
  and liquidus. Equations 11, 13-29 motivate surfactant-dependent tension,
  current/gap-dependent normalized heat and pressure sources, surface shear
  and convective/radiative losses. Their resolved VOF simulations used
  ~3 million cells and 10 microsecond time steps, not a phone budget.
  The pressure-width and voltage unit labels in the paper are ambiguous:
  retain the previously documented voltage assumption, do not claim a
  literal unit conversion or measured pressure calibration.
- Ebrahimi et al. (2021), DOI 10.1088/1361-6463/abf808:
  positional effects, sulfur concentration, geometry/arc interaction.
- Aucott et al. (2021), DOI 10.1016/j.ijheatmasstransfer.2021.121679:
  synchrotron-tracer flow measurements; benchmark transport velocity and
  direction rather than inferring flow from a pretty surface.
- Traidia et al. (2013), DOI 10.1016/j.jmatprotec.2013.01.010:
  directly relevant narrow-gap GTAW with filler, gravity and asymmetric
  fusion. Not equivalent to current rotating 1G configuration.
- Jia et al. (2024), DOI 10.1016/j.cma.2023.116673:
  local moving thermal-fluid domain; retain cold geometry and thermal
  wake outside the expensive pool domain.
- 308L GTAW WAAM experimental DOE (2024),
  https://pmc.ncbi.nlm.nih.gov/articles/PMC10972005/ :
  independent width, height, penetration and contact-angle response data;
  1.2 mm wire and distinct process conditions, not direct .889 mm targets.
- 2026 orbital GTAW study,
  https://pmc.ncbi.nlm.nih.gov/articles/PMC13666357/ :
  8 in OD, 8.2 mm wall, 60-degree groove, .9 mm 308L wire, AMI 227.
  Reference primary/background 180/105 A, travel 2.54 mm/s, wire
  9.31 mm/s. Measured pass 1 bottom/top height ratio 1.096, width
  ratio .967; pass 2 height ratio 1.120, width ratio .976.
  Single run per condition; pulse frequency/duty and voltage not confirmed
  in inspected text. Predicted matching geometry is NOT a measured target.
  Larger OD and stationary pipe differ from rotating 1G; hold out until
  geometry and gravity orientation are implemented.

## Audit of current architecture
- CAP=.0111 J/mm2/K and LATENT=4.12 J/mm2 imply effective depth ~2.2-2.3
  mm using Table 1, irrespective of actual wall or filler layers.
  DIFF=4 mm2/s and LOSS=.56/s are fixed. No depth-resolved enthalpy or
  convective enthalpy transport, and no actual fusion boundary.
- Fixed 2.25 mm heat sigma and 1.4 mm pressure sigma ignore changing
  current, local gap and surface geometry; arc width and pressure
  calibration are not measured.
- Constant negative dgamma/dT ignores sulfur/oxygen chemistry and reversal.
  Pressure and thin-film shear are approximate; no plasma shear, Lorentz
  body force, buoyant return flow or momentum advection.
- 0.425 mm height grid, 0.85 mm thermal grid, 1 mm nominal remelt layer:
  a .889 mm wire spans about two fluid cells and one thermal cell.
  Current shape solver is not grid-converged. Pair relaxation can imprint
  cell-scale peaks; four sweeps are not a pressure convergence guarantee.
- Fixed contact angle on partially melted walls is uncalibrated. Root land
  geometry is present, but actual solid-liquid interface and open root
  physics are not resolved. Fixed wire contact kernel and heat partition
  do not resolve the heated wire/pool bridge. Filler sensible/latent
  energy needs consistent transfer into the evolving melt volume.
- Optical filtering and analytic bevel interpolation can hide or distort
  a physically incorrect mesh. Do not calibrate geometry to shader output.

## Replacement architecture
1. Establish offline reference first: SI dimensional functions, measured
   fixtures, conservative depth enthalpy, profile audits. This commit adds
   these foundations in tools/weld_reference.py and weld_profile_audit.py.
2. Extend the reference to local 3D finite volume enthalpy-porosity plus
   VOF/level-set interface, incompressible momentum with conservative
   energy/mass advection, no-slip solid boundaries, contact-line model and
   geometry-dependent arc/filler sources. Validate grid and time-step
   convergence, then compare bead widths/heights/toes and measured flow
   under matched conditions, including wall thickness and multi-pass.
3. For phone use, derive and calibrate a bounded moving-window reduced
   solver against that reference. Coarse global thermal wake, finer local
   surface/depth/momentum, freeze persistent geometry outside pool.
   No claim that full research CFD runs at 60 FPS on iPhone.
4. Validate plate autogenous and wire-fed, closed V, adjacent stringers,
   overlap, varying heat/feed/travel, oscillation and pulses, then open
   roots and non-flat orientations. Require matched experimental cases,
   capture/volume/energy ledgers, resolution convergence, cross sections
   and device GPU/CPU/thermal profiling. Imperfect settings must still
   produce defects rather than an artificially ideal bead.

## Scope
The new reference is an independent 1D thermal column and source/property
library, not a full 3D CFD solver and not connected to live game physics.
The profile audit is report-only so existing packaging is not blocked,
but its quality failure must be visible. No unsupported coefficients
are silently substituted into the shipping model. Next production
migration should be validated against the reference before merging.
