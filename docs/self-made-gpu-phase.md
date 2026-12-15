# GPU phase-change research gate

## Provenance
- Voller, Cross & Markatos (1987), *An enthalpy method for convection/diffusion phase change*, DOI https://doi.org/10.1002/nme.1620240119. Formulation accommodates isothermal and ranged latent heat. We implement an original explicit conduction-only discretization; not their full convection model.
- Voller et al. (1990), *Fixed grid techniques for phase change problems: A review*, DOI https://doi.org/10.1002/nme.1620300419. Basis for fixed-grid phase change.
- RWTH Aachen computational multiphase mechanics notes, https://mbd.pages.rwth-aachen.de/courses/cmm/content/script/chapters/phase_change.html . Background on phase enthalpy and Stefan problems.
- Published semi-analytical benchmark framework: https://www.sciencedirect.com/org/science/article/pii/S0961553922000010 . Future independent continuum validation; not reproduced here.
- Godot RenderingDevice, https://docs.godotengine.org/en/stable/classes/class_renderingdevice.html .

## Verification
Dimensionless pure-material test with constant equal properties, isothermal phase change, sealed boundaries, unit sensible heat capacity and latent heat. Coefficients and pulse are synthetic numerical fixtures, not measured steel properties. Explicit conservative face flux, equal/opposite exchange; GPU gather stencil uses same flux law but independent CPU oracle accumulates face pairs. Test exact latent plateau equilibrium, analytical discrete cosine decay below phase transition, hand-computed first step, melting and subsequent freezing, positivity, conservation and CPU/GPU agreement. 16/32/64 cubed; separate one-step and 16-step timings; output is energy not mass. A simple independent NumPy gather calculation of the initial pulse returned seven partially or fully molten cells at step 1, zero at step 16 and total enthalpy 12 both times. Neither that check nor the CPU/GPU agreement establishes continuum convergence or physical weld accuracy.

The in-game PHASE TEST button is independent of production welding. User-reported prior diffusion GPU test: 16^3 0.46 ms, 32^3 0.75 ms, 64^3 2.51 ms, 16 steps, displayed conservation and small-grid CPU errors zero. That is a single reported device observation, not sustained live-rendering performance.

## Remaining validation
Stefan continuum benchmark, mesh/time convergence, long-duration throughput, geometry and boundary interface tests. Published material data and a physically validated thermal model require separate review before replacing game thermal behavior. No imported third-party code, no actual material values, no changes to playable solver or control settings. Timings are submission and synchronization, excluding readback/compilation; do not infer CFD frame rate.
