# VOF free-surface migration

The Windows GPU regression now runs a new persistent finite-volume candidate before the existing production welding tests. No production backend promotion is implied by compiling it or conserving volume.

Implemented: independently stored metal occupancy, enthalpy and filler provenance; staggered face velocities; mushy mobility; pressure jump using the projection face coefficient; geometric PLIC swept slabs with a bounded multidirectional flux limiter; local height-function curvature with a normal-divergence fallback; advection of enthalpy with material flux; temperature-dependent conductivity and viscosity; moving arc and contact-limited cold filler source. The device owns the state between batches. The current shipping particle renderer separately interpolates solved vertex positions and phase-dependent reflectivity.

Fixtures: prescribed-curvature stationary drop (pressure balance only), estimated-curvature deformed drop (oscillation trace), stationary heating, autogenous travel, filler feed, cooldown. Log actual volume, energy, filler balance, peak temperature, molten volume, aspect, velocity and pressure residual. The latter process traces are diagnostic, not calibrated acceptance tests.

Limitations: single-workgroup reference, explicit capillary timestep, approximate mixed-cell mobility and thermal source, no full rod-tip or backing model, no calibrated evaporation, no implicit surface tension, no production VOF rendering/worker adapter yet. The old solver remains active until validation and adapter work are complete. No claim of exact geometric conservation at corners beyond measured fixture tolerances, exact balanced-force curvature, or weld-pool calibration.

References: Popinet (2009), https://doi.org/10.1016/j.jcp.2009.04.042 ; Fan and Kovacevic (2005/2006), https://doi.org/10.1243/09544054JEM406 ; moving GTA weld-pool ripple study, https://www.sciencedirect.com/science/article/pii/S0017931015008868 ; stationary GTA pool oscillations, https://www.sciencedirect.com/science/article/abs/pii/S0924013618300190 .
