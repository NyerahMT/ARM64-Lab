# Self Made — Welding garage

V0.12 is a pivot from mechanical business simulator to robotic welding research sandbox. The previous successful V0.11.1 is preserved on branch self-made-mechanical-archive at d7a257557b42ed432ea5ffe8b9dfffc48621b1d8. Same iOS bundle, Godot 4.5.1 Mobile, public Ubuntu and macOS ARM64 runners; old engine/customer code is removed from active scene and archived in Git.

## Lab 01: bead on plate
- One 12 x 8 x 1 inch plate, nominal 304L, fixed straight mechanized GTAW pass, continuous filler; close tracking, overhead and garage cameras.
- Actual surface height state driven by heat, enthalpy/phase, volume input and conservative neighboring liquid-cell flux. One persistent surface mesh sampled from simulation state; no scripted bead path or ripple texture.
- Effective 2D heated layer; approximated substrate heat sink, gravity leveling, capillary curvature, arc pressure and thermocapillary forcing. Overdamped flow, not CFD, not calibrated process prediction, no penetration model. Material/heat parameters are provisional.
- 201 x 35 grid, 0.85 mm pitch, 60 Hz target fixed step on CPU, shader-displaced mesh with RGBA8 state texture at 25 Hz. Actual step rate reported. If CPU cannot keep up simulated time slows, rather than taking unstable steps. No Metal compute claim. Filler is retained only in molten regions; rejected volume tracked internally.
- Pause, reset, filler on/off, arc off, thermal overlay and tracking/overhead/overview view. Arc lighting and torch geometry are stylized, not calibrated optical exposure.
- Regression checks enthalpy landmarks, explicit stability bound, melt initiation, mass balance with and without filler, cooling, frozen height persistence. Six rendered views required; unsigned native iOS IPA packaging preserved. Device performance and visual realism not yet verified.

## Assets
Garage shell and original authored welding table/torch/fixture; Poly Haven CC0 existing tool chest, cart and steel shelves, floor/wall texture sources. No customer or cylinder block assets downloaded in new pipeline.

## Acceptance
First objective: convincing 6-inch bead grown only by solidifying the puddle. Compare against real footage and coupon measurements before calling it accurate. Next: better thermal depth, contact-line dynamics, inertia/capillary waves, filler energy, calibrated optical response. Robot kinematics and gameplay deliberately deferred.

## V0.12.1 optical pass
User device feedback: thermal field promising at 60 solver Hz; optical view lacks realism, visible domain rectangle and incorrect filler approach. Full plate now uses one material and continuous mesh with doubled render sampling (solver resolution unchanged). Corrected wire contact to sampled surface, open ceramic cup and pointed tungsten, reduced arc/ambient washout, brushed surface and restrained incandescence. Analytic local reflected-ray segment tests approximate wire, electrode and arc glints on molten surface; not full ray tracing or validated appearance. Existing thermal visualization and solver retained. Device visual acceptance pending.
