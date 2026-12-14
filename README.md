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

## V0.12.2 art and sound integration
New explicit asset acquisition: five vinish.dev CC BY 4.0 models (TIG welder, fixture table, screen, stock rack, helmet), ambientCG Metal009 CC0 PBR maps, Poly Haven Workshop CC0 HDRI. Optional Innerscene CC0 static generic robot is staged for future development only, not rigged or used as a TIG head. Credits UI, provenance SHA256 logs and license records. Active fixture remains at the known solver datum; second sourced table is background dressing. Real local torch geometry captured by a mirrored 640x295 camera in shared world, isolated layer, with approximate normal distortion plus existing analytic glints; not physically exact curved-surface ray tracing. Thermal solver unchanged. Original synthesized DC-like hiss and gas loops, postflow, pause and mute; AC recording explicitly excluded. References only: https://blog.xiris.com/video-library and https://www.dfmachinespecialties.com/ (no footage or CAD redistributed). Mirror3D and Godot SSPR are research references; original local reflection implementation avoids third-party runtime dependency. Asset transfer/import, render, audio quality and device performance require verification.

### V0.12.2 asset manifest repair
Run #21 acquired all six GLBs, then failed before rendering because the HDRI API did not contain a top-level `hdr` key. Resolve the exact 1K Radiance file recursively, validate HDR magic, panorama dimensions and advertised checksums/size, retain official CDN fallback and add parser fixtures. No solver or optical changes in this repair. Live asset validation remains a CI gate.

### Godot 4.5.1 environment enum repair
Run #22 passed asset acquisition (including HDRI and PBR maps) and renderer preparation, then failed script parsing because REFLECTED_SOURCE_SKY is not a Godot enum. Use documented Environment.REFLECTION_SOURCE_SKY. No rendering features removed; shader/runtime/iOS validation still required.

### Shader identifier repair
Run #23 passed all 12 asset downloads, five instantiated workshop models, HDRI, PBR binding, mass conservation, solidification and thermal regressions. Mobile shader compilation failed at line 89 because `flat` is a reserved interpolation qualifier. Rename to `plane_normal_view` and run a short actual mobile-renderer preflight before six-view capture. Preserve all optical features. Shader and device validation pending.

## V0.12.3 weld operator controls
Live 0.5–20 IPM travel slider with ±0.5 IPM fine buttons; separate travel hold (arc/heat/filler continue), 0.025-inch forward/back jog tap and repeat hold, jog works arc-off, switches auto to hold until explicitly resumed. Global pause freezes simulation; camera remains active. Reversible active thermal interval retains previous height, peak, and enthalpy arrays rather than retiring/resetting columns. Prunes only nearly ambient edges. Drag orbit, pinch zoom 0.3–3× distance, two-finger pan, reset view; same torch tracking and reflection transform. Clear and simulated shade 8–13 via optical camera exposure; thermal view bypasses shade. Not calibrated lens transmission. Regression tests for jog, hold heating, speed, revisiting prior cells, mass, zoom, orbit, shade isolation. Eight evidence images. Build and actual iPhone gesture responsiveness pending.
