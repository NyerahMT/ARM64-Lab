# Volume lab rendering and shape diagnostics

Follow-up to the generic graphics volume lab. The user verified interactive display at 60 FPS and 3.59 ms compute/display transfer at step 137, and at 29.9 FPS and 5.67 ms at step 1265 in ECO. The scalar conservation diagnostic displayed zero, while the rendered isosurface visibly flattened.

Independent NumPy reproduction of the same initial shape and prescribed shear (float32 field, float64 reductions):
- Step 0: 2176 cells >= 0.5; sum(f^2)/sum(f) = 0.938216.
- Step 137: 1944 cells; ratio 0.633375; relative scalar volume change 3.48e-9.
- Step 1265: 692 cells; ratio 0.399823; relative scalar volume change 2.30e-8.
These are CPU results, not additional on-device measurements. The count is a thresholded cell proxy, not exact reconstructed surface volume. The ratio measures fraction concentration, not a full geometric accuracy metric.

Changes are limited to the diagnostic graphics lab: optional 384x288 raster (2.25 times pixel count), four orthographic viewing angles, separate threshold cell count and concentration metrics, CPU smoke assertion for expected diffusion. A fixed maximum-size pixel buffer avoids GPU allocation churn, with partial readback and texture recreation only when dimensions change. The graphics transport, field resolution and nominal 20 Hz update rate remain unchanged. 60 FPS is the application display target, not the rate of new volume images. HD device cost remains untested. No changes to the welding simulation, materials, or coupled fluid physics.