# Centerline defect investigation

Previous measured raw surface center excess: 0.3931 mm pass 1, 0.3193 mm pass 2. Two separate potential contributors in the live model were verified by code inspection:
- contact heat authorization summed above-solidus energy, while the debit distributed according to contact weights and could draw below solidus from individual cells. Debit now respects each cell's available capacity and redistributes within the contact footprint.
- the optics smoothed deposit residuals across a sharp V, then added the sharp analytic base back, and added its normal independently. This can imprint original geometry into an already filled surface. Pipe optics now reconstruct total height and its gradients, preserving untouched preparation.
- contact-angle ghost curvature was blended into connected mushy/liquid faces, producing a non-antisymmetric internal face. The contact boundary now applies only to cells outside the mobile region.

Tests cover heat-debit conservation, wet-face antisymmetry, virgin bevel and a flat manufactured filled-groove cross section. Existing two-pass numerical audit remains report-only; improvement of actual cross sections and on-device appearance must be verified separately. No artificial flattening of physical deposits or forced wire transfer. These are corrections to the reduced model, not the completed research solver.
