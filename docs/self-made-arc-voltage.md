# Arc voltage / length model

Source: Ebrahimi, Kleijn, Hermans and Richardson (2021), The effects of process parameters on melt-pool oscillatory behaviour in gas tungsten arc welding, J Phys D 54 275303, equation (26), https://doi.org/10.1088/1361-6463/abf808.

V = 8 + 0.013 I + 750 L_m = 8 + 0.013 I + 0.75 L_mm.
The 2 mm electrode geometry is a mechanical reference, not the commanded arc gap.
At 200 A and 12 V the equilibrium gap is 1.8667 mm (0.07349 in).

For a rectangular pulse, heat input uses E[I*V] = (8 + 0.75 L_mm) E[I] + 0.013 E[I^2]. The AVC feedback is filtered peak-equivalent voltage; background voltage variation cannot command height movement. Manual override and rate/acceleration limits remain.

The correlation is imported from a published argon GTAW model; no calibration for our exact electrode, gas, wire or equipment is claimed. The current heat footprint and arc pressure width remain previous reduced-order closures. Arc extinction threshold is also a game approximation. Tests verify equation evaluation, inversion, pulsed electrical energy and zero spurious height movement at a constant gap.
