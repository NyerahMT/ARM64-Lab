# Self Made experimental graphics integration: acceptance gates

The operator screen now optionally hosts the same independent GPU wave graphics preview verified in the review laboratory. GPU PREVIEW opens the inset; normal gameplay is not paused. Leaving LIVE closes and frees the inset. The inset targets 30 Hz drawing while retaining the existing wave update clock and displaying overall frame cadence. It consumes touches only within its UI. The playable solver and bead geometry are unchanged; this is not coupled weld physics.

Evidence and remaining gates:
- Independent thermal, scalar transport and fluid component tests: prior device results verified for their specific synthetic fixtures.
- Independent planar interface transport: verified for its restricted prescribed motion.
- Curved scalar volume transport: verified for prescribed shear and round-trip fixture, not arbitrary flow. LIMITED shape error 0.1258 remains nonzero.
- Interactive graphics pipeline: prior device evidence of 60 FPS with touch input and batched draw commands.
- Live coexistence: implementation complete; test on device with preview off/on during ordinary gameplay, verify normal controls and closing/reopening the inset. Record actual FPS and sustained behavior; no claim of a pass before device evidence.
- Dynamic free-surface physics and coupled simulation: incomplete. Independent demonstrations and visual polish are not evidence of these milestones.
- Production gameplay integration: incomplete beyond optional independent preview. No claim of engineering-grade accuracy or real process prediction.

Retain the existing diagnostic suite and document numerical error, conservation, stability and device performance for each relevant prototype. Do not infer physics accuracy from an attractive render. Previous 70% roadmap figure is a count of milestones, not remaining engineering effort. This change does not advance that count. Full regression and sustained device testing are distinct from fast build validation.
