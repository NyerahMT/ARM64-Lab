# v0.12.1 performance recovery

Device report: v0.12.0 is slow and looks substantially unchanged. Source inspection identified dashboard-wide invalidation by the motion StateObject, dynamic shader passes, synchronous custom haptic startup on input, and scroll-triggered header layout changes as plausible regression sources; not measured with Instruments.

Removed these runtime paths outright: no motion stream, shader calls, custom haptic engine, adaptive header, live glass action expansion or custom navigation zoom on home. Reused UIKit haptic generators, native contextual menus, stable header, normal navigation and a static background. Preserved direct installation, real byte progress, run history scrubbing, filtering and existing API/signing. Removed per-detent animations and limited transfer readout to 1 Hz. Shader source removed from build tree.

This is a performance recovery release, not a visual redesign. Compile and physical-device responsiveness must be validated before further rendering features. No measured FPS claims.
