# Appearance updates, v0.12.0

Seven additions:
- Original SwiftUI stitchable Metal shaders for restrained material finish and orientation-responsive lighting; no downloaded shader code or dependency.
- Native zoom navigation from visible dashboard runs on iOS 18+, normal navigation for links/history/Reduce Motion.
- Core Haptics transient patterns with UIKit fallback, foreground-only and opt-out through existing preference.
- History scrubber with magnified selected ticks, bounded projection, snapping, elastic endpoint movement and haptic detents.
- Explicit repository action controls that expand through GlassEffectContainer on iOS 26+ with native menu fallback. No gesture triggers an install or rerun.
- Deployment face transforms in place into real stage and package-byte progress; the original installer remains unchanged. Delivered is not installed.
- Scroll-responsive compact header on iOS 18+.

No marketing slogans, invented progress or new packages. Classic remains available.
Shader rendering can be disabled in Appearance. Reduce Motion disables custom zoom and scrub projection, Reduce Transparency disables live glass/shaders on the new controls. All rendering, haptic feel, gesture coexistence and battery cost need device validation. CI checks the compiled metallib and existing deep link tests.
