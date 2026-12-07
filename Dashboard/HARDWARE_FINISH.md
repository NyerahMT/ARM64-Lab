# v0.14.0 hardware finish

Brushed metal raster artwork, beveled raised edges, dark mounting surfaces, and individually ribbed translucent indicator lenses are generated once per process and reused. The history display remains one actual run per lens in chronological order, with amber for active/waiting, red for failure and green for success; other states remain dim. Scrubbing and accessibility actions are unchanged.

Clear native Liquid Glass is limited to the dashboard header, using the current iOS public API, not a recreated private beta renderer. Static machined fallback for older SDKs/OS versions and Reduce Transparency. Optional native UIKit parallax moves only the oversized background art up to 5 points per axis. It respects Reduce Motion and foreground scene state. No app-managed motion stream or shader. Shared app panels, buttons and page backdrops inherit the hardware finish. OS sheets and native navigation retain system rendering. No changes to updater, signing, GitHub requests or installer.

CI must compile; material fidelity, glass rendering, frame pacing and motion depth need on-device evaluation.
