# Design Lab (v0.9.0)

The palette button on the dashboard toolbar opens seven home-screen designs. Selection persists using AppStorage; Classic is the default and preserves the original dashboard. Experimental styles share the original run store, navigation, download/sign/install actions, and polling. No new GitHub requests are needed: the history strips and recent success rates derive from the currently loaded runs, not invented data. Active progress is indeterminate because GitHub has not supplied a completion percentage.

- Classic: original layout.
- Graphite: restrained editorial layout, compact repository rows.
- Liquid Executive: selective native Liquid Glass on supported SDKs and OS versions; material fallback otherwise.
- Mission Control: technical grid, recent-success ring, status rail.
- Atlas Bento: four modular real-data metrics, recent run strip.
- Terminal Pro: monospace amber status table and dense run rows.
- Studio Indigo: spacious cards, violet lighting, oversized activity count.

Run detail, settings, history, signing and installation screens intentionally remain unchanged in this experiment. After selecting a direction, extend that design system across the rest of the app. The designs require device visual validation; do not claim native glass rendering unless the built SDK supports it.
