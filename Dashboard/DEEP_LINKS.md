# NyerahWorks run links

From v0.8.0, the dashboard registers the custom scheme:

    nyerahworks://run/NyerahMT/ARM64-Lab/47544867330

The last number is a GitHub Actions run ID, not its display run number.
Links resolve repository and run through the authenticated GitHub REST API.
The repository need not be pinned, and the run need not appear in the recent
history. A cold launch and an already-open app use the same route. If no token
is configured, connect to GitHub and the pending request is retried.

Use the run's top-right menu to copy its NyerahWorks link or open GitHub.
External links only navigate: they cannot install packages, download
artifacts, dispatch, rerun, or cancel workflows.

Custom schemes depend on the sending app allowing them; ChatGPT, Safari or
another app may decline to open non-HTTPS links. Standard github.com HTTPS
links remain available as a fallback. The app does not claim GitHub's domain
or register universal links. Do not include credentials in links.

CI tests the parser and verifies the scheme in the built app Info.plist.
Physical-device routing and ChatGPT link handling require device testing.
