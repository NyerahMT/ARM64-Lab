# NyerahWorks Dashboard

Native iPhone dashboard for GitHub Actions. iOS 17+, SwiftUI. This branch is isolated from the other ARM64-Lab projects; do not merge it into main.

The Dashboard iOS workflow builds an unsigned IPA. Sign before installing. Create a fine-grained token scoped to the desired repositories with Actions read/write (read only for monitoring), Metadata read, and optional Administration read for runners. Enter it in the app only; never commit credentials. Pin repositories in Settings.

Foreground monitoring, actual workflow runs, jobs and steps, completed job logs, workflow controls, artifact extraction and native file sharing. No live terminal or backend. Xcode compilation and device behavior require validation.
