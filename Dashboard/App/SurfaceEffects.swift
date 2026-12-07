import SwiftUI
import UIKit
struct SurfaceActions: View {
    let canInstall: Bool
    let installEnabled: Bool
    let history: () -> Void
    let openRun: (() -> Void)?
    let install: () -> Void
    var body: some View {
        Menu {
            Button("View history", systemImage: "clock.arrow.circlepath", action: history)
            if let openRun { Button("Open latest run", systemImage: "list.bullet.rectangle", action: openRun) }
            if canInstall {
                Button("Download and install", systemImage: "arrow.down.to.line", action: install).disabled(!installEnabled)
            }
        } label: {
            Image(systemName: "ellipsis").font(.system(size: 15, weight: .semibold))
                .foregroundStyle(ControlMaterial.steel).frame(width: 44, height: 44)
                .modifier(ClayGlassIfEnabled(radius: 16, interactive: true))
        }.accessibilityLabel("Repository actions")
    }
}

struct DeploymentFace: View {
    let selected: Bool
    let busy: Bool
    let message: String?
    let error: String?
    let session: LocalInstaller?
    var selfUpdate = false
    var body: some View {
        if selected, let session {
            TimelineView(.periodic(from: .now, by: 1)) { _ in
                let state = session.deliverySnapshot()
                let fraction = state.total > 0 ? min(1, Double(state.sent) / Double(state.total)) : 0
                if let error { face("Retry download", icon: "exclamationmark.circle", detail: error, fraction: nil, color: GH.red) }
                else if state.complete { face("Package delivered", icon: "checkmark.circle", detail: selfUpdate ? "Confirm update in iOS" : "Check Home Screen · Tap to reinstall", fraction: 1, color: GH.green) }
                else if state.stopped { face("Retry download", icon: "arrow.clockwise", detail: "Installer stopped", fraction: nil, color: ControlMaterial.steel) }
                else { face(state.sent > 0 ? "Sending package" : "Waiting for iOS", icon: "arrow.down.to.line", detail: state.sent > 0 ? ByteCountFormatter.string(fromByteCount: Int64(clamping: state.sent), countStyle: .file) : "Confirm installation", fraction: state.sent > 0 ? fraction : nil, color: GH.green) }
            }
        } else if selected && busy {
            face("Preparing installation", icon: "arrow.down.to.line", detail: message, fraction: nil, color: ControlMaterial.steel)
        } else if selected, let error {
            face("Retry download", icon: "exclamationmark.circle", detail: error, fraction: nil, color: GH.red)
        } else {
            face(selfUpdate ? "Update app" : "Download & install", icon: "arrow.down.to.line", detail: nil, fraction: nil, color: GH.green)
        }
    }
    private func face(_ title: String, icon: String, detail: String?, fraction: Double?, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                if selected && busy { ProgressView().controlSize(.small).tint(ControlMaterial.ink) }
                else { Image(systemName: icon).foregroundStyle(color) }
                Text(title).font(.subheadline.weight(.semibold)).contentTransition(.opacity)
                Spacer(minLength: 4)
                if let fraction { Text(fraction.formatted(.percent.precision(.fractionLength(0)))).font(.caption.monospacedDigit()).foregroundStyle(color) }
                else { Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(ControlMaterial.secondary) }
            }
            if let detail {
                Text(detail).font(.caption2).foregroundStyle(ControlMaterial.secondary).lineLimit(3)
            }
            if let fraction { ClayAwareProgress(value: fraction, color: color) }
        }.foregroundStyle(ControlMaterial.ink)
            .padding(.horizontal, 14).padding(.vertical, 10).frame(minHeight: 50)
            .frame(maxWidth: .infinity, alignment: .leading)
    }
}
