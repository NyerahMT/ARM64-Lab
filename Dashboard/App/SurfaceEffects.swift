import SwiftUI
import UIKit
import CoreHaptics

// Original patterns with a UIKit fallback for devices without a haptic engine.
@MainActor final class SurfaceHapticEngine {
    static let shared = SurfaceHapticEngine()
    private var engine: CHHapticEngine?
    private var lastTick = Date.distantPast

    func play(_ pulses: [(Double, Float, Float)]) -> Bool {
        guard CHHapticEngine.capabilitiesForHardware().supportsHaptics else { return false }
        do {
            if engine == nil {
                let newEngine = try CHHapticEngine()
                newEngine.playsHapticsOnly = true
                newEngine.isAutoShutdownEnabled = true
                engine = newEngine
            }
            guard let engine else { return false }
            try engine.start()
            let events = pulses.map { time, intensity, sharpness in
                CHHapticEvent(eventType: .hapticTransient,
                              parameters: [
                                CHHapticEventParameter(parameterID: .hapticIntensity, value: intensity),
                                CHHapticEventParameter(parameterID: .hapticSharpness, value: sharpness)
                              ], relativeTime: time)
            }
            let pattern = try CHHapticPattern(events: events, parameters: [])
            try engine.makePlayer(with: pattern).start(atTime: CHHapticTimeImmediate)
            return true
        } catch {
            engine = nil
            return false
        }
    }
    func detent() -> Bool {
        let now = Date()
        if now.timeIntervalSince(lastTick) < 0.035 { return true }
        lastTick = now
        return play([(0, 0.23, 0.85)])
    }
}

extension View {
    @ViewBuilder func surfaceMetal(enabled: Bool, strength: Float = 1) -> some View {
        if enabled {
            self.colorEffect(ShaderLibrary.brushedSurface(.boundingRect, .float2(0, 0), .float(strength)))
        } else { self }
    }
    @ViewBuilder func surfaceTransitionSource(id: Int64, namespace: Namespace.ID, enabled: Bool) -> some View {
        if #available(iOS 18.0, *), enabled { self.matchedTransitionSource(id: id, in: namespace) }
        else { self }
    }
    @ViewBuilder func surfaceTransitionDestination(id: Int64, namespace: Namespace.ID, enabled: Bool) -> some View {
        if #available(iOS 18.0, *), enabled { self.navigationTransition(.zoom(sourceID: id, in: namespace)) }
        else { self }
    }
    @ViewBuilder func surfaceScrollObserver(_ update: @escaping (Bool) -> Void) -> some View {
        if #available(iOS 18.0, *) {
            self.onScrollGeometryChange(for: Bool.self) { geometry in
                geometry.contentOffset.y + geometry.contentInsets.top > 55
            } action: { _, compact in update(compact) }
        } else { self }
    }
}

struct SurfaceActions: View {
    let canInstall: Bool
    let installEnabled: Bool
    let history: () -> Void
    let openRun: (() -> Void)?
    let install: () -> Void
    @State private var expanded = false
    @Namespace private var glassNamespace
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    var body: some View {
        VStack(alignment: .trailing, spacing: 4) {
            #if compiler(>=6.2)
            if #available(iOS 26.0, *), !reduceTransparency {
                GlassEffectContainer(spacing: 8) {
                    HStack(spacing: 6) {
                        if expanded {
                            Button { close(); history() } label: { glyph("clock.arrow.circlepath") }
                                .buttonStyle(.plain).glassEffect(.regular.interactive(), in: .capsule)
                                .glassEffectID("history", in: glassNamespace).accessibilityLabel("View history")
                            if let openRun {
                                Button { close(); openRun() } label: { glyph("list.bullet.rectangle") }
                                    .buttonStyle(.plain).glassEffect(.regular.interactive(), in: .capsule)
                                    .glassEffectID("run", in: glassNamespace).accessibilityLabel("Open latest run")
                            }
                            if canInstall {
                                Button { close(); install() } label: { glyph("arrow.down.to.line") }
                                    .buttonStyle(.plain).glassEffect(.regular.interactive(), in: .capsule)
                                    .glassEffectID("install", in: glassNamespace)
                                    .accessibilityLabel("Download and install").disabled(!installEnabled)
                            }
                        }
                        Button { toggle() } label: { glyph(expanded ? "xmark" : "ellipsis") }
                            .buttonStyle(.plain).glassEffect(.regular.interactive(), in: .capsule)
                            .glassEffectID("actions", in: glassNamespace)
                            .accessibilityLabel(expanded ? "Close actions" : "Repository actions")
                    }
                }
            } else { fallback }
            #else
            fallback
            #endif
        }
    }
    private var fallback: some View {
        Menu {
            Button("View history", systemImage: "clock.arrow.circlepath", action: history)
            if let openRun { Button("Open latest run", systemImage: "list.bullet.rectangle", action: openRun) }
            if canInstall {
                Button("Download and install", systemImage: "arrow.down.to.line", action: install).disabled(!installEnabled)
            }
        } label: { glyph("ellipsis") }.accessibilityLabel("Repository actions")
    }
    private func glyph(_ name: String) -> some View {
        Image(systemName: name).font(.system(size: 15, weight: .semibold))
            .foregroundStyle(ControlMaterial.steel).frame(width: 44, height: 44)
    }
    private func close() {
        withAnimation(reduceMotion ? nil : .spring(response: 0.28, dampingFraction: 0.9)) { expanded = false }
    }
    private func toggle() {
        ControlHaptic.selection()
        withAnimation(reduceMotion ? nil : .spring(response: 0.28, dampingFraction: 0.9)) { expanded.toggle() }
    }
}

struct DeploymentFace: View {
    let selected: Bool
    let busy: Bool
    let message: String?
    let error: String?
    let session: LocalInstaller?
    let motion: SurfaceMotion
    var body: some View {
        if selected, let session {
            TimelineView(.periodic(from: .now, by: 0.3)) { _ in
                let state = session.deliverySnapshot()
                let fraction = state.total > 0 ? min(1, Double(state.sent) / Double(state.total)) : 0
                if let error { face("Retry download", icon: "exclamationmark.circle", detail: error, fraction: nil, color: GH.red) }
                else if state.complete { face("Package delivered", icon: "checkmark.circle", detail: "Check Home Screen · Tap to reinstall", fraction: 1, color: GH.green) }
                else if state.stopped { face("Retry download", icon: "arrow.clockwise", detail: "Installer stopped", fraction: nil, color: ControlMaterial.steel) }
                else { face(state.sent > 0 ? "Sending package" : "Waiting for iOS", icon: "arrow.down.to.line", detail: state.sent > 0 ? ByteCountFormatter.string(fromByteCount: Int64(clamping: state.sent), countStyle: .file) : "Confirm installation", fraction: state.sent > 0 ? fraction : nil, color: GH.green) }
            }
        } else if selected && busy {
            face("Preparing installation", icon: "arrow.down.to.line", detail: message, fraction: nil, color: ControlMaterial.steel)
        } else if selected, let error {
            face("Retry download", icon: "exclamationmark.circle", detail: error, fraction: nil, color: GH.red)
        } else {
            face("Download & install", icon: "arrow.down.to.line", detail: nil, fraction: nil, color: GH.green)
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
            if let fraction { ProgressView(value: fraction).tint(color) }
        }.foregroundStyle(ControlMaterial.ink)
            .padding(.horizontal, 14).padding(.vertical, 10).frame(minHeight: 50)
            .frame(maxWidth: .infinity, alignment: .leading)
            .overlay { SurfaceReflection(motion: motion, radius: 9, strength: 0.85) }
    }
}
