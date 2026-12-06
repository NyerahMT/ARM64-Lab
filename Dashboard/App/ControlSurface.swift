import SwiftUI
import UIKit
import CoreMotion
import Combine

// A small, fixed material system. Depth comes from actual layer separation,
// contact shadows, pressed geometry and edge highlights, not neon outlines.
enum ControlMaterial {
    static let top = Color(red: 0.115, green: 0.125, blue: 0.142)
    static let bottom = Color(red: 0.085, green: 0.092, blue: 0.105)
    static let recess = Color(red: 0.058, green: 0.063, blue: 0.073)
    static let ink = Color(red: 0.91, green: 0.93, blue: 0.95)
    static let secondary = Color(red: 0.63, green: 0.66, blue: 0.70)
    static let steel = Color(red: 0.71, green: 0.78, blue: 0.87)
    static let blue = Color(red: 0.52, green: 0.73, blue: 0.96)

    static func face(radius: CGFloat, pressed: Bool = false, metal: Bool = true) -> some View {
        RoundedRectangle(cornerRadius: radius, style: .continuous)
            .fill(LinearGradient(colors: pressed ? [bottom, top] : [top, bottom],
                                 startPoint: .top, endPoint: .bottom))
            .surfaceMetal(enabled: metal, strength: pressed ? 0.5 : 1)
            .overlay {
                RoundedRectangle(cornerRadius: radius, style: .continuous)
                    .strokeBorder(LinearGradient(colors: [.white.opacity(pressed ? 0.045 : 0.13),
                                                           .white.opacity(0.035), .black.opacity(0.38)],
                                                 startPoint: .top, endPoint: .bottom), lineWidth: 1)
            }
            .shadow(color: .black.opacity(pressed ? 0.12 : 0.40), radius: pressed ? 1 : 5, x: 0, y: pressed ? 1 : 3)
    }

    static func well(radius: CGFloat) -> some View {
        RoundedRectangle(cornerRadius: radius, style: .continuous)
            .fill(recess)
            .overlay(alignment: .top) {
                RoundedRectangle(cornerRadius: radius, style: .continuous)
                    .strokeBorder(LinearGradient(colors: [.black, .white.opacity(0.08)],
                                                 startPoint: .top, endPoint: .bottom), lineWidth: 1)
            }
    }
}

@MainActor enum ControlHaptic {
    static var enabled: Bool {
        UserDefaults.standard.object(forKey: "controlSurfaceHaptics") as? Bool ?? true
    }
    static func tap(_ weight: UIImpactFeedbackGenerator.FeedbackStyle = .soft) {
        guard enabled, UIApplication.shared.applicationState == .active else { return }
        let pulses: [(Double, Float, Float)]
        switch weight {
        case .rigid: pulses = [(0, 0.56, 0.94), (0.035, 0.22, 0.65)]
        case .medium, .heavy: pulses = [(0, 0.33, 0.52), (0.044, 0.48, 0.90)]
        default: pulses = [(0, 0.25, 0.60)]
        }
        if SurfaceHapticEngine.shared.play(pulses) { return }
        let generator = UIImpactFeedbackGenerator(style: weight)
        generator.prepare()
        generator.impactOccurred()
    }
    static func selection() {
        guard enabled, UIApplication.shared.applicationState == .active else { return }
        if !SurfaceHapticEngine.shared.detent() { UISelectionFeedbackGenerator().selectionChanged() }
    }
    static func outcome(_ success: Bool) {
        guard enabled, UIApplication.shared.applicationState == .active else { return }
        let pulses: [(Double, Float, Float)] = success
            ? [(0, 0.37, 0.55), (0.072, 0.52, 0.91)]
            : [(0, 0.56, 0.65), (0.095, 0.42, 0.35), (0.19, 0.49, 0.72)]
        if !SurfaceHapticEngine.shared.play(pulses) {
            UINotificationFeedbackGenerator().notificationOccurred(success ? .success : .error)
        }
    }
}

struct ControlPressStyle: ButtonStyle {
    var raised = true
    var weight: UIImpactFeedbackGenerator.FeedbackStyle = .soft
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.isEnabled) private var enabled
    @AppStorage("controlSurfaceMetal") private var metal = true
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    func makeBody(configuration: Configuration) -> some View {
        let pressed = enabled && configuration.isPressed
        configuration.label
            .contentShape(Rectangle())
            .background {
                if raised { ControlMaterial.face(radius: 9, pressed: pressed, metal: metal && !reduceTransparency) }
                else { RoundedRectangle(cornerRadius: 7).fill(.white.opacity(pressed ? 0.065 : 0)) }
            }
            .scaleEffect(pressed && !reduceMotion ? (raised ? 0.985 : 0.994) : 1)
            .offset(y: pressed && raised && !reduceMotion ? 2 : 0)
            .opacity(enabled ? 1 : 0.48)
            .animation(reduceMotion ? nil : .spring(response: 0.25, dampingFraction: 0.89), value: pressed)
            .onChange(of: pressed) { _, down in
                if down { ControlHaptic.tap(weight) }
            }
    }
}

extension View {
    func controlDeck(radius: CGFloat = 13) -> some View {
        background { ControlMaterial.face(radius: radius) }
    }
    func controlPlate(radius: CGFloat = 12, elevated: Bool = false) -> some View {
        background {
            RoundedRectangle(cornerRadius: radius, style: .continuous)
                .fill(elevated ? ControlMaterial.top : ControlMaterial.bottom)
                .overlay {
                    RoundedRectangle(cornerRadius: radius, style: .continuous)
                        .strokeBorder(.white.opacity(elevated ? 0.11 : 0.065), lineWidth: 0.75)
                }
                .shadow(color: .black.opacity(elevated ? 0.28 : 0.10), radius: elevated ? 8 : 2, x: 0, y: elevated ? 4 : 1)
        }
    }
    func controlWell(radius: CGFloat = 8) -> some View {
        background { ControlMaterial.well(radius: radius) }
    }
    @ViewBuilder func controlCommandGlass() -> some View {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            self.glassEffect(.regular, in: .rect(cornerRadius: 13))
        } else {
            self.background(.regularMaterial, in: RoundedRectangle(cornerRadius: 13))
        }
        #else
        self.background(.regularMaterial, in: RoundedRectangle(cornerRadius: 13))
        #endif
    }
}

// One foreground-only sensor stream. Only the reflection views observe its
// values; navigation, run rows and the GitHub polling store do not.
@MainActor final class SurfaceMotion: ObservableObject {
    @Published private(set) var direction: CGPoint = .zero
    private let manager = CMMotionManager()
    private var baseline: CGPoint?
    private var generation = 0

    func setEnabled(_ enabled: Bool) {
        if !enabled {
            generation += 1
            manager.stopDeviceMotionUpdates()
            baseline = nil
            if direction != .zero { direction = .zero }
            return
        }
        guard manager.isDeviceMotionAvailable, !manager.isDeviceMotionActive else { return }
        generation += 1
        let token = generation
        manager.deviceMotionUpdateInterval = 1.0 / 24.0
        manager.startDeviceMotionUpdates(to: .main) { [weak self] sample, _ in
            guard let gravity = sample?.gravity else { return }
            let point = CGPoint(x: gravity.x, y: gravity.y)
            Task { @MainActor [weak self] in
                guard let self, self.generation == token, self.manager.isDeviceMotionActive else { return }
                if self.baseline == nil { self.baseline = point }
                let base = self.baseline ?? point
                let target = CGPoint(x: max(-1, min(1, (point.x - base.x) * 2.5)),
                                     y: max(-1, min(1, (point.y - base.y) * 2.5)))
                let next = CGPoint(x: self.direction.x * 0.78 + target.x * 0.22,
                                   y: self.direction.y * 0.78 + target.y * 0.22)
                if abs(next.x - self.direction.x) + abs(next.y - self.direction.y) > 0.006 {
                    self.direction = next
                }
            }
        }
    }
}

struct SurfaceReflection: View {
    @ObservedObject var motion: SurfaceMotion
    var radius: CGFloat = 13
    var strength: Double = 1
    @AppStorage("controlSurfaceMetal") private var metal = true
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    var body: some View {
        Group {
            if metal && !reduceTransparency {
                RoundedRectangle(cornerRadius: radius, style: .continuous)
                    .fill(.white)
                    .colorEffect(ShaderLibrary.surfaceLight(.boundingRect,
                                                            .float2(Float(motion.direction.x), Float(motion.direction.y)),
                                                            .float(Float(strength))))
            } else if !reduceTransparency {
                let center = UnitPoint(x: 0.40 + motion.direction.x * 0.24, y: 0.07 + motion.direction.y * 0.12)
                RoundedRectangle(cornerRadius: radius, style: .continuous)
                    .fill(RadialGradient(colors: [.white.opacity(0.055 * strength), .clear],
                                         center: center, startRadius: 0, endRadius: 165))
            }
        }.allowsHitTesting(false).accessibilityHidden(true)
    }
}

struct SurfaceHeader: View {
    let checked: Date?
    let partial: Bool
    let busy: Bool
    let connected: Bool
    let compact: Bool
    let motion: SurfaceMotion
    let appearance: () -> Void
    let settings: () -> Void
    var body: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 4) {
                Text("NyerahWorks").font(.system(.headline, design: .default).weight(.semibold))
                    .tracking(-0.5).foregroundStyle(ControlMaterial.ink)
                    .accessibilityAddTraits(.isHeader)
                if !compact { HStack(spacing: 5) {
                    Circle().fill(!connected ? GH.muted : partial ? GH.yellow : checked == nil ? GH.muted : GH.green)
                        .frame(width: 6, height: 6)
                    Text(!connected ? "Disconnected" : partial ? "Partial sync" : checked == nil ? "Connecting" : "Connected")
                        .font(.caption2).foregroundStyle(ControlMaterial.secondary)
                    if connected { GHFreshness(date: checked, busy: busy) }
                }.lineLimit(1) }
            }
            Spacer(minLength: 4)
            Button(action: appearance) {
                Image(systemName: "slider.horizontal.3").font(.system(size: 17, weight: .medium))
                    .foregroundStyle(ControlMaterial.steel).frame(width: 44, height: 44)
            }.buttonStyle(ControlPressStyle()).accessibilityLabel("Appearance")
            Button(action: settings) {
                Image(systemName: "gearshape").font(.system(size: 18, weight: .medium))
                    .foregroundStyle(ControlMaterial.steel).frame(width: 44, height: 44)
            }.buttonStyle(ControlPressStyle()).accessibilityLabel("Settings")
        }
        .padding(compact ? 4 : 9).padding(.leading, 5)
        .background(.black.opacity(0.18), in: RoundedRectangle(cornerRadius: 13))
        .controlCommandGlass()
        .overlay { SurfaceReflection(motion: motion, strength: 0.65) }
        .shadow(color: .black.opacity(0.22), radius: 8, x: 0, y: 4)
        .padding(.horizontal, 16).padding(.top, 4).padding(.bottom, 5)
        .frame(maxWidth: 680)
        .frame(maxWidth: .infinity)
    }
}

struct ControlBackdrop: View {
    var body: some View {
        ZStack {
            Color(red: 0.037, green: 0.04, blue: 0.049)
            LinearGradient(colors: [.white.opacity(0.021), .clear, .black.opacity(0.22)],
                           startPoint: .top, endPoint: .bottom)
            Canvas { context, size in
                // Sparse deterministic surface grain; no live animation or sensor polling.
                var path = Path()
                for y in stride(from: 2.0, to: Double(size.height), by: 5.0) {
                    for x in stride(from: 2.0, to: Double(size.width), by: 7.0) {
                        let shift = (Int(y) % 3)
                        path.addEllipse(in: CGRect(x: x + Double(shift), y: y, width: 0.65, height: 0.65))
                    }
                }
                context.fill(path, with: .color(.white.opacity(0.014)))
            }
        }.ignoresSafeArea().allowsHitTesting(false).accessibilityHidden(true)
    }
}

enum ControlFilter: String, CaseIterable, Identifiable {
    case all = "All", active = "Running", failed = "Failed", ready = "Ready"
    var id: String { rawValue }
    func matches(_ runs: [Run]) -> Bool {
        switch self {
        case .all: true
        case .active: runs.contains(where: \.active)
        case .failed: !runs.contains(where: \.active) && runs.first?.conclusion == "failure"
        case .ready: !runs.contains(where: \.active) && runs.first?.conclusion == "success"
        }
    }
}

struct ControlCommandDeck: View {
    let active: Int
    let failed: Int
    let ready: Int
    let checked: Date?
    let busy: Bool
    let partial: Bool
    @Binding var filter: ControlFilter
    let refresh: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 0) {
                readout("Running", active, color: GH.yellow)
                separator
                readout("Failed", failed, color: GH.red)
                separator
                readout("Ready", ready, color: GH.green)
            }.padding(.vertical, 13).controlWell()
            HStack(spacing: 6) {
                ForEach(ControlFilter.allCases) { value in
                    Button {
                        filter = value
                    } label: {
                        Text(value.rawValue)
                            .font(.caption.weight(filter == value ? .semibold : .medium))
                            .foregroundStyle(filter == value ? ControlMaterial.ink : ControlMaterial.secondary)
                            .frame(maxWidth: .infinity, minHeight: 44)
                            .background {
                                if filter == value { ControlMaterial.face(radius: 7) }
                            }
                    }.buttonStyle(ControlPressStyle(raised: false))
                    .accessibilityAddTraits(filter == value ? .isSelected : [])
                }
                Button(action: refresh) {
                    Image(systemName: "arrow.clockwise")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(ControlMaterial.steel)
                        .frame(width: 44, height: 44)
                }.buttonStyle(ControlPressStyle()).accessibilityLabel("Refresh workflows")
            }.padding(5).controlWell()
        }.padding(10).controlPlate(radius: 12)
    }

    private var separator: some View {
        Rectangle().fill(.white.opacity(0.08)).frame(width: 1, height: 37)
    }

    private func readout(_ name: String, _ count: Int, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(count.formatted()).font(.system(.title2, design: .default).weight(.semibold))
                .monospacedDigit().foregroundStyle(count == 0 ? ControlMaterial.ink : color)
                .contentTransition(.numericText())
            Text(name).font(.caption).foregroundStyle(ControlMaterial.secondary)
        }.frame(maxWidth: .infinity, alignment: .leading).padding(.leading, 12)
            .accessibilityElement(children: .combine)
    }
}

struct ControlRunLane: View {
    let run: Run
    private var statusColor: Color { StateIcon(state: run.state).color }
    var body: some View {
        HStack(alignment: .top, spacing: 11) {
            RoundedRectangle(cornerRadius: 1.5).fill(statusColor)
                .frame(width: 2).frame(maxHeight: .infinity)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 9) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(run.title).font(.subheadline.weight(.semibold))
                        .foregroundStyle(ControlMaterial.ink).lineLimit(2)
                    Spacer(minLength: 4)
                    Text("#\(run.run_number)").font(.system(.caption, design: .monospaced))
                        .foregroundStyle(ControlMaterial.secondary)
                }
                if let title = run.display_title, title != run.title {
                    Text(title).font(.caption).foregroundStyle(ControlMaterial.secondary)
                        .lineLimit(2)
                }
                HStack(spacing: 7) {
                    StateIcon(state: run.state)
                    Text(run.state.replacingOccurrences(of: "_", with: " ").capitalized)
                        .font(.caption.weight(.medium)).foregroundStyle(statusColor).lineLimit(1)
                    Spacer(minLength: 4)
                    if run.status == "in_progress", let start = run.run_started_at {
                        Text(start, style: .timer).font(.system(.caption, design: .monospaced))
                            .monospacedDigit().foregroundStyle(ControlMaterial.ink)
                    } else {
                        Text(run.created_at, style: .relative).font(.caption).foregroundStyle(ControlMaterial.secondary)
                    }
                }
                if let branch = run.head_branch {
                    Label(branch, systemImage: "arrow.triangle.branch").font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(ControlMaterial.blue).lineLimit(1)
                }
            }
            Image(systemName: "chevron.right").font(.caption.weight(.semibold))
                .foregroundStyle(ControlMaterial.secondary).padding(.top, 3)
        }.padding(11).fixedSize(horizontal: false, vertical: true)
            .controlWell(radius: 8)
    }
}

struct ControlHistoryRail: View {
    let runs: [Run]
    let open: (Run) -> Void
    @State private var selection: Int64?
    @State private var dragActive = false
    @State private var dragOffset: CGFloat = 0
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    private var recent: [Run] { Array(runs.prefix(24).reversed()) }
    private var selected: Run? { recent.first { $0.id == selection } }
    var body: some View {
        if !recent.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("Recent runs").font(.caption2.weight(.medium)).foregroundStyle(ControlMaterial.secondary)
                    Spacer()
                    Text(selected.map { "#\($0.run_number)" } ?? "\(recent.count) runs")
                        .font(.caption2).foregroundStyle(ControlMaterial.secondary)
                }
                GeometryReader { geometry in
                    let step = max(1, (geometry.size.width - 14) / CGFloat(recent.count))
                    let index = recent.firstIndex { $0.id == selection }
                    ZStack(alignment: .leading) {
                        HStack(spacing: 0) {
                            ForEach(Array(recent.enumerated()), id: \.element.id) { i, run in
                                let distance = abs((index ?? -10) - i)
                                RoundedRectangle(cornerRadius: 1.5)
                                    .fill(StateIcon(state: run.state).color.opacity(selection == run.id ? 1 : 0.62))
                                    .frame(width: max(2, step - 3), height: distance == 0 ? 25 : distance == 1 ? 15 : 8)
                                    .frame(width: step)
                            }
                        }.padding(.horizontal, 7)
                        if let index {
                            RoundedRectangle(cornerRadius: 5)
                                .fill(.white.opacity(0.065))
                                .overlay { RoundedRectangle(cornerRadius: 5).strokeBorder(.white.opacity(0.22), lineWidth: 1) }
                                .frame(width: max(12, step + 4), height: 33)
                                .position(x: 7 + (CGFloat(index) + 0.5) * step + dragOffset, y: geometry.size.height / 2)
                                .allowsHitTesting(false)
                        }
                    }.frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
                        .contentShape(Rectangle())
                        .gesture(SpatialTapGesture().onEnded { event in
                            select(at: event.location.x, width: geometry.size.width)
                        })
                        .simultaneousGesture(DragGesture(minimumDistance: 8).onChanged { event in
                            guard dragActive || abs(event.translation.width) > abs(event.translation.height) else { return }
                            dragActive = true
                            let edge = max(7, geometry.size.width - 7)
                            let overflow = event.location.x < 7 ? event.location.x - 7 : max(0, event.location.x - edge)
                            dragOffset = reduceMotion ? 0 : max(-5, min(5, overflow * 0.16))
                            select(at: event.location.x, width: geometry.size.width)
                        }.onEnded { event in
                            guard dragActive else { return }
                            dragActive = false
                            let projected = event.location.x + max(-step * 2, min(step * 2, (event.predictedEndLocation.x - event.location.x) * 0.18))
                            select(at: reduceMotion ? event.location.x : projected, width: geometry.size.width)
                            withAnimation(reduceMotion ? nil : .spring(response: 0.22, dampingFraction: 0.9)) { dragOffset = 0 }
                        })
                }.frame(height: 44).controlWell(radius: 6)
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel("Recent runs")
                    .accessibilityValue(selected.map { "Run \($0.run_number), \($0.state)" } ?? "\(recent.count) runs")
                    .accessibilityHint("Swipe up or down to select a run")
                    .accessibilityAdjustableAction { direction in
                        let index = recent.firstIndex { $0.id == selection } ?? recent.count - 1
                        switch direction {
                        case .increment: select(index: min(index + 1, recent.count - 1))
                        case .decrement: select(index: max(index - 1, 0))
                        @unknown default: break
                        }
                    }
                if let selected {
                    HStack(spacing: 8) {
                        Button { ControlHaptic.tap(.medium); open(selected) } label: {
                            HStack(spacing: 8) {
                                StateIcon(state: selected.state)
                                VStack(alignment: .leading, spacing: 3) {
                                    Text("#\(selected.run_number) · \(selected.title)")
                                        .font(.caption.weight(.semibold)).foregroundStyle(ControlMaterial.ink).lineLimit(2)
                                    Text(selected.state.capitalized + " · " + (selected.head_branch ?? "Unknown branch"))
                                        .font(.caption2).foregroundStyle(ControlMaterial.secondary).lineLimit(1)
                                }
                                Spacer(minLength: 4)
                                Text(selected.created_at, style: .relative).font(.caption2).foregroundStyle(ControlMaterial.secondary)
                                Image(systemName: "chevron.right").font(.caption2)
                            }.frame(minHeight: 44).contentShape(Rectangle())
                        }.buttonStyle(.plain)
                        Button { selection = nil; ControlHaptic.selection() } label: {
                            Image(systemName: "xmark").font(.caption.weight(.medium))
                                .frame(width: 44, height: 44)
                        }.buttonStyle(.plain).accessibilityLabel("Clear run selection")
                    }.padding(.horizontal, 8).controlWell()
                }
            }
            .onChange(of: recent.map(\.id)) { _, ids in
                if let selection, !ids.contains(selection) { self.selection = nil }
            }
        }
    }
    private func select(at x: CGFloat, width: CGFloat) {
        guard !recent.isEmpty, width > 14 else { return }
        let usable = width - 14
        let fraction = max(0, min(0.99999, (x - 7) / usable))
        select(index: Int(fraction * CGFloat(recent.count)))
    }
    private func select(index: Int) {
        guard recent.indices.contains(index), selection != recent[index].id else { return }
        withAnimation(reduceMotion ? nil : .easeOut(duration: 0.10)) {
            selection = recent[index].id
        }
        ControlHaptic.selection()
    }
}

// Comparing the same observed run attempt avoids buzzing for initial history,
// refreshes with unchanged data, or runs that merely enter the visible window.
struct ControlRunObservation: Equatable {
    let id: Int64
    let attempt: Int
    let active: Bool
    let conclusion: String?
    init(_ run: Run) {
        id = run.id; attempt = run.run_attempt ?? 1
        active = run.active; conclusion = run.conclusion
    }
    var key: String { "\(id):\(attempt)" }
}
