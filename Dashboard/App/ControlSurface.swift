import SwiftUI
import UIKit

// A small, fixed material system. Depth comes from actual layer separation,
// contact shadows, pressed geometry and edge highlights, not neon outlines.
enum ControlMaterial {
    static let top = Color(red: 0.155, green: 0.168, blue: 0.19)
    static let bottom = Color(red: 0.078, green: 0.085, blue: 0.10)
    static let recess = Color(red: 0.045, green: 0.05, blue: 0.06)
    static let ink = Color(red: 0.91, green: 0.93, blue: 0.95)
    static let secondary = Color(red: 0.63, green: 0.66, blue: 0.70)
    static let steel = Color(red: 0.71, green: 0.78, blue: 0.87)
    static let blue = Color(red: 0.52, green: 0.73, blue: 0.96)

    static func face(radius: CGFloat, pressed: Bool = false) -> some View {
        RoundedRectangle(cornerRadius: radius, style: .continuous)
            .fill(LinearGradient(colors: pressed ? [bottom, top] : [top, bottom],
                                 startPoint: .top, endPoint: .bottom))
            .overlay {
                RoundedRectangle(cornerRadius: radius, style: .continuous)
                    .strokeBorder(LinearGradient(colors: [.white.opacity(pressed ? 0.055 : 0.18),
                                                           .white.opacity(0.045), .black.opacity(0.85)],
                                                 startPoint: .top, endPoint: .bottom), lineWidth: 1)
            }
            .shadow(color: .black.opacity(pressed ? 0.2 : 0.7), radius: pressed ? 1 : 6, x: 0, y: pressed ? 1 : 5)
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
        let generator = UIImpactFeedbackGenerator(style: weight)
        generator.prepare()
        generator.impactOccurred()
    }
    static func outcome(_ success: Bool) {
        guard enabled, UIApplication.shared.applicationState == .active else { return }
        UINotificationFeedbackGenerator().notificationOccurred(success ? .success : .error)
    }
}

struct ControlPressStyle: ButtonStyle {
    var raised = true
    var weight: UIImpactFeedbackGenerator.FeedbackStyle = .soft
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.isEnabled) private var enabled

    func makeBody(configuration: Configuration) -> some View {
        let pressed = enabled && configuration.isPressed
        configuration.label
            .contentShape(Rectangle())
            .background {
                if raised { ControlMaterial.face(radius: 9, pressed: pressed) }
                else { RoundedRectangle(cornerRadius: 7).fill(.white.opacity(pressed ? 0.065 : 0)) }
            }
            .scaleEffect(pressed && !reduceMotion ? 0.982 : 1)
            .offset(y: pressed && raised && !reduceMotion ? 2 : 0)
            .opacity(enabled ? 1 : 0.48)
            .animation(reduceMotion ? nil : .spring(response: 0.23, dampingFraction: 0.77), value: pressed)
            .onChange(of: pressed) { _, down in
                if down { ControlHaptic.tap(weight) }
            }
    }
}

extension View {
    func controlDeck(radius: CGFloat = 13) -> some View {
        background { ControlMaterial.face(radius: radius) }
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

struct ControlBackdrop: View {
    var body: some View {
        ZStack {
            Color(red: 0.037, green: 0.04, blue: 0.049)
            LinearGradient(colors: [.white.opacity(0.038), .clear, .black.opacity(0.22)],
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
                context.fill(path, with: .color(.white.opacity(0.027)))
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
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 4) {
                    Text("NyerahWorks").font(.system(.title2, design: .default).weight(.semibold))
                        .tracking(-0.8).foregroundStyle(ControlMaterial.ink)
                    Text("WORKFLOW OPERATIONS").font(.system(.caption2, design: .monospaced).weight(.medium))
                        .tracking(1.6).foregroundStyle(ControlMaterial.secondary)
                }
                Spacer(minLength: 6)
                VStack(alignment: .trailing, spacing: 5) {
                    HStack(spacing: 5) {
                        Circle().fill(partial ? GH.yellow : checked == nil ? GH.muted : GH.green)
                            .frame(width: 6, height: 6)
                        Text(partial ? "Partial" : checked == nil ? "Connecting" : "Online")
                            .font(.caption.weight(.medium))
                    }.foregroundStyle(ControlMaterial.ink)
                    GHFreshness(date: checked, busy: busy)
                }
            }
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
        }.padding(14).controlDeck(radius: 15)
    }

    private var separator: some View {
        Rectangle().fill(.white.opacity(0.08)).frame(width: 1, height: 37)
    }

    private func readout(_ name: String, _ count: Int, color: Color) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(count.formatted()).font(.system(.title, design: .monospaced).weight(.medium))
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
                .frame(width: 3).frame(maxHeight: .infinity)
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
            .controlWell(radius: 7)
    }
}

struct ControlHistoryRail: View {
    let runs: [Run]
    private var recent: [Run] { Array(runs.prefix(24).reversed()) }
    var body: some View {
        if !recent.isEmpty {
            HStack(spacing: 3) {
                ForEach(recent) { run in
                    RoundedRectangle(cornerRadius: 1.5).fill(StateIcon(state: run.state).color.opacity(0.8))
                        .frame(height: 5)
                }
            }.padding(7).controlWell(radius: 4)
                .accessibilityLabel("Recent runs, oldest to newest: " + recent.map(\.state).joined(separator: ", "))
        }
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
