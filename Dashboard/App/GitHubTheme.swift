import SwiftUI

enum GH {
    static let canvas = Color(red: 13/255, green: 17/255, blue: 23/255)
    static let surface = Color(red: 22/255, green: 27/255, blue: 34/255)
    static let raised = Color(red: 30/255, green: 36/255, blue: 45/255)
    static let border = Color(red: 48/255, green: 54/255, blue: 61/255)
    static let text = Color(red: 230/255, green: 237/255, blue: 243/255)
    static let muted = Color(red: 155/255, green: 165/255, blue: 178/255)
    static let blue = Color(red: 88/255, green: 166/255, blue: 255/255)
    static let green = Color(red: 63/255, green: 185/255, blue: 80/255)
    static let red = Color(red: 248/255, green: 81/255, blue: 73/255)
    static let yellow = Color(red: 210/255, green: 153/255, blue: 34/255)
    static let radius: CGFloat = 12
    static let inset: CGFloat = 16
}

struct AppPalette {
    let tactile: Bool
    var clay: Bool = false
    var canvas: Color { clay ? ClayMaterial.canvas : tactile ? Color(red: 0.037, green: 0.04, blue: 0.049) : GH.canvas }
    var surface: Color { clay ? ClayMaterial.face : tactile ? ControlMaterial.bottom : GH.surface }
    var raised: Color { clay ? ClayMaterial.light : tactile ? ControlMaterial.top : GH.raised }
    var border: Color { tactile ? Color.white.opacity(0.085) : GH.border }
    var field: Color { clay ? ClayMaterial.well : tactile ? ControlMaterial.recess : GH.canvas }
    var text: Color { tactile ? ControlMaterial.ink : GH.text }
    var muted: Color { tactile ? ControlMaterial.secondary : GH.muted }
    var accent: Color { clay ? ClayMaterial.accent : tactile ? ControlMaterial.blue : GH.blue }
}
private struct AppPaletteKey: EnvironmentKey {
    static let defaultValue = AppPalette(tactile: true)
}
extension EnvironmentValues {
    var appPalette: AppPalette {
        get { self[AppPaletteKey.self] }
        set { self[AppPaletteKey.self] = newValue }
    }
}

private struct AppPanel: ViewModifier {
    @Environment(\.appPalette) private var palette
    func body(content: Content) -> some View {
        content.frame(maxWidth: .infinity, alignment: .leading)
            .background {
                if palette.clay { ClaySurface(radius: 24) }
                else if palette.tactile { MachinedPlate(radius: 12) }
                else { RoundedRectangle(cornerRadius: 12).fill(palette.surface) }
            }
            .overlay {
                if !palette.clay { RoundedRectangle(cornerRadius: 12).strokeBorder(palette.border, lineWidth: 1).allowsHitTesting(false) }
            }
    }
}
private struct AppNavigation: ViewModifier {
    @Environment(\.appPalette) private var palette
    func body(content: Content) -> some View {
        if palette.clay {
            content.toolbarBackground(.automatic, for: .navigationBar)
                .toolbarColorScheme(.dark, for: .navigationBar)
        } else {
            content.toolbarBackground(palette.canvas, for: .navigationBar)
                .toolbarBackground(.visible, for: .navigationBar)
                .toolbarColorScheme(.dark, for: .navigationBar)
        }
    }
}
private struct AppField: ViewModifier {
    @Environment(\.appPalette) private var palette
    func body(content: Content) -> some View {
        content.padding(12).background {
            if palette.clay { ClayWell(radius: 15) }
            else { RoundedRectangle(cornerRadius: 8).fill(palette.field)
                .overlay { RoundedRectangle(cornerRadius: 8).strokeBorder(palette.border, lineWidth: 1) } }
        }
    }
}
private struct AppCanvas: ViewModifier {
    @Environment(\.appPalette) private var palette
    func body(content: Content) -> some View {
        content.background {
            if palette.tactile { HardwareBackground() }
            else { palette.canvas.ignoresSafeArea() }
        }
    }
}

extension View {
    func ghPanel() -> some View { modifier(AppPanel()) }
    func appCanvas() -> some View { modifier(AppCanvas()) }
    func ghCard() -> some View { padding(GH.inset).ghPanel() }
    func ghPill() -> some View {
        font(.caption.weight(.medium)).foregroundStyle(GH.muted)
            .padding(.horizontal, 8).padding(.vertical, 4)
            .overlay { Capsule().strokeBorder(GH.border, lineWidth: 1).allowsHitTesting(false) }
    }
    func ghNavigation() -> some View { modifier(AppNavigation()) }
    func ghScreen() -> some View {
        frame(maxWidth: 680).padding(.horizontal, GH.inset).padding(.top, 12).padding(.bottom, 32)
            .frame(maxWidth: .infinity)
    }
    func ghList() -> some View {
        listStyle(.insetGrouped).scrollContentBackground(.hidden).appCanvas().ghNavigation()
    }
    func ghField() -> some View { modifier(AppField()) }

}
struct GHRule: View {
    @Environment(\.appPalette) private var palette
    var body: some View { Rectangle().fill(palette.border).frame(height: 1).accessibilityHidden(true) }
}
struct GHHeader: View {
    @Environment(\.appPalette) private var palette
    let title: String
    var detail: String? = nil
    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(title).font(.headline).foregroundStyle(palette.text)
            Spacer()
            if let detail { Text(detail).font(.caption).foregroundStyle(palette.muted) }
        }.accessibilityAddTraits(.isHeader)
    }
}
struct GHPageTitle: View {
    @Environment(\.appPalette) private var palette
    let title: String
    let subtitle: String
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.largeTitle.weight(.semibold)).foregroundStyle(palette.text)
                .accessibilityAddTraits(.isHeader)
            Text(subtitle).font(.subheadline).foregroundStyle(palette.muted).fixedSize(horizontal: false, vertical: true)
        }.frame(maxWidth: .infinity, alignment: .leading)
    }
}
struct GHIconTile: View {
    @Environment(\.appPalette) private var palette
    let icon: String
    var color: Color = GH.muted
    var size: CGFloat = 36
    var body: some View {
        Image(systemName: icon).font(.system(size: size * 0.43, weight: .medium))
            .foregroundStyle(color).frame(width: size, height: size)
            .modifier(ClayGlassIfEnabled(radius: size * 0.36, tint: color, interactive: false))
            .background {
                if !palette.clay { RoundedRectangle(cornerRadius: 9).fill(color.opacity(0.09)) }
            }
            .accessibilityHidden(true)
    }
}
struct GHStatus: View {
    let state: String
    var body: some View {
        let status = StateIcon(state: state)
        HStack(spacing: 5) {
            status
            Text(state.replacingOccurrences(of: "_", with: " ").capitalized).font(.caption.weight(.medium))
        }.foregroundStyle(status.color)
            .padding(.horizontal, 8).padding(.vertical, 5)
            .background(status.color.opacity(0.09), in: Capsule())
            .accessibilityElement(children: .combine)
    }
}
struct GHEmpty: View {
    @Environment(\.appPalette) private var palette
    let icon: String
    let title: String
    let message: String
    var body: some View {
        VStack(spacing: 10) {
            GHIconTile(icon: icon, color: palette.muted, size: 46)
            Text(title).font(.headline).foregroundStyle(palette.text)
            Text(message).font(.subheadline).foregroundStyle(palette.muted).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
        }.frame(maxWidth: .infinity).padding(.vertical, 24).padding(.horizontal, 16)
    }
}
struct GHNotice: View {
    @Environment(\.appPalette) private var palette
    let message: String
    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "exclamationmark.circle").foregroundStyle(GH.red)
            Text(message).font(.footnote).foregroundStyle(palette.text).textSelection(.enabled)
        }.ghCard()
    }
}
struct GHLoading: View {
    @Environment(\.appPalette) private var palette
    let title: String
    var body: some View {
        HStack(spacing: 10) {
            ProgressView().tint(palette.muted)
            Text(title).font(.subheadline).foregroundStyle(palette.muted)
        }.frame(maxWidth: .infinity).padding(24)
    }
}
struct GHActionStyle: ButtonStyle {
    @Environment(\.appPalette) private var palette
    @Environment(\.isEnabled) private var enabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    var prominent = false
    var destructive = false
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.subheadline.weight(.semibold))
            .foregroundStyle(destructive ? GH.red : prominent ? Color.white : palette.text)
            .frame(maxWidth: .infinity, minHeight: 44)
            .padding(.horizontal, 12)
            .background {
                if palette.clay {
                    ClaySurface(radius: 17, pressed: configuration.isPressed, tint: prominent ? GH.green : nil)
                } else if palette.tactile && !prominent {
                    ControlMaterial.face(radius: 8, pressed: configuration.isPressed)
                } else {
                    RoundedRectangle(cornerRadius: 8).fill(prominent ? (palette.tactile ? Color(red: 0.14, green: 0.39, blue: 0.26) : Color(red: 35/255, green: 134/255, blue: 54/255)) : palette.raised)
                }
            }
            .modifier(ClayGlassIfEnabled(radius: 17, tint: prominent ? GH.green : nil, interactive: true, fallback: false))
            .overlay { if !palette.clay { RoundedRectangle(cornerRadius: 8).strokeBorder(palette.border, lineWidth: 1).allowsHitTesting(false) } }
            .offset(y: palette.clay && !reduceMotion && configuration.isPressed ? 2 : 0)
            .opacity(!enabled ? 0.45 : configuration.isPressed ? 0.82 : 1)
            .scaleEffect(palette.tactile && !reduceMotion && configuration.isPressed ? 0.988 : 1)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.10), value: configuration.isPressed)
            .onChange(of: configuration.isPressed) { _, pressed in if pressed && enabled && palette.tactile { ControlHaptic.tap() } }
    }
}
struct GHRowStyle: ButtonStyle {
    @Environment(\.appPalette) private var palette
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.contentShape(Rectangle())
            .background(configuration.isPressed ? palette.raised : Color.clear)
            .onChange(of: configuration.isPressed) { _, pressed in if pressed && palette.tactile { ControlHaptic.tap() } }
    }
}
struct GHChevron: View {
    @Environment(\.appPalette) private var palette
    var body: some View { Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(palette.muted).accessibilityHidden(true) }
}
struct GHMetric: View {
    @Environment(\.appPalette) private var palette
    let value: Int
    let title: String
    let icon: String
    let color: Color
    var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            Label(title, systemImage: icon).font(.caption.weight(.medium)).foregroundStyle(palette.muted)
                .lineLimit(1).minimumScaleFactor(0.8)
            Text(value.formatted()).font(.system(.title, design: .rounded).weight(.semibold).monospacedDigit())
                .foregroundStyle(value == 0 ? palette.text : color)
        }.frame(maxWidth: .infinity, alignment: .leading).padding(14)
        .accessibilityElement(children: .combine)
    }
}
struct GHSearch: View {
    @Environment(\.appPalette) private var palette
    @Binding var query: String
    let prompt: String
    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "magnifyingglass").foregroundStyle(palette.muted)
            TextField(prompt, text: $query).font(.subheadline)
                .textInputAutocapitalization(.never).autocorrectionDisabled()
            if !query.isEmpty {
                Button { query = "" } label: { Image(systemName: "xmark.circle.fill").foregroundStyle(palette.muted).frame(width: 30, height: 30) }
                    .buttonStyle(.plain).accessibilityLabel("Clear search")
            }
        }.padding(.horizontal, 12).frame(minHeight: 44)
            .background {
                if palette.clay { ClayWell(radius: 16) }
                else { RoundedRectangle(cornerRadius: 9).fill(palette.surface)
                    .overlay { RoundedRectangle(cornerRadius: 9).strokeBorder(palette.border, lineWidth: 1) } }
            }
    }
}


// A user-initiated refresh joins any in-flight operation, then revalidates again.
// Automatic refreshes join instead of overlapping and applying out-of-order snapshots.
@MainActor final class RefreshGate {
    private var task: Task<Void, Never>?
    func run(force: Bool = false, _ operation: @escaping @MainActor () async -> Void) async {
        if let current = task {
            await current.value
            guard force else { return }
            if let newer = task { await newer.value; return }
        }
        guard !Task.isCancelled else { return }
        let next = Task { @MainActor in
            await operation()
            self.task = nil
        }
        task = next
        await next.value
    }
}
struct GHFreshness: View {
    @Environment(\.appPalette) private var palette
    let date: Date?
    var busy: Bool = false
    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            HStack(spacing: 5) {
                if busy { ProgressView().controlSize(.mini).tint(palette.muted) }
                if let date {
                    let seconds = max(0, Int(context.date.timeIntervalSince(date)))
                    Text(seconds < 60 ? "Checked \(seconds)s ago" : "Checked \(seconds / 60)m ago")
                } else { Text(busy ? "Checking…" : "Not yet checked") }
            }.font(.caption2.monospacedDigit()).foregroundStyle(palette.muted)
        }
    }
}
