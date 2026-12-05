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
extension View {
    func ghPanel() -> some View {
        self.frame(maxWidth: .infinity, alignment: .leading)
            .background(GH.surface, in: RoundedRectangle(cornerRadius: GH.radius))
            .clipShape(RoundedRectangle(cornerRadius: GH.radius))
            .overlay { RoundedRectangle(cornerRadius: GH.radius).strokeBorder(GH.border, lineWidth: 1).allowsHitTesting(false) }
    }
    func ghCard() -> some View { padding(GH.inset).ghPanel() }
    func ghPill() -> some View {
        font(.caption.weight(.medium)).foregroundStyle(GH.muted)
            .padding(.horizontal, 8).padding(.vertical, 4)
            .overlay { Capsule().strokeBorder(GH.border, lineWidth: 1).allowsHitTesting(false) }
    }
    func ghNavigation() -> some View {
        toolbarBackground(GH.canvas, for: .navigationBar)
            .toolbarBackground(.visible, for: .navigationBar)
            .toolbarColorScheme(.dark, for: .navigationBar)
    }
    func ghScreen() -> some View {
        frame(maxWidth: 680).padding(.horizontal, GH.inset).padding(.top, 12).padding(.bottom, 32)
            .frame(maxWidth: .infinity)
    }
    func ghList() -> some View {
        listStyle(.insetGrouped).scrollContentBackground(.hidden).background(GH.canvas).ghNavigation()
    }
    func ghField() -> some View {
        padding(12).background(GH.canvas, in: RoundedRectangle(cornerRadius: 8))
            .overlay { RoundedRectangle(cornerRadius: 8).strokeBorder(GH.border, lineWidth: 1).allowsHitTesting(false) }
    }
}
struct GHRule: View {
    var body: some View { Rectangle().fill(GH.border).frame(height: 1).accessibilityHidden(true) }
}
struct GHHeader: View {
    let title: String
    var detail: String? = nil
    var body: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(title).font(.headline).foregroundStyle(GH.text)
            Spacer()
            if let detail { Text(detail).font(.caption).foregroundStyle(GH.muted) }
        }.accessibilityAddTraits(.isHeader)
    }
}
struct GHPageTitle: View {
    let title: String
    let subtitle: String
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.largeTitle.weight(.semibold)).foregroundStyle(GH.text)
                .accessibilityAddTraits(.isHeader)
            Text(subtitle).font(.subheadline).foregroundStyle(GH.muted).fixedSize(horizontal: false, vertical: true)
        }.frame(maxWidth: .infinity, alignment: .leading)
    }
}
struct GHIconTile: View {
    let icon: String
    var color: Color = GH.muted
    var size: CGFloat = 36
    var body: some View {
        Image(systemName: icon).font(.system(size: size * 0.43, weight: .medium))
            .foregroundStyle(color).frame(width: size, height: size)
            .background(color.opacity(0.09), in: RoundedRectangle(cornerRadius: 9))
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
    let icon: String
    let title: String
    let message: String
    var body: some View {
        VStack(spacing: 10) {
            GHIconTile(icon: icon, color: GH.muted, size: 46)
            Text(title).font(.headline).foregroundStyle(GH.text)
            Text(message).font(.subheadline).foregroundStyle(GH.muted).multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
        }.frame(maxWidth: .infinity).padding(.vertical, 24).padding(.horizontal, 16)
    }
}
struct GHNotice: View {
    let message: String
    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "exclamationmark.circle").foregroundStyle(GH.red)
            Text(message).font(.footnote).foregroundStyle(GH.text).textSelection(.enabled)
        }.ghCard()
    }
}
struct GHLoading: View {
    let title: String
    var body: some View {
        HStack(spacing: 10) {
            ProgressView().tint(GH.muted)
            Text(title).font(.subheadline).foregroundStyle(GH.muted)
        }.frame(maxWidth: .infinity).padding(24)
    }
}
struct GHActionStyle: ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    var prominent = false
    var destructive = false
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(.subheadline.weight(.semibold))
            .foregroundStyle(destructive ? GH.red : prominent ? Color.white : GH.text)
            .frame(maxWidth: .infinity, minHeight: 44)
            .padding(.horizontal, 12)
            .background(prominent ? Color(red: 35/255, green: 134/255, blue: 54/255) : GH.raised, in: RoundedRectangle(cornerRadius: 8))
            .overlay { RoundedRectangle(cornerRadius: 8).strokeBorder(GH.border, lineWidth: 1).allowsHitTesting(false) }
            .opacity(!enabled ? 0.45 : configuration.isPressed ? 0.72 : 1)
    }
}
struct GHRowStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.contentShape(Rectangle())
            .background(configuration.isPressed ? GH.raised : Color.clear)
    }
}
struct GHChevron: View {
    var body: some View { Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(GH.muted).accessibilityHidden(true) }
}
struct GHMetric: View {
    let value: Int
    let title: String
    let icon: String
    let color: Color
    var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            Label(title, systemImage: icon).font(.caption.weight(.medium)).foregroundStyle(GH.muted)
                .lineLimit(1).minimumScaleFactor(0.8)
            Text(value.formatted()).font(.system(.title, design: .rounded).weight(.semibold).monospacedDigit())
                .foregroundStyle(value == 0 ? GH.text : color)
        }.frame(maxWidth: .infinity, alignment: .leading).padding(14)
        .accessibilityElement(children: .combine)
    }
}
struct GHSearch: View {
    @Binding var query: String
    let prompt: String
    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "magnifyingglass").foregroundStyle(GH.muted)
            TextField(prompt, text: $query).font(.subheadline)
                .textInputAutocapitalization(.never).autocorrectionDisabled()
            if !query.isEmpty {
                Button { query = "" } label: { Image(systemName: "xmark.circle.fill").foregroundStyle(GH.muted).frame(width: 30, height: 30) }
                    .buttonStyle(.plain).accessibilityLabel("Clear search")
            }
        }.padding(.horizontal, 12).frame(minHeight: 44)
            .background(GH.surface, in: RoundedRectangle(cornerRadius: 9))
            .overlay { RoundedRectangle(cornerRadius: 9).strokeBorder(GH.border, lineWidth: 1).allowsHitTesting(false) }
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
    let date: Date?
    var busy: Bool = false
    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            HStack(spacing: 5) {
                if busy { ProgressView().controlSize(.mini).tint(GH.muted) }
                if let date {
                    let seconds = max(0, Int(context.date.timeIntervalSince(date)))
                    Text(seconds < 60 ? "Checked \(seconds)s ago" : "Checked \(seconds / 60)m ago")
                } else { Text(busy ? "Checking…" : "Not yet checked") }
            }.font(.caption2.monospacedDigit()).foregroundStyle(GH.muted)
        }
    }
}
