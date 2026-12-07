import SwiftUI

// A material family, not another screen layout. All decoration is non-interactive.
enum ClayMaterial {
    static let canvas = Color(red: 0.075, green: 0.088, blue: 0.11)
    static let face = Color(red: 0.175, green: 0.195, blue: 0.235)
    static let light = Color(red: 0.30, green: 0.33, blue: 0.38)
    static let well = Color(red: 0.075, green: 0.085, blue: 0.11)
    static let accent = Color(red: 0.67, green: 0.83, blue: 1)
}

struct ClaySurface: View {
    var radius: CGFloat = 24
    var pressed = false
    var tint: Color? = nil
    var body: some View {
        let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
        shape.fill(LinearGradient(colors: [
            pressed ? ClayMaterial.face : ClayMaterial.light,
            ClayMaterial.face,
            Color(red: 0.12, green: 0.135, blue: 0.17)
        ], startPoint: .topLeading, endPoint: .bottomTrailing))
        .overlay { shape.fill(tint?.opacity(0.24) ?? Color.clear) }
        .overlay {
            shape.strokeBorder(LinearGradient(colors: [.white.opacity(pressed ? 0.09 : 0.28), .white.opacity(0.04), .black.opacity(0.45)], startPoint: .topLeading, endPoint: .bottomTrailing), lineWidth: 2)
        }
        .overlay {
            shape.inset(by: 3).strokeBorder(LinearGradient(colors: [.white.opacity(0.10), .clear, .black.opacity(0.23)], startPoint: .top, endPoint: .bottom), lineWidth: 2)
        }
        .shadow(color: .black.opacity(pressed ? 0.18 : 0.5), radius: pressed ? 2 : 9, x: pressed ? 0 : 3, y: pressed ? 1 : 7)
        .shadow(color: .white.opacity(pressed ? 0.015 : 0.09), radius: pressed ? 1 : 5, x: -3, y: -3)
        .allowsHitTesting(false).accessibilityHidden(true)
    }
}

struct ClayWell: View {
    var radius: CGFloat = 16
    var body: some View {
        let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
        shape.fill(LinearGradient(colors: [ClayMaterial.well, ClayMaterial.face.opacity(0.64)], startPoint: .topLeading, endPoint: .bottomTrailing))
            .overlay {
                shape.strokeBorder(LinearGradient(colors: [.black.opacity(0.72), .black.opacity(0.22), .white.opacity(0.20)], startPoint: .topLeading, endPoint: .bottomTrailing), lineWidth: 2)
            }
            .overlay {
                shape.inset(by: 3).strokeBorder(LinearGradient(colors: [.black.opacity(0.26), .clear], startPoint: .top, endPoint: .bottom), lineWidth: 2)
            }
            .allowsHitTesting(false).accessibilityHidden(true)
    }
}

struct ThemedControlWell: ViewModifier {
    @Environment(\.appPalette) private var palette
    let radius: CGFloat
    func body(content: Content) -> some View {
        content.background {
            if palette.clay { ClayWell(radius: radius + 7) }
            else { ControlMaterial.well(radius: radius) }
        }
    }
}

// Native system glass on supported SDKs. Older systems and accessibility
// settings use a solid sculpted backing rather than fake refraction.
struct ClayGlassIfEnabled: ViewModifier {
    @Environment(\.appPalette) private var palette
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @AppStorage("hardwareClearGlass") private var clearGlass = true
    var radius: CGFloat = 20
    var tint: Color? = nil
    var interactive = false
    var enabled = true
    var fallback = true
    var pressed = false

    @ViewBuilder func body(content: Content) -> some View {
        if palette.clay && enabled {
            #if compiler(>=6.2)
            if #available(iOS 26.0, *), !reduceTransparency {
                let material = clearGlass ? Glass.clear : Glass.regular
                // No opaque backing here: glass must see the scene behind it.
                let colored = tint.map { material.tint($0.opacity(clearGlass ? 0.07 : 0.18)) } ?? material
                let glass = interactive ? colored.interactive() : colored
                content
                    .glassEffect(glass, in: .rect(cornerRadius: radius))
                    .overlay {
                        if clearGlass { OpticalGlassEdge(radius: radius, pressed: pressed) }
                    }
            } else { solid(content) }
            #else
            solid(content)
            #endif
        } else { content }
    }

    @ViewBuilder private func solid(_ content: Content) -> some View {
        if fallback { content.background { ClaySurface(radius: radius, pressed: pressed, tint: tint) } }
        else { content }
    }
}

// Thin curved specular highlights supplement the system's optical rendering;
// no full-surface tint, blur, or opaque material obscures the live backdrop.
private struct OpticalGlassEdge: View {
    let radius: CGFloat
    let pressed: Bool
    var body: some View {
        let outline = RoundedRectangle(cornerRadius: radius, style: .continuous)
        outline.strokeBorder(LinearGradient(stops: [
            .init(color: .white.opacity(pressed ? 0.40 : 0.68), location: 0),
            .init(color: .white.opacity(0.16), location: 0.24),
            .init(color: .clear, location: 0.48),
            .init(color: .black.opacity(0.16), location: 0.70),
            .init(color: .white.opacity(0.30), location: 1)
        ], startPoint: .topLeading, endPoint: .bottomTrailing), lineWidth: 0.85)
        .overlay {
            outline.inset(by: 1.8).strokeBorder(LinearGradient(colors: [.white.opacity(0.17), .clear, .clear, .white.opacity(0.10)], startPoint: .top, endPoint: .bottom), lineWidth: 0.65)
        }
        .allowsHitTesting(false).accessibilityHidden(true)
    }
}

// Local groups share a native sampling pass and allow nearby glass shapes
// to interact. Non-glass themes and older systems keep the same layout.
struct ClayGlassGroup: ViewModifier {
    @Environment(\.appPalette) private var palette
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    var spacing: CGFloat = 10
    @ViewBuilder func body(content: Content) -> some View {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *), palette.clay && !reduceTransparency {
            GlassEffectContainer(spacing: spacing) { content }
        } else { content }
        #else
        content
        #endif
    }
}

struct ClayGlassSelectionID: ViewModifier {
    @Environment(\.appPalette) private var palette
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    let selected: Bool
    let namespace: Namespace.ID
    @ViewBuilder func body(content: Content) -> some View {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *), palette.clay && selected && !reduceTransparency {
            content.glassEffectID("active-filter", in: namespace)
        } else { content }
        #else
        content
        #endif
    }
}

struct ClayStatusLens: View {
    let state: String
    private var active: Bool { ["in_progress", "queued", "waiting", "requested", "pending"].contains(state) }
    private var lit: Bool { active || ["success", "failure", "timed_out", "action_required", "startup_failure"].contains(state) }
    private var color: Color { lit ? StateIcon(state: state).color : Color.gray }
    var body: some View {
        let lens = RoundedRectangle(cornerRadius: 5, style: .continuous)
        RoundedRectangle(cornerRadius: 7, style: .continuous).fill(.black.opacity(0.65))
            .overlay {
                lens.fill(LinearGradient(colors: [color.opacity(lit ? 0.45 : 0.13), color.opacity(lit ? 0.95 : 0.2), color.opacity(lit ? 0.42 : 0.09)], startPoint: .top, endPoint: .bottom))
                    .overlay {
                        lens.strokeBorder(LinearGradient(colors: [.white.opacity(lit ? 0.48 : 0.12), .clear, .black.opacity(0.5)], startPoint: .top, endPoint: .bottom), lineWidth: 1)
                    }
                    .padding(2)
            }
            .allowsHitTesting(false)
    }
}

struct ClayAwareProgress: View {
    @Environment(\.appPalette) private var palette
    let value: Double
    let color: Color
    var body: some View {
        if palette.clay {
            GeometryReader { proxy in
                ZStack(alignment: .leading) {
                    ClayWell(radius: 6)
                    Capsule().fill(LinearGradient(colors: [color.opacity(0.95), color.opacity(0.55)], startPoint: .top, endPoint: .bottom))
                        .frame(width: max(0, (proxy.size.width - 4) * min(1, max(0, value))))
                        .padding(2)
                }
            }.frame(height: 12)
                .accessibilityLabel("Progress").accessibilityValue(value.formatted(.percent.precision(.fractionLength(0))))
        } else { ProgressView(value: value).tint(color) }
    }
}
