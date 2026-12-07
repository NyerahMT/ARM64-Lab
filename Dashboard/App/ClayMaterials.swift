import SwiftUI
import UIKit
import CoreGraphics

#if !compiler(>=6.2)
#error("Dashboard requires Swift 6.2+ and the iOS 26 SDK for native Liquid Glass; select a supported Xcode.")
#endif

// A material family, not another screen layout. All decoration is non-interactive.
enum ClayMaterial {
    static let canvas = Color(red: 0.075, green: 0.088, blue: 0.11)
    static let face = Color(red: 0.175, green: 0.195, blue: 0.235)
    static let light = Color(red: 0.30, green: 0.33, blue: 0.38)
    static let well = Color(red: 0.075, green: 0.085, blue: 0.11)
    static let accent = Color(red: 0.67, green: 0.83, blue: 1)
}

// Curved surfaces are shaded from a rounded-rectangle distance field.
// The bevel is a quarter-round cross section, not a border gradient.
// Cache small 3x optical tiles and stretch only their straight sections.
@MainActor private enum ClayReliefArtwork {
    struct Key: Hashable {
        let radius: Int
        let recessed: Bool
        let pressed: Bool
    }
    private static var cache: [Key: UIImage] = [:]

    static func image(radius: Int, recessed: Bool, pressed: Bool) -> UIImage {
        let key = Key(radius: radius, recessed: recessed, pressed: pressed)
        if let image = cache[key] { return image }
        let scale = 3
        let cap = radius + 2
        let side = (2 * cap + 3) * scale
        let half = Double(side) / Double(scale) / 2
        let r = Double(radius)
        let flat = half - 0.65 - r
        let bevel = min(recessed ? 9.0 : 15.0, max(2.0, r * (pressed ? 0.36 : 0.65)))
        var bytes = [UInt8](repeating: 0, count: side * side * 4)

        for y in 0..<side {
            for x in 0..<side {
                let px = (Double(x) + 0.5) / Double(scale) - half
                let py = (Double(y) + 0.5) / Double(scale) - half
                let qx = abs(px) - flat
                let qy = abs(py) - flat
                let ox = max(qx, 0)
                let oy = max(qy, 0)
                let len = hypot(ox, oy)
                let distance = len + min(max(qx, qy), 0) - r
                let alpha = min(1, max(0, 0.5 - distance * Double(scale)))
                guard alpha > 0 else { continue }
                let nx: Double
                let ny: Double
                if len > 0.0001 {
                    nx = (px < 0 ? -1 : 1) * ox / len
                    ny = (py < 0 ? -1 : 1) * oy / len
                } else if qx > qy {
                    nx = px < 0 ? -1 : 1
                    ny = 0
                } else {
                    nx = 0
                    ny = py < 0 ? -1 : 1
                }

                let t = min(1, max(0, -distance / bevel))
                // At the outer lip the normal faces outward; it gradually
                // rotates toward the viewer as the curved wall meets the face.
                let angle = asin(1 - t)
                let slope = sin(angle) * (recessed ? -1.0 : 1.0)
                let sx = nx * slope
                let sy = ny * slope
                let sz = cos(angle)
                let diffuse = max(0, sx * -0.52 + sy * -0.59 + sz * 0.62)
                let specular = pow(max(0, sx * -0.29 + sy * -0.33 + sz * 0.898), 10)
                let ambient = recessed ? 0.045 : 0.085
                let lighting = ambient + diffuse * (recessed ? 0.15 : 0.28) + specular * (recessed ? 0.045 : 0.15)
                let edgeOcclusion = 0.48 + 0.52 * min(1, t * 4)
                let tone = lighting * edgeOcclusion * (pressed ? 0.82 : 1)
                let offset = (y * side + x) * 4
                bytes[offset] = UInt8(min(255, max(0, tone * 0.91 * alpha * 255)))
                bytes[offset + 1] = UInt8(min(255, max(0, tone * alpha * 255)))
                bytes[offset + 2] = UInt8(min(255, max(0, tone * 1.16 * alpha * 255)))
                bytes[offset + 3] = UInt8(alpha * 255)
            }
        }
        let data = Data(bytes)
        let info = CGBitmapInfo(rawValue: CGImageAlphaInfo.premultipliedLast.rawValue).union(.byteOrder32Big)
        guard let provider = CGDataProvider(data: data as CFData),
              let cgImage = CGImage(width: side, height: side, bitsPerComponent: 8, bitsPerPixel: 32,
                                    bytesPerRow: side * 4, space: CGColorSpaceCreateDeviceRGB(),
                                    bitmapInfo: info, provider: provider, decode: nil,
                                    shouldInterpolate: true, intent: .defaultIntent) else {
            return UIImage()
        }
        let image = UIImage(cgImage: cgImage, scale: CGFloat(scale), orientation: .up)
        if cache.count >= 48 { cache.removeAll(keepingCapacity: true) }
        cache[key] = image
        return image
    }
}

private struct ClayRelief: View {
    let radius: CGFloat
    let recessed: Bool
    var pressed = false
    var body: some View {
        GeometryReader { proxy in
            // A short rail, narrow icon or compact panel needs a smaller
            // physical bevel; never allow caps to exceed the proposed bounds.
            let available = min(proxy.size.width, proxy.size.height)
            let r = max(1, min(Int(radius.rounded()), Int(max(1, available / 2 - 4))))
            let cap = CGFloat(r + 2)
            Image(uiImage: ClayReliefArtwork.image(radius: r, recessed: recessed, pressed: pressed))
                .resizable(capInsets: EdgeInsets(top: cap, leading: cap, bottom: cap, trailing: cap), resizingMode: .stretch)
                .frame(width: proxy.size.width, height: proxy.size.height)
        }
        .allowsHitTesting(false).accessibilityHidden(true)
    }
}

struct ClaySurface: View {
    var radius: CGFloat = 24
    var pressed = false
    var tint: Color? = nil
    var body: some View {
        ClayRelief(radius: radius, recessed: false, pressed: pressed)
            .overlay {
                if let tint {
                    RoundedRectangle(cornerRadius: radius).fill(tint.opacity(0.12))
                        .padding(2)
                }
            }
            .shadow(color: .black.opacity(pressed ? 0.28 : 0.66), radius: pressed ? 2 : 4, x: 0, y: pressed ? 1 : 3)
            .shadow(color: .black.opacity(pressed ? 0.10 : 0.40), radius: pressed ? 3 : 13, x: pressed ? 0 : 3, y: pressed ? 1 : 9)
            .allowsHitTesting(false).accessibilityHidden(true)
    }
}

struct ClayWell: View {
    var radius: CGFloat = 16
    var body: some View {
        ClayRelief(radius: radius, recessed: true)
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
