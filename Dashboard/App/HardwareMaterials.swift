import SwiftUI
import UIKit
import CoreGraphics

// Cached, immutable artwork. No per-frame texture generation or GPU shaders.
@MainActor enum HardwareArtwork {
    private static func raster(_ size: CGSize, draw: (CGContext) -> Void) -> UIImage {
        let format = UIGraphicsImageRendererFormat()
        format.scale = 2
        format.opaque = false
        return UIGraphicsImageRenderer(size: size, format: format).image { draw($0.cgContext) }
    }
    static let metal: UIImage = raster(CGSize(width: 480, height: 240)) { ctx in
        let w: CGFloat = 480, h: CGFloat = 240
        let shades = [0.34, 0.23, 0.25, 0.16, 0.22, 0.15].map { UIColor(white: $0, alpha: 1).cgColor }
        if let g = CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(), colors: shades as CFArray, locations: [0, 0.08, 0.24, 0.57, 0.84, 1]) {
            ctx.drawLinearGradient(g, start: .zero, end: CGPoint(x: 65,y: h), options: [.drawsBeforeStartLocation,.drawsAfterEndLocation])
        }
        var seed: UInt64 = 0x81ac46b
        func noise() -> CGFloat {
            seed = seed &* 6364136223846793005 &+ 1442695040888963407
            return CGFloat((seed >> 33) & 0xffff) / 65535
        }
        for i in 0..<480 {
            let n = noise()
            ctx.setFillColor(UIColor(white: n > 0.49 ? 1 : 0, alpha: 0.006 + abs(n - 0.5) * 0.038).cgColor)
            ctx.fill(CGRect(x: 0,y: CGFloat(i) * 0.5,width: w,height: 0.5))
            for _ in 0..<3 {
                let x = noise() * w
                ctx.setFillColor(UIColor(white: noise() > 0.5 ? 0.85 : 0.02, alpha: 0.017).cgColor)
                ctx.fill(CGRect(x: x,y: CGFloat(i)*0.5,width: 10 + noise()*90,height: 0.5))
            }
        }
    }
    static let chassis: UIImage = raster(CGSize(width: 480, height: 700)) { ctx in
        let bounds = CGRect(x: 0,y: 0,width: 480,height: 700)
        ctx.setFillColor(UIColor(white: 0.07, alpha: 1).cgColor)
        ctx.fill(bounds)
        if let g = CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(),
                              colors: [UIColor(white: 0.15,alpha: 1).cgColor, UIColor(white: 0.055,alpha: 1).cgColor] as CFArray,
                              locations: [0,1]) {
            ctx.drawRadialGradient(g,startCenter: CGPoint(x: 48,y: 10),startRadius: 0,
                                   endCenter: CGPoint(x: 48,y: 10),endRadius: 570,options: [.drawsAfterEndLocation])
        }
        for i in 0..<1400 {
            let a = CGFloat((i * 127 + 31) % 97) / 97
            ctx.setFillColor(UIColor(white: i % 2 == 0 ? 0.9 : 0,alpha: 0.005 + a*0.012).cgColor)
            ctx.fill(CGRect(x: 0,y: CGFloat(i)*0.5,width: 480,height: 0.5))
        }
    }
    static let clayChassis: UIImage = raster(CGSize(width: 480, height: 800)) { ctx in
        let bounds = CGRect(x: 0, y: 0, width: 480, height: 800)
        ctx.setFillColor(UIColor(red: 0.065, green: 0.078, blue: 0.10, alpha: 1).cgColor); ctx.fill(bounds)
        if let gradient = CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(), colors: [UIColor(red: 0.25, green: 0.29, blue: 0.35, alpha: 1).cgColor, UIColor(red: 0.065, green: 0.078, blue: 0.10, alpha: 1).cgColor] as CFArray, locations: [0, 1]) {
            ctx.drawRadialGradient(gradient, startCenter: CGPoint(x: 90, y: 40), startRadius: 0, endCenter: CGPoint(x: 140, y: 120), endRadius: 610, options: [.drawsAfterEndLocation])
        }
        // Broad studio reflections give native glass something to refract.
        // Rasterized once; the existing motion effect shifts this artwork only.
        if let reflection = CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(), colors: [UIColor(red: 0.42, green: 0.58, blue: 0.76, alpha: 0.32).cgColor, UIColor.clear.cgColor] as CFArray, locations: [0, 1]) {
            ctx.drawRadialGradient(reflection, startCenter: CGPoint(x: 410, y: 260), startRadius: 0, endCenter: CGPoint(x: 410, y: 260), endRadius: 230, options: [])
        }
    }
    private static func lamp(_ hue: CGFloat, _ lit: Bool = true) -> UIImage {
        raster(CGSize(width: 32, height: 48)) { ctx in
            let aperture = CGRect(x: 4,y: 3,width: 24,height: 42)
            let lens = CGRect(x: 7,y: 6,width: 18,height: 36)
            let outer = UIBezierPath(roundedRect: aperture,cornerRadius: 3).cgPath
            ctx.addPath(outer);ctx.setFillColor(UIColor(white: 0.013,alpha: 1).cgColor);ctx.fillPath()
            let shape = UIBezierPath(roundedRect: lens,cornerRadius: 2).cgPath
            let color = UIColor(hue: hue,saturation: 0.95,brightness: lit ? 1 : 0.18,alpha: 1)
            let dark = UIColor(hue: hue,saturation: 0.95,brightness: lit ? 0.29 : 0.07,alpha: 1)
            let hot = UIColor(hue: hue,saturation: 0.36,brightness: lit ? 1 : 0.19,alpha: 1)
            ctx.saveGState()
            ctx.addPath(shape);ctx.clip()
            if let g = CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(), colors: [dark.cgColor,color.cgColor,hot.cgColor,color.cgColor,dark.cgColor] as CFArray,locations: [0,0.22,0.45,0.72,1]) {
                ctx.drawLinearGradient(g,start: CGPoint(x: 0,y: 6),end: CGPoint(x: 0,y: 42),options: [])
            }
            for i in 0..<12 {
                ctx.setFillColor(UIColor(white: 0,alpha: 0.14).cgColor)
                ctx.fill(CGRect(x: 7,y: 6+CGFloat(i)*3,width: 18,height: 0.5))
                ctx.setFillColor(UIColor(white: 1,alpha: lit ? 0.12 : 0.03).cgColor)
                ctx.fill(CGRect(x: 7,y: 6.5+CGFloat(i)*3,width: 18,height: 0.5))
            }
            ctx.setFillColor(UIColor(white: 1,alpha: lit ? 0.22 : 0.08).cgColor)
            ctx.fill(CGRect(x: 8,y: 7,width: 1.5,height: 34))
            ctx.restoreGState()
            ctx.addPath(shape);ctx.setStrokeColor(color.withAlphaComponent(0.65).cgColor);ctx.setLineWidth(0.5);ctx.strokePath()
            ctx.addPath(outer);ctx.setStrokeColor(UIColor(white: 0.35,alpha: 0.8).cgColor);ctx.setLineWidth(0.65);ctx.strokePath()
        }
    }
    static let green = lamp(0.31)
    static let amber = lamp(0.115)
    static let red = lamp(0.005)
    static let inactive = lamp(0.12,false)
    static func indicator(_ state: String) -> UIImage {
        switch state {
        case "success": green
        case "failure","timed_out","action_required","startup_failure": red
        case "in_progress","queued","waiting","requested","pending": amber
        default: inactive
        }
    }
}

// Fixed metal backing with bright chamfer and dark lower edge.
// Rendered images are reused; no sensor-driven SwiftUI state or per-frame Canvas.
struct MachinedPlate: View {
    @Environment(\.appPalette) private var palette
    var radius: CGFloat = 12
    var raised = false
    var pressed = false
    var body: some View {
        if palette.clay {
            ClaySurface(radius: radius >= 12 ? radius + 12 : radius + 6, pressed: pressed)
        } else {
            metalBody
        }
    }
    private var metalBody: some View {
        let shape = RoundedRectangle(cornerRadius: radius,style: .continuous)
        return shape.fill(Color(white: 0.045))
            .overlay {
                // GeometryReader receives the plate's actual dimensions.
                // A fill-mode Image alone can grow beyond its parent's proposal;
                // clipping its own expanded bounds does not clip the plate.
                GeometryReader { proxy in
                    Image(uiImage: HardwareArtwork.metal)
                        .resizable()
                        .interpolation(.high)
                        .frame(width: proxy.size.width, height: proxy.size.height)
                        .overlay(.black.opacity(pressed ? 0.40 : raised ? 0.08 : 0.22))
                        .clipped()
                }
                .clipShape(shape.inset(by: 3))
            }
            .overlay {
                shape.strokeBorder(LinearGradient(stops: [.init(color: .white.opacity(0.65), location: 0), .init(color: .gray.opacity(0.55), location: 0.20), .init(color: .black.opacity(0.70), location: 0.56), .init(color: .white.opacity(0.22), location: 0.90), .init(color: .black, location: 1)],
                                                 startPoint: .topLeading,endPoint: .bottomTrailing),lineWidth: 2.5)
            }
            .overlay {
                shape.inset(by: 3).strokeBorder(LinearGradient(colors: [.white.opacity(0.22),.clear,.black.opacity(0.65)],startPoint: .top,endPoint: .bottom),lineWidth: 0.75)
            }
            .clipShape(shape)
            .shadow(color: .black.opacity(pressed ? 0.25 : 0.60),radius: pressed ? 1 : raised ? 5 : 2,x: 0,y: pressed ? 1 : raised ? 4 : 2)
            .allowsHitTesting(false)
    }
}

// UIKit owns the motion effect. Only this decorative image moves; no SwiftUI
// updates, timers, device-motion callbacks, hit-target movement or custom shaders.
struct HardwareParallax: UIViewRepresentable {
    var enabled: Bool
    var travel: CGFloat = 5
    var image: UIImage
    func makeUIView(context: Context) -> ParallaxBacking {
        let view = ParallaxBacking()
        view.imageView.image = image
        view.configure(enabled: enabled, travel: travel)
        return view
    }
    func updateUIView(_ view: ParallaxBacking,context: Context) {
        if view.imageView.image !== image { view.imageView.image = image }
        view.configure(enabled: enabled, travel: travel)
    }
    final class ParallaxBacking: UIView {
        let imageView = UIImageView()
        private var lastEnabled: Bool?
        private var lastTravel: CGFloat = -1
        override init(frame: CGRect) {
            super.init(frame: frame)
            clipsToBounds = true
            isUserInteractionEnabled = false
            imageView.contentMode = .scaleAspectFill
            imageView.isUserInteractionEnabled = false
            addSubview(imageView)
        }
        required init?(coder: NSCoder) { fatalError("init(coder:) unsupported") }
        override func layoutSubviews() {
            super.layoutSubviews()
            let margin = max(8,lastTravel+2)
            imageView.bounds = CGRect(origin: .zero,size: CGSize(width: bounds.width+margin*2,height: bounds.height+margin*2))
            imageView.center = CGPoint(x: bounds.midX,y: bounds.midY)
        }
        func configure(enabled: Bool, travel: CGFloat) {
            guard lastEnabled != enabled || lastTravel != travel else { return }
            lastEnabled = enabled; lastTravel = travel
            for effect in imageView.motionEffects { imageView.removeMotionEffect(effect) }
            if enabled {
                let x = UIInterpolatingMotionEffect(keyPath: "center.x",type: .tiltAlongHorizontalAxis)
                x.minimumRelativeValue = -travel; x.maximumRelativeValue = travel
                let y = UIInterpolatingMotionEffect(keyPath: "center.y",type: .tiltAlongVerticalAxis)
                y.minimumRelativeValue = -travel; y.maximumRelativeValue = travel
                let group = UIMotionEffectGroup(); group.motionEffects = [x,y]
                imageView.addMotionEffect(group)
            }
            setNeedsLayout()
        }
    }
}

struct HardwareBackground: View {
    @Environment(\.appPalette) private var palette
    @AppStorage("hardwareParallax") private var parallax = true
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var phase
    var body: some View {
        HardwareParallax(enabled: parallax && !reduceMotion && phase == .active, travel: palette.clay ? 9 : 5, image: palette.clay ? HardwareArtwork.clayChassis : HardwareArtwork.chassis)
            .clipped().ignoresSafeArea().allowsHitTesting(false).accessibilityHidden(true)
    }
}
struct HardwareGlass: ViewModifier {
    @Environment(\.appPalette) private var palette
    @AppStorage("hardwareClearGlass") private var clearGlass = true
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    func body(content: Content) -> some View {
        if palette.clay {
            content.modifier(ClayGlassIfEnabled(radius: 25, interactive: false))
        } else {
            legacy(content)
        }
    }
    @ViewBuilder private func legacy(_ content: Content) -> some View {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *), clearGlass && !reduceTransparency {
            content.background(.black.opacity(0.06),in: RoundedRectangle(cornerRadius: 17))
                .glassEffect(.clear,in: .rect(cornerRadius: 17))
        } else {
            content.background { MachinedPlate(radius: 13,raised: true) }
        }
        #else
        content.background { MachinedPlate(radius: 13,raised: true) }
        #endif
    }
}
struct HardwareLamp: View {
    @Environment(\.appPalette) private var palette
    let state: String
    var body: some View {
        if palette.clay { ClayStatusLens(state: state).accessibilityHidden(true) }
        else { Image(uiImage: HardwareArtwork.indicator(state)).resizable()
            .interpolation(.high).accessibilityHidden(true) }
    }
}
struct HardwareRailHousing: View {
    @Environment(\.appPalette) private var palette
    var body: some View {
        if palette.clay { ClayWell(radius: 14) }
        else { metalHousing }
    }
    private var metalHousing: some View {
        RoundedRectangle(cornerRadius: 7).fill(.black)
            .overlay {
                RoundedRectangle(cornerRadius: 7).strokeBorder(LinearGradient(colors: [.black,.gray.opacity(0.55),.white.opacity(0.4)],startPoint: .top,endPoint: .bottom),lineWidth: 1.5)
            }.overlay {
                RoundedRectangle(cornerRadius: 5).inset(by: 2)
                    .strokeBorder(.white.opacity(0.11),lineWidth: 1)
            }
    }
}
