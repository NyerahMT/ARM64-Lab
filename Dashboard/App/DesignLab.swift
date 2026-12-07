import SwiftUI

enum DashboardStyle: String, CaseIterable, Identifiable {
    case classic, graphite, liquid, mission, atlas, terminal, studio, tactile, clay
    var usesControls: Bool { self == .tactile || self == .clay }
    var id: String { rawValue }
    var name: String {
        switch self {
        case .tactile: "Control Surface"
        case .clay: "Clay & Glass"
        case .classic: "Classic"
        case .graphite: "Graphite"
        case .liquid: "Liquid Executive"
        case .mission: "Mission Control"
        case .atlas: "Atlas Bento"
        case .terminal: "Terminal Pro"
        case .studio: "Studio Indigo"
        }
    }
    var summary: String {
        switch self {
        case .tactile: "Physical controls, machined surfaces, recessed run lanes"
        case .clay: "Sculpted graphite, optical glass, tactile controls and recessed lenses"
        case .classic: "Original GitHub-inspired dashboard"
        case .graphite: "Matte charcoal, editorial typography, precise rows"
        case .liquid: "Selective glass, steel blue, layered depth"
        case .mission: "Status rail, telemetry grid, cyan accents"
        case .atlas: "Metric tiles, graphical history, modular panels"
        case .terminal: "Dense monospaced console, amber instrumentation"
        case .studio: "Deep indigo, quiet violet, spacious cards"
        }
    }
    var icon: String {
        switch self {
        case .tactile: "slider.horizontal.3"
        case .clay: "square.stack.3d.up"
        case .classic: "list.bullet"
        case .graphite: "rectangle.split.1x2"
        case .liquid: "square.on.square"
        case .mission: "waveform.path.ecg"
        case .atlas: "square.grid.2x2"
        case .terminal: "terminal"
        case .studio: "sparkle"
        }
    }
    var accent: Color {
        switch self {
        case .tactile: Color(red: 0.55, green: 0.74, blue: 0.95)
        case .clay: ClayMaterial.accent
        case .classic: GH.blue
        case .graphite: Color(red: 0.74, green: 0.82, blue: 0.93)
        case .liquid: Color(red: 0.43, green: 0.73, blue: 1)
        case .mission: Color(red: 0.31, green: 0.83, blue: 0.91)
        case .atlas: Color(red: 0.36, green: 0.68, blue: 1)
        case .terminal: Color(red: 0.95, green: 0.75, blue: 0.38)
        case .studio: Color(red: 0.71, green: 0.64, blue: 0.98)
        }
    }
    var canvas: Color {
        switch self {
        case .tactile: Color(red: 0.043, green: 0.047, blue: 0.055)
        case .clay: ClayMaterial.canvas
        case .classic: GH.canvas
        case .graphite: Color(white: 0.065)
        case .liquid: Color(red: 0.035, green: 0.055, blue: 0.085)
        case .mission: Color(red: 0.025, green: 0.065, blue: 0.085)
        case .atlas: Color(red: 0.045, green: 0.055, blue: 0.075)
        case .terminal: Color(white: 0.035)
        case .studio: Color(red: 0.075, green: 0.055, blue: 0.115)
        }
    }
    var panel: Color {
        switch self {
        case .tactile: Color(red: 0.10, green: 0.115, blue: 0.14)
        case .clay: ClayMaterial.face
        case .classic: GH.surface
        case .graphite: Color(white: 0.10)
        case .liquid: Color(red: 0.09, green: 0.12, blue: 0.17)
        case .mission: Color(red: 0.06, green: 0.10, blue: 0.13)
        case .atlas: Color(red: 0.085, green: 0.105, blue: 0.145)
        case .terminal: Color(white: 0.07)
        case .studio: Color(red: 0.12, green: 0.10, blue: 0.18)
        }
    }
    var corner: CGFloat {
        switch self {
        case .tactile: 11
        case .clay: 24
        case .classic: 12
        case .graphite: 8
        case .liquid: 22
        case .mission: 8
        case .atlas: 17
        case .terminal: 4
        case .studio: 24
        }
    }
    var mono: Bool { self == .mission || self == .terminal }
    var edge: Color { accent.opacity(self == .graphite ? 0.15 : 0.22) }
}

struct LabBackdrop: View {
    let style: DashboardStyle
    var body: some View {
        ZStack {
            style.canvas
            if style == .liquid || style == .studio || style == .atlas {
                RadialGradient(colors: [style.accent.opacity(0.18), .clear], center: .topTrailing, startRadius: 0, endRadius: 440)
                RadialGradient(colors: [style.accent.opacity(0.07), .clear], center: .bottomLeading, startRadius: 0, endRadius: 320)
            }
            if style == .mission || style == .terminal {
                Canvas { context, size in
                    var path = Path()
                    for x in stride(from: CGFloat(0), through: size.width, by: 24) {
                        path.move(to: CGPoint(x: x, y: 0)); path.addLine(to: CGPoint(x: x, y: size.height))
                    }
                    for y in stride(from: CGFloat(0), through: size.height, by: 24) {
                        path.move(to: CGPoint(x: 0, y: y)); path.addLine(to: CGPoint(x: size.width, y: y))
                    }
                    context.stroke(path, with: .color(style.accent.opacity(0.045)), lineWidth: 0.5)
                }.accessibilityHidden(true)
            }
        }.ignoresSafeArea().allowsHitTesting(false)
    }
}

extension View {
    func labPanel(_ style: DashboardStyle) -> some View {
        frame(maxWidth: .infinity, alignment: .leading)
            .background(style.panel, in: RoundedRectangle(cornerRadius: style.corner))
            .overlay {
                RoundedRectangle(cornerRadius: style.corner)
                    .strokeBorder(style.edge, lineWidth: 1).allowsHitTesting(false)
            }
    }

    @ViewBuilder func labGlass(_ style: DashboardStyle) -> some View {
        if style == .liquid {
            #if compiler(>=6.2)
            if #available(iOS 26.0, *) {
                self.glassEffect(.regular, in: .rect(cornerRadius: style.corner))
            } else {
                self.background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: style.corner))
                    .overlay { RoundedRectangle(cornerRadius: style.corner).strokeBorder(style.edge).allowsHitTesting(false) }
            }
            #else
            self.background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: style.corner))
                .overlay { RoundedRectangle(cornerRadius: style.corner).strokeBorder(style.edge).allowsHitTesting(false) }
            #endif
        } else { self.labPanel(style) }
    }
}

struct DesignLabPicker: View {
    @Environment(\.appPalette) private var palette
    @Binding var selected: DashboardStyle
    @AppStorage("controlSurfaceHaptics") private var haptics = true
    @AppStorage("hardwareParallax") private var parallax = true
    @AppStorage("hardwareClearGlass") private var clearGlass = true
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.dismiss) private var dismiss
    private var glassStatus: String {
        if reduceTransparency { return "Solid fallback: Reduce Transparency is enabled in iOS." }
        if #available(iOS 26.0, *) { return clearGlass ? "Native Liquid Glass · Clear" : "Native Liquid Glass · Regular" }
        return "Solid fallback: iOS 26 or later is required."
    }
    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    GHPageTitle(title: "Appearance", subtitle: "Applies throughout NyerahWorks")
                    VStack(alignment: .leading, spacing: 12) {
                        Toggle("Physical feedback", isOn: $haptics).tint(GH.green)
                        GHRule()
                        Toggle("Depth parallax", isOn: $parallax).tint(GH.green)
                        GHRule()
                        Toggle("Clear Liquid Glass", isOn: $clearGlass).tint(GH.green)
                        Text(glassStatus).font(.caption2).foregroundStyle(palette.muted)
                    }.padding(12).ghPanel()
                    ForEach([DashboardStyle.clay, .tactile, .classic]) { style in
                        Button {
                            selected = style
                            dismiss()
                        } label: {
                            HStack(spacing: 14) {
                                LabStyleSwatch(style: style)
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(style.name).font(.headline).foregroundStyle(palette.text)
                                    Text(style.summary).font(.caption).foregroundStyle(palette.muted).fixedSize(horizontal: false, vertical: true)
                                }
                                Spacer(minLength: 2)
                                Image(systemName: selected == style ? "checkmark.circle.fill" : "circle")
                                    .foregroundStyle(selected == style ? GH.green : palette.muted)
                            }.padding(12).background {
                                if style == .clay { ClaySurface(radius: 22) }
                                else { RoundedRectangle(cornerRadius: style.corner).fill(style.panel) }
                            }
                        }.buttonStyle(.plain)
                        .accessibilityAddTraits(selected == style ? .isSelected : [])
                    }
                }.ghScreen()
            }.appCanvas()
            .ghNavigation().navigationTitle("Appearance").navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("Done") { dismiss() } } }
        }
    }
}

private struct LabStyleSwatch: View {
    let style: DashboardStyle
    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 8).fill(style.canvas)
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 3) {
                    Image(systemName: style.icon).font(.system(size: 9)).foregroundStyle(style.accent)
                    Spacer()
                    Circle().fill(GH.green).frame(width: 4, height: 4)
                }
                if style == .atlas {
                    HStack(spacing: 3) {
                        RoundedRectangle(cornerRadius: 3).fill(style.panel).frame(height: 17)
                        RoundedRectangle(cornerRadius: 3).fill(style.accent.opacity(0.3)).frame(height: 17)
                    }
                } else {
                    RoundedRectangle(cornerRadius: 3).fill(style.accent.opacity(0.25)).frame(height: 9)
                }
                ForEach(0..<2) { _ in
                    HStack(spacing: 3) {
                        Circle().fill(style.accent).frame(width: 3, height: 3)
                        RoundedRectangle(cornerRadius: 1).fill(GH.muted.opacity(0.5)).frame(height: 2)
                        Spacer(minLength: 5)
                    }
                }
            }.padding(6)
        }.frame(width: 66, height: 60).overlay { RoundedRectangle(cornerRadius: 8).strokeBorder(style.edge) }
        .accessibilityHidden(true)
    }
}

struct LabPageHeading: View {
    let style: DashboardStyle
    var body: some View {
        VStack(alignment: .leading, spacing: 7) {
            HStack(spacing: 6) {
                Image(systemName: style.icon)
                Text("NYERAHWORKS  /  \(style.name.uppercased())")
            }.font(.system(.caption2, design: .monospaced).weight(.medium))
                .tracking(1.0).foregroundStyle(style.accent)
            Text(style == .terminal ? "actions ::" : style == .mission ? "Operations" : style == .atlas ? "Build overview" : "Workspace")
                .font(.system(.largeTitle, design: style.mono ? .monospaced : .default).weight(.semibold))
                .foregroundStyle(GH.text).accessibilityAddTraits(.isHeader)
            Text("Workflow activity and deployment").font(.subheadline).foregroundStyle(GH.muted)
        }.frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct LabOverview: View {
    let style: DashboardStyle
    let active: Int
    let failed: Int
    let repos: Int
    let runs: [Run]
    let checked: Date?
    let busy: Bool
    let partial: Bool
    let refresh: () -> Void

    private var completed: [Run] { runs.filter { !$0.active } }
    private var successful: Int { completed.filter { $0.conclusion == "success" }.count }
    private var rate: Double { completed.isEmpty ? 0 : Double(successful) / Double(completed.count) }
    private var rateText: String { completed.isEmpty ? "—" : rate.formatted(.percent.precision(.fractionLength(0))) }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 6) {
                Circle().fill(partial ? GH.yellow : checked == nil ? GH.muted : GH.green).frame(width: 6, height: 6)
                Text(partial ? "Partial refresh" : checked == nil ? "Connecting" : "Auto-refresh")
                    .font(.caption.weight(.medium)).foregroundStyle(GH.muted)
                Spacer()
                GHFreshness(date: checked, busy: busy)
                Button(action: refresh) {
                    Image(systemName: "arrow.clockwise").foregroundStyle(style.accent).frame(width: 38, height: 38)
                }.buttonStyle(.plain).accessibilityLabel("Refresh dashboard")
            }
            switch style {
            case .atlas:
                LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10) {
                    metric("Active runs", "\(active)", "bolt", style.accent)
                    metric("Failed repos", "\(failed)", "xmark.circle", GH.red)
                    metric("Success rate", rateText, "chart.bar", GH.green)
                    metric("Pinned repos", "\(repos)", "square.stack", GH.muted)
                }
                history
            case .mission:
                HStack(spacing: 12) {
                    ZStack {
                        Circle().stroke(style.edge, lineWidth: 6)
                        Circle().trim(from: 0, to: rate).stroke(GH.green, style: StrokeStyle(lineWidth: 6, lineCap: .round)).rotationEffect(.degrees(-90))
                        VStack(spacing: 2) {
                            Text(rateText).font(.system(.title3, design: .monospaced).weight(.semibold))
                            Text("SUCCESS").font(.system(size: 8, design: .monospaced)).foregroundStyle(GH.muted)
                        }
                    }.frame(width: 86, height: 86).accessibilityLabel("Recent success rate \(rateText)")
                    VStack(alignment: .leading, spacing: 8) {
                        line("ACTIVE", "\(active)", style.accent)
                        line("FAILED REPOS", "\(failed)", GH.red)
                        line("PINNED", "\(repos)", GH.muted)
                    }
                }.padding(14).labPanel(style)
                history
            case .terminal:
                VStack(alignment: .leading, spacing: 9) {
                    line("01 / RUNNING", "\(active)", style.accent)
                    line("02 / FAILED REPOS", "\(failed)", GH.red)
                    line("03 / PINNED", "\(repos)", GH.text)
                    line("04 / RECENT SUCCESS", rateText, GH.green)
                }.padding(14).labPanel(style)
                history
            case .liquid:
                HStack(spacing: 10) {
                    metric("Active runs", "\(active)", "bolt", style.accent)
                    metric("Failed repos", "\(failed)", "exclamationmark.circle", GH.red)
                }
                history
            case .studio:
                HStack(alignment: .center, spacing: 16) {
                    VStack(alignment: .leading, spacing: 5) {
                        Text("\(active)").font(.system(size: 48, weight: .light, design: .rounded)).monospacedDigit().foregroundStyle(style.accent)
                        Text("Active runs").font(.subheadline).foregroundStyle(GH.muted)
                    }
                    Spacer()
                    VStack(alignment: .trailing, spacing: 8) {
                        Text("\(failed) failed repos").foregroundStyle(failed > 0 ? GH.red : GH.muted)
                        Text("\(rateText) recent success").foregroundStyle(GH.green)
                    }.font(.caption)
                }.padding(18).labPanel(style)
                history
            default:
                HStack(spacing: 10) {
                    metric("Active runs", "\(active)", "bolt", style.accent)
                    metric("Failed repos", "\(failed)", "xmark.circle", GH.red)
                    metric("Pinned", "\(repos)", "square.stack", GH.muted)
                }
            }
        }
    }
    private func metric(_ label: String, _ value: String, _ icon: String, _ color: Color) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Image(systemName: icon).font(.caption.weight(.medium)).foregroundStyle(color)
            Text(value).font(.system(.title, design: style.mono ? .monospaced : .rounded).weight(.semibold))
                .monospacedDigit().foregroundStyle(GH.text).lineLimit(1).minimumScaleFactor(0.6)
            Text(label).font(.caption).foregroundStyle(GH.muted).lineLimit(2)
        }.padding(12).frame(maxWidth: .infinity, alignment: .leading).labGlass(style)
        .accessibilityElement(children: .combine)
    }
    private func line(_ label: String, _ value: String, _ color: Color) -> some View {
        HStack {
            Text(label).foregroundStyle(GH.muted)
            Spacer()
            Text(value).foregroundStyle(color).fontWeight(.semibold)
        }.font(.system(.caption, design: .monospaced))
    }
    private var history: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Recent run outcomes").font(.caption.weight(.semibold)).foregroundStyle(GH.text)
                Spacer()
                Text(completed.isEmpty ? "No completed runs" : "\(successful)/\(completed.count) successful").font(.caption2).foregroundStyle(GH.muted)
            }
            LabHistoryStrip(runs: runs, style: style)
        }.padding(12).labPanel(style)
    }
}

struct LabHistoryStrip: View {
    let runs: [Run]
    let style: DashboardStyle
    private var recent: [Run] { Array(runs.sorted { $0.created_at > $1.created_at }.prefix(22).reversed()) }
    var body: some View {
        HStack(spacing: 3) {
            if recent.isEmpty {
                Text("No loaded history").font(.caption2).foregroundStyle(GH.muted)
                Spacer()
            } else {
                ForEach(recent) { run in
                    RoundedRectangle(cornerRadius: style.mono ? 1 : 3)
                        .fill(StateIcon(state: run.state).color.opacity(0.8))
                        .frame(height: style == .atlas ? 18 : 7)
                }
            }
        }.accessibilityLabel("Recent outcomes, oldest to newest: " + recent.map(\.state).joined(separator: ", "))
    }
}

struct LabRunRow: View {
    let style: DashboardStyle
    let run: Run
    var body: some View {
        let color = StateIcon(state: run.state).color
        if style == .terminal {
            HStack(alignment: .top, spacing: 8) {
                Text(run.active ? ">" : run.conclusion == "success" ? "+" : "•")
                    .font(.system(.headline, design: .monospaced)).foregroundStyle(color)
                VStack(alignment: .leading, spacing: 5) {
                    Text("#\(run.run_number)  \(run.display_title ?? run.title)").font(.system(.caption, design: .monospaced).weight(.medium)).foregroundStyle(GH.text).lineLimit(3)
                    Text("\(run.head_branch ?? "unknown")  ·  \(run.state)").font(.system(.caption2, design: .monospaced)).foregroundStyle(color)
                }
                Spacer(minLength: 4)
                GHChevron()
            }.padding(12)
        } else {
            VStack(alignment: .leading, spacing: style == .studio ? 12 : 8) {
                HStack(alignment: .top, spacing: 10) {
                    StateIcon(state: run.state).padding(.top, 3)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(run.display_title ?? run.title).font(.subheadline.weight(.semibold)).foregroundStyle(GH.text).lineLimit(3)
                        Text("\(run.title) · #\(run.run_number)").font(.caption).foregroundStyle(GH.muted).lineLimit(2)
                    }
                    Spacer(minLength: 4)
                    GHChevron()
                }
                HStack(spacing: 6) {
                    if let branch = run.head_branch {
                        Label(branch, systemImage: "arrow.triangle.branch").foregroundStyle(style.accent).lineLimit(1)
                    }
                    Spacer(minLength: 3)
                    Text(run.state.replacingOccurrences(of: "_", with: " ").uppercased()).foregroundStyle(color).fontWeight(.medium).lineLimit(1)
                    if run.active, run.status == "in_progress", let date = run.run_started_at {
                        Text(date, style: .timer).monospacedDigit().foregroundStyle(GH.text)
                    } else {
                        Text(run.created_at, style: .relative).foregroundStyle(GH.muted)
                    }
                }.font(.system(.caption2, design: style.mono ? .monospaced : .default))
                if run.active && (style == .mission || style == .liquid) {
                    ProgressView().progressViewStyle(.linear).tint(style.accent).accessibilityLabel("Run is active, completion percentage unknown")
                }
            }.padding(style == .studio ? 16 : 14)
        }
    }
}
