import SwiftUI

@main struct NyerahDashboardApp: App {
    @State private var store = DashboardStore()
    @AppStorage("dashboardControlStyle") private var design: DashboardStyle = .tactile
    var body: some Scene {
        WindowGroup {
            let palette = AppPalette(tactile: design != .classic, clay: design == .clay)
            DashboardView()
                .environment(store)
                .environment(\.appPalette, palette)
                .preferredColorScheme(.dark)
                .tint(palette.accent)
        }
    }
}
