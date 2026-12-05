import SwiftUI

@main struct NyerahDashboardApp: App {
    @State private var store = DashboardStore()
    var body: some Scene { WindowGroup { DashboardView().environment(store).preferredColorScheme(.dark).tint(GH.blue) } }
}
