import SwiftUI

enum GH {
    static let canvas = Color(red: 13/255, green: 17/255, blue: 23/255)
    static let surface = Color(red: 22/255, green: 27/255, blue: 34/255)
    static let border = Color(red: 48/255, green: 54/255, blue: 61/255)
    static let text = Color(red: 230/255, green: 237/255, blue: 243/255)
    static let muted = Color(red: 139/255, green: 148/255, blue: 158/255)
    static let blue = Color(red: 88/255, green: 166/255, blue: 255/255)
    static let green = Color(red: 63/255, green: 185/255, blue: 80/255)
    static let red = Color(red: 248/255, green: 81/255, blue: 73/255)
    static let yellow = Color(red: 210/255, green: 153/255, blue: 34/255)
}
extension View {
    func ghCard() -> some View {
        self.padding(13).frame(maxWidth: .infinity, alignment: .leading)
            .background(GH.surface, in: RoundedRectangle(cornerRadius: 9))
            .overlay { RoundedRectangle(cornerRadius: 9).strokeBorder(GH.border, lineWidth: 1) }
    }
    func ghPill() -> some View {
        self.font(.caption2.weight(.medium)).foregroundStyle(GH.muted)
            .padding(.horizontal, 7).padding(.vertical, 3)
            .overlay { Capsule().strokeBorder(GH.border, lineWidth: 1) }
    }
    func ghNavigation() -> some View {
        self.toolbarBackground(GH.surface, for: .navigationBar)
            .toolbarBackground(.visible, for: .navigationBar)
            .toolbarColorScheme(.dark, for: .navigationBar)
    }
    func ghList() -> some View {
        self.listStyle(.insetGrouped)
            .scrollContentBackground(.hidden)
            .background(GH.canvas)
            .ghNavigation()
    }
}
struct GHRule: View {
    var body: some View { Rectangle().fill(GH.border).frame(height: 1) }
}
struct GHMetric: View {
    let value: Int
    let title: String
    let icon: String
    let color: Color
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Image(systemName: icon).foregroundStyle(color).font(.subheadline)
                Spacer()
                Text(value.formatted()).font(.title2.weight(.semibold).monospacedDigit()).foregroundStyle(GH.text)
            }
            Text(title).font(.caption).foregroundStyle(GH.muted)
        }.ghCard()
    }
}
