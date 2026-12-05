import SwiftUI
import Observation

@MainActor @Observable final class DashboardStore {
    var api: GitHub?
    var repositories: [Repository] = []
    var pinned: Set<Int64> = Set((UserDefaults.standard.array(forKey:"pins") as? [NSNumber] ?? []).map(\.int64Value))
    var latest: [Int64:[Run]] = [:]
    var issues: [Int64:String] = [:]
    var error: String?
    var refreshing = false
    init() { let token = Vault.read(); if !token.isEmpty { api = GitHub(token:token) } }
    func connect(_ token: String) async throws {
        let trimmed = token.trimmingCharacters(in:.whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw APIError.message("Enter a token") }
        let candidate = GitHub(token:trimmed); let repos = try await candidate.repositories()
        try Vault.save(trimmed); api = candidate; repositories = repos; latest = [:]; issues = [:]
    }
    func disconnect() throws { try Vault.save(""); api = nil; repositories = []; latest = [:]; issues = [:] }
    func toggle(_ repo: Repository) { if pinned.contains(repo.id) { pinned.remove(repo.id) } else { pinned.insert(repo.id) }; UserDefaults.standard.set(pinned.map { NSNumber(value:$0) },forKey:"pins") }
    var visible: [Repository] {
        let snapshot = latest
        return repositories.filter { pinned.contains($0.id) }.sorted { a,b in
        func rank(_ r: Repository) -> Int { let runs = snapshot[r.id] ?? []; if runs.contains(where:{$0.status == "in_progress"}) { return 0 }; if runs.contains(where:{$0.active}) { return 1 }; return runs.first?.conclusion == "failure" ? 2 : 3 }
        return rank(a) == rank(b) ? a.name.localizedStandardCompare(b.name) == .orderedAscending : rank(a) < rank(b)
    } }
    func discover() async { guard let api else { return }; do { let repos = try await api.repositories(); guard self.api === api else { return }; repositories = repos; error = nil } catch { if !Task.isCancelled { self.error = error.localizedDescription } } }
    func refresh() async {
        guard let api, !refreshing else { return }; refreshing = true; defer { refreshing = false }
        for repo in visible {
            if Task.isCancelled || self.api !== api { return }
            do { let runs = try await api.runs(repo); guard self.api === api else { return }; latest[repo.id] = runs; issues[repo.id] = nil } catch { if !Task.isCancelled { issues[repo.id] = error.localizedDescription } }
        }
    }
}
struct StateIcon: View {
    let state: String
    var body: some View { Image(systemName: icon).foregroundStyle(color).accessibilityLabel(state.replacingOccurrences(of:"_",with:" ")) }
    var icon: String { switch state { case "success": "checkmark.circle.fill"; case "failure","timed_out","action_required": "xmark.circle.fill"; case "in_progress": "circle.dotted.circle"; case "queued","waiting","requested","pending": "clock"; case "cancelled","skipped","neutral": "minus.circle"; default: "circle" } }
    var color: Color { switch state { case "success": .green; case "failure","timed_out","action_required": .red; case "in_progress","queued","waiting","requested","pending": .orange; default: .secondary } }
}
struct RunRow: View {
    let run: Run
    var body: some View { HStack(alignment:.top,spacing:12) { StateIcon(state:run.state).font(.title2); VStack(alignment:.leading,spacing:5) { Text("\(run.title) #\(run.run_number)").font(.subheadline.weight(.semibold)); if let title = run.display_title, title != run.title { Text(title).font(.caption).lineLimit(1).foregroundStyle(.secondary) }; HStack { Text(run.head_branch ?? "—"); Text(run.state.replacingOccurrences(of:"_",with:" ").capitalized); Text(run.created_at,style:.relative) }.font(.caption2).foregroundStyle(.secondary) }; Spacer() } .padding(.vertical,4) }
}
struct DashboardView: View {
    @Environment(DashboardStore.self) var store
    @Environment(\.scenePhase) var phase
    @State private var settings = false
    var body: some View { NavigationStack {
        List {
            if let error = store.error { Text(error).foregroundStyle(.red).font(.caption) }
            if store.api == nil { ContentUnavailableView("Connect GitHub",systemImage:"link",description:Text("Use a repository-scoped token to monitor Actions.")); Button("Connect GitHub") { settings = true } }
            else if store.visible.isEmpty { ContentUnavailableView("Pin repositories",systemImage:"pin",description:Text("Choose the projects to monitor in Settings.")); Button("Choose repositories") { settings = true } }
            ForEach(store.visible) { repo in
                Section { let runs = store.latest[repo.id] ?? []; let active = runs.filter(\.active); let shown = active.isEmpty ? Array(runs.prefix(1)) : active
                    ForEach(shown) { run in NavigationLink { RunDetail(repo:repo,initial:run) } label: { RunRow(run:run) } }
                    if let issue = store.issues[repo.id] { Text(issue).foregroundStyle(.red).font(.caption) }
                    else if shown.isEmpty { Text(store.latest[repo.id] == nil ? "Checking runs…" : "No recent runs").foregroundStyle(.secondary) }
                    NavigationLink("All runs") { HistoryView(repo:repo) }.font(.caption)
                } header: { Label(repo.name,systemImage:repo.private ? "lock" : "folder").font(.headline).textCase(nil) }
            }
        }.listStyle(.insetGrouped).navigationTitle("NyerahWorks").toolbar { ToolbarItem(placement:.topBarTrailing) { Button { settings = true } label: { Image(systemName:"gearshape") } } }.sheet(isPresented:$settings) { SettingsView() }.refreshable { await store.discover(); await store.refresh() }
        .task(id: phase == .active && store.api != nil) { guard phase == .active, store.api != nil else { return }; await store.discover(); while !Task.isCancelled { await store.refresh(); let active = store.latest.values.joined().contains(where:{$0.active}); do { try await Task.sleep(for:.seconds(active ? 10 : 60)) } catch { break } } }
    } }
}
struct SettingsView: View {
    @Environment(DashboardStore.self) var store
    @Environment(\.dismiss) var dismiss
    @State private var token = ""
    @State private var busy = false
    @State private var error: String?
    @State private var search = ""
    var body: some View { NavigationStack { List {
        Section("Authentication") { if store.api != nil { Label("Connected",systemImage:"checkmark.circle.fill").foregroundStyle(.green); Button("Disconnect",role:.destructive) { do { try store.disconnect() } catch { self.error = error.localizedDescription } } }; SecureField("GitHub access token",text:$token).textInputAutocapitalization(.never).autocorrectionDisabled(); Button(store.api == nil ? "Connect" : "Replace token") { Task { busy = true; defer { busy = false }; do { try await store.connect(token); token = ""; error = nil; await store.refresh() } catch { self.error = error.localizedDescription } } }.disabled(busy || token.isEmpty); Link("Create fine-grained token",destination:URL(string:"https://github.com/settings/personal-access-tokens/new")!); Text("Actions: read/write. Metadata: read. Administration: optional read for runners.").font(.caption).foregroundStyle(.secondary) }
        if let error { Text(error).foregroundStyle(.red) }
        Section("Pinned repositories") { ForEach(store.repositories.filter { search.isEmpty || $0.full_name.localizedCaseInsensitiveContains(search) }) { repo in Button { store.toggle(repo); Task { await store.refresh() } } label: { HStack { Text(repo.full_name).foregroundStyle(.primary); Spacer(); if store.pinned.contains(repo.id) { Image(systemName:"checkmark.circle.fill").foregroundStyle(.tint) } } } } }
    }.searchable(text:$search,prompt:"Find repositories").navigationTitle("Settings").toolbar { Button("Done") { dismiss() } } } }
}
struct HistoryView: View {
    @Environment(DashboardStore.self) var store
    let repo: Repository
    @State private var runs: [Run] = []
    @State private var page = 1
    @State private var end = false
    @State private var busy = false
    @State private var error: String?
    @State private var dispatch = false
    var body: some View { List { if let error { Text(error).foregroundStyle(.red) }; ForEach(runs) { run in NavigationLink { RunDetail(repo:repo,initial:run) } label: { RunRow(run:run) } }; if !end { Button(busy ? "Loading…" : "Load more") { Task { await load() } }.disabled(busy) }; NavigationLink("Self-hosted runners") { RunnersView(repo:repo) } }.navigationTitle(repo.name).toolbar { Button("Run workflow",systemImage:"play.circle") { dispatch = true } }.sheet(isPresented:$dispatch) { DispatchView(repo:repo) }.task { if runs.isEmpty { await load() } }.refreshable { page = 1; end = false; runs = []; await load() } }
    func load() async { guard let api = store.api, !busy else { return }; busy = true; defer { busy = false }; do { let batch = try await api.runs(repo,page:page); let ids = Set(runs.map(\.id)); runs += batch.filter { !ids.contains($0.id) }; end = batch.count < 30; page += 1; error = nil } catch { self.error = error.localizedDescription } }
}
