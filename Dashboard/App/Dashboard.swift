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
    var body: some View {
        Image(systemName: icon)
            .font(.system(size: 17, weight: .medium))
            .foregroundStyle(color)
            .accessibilityLabel(state.replacingOccurrences(of: "_", with: " "))
    }
    var icon: String {
        switch state {
        case "success": "checkmark.circle.fill"
        case "failure", "timed_out", "action_required": "xmark.circle.fill"
        case "in_progress": "circle.dotted"
        case "queued", "waiting", "requested", "pending": "clock"
        case "cancelled", "skipped", "neutral": "minus.circle"
        default: "circle"
        }
    }
    var color: Color {
        switch state {
        case "success": GH.green
        case "failure", "timed_out", "action_required": GH.red
        case "in_progress", "queued", "waiting", "requested", "pending": GH.yellow
        default: GH.muted
        }
    }
}
struct RunRow: View {
    let run: Run
    var body: some View {
        HStack(alignment: .top, spacing: 11) {
            StateIcon(state: run.state).padding(.top, 2)
            VStack(alignment: .leading, spacing: 5) {
                Text(run.display_title ?? run.title)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(GH.text)
                    .lineLimit(2)
                Text("\(run.title) #\(run.run_number)")
                    .font(.caption)
                    .foregroundStyle(GH.muted)
                    .lineLimit(1)
                HStack(spacing: 8) {
                    if let branch = run.head_branch {
                        Label(branch, systemImage: "arrow.triangle.branch")
                            .font(.caption2.monospaced())
                            .lineLimit(1)
                            .padding(.horizontal, 6).padding(.vertical, 3)
                            .background(GH.blue.opacity(0.12), in: RoundedRectangle(cornerRadius: 5))
                            .foregroundStyle(GH.blue)
                    }
                    Text(run.state.replacingOccurrences(of: "_", with: " ").capitalized)
                        .font(.caption2.weight(.medium))
                        .foregroundStyle(StateIcon(state: run.state).color)
                    Spacer(minLength: 0)
                    Text(run.created_at, style: .relative)
                        .font(.caption2)
                        .foregroundStyle(GH.muted)
                        .lineLimit(1)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(.vertical, 5)
        .accessibilityElement(children: .combine)
    }
}
struct DashboardView: View {
    @Environment(DashboardStore.self) var store
    @Environment(\.scenePhase) var phase
    @State private var settings = false

    var activeCount: Int { store.visible.flatMap { store.latest[$0.id] ?? [] }.filter(\.active).count }
    var failedCount: Int { store.visible.filter { repo in
        let runs = store.latest[repo.id] ?? []
        return !runs.contains(where: \.active) && runs.first?.conclusion == "failure"
    }.count }

    var body: some View {
        NavigationStack {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 16) {
                    if let error = store.error {
                        Label(error, systemImage: "exclamationmark.triangle")
                            .font(.caption).foregroundStyle(GH.red).ghCard()
                    }
                    if store.api == nil {
                        ContentUnavailableView("Connect GitHub", systemImage: "link", description: Text("Use a repository-scoped token to monitor Actions."))
                        Button("Connect GitHub") { settings = true }.buttonStyle(.borderedProminent)
                    } else if store.visible.isEmpty {
                        ContentUnavailableView("Choose repositories", systemImage: "pin", description: Text("Pin projects to monitor their latest workflow runs."))
                        Button("Choose repositories") { settings = true }.buttonStyle(.borderedProminent)
                    } else {
                        overview
                        HStack {
                            Text("Repositories").font(.headline)
                            Spacer()
                            Text("\(store.visible.count) pinned").font(.caption).foregroundStyle(GH.muted)
                        }
                        ForEach(store.visible) { repo in
                            repositoryCard(repo)
                        }
                    }
                }
                .padding(16)
            }
            .background(GH.canvas)
            .navigationTitle("NyerahWorks")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Image(systemName: "chevron.left.forwardslash.chevron.right")
                        .font(.headline).foregroundStyle(GH.text)
                        .accessibilityHidden(true)
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button { settings = true } label: { Image(systemName: "gearshape") }
                        .accessibilityLabel("Settings")
                }
            }
            .ghNavigation()
            .sheet(isPresented: $settings) { SettingsView() }
            .refreshable { await store.discover(); await store.refresh() }
            .task(id: phase == .active && store.api != nil) {
                guard phase == .active, store.api != nil else { return }
                await store.discover()
                while !Task.isCancelled {
                    await store.refresh()
                    let active = store.latest.values.joined().contains(where: \.active)
                    do { try await Task.sleep(for: .seconds(active ? 10 : 60)) } catch { break }
                }
            }
        }
    }
    private var overview: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Actions", systemImage: "play.circle").font(.title2.weight(.semibold))
                Spacer()
                HStack(spacing: 5) {
                    Circle().fill(GH.green).frame(width: 6, height: 6)
                    Text(store.refreshing ? "Refreshing" : "Auto-refresh").font(.caption2).foregroundStyle(GH.muted)
                }
            }
            HStack(spacing: 10) {
                GHMetric(value: activeCount, title: "Active runs", icon: "circle.dotted", color: GH.yellow)
                GHMetric(value: failedCount, title: "Failed repos", icon: "xmark.circle", color: GH.red)
            }
        }
        .foregroundStyle(GH.text)
    }
    private func repositoryCard(_ repo: Repository) -> some View {
        let runs = store.latest[repo.id] ?? []
        let active = runs.filter(\.active)
        let shown = active.isEmpty ? Array(runs.prefix(1)) : active
        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                Image(systemName: repo.private ? "lock" : "book.closed")
                    .foregroundStyle(GH.muted)
                Text(repo.name).font(.subheadline.weight(.semibold)).foregroundStyle(GH.blue)
                Spacer()
                Text(repo.private ? "Private" : "Public").ghPill()
            }
            .padding(13)
            GHRule()
            ForEach(shown) { run in
                NavigationLink {
                    RunDetail(repo: repo, initial: run)
                } label: {
                    HStack(spacing: 8) {
                        RunRow(run: run)
                        Image(systemName: "chevron.right").font(.caption2.weight(.semibold)).foregroundStyle(GH.muted)
                    }.padding(.horizontal, 13).padding(.vertical, 6)
                }.buttonStyle(.plain)
                GHRule()
            }
            if let issue = store.issues[repo.id] {
                Text(issue).foregroundStyle(GH.red).font(.caption).padding(13)
                GHRule()
            } else if shown.isEmpty {
                Text(store.latest[repo.id] == nil ? "Checking runs…" : "No recent runs")
                    .font(.caption).foregroundStyle(GH.muted).padding(13)
                GHRule()
            }
            NavigationLink {
                HistoryView(repo: repo)
            } label: {
                HStack {
                    Label("View all runs", systemImage: "clock.arrow.circlepath").font(.caption.weight(.medium))
                    Spacer()
                    Image(systemName: "chevron.right").font(.caption2.weight(.semibold))
                }.foregroundStyle(GH.blue).padding(13)
            }.buttonStyle(.plain)
        }
        .background(GH.canvas)
        .clipShape(RoundedRectangle(cornerRadius: 9))
        .overlay { RoundedRectangle(cornerRadius: 9).strokeBorder(GH.border, lineWidth: 1) }
    }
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
        Section("Pinned repositories") { ForEach(store.repositories.filter { search.isEmpty || $0.full_name.localizedCaseInsensitiveContains(search) }) { repo in Button { store.toggle(repo); Task { await store.refresh() } } label: { HStack { Image(systemName:repo.private ? "lock" : "book.closed").foregroundStyle(GH.muted); Text(repo.full_name).font(.subheadline).foregroundStyle(GH.text); Spacer(); Image(systemName:store.pinned.contains(repo.id) ? "checkmark.circle.fill" : "circle").foregroundStyle(store.pinned.contains(repo.id) ? GH.green : GH.muted) } } } }
    }.ghList().searchable(text:$search,prompt:"Find repositories").navigationTitle("Settings").toolbar { Button("Done") { dismiss() } } } }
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
    var body: some View { List { if let error { Text(error).foregroundStyle(.red) }; ForEach(runs) { run in NavigationLink { RunDetail(repo:repo,initial:run) } label: { RunRow(run:run) } }; if !end { Button(busy ? "Loading…" : "Load more") { Task { await load() } }.disabled(busy) }; NavigationLink("Self-hosted runners") { RunnersView(repo:repo) } }.ghList().navigationTitle(repo.name).navigationBarTitleDisplayMode(.inline).toolbar { Button("Run workflow",systemImage:"play.circle") { dispatch = true } }.sheet(isPresented:$dispatch) { DispatchView(repo:repo) }.task { if runs.isEmpty { await load() } }.refreshable { page = 1; end = false; runs = []; await load() } }
    func load() async { guard let api = store.api, !busy else { return }; busy = true; defer { busy = false }; do { let batch = try await api.runs(repo,page:page); let ids = Set(runs.map(\.id)); runs += batch.filter { !ids.contains($0.id) }; end = batch.count < 30; page += 1; error = nil } catch { self.error = error.localizedDescription } }
}
