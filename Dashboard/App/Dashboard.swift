import SwiftUI
import Observation
import UIKit

@MainActor @Observable final class DashboardStore {
    var api: GitHub?
    var repositories: [Repository] = []
    var pinned: Set<Int64> = Set((UserDefaults.standard.array(forKey:"pins") as? [NSNumber] ?? []).map(\.int64Value))
    var latest: [Int64:[Run]] = [:]
    var issues: [Int64:String] = [:]
    var error: String?
    var refreshing = false
    var lastRefresh: Date?
    // Store-owned state survives card reordering and automatic refresh.
    var quickRunID: Int64?
    var quickBusy = false
    var quickMessage: String?
    var quickError: String?
    var quickSession: LocalInstaller?
    var quickSigned: URL?
    var quickAttempt: Int?
    var quickRepoID: Int64?
    @ObservationIgnored private let refreshGate = RefreshGate()
    @ObservationIgnored private let discoveryGate = RefreshGate()
    init() { let token = Vault.read(); if !token.isEmpty { api = GitHub(token:token) } }
    func connect(_ token: String) async throws {
        let trimmed = token.trimmingCharacters(in:.whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw APIError.message("Enter a token") }
        let candidate = GitHub(token:trimmed); let repos = try await candidate.repositories()
        try Vault.save(trimmed); api = candidate; repositories = repos; latest = [:]; issues = [:]; lastRefresh = nil; error = nil
    }
    func disconnect() throws { try Vault.save(""); api = nil; repositories = []; latest = [:]; issues = [:]; lastRefresh = nil; error = nil }
    func toggle(_ repo: Repository) { if pinned.contains(repo.id) { pinned.remove(repo.id) } else { pinned.insert(repo.id) }; UserDefaults.standard.set(pinned.map { NSNumber(value:$0) },forKey:"pins") }
    var visible: [Repository] {
        let snapshot = latest
        return repositories.filter { pinned.contains($0.id) }.sorted { a,b in
        func rank(_ r: Repository) -> Int { let runs = snapshot[r.id] ?? []; if runs.contains(where:{$0.status == "in_progress"}) { return 0 }; if runs.contains(where:{$0.active}) { return 1 }; return runs.first?.conclusion == "failure" ? 2 : 3 }
        return rank(a) == rank(b) ? a.name.localizedStandardCompare(b.name) == .orderedAscending : rank(a) < rank(b)
    } }
    func discover(force: Bool = false) async {
        await discoveryGate.run(force: force) {
            guard let api = self.api else { return }
            do {
                let repos = try await api.repositories()
                guard self.api === api else { return }
                self.repositories = repos; self.error = nil
            } catch { if self.api === api { self.error = error.localizedDescription } }
        }
    }
    func refresh(force: Bool = false) async {
        await refreshGate.run(force: force) {
            guard let api = self.api else { return }
            self.refreshing = true; defer { self.refreshing = false }
            let repos = self.visible
            let ids = Set(repos.map(\.id))
            self.latest = self.latest.filter { ids.contains($0.key) }
            self.issues = self.issues.filter { ids.contains($0.key) }
            for repo in repos {
                guard self.api === api else { return }
                do {
                    let runs = try await api.runs(repo)
                    guard self.api === api else { return }
                    self.latest[repo.id] = runs
                    self.issues[repo.id] = nil
                } catch {
                    guard self.api === api else { return }
                    self.issues[repo.id] = error.localizedDescription
                }
            }
            if self.api === api && self.issues.isEmpty { self.lastRefresh = Date() }
        }
    }
    func clearQuickInstall() {
        guard !quickBusy else { return }
        quickSession?.stop()
        quickSession = nil
        if let signed = quickSigned { try? FileManager.default.removeItem(at: signed.deletingLastPathComponent()) }
        quickSigned = nil; quickRunID = nil; quickRepoID = nil; quickAttempt = nil
        quickMessage = nil; quickError = nil
    }
    func quickInstall(_ repo: Repository, _ run: Run) async {
        guard !quickBusy, let api, run.status == "completed", run.conclusion == "success" else { return }
        if let previous = quickSession {
            let status = previous.deliverySnapshot()
            // Do not interrupt an in-flight delivery to install a different app.
            guard status.stopped || status.complete else {
                quickError = "An installation is still awaiting delivery. Use Stop on its run before starting another."
                return
            }
        }
        clearQuickInstall()
        quickRunID = run.id; quickRepoID = repo.id; quickAttempt = run.run_attempt ?? 1
        quickBusy = true; quickMessage = "Checking artifacts…"
        defer { quickBusy = false }
        do {
            let current = try await api.run(repo, run.id)
            guard current.status == "completed", current.conclusion == "success",
                  (current.run_attempt ?? 1) == (run.run_attempt ?? 1), self.api === api else {
                throw APIError.message("This run changed. Refresh and select the successful build again.")
            }
            let available = try await api.artifacts(repo, run.id).filter { !$0.expired }
            let named = available.filter { $0.name.lowercased().contains("ipa") }
            // Prefer an explicitly named IPA artifact. Never guess between multiple packages.
            let candidates = named.isEmpty ? available : named
            guard !candidates.isEmpty else { throw APIError.message("No downloadable artifacts are available for this run.") }
            guard candidates.count == 1, let artifact = candidates.first else {
                throw APIError.message("Multiple possible artifacts. Open the run to choose the IPA.")
            }
            _ = try SigningVault.identity()
            guard self.api === api else { throw APIError.message("GitHub account changed.") }
            quickMessage = "Downloading \(artifact.name)…"
            let archive = try await api.download(repo, artifact)
            quickMessage = "Extracting and verifying…"
            let files = try await Task.detached(priority: .userInitiated) {
                try ArtifactFiles.unpack(archive, artifact: artifact)
            }.value
            // ArtifactFiles creates a unique Exports directory for every download.
            let temporaryRoot = FileManager.default.temporaryDirectory.appendingPathComponent("Exports", isDirectory: true).standardizedFileURL
            let extractionRoot = files.first.flatMap { file -> URL? in
                let prefix = temporaryRoot.path + "/"
                let path = file.url.standardizedFileURL.path
                guard path.hasPrefix(prefix), let name = path.dropFirst(prefix.count).split(separator: "/").first,
                      UUID(uuidString: String(name)) != nil else { return nil }
                return temporaryRoot.appendingPathComponent(String(name), isDirectory: true)
            }
            defer { if let extractionRoot { try? FileManager.default.removeItem(at: extractionRoot) } }
            let packages = files.filter { $0.url.pathExtension.lowercased() == "ipa" }
            guard packages.count == 1, let package = packages.first else {
                throw APIError.message(packages.isEmpty ? "This artifact contains no IPA. Open the run to download its files." : "This artifact contains multiple IPAs. Open the run to choose one.")
            }
            guard self.api === api else { throw APIError.message("GitHub account changed.") }
            quickMessage = "Signing \(package.url.lastPathComponent)…"
            let signed = try await Task.detached(priority: .userInitiated) {
                try LocalSigning.sign(package.url)
            }.value
            quickSigned = signed
            guard self.api === api else { throw APIError.message("GitHub account changed.") }
            quickMessage = "Preparing installation…"
            let service = try await LocalInstaller.start(ipa: signed, online: LocalInstaller.onlineEnabled)
            quickSession = service
            guard self.api === api else { service.stop(); throw APIError.message("GitHub account changed.") }
            service.markHandoff(method: "dashboard download")
            let opened = await UIApplication.shared.open(service.installURL)
            guard opened else { service.stop(); throw APIError.message("iOS declined the installation request. Open the run for manual installation.") }
            quickMessage = "Installation requested. Confirm in iOS."
        } catch {
            quickSession?.stop()
            quickError = error.localizedDescription
            quickMessage = nil
        }
    }
    func accept(_ run: Run, for repo: Repository) {
        guard var runs = latest[repo.id], let index = runs.firstIndex(where: { $0.id == run.id }) else { return }
        // A run detail request can finish after the dashboard has already seen a newer attempt.
        guard (run.run_attempt ?? 1) >= (runs[index].run_attempt ?? 1), run.updated_at >= runs[index].updated_at else { return }
        runs[index] = run; latest[repo.id] = runs
    }
}
struct StateIcon: View {
    let state: String
    var body: some View {
        Group {
            if state == "in_progress" {
                TimelineView(.animation(minimumInterval: 1.0/20.0)) { timeline in
                    Image(systemName: icon)
                        .rotationEffect(.degrees(timeline.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy: 1.4) / 1.4 * 360))
                }.frame(width: 16, height: 16)
            } else { Image(systemName: icon) }
        }.font(.system(size: 16, weight: .medium))
            .foregroundStyle(color).accessibilityLabel(state.replacingOccurrences(of: "_", with: " "))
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
        HStack(alignment: .top, spacing: 12) {
            StateIcon(state: run.state).frame(width: 22).padding(.top, 3)
            VStack(alignment: .leading, spacing: 7) {
                Text(run.display_title ?? run.title).font(.subheadline.weight(.semibold))
                    .foregroundStyle(GH.text).lineLimit(3)
                Text("\(run.title) #\(run.run_number)").font(.caption).foregroundStyle(GH.muted).lineLimit(2)
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 9) { branch; state; Spacer(minLength: 2); age }
                    VStack(alignment: .leading, spacing: 5) { branch; HStack { state; Spacer(); age } }
                }
            }
            GHChevron().padding(.top, 5)
        }.padding(.horizontal, 14).padding(.vertical, 14)
            .accessibilityElement(children: .combine)
    }
    @ViewBuilder private var branch: some View {
        if let branch = run.head_branch {
            Label(branch, systemImage: "arrow.triangle.branch")
                .font(.caption.monospaced()).lineLimit(1)
                .foregroundStyle(GH.blue).padding(.horizontal, 7).padding(.vertical, 4)
                .background(GH.blue.opacity(0.09), in: RoundedRectangle(cornerRadius: 5))
        }
    }
    private var state: some View {
        Text(run.state.replacingOccurrences(of: "_", with: " ").capitalized)
            .font(.caption.weight(.medium)).foregroundStyle(StateIcon(state: run.state).color).lineLimit(1)
    }
    private var age: some View {
        Group {
            if run.active, let start = run.run_started_at, run.status == "in_progress" { Text(start, style: .timer).monospacedDigit() }
            else { Text(run.created_at, style: .relative) }
        }.font(.caption2).foregroundStyle(GH.muted).lineLimit(1)
    }
}

enum DashboardRoute: Hashable {
    case history(Repository)
    case run(Repository, Run)
    case runners(Repository)
}

private struct IncomingRunLink: Hashable {
    let id = UUID()
    let target: RunDeepLink
}

private struct RunLinkLoadKey: Hashable {
    let request: IncomingRunLink?
    let account: ObjectIdentifier?
}

struct DashboardView: View {
    @Environment(DashboardStore.self) var store
    @Environment(\.scenePhase) var phase
    @State private var settings = false
    @State private var query = ""
    @AppStorage("dashboardControlStyle") private var design: DashboardStyle = .tactile
    @State private var controlFilter: ControlFilter = .all
    @StateObject private var surfaceMotion = SurfaceMotion()
    @AppStorage("controlSurfaceReflections") private var reflections = true
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    private var motionEnabled: Bool {
        design == .tactile && reflections && !reduceMotion && !reduceTransparency &&
        phase == .active && path.isEmpty && !settings && !showDesignLab
    }
    @State private var deliveredSession: ObjectIdentifier?
    @State private var showDesignLab = false
    @State private var path: [DashboardRoute] = []
    @State private var incomingLink: IncomingRunLink?
    @State private var linkError: String?
    @State private var openingLink = false

    private var linkLoadKey: RunLinkLoadKey {
        RunLinkLoadKey(request: incomingLink, account: store.api.map { ObjectIdentifier($0) })
    }

    var activeCount: Int { store.visible.flatMap { store.latest[$0.id] ?? [] }.filter(\.active).count }
    var failedCount: Int { store.visible.filter { repo in
        let runs = store.latest[repo.id] ?? []
        return !runs.contains(where: \.active) && runs.first?.conclusion == "failure"
    }.count }
    var filtered: [Repository] {
        store.visible.filter { repo in
            (query.isEmpty || repo.full_name.localizedCaseInsensitiveContains(query)) &&
            (design != .tactile || controlFilter.matches(store.latest[repo.id] ?? []))
        }
    }
    private var runObservations: [ControlRunObservation] {
        store.visible.flatMap { store.latest[$0.id] ?? [] }.map(ControlRunObservation.init)
            .sorted { $0.key < $1.key }
    }
    private var quickFeedbackKey: String {
        let id = store.quickSession.map { String(describing: ObjectIdentifier($0)) } ?? "none"
        return "\(phase == .active):\(design.rawValue):\(id)"
    }
    private var readyCount: Int {
        store.visible.filter { ControlFilter.ready.matches(store.latest[$0.id] ?? []) }.count
    }
    var body: some View {
        NavigationStack(path: $path) {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: design == .tactile ? 13 : 20) {
                    if design == .classic {
                        GHPageTitle(title: "Actions", subtitle: "Your repositories, builds and releases.")
                    } else if design != .tactile { LabPageHeading(style: design) }
                    if openingLink { GHLoading(title: "Opening workflow run…").ghPanel() }
                    if let linkError {
                        VStack(alignment: .leading, spacing: 10) {
                            GHNotice(message: linkError)
                            HStack {
                                if let incomingLink, store.api != nil {
                                    Button("Retry link") { self.incomingLink = IncomingRunLink(target: incomingLink.target) }
                                }
                                if store.api == nil && incomingLink != nil {
                                    Button("Connect GitHub") { settings = true }
                                }
                                Spacer()
                                Button("Dismiss") { incomingLink = nil; self.linkError = nil; openingLink = false }
                            }.font(.subheadline)
                        }
                    }
                    if let error = store.error { GHNotice(message: error) }
                    if store.api == nil {
                        VStack(spacing: 10) {
                            GHEmpty(icon: "link", title: "Connect GitHub", message: "Monitor your repositories using a secure access token.")
                            Button("Connect GitHub") { settings = true }.buttonStyle(GHActionStyle(prominent: true)).padding([.horizontal, .bottom], 16)
                        }.ghPanel()
                    } else if store.visible.isEmpty {
                        VStack(spacing: 10) {
                            GHEmpty(icon: "pin", title: "Build your dashboard", message: "Choose the repositories you want to keep an eye on.")
                            Button("Choose repositories") { settings = true }.buttonStyle(GHActionStyle(prominent: true)).padding([.horizontal, .bottom], 16)
                        }.ghPanel()
                    } else {
                        if design == .classic { overview }
                        else if design == .tactile {
                            ControlCommandDeck(active: activeCount, failed: failedCount, ready: readyCount,
                                               checked: store.lastRefresh, busy: store.refreshing,
                                               partial: !store.issues.isEmpty, filter: $controlFilter) {
                                Task { await store.discover(force: true); await store.refresh(force: true) }
                            }
                        } else {
                            LabOverview(style: design, active: activeCount, failed: failedCount,
                                        repos: store.visible.count, runs: store.visible.flatMap { store.latest[$0.id] ?? [] },
                                        checked: store.lastRefresh, busy: store.refreshing, partial: !store.issues.isEmpty) {
                                Task { await store.discover(force: true); await store.refresh(force: true) }
                            }
                        }
                        if let id = store.quickRunID, let repoID = store.quickRepoID,
                           !filtered.contains(where: { repo in
                               guard repo.id == repoID else { return false }
                               let runs = store.latest[repo.id] ?? []
                               let active = runs.filter(\.active)
                               let shown = active.isEmpty ? Array(runs.prefix(1)) : active
                               return shown.contains { $0.id == id && ($0.run_attempt ?? 1) == store.quickAttempt }
                           }) {
                            HStack {
                                Text(store.quickError ?? store.quickMessage ?? "Installation session").font(.caption).foregroundStyle(GH.muted)
                                Spacer()
                                Button("Stop / clear") { store.clearQuickInstall() }.font(.caption).disabled(store.quickBusy)
                            }.ghCard()
                        }
                        HStack {
                            GHHeader(title: "Repositories", detail: "\(store.visible.count) pinned")
                            Button { settings = true } label: { Image(systemName: "slider.horizontal.3").frame(width: 32, height: 32) }.accessibilityLabel("Manage repositories")
                        }
                        if store.visible.count > 3 || !query.isEmpty { GHSearch(query: $query, prompt: "Find a repository") }
                        if filtered.isEmpty { GHEmpty(icon: "magnifyingglass", title: "No matching repositories", message: "Try another filter or search.").ghPanel() }
                        ForEach(filtered) { repo in
                            if design == .classic { repositoryCard(repo) }
                            else if design == .tactile { controlRepository(repo) }
                            else { experimentalRepositoryCard(repo) }
                        }
                    }
                }.ghScreen()
            }.background { if design == .tactile { ControlBackdrop() } else { LabBackdrop(style: design) } }
                .safeAreaInset(edge: .top, spacing: 0) {
                    if design == .tactile {
                        SurfaceHeader(checked: store.lastRefresh, partial: !store.issues.isEmpty,
                                      busy: store.refreshing, connected: store.api != nil, motion: surfaceMotion,
                                      appearance: { showDesignLab = true }, settings: { settings = true })
                    }
                }
                .navigationTitle("NyerahWorks").navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .topBarLeading) {
                        Button { if design == .tactile { ControlHaptic.tap() }; showDesignLab = true } label: {
                            Label("Design Lab", systemImage: "paintpalette").labelStyle(.iconOnly)
                                .foregroundStyle(design.accent)
                        }.accessibilityLabel("Design Lab, \(design.name)")
                    }
                    ToolbarItem(placement: .topBarTrailing) {
                        Button { if design == .tactile { ControlHaptic.tap() }; settings = true } label: { Image(systemName: "gearshape").foregroundStyle(GH.text) }.accessibilityLabel("Settings")
                    }
                }
                .ghNavigation()
                .toolbar(design == .tactile ? .hidden : .visible, for: .navigationBar)
                .navigationDestination(for: DashboardRoute.self) { route in
                    Group {
                        switch route {
                        case .history(let repo): HistoryView(repo: repo)
                        case .run(let repo, let run): RunDetail(repo: repo, initial: run)
                        case .runners(let repo): RunnersView(repo: repo)
                        }
                    }.toolbar(.visible, for: .navigationBar)
                }
                .sheet(isPresented: $showDesignLab) { DesignLabPicker(selected: $design) }
                .sheet(isPresented: $settings, onDismiss: { Task { await store.refresh(force: true) } }) { SettingsView() }
                .refreshable { await store.discover(force: true); await store.refresh(force: true) }
                .task(id: phase == .active && store.api != nil) {
                    guard phase == .active, store.api != nil else { return }
                    await store.discover()
                    var nextDiscovery = Date().addingTimeInterval(30)
                    while !Task.isCancelled {
                        if Date() >= nextDiscovery {
                            await store.discover()
                            nextDiscovery = Date().addingTimeInterval(30)
                        }
                        await store.refresh()
                        let active = store.latest.values.joined().contains(where: \.active)
                        let delay = await store.api?.pollDelay(base: active ? 3 : 8, requests: store.visible.count + 2) ?? 8
                        do { try await Task.sleep(for: .seconds(delay)) } catch { break }
                    }
                }
        }
        // Attach at the stack root so warm and cold launches use the same route.
        .onOpenURL { url in receive(url) }
        .onChange(of: motionEnabled, initial: true) { _, enabled in surfaceMotion.setEnabled(enabled) }
        .onAppear { surfaceMotion.setEnabled(motionEnabled) }
        .onDisappear { surfaceMotion.setEnabled(false) }
        .task(id: linkLoadKey) { await openIncomingLink() }
        .onChange(of: runObservations) { old, new in
            guard design == .tactile, phase == .active else { return }
            let prior = Set(old.filter(\.active).map(\.key))
            let finished = new.filter { prior.contains($0.key) && !$0.active }
            if finished.contains(where: { $0.conclusion == "failure" || $0.conclusion == "timed_out" }) {
                ControlHaptic.outcome(false)
            } else if finished.contains(where: { $0.conclusion == "success" }) {
                ControlHaptic.outcome(true)
            }
        }
        .onChange(of: store.quickMessage) { _, message in
            guard design == .tactile, phase == .active, let message else { return }
            if message.hasPrefix("Signing") || message.hasPrefix("Preparing installation") {
                ControlHaptic.tap(.rigid)
            }
        }
        .onChange(of: store.quickError) { _, error in
            if design == .tactile, phase == .active, error != nil { ControlHaptic.outcome(false) }
        }
        .task(id: quickFeedbackKey) {
            guard design == .tactile, phase == .active, let service = store.quickSession else { return }
            let identity = ObjectIdentifier(service)
            while !Task.isCancelled {
                let snapshot = service.deliverySnapshot()
                if snapshot.complete {
                    if deliveredSession != identity {
                        deliveredSession = identity
                        ControlHaptic.outcome(true) // Package delivery, not installation confirmation.
                    }
                    break
                }
                if snapshot.stopped { break }
                do { try await Task.sleep(for: .milliseconds(400)) } catch { break }
            }
        }
        .alert("Unable to open run", isPresented: Binding(
            get: { linkError != nil && !path.isEmpty },
            set: { if !$0 { linkError = nil; incomingLink = nil } }
        )) {
            Button("OK", role: .cancel) { linkError = nil; incomingLink = nil }
        } message: { Text(linkError ?? "") }
    }

    private func receive(_ url: URL) {
        guard url.scheme?.lowercased() == "nyerahworks" else { return }
        guard let target = RunDeepLink(url: url) else {
            incomingLink = nil; openingLink = false
            linkError = "Invalid NyerahWorks run link."
            return
        }
        linkError = nil
        incomingLink = IncomingRunLink(target: target)
    }

    @MainActor private func openIncomingLink() async {
        guard let request = incomingLink else { openingLink = false; return }
        guard let api = store.api else {
            openingLink = false
            linkError = "Connect GitHub to open this workflow run. The link will be retried after connecting."
            return
        }
        openingLink = true; linkError = nil
        defer {
            if incomingLink == request { openingLink = false }
        }
        do {
            let repo = try await api.repository(fullName: request.target.fullName)
            let run = try await api.run(repo, request.target.runID)
            try Task.checkCancellation()
            guard incomingLink == request, store.api === api else { return }
            guard repo.full_name.caseInsensitiveCompare(request.target.fullName) == .orderedSame,
                  run.id == request.target.runID else {
                throw APIError.message("GitHub returned a different repository or run.")
            }
            settings = false
            showDesignLab = false
            if design == .tactile { ControlHaptic.tap(.medium) }
            // Replace the navigation path; Back returns to the dashboard.
            path = [.run(repo, run)]
            openingLink = false; incomingLink = nil
        } catch {
            guard !Task.isCancelled, incomingLink == request, store.api === api else { return }
            linkError = error.localizedDescription
        }
    }
    private var overview: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                HStack(spacing: 6) {
                    Circle().fill(store.issues.isEmpty ? GH.green : GH.yellow).frame(width: 7, height: 7)
                    Text(store.refreshing ? "Refreshing" : store.issues.isEmpty ? "Auto-refresh" : "Partial refresh")
                        .font(.caption.weight(.medium)).foregroundStyle(GH.text)
                }
                Spacer()
                GHFreshness(date: store.lastRefresh, busy: store.refreshing)
                Button { Task { await store.discover(force: true); await store.refresh(force: true) } } label: { Image(systemName: "arrow.clockwise").frame(width: 32, height: 32) }.accessibilityLabel("Refresh dashboard")
            }.padding(14)
            GHRule()
            HStack(spacing: 0) {
                GHMetric(value: activeCount, title: "Active runs", icon: "circle.dotted", color: GH.yellow)
                Rectangle().fill(GH.border).frame(width: 1, height: 48)
                GHMetric(value: failedCount, title: "Failed repos", icon: "xmark.circle", color: GH.red)
            }
        }.ghPanel()
    }
    private func quickDownloadRow(_ repo: Repository, _ run: Run) -> some View {
        let selected = store.quickRunID == run.id && store.quickRepoID == repo.id && store.quickAttempt == (run.run_attempt ?? 1)
        return VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 10) {
                Button { Task { await store.quickInstall(repo, run) } } label: {
                    HStack(spacing: 7) {
                        if selected && store.quickBusy { ProgressView().controlSize(.small).tint(GH.text) }
                        else { Image(systemName: "arrow.down.circle") }
                        Text(selected && store.quickBusy ? "Preparing…" : "Download")
                    }
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(GH.text)
                    .frame(maxWidth: .infinity, minHeight: 40)
                    .background(GH.green.opacity(0.13), in: RoundedRectangle(cornerRadius: 7))
                    .overlay { RoundedRectangle(cornerRadius: 7).strokeBorder(GH.green.opacity(0.45), lineWidth: 1).allowsHitTesting(false) }
                }.buttonStyle(.plain).disabled(store.quickBusy)
                    .accessibilityLabel("Download and install \(repo.name) run \(run.run_number)")
                if selected && !store.quickBusy && store.quickSession != nil {
                    Button { store.clearQuickInstall() } label: {
                        Image(systemName: "stop.circle").font(.title3).foregroundStyle(GH.muted).frame(width: 44, height: 44)
                    }.buttonStyle(.plain).accessibilityLabel("Stop installation server")
                }
            }
            if selected {
                if let error = store.quickError {
                    Text(error).font(.caption).foregroundStyle(GH.red).fixedSize(horizontal: false, vertical: true)
                    NavigationLink(value: DashboardRoute.run(repo, run)) {
                        Label("Open artifacts", systemImage: "archivebox").font(.caption.weight(.medium)).foregroundStyle(GH.blue)
                    }.buttonStyle(.plain)
                } else if let service = store.quickSession {
                    TimelineView(.periodic(from: .now, by: 1)) { _ in
                        let delivery = service.deliverySnapshot()
                        VStack(alignment: .leading, spacing: 5) {
                            if delivery.complete {
                                Label("Package sent. Check Home Screen.", systemImage: "checkmark.circle").foregroundStyle(GH.green)
                            } else if delivery.stopped {
                                Text("Installer stopped. Tap Download to retry.").foregroundStyle(GH.muted)
                            } else if delivery.sent > 0 {
                                ProgressView(value: Double(min(delivery.sent, delivery.total)), total: Double(max(1, delivery.total))).tint(GH.green)
                                Text("Sending \(ByteCountFormatter.string(fromByteCount: Int64(clamping: delivery.sent), countStyle: .file))").foregroundStyle(GH.muted)
                            } else {
                                Text(store.quickMessage ?? "Waiting for iOS…").foregroundStyle(GH.muted)
                            }
                        }.font(.caption)
                    }
                } else if let message = store.quickMessage {
                    Text(message).font(.caption).foregroundStyle(GH.muted).lineLimit(2)
                }
            }
        }.padding(.horizontal, 14).padding(.bottom, 12)
    }
    private func controlRepository(_ repo: Repository) -> some View {
        let runs = store.latest[repo.id] ?? []
        let active = runs.filter(\.active)
        let shown = active.isEmpty ? Array(runs.prefix(1)) : active
        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 10) {
                VStack(alignment: .leading, spacing: 5) {
                    HStack(spacing: 6) {
                        Image(systemName: repo.private ? "lock.fill" : "square.stack")
                            .font(.caption.weight(.medium)).foregroundStyle(ControlMaterial.steel)
                        Text(repo.name).font(.headline.weight(.semibold))
                            .foregroundStyle(ControlMaterial.ink).lineLimit(2)
                    }
                    Text(repo.full_name).font(.caption2.monospaced())
                        .foregroundStyle(ControlMaterial.secondary).lineLimit(1)
                }
                Spacer(minLength: 4)
                NavigationLink(value: DashboardRoute.history(repo)) {
                    Image(systemName: "clock.arrow.circlepath")
                        .foregroundStyle(ControlMaterial.steel).frame(width: 44, height: 44)
                }.buttonStyle(ControlPressStyle()).accessibilityLabel("History of \(repo.name)")
            }
            ControlHistoryRail(runs: runs) { run in path.append(.run(repo, run)) }
            ForEach(shown) { run in
                NavigationLink(value: DashboardRoute.run(repo, run)) {
                    ControlRunLane(run: run)
                }.buttonStyle(ControlPressStyle(raised: false, weight: .medium))
                if !run.active && run.conclusion == "success" {
                    controlDownload(repo, run)
                }
            }
            if let issue = store.issues[repo.id] {
                Label(issue, systemImage: "exclamationmark.circle")
                    .font(.footnote).foregroundStyle(GH.red)
            } else if shown.isEmpty {
                Text(store.latest[repo.id] == nil ? "Checking runs…" : "No recent runs")
                    .font(.caption).foregroundStyle(ControlMaterial.secondary).padding(.vertical, 8)
            }
        }.padding(active.isEmpty ? 11 : 15)
            .frame(maxWidth: .infinity, alignment: .leading)
            .controlPlate(radius: 12, elevated: !active.isEmpty)
            .overlay {
                if !active.isEmpty { SurfaceReflection(motion: surfaceMotion, radius: 12, strength: 0.6) }
            }
    }

    private func controlDownload(_ repo: Repository, _ run: Run) -> some View {
        let selected = store.quickRunID == run.id && store.quickRepoID == repo.id && store.quickAttempt == (run.run_attempt ?? 1)
        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Button { Task { await store.quickInstall(repo, run) } } label: {
                    HStack(spacing: 10) {
                        if selected && store.quickBusy {
                            ProgressView().controlSize(.small).tint(ControlMaterial.ink)
                        } else {
                            Image(systemName: "arrow.down.to.line").foregroundStyle(GH.green)
                        }
                        Text(selected && store.quickBusy ? "Preparing…" : "Download & install")
                            .font(.subheadline.weight(.semibold))
                        Spacer(minLength: 4)
                        Image(systemName: "chevron.right").font(.caption.weight(.semibold))
                            .foregroundStyle(ControlMaterial.secondary)
                    }.foregroundStyle(ControlMaterial.ink)
                        .padding(.horizontal, 14).frame(minHeight: 50)
                        .overlay { SurfaceReflection(motion: surfaceMotion, radius: 9, strength: 0.85) }
                }.buttonStyle(ControlPressStyle(weight: .medium)).disabled(store.quickBusy)
                    .accessibilityLabel("Download and install \(repo.name) run \(run.run_number)")
                if selected && !store.quickBusy && store.quickSession != nil {
                    Button { store.clearQuickInstall() } label: {
                        Image(systemName: "stop.fill").foregroundStyle(ControlMaterial.secondary)
                            .frame(width: 46, height: 46)
                    }.buttonStyle(ControlPressStyle()).accessibilityLabel("Stop installer")
                }
            }
            if selected {
                if let error = store.quickError {
                    Text(error).font(.caption).foregroundStyle(GH.red)
                    NavigationLink(value: DashboardRoute.run(repo, run)) {
                        Label("Open artifacts", systemImage: "archivebox").font(.caption.weight(.medium))
                            .foregroundStyle(ControlMaterial.blue)
                    }
                } else if let service = store.quickSession {
                    TimelineView(.periodic(from: .now, by: 0.5)) { _ in
                        let delivery = service.deliverySnapshot()
                        VStack(alignment: .leading, spacing: 6) {
                            if delivery.complete {
                                Label("Package delivered · Check Home Screen", systemImage: "checkmark.circle")
                                    .foregroundStyle(GH.green)
                            } else if delivery.stopped {
                                Text("Installer stopped. Download to retry.").foregroundStyle(ControlMaterial.secondary)
                            } else if delivery.sent > 0 {
                                ProgressView(value: Double(min(delivery.sent, delivery.total)), total: Double(max(1, delivery.total)))
                                    .tint(GH.green)
                                Text("Sending \(ByteCountFormatter.string(fromByteCount: Int64(clamping: delivery.sent), countStyle: .file))")
                                    .foregroundStyle(ControlMaterial.secondary).monospacedDigit()
                            } else {
                                Text(store.quickMessage ?? "Waiting for iOS…").foregroundStyle(ControlMaterial.secondary)
                            }
                        }.font(.caption).padding(10).frame(maxWidth: .infinity, alignment: .leading).controlWell()
                    }
                } else if let message = store.quickMessage {
                    Text(message).font(.caption).foregroundStyle(ControlMaterial.secondary)
                        .padding(10).frame(maxWidth: .infinity, alignment: .leading).controlWell()
                }
            }
        }
    }
    private func experimentalRepositoryCard(_ repo: Repository) -> some View {
        let runs = store.latest[repo.id] ?? []
        let active = runs.filter(\.active)
        let shown = active.isEmpty ? Array(runs.prefix(1)) : active
        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                Image(systemName: repo.private ? "lock" : design == .terminal ? "terminal" : "shippingbox")
                    .font(.headline).foregroundStyle(design.accent)
                VStack(alignment: .leading, spacing: 4) {
                    Text(repo.name).font(.system(.headline, design: design.mono ? .monospaced : .default))
                        .foregroundStyle(GH.text).lineLimit(2)
                    Text(repo.private ? "Private repository" : "Public repository")
                        .font(.caption2).foregroundStyle(GH.muted)
                }
                Spacer(minLength: 4)
                NavigationLink(value: DashboardRoute.history(repo)) {
                    Image(systemName: "clock.arrow.circlepath").foregroundStyle(design.accent).frame(width: 40, height: 40)
                }.buttonStyle(.plain).accessibilityLabel("View all runs for \(repo.name)")
            }.padding(12)
            if design != .graphite {
                LabHistoryStrip(runs: runs, style: design).padding(.horizontal, 12).padding(.bottom, 10)
            }
            Rectangle().fill(design.edge).frame(height: 1)
            ForEach(shown) { run in
                NavigationLink(value: DashboardRoute.run(repo, run)) {
                    LabRunRow(style: design, run: run)
                }.buttonStyle(GHRowStyle())
                if run.status == "completed" && run.conclusion == "success" { quickDownloadRow(repo, run) }
                if run.id != shown.last?.id { Rectangle().fill(design.edge).frame(height: 1) }
            }
            if let issue = store.issues[repo.id] {
                Label(issue, systemImage: "exclamationmark.circle").foregroundStyle(GH.red).font(.footnote).padding(12)
            } else if shown.isEmpty {
                if store.latest[repo.id] == nil { GHLoading(title: "Checking runs…") }
                else { Text("No recent runs").font(.caption).foregroundStyle(GH.muted).padding(12) }
            }
        }.labPanel(design)
    }
    private func repositoryCard(_ repo: Repository) -> some View {
        let runs = store.latest[repo.id] ?? []
        let active = runs.filter(\.active)
        let shown = active.isEmpty ? Array(runs.prefix(1)) : active
        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                GHIconTile(icon: repo.private ? "lock" : "book.closed")
                VStack(alignment: .leading, spacing: 3) {
                    Text(repo.name).font(.headline).foregroundStyle(GH.text).lineLimit(1)
                    Text(active.isEmpty ? "Latest run" : "\(active.count) active").font(.caption).foregroundStyle(GH.muted)
                }
                Spacer(minLength: 4)
                Text(repo.private ? "Private" : "Public").ghPill()
            }.padding(14)
            GHRule()
            ForEach(shown) { run in
                NavigationLink(value: DashboardRoute.run(repo, run)) { RunRow(run: run) }.buttonStyle(GHRowStyle())
                if run.status == "completed" && run.conclusion == "success" { quickDownloadRow(repo, run) }
                GHRule()
            }
            if let issue = store.issues[repo.id] {
                Label(issue, systemImage: "exclamationmark.circle").foregroundStyle(GH.red).font(.footnote).padding(14)
                GHRule()
            } else if shown.isEmpty {
                if store.latest[repo.id] == nil { GHLoading(title: "Checking runs…") }
                else { Text("No recent runs").font(.subheadline).foregroundStyle(GH.muted).padding(14) }
                GHRule()
            }
            NavigationLink(value: DashboardRoute.history(repo)) {
                HStack {
                    Label("View all runs", systemImage: "clock.arrow.circlepath").font(.subheadline.weight(.medium))
                    Spacer()
                    GHChevron()
                }.foregroundStyle(GH.blue).padding(.horizontal, 14).frame(minHeight: 48)
            }.buttonStyle(GHRowStyle())
        }.ghPanel()
    }
}
struct SettingsView: View {
    @Environment(DashboardStore.self) var store
    @Environment(\.dismiss) var dismiss
    @State private var token = ""
    @State private var busy = false
    @State private var error: String?
    @State private var search = ""
    var filtered: [Repository] { store.repositories.filter { search.isEmpty || $0.full_name.localizedCaseInsensitiveContains(search) }
        .sorted { a,b in
            let x = store.pinned.contains(a.id), y = store.pinned.contains(b.id)
            return x == y ? a.full_name.localizedStandardCompare(b.full_name) == .orderedAscending : x
        }
    }
    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    GHPageTitle(title: "Settings", subtitle: "Manage your connection and dashboard.")
                    GHHeader(title: "GitHub account")
                    account
                    if let error { GHNotice(message: error) }
                    GHHeader(title: "IPA signing")
                    NavigationLink { SigningSettings() } label: {
                        HStack(spacing: 12) {
                            GHIconTile(icon: "checkmark.shield", color: GH.green)
                            VStack(alignment: .leading, spacing: 4) {
                                Text("Signing & installation").font(.subheadline.weight(.semibold)).foregroundStyle(GH.text)
                                Text("Certificates, profiles and local installer").font(.caption).foregroundStyle(GH.muted)
                            }
                            Spacer(); GHChevron()
                        }.padding(14)
                    }.buttonStyle(GHRowStyle()).ghPanel()
                    GHHeader(title: "Pinned repositories", detail: "\(store.pinned.count) selected")
                    GHSearch(query: $search, prompt: "Find repositories")
                    if filtered.isEmpty { GHEmpty(icon: "book.closed", title: "No repositories", message: store.api == nil ? "Connect your GitHub account first." : "No matching accessible repositories.").ghPanel() }
                    else {
                        LazyVStack(spacing: 0) {
                            ForEach(filtered) { repo in
                                Button { store.toggle(repo); Task { await store.refresh(force: true) } } label: { repoRow(repo) }.buttonStyle(GHRowStyle())
                                if repo.id != filtered.last?.id { GHRule().padding(.leading, 58) }
                            }
                        }.ghPanel()
                    }
                    Text("NyerahWorks Dashboard · v\(Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.3")")
                        .font(.caption).foregroundStyle(GH.muted).frame(maxWidth: .infinity)
                }.ghScreen()
            }.background(GH.canvas).navigationTitle("Preferences").navigationBarTitleDisplayMode(.inline)
                .ghNavigation().toolbar { Button("Done") { dismiss() }.fontWeight(.semibold) }
                .refreshable { await store.discover(force: true); await store.refresh(force: true) }
                .task { while !Task.isCancelled { await store.discover(); do { try await Task.sleep(for: .seconds(15)) } catch { break } } }
        }
    }
    private var account: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 11) {
                GHIconTile(icon: "person.crop.circle", color: GH.blue, size: 42)
                VStack(alignment: .leading, spacing: 4) {
                    Text(store.api == nil ? "Not connected" : "Connected to GitHub").font(.subheadline.weight(.semibold)).foregroundStyle(GH.text)
                    Text(store.api == nil ? "Personal access token" : "\(store.repositories.count) accessible repositories").font(.caption).foregroundStyle(GH.muted)
                }
                Spacer()
                if store.api != nil { Image(systemName: "checkmark.circle.fill").foregroundStyle(GH.green) }
            }
            GHRule()
            Text("Access token").font(.subheadline.weight(.medium))
            SecureField("Enter personal access token", text: $token).textInputAutocapitalization(.never).autocorrectionDisabled().ghField()
            Button { Task { await connect() } } label: {
                if busy { ProgressView().tint(.white) } else { Text(store.api == nil ? "Connect account" : "Replace token") }
            }.buttonStyle(GHActionStyle(prominent: true)).disabled(busy || token.isEmpty)
            Link(destination: URL(string: "https://github.com/settings/personal-access-tokens/new")!) {
                Label("Create fine-grained token", systemImage: "arrow.up.right.square").font(.subheadline)
            }
            Text("Actions: read/write · Metadata: read · Administration: optional for runners. Your token is stored in Keychain.").font(.footnote).foregroundStyle(GH.muted)
            if store.api != nil {
                GHRule()
                Button(role: .destructive) { do { try store.disconnect() } catch { self.error = error.localizedDescription } } label: { Label("Disconnect account", systemImage: "rectangle.portrait.and.arrow.right") }.buttonStyle(GHActionStyle(destructive: true))
            }
        }.ghCard()
    }
    private func repoRow(_ repo: Repository) -> some View {
        HStack(spacing: 12) {
            GHIconTile(icon: repo.private ? "lock" : "book.closed")
            VStack(alignment: .leading, spacing: 3) {
                Text(repo.name).font(.subheadline.weight(.semibold)).foregroundStyle(GH.text)
                Text(repo.full_name).font(.caption).foregroundStyle(GH.muted).lineLimit(1)
            }
            Spacer()
            Image(systemName: store.pinned.contains(repo.id) ? "checkmark.circle.fill" : "circle")
                .font(.title3).foregroundStyle(store.pinned.contains(repo.id) ? GH.blue : GH.muted)
        }.padding(12).accessibilityAddTraits(store.pinned.contains(repo.id) ? .isSelected : [])
    }
    private func connect() async {
        busy = true; defer { busy = false }
        do { try await store.connect(token); token = ""; error = nil; await store.refresh() }
        catch { self.error = error.localizedDescription }
    }
}
struct HistoryView: View {
    @Environment(DashboardStore.self) var store
    @Environment(\.scenePhase) var phase
    @State private var gate = RefreshGate()
    @State private var lastRefresh: Date?
    let repo: Repository
    @State private var runs: [Run] = []
    @State private var page = 1
    @State private var end = false
    @State private var busy = false
    @State private var error: String?
    @State private var dispatch = false
    @State private var query = ""
    @State private var filter = "All"
    var filtered: [Run] { runs.filter { run in
        let matches = query.isEmpty || run.title.localizedCaseInsensitiveContains(query) || (run.display_title ?? "").localizedCaseInsensitiveContains(query) || (run.head_branch ?? "").localizedCaseInsensitiveContains(query)
        return matches && (filter == "All" || (filter == "Active" && run.active) || (filter == "Passed" && run.conclusion == "success") || (filter == "Failed" && run.conclusion == "failure"))
    } }
    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 16) {
                GHPageTitle(title: "Workflow runs", subtitle: repo.full_name)
                Button { dispatch = true } label: { Label("Run workflow", systemImage: "play.fill") }.buttonStyle(GHActionStyle(prominent: true))
                GHSearch(query: $query, prompt: "Search loaded runs")
                Picker("Filter runs", selection: $filter) { ForEach(["All","Active","Passed","Failed"], id: \.self) { Text($0).tag($0) } }.pickerStyle(.segmented)
                GHHeader(title: "Recent activity", detail: "\(filtered.count) loaded")
                GHFreshness(date: lastRefresh, busy: busy)
                if let error { GHNotice(message: error) }
                if filtered.isEmpty {
                    if busy { GHLoading(title: "Loading workflow runs…").ghPanel() }
                    else { GHEmpty(icon: "clock.arrow.circlepath", title: "No matching runs", message: "Change the filter or load more runs.").ghPanel() }
                } else {
                    LazyVStack(spacing: 0) {
                        ForEach(filtered) { run in
                            NavigationLink(value: DashboardRoute.run(repo, run)) { RunRow(run: run) }.buttonStyle(GHRowStyle())
                            if run.id != filtered.last?.id { GHRule().padding(.leading, 48) }
                        }
                    }.ghPanel()
                }
                if !end {
                    Button { Task { await load() } } label: { if busy { ProgressView() } else { Label("Load more runs", systemImage: "arrow.down") } }.buttonStyle(GHActionStyle()).disabled(busy)
                }
                NavigationLink(value: DashboardRoute.runners(repo)) {
                    HStack { GHIconTile(icon: "desktopcomputer"); Text("Self-hosted runners").font(.subheadline.weight(.medium)).foregroundStyle(GH.text); Spacer(); GHChevron() }.padding(12)
                }.buttonStyle(GHRowStyle()).ghPanel()
            }.ghScreen()
        }.background(GH.canvas).ghNavigation().navigationTitle(repo.name).navigationBarTitleDisplayMode(.inline)
            .sheet(isPresented: $dispatch, onDismiss: { Task { await refresh(force: true) } }) { DispatchView(repo: repo) }
            .toolbar { Button { Task { await refresh(force: true) } } label: { Image(systemName: "arrow.clockwise") }.accessibilityLabel("Refresh runs") }
            .task(id: phase) {
                guard phase == .active else { return }
                while !Task.isCancelled {
                    await refresh()
                    let delay = await store.api?.pollDelay(base: 4, requests: max(1, page - 1) + 2) ?? 8
                    do { try await Task.sleep(for: .seconds(delay)) } catch { break }
                }
            }
            .refreshable { await refresh(force: true) }
    }
    func refresh(force: Bool = false) async {
        await gate.run(force: force) {
            guard let api = store.api else { return }
            busy = true; defer { busy = false }
            do {
                var updated: [Run] = []
                var seen = Set<Int64>()
                var reachedEnd = false
                var loadedPages = 0
                // Replace the loaded window atomically, so new runs and reruns never leave stale duplicates.
                for index in 1...max(1, page - 1) {
                    let batch = try await api.runs(repo, page: index)
                    guard store.api === api else { return }
                    updated += batch.filter { seen.insert($0.id).inserted }
                    loadedPages = index
                    if batch.count < 30 { reachedEnd = true; break }
                }
                runs = updated; page = loadedPages + 1; end = reachedEnd; error = nil; lastRefresh = Date()
            } catch { if store.api === api { self.error = error.localizedDescription } }
        }
    }
    func load() async {
        await gate.run(force: true) {
            guard let api = store.api, !end else { return }
            busy = true; defer { busy = false }
            do {
                let batch = try await api.runs(repo, page: page)
                guard store.api === api else { return }
                let ids = Set(runs.map(\.id)); runs += batch.filter { !ids.contains($0.id) }
                end = batch.count < 30; page += 1; error = nil
            } catch { if store.api === api { self.error = error.localizedDescription } }
        }
    }
}
