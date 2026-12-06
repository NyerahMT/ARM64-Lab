import SwiftUI
import UIKit

struct RunDetail: View {
    @Environment(\.appPalette) private var palette
    @Environment(DashboardStore.self) var store
    @Environment(\.scenePhase) var phase
    let repo: Repository
    @State var initial: Run
    @State private var jobs: [Job] = []
    @State private var artifacts: [Artifact] = []
    @State private var error: String?
    @State private var control: String?
    @State private var busy = false
    @State private var downloading: Int64?
    @State private var files: [ExportedFile] = []
    @State private var showFiles = false
    @State private var expanded: Set<Int64> = []
    @State private var loaded = false
    @State private var gate = RefreshGate()
    @State private var lastRefresh: Date?
    @State private var refreshing = false

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 20) {
                summary
                GHFreshness(date: lastRefresh, busy: refreshing)
                if let error { GHNotice(message: error) }
                GHHeader(title: "Jobs", detail: "\(jobs.filter { $0.status == "completed" }.count) of \(jobs.count) completed")
                if jobs.isEmpty {
                    if !loaded || initial.active { GHLoading(title: "Waiting for jobs…").ghPanel() }
                    else { GHEmpty(icon: "list.bullet.rectangle", title: "No jobs", message: "GitHub returned no jobs for this run.").ghPanel() }
                } else {
                    ForEach(jobs) { job in jobCard(job) }
                }
                GHHeader(title: "Artifacts", detail: "\(artifacts.count) available")
                if artifacts.isEmpty {
                    GHEmpty(icon: "archivebox", title: "No artifacts yet", message: initial.active ? "Build files will appear here when uploaded." : "No downloadable artifacts were returned for this run.").ghPanel()
                } else {
                    VStack(spacing: 0) {
                        ForEach(artifacts) { item in
                            artifactRow(item)
                            if item.id != artifacts.last?.id { GHRule().padding(.leading, 58) }
                        }
                    }.ghPanel()
                }
                GHHeader(title: "Run controls")
                controls
            }.ghScreen()
        }.background(palette.canvas).ghNavigation()
            .navigationTitle("Run #\(initial.run_number)").navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button { Task { await refresh(force: true) } } label: { Image(systemName: "arrow.clockwise") }.accessibilityLabel("Refresh run")
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        Button {
                            if let url = RunDeepLink.url(repository: repo.full_name, runID: initial.id) {
                                UIPasteboard.general.string = url.absoluteString
                            }
                        } label: { Label("Copy NyerahWorks link", systemImage: "link") }
                        Link(destination: initial.html_url) { Label("Open on GitHub", systemImage: "arrow.up.right.square") }
                    } label: { Image(systemName: "ellipsis.circle") }
                    .accessibilityLabel("Run links")
                }
            }
            .task(id: phase) {
                guard phase == .active else { return }
                while !Task.isCancelled {
                    await refresh()
                    let delay = await store.api?.pollDelay(base: initial.active ? 3 : 8, requests: 4) ?? 8
                    do { try await Task.sleep(for: .seconds(delay)) } catch { break }
                }
            }
            .refreshable { await refresh(force: true) }
            .confirmationDialog("Confirm workflow action", isPresented: Binding(get: { control != nil }, set: { if !$0 { control = nil } }), titleVisibility: .visible) {
                if let action = control {
                    Button(action == "cancel" ? "Cancel run" : action == "rerun" ? "Rerun workflow" : "Retry failed jobs", role: action == "cancel" ? .destructive : nil) { Task { await execute(action) } }
                }
                Button("Dismiss", role: .cancel) { control = nil }
            }
            .sheet(isPresented: $showFiles) { ExportSheet(files: files) }
    }
    private var summary: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label(repo.full_name, systemImage: repo.private ? "lock" : "book.closed")
                .font(.subheadline.weight(.medium)).foregroundStyle(palette.accent)
            Text(initial.display_title ?? initial.title)
                .font(.title2.weight(.semibold)).foregroundStyle(palette.text)
                .fixedSize(horizontal: false, vertical: true)
            Text("\(initial.title) #\(initial.run_number)").font(.subheadline).foregroundStyle(palette.muted)
            ViewThatFits(in: .horizontal) {
                HStack { GHStatus(state: initial.state); Spacer(); Text("Attempt \(initial.run_attempt ?? 1)").ghPill() }
                VStack(alignment: .leading, spacing: 6) { GHStatus(state: initial.state); Text("Attempt \(initial.run_attempt ?? 1)").ghPill() }
            }
            GHRule()
            summaryRow("arrow.triangle.branch", "Branch", initial.head_branch ?? "Unknown")
            summaryRow("calendar", "Started", (initial.run_started_at ?? initial.created_at).formatted(date: .abbreviated, time: .shortened))
            HStack(spacing: 10) {
                Label("Elapsed", systemImage: "clock").foregroundStyle(palette.muted)
                Spacer()
                if let start = initial.run_started_at {
                    if initial.active { Text(start, style: .timer).monospacedDigit().foregroundStyle(palette.text) }
                    else { Text(Duration.seconds(max(0, initial.updated_at.timeIntervalSince(start))).formatted(.time(pattern: .hourMinuteSecond))).monospacedDigit() }
                } else { Text("Not started").foregroundStyle(palette.muted) }
            }.font(.subheadline)
        }.ghCard()
    }
    private func summaryRow(_ icon: String, _ label: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Label(label, systemImage: icon).foregroundStyle(palette.muted)
            Spacer(minLength: 8)
            Text(value).foregroundStyle(palette.text).multilineTextAlignment(.trailing).fontWeight(.medium)
        }.font(.subheadline)
    }
    private func jobCard(_ job: Job) -> some View {
        let steps = job.steps ?? []
        let count = steps.filter { $0.status == "completed" }.count
        let open = expanded.contains(job.id)
        return VStack(alignment: .leading, spacing: 0) {
            Button {
                if open { expanded.remove(job.id) } else { expanded.insert(job.id) }
            } label: {
                VStack(alignment: .leading, spacing: 12) {
                    HStack(alignment: .center, spacing: 11) {
                        StateIcon(state: job.conclusion ?? job.status).frame(width: 22)
                        VStack(alignment: .leading, spacing: 5) {
                            Text(job.name).font(.subheadline.weight(.semibold)).foregroundStyle(palette.text)
                            if let runner = job.runner_name {
                                Label(runner, systemImage: "desktopcomputer").font(.caption).foregroundStyle(palette.muted)
                            }
                        }
                        Spacer(minLength: 4)
                        Image(systemName: open ? "chevron.up" : "chevron.down").font(.caption.weight(.semibold)).foregroundStyle(palette.muted)
                    }
                    if !steps.isEmpty {
                        ProgressView(value: Double(count), total: Double(steps.count))
                            .tint(StateIcon(state: job.conclusion ?? job.status).color)
                        HStack {
                            Text("\(count) / \(steps.count) steps").font(.caption.monospacedDigit()).foregroundStyle(palette.muted)
                            Spacer()
                            if let running = steps.first(where: { $0.status == "in_progress" }) { Text(running.name).font(.caption).foregroundStyle(GH.yellow).lineLimit(1) }
                        }
                    }
                }.padding(14)
            }.buttonStyle(GHRowStyle()).accessibilityLabel("\(job.name), \(open ? "collapse" : "expand")")
            if open {
                GHRule()
                ForEach(steps) { step in
                    HStack(alignment: .top, spacing: 11) {
                        StateIcon(state: step.conclusion ?? step.status).frame(width: 22)
                        Text(step.name).font(.subheadline).foregroundStyle(palette.text)
                        Spacer(minLength: 6)
                        if let a = step.started_at, let b = step.completed_at {
                            Text("\(Int(max(0,b.timeIntervalSince(a))))s").font(.caption.monospacedDigit()).foregroundStyle(palette.muted)
                        }
                    }.padding(.horizontal, 14).padding(.vertical, 11)
                    if step.number != steps.last?.number { GHRule().padding(.leading, 48) }
                }
                if job.status == "completed" {
                    GHRule()
                    NavigationLink { JobLogView(repo: repo, job: job) } label: {
                        HStack { Label("View job log", systemImage: "doc.text.magnifyingglass").font(.subheadline.weight(.medium)); Spacer(); GHChevron() }
                            .foregroundStyle(palette.accent).padding(14)
                    }.buttonStyle(GHRowStyle())
                }
            }
        }.ghPanel()
    }
    private func artifactRow(_ item: Artifact) -> some View {
        Button { Task { await download(item) } } label: {
            HStack(spacing: 12) {
                GHIconTile(icon: item.name.lowercased().contains("ipa") ? "iphone" : "archivebox", color: palette.accent, size: 40)
                VStack(alignment: .leading, spacing: 5) {
                    Text(item.name).font(.subheadline.weight(.semibold)).foregroundStyle(palette.text)
                    Text(item.expired ? "Expired" : ByteCountFormatter.string(fromByteCount: item.size_in_bytes, countStyle: .file)).font(.caption).foregroundStyle(palette.muted)
                }
                Spacer(minLength: 4)
                if downloading == item.id { ProgressView().tint(palette.accent) }
                else { Image(systemName: "arrow.down.circle").font(.title2).foregroundStyle(item.expired ? palette.muted : palette.accent) }
            }.padding(13).opacity(item.expired ? 0.55 : 1)
        }.buttonStyle(GHRowStyle()).disabled(item.expired || downloading != nil)
    }
    private var controls: some View {
        VStack(spacing: 10) {
            if initial.active {
                Button(role: .destructive) { control = "cancel" } label: { Label("Cancel run", systemImage: "stop.circle") }.buttonStyle(GHActionStyle(destructive: true))
            } else {
                Button { control = "rerun" } label: { Label("Rerun workflow", systemImage: "arrow.clockwise") }.buttonStyle(GHActionStyle())
                if initial.conclusion == "failure" {
                    Button { control = "rerun-failed-jobs" } label: { Label("Retry failed jobs", systemImage: "arrow.counterclockwise.circle") }.buttonStyle(GHActionStyle(prominent: true))
                }
            }
            Link(destination: initial.html_url) { Label("View on GitHub", systemImage: "arrow.up.right.square").font(.subheadline).padding(8) }
        }.disabled(busy)
    }
    func refresh(force: Bool = false) async {
        await gate.run(force: force) {
            guard let api = store.api else { return }
            refreshing = true; defer { refreshing = false }
            var problems: [String] = []
            let id = initial.id
            do {
                let run = try await api.run(repo, id)
                guard store.api === api else { return }
                if (run.run_attempt ?? 1) != (initial.run_attempt ?? 1) {
                    jobs = []; expanded = []; loaded = false
                }
                initial = run
                store.accept(run, for: repo)
            } catch { problems.append("Run: \(error.localizedDescription)") }
            guard store.api === api else { return }
            do {
                let updated = try await api.jobs(repo, id)
                guard store.api === api else { return }
                if !loaded {
                    expanded = Set(updated.filter { $0.status == "in_progress" || $0.conclusion == "failure" }.map(\.id))
                    loaded = true
                }
                jobs = updated
            } catch { problems.append("Jobs: \(error.localizedDescription)") }
            guard store.api === api else { return }
            do {
                let updated = try await api.artifacts(repo, id)
                guard store.api === api else { return }
                artifacts = updated
            } catch { problems.append("Artifacts: \(error.localizedDescription)") }
            guard store.api === api else { return }
            self.error = problems.isEmpty ? nil : problems.joined(separator: "\n")
            if problems.isEmpty { lastRefresh = Date() }
        }
    }
    func execute(_ action: String) async {
        guard let api = store.api else { return }
        busy = true; defer { busy = false }
        do {
            try await api.control(repo, initial, action)
            await refresh(force: true)
            await store.refresh(force: true)
        } catch { self.error = error.localizedDescription }
    }
    func download(_ item:Artifact) async { guard let api = store.api else { return }; downloading = item.id; defer { downloading = nil }; do { let url = try await api.download(repo,item); files = try await Task.detached(priority:.userInitiated) { try ArtifactFiles.unpack(url,artifact:item) }.value; showFiles = true; error = nil } catch { self.error = error.localizedDescription } }
}

struct ExportSheet: View {
    @Environment(\.appPalette) private var palette
    @Environment(\.dismiss) private var dismiss
    let files: [ExportedFile]
    var body: some View {
        NavigationStack {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 16) {
                    GHPageTitle(title: "Downloaded files", subtitle: "\(files.count) extracted and ready to share.")
                    ForEach(files) { file in
                        VStack(alignment: .leading, spacing: 14) {
                            HStack(spacing: 12) {
                                GHIconTile(icon: file.url.pathExtension.lowercased() == "ipa" ? "iphone" : "doc", color: palette.accent, size: 44)
                                VStack(alignment: .leading, spacing: 5) {
                                    Text(file.url.lastPathComponent).font(.subheadline.weight(.semibold)).foregroundStyle(palette.text)
                                    Text(file.url.pathExtension.uppercased() + " file").font(.caption).foregroundStyle(palette.muted)
                                }
                                Spacer()
                            }
                            if ["png","jpg","jpeg","heic"].contains(file.url.pathExtension.lowercased()), let image = UIImage(contentsOfFile: file.url.path) {
                                Image(uiImage: image).resizable().scaledToFit().frame(maxHeight: 250).frame(maxWidth: .infinity).clipShape(RoundedRectangle(cornerRadius: 8))
                            }
                            if file.url.pathExtension.lowercased() == "ipa" {
                                NavigationLink { PackageSigningView(ipa: file.url) } label: {
                                    Label("Sign & install", systemImage: "checkmark.shield")
                                        .font(.subheadline.weight(.semibold)).foregroundStyle(Color.white)
                                        .frame(maxWidth: .infinity, minHeight: 44)
                                }.buttonStyle(GHActionStyle(prominent: true))
                            }
                            ShareLink(item: file.url) { Label("Save or open original file", systemImage: "square.and.arrow.up") }.buttonStyle(GHActionStyle())
                        }.ghCard()
                    }
                }.ghScreen()
            }.background(palette.canvas).ghNavigation().navigationTitle("Artifacts").navigationBarTitleDisplayMode(.inline)
                .toolbar { Button("Done") { dismiss() }.fontWeight(.semibold) }
        }
    }
}
struct JobLogView: View {
    @Environment(\.appPalette) private var palette
    @Environment(DashboardStore.self) var store
    let repo: Repository
    let job: Job
    @State private var lines: [String] = []
    @State private var query = ""
    @State private var error: String?
    @State private var loading = true
    @State private var errorsOnly = false
    @State private var gate = RefreshGate()
    @State private var lastRefresh: Date?
    var displayed: [(offset: Int, element: String)] {
        Array(lines.enumerated()).filter { item in
            (query.isEmpty || item.element.localizedCaseInsensitiveContains(query)) && (!errorsOnly || item.element.localizedCaseInsensitiveContains("error"))
        }
    }
    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 12) {
                HStack { GHStatus(state: job.conclusion ?? job.status); Spacer(); Text("\(lines.count.formatted()) lines").font(.caption.monospacedDigit()).foregroundStyle(palette.muted) }
                GHFreshness(date: lastRefresh, busy: loading)
                GHSearch(query: $query, prompt: "Find in log")
                Toggle("Error lines only", isOn: $errorsOnly).font(.subheadline).tint(palette.accent)
            }.padding(16).background(palette.surface)
            GHRule()
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    if loading { GHLoading(title: "Downloading job log…") }
                    if let error { GHNotice(message: error).padding(12) }
                    if !loading && error == nil && displayed.isEmpty { GHEmpty(icon: "doc.text.magnifyingglass", title: "No matching lines", message: "Change your search or filter.") }
                    ForEach(displayed, id: \.offset) { item in
                        HStack(alignment: .top, spacing: 12) {
                            Text("\(item.offset + 1)").foregroundStyle(palette.muted).frame(minWidth: 42, alignment: .trailing)
                            Text(item.element).foregroundStyle(item.element.localizedCaseInsensitiveContains("error") ? GH.red : palette.text).textSelection(.enabled)
                            Spacer(minLength: 0)
                        }.font(.system(.caption, design: .monospaced)).padding(.vertical, 5).padding(.trailing, 12)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(item.offset.isMultiple(of: 2) ? palette.canvas : palette.surface.opacity(0.45))
                    }
                }
            }
        }.background(palette.canvas).ghNavigation().navigationTitle(job.name).navigationBarTitleDisplayMode(.inline)
            .toolbar {
                Button { Task { await reload(force: true) } } label: { Image(systemName: "arrow.clockwise") }.accessibilityLabel("Refresh log")
                Button { UIPasteboard.general.string = lines.joined(separator: "\n") } label: { Image(systemName: "doc.on.doc") }.disabled(lines.isEmpty).accessibilityLabel("Copy entire log")
            }
            .task { await reload() }
    }
    func reload(force: Bool = false) async {
        await gate.run(force: force) {
            guard let api = store.api else { loading = false; return }
            loading = true; defer { loading = false }
            do {
                let text = try await api.log(repo, job)
                guard store.api === api else { return }
                lines = text.components(separatedBy: .newlines); error = nil; lastRefresh = Date()
            } catch { if store.api === api { self.error = error.localizedDescription } }
        }
    }
}
struct RunnersView: View {
    @Environment(\.appPalette) private var palette
    @Environment(DashboardStore.self) var store
    @Environment(\.scenePhase) var phase
    @State private var gate = RefreshGate()
    @State private var lastRefresh: Date?
    @State private var refreshing = false
    let repo: Repository
    @State private var runners: [Runner] = []
    @State private var error: String?
    @State private var loading = true
    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 18) {
                GHPageTitle(title: "Runners", subtitle: repo.full_name)
                HStack(spacing: 0) {
                    GHMetric(value: runners.filter { $0.status == "online" }.count, title: "Online", icon: "checkmark.circle", color: GH.green)
                    Rectangle().fill(palette.border).frame(width: 1, height: 44)
                    GHMetric(value: runners.filter(\.busy).count, title: "Busy", icon: "circle.dotted", color: GH.yellow)
                }.ghPanel()
                GHHeader(title: "Self-hosted runners")
                GHFreshness(date: lastRefresh, busy: refreshing)
                if let error { GHNotice(message: error) }
                if loading { GHLoading(title: "Checking runners…").ghPanel() }
                else if runners.isEmpty && error == nil { GHEmpty(icon: "desktopcomputer", title: "No registered runners", message: "This repository has no self-hosted runners.").ghPanel() }
                else {
                    VStack(spacing: 0) {
                        ForEach(runners) { runner in
                            runnerRow(runner)
                            if runner.id != runners.last?.id { GHRule().padding(.leading, 58) }
                        }
                    }.ghPanel()
                }
            }.ghScreen()
        }.background(palette.canvas).ghNavigation().navigationTitle("Infrastructure").navigationBarTitleDisplayMode(.inline)
            .toolbar { Button { Task { await load(force: true) } } label: { Image(systemName: "arrow.clockwise") }.accessibilityLabel("Refresh runners") }
            .task(id: phase) {
                guard phase == .active else { return }
                while !Task.isCancelled {
                    await load()
                    let delay = await store.api?.pollDelay(base: 5, requests: 2) ?? 8
                    do { try await Task.sleep(for: .seconds(delay)) } catch { break }
                }
            }.refreshable { await load(force: true) }
    }
    private func runnerRow(_ runner: Runner) -> some View {
        let color = runner.status == "online" ? (runner.busy ? GH.yellow : GH.green) : palette.muted
        return HStack(spacing: 12) {
            GHIconTile(icon: "desktopcomputer", color: color, size: 40)
            VStack(alignment: .leading, spacing: 4) {
                Text(runner.name).font(.subheadline.weight(.semibold)).foregroundStyle(palette.text)
                Text(runner.os).font(.caption).foregroundStyle(palette.muted)
            }
            Spacer(minLength: 4)
            HStack(spacing: 5) {
                Circle().fill(color).frame(width: 6, height: 6)
                Text(runner.status == "online" ? (runner.busy ? "Busy" : "Online") : "Offline").font(.caption.weight(.medium))
            }.foregroundStyle(color)
        }.padding(14)
    }
    func load(force: Bool = false) async {
        await gate.run(force: force) {
            guard let api = store.api else { loading = false; return }
            refreshing = true; defer { refreshing = false; loading = false }
            do {
                let updated = try await api.runners(repo)
                guard store.api === api else { return }
                runners = updated; error = nil; lastRefresh = Date()
            } catch { if store.api === api { self.error = error.localizedDescription } }
        }
    }
}
struct DispatchView: View {
    @Environment(\.appPalette) private var palette
    @Environment(DashboardStore.self) var store
    @Environment(\.scenePhase) var phase
    @State private var gate = RefreshGate()
    @State private var lastRefresh: Date?
    @Environment(\.dismiss) var dismiss
    let repo: Repository
    @State private var workflows: [Workflow] = []
    @State private var selected: Int64?
    @State private var ref = ""
    @State private var inputs = "{}"
    @State private var error: String?
    @State private var busy = false
    @State private var loading = true
    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    GHPageTitle(title: "Run workflow", subtitle: repo.full_name)
                    VStack(alignment: .leading, spacing: 14) {
                        HStack { Text("Workflow").font(.subheadline.weight(.semibold)); Spacer(); GHFreshness(date: lastRefresh, busy: loading) }
                        if loading { GHLoading(title: "Loading workflows…") }
                        else {
                            Picker("Workflow", selection: $selected) {
                                Text("Select a workflow").tag(nil as Int64?)
                                ForEach(workflows) { Text($0.name).tag(Optional($0.id)) }
                            }.pickerStyle(.menu).frame(maxWidth: .infinity, alignment: .leading).ghField()
                        }
                        Text("Branch or tag").font(.subheadline.weight(.semibold))
                        TextField("main", text: $ref).textInputAutocapitalization(.never).autocorrectionDisabled().font(.system(.subheadline, design: .monospaced)).ghField()
                        GHRule()
                        Text("Workflow inputs").font(.subheadline.weight(.semibold))
                        Text("Optional JSON object of strings. GitHub validates required inputs.").font(.caption).foregroundStyle(palette.muted)
                        TextEditor(text: $inputs).font(.system(.subheadline, design: .monospaced))
                            .scrollContentBackground(.hidden).frame(minHeight: 110).ghField()
                    }.ghCard()
                    if let error { GHNotice(message: error) }
                    Button { Task { await dispatch() } } label: {
                        if busy { ProgressView().tint(.white) } else { Label("Run workflow", systemImage: "play.fill") }
                    }.buttonStyle(GHActionStyle(prominent: true)).disabled(selected == nil || ref.isEmpty || busy)
                    Text("The selected workflow must support manual dispatch.").font(.caption).foregroundStyle(palette.muted).frame(maxWidth: .infinity)
                }.ghScreen()
            }.background(palette.canvas).ghNavigation().navigationTitle("New run").navigationBarTitleDisplayMode(.inline)
                .toolbar { Button("Close") { dismiss() }.fontWeight(.semibold) }
                .task(id: phase) {
                    guard phase == .active else { return }
                    if ref.isEmpty { ref = repo.default_branch }
                    while !Task.isCancelled {
                        await reload()
                        let delay = await store.api?.pollDelay(base: 15, requests: 2) ?? 15
                        do { try await Task.sleep(for: .seconds(delay)) } catch { break }
                    }
                }
                .refreshable { await reload(force: true) }
        }
    }
    func reload(force: Bool = false) async {
        await gate.run(force: force) {
            guard let api = store.api else { loading = false; return }
            defer { loading = false }
            do {
                let result = try await api.workflows(repo).filter { $0.state == "active" }
                guard store.api === api else { return }
                workflows = result
                if let selected, !result.contains(where: { $0.id == selected }) { self.selected = nil }
                error = nil; lastRefresh = Date()
            } catch { if store.api === api { self.error = error.localizedDescription } }
        }
    }
    func dispatch() async {
        guard let api = store.api, let workflow = workflows.first(where: { $0.id == selected }) else { return }
        busy = true; defer { busy = false }
        do { let values = try JSONDecoder().decode([String:String].self, from: Data(inputs.utf8)); try await api.dispatch(repo,workflow,ref:ref,inputs:values); await store.refresh(force: true); dismiss() }
        catch { self.error = error.localizedDescription }
    }
}
