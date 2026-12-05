import SwiftUI
import UIKit

struct RunDetail: View {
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

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 20) {
                summary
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
        }.background(GH.canvas).ghNavigation()
            .navigationTitle("Run #\(initial.run_number)").navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Link(destination: initial.html_url) { Image(systemName: "arrow.up.right.square") }.accessibilityLabel("Open run on GitHub")
                }
            }
            .task(id: phase) {
                guard phase == .active else { return }
                repeat {
                    await refresh()
                    if !initial.active { break }
                    do { try await Task.sleep(for: .seconds(5)) } catch { break }
                } while !Task.isCancelled
            }
            .refreshable { await refresh() }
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
                .font(.subheadline.weight(.medium)).foregroundStyle(GH.blue)
            Text(initial.display_title ?? initial.title)
                .font(.title2.weight(.semibold)).foregroundStyle(GH.text)
                .fixedSize(horizontal: false, vertical: true)
            Text("\(initial.title) #\(initial.run_number)").font(.subheadline).foregroundStyle(GH.muted)
            ViewThatFits(in: .horizontal) {
                HStack { GHStatus(state: initial.state); Spacer(); Text("Attempt \(initial.run_attempt ?? 1)").ghPill() }
                VStack(alignment: .leading, spacing: 6) { GHStatus(state: initial.state); Text("Attempt \(initial.run_attempt ?? 1)").ghPill() }
            }
            GHRule()
            summaryRow("arrow.triangle.branch", "Branch", initial.head_branch ?? "Unknown")
            summaryRow("calendar", "Started", (initial.run_started_at ?? initial.created_at).formatted(date: .abbreviated, time: .shortened))
            HStack(spacing: 10) {
                Label("Elapsed", systemImage: "clock").foregroundStyle(GH.muted)
                Spacer()
                if let start = initial.run_started_at {
                    if initial.active { Text(start, style: .timer).monospacedDigit().foregroundStyle(GH.text) }
                    else { Text(Duration.seconds(max(0, initial.updated_at.timeIntervalSince(start))).formatted(.time(pattern: .hourMinuteSecond))).monospacedDigit() }
                } else { Text("Not started").foregroundStyle(GH.muted) }
            }.font(.subheadline)
        }.ghCard()
    }
    private func summaryRow(_ icon: String, _ label: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Label(label, systemImage: icon).foregroundStyle(GH.muted)
            Spacer(minLength: 8)
            Text(value).foregroundStyle(GH.text).multilineTextAlignment(.trailing).fontWeight(.medium)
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
                            Text(job.name).font(.subheadline.weight(.semibold)).foregroundStyle(GH.text)
                            if let runner = job.runner_name {
                                Label(runner, systemImage: "desktopcomputer").font(.caption).foregroundStyle(GH.muted)
                            }
                        }
                        Spacer(minLength: 4)
                        Image(systemName: open ? "chevron.up" : "chevron.down").font(.caption.weight(.semibold)).foregroundStyle(GH.muted)
                    }
                    if !steps.isEmpty {
                        ProgressView(value: Double(count), total: Double(steps.count))
                            .tint(StateIcon(state: job.conclusion ?? job.status).color)
                        HStack {
                            Text("\(count) / \(steps.count) steps").font(.caption.monospacedDigit()).foregroundStyle(GH.muted)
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
                        Text(step.name).font(.subheadline).foregroundStyle(GH.text)
                        Spacer(minLength: 6)
                        if let a = step.started_at, let b = step.completed_at {
                            Text("\(Int(max(0,b.timeIntervalSince(a))))s").font(.caption.monospacedDigit()).foregroundStyle(GH.muted)
                        }
                    }.padding(.horizontal, 14).padding(.vertical, 11)
                    if step.number != steps.last?.number { GHRule().padding(.leading, 48) }
                }
                if job.status == "completed" {
                    GHRule()
                    NavigationLink { JobLogView(repo: repo, job: job) } label: {
                        HStack { Label("View job log", systemImage: "doc.text.magnifyingglass").font(.subheadline.weight(.medium)); Spacer(); GHChevron() }
                            .foregroundStyle(GH.blue).padding(14)
                    }.buttonStyle(GHRowStyle())
                }
            }
        }.ghPanel()
    }
    private func artifactRow(_ item: Artifact) -> some View {
        Button { Task { await download(item) } } label: {
            HStack(spacing: 12) {
                GHIconTile(icon: item.name.lowercased().contains("ipa") ? "iphone" : "archivebox", color: GH.blue, size: 40)
                VStack(alignment: .leading, spacing: 5) {
                    Text(item.name).font(.subheadline.weight(.semibold)).foregroundStyle(GH.text)
                    Text(item.expired ? "Expired" : ByteCountFormatter.string(fromByteCount: item.size_in_bytes, countStyle: .file)).font(.caption).foregroundStyle(GH.muted)
                }
                Spacer(minLength: 4)
                if downloading == item.id { ProgressView().tint(GH.blue) }
                else { Image(systemName: "arrow.down.circle").font(.title2).foregroundStyle(item.expired ? GH.muted : GH.blue) }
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
    func refresh() async { guard let api = store.api else { return }; do { let run = try await api.run(repo,initial.id); let newJobs = try await api.jobs(repo,initial.id); let newArtifacts = try await api.artifacts(repo,initial.id); guard !Task.isCancelled else { return }; initial = run; jobs = newJobs; artifacts = newArtifacts; error = nil; if !loaded { expanded = Set(newJobs.filter { $0.status == "in_progress" || $0.conclusion == "failure" }.map(\.id)); loaded = true } } catch { if !Task.isCancelled { self.error = error.localizedDescription } } }
    func execute(_ action:String) async { guard let api = store.api else { return }; busy = true; defer { busy = false }; do { try await api.control(repo,initial,action); await refresh(); await store.refresh() } catch { self.error = error.localizedDescription } }
    func download(_ item:Artifact) async { guard let api = store.api else { return }; downloading = item.id; defer { downloading = nil }; do { let url = try await api.download(repo,item); files = try await Task.detached(priority:.userInitiated) { try ArtifactFiles.unpack(url,artifact:item) }.value; showFiles = true; error = nil } catch { self.error = error.localizedDescription } }
}

struct ExportSheet: View {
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
                                GHIconTile(icon: file.url.pathExtension.lowercased() == "ipa" ? "iphone" : "doc", color: GH.blue, size: 44)
                                VStack(alignment: .leading, spacing: 5) {
                                    Text(file.url.lastPathComponent).font(.subheadline.weight(.semibold)).foregroundStyle(GH.text)
                                    Text(file.url.pathExtension.uppercased() + " file").font(.caption).foregroundStyle(GH.muted)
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
                                        .background(Color(red: 35/255, green: 134/255, blue: 54/255), in: RoundedRectangle(cornerRadius: 8))
                                }.buttonStyle(.plain)
                            }
                            ShareLink(item: file.url) { Label("Save or open original file", systemImage: "square.and.arrow.up") }.buttonStyle(GHActionStyle())
                        }.ghCard()
                    }
                }.ghScreen()
            }.background(GH.canvas).ghNavigation().navigationTitle("Artifacts").navigationBarTitleDisplayMode(.inline)
                .toolbar { Button("Done") { dismiss() }.fontWeight(.semibold) }
        }
    }
}
struct JobLogView: View {
    @Environment(DashboardStore.self) var store
    let repo: Repository
    let job: Job
    @State private var lines: [String] = []
    @State private var query = ""
    @State private var error: String?
    @State private var loading = true
    @State private var errorsOnly = false
    var displayed: [(offset: Int, element: String)] {
        Array(lines.enumerated()).filter { item in
            (query.isEmpty || item.element.localizedCaseInsensitiveContains(query)) && (!errorsOnly || item.element.localizedCaseInsensitiveContains("error"))
        }
    }
    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 12) {
                HStack { GHStatus(state: job.conclusion ?? job.status); Spacer(); Text("\(lines.count.formatted()) lines").font(.caption.monospacedDigit()).foregroundStyle(GH.muted) }
                GHSearch(query: $query, prompt: "Find in log")
                Toggle("Error lines only", isOn: $errorsOnly).font(.subheadline).tint(GH.blue)
            }.padding(16).background(GH.surface)
            GHRule()
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    if loading { GHLoading(title: "Downloading job log…") }
                    if let error { GHNotice(message: error).padding(12) }
                    if !loading && error == nil && displayed.isEmpty { GHEmpty(icon: "doc.text.magnifyingglass", title: "No matching lines", message: "Change your search or filter.") }
                    ForEach(displayed, id: \.offset) { item in
                        HStack(alignment: .top, spacing: 12) {
                            Text("\(item.offset + 1)").foregroundStyle(GH.muted).frame(minWidth: 42, alignment: .trailing)
                            Text(item.element).foregroundStyle(item.element.localizedCaseInsensitiveContains("error") ? GH.red : GH.text).textSelection(.enabled)
                            Spacer(minLength: 0)
                        }.font(.system(.caption, design: .monospaced)).padding(.vertical, 5).padding(.trailing, 12)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(item.offset.isMultiple(of: 2) ? GH.canvas : GH.surface.opacity(0.45))
                    }
                }
            }
        }.background(GH.canvas).ghNavigation().navigationTitle(job.name).navigationBarTitleDisplayMode(.inline)
            .toolbar { Button { UIPasteboard.general.string = lines.joined(separator: "\n") } label: { Image(systemName: "doc.on.doc") }.disabled(lines.isEmpty).accessibilityLabel("Copy entire log") }
            .task {
                guard let api = store.api else { loading = false; return }
                do { let text = try await api.log(repo,job); lines = text.components(separatedBy: .newlines) }
                catch { self.error = error.localizedDescription }
                loading = false
            }
    }
}
struct RunnersView: View {
    @Environment(DashboardStore.self) var store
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
                    Rectangle().fill(GH.border).frame(width: 1, height: 44)
                    GHMetric(value: runners.filter(\.busy).count, title: "Busy", icon: "circle.dotted", color: GH.yellow)
                }.ghPanel()
                GHHeader(title: "Self-hosted runners")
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
        }.background(GH.canvas).ghNavigation().navigationTitle("Infrastructure").navigationBarTitleDisplayMode(.inline)
            .task { await load() }.refreshable { await load() }
    }
    private func runnerRow(_ runner: Runner) -> some View {
        let color = runner.status == "online" ? (runner.busy ? GH.yellow : GH.green) : GH.muted
        return HStack(spacing: 12) {
            GHIconTile(icon: "desktopcomputer", color: color, size: 40)
            VStack(alignment: .leading, spacing: 4) {
                Text(runner.name).font(.subheadline.weight(.semibold)).foregroundStyle(GH.text)
                Text(runner.os).font(.caption).foregroundStyle(GH.muted)
            }
            Spacer(minLength: 4)
            HStack(spacing: 5) {
                Circle().fill(color).frame(width: 6, height: 6)
                Text(runner.status == "online" ? (runner.busy ? "Busy" : "Online") : "Offline").font(.caption.weight(.medium))
            }.foregroundStyle(color)
        }.padding(14)
    }
    func load() async {
        guard let api = store.api else { loading = false; return }
        defer { loading = false }
        do { runners = try await api.runners(repo); error = nil } catch { self.error = error.localizedDescription }
    }
}
struct DispatchView: View {
    @Environment(DashboardStore.self) var store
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
                        Text("Workflow").font(.subheadline.weight(.semibold))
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
                        Text("Optional JSON object of strings. GitHub validates required inputs.").font(.caption).foregroundStyle(GH.muted)
                        TextEditor(text: $inputs).font(.system(.subheadline, design: .monospaced))
                            .scrollContentBackground(.hidden).frame(minHeight: 110).ghField()
                    }.ghCard()
                    if let error { GHNotice(message: error) }
                    Button { Task { await dispatch() } } label: {
                        if busy { ProgressView().tint(.white) } else { Label("Run workflow", systemImage: "play.fill") }
                    }.buttonStyle(GHActionStyle(prominent: true)).disabled(selected == nil || ref.isEmpty || busy)
                    Text("The selected workflow must support manual dispatch.").font(.caption).foregroundStyle(GH.muted).frame(maxWidth: .infinity)
                }.ghScreen()
            }.background(GH.canvas).ghNavigation().navigationTitle("New run").navigationBarTitleDisplayMode(.inline)
                .toolbar { Button("Close") { dismiss() }.fontWeight(.semibold) }
                .task {
                    ref = repo.default_branch; defer { loading = false }
                    guard let api = store.api else { return }
                    do { workflows = try await api.workflows(repo).filter { $0.state == "active" } } catch { self.error = error.localizedDescription }
                }
        }
    }
    func dispatch() async {
        guard let api = store.api, let workflow = workflows.first(where: { $0.id == selected }) else { return }
        busy = true; defer { busy = false }
        do { let values = try JSONDecoder().decode([String:String].self, from: Data(inputs.utf8)); try await api.dispatch(repo,workflow,ref:ref,inputs:values); await store.refresh(); dismiss() }
        catch { self.error = error.localizedDescription }
    }
}
