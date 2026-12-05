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
    var body: some View {
        List {
            Section {
                VStack(alignment: .leading, spacing: 9) {
                    HStack {
                        Text(repo.full_name).font(.caption.weight(.medium)).foregroundStyle(GH.blue)
                        Spacer()
                        Text("Attempt \(initial.run_attempt ?? 1)").ghPill()
                    }
                    RunRow(run: initial)
                    HStack {
                        StateIcon(state: initial.state)
                        Text(initial.state.replacingOccurrences(of: "_", with: " ").capitalized)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(StateIcon(state: initial.state).color)
                    }
                }
                if let start = initial.run_started_at {
                    HStack {
                        Text("Elapsed"); Spacer()
                        if initial.active { Text(start,style:.timer).monospacedDigit() }
                        else { Text(Duration.seconds(max(0,initial.updated_at.timeIntervalSince(start))).formatted(.time(pattern:.hourMinuteSecond))) }
                    }
                }
                Link("View on GitHub",destination:initial.html_url)
            }
            if let error { Section { Text(error).foregroundStyle(.red).font(.caption) } }
            Section("Jobs") {
                if jobs.isEmpty { Text(initial.active ? "Waiting for jobs…" : "No jobs returned").foregroundStyle(.secondary) }
                ForEach(jobs) { job in
                    DisclosureGroup {
                        ForEach(job.steps ?? []) { step in
                            HStack {
                                StateIcon(state:step.conclusion ?? step.status)
                                Text(step.name).font(.subheadline); Spacer()
                                if let a = step.started_at, let b = step.completed_at { Text("\(Int(max(0,b.timeIntervalSince(a))))s").font(.caption).foregroundStyle(.secondary) }
                            }
                        }
                        if job.status == "completed" { NavigationLink("View job log") { JobLogView(repo:repo,job:job) } }
                    } label: {
                        HStack {
                            StateIcon(state:job.conclusion ?? job.status)
                            VStack(alignment:.leading) {
                                Text(job.name).font(.subheadline.weight(.semibold)).foregroundStyle(GH.text)
                                if let runner = job.runner_name { Text(runner).font(.caption).foregroundStyle(.secondary) }
                                if let steps = job.steps, !steps.isEmpty {
                                    let completed = steps.filter{$0.status == "completed"}.count
                                    ProgressView(value:Double(completed),total:Double(steps.count)).tint(StateIcon(state:job.conclusion ?? job.status).color)
                                    Text("\(completed)/\(steps.count) steps completed").font(.caption2).foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                }
            }
            Section("Artifacts") {
                if artifacts.isEmpty { Text(initial.active ? "Artifacts will appear as uploaded" : "No artifacts available").foregroundStyle(.secondary) }
                ForEach(artifacts) { item in
                    Button { Task { await download(item) } } label: {
                        HStack {
                            Image(systemName:"arrow.down.document")
                            VStack(alignment:.leading) {
                                Text(item.name).foregroundStyle(.primary)
                                Text(item.expired ? "Expired" : ByteCountFormatter.string(fromByteCount:item.size_in_bytes,countStyle:.file)).font(.caption).foregroundStyle(.secondary)
                            }
                            Spacer()
                            if downloading == item.id { ProgressView() } else { Image(systemName:"arrow.down.circle") }
                        }
                    }.disabled(item.expired || downloading != nil)
                }
            }
            Section("Run controls") {
                if initial.active { Button("Cancel run",role:.destructive) { control = "cancel" } }
                else { Button("Rerun workflow") { control = "rerun" }; if initial.conclusion == "failure" { Button("Retry failed jobs") { control = "rerun-failed-jobs" } } }
            }.disabled(busy)
        }.ghList().navigationTitle("Run #\(initial.run_number)").navigationBarTitleDisplayMode(.inline)
        .task(id:phase) { guard phase == .active else { return }; repeat { await refresh(); if !initial.active { break }; do { try await Task.sleep(for:.seconds(5)) } catch { break } } while !Task.isCancelled }
        .refreshable { await refresh() }
        .confirmationDialog("Confirm workflow action",isPresented:Binding(get:{control != nil},set:{if !$0 { control = nil }}),titleVisibility:.visible) { if let action = control { Button(action == "cancel" ? "Cancel run" : action == "rerun" ? "Rerun workflow" : "Retry failed jobs",role:action == "cancel" ? .destructive : nil) { Task { await execute(action) } } }; Button("Dismiss",role:.cancel) { control = nil } }
        .sheet(isPresented:$showFiles) {
            NavigationStack {
                List(files) { file in
                    VStack(alignment:.leading,spacing:10) {
                        Label(file.url.lastPathComponent,systemImage:file.url.pathExtension.lowercased() == "ipa" ? "iphone" : "doc")
                        if ["png","jpg","jpeg","heic"].contains(file.url.pathExtension.lowercased()), let image = UIImage(contentsOfFile:file.url.path) { Image(uiImage:image).resizable().scaledToFit().frame(maxHeight:250) }
                        ShareLink(item:file.url) { Label("Save or open file",systemImage:"square.and.arrow.up") }
                    }
                }.ghList().navigationTitle("Downloaded files").toolbar { Button("Done") { showFiles = false } }
            }
        }
    }
    func refresh() async { guard let api = store.api else { return }; do { let run = try await api.run(repo,initial.id); let newJobs = try await api.jobs(repo,initial.id); let newArtifacts = try await api.artifacts(repo,initial.id); guard !Task.isCancelled else { return }; initial = run; jobs = newJobs; artifacts = newArtifacts; error = nil } catch { if !Task.isCancelled { self.error = error.localizedDescription } } }
    func execute(_ action:String) async { guard let api = store.api else { return }; busy = true; defer { busy = false }; do { try await api.control(repo,initial,action); await refresh(); await store.refresh() } catch { self.error = error.localizedDescription } }
    func download(_ item:Artifact) async { guard let api = store.api else { return }; downloading = item.id; defer { downloading = nil }; do { let url = try await api.download(repo,item); files = try await Task.detached(priority:.userInitiated) { try ArtifactFiles.unpack(url,artifact:item) }.value; showFiles = true; error = nil } catch { self.error = error.localizedDescription } }
}
struct JobLogView: View {
    @Environment(DashboardStore.self) var store
    let repo: Repository
    let job: Job
    @State private var lines: [String] = []
    @State private var query = ""
    @State private var error: String?
    @State private var loading = true
    var body: some View { ScrollView { if loading { ProgressView() }; if let error { Text(error).foregroundStyle(.red).padding() }; LazyVStack(alignment:.leading,spacing:3) { ForEach(Array(lines.enumerated()).filter{query.isEmpty || $0.element.localizedCaseInsensitiveContains(query)},id:\.offset) { entry in HStack(alignment:.top,spacing:8) { Text("\(entry.offset+1)").foregroundStyle(.secondary); Text(entry.element).foregroundStyle(entry.element.localizedCaseInsensitiveContains("error") ? Color.red : Color.primary).textSelection(.enabled) }.font(.system(size:11,design:.monospaced)).frame(maxWidth:.infinity,alignment:.leading) } }.padding() }.background(GH.canvas).ghNavigation().navigationTitle(job.name).navigationBarTitleDisplayMode(.inline).searchable(text:$query).toolbar { Button("Copy",systemImage:"doc.on.doc") { UIPasteboard.general.string = lines.joined(separator:"\n") }.disabled(lines.isEmpty) }.task { guard let api = store.api else { loading = false; return }; do { let text = try await api.log(repo,job); lines = text.components(separatedBy:.newlines) } catch { self.error = error.localizedDescription }; loading = false } }
}
struct RunnersView: View {
    @Environment(DashboardStore.self) var store
    let repo: Repository
    @State private var runners: [Runner] = []
    @State private var error: String?
    var body: some View { List { if let error { Text(error).foregroundStyle(.red) }; ForEach(runners) { runner in HStack { Image(systemName:"desktopcomputer"); VStack(alignment:.leading) { Text(runner.name); Text(runner.os).font(.caption).foregroundStyle(.secondary) }; Spacer(); Text(runner.status == "online" ? (runner.busy ? "Busy" : "Online") : "Offline").foregroundStyle(runner.status == "online" ? (runner.busy ? Color.orange : .green) : .secondary) } }; if runners.isEmpty && error == nil { Text("No registered repository runners") } }.ghList().navigationTitle("Runners").task { await load() }.refreshable { await load() } }
    func load() async { guard let api = store.api else { return }; do { runners = try await api.runners(repo); error = nil } catch { self.error = error.localizedDescription } }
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
    var body: some View { NavigationStack { Form { Picker("Workflow",selection:$selected) { Text("Select").tag(nil as Int64?); ForEach(workflows) { Text($0.name).tag(Optional($0.id)) } }; TextField("Branch or tag",text:$ref).textInputAutocapitalization(.never).autocorrectionDisabled(); Section("Inputs (JSON object of strings)") { TextEditor(text:$inputs).font(.system(.body,design:.monospaced)).frame(minHeight:100); Text("Workflow must support workflow_dispatch. GitHub validates required inputs.").font(.caption).foregroundStyle(.secondary) }; if let error { Text(error).foregroundStyle(.red) }; Button("Dispatch") { Task { await dispatch() } }.disabled(selected == nil || ref.isEmpty || busy) }.ghList().navigationTitle("Run workflow").toolbar { Button("Close") { dismiss() } }.task { ref = repo.default_branch; guard let api = store.api else { return }; do { workflows = try await api.workflows(repo).filter{$0.state == "active"} } catch { self.error = error.localizedDescription } } } }
    func dispatch() async { guard let api = store.api, let workflow = workflows.first(where:{$0.id == selected}) else { return }; busy = true; defer { busy = false }; do { let values = try JSONDecoder().decode([String:String].self,from:Data(inputs.utf8)); try await api.dispatch(repo,workflow,ref:ref,inputs:values); await store.refresh(); dismiss() } catch { self.error = error.localizedDescription } }
}
