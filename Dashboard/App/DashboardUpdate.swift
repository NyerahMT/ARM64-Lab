import SwiftUI
import UIKit

// Persist only stage summaries, never tokens, package URLs or signing secrets.
enum UpdateJournal {
    private static let key = "dashboardUpdateJournal"
    private static let lock = NSLock()
    static func begin(_ build: String, run: Int64) {
        lock.lock(); defer { lock.unlock() }
        UserDefaults.standard.set(["Installed build \(build), candidate run \(run)"], forKey: key)
    }
    static func record(_ message: String) {
        lock.lock(); defer { lock.unlock() }
        var entries = UserDefaults.standard.stringArray(forKey: key) ?? []
        entries.append("\(Date().formatted(date: .omitted, time: .standard))  \(message)")
        UserDefaults.standard.set(Array(entries.suffix(60)), forKey: key)
    }
    static var report: String {
        lock.lock(); defer { lock.unlock() }
        return (UserDefaults.standard.stringArray(forKey: key) ?? []).joined(separator: "\n")
    }
}

enum DashboardUpdate {
    static let repository = "NyerahMT/ARM64-Lab"
    static let artifact = "NyerahDashboard-ipa"
    static let identifier = "com.nyerahworks.dashboard"
    static var currentBuild: String { Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "0" }
    static func isDashboard(_ repo: Repository, _ run: Run) -> Bool {
        repo.full_name.caseInsensitiveCompare(repository) == .orderedSame &&
        run.head_branch == "dashboard-ios" && run.name == "Dashboard iOS"
    }
    static func validate(_ ipa: URL) throws {
        let metadata = try IPAMetadata.read(ipa)
        guard Bundle.main.bundleIdentifier == identifier, metadata.identifier == identifier else {
            throw APIError.message("This package is not the installed NyerahWorks app.")
        }
        guard let installed = Int(currentBuild), let offered = Int(metadata.version), offered > installed else {
            throw APIError.message("Already up to date or older package. Installed build \(currentBuild); offered build \(metadata.version).")
        }
    }
}

struct DashboardUpdateView: View {
    @Environment(DashboardStore.self) private var store
    @Environment(\.appPalette) private var palette
    @State private var repository: Repository?
    @State private var candidate: Run?
    @State private var checking = false
    @State private var error: String?
    private var selected: Bool {
        guard let candidate, let repository else { return false }
        return store.quickRepoID == repository.id && store.quickRunID == candidate.id &&
            store.quickAttempt == (candidate.run_attempt ?? 1)
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            GHHeader(title: "App update", detail: "Build \(DashboardUpdate.currentBuild)")
            Button { Task { await check() } } label: {
                if checking { ProgressView() }
                else { Label("Check for update", systemImage: "arrow.clockwise") }
            }.buttonStyle(GHActionStyle()).disabled(checking || store.quickBusy || store.api == nil)
            if let candidate, let repository {
                Text("Latest successful run #\(candidate.run_number) · package version checked before signing")
                    .font(.caption).foregroundStyle(palette.muted)
                Button {
                    Task { await store.quickInstall(repository, candidate) }
                } label: {
                    DeploymentFace(selected: selected, busy: store.quickBusy,
                                   message: selected ? store.quickMessage : nil,
                                   error: selected ? store.quickError : nil,
                                   session: selected ? store.quickSession : nil, selfUpdate: true)
                }.buttonStyle(GHActionStyle()).disabled(store.quickBusy || checking)
                if selected && store.quickSession != nil && !store.quickBusy {
                    Button("Stop installer") { store.clearQuickInstall() }.buttonStyle(GHActionStyle())
                }
            }
            if let error { Text(error).font(.caption).foregroundStyle(GH.red) }
            UpdateDiagnosticActions()
            Text("Uses your saved signing credentials. Only a newer build with the same app identifier is accepted. iOS confirms the update.")
                .font(.caption).foregroundStyle(palette.muted)
        }.ghCard()
    }
    @MainActor private func check() async {
        guard !checking, let api = store.api else { return }
        checking = true; error = nil; candidate = nil; repository = nil
        defer { checking = false }
        do {
            let repo = try await api.repository(fullName: DashboardUpdate.repository)
            let runs = try await api.dashboardReleaseRuns(repo)
            guard store.api === api else { return }
            // The workflow endpoint is pinned to the dashboard branch; verify
            // artifact identity and installed build again at install time.
            for run in runs where DashboardUpdate.isDashboard(repo, run) && run.conclusion == "success" && !run.active {
                let artifacts = try await api.artifacts(repo, run.id)
                guard store.api === api else { return }
                if artifacts.contains(where: { $0.name == DashboardUpdate.artifact && !$0.expired }) {
                    repository = repo; candidate = run; return
                }
            }
            error = "No recent successful dashboard build with a downloadable IPA."
        } catch { self.error = error.localizedDescription }
    }
}


struct UpdateDiagnosticActions: View {
    @Environment(DashboardStore.self) private var store
    @Environment(\.appPalette) private var palette
    @State private var showLog = false
    @State private var snapshot = ""
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if store.quickIsSelfUpdate && !store.quickBusy {
                if let service = store.quickSession {
                    Button {
                        Task { await store.openUpdateInBrowser(service) }
                    } label: { Label("Open installation page", systemImage: "safari") }
                        .buttonStyle(GHActionStyle())
                }
                if let signed = store.quickSigned {
                    ShareLink(item: signed) {
                        Label("Export signed update (fallback)", systemImage: "square.and.arrow.up")
                    }.buttonStyle(GHActionStyle())
                }
            }
            Button {
                snapshot = UpdateJournal.report
                showLog = true
            } label: { Label("Update diagnostics", systemImage: "doc.text.magnifyingglass") }
                .buttonStyle(GHActionStyle())
            if showLog {
                Text(snapshot.isEmpty ? "No update attempt recorded." : snapshot)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(palette.muted).textSelection(.enabled)
                Button("Copy update diagnostics") { UIPasteboard.general.string = snapshot }
                    .buttonStyle(GHActionStyle())
                Button("Refresh diagnostics") { snapshot = UpdateJournal.report }
                    .buttonStyle(GHActionStyle())
            }
        }
    }
}
