import SwiftUI
import UIKit
import SafariServices
import Security
import UniformTypeIdentifiers
import ZIPFoundation
import RorkSign

enum SigningVault {
    private static func query(_ key: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: "com.nyerahworks.dashboard.signing",
         kSecAttrAccount as String: key]
    }
    static func read(_ key: String) -> Data? {
        var q = query(key)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &item) == errSecSuccess else { return nil }
        return item as? Data
    }
    static func write(_ key: String, _ data: Data) throws {
        let q = query(key)
        let status = SecItemUpdate(q as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecSuccess { return }
        guard status == errSecItemNotFound else { throw APIError.message("Keychain error \(status)") }
        var attributes = q
        attributes[kSecValueData as String] = data
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let added = SecItemAdd(attributes as CFDictionary, nil)
        guard added == errSecSuccess else { throw APIError.message("Keychain error \(added)") }
    }
    static func remove(_ key: String) { SecItemDelete(query(key) as CFDictionary) }
    static func identity() throws -> (Data, Data, String) {
        guard let key = read("p12"), let profile = read("profile"), let secret = read("password"),
              let password = String(data: secret, encoding: .utf8) else {
            throw APIError.message("Import your signing certificate, profile and password in Settings.")
        }
        return (key, profile, password)
    }
    static func validate() throws -> String {
        let (key, profile, password) = try identity()
        return try RorkSigner.validatedTeamIdentifier(provisioningProfileData: profile, credentialData: key, password: password)
    }
}
struct IPAMetadata {
    let identifier: String
    let version: String
    let title: String
    static func read(_ url: URL) throws -> IPAMetadata {
        let archive = try Archive(url: url, accessMode: .read)
        guard let entry = archive.first(where: { item in
            let pieces = item.path.split(separator: "/")
            return pieces.count == 3 && pieces[0] == "Payload" && pieces[1].hasSuffix(".app") && pieces[2] == "Info.plist" && item.type == .file
        }), entry.uncompressedSize < 4 * 1024 * 1024 else { throw APIError.message("No valid root application Info.plist found.") }
        var bytes = Data()
        _ = try archive.extract(entry) { bytes.append($0) }
        guard let info = try PropertyListSerialization.propertyList(from: bytes, format: nil) as? [String: Any],
              let id = info["CFBundleIdentifier"] as? String, !id.isEmpty else { throw APIError.message("Missing application identifier.") }
        return IPAMetadata(identifier: id, version: info["CFBundleVersion"] as? String ?? "1", title: info["CFBundleDisplayName"] as? String ?? info["CFBundleName"] as? String ?? id)
    }
}
enum LocalSigning {
    static func sign(_ ipa: URL) throws -> URL {
        let (key, profile, password) = try SigningVault.identity()
        _ = try RorkSigner.validatedTeamIdentifier(provisioningProfileData: profile, credentialData: key, password: password)
        let original = try IPAMetadata.read(ipa)
        let decoded = try RorkSigner.decodeProvisioningProfile(profile)
        guard let allowed = decoded.authorizedBundleIdentifier,
              allowed == original.identifier || (allowed.hasSuffix("*") && original.identifier.hasPrefix(String(allowed.dropLast()))) else {
            throw APIError.message("This profile does not authorize \(original.identifier). Import a compatible profile. The bundle identifier will not be changed.")
        }
        let identity = try SigningIdentity(pkcs12Data: key, password: password)
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Signed/\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true, attributes: [.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication])
        let output = root.appendingPathComponent(ipa.deletingPathExtension().lastPathComponent + "-signed.ipa")
        do {
            _ = try RorkSigner.signIPA(at: ipa, outputURL: output, identity: identity,
                options: AppSigningOptions(bundleIdentifier: original.identifier, rootProvisioningProfile: profile))
            let result = try IPAMetadata.read(output)
            guard result.identifier == original.identifier else { throw APIError.message("Signed bundle identifier differs from original.") }
            return output
        } catch {
            try? FileManager.default.removeItem(at: root)
            throw error
        }
    }
}
struct SigningSettings: View {
    @Environment(\.appPalette) private var palette
    enum ImportKind: String, Identifiable {
        case p12, profile, tls
        var id: String { rawValue }
    }
    @State private var pending: ImportKind?
    @State private var password = ""
    @State private var tlsPassword = ""
    @State private var installerHostname = LocalInstaller.configuredHostname
    @State private var onlineEnabled = LocalInstaller.onlineEnabled
    @State private var onlineLoopback = LocalInstaller.onlineLoopback
    @State private var manifestServer = LocalInstaller.manifestServer
    @State private var message: String?
    @State private var team: String?
    @State private var revision = 0
    @State private var failure = false
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                GHPageTitle(title: "Signing", subtitle: "Your certificates and private keys stay on this device.")
                GHHeader(title: "Apple signing identity")
                VStack(alignment: .leading, spacing: 14) {
                    importRow("Signing certificate (.p12)", key: "p12", kind: .p12)
                    GHRule()
                    importRow("Provisioning profile", key: "profile", kind: .profile)
                    SecureField("Certificate password", text: $password).ghField()
                    Button("Save password and validate") {
                        do {
                            try SigningVault.write("password", Data(password.utf8)); password = ""
                            team = try SigningVault.validate()
                            message = "Signing identity matches profile."; failure = false
                        } catch { message = error.localizedDescription; failure = true; team = nil }
                    }.buttonStyle(GHActionStyle(prominent: true))
                    if let team { Label("Team \(team)", systemImage: "checkmark.shield").font(.subheadline).foregroundStyle(GH.green) }
                    Button("Remove signing credentials", role: .destructive) {
                        ["p12", "profile", "password"].forEach(SigningVault.remove)
                        team = nil; message = nil; revision += 1
                    }.buttonStyle(GHActionStyle(destructive: true))
                }.ghCard()
                GHHeader(title: "Online installation")
                VStack(alignment: .leading, spacing: 14) {
                    Toggle("Use online manifest (recommended)", isOn: $onlineEnabled)
                        .tint(GH.green).onChange(of: onlineEnabled) { _, value in UserDefaults.standard.set(value, forKey: LocalInstaller.onlineKey) }
                    Text("Compatible with the Feather-style manifest protocol. Signing stays on-device; the HTTPS service receives the app name, bundle ID, build version and temporary local package URL. No certificate, token or IPA is uploaded.").font(.footnote).foregroundStyle(palette.muted)
                    TextField("https://api.palera.in", text: $manifestServer)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL).ghField()
                    Button("Save manifest server") {
                        do {
                            let url = try LocalInstaller.validatedManifestServer(manifestServer)
                            manifestServer = url.absoluteString
                            UserDefaults.standard.set(manifestServer, forKey: LocalInstaller.manifestServerKey)
                            message = "Manifest server saved."; failure = false
                        } catch { message = error.localizedDescription; failure = true }
                    }.buttonStyle(GHActionStyle())
                    Toggle("Force loopback instead of Wi-Fi address", isOn: $onlineLoopback)
                        .tint(palette.accent).onChange(of: onlineLoopback) { _, value in UserDefaults.standard.set(value, forKey: LocalInstaller.onlineLoopbackKey) }
                    Text("Wi-Fi mode serves only the selected IPA over unencrypted HTTP on your private network for up to three minutes. Use trusted Wi-Fi. Loopback restricts access to this phone but may not work on all iOS versions.").font(.caption).foregroundStyle(palette.muted)
                }.ghCard()
                GHHeader(title: "Local HTTPS installation (optional)")
                VStack(alignment: .leading, spacing: 14) {
                    Text("The IPA stays on your phone. Use the existing IP address, localhost, or your own hostname resolving only to loopback. The TLS identity must cover the selected address or hostname.").font(.footnote).foregroundStyle(palette.muted)
                    Text("Installer hostname").font(.subheadline.weight(.semibold))
                    TextField("127.0.0.1 or localhost", text: $installerHostname)
                        .textInputAutocapitalization(.never).autocorrectionDisabled().keyboardType(.URL).ghField()
                    Button("Save hostname") {
                        do {
                            let host = try LocalInstaller.validatedHostname(installerHostname)
                            UserDefaults.standard.set(host, forKey: LocalInstaller.hostnameKey)
                            installerHostname = host
                            message = "Hostname saved. Trust and loopback resolution will be checked at installation."; failure = false
                        } catch { message = error.localizedDescription; failure = true }
                    }.buttonStyle(GHActionStyle())
                    Text("Your original TLS identity works only for its listed names. For localhost, reissue the leaf certificate with DNS:localhost and IP:127.0.0.1; keep the existing CA if it remains secure. Never use a shared private key.").font(.caption).foregroundStyle(palette.muted)
                    GHRule()
                    importRow("TLS server identity (.p12)", key: "tls", kind: .tls)
                    SecureField("TLS identity password", text: $tlsPassword).ghField()
                    Button("Save TLS password") {
                        do {
                            guard let tls = SigningVault.read("tls") else { throw APIError.message("Import a TLS identity first.") }
                            _ = try LocalInstaller.tlsIdentity(data: tls, password: tlsPassword)
                            try SigningVault.write("tlsPassword", Data(tlsPassword.utf8)); tlsPassword = ""
                            message = "TLS identity imported. iOS trust still needs verification."; failure = false
                        } catch { message = error.localizedDescription; failure = true }
                    }.buttonStyle(GHActionStyle())
                    Button("Remove TLS identity", role: .destructive) {
                        SigningVault.remove("tls"); SigningVault.remove("tlsPassword"); revision += 1
                    }.buttonStyle(GHActionStyle(destructive: true))
                }.ghCard()
                if let message {
                    if failure { GHNotice(message: message) }
                    else { Label(message, systemImage: "checkmark.circle").font(.footnote).foregroundStyle(GH.green).ghCard() }
                }
            }.ghScreen()
        }.background(palette.canvas).ghNavigation().navigationTitle("Signing & installation").navigationBarTitleDisplayMode(.inline)
            .sheet(item: $pending) { kind in
                CredentialPicker(kind: kind) { result in
                    pending = nil
                    switch result {
                    case .success(let url): importCredential(url, kind: kind)
                    case .failure(let error): message = error.localizedDescription; failure = true
                    }
                } onCancel: { pending = nil }
                    .ignoresSafeArea()
            }
            .task { team = try? SigningVault.validate() }
    }
    private func importCredential(_ url: URL, kind: ImportKind) {
        do {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            let ext = url.pathExtension.lowercased()
            guard kind == .profile ? ext == "mobileprovision" : ["p12", "pfx"].contains(ext) else {
                throw APIError.message(kind == .profile ? "Select a .mobileprovision file." : "Select a .p12 or .pfx file.")
            }
            let info = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard info.isRegularFile == true, let size = info.fileSize, size > 0, size <= 10 * 1024 * 1024 else {
                throw APIError.message("Invalid credential file size or type.")
            }
            let data = try Data(contentsOf: url)
            try SigningVault.write(kind.rawValue, data)
            team = nil; message = "Imported \(url.lastPathComponent)"; failure = false; revision += 1
        } catch { message = error.localizedDescription; failure = true }
    }
    private func importRow(_ title: String, key: String, kind: ImportKind) -> some View {
        let present = SigningVault.read(key) != nil
        return Button {
            pending = kind
        } label: {
            HStack {
                Text(title).foregroundStyle(palette.text)
                Spacer()
                Label(present ? "Replace" : "Import", systemImage: present ? "checkmark.circle" : "arrow.down.doc")
                    .foregroundStyle(present ? GH.green : palette.accent)
            }.font(.subheadline).frame(minHeight: 44).id(revision)
        }.buttonStyle(.plain)
    }
}
private struct CredentialPicker: UIViewControllerRepresentable {
    let kind: SigningSettings.ImportKind
    let onPick: (Result<URL, Error>) -> Void
    let onCancel: () -> Void
    func makeCoordinator() -> Coordinator { Coordinator(onPick: onPick, onCancel: onCancel) }
    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let extensions = kind == .profile ? ["mobileprovision"] : ["p12", "pfx"]
        let types = extensions.compactMap { UTType(filenameExtension: $0) } + [.item, .data, .content]
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: types, asCopy: true)
        picker.allowsMultipleSelection = false
        picker.delegate = context.coordinator
        return picker
    }
    func updateUIViewController(_ uiViewController: UIDocumentPickerViewController, context: Context) {}
    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let onPick: (Result<URL, Error>) -> Void
        let onCancel: () -> Void
        init(onPick: @escaping (Result<URL, Error>) -> Void, onCancel: @escaping () -> Void) {
            self.onPick = onPick; self.onCancel = onCancel
        }
        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            guard let url = urls.first else { onCancel(); return }
            onPick(.success(url))
        }
        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) { onCancel() }
    }
}
struct PackageSigningView: View {
    @Environment(\.appPalette) private var palette
    let ipa: URL
    @State private var metadata: IPAMetadata?
    @State private var signed: URL?
    @State private var busy = false
    @State private var error: String?
    @State private var message: String?
    @State private var installer: LocalInstaller?
    @State private var confirm = false
    @State private var previousDiagnostics = ""
    @State private var browserURL: URL?
    @State private var showBrowser = false
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                GHPageTitle(title: "Sign & install", subtitle: ipa.lastPathComponent)
                if let metadata {
                    VStack(alignment: .leading, spacing: 10) {
                        Label(metadata.title, systemImage: "iphone").font(.headline)
                        Text(metadata.identifier).font(.caption.monospaced()).foregroundStyle(palette.muted)
                        Text("Build \(metadata.version)").font(.caption).foregroundStyle(palette.muted)
                        GHRule()
                        Text("The existing bundle identifier is preserved. Compatible installations update in place; existing app data is not intentionally deleted.").font(.footnote).foregroundStyle(palette.muted)
                    }.ghCard()
                }
                NavigationLink { SigningSettings() } label: {
                    HStack { GHIconTile(icon: "checkmark.shield", color: GH.green); Text("Signing credentials").foregroundStyle(palette.text); Spacer(); GHChevron() }.padding(14)
                }.buttonStyle(GHRowStyle()).ghPanel()
                Button {
                    Task { await sign() }
                } label: {
                    if busy { ProgressView().tint(.white) } else { Label(signed == nil ? "Sign IPA" : "Sign again", systemImage: "signature") }
                }.buttonStyle(GHActionStyle(prominent: true)).disabled(busy || metadata == nil || installer != nil)
                if let signed {
                    Label("Signed package ready", systemImage: "checkmark.circle.fill").foregroundStyle(GH.green).font(.subheadline)
                    Button { confirm = true } label: { Label("Install / update", systemImage: "arrow.down.app") }
                        .buttonStyle(GHActionStyle(prominent: true)).disabled(busy || installer != nil)
                    ShareLink(item: signed) { Label("Export signed IPA", systemImage: "square.and.arrow.up") }.buttonStyle(GHActionStyle())
                }
                if let message { Text(message).font(.footnote).foregroundStyle(palette.muted).ghCard() }
                if let error { GHNotice(message: error) }
                if let installer {
                    VStack(alignment: .leading, spacing: 12) {
                        GHHeader(title: "Installation diagnostics")
                        if LocalInstaller.onlineEnabled { Text("Online manifests are fetched remotely; local IPA requests and bytes sent are the relevant counters.").font(.caption).foregroundStyle(palette.muted) }
                        TimelineView(.periodic(from: .now, by: 1)) { _ in
                            let output = installer.diagnostics()
                            Text(output).font(.system(.caption, design: .monospaced)).foregroundStyle(palette.muted).textSelection(.enabled)
                        }
                        Button("Copy diagnostic log") { UIPasteboard.general.string = installer.diagnostics() }.buttonStyle(GHActionStyle())
                        Button("Retry with fresh server") {
                            Task { await install(restarting: true) }
                        }.buttonStyle(GHActionStyle()).disabled(busy)
                        Button("Try browser install link") {
                            Task { await install(restarting: true, browser: true) }
                        }.buttonStyle(GHActionStyle()).disabled(busy)
                        Button("Stop local installer") {
                            installer.stop()
                            previousDiagnostics = installer.diagnostics()
                            self.installer = nil; message = "Installer stopped."
                        }.buttonStyle(GHActionStyle()).disabled(busy)
                    }.ghCard()
                }
                if !previousDiagnostics.isEmpty {
                    VStack(alignment: .leading, spacing: 10) {
                        GHHeader(title: "Previous installation")
                        Text(previousDiagnostics).font(.system(.caption, design: .monospaced)).foregroundStyle(palette.muted).textSelection(.enabled)
                        Button("Copy diagnostic log") { UIPasteboard.general.string = previousDiagnostics }.buttonStyle(GHActionStyle())
                    }.ghCard()
                }
            }.ghScreen()
        }.background(palette.canvas).ghNavigation().navigationTitle("Package").navigationBarTitleDisplayMode(.inline)
            .task { do { metadata = try IPAMetadata.read(ipa) } catch { self.error = error.localizedDescription } }
            .sheet(isPresented: $showBrowser) {
                if let browserURL { InstallerBrowser(url: browserURL).ignoresSafeArea() }
            }
            .confirmationDialog("Install this signed package?", isPresented: $confirm, titleVisibility: .visible) {
                Button(LocalInstaller.onlineEnabled ? "Install using online manifest" : "Install using local HTTPS") { Task { await install() } }
                Button("Open browser install link") { Task { await install(browser: true) } }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text(LocalInstaller.onlineEnabled ? "The configured HTTPS manifest service receives app metadata and a temporary local URL. The IPA is served over local HTTP, not uploaded. Use trusted Wi-Fi. iOS validates the app signature." : "iOS checks the signature and provisioning profile. Keep the dashboard open until installation finishes.")
            }
    }
    @MainActor private func sign() async {
        busy = true; error = nil; message = nil; signed = nil
        defer { busy = false }
        do { signed = try await Task.detached(priority: .userInitiated) { try LocalSigning.sign(ipa) }.value }
        catch { self.error = error.localizedDescription }
    }
    @MainActor private func install(restarting: Bool = false, browser: Bool = false) async {
        guard let signed, !busy else { return }
        error = nil; busy = true
        defer { busy = false }
        if restarting, let previous = installer {
            previous.stop()
            previousDiagnostics = previous.diagnostics()
            installer = nil
        }
        message = LocalInstaller.onlineEnabled ? "Starting local HTTP delivery and verifying the online manifest…" : "Starting a fresh HTTPS listener and checking both endpoints…"
        do {
            let service = try await LocalInstaller.start(ipa: signed, online: LocalInstaller.onlineEnabled)
            installer = service
            if browser {
                service.markHandoff(method: "browser link")
                browserURL = service.landingURL
                showBrowser = true
                message = "Tap Install / update in the browser page. Return here to check diagnostics."
                return
            }
            service.markHandoff(method: LocalInstaller.onlineEnabled ? "online manifest" : "local HTTPS")
            let opened = await UIApplication.shared.open(service.installURL)
            if !opened { service.stop(); previousDiagnostics = service.diagnostics(); installer = nil; throw APIError.message("iOS declined the installation URL. You can still export the signed IPA.") }
            message = "Installation requested. Stay here while iOS downloads the package. The diagnostics below report incoming requests and transfer progress; iOS determines installation success."
        } catch { self.error = error.localizedDescription; message = "Installation did not start. The signed IPA is still available for export." }
    }
}


private struct InstallerBrowser: UIViewControllerRepresentable {
    let url: URL
    func makeUIViewController(context: Context) -> SFSafariViewController {
        SFSafariViewController(url: url)
    }
    func updateUIViewController(_ uiViewController: SFSafariViewController, context: Context) {}
}
