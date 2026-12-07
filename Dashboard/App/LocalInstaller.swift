import Foundation
import Network
import Security
import UIKit
import Darwin

// Serve only the explicitly selected signed IPA and its manifest. Bind to loopback,
// use a per-session unguessable path, and let iOS validate TLS normally.
final class LocalInstaller: @unchecked Sendable {
    private let listener: NWListener
    private let queue = DispatchQueue(label: "com.nyerahworks.ota")
    private let ipa: URL
    private let hostname: String
    private let online: Bool
    private var selfUpdate = false
    private var remoteManifest: URL?
    private let metadata: IPAMetadata
    private let nonce = UUID().uuidString
    private var port: UInt16 = 0
    private var connections: [ObjectIdentifier: NWConnection] = [:]
    private var manifest = Data()
    private let logLock = NSLock()
    private var events: [String] = []
    private var handedOff = false
    private var stopped = false
    private var receivedBytes: UInt64 = 0
    private var manifestRequests = 0
    private var packageRequests = 0
    private var fullDeliveryCompleted = false
    @MainActor private static var current: LocalInstaller?
    @MainActor private var backgroundTask: UIBackgroundTaskIdentifier = .invalid

    static let onlineKey = "onlineInstallerEnabled"
    static let onlineLoopbackKey = "onlineInstallerLoopback"
    static let manifestServerKey = "onlineManifestServer"
    static var onlineEnabled: Bool { UserDefaults.standard.object(forKey: onlineKey) as? Bool ?? true }
    static var onlineLoopback: Bool { UserDefaults.standard.bool(forKey: onlineLoopbackKey) }
    static var manifestServer: String { UserDefaults.standard.string(forKey: manifestServerKey) ?? "https://api.palera.in" }
    static let hostnameKey = "localInstallerHostname"

    static func validatedManifestServer(_ input: String) throws -> URL {
        guard var parts = URLComponents(string: input.trimmingCharacters(in: .whitespacesAndNewlines)),
              parts.scheme?.lowercased() == "https", let host = parts.host, !host.isEmpty,
              parts.user == nil, parts.password == nil, parts.query == nil, parts.fragment == nil,
              parts.path.isEmpty || parts.path == "/" || parts.path == "/genPlist" else {
            throw APIError.message("Use an HTTPS server origin or its /genPlist endpoint.")
        }
        parts.path = "/genPlist"
        guard let url = parts.url else { throw APIError.message("Invalid manifest server URL.") }
        return url
    }
    private static func wifiIPv4() -> String? {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return nil }
        defer { freeifaddrs(first) }
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let entry = cursor {
            let info = entry.pointee
            if let address = info.ifa_addr,
               String(cString: info.ifa_name) == "en0",
               address.pointee.sa_family == UInt8(AF_INET),
               (info.ifa_flags & UInt32(IFF_UP)) != 0 {
                var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(address, socklen_t(address.pointee.sa_len), &buffer, socklen_t(buffer.count), nil, 0, NI_NUMERICHOST) == 0 {
                    let ip = String(cString: buffer)
                    let octets = ip.split(separator: ".").compactMap { UInt8($0) }
                    // Restrict unencrypted delivery to private Wi-Fi, not cellular or publicly routed interfaces.
                    if octets.count == 4 && (octets[0] == 10 || (octets[0] == 172 && (16...31).contains(octets[1])) || (octets[0] == 192 && octets[1] == 168)) { return ip }
                }
            }
            cursor = info.ifa_next
        }
        return nil
    }
    private func onlineManifestURL() throws -> URL {
        let base = try Self.validatedManifestServer(Self.manifestServer)
        guard var parts = URLComponents(url: base, resolvingAgainstBaseURL: false) else { throw APIError.message("Invalid manifest endpoint.") }
        parts.queryItems = [
            URLQueryItem(name: "bundleid", value: metadata.identifier),
            URLQueryItem(name: "name", value: metadata.title),
            URLQueryItem(name: "version", value: metadata.version),
            URLQueryItem(name: "fetchurl", value: packageURL.absoluteString)
        ]
        guard let url = parts.url else { throw APIError.message("Unable to encode manifest request.") }
        return url
    }
    private func validateOnlineManifest(_ bytes: Data) throws {
        guard bytes.count <= 128 * 1024,
              let root = try PropertyListSerialization.propertyList(from: bytes, format: nil) as? [String: Any],
              let items = root["items"] as? [[String: Any]], items.count == 1,
              let item = items.first,
              let assets = item["assets"] as? [[String: Any]], assets.count == 1,
              let asset = assets.first, asset["kind"] as? String == "software-package",
              asset["url"] as? String == packageURL.absoluteString,
              let values = item["metadata"] as? [String: Any],
              values["bundle-identifier"] as? String == metadata.identifier,
              values["bundle-version"] as? String == metadata.version,
              values["kind"] as? String == "software",
              values["title"] as? String == metadata.title else {
            throw APIError.message("Manifest service returned unexpected metadata or a different package URL. Installation stopped.")
        }
    }
    static var configuredHostname: String {
        UserDefaults.standard.string(forKey: hostnameKey) ?? "127.0.0.1"
    }
    static func validatedHostname(_ input: String) throws -> String {
        let host = input.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !host.isEmpty, host.count <= 253, host.split(separator: ".", omittingEmptySubsequences: false).allSatisfy({ label in
            !label.isEmpty && label.count <= 63 && !label.hasPrefix("-") && !label.hasSuffix("-") &&
            label.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
        }) else { throw APIError.message("Enter only a hostname, such as localhost or a domain you control. Do not include a URL, port or path.") }
        return host
    }
    private static func verifyLoopback(_ hostname: String) throws {
        if hostname == "127.0.0.1" || hostname == "localhost" { return }
        var result: UnsafeMutablePointer<addrinfo>?
        let code = getaddrinfo(hostname, nil, nil, &result)
        guard code == 0, let first = result else { throw APIError.message("The installer hostname did not resolve. Configure its DNS to point only to loopback.") }
        defer { freeaddrinfo(first) }
        var cursor: UnsafeMutablePointer<addrinfo>? = first
        var hasIPv4 = false
        while let entry = cursor {
            let info = entry.pointee
            if info.ai_family == AF_INET || info.ai_family == AF_INET6 {
                var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                let status = getnameinfo(info.ai_addr, info.ai_addrlen, &buffer, socklen_t(buffer.count), nil, 0, NI_NUMERICHOST)
                guard status == 0 else { throw APIError.message("Unable to validate the resolved address.") }
                let address = String(cString: buffer)
                guard address == "127.0.0.1" || address == "::1" else { throw APIError.message("Installer hostname resolves outside this phone. Only loopback DNS records are permitted.") }
                if address == "127.0.0.1" { hasIPv4 = true }
            }
            cursor = info.ai_next
        }
        guard hasIPv4 else { throw APIError.message("The installer hostname requires an IPv4 A record of 127.0.0.1.") }
    }
    private func endpoint(_ file: String) -> URL {
        var parts = URLComponents()
        parts.scheme = online ? "http" : "https"; parts.host = hostname; parts.port = Int(port)
        parts.path = "/\(nonce)/\(file)"
        return parts.url!
    }
    var manifestURL: URL { remoteManifest ?? endpoint("manifest.plist") }
    var packageURL: URL { endpoint("app.ipa") }
    var landingURL: URL { endpoint("install.html") }
    private func note(_ message: String) {
        logLock.lock(); defer { logLock.unlock() }
        let time = Date().formatted(date: .omitted, time: .standard)
        events.append("\(time)  \(message)")
        if events.count > 100 { events.removeFirst(events.count - 100) }
    }
    func diagnostics() -> String {
        logLock.lock(); defer { logLock.unlock() }
        return (["Listener: \(stopped ? "Stopped" : "Running")", "Delivery: \(online ? "Online manifest / local HTTP" : "Local HTTPS")", "Package host: \(hostname)",
                 "Manifest requests: \(manifestRequests) · IPA requests: \(packageRequests)",
                 "IPA bytes sent: \(ByteCountFormatter.string(fromByteCount: Int64(clamping: receivedBytes), countStyle: .file))"] + events).joined(separator: "\n")
    }
    func deliverySnapshot() -> (sent: UInt64, total: UInt64, complete: Bool, stopped: Bool) {
        let size = (try? FileManager.default.attributesOfItem(atPath: ipa.path)[.size] as? NSNumber)?.uint64Value ?? 0
        logLock.lock(); defer { logLock.unlock() }
        return (receivedBytes, size, fullDeliveryCompleted, stopped)
    }
    private func markStopped() {
        logLock.lock(); stopped = true; logLock.unlock()
        note("Listener stopped")
        if selfUpdate { UpdateJournal.record("Listener stopped") }
    }
    @MainActor func stop() {
        if Self.current === self { Self.stopCurrent() }
    }
    func markHandoff(method: String = "Direct") {
        logLock.lock(); handedOff = true; manifestRequests = 0; packageRequests = 0; receivedBytes = 0; fullDeliveryCompleted = false; logLock.unlock()
        note("Requesting iOS installation via \(method)")
    }
    private func recordRequest(package: Bool, method: String) {
        logLock.lock()
        let isInstaller = handedOff
        if isInstaller { if package { packageRequests += 1 } else { manifestRequests += 1 } }
        logLock.unlock()
        note("\(isInstaller ? "After handoff" : "Preflight"): \(method) \(package ? "IPA" : "manifest")")
        if selfUpdate && isInstaller { UpdateJournal.record("Installer request: \(method) \(package ? "IPA" : "manifest")") }
    }
    var installURL: URL {
        // Use Apple's documented no-path URL form; encode the nested manifest URL once.
        let unreserved = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
        let encoded = manifestURL.absoluteString.addingPercentEncoding(withAllowedCharacters: unreserved)!
        return URL(string: "itms-services://?action=download-manifest&url=\(encoded)")!
    }
    private var landingPage: Data {
        let href = installURL.absoluteString.replacingOccurrences(of: "&", with: "&amp;")
        return Data("""
        <!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
        <title>NyerahWorks local installation</title>
        <style>body{font:17px -apple-system,sans-serif;background:#0d1117;color:#e6edf3;padding:24px;max-width:480px;margin:auto}a{display:block;padding:16px;border-radius:9px;background:#238636;color:white;text-align:center;text-decoration:none;font-weight:600}p{color:#a0aab6;line-height:1.5}</style>
        <h1>Install signed app</h1><p>This package is hosted on your phone. iOS will validate its signature and provisioning profile.</p>
        <a href="\(href)">Install / update</a><p>Return to the dashboard to see delivery diagnostics.</p></html>
        """.utf8)
    }
    static func tlsIdentity(data: Data, password: String) throws -> SecIdentity {
        var items: CFArray?
        let status = SecPKCS12Import(data as CFData, [kSecImportExportPassphrase as String: password] as CFDictionary, &items)
        guard status == errSecSuccess,
              let entries = items as? [[String: Any]],
              let value = entries.first?[kSecImportItemIdentity as String],
              CFGetTypeID(value as CFTypeRef) == SecIdentityGetTypeID() else {
            throw APIError.message("TLS PKCS#12 import failed (\(status)).")
        }
        return value as! SecIdentity
    }
    private init(ipa: URL, identity: SecIdentity?, hostname: String, online: Bool) throws {
        self.ipa = ipa
        self.hostname = hostname
        self.online = online
        metadata = try IPAMetadata.read(ipa)
        let params: NWParameters
        if let identity {
            let tls = NWProtocolTLS.Options()
            guard let local = sec_identity_create(identity) else { throw APIError.message("Cannot create TLS identity.") }
            sec_protocol_options_set_local_identity(tls.securityProtocolOptions, local)
            params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        } else {
            params = NWParameters.tcp
        }
        params.requiredLocalEndpoint = .hostPort(host: NWEndpoint.Host(online ? hostname : "127.0.0.1"), port: .any)
        listener = try NWListener(using: params)
    }
    @MainActor static func start(ipa: URL, online: Bool = false, selfUpdate: Bool = false) async throws -> LocalInstaller {
        guard current == nil else { throw APIError.message("Stop the previous local installer first.") }
        let hostname: String
        let identity: SecIdentity?
        if online {
            _ = try validatedManifestServer(manifestServer)
            hostname = onlineLoopback ? "127.0.0.1" : (wifiIPv4() ?? "127.0.0.1")
            identity = nil
        } else {
            guard let data = SigningVault.read("tls"), let secret = SigningVault.read("tlsPassword"),
                  let password = String(data: secret, encoding: .utf8) else {
                throw APIError.message("Configure the local HTTPS identity in Signing & installation settings first.")
            }
            hostname = try validatedHostname(configuredHostname)
            try await Task.detached(priority: .userInitiated) { try verifyLoopback(hostname) }.value
            identity = try tlsIdentity(data: data, password: password)
        }
        guard current == nil else { throw APIError.message("Another installer started during validation.") }
        let service = try LocalInstaller(ipa: ipa, identity: identity, hostname: hostname, online: online)
        service.selfUpdate = selfUpdate
        current = service
        do {
            try await service.listen()
            let session = URLSession(configuration: .ephemeral, delegate: LocalPreflightRedirectGuard(), delegateQueue: nil)
            defer { session.finishTasksAndInvalidate() }
            var probe = URLRequest(url: service.packageURL, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
            probe.setValue("bytes=0-3", forHTTPHeaderField: "Range")
            let (signature, packageResponse) = try await session.data(for: probe)
            guard (packageResponse as? HTTPURLResponse)?.statusCode == 206,
                  signature == Data([0x50, 0x4b, 0x03, 0x04]) else { throw APIError.message("Local package range preflight failed.") }
            service.note("Local IPA range preflight passed")
            if online { service.remoteManifest = try service.onlineManifestURL() }
            let request = URLRequest(url: service.manifestURL, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 15)
            let (manifestBytes, response) = try await session.data(for: request)
            guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw APIError.message("Manifest server returned HTTP \((response as? HTTPURLResponse)?.statusCode ?? 0).") }
            if online {
                try service.validateOnlineManifest(manifestBytes)
                service.note("Remote HTTPS manifest verified; package URL and metadata match")
            } else {
                guard let plist = try PropertyListSerialization.propertyList(from: manifestBytes, format: nil) as? [String: Any],
                      let items = plist["items"] as? [[String: Any]], !items.isEmpty else { throw APIError.message("Local HTTPS manifest preflight failed.") }
            }
            let landing = URLRequest(url: service.landingURL, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
            let (page, landingResponse) = try await session.data(for: landing)
            guard (landingResponse as? HTTPURLResponse)?.statusCode == 200, page == service.landingPage else { throw APIError.message("Local installation page preflight failed.") }
            service.note("Manifest and installation page preflight passed")
            if selfUpdate { UpdateJournal.record("Local range, manifest and installation-page preflight passed") }
            service.backgroundTask = UIApplication.shared.beginBackgroundTask(withName: "Install signed IPA") {
                Task { @MainActor in
                    guard current === service else { return }
                    service.note("iOS ended background execution")
                    if service.selfUpdate { UpdateJournal.record("iOS ended background execution before installer shutdown") }
                    stopCurrent()
                }
            }
            service.queue.asyncAfter(deadline: .now() + (online ? 180 : 600)) {
                Task { @MainActor in if current === service { stopCurrent() } }
            }
            return service
        } catch {
            service.stop()
            let advice = online ? "Check Wi-Fi, local network permission and the manifest service. The signed file is still available." : "Confirm TLS trust and that the certificate covers \(hostname)."
            throw APIError.message("Installation preflight failed: \(error.localizedDescription). \(advice)")
        }
    }
    @MainActor static func stopCurrent() {
        guard let service = current else { return }
        current = nil
        service.markStopped()
        service.queue.async {
            service.listener.cancel()
            for connection in service.connections.values { connection.cancel() }
            service.connections.removeAll()
        }
        if service.backgroundTask != .invalid {
            UIApplication.shared.endBackgroundTask(service.backgroundTask)
            service.backgroundTask = .invalid
        }
    }
    private func listen() async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            queue.async {
                var finished = false
                self.listener.stateUpdateHandler = { state in
                    if finished {
                        if case .failed(let error) = state { self.note("Listener failed: \(error.localizedDescription)") }
                        return
                    }
                    switch state {
                    case .ready:
                        do {
                            guard let port = self.listener.port?.rawValue else { throw APIError.message("Missing local port.") }
                            self.port = port
                            self.note("\(self.online ? "Local HTTP" : "Loopback HTTPS") listener ready on port \(port), host \(self.hostname)")
                            let packageURL = self.packageURL.absoluteString
                            let item: [String: Any] = [
                                "assets": [["kind": "software-package", "url": packageURL]],
                                "metadata": ["bundle-identifier": self.metadata.identifier, "bundle-version": self.metadata.version, "kind": "software", "title": self.metadata.title]
                            ]
                            self.manifest = try PropertyListSerialization.data(fromPropertyList: ["items": [item]], format: .xml, options: 0)
                            finished = true; continuation.resume()
                        } catch { finished = true; continuation.resume(throwing: error) }
                    case .failed(let error): finished = true; continuation.resume(throwing: error)
                    case .cancelled: finished = true; continuation.resume(throwing: APIError.message("Local listener cancelled."))
                    default: break
                    }
                }
                self.listener.newConnectionHandler = { [weak self] connection in
                    guard let self else { connection.cancel(); return }
                    self.note("Incoming TCP connection")
                    let id = ObjectIdentifier(connection)
                    self.connections[id] = connection
                    connection.stateUpdateHandler = { [weak self] state in
                        switch state {
                        case .ready: if let self { self.note(self.online ? "HTTP connection ready" : "TLS connection ready") }
                        case .failed(let error):
                            self?.note("Connection failed: \(error.localizedDescription)")
                            self?.connections.removeValue(forKey: id)
                        case .cancelled: self?.connections.removeValue(forKey: id)
                        case .waiting(let error): self?.note("Connection waiting: \(error.localizedDescription)")
                        default: break
                        }
                    }
                    connection.start(queue: self.queue)
                    self.receive(connection, buffer: Data())
                }
                self.listener.start(queue: self.queue)
                self.queue.asyncAfter(deadline: .now() + 10) {
                    if !finished { finished = true; continuation.resume(throwing: APIError.message("Local listener timed out.")); self.listener.cancel() }
                }
            }
        }
    }
    private func receive(_ connection: NWConnection, buffer: Data) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] data, _, complete, error in
            guard let self else { connection.cancel(); return }
            if let error { self.note("Receive failed: \(error.localizedDescription)"); connection.cancel(); return }
            var bytes = buffer
            if let data { bytes.append(data) }
            guard bytes.count <= 32768 else { self.reply(connection, status: "431 Request Header Fields Too Large", mime: "text/plain", data: Data()); return }
            if let end = bytes.range(of: Data("\r\n\r\n".utf8)), let header = String(data: bytes[..<end.lowerBound], encoding: .utf8) {
                self.handle(connection, header: header)
            } else if complete { connection.cancel() }
            else { self.receive(connection, buffer: bytes) }
        }
    }
    private func handle(_ c: NWConnection, header: String) {
        let lines = header.components(separatedBy: "\r\n")
        let first = lines.first?.split(separator: " ") ?? []
        guard first.count == 3, first[0] == "GET" || first[0] == "HEAD" else {
            reply(c, status: "405 Method Not Allowed", mime: "text/plain", data: Data()); return
        }
        let head = first[0] == "HEAD"
        let path = String(first[1])
        if !online && path == "/\(nonce)/manifest.plist" {
            recordRequest(package: false, method: String(first[0]))
            reply(c, status: "200 OK", mime: "text/xml", data: manifest, head: head)
        } else if path == "/\(nonce)/install.html" {
            note("Installation page requested")
            reply(c, status: "200 OK", mime: "text/html; charset=utf-8", data: landingPage, head: head)
        } else if path == "/\(nonce)/app.ipa" {
            recordRequest(package: true, method: String(first[0]))
            serveIPA(c, headers: lines, head: head)
        } else {
            reply(c, status: "404 Not Found", mime: "text/plain", data: Data())
        }
    }
    private func responseHeader(_ status: String, _ mime: String, _ count: UInt64, extra: String = "") -> Data {
        Data("HTTP/1.1 \(status)\r\nContent-Type: \(mime)\r\nContent-Length: \(count)\r\nConnection: close\r\nCache-Control: no-store\r\n\(extra)\r\n".utf8)
    }
    private func reply(_ c: NWConnection, status: String, mime: String, data: Data, head: Bool = false) {
        var bytes = responseHeader(status, mime, UInt64(data.count))
        if !head { bytes.append(data) }
        c.send(content: bytes, completion: .contentProcessed { [weak self] error in
            guard let self else { c.cancel(); return }
            if let error { self.note("Response failed: \(error.localizedDescription)"); c.cancel(); return }
            self.finish(c)
        })
    }
    private func finish(_ c: NWConnection) {
        // Finish the stream rather than cancelling while the TLS response is still being delivered.
        c.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { [weak self] error in
            if let error { self?.note("Response shutdown: \(error.localizedDescription)") }
            // Allow the peer to consume the response and close its connection.
            self?.queue.asyncAfter(deadline: .now() + 2) { c.cancel() }
        })
    }
    private func serveIPA(_ c: NWConnection, headers: [String], head: Bool) {
        do {
            let handle = try FileHandle(forReadingFrom: ipa)
            let total = try handle.seekToEnd()
            guard total > 0 else { try? handle.close(); reply(c, status: "404 Not Found", mime: "text/plain", data: Data()); return }
            var start: UInt64 = 0, end = total - 1, partial = false
            if let line = headers.first(where: { $0.lowercased().hasPrefix("range:") }) {
                let value = line.dropFirst(6).trimmingCharacters(in: .whitespaces)
                let bounds = value.hasPrefix("bytes=") ? value.dropFirst(6).split(separator: "-", omittingEmptySubsequences: false) : []
                if bounds.count == 2, let low = UInt64(bounds[0]), low < total,
                   bounds[1].isEmpty || UInt64(bounds[1]) != nil {
                    start = low; end = min(UInt64(bounds[1]) ?? total - 1, total - 1); partial = true
                } else if bounds.count == 2, bounds[0].isEmpty, let suffix = UInt64(bounds[1]), suffix > 0 {
                    start = total - min(total, suffix); partial = true
                } else {
                    try? handle.close(); c.send(content: responseHeader("416 Range Not Satisfiable", "text/plain", 0, extra: "Content-Range: bytes */\(total)\r\n"), completion: .contentProcessed { _ in c.cancel() }); return
                }
            }
            guard end >= start else { try? handle.close(); reply(c, status: "416 Range Not Satisfiable", mime: "text/plain", data: Data()); return }
            try handle.seek(toOffset: start)
            let count = end - start + 1
            let extra = "Accept-Ranges: bytes\r\n" + (partial ? "Content-Range: bytes \(start)-\(end)/\(total)\r\n" : "")
            c.send(content: responseHeader(partial ? "206 Partial Content" : "200 OK", "application/octet-stream", count, extra: extra), completion: .contentProcessed { [weak self] error in
                guard let self else { try? handle.close(); c.cancel(); return }
                if let error { self.note("IPA response header failed: \(error.localizedDescription)"); try? handle.close(); c.cancel(); return }
                if head { try? handle.close(); self.finish(c); return }
                self.stream(c, handle: handle, remaining: count, fullPackage: start == 0 && count == total)
            })
        } catch { reply(c, status: "500 Internal Server Error", mime: "text/plain", data: Data()) }
    }
    private func stream(_ c: NWConnection, handle: FileHandle, remaining: UInt64, fullPackage: Bool) {
        guard remaining > 0 else {
            try? handle.close()
            logLock.lock()
            if handedOff && fullPackage { fullDeliveryCompleted = true }
            logLock.unlock()
            note("IPA response completed")
            if selfUpdate && fullPackage { UpdateJournal.record("Full IPA response completed; iOS installation result unknown") }
            finish(c); return
        }
        do {
            guard let chunk = try handle.read(upToCount: Int(min(remaining, 256 * 1024))), !chunk.isEmpty else { try? handle.close(); c.cancel(); return }
            c.send(content: chunk, completion: .contentProcessed { [weak self] error in
                guard let self else { try? handle.close(); c.cancel(); return }
                if let error { self.note("IPA send failed: \(error.localizedDescription)"); if self.selfUpdate { UpdateJournal.record("IPA transmission failed") }; try? handle.close(); c.cancel(); return }
                self.logLock.lock()
                if self.handedOff { self.receivedBytes += UInt64(chunk.count) }
                self.logLock.unlock()
                self.stream(c, handle: handle, remaining: remaining - UInt64(chunk.count), fullPackage: fullPackage)
            })
        } catch { note("IPA read failed: \(error.localizedDescription)"); try? handle.close(); c.cancel() }
    }
}


// Preflight may not follow redirects to another host, even if DNS was misconfigured.
private final class LocalPreflightRedirectGuard: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
