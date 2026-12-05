import Foundation
import Network
import Security
import UIKit

// Serve only the explicitly selected signed IPA and its manifest. Bind to loopback,
// use a per-session unguessable path, and let iOS validate TLS normally.
final class LocalInstaller: @unchecked Sendable {
    private let listener: NWListener
    private let queue = DispatchQueue(label: "com.nyerahworks.ota")
    private let ipa: URL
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
    @MainActor private static var current: LocalInstaller?
    @MainActor private var backgroundTask: UIBackgroundTaskIdentifier = .invalid

    var manifestURL: URL { URL(string: "https://127.0.0.1:\(port)/\(nonce)/manifest.plist")! }
    var packageURL: URL { URL(string: "https://127.0.0.1:\(port)/\(nonce)/app.ipa")! }
    private func note(_ message: String) {
        logLock.lock(); defer { logLock.unlock() }
        let time = Date().formatted(date: .omitted, time: .standard)
        events.append("\(time)  \(message)")
        if events.count > 100 { events.removeFirst(events.count - 100) }
    }
    func diagnostics() -> String {
        logLock.lock(); defer { logLock.unlock() }
        return (["Listener: \(stopped ? "Stopped" : "Running")",
                 "Manifest requests: \(manifestRequests) · IPA requests: \(packageRequests)",
                 "IPA bytes sent: \(ByteCountFormatter.string(fromByteCount: Int64(clamping: receivedBytes), countStyle: .file))"] + events).joined(separator: "\n")
    }
    private func markStopped() {
        logLock.lock(); stopped = true; logLock.unlock()
        note("Listener stopped")
    }
    @MainActor func stop() {
        if Self.current === self { Self.stopCurrent() }
    }
    func markHandoff() {
        logLock.lock(); handedOff = true; manifestRequests = 0; packageRequests = 0; receivedBytes = 0; logLock.unlock()
        note("Requesting iOS installation")
    }
    private func recordRequest(package: Bool, method: String) {
        logLock.lock()
        let isInstaller = handedOff
        if isInstaller { if package { packageRequests += 1 } else { manifestRequests += 1 } }
        logLock.unlock()
        note("\(isInstaller ? "After handoff" : "Preflight"): \(method) \(package ? "IPA" : "manifest")")
    }
    var installURL: URL {
        var c = URLComponents()
        c.scheme = "itms-services"; c.host = ""; c.path = "/"
        c.queryItems = [URLQueryItem(name: "action", value: "download-manifest"), URLQueryItem(name: "url", value: manifestURL.absoluteString)]
        return c.url!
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
    private init(ipa: URL, identity: SecIdentity) throws {
        self.ipa = ipa
        metadata = try IPAMetadata.read(ipa)
        let tls = NWProtocolTLS.Options()
        guard let local = sec_identity_create(identity) else { throw APIError.message("Cannot create TLS identity.") }
        sec_protocol_options_set_local_identity(tls.securityProtocolOptions, local)
        let params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        params.requiredLocalEndpoint = .hostPort(host: NWEndpoint.Host("127.0.0.1"), port: .any)
        listener = try NWListener(using: params)
    }
    @MainActor static func start(ipa: URL) async throws -> LocalInstaller {
        guard current == nil else { throw APIError.message("Stop the previous local installer first.") }
        guard let data = SigningVault.read("tls"), let secret = SigningVault.read("tlsPassword"),
              let password = String(data: secret, encoding: .utf8) else {
            throw APIError.message("Configure the local HTTPS identity in Signing & installation settings first.")
        }
        let service = try LocalInstaller(ipa: ipa, identity: tlsIdentity(data: data, password: password))
        current = service
        do {
            try await service.listen()
            // Test real system trust, not a custom certificate-validation bypass.
            let session = URLSession(configuration: .ephemeral)
            var request = URLRequest(url: service.manifestURL)
            request.timeoutInterval = 10
            request.cachePolicy = .reloadIgnoringLocalCacheData
            let (manifestBytes, response) = try await session.data(for: request)
            guard (response as? HTTPURLResponse)?.statusCode == 200,
                  let plist = try PropertyListSerialization.propertyList(from: manifestBytes, format: nil) as? [String: Any],
                  let items = plist["items"] as? [[String: Any]], !items.isEmpty else { throw APIError.message("Local HTTPS manifest preflight failed.") }
            var probe = URLRequest(url: service.packageURL, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 10)
            probe.setValue("bytes=0-3", forHTTPHeaderField: "Range")
            let (signature, packageResponse) = try await session.data(for: probe)
            guard (packageResponse as? HTTPURLResponse)?.statusCode == 206,
                  signature == Data([0x50, 0x4b, 0x03, 0x04]) else { throw APIError.message("Local HTTPS package range preflight failed.") }
            service.note("System HTTPS trust, manifest and IPA range preflight passed")
            service.backgroundTask = UIApplication.shared.beginBackgroundTask(withName: "Install signed IPA") {
                Task { @MainActor in
                    guard current === service else { return }
                    service.note("iOS ended background execution")
                    stopCurrent()
                }
            }
            service.queue.asyncAfter(deadline: .now() + 600) {
                Task { @MainActor in if current === service { stopCurrent() } }
            }
            return service
        } catch {
            service.stop()
            throw APIError.message("Local installation could not start: \(error.localizedDescription). Confirm the TLS certificate is trusted and valid for 127.0.0.1.")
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
                            self.note("Loopback HTTPS listener ready on port \(port)")
                            let packageURL = "https://127.0.0.1:\(port)/\(self.nonce)/app.ipa"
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
                        case .ready: self?.note("TLS connection ready")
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
        if path == "/\(nonce)/manifest.plist" {
            recordRequest(package: false, method: String(first[0]))
            reply(c, status: "200 OK", mime: "text/xml", data: manifest, head: head)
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
                self.stream(c, handle: handle, remaining: count)
            })
        } catch { reply(c, status: "500 Internal Server Error", mime: "text/plain", data: Data()) }
    }
    private func stream(_ c: NWConnection, handle: FileHandle, remaining: UInt64) {
        guard remaining > 0 else { try? handle.close(); note("IPA response completed"); finish(c); return }
        do {
            guard let chunk = try handle.read(upToCount: Int(min(remaining, 256 * 1024))), !chunk.isEmpty else { try? handle.close(); c.cancel(); return }
            c.send(content: chunk, completion: .contentProcessed { [weak self] error in
                guard let self else { try? handle.close(); c.cancel(); return }
                if let error { self.note("IPA send failed: \(error.localizedDescription)"); try? handle.close(); c.cancel(); return }
                self.logLock.lock()
                if self.handedOff { self.receivedBytes += UInt64(chunk.count) }
                self.logLock.unlock()
                self.stream(c, handle: handle, remaining: remaining - UInt64(chunk.count))
            })
        } catch { note("IPA read failed: \(error.localizedDescription)"); try? handle.close(); c.cancel() }
    }
}
