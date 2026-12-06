import Foundation
import Security

enum Vault {
    static let service = "com.nyerahworks.dashboard.github"
    static var query: [String: Any] { [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: "token"] }
    static func read() -> String {
        var q = query; q[kSecReturnData as String] = true; q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &result) == errSecSuccess, let data = result as? Data else { return "" }
        return String(data: data, encoding: .utf8) ?? ""
    }
    static func save(_ token: String) throws {
        if token.isEmpty { let status = SecItemDelete(query as CFDictionary); guard status == errSecSuccess || status == errSecItemNotFound else { throw APIError.message("Keychain error \(status)") }; return }
        let data = Data(token.utf8)
        let status = SecItemUpdate(query as CFDictionary, [kSecValueData as String: data] as CFDictionary)
        if status == errSecSuccess { return }
        guard status == errSecItemNotFound else { throw APIError.message("Keychain error \(status)") }
        var q = query; q[kSecValueData as String] = data; q[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let added = SecItemAdd(q as CFDictionary, nil)
        guard added == errSecSuccess else { throw APIError.message("Keychain error \(added)") }
    }
}
enum APIError: LocalizedError {
    case message(String)
    var errorDescription: String? { switch self { case .message(let message): return message } }
}
final class RedirectGuard: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        guard request.url?.scheme == "https" else { completionHandler(nil); return }
        var clean = request
        if request.url?.host != "api.github.com" { clean.setValue(nil, forHTTPHeaderField: "Authorization") }
        completionHandler(clean)
    }
}
actor GitHub {
    let token: String
    private let session = URLSession(configuration: .ephemeral, delegate: RedirectGuard(), delegateQueue: nil)
    private var cache: [URL: (String, Data)] = [:]
    private var requestSequence: UInt64 = 0
    private var latestSequence: [URL: UInt64] = [:]
    private var remaining: Int?
    private var resetAt: Date?
    private var blockedUntil: Date?

    func pollDelay(base: Double, requests: Int = 1) -> Double {
        let now = Date()
        let pause = max(0, blockedUntil?.timeIntervalSince(now) ?? 0)
        guard let remaining, let resetAt, resetAt > now else { return max(base, pause) }
        // Leave headroom for other views and workflow controls.
        let budget = Double(max(1, remaining - 50))
        let paced = resetAt.timeIntervalSince(now) * Double(max(1, requests)) / (budget * 0.65)
        return max(base, pause, paced)
    }
    private func observe(_ h: HTTPURLResponse, data: Data? = nil) {
        if let value = h.value(forHTTPHeaderField: "X-RateLimit-Remaining").flatMap(Int.init) { remaining = value }
        if let value = h.value(forHTTPHeaderField: "X-RateLimit-Reset").flatMap(Double.init) { resetAt = Date(timeIntervalSince1970: value) }
        let message = data.flatMap { String(data: $0, encoding: .utf8) }?.lowercased() ?? ""
        if h.statusCode == 429 || (h.statusCode == 403 && (remaining == 0 || h.value(forHTTPHeaderField: "Retry-After") != nil || message.contains("rate limit"))) {
            let retry = h.value(forHTTPHeaderField: "Retry-After").flatMap(Double.init)
            let delay = retry ?? (remaining == 0 ? max(60, resetAt?.timeIntervalSinceNow ?? 60) : 60)
            blockedUntil = max(blockedUntil ?? .distantPast, Date().addingTimeInterval(max(1, delay)))
        }
    }
    init(token: String) { self.token = token }
    private func request(_ path: String, method: String = "GET", body: Data? = nil) throws -> URLRequest {
        guard let url = URL(string: "https://api.github.com" + path), url.host == "api.github.com" else { throw APIError.message("Invalid API path") }
        var r = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 20); r.httpMethod = method; r.httpBody = body
        r.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        r.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        r.setValue("2022-11-28", forHTTPHeaderField: "X-GitHub-Api-Version")
        if body != nil { r.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        return r
    }
    private func validate(_ response: URLResponse, data: Data? = nil) throws {
        guard let h = response as? HTTPURLResponse else { throw APIError.message("Invalid server response") }
        observe(h, data: data)
        guard (200..<300).contains(h.statusCode) else {
            let message = data.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }?["message"] as? String
            let retry = h.value(forHTTPHeaderField: "Retry-After").map { " Retry after \($0) seconds." } ?? ""
            throw APIError.message("GitHub HTTP \(h.statusCode): \(message ?? HTTPURLResponse.localizedString(forStatusCode: h.statusCode)).\(retry)")
        }
    }
    func get<T: Decodable>(_ path: String, as type: T.Type = T.self) async throws -> T {
        if let blockedUntil, blockedUntil > Date() {
            throw APIError.message("GitHub rate limit: retry in \(Int(ceil(blockedUntil.timeIntervalSinceNow)))s.")
        }
        var r = try request(path); let url = r.url!
        // Explicit network revalidation; never let URLSession silently return a local response.
        r.setValue("no-cache", forHTTPHeaderField: "Cache-Control")
        let sentCache = cache[url]
        if let entry = sentCache { r.setValue(entry.0, forHTTPHeaderField: "If-None-Match") }
        requestSequence &+= 1
        let sequence = requestSequence
        latestSequence[url] = sequence
        let (data, response) = try await session.data(for: r)
        try Task.checkCancellation()
        let h = response as? HTTPURLResponse
        let bytes: Data
        if let h, h.statusCode == 304, let entry = sentCache {
            observe(h)
            bytes = entry.1
        } else {
            try validate(response, data: data); bytes = data
            if latestSequence[url] == sequence {
                if let tag = h?.value(forHTTPHeaderField: "ETag") { cache[url] = (tag, data) }
                else { cache.removeValue(forKey: url) }
            }
        }
        let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode(type, from: bytes)
    }
    func repository(fullName: String) async throws -> Repository {
        // Only RunDeepLink-validated owner/repo names reach this method.
        try await get("/repos/\(fullName)")
    }
    func repositories() async throws -> [Repository] {
        var all: [Repository] = []; var page = 1
        while true {
            let items: [Repository] = try await get("/user/repos?per_page=100&sort=updated&page=\(page)")
            all += items; if items.count < 100 { return all }; page += 1
        }
    }
    func runs(_ repo: Repository, page: Int = 1) async throws -> [Run] { let p: RunPage = try await get("/repos/\(repo.full_name)/actions/runs?per_page=30&page=\(page)"); return p.workflow_runs }
    func dashboardReleaseRuns(_ repo: Repository) async throws -> [Run] {
        let result: RunPage = try await get("/repos/\(repo.full_name)/actions/workflows/dashboard-ios.yml/runs?branch=dashboard-ios&status=success&per_page=10")
        return result.workflow_runs
    }
    func run(_ repo: Repository, _ id: Int64) async throws -> Run { try await get("/repos/\(repo.full_name)/actions/runs/\(id)") }
    func jobs(_ repo: Repository, _ id: Int64) async throws -> [Job] {
        var all: [Job] = []; var page = 1
        while true { let p: JobPage = try await get("/repos/\(repo.full_name)/actions/runs/\(id)/jobs?filter=latest&per_page=100&page=\(page)"); all += p.jobs; if p.jobs.count < 100 { return all }; page += 1 }
    }
    func artifacts(_ repo: Repository, _ id: Int64) async throws -> [Artifact] { var all: [Artifact] = []; var page = 1; while true { let p: ArtifactPage = try await get("/repos/\(repo.full_name)/actions/runs/\(id)/artifacts?per_page=100&page=\(page)"); all += p.artifacts; if p.artifacts.count < 100 { return all }; page += 1 } }
    func runners(_ repo: Repository) async throws -> [Runner] { let p: RunnerPage = try await get("/repos/\(repo.full_name)/actions/runners?per_page=100"); return p.runners }
    func workflows(_ repo: Repository) async throws -> [Workflow] { let p: WorkflowPage = try await get("/repos/\(repo.full_name)/actions/workflows?per_page=100"); return p.workflows }
    func control(_ repo: Repository, _ run: Run, _ action: String) async throws {
        let r = try request("/repos/\(repo.full_name)/actions/runs/\(run.id)/\(action)", method: "POST"); let (d,h) = try await session.data(for: r); try validate(h, data: d)
    }
    func dispatch(_ repo: Repository, _ workflow: Workflow, ref: String, inputs: [String:String]) async throws {
        let body = try JSONSerialization.data(withJSONObject: ["ref":ref,"inputs":inputs]); let r = try request("/repos/\(repo.full_name)/actions/workflows/\(workflow.id)/dispatches", method: "POST", body: body); let (d,h) = try await session.data(for: r); try validate(h, data: d)
    }
    func log(_ repo: Repository, _ job: Job) async throws -> String { let r = try request("/repos/\(repo.full_name)/actions/jobs/\(job.id)/logs"); let (d,h) = try await session.data(for:r); try validate(h,data:d); return String(decoding:d,as:UTF8.self) }
    func download(_ repo: Repository, _ artifact: Artifact) async throws -> URL {
        let r = try request("/repos/\(repo.full_name)/actions/artifacts/\(artifact.id)/zip")
        let (temp,h) = try await session.download(for:r); try validate(h)
        let dest = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.moveItem(at:temp,to:dest); return dest
    }
}
