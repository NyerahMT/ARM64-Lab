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
    init(token: String) { self.token = token }
    private func request(_ path: String, method: String = "GET", body: Data? = nil) throws -> URLRequest {
        guard let url = URL(string: "https://api.github.com" + path), url.host == "api.github.com" else { throw APIError.message("Invalid API path") }
        var r = URLRequest(url: url); r.httpMethod = method; r.httpBody = body
        r.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        r.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        r.setValue("2022-11-28", forHTTPHeaderField: "X-GitHub-Api-Version")
        if body != nil { r.setValue("application/json", forHTTPHeaderField: "Content-Type") }
        return r
    }
    private func validate(_ response: URLResponse, data: Data? = nil) throws {
        guard let h = response as? HTTPURLResponse else { throw APIError.message("Invalid server response") }
        guard (200..<300).contains(h.statusCode) else {
            let message = data.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }?["message"] as? String
            let retry = h.value(forHTTPHeaderField: "Retry-After").map { " Retry after \($0) seconds." } ?? ""
            throw APIError.message("GitHub HTTP \(h.statusCode): \(message ?? HTTPURLResponse.localizedString(forStatusCode: h.statusCode)).\(retry)")
        }
    }
    func get<T: Decodable>(_ path: String, as type: T.Type = T.self) async throws -> T {
        var r = try request(path); let url = r.url!
        if let entry = cache[url] { r.setValue(entry.0, forHTTPHeaderField: "If-None-Match") }
        let (data, response) = try await session.data(for: r)
        let h = response as? HTTPURLResponse
        let bytes: Data
        if h?.statusCode == 304, let entry = cache[url] { bytes = entry.1 }
        else { try validate(response, data: data); bytes = data; if let tag = h?.value(forHTTPHeaderField: "ETag") { cache[url] = (tag, data) } }
        let decoder = JSONDecoder(); decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode(type, from: bytes)
    }
    func repositories() async throws -> [Repository] {
        var all: [Repository] = []; var page = 1
        while true {
            let items: [Repository] = try await get("/user/repos?per_page=100&sort=updated&page=\(page)")
            all += items; if items.count < 100 { return all }; page += 1
        }
    }
    func runs(_ repo: Repository, page: Int = 1) async throws -> [Run] { let p: RunPage = try await get("/repos/\(repo.full_name)/actions/runs?per_page=30&page=\(page)"); return p.workflow_runs }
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
