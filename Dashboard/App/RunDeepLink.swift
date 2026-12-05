import Foundation

/// A read-only navigation target. No URL can issue workflow controls or install an IPA.
struct RunDeepLink: Hashable, Sendable {
    let owner: String
    let repository: String
    let runID: Int64

    var fullName: String { "\(owner)/\(repository)" }

    private static func validName(_ text: String, limit: Int) -> Bool {
        guard !text.isEmpty, text.utf8.count <= limit, text != ".", text != ".." else { return false }
        return text.utf8.allSatisfy { byte in
            (65...90).contains(byte) || (97...122).contains(byte) || (48...57).contains(byte) ||
            byte == 45 || byte == 95 || byte == 46
        }
    }

    init?(url: URL) {
        guard let parts = URLComponents(url: url, resolvingAgainstBaseURL: false),
              parts.scheme?.lowercased() == "nyerahworks",
              parts.host?.lowercased() == "run",
              parts.user == nil, parts.password == nil, parts.port == nil,
              parts.query == nil, parts.fragment == nil else { return nil }
        // GitHub names do not need percent escapes. Reject encoded separators and traversal.
        let segments = parts.percentEncodedPath.split(separator: "/", omittingEmptySubsequences: false)
        guard segments.count == 4, segments[0].isEmpty else { return nil }
        let owner = String(segments[1]), repository = String(segments[2]), digits = String(segments[3])
        guard Self.validName(owner, limit: 39), Self.validName(repository, limit: 100),
              !digits.isEmpty, digits.utf8.allSatisfy({ (48...57).contains($0) }),
              let runID = Int64(digits), runID > 0 else { return nil }
        self.owner = owner; self.repository = repository; self.runID = runID
    }

    static func url(repository: String, runID: Int64) -> URL? {
        guard let url = URL(string: "nyerahworks://run/\(repository)/\(runID)"), RunDeepLink(url: url) != nil else { return nil }
        return url
    }
}
