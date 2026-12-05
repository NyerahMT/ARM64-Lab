import Foundation
import ZIPFoundation
import CryptoKit

struct ExportedFile: Identifiable { let url: URL; var id: URL { url } }
enum ArtifactFiles {
    static func unpack(_ downloaded: URL, artifact: Artifact) throws -> [ExportedFile] {
        defer { try? FileManager.default.removeItem(at: downloaded) }
        if let digest = artifact.digest, digest.hasPrefix("sha256:") {
            let handle = try FileHandle(forReadingFrom: downloaded); defer { try? handle.close() }
            var hash = SHA256()
            while let data = try handle.read(upToCount: 1024 * 1024), !data.isEmpty { hash.update(data: data) }
            let actual = hash.finalize().map { String(format: "%02x", $0) }.joined()
            guard actual == String(digest.dropFirst(7)).lowercased() else { throw APIError.message("Artifact SHA-256 mismatch") }
        }
        let base = FileManager.default.temporaryDirectory.appendingPathComponent("Exports/\(UUID().uuidString)", isDirectory:true)
        try FileManager.default.createDirectory(at:base,withIntermediateDirectories:true)
        let archive = try Archive(url:downloaded,accessMode:.read)
        if archive.contains(where: { $0.path.hasPrefix("Payload/") && $0.path.contains(".app/") }) {
            let name = (artifact.name as NSString).lastPathComponent
            let target = base.appendingPathComponent(name.lowercased().hasSuffix(".ipa") ? name : name + ".ipa")
            try FileManager.default.copyItem(at:downloaded,to:target); return [ExportedFile(url:target)]
        }
        var files: [ExportedFile] = []
        for entry in archive where entry.type == .file {
            let parts = entry.path.split(separator:"/")
            guard !entry.path.hasPrefix("/"), !parts.contains(".."), !entry.path.contains("\\"), let name = parts.last else { continue }
            let target = base.appendingPathComponent("\(files.count)",isDirectory:true)
            try FileManager.default.createDirectory(at:target,withIntermediateDirectories:true)
            let output = target.appendingPathComponent(String(name))
            _ = try archive.extract(entry,to:output)
            files.append(ExportedFile(url:output))
        }
        guard !files.isEmpty else { throw APIError.message("No downloadable files in artifact") }
        return files.sorted { ($0.url.pathExtension.lowercased() == "ipa" ? 0 : 1) < ($1.url.pathExtension.lowercased() == "ipa" ? 0 : 1) }
    }
}
