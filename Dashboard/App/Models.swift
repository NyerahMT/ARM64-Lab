import Foundation

struct Repository: Codable, Identifiable, Hashable {
    let id: Int64
    let name: String
    let full_name: String
    let `private`: Bool
    let default_branch: String
}
struct Run: Codable, Identifiable, Hashable {
    let id: Int64
    let name: String?
    let display_title: String?
    let run_number: Int
    let run_attempt: Int?
    let head_branch: String?
    let status: String
    let conclusion: String?
    let created_at: Date
    let updated_at: Date
    let run_started_at: Date?
    let html_url: URL
    var active: Bool { status != "completed" }
    var title: String { name ?? display_title ?? "Workflow" }
    var state: String { conclusion ?? status }
}
struct Job: Codable, Identifiable {
    let id: Int64
    let name: String
    let status: String
    let conclusion: String?
    let started_at: Date?
    let completed_at: Date?
    let runner_name: String?
    let steps: [Step]?
}
struct Step: Codable, Identifiable {
    let number: Int
    var id: Int { number }
    let name: String
    let status: String
    let conclusion: String?
    let started_at: Date?
    let completed_at: Date?
}
struct Artifact: Codable, Identifiable {
    let id: Int64
    let name: String
    let size_in_bytes: Int64
    let expired: Bool
    let digest: String?
}
struct Runner: Codable, Identifiable {
    let id: Int64
    let name: String
    let os: String
    let status: String
    let busy: Bool
}
struct Workflow: Codable, Identifiable {
    let id: Int64
    let name: String
    let state: String
}
struct RunPage: Decodable { let workflow_runs: [Run] }
struct JobPage: Decodable { let jobs: [Job] }
struct ArtifactPage: Decodable { let artifacts: [Artifact] }
struct RunnerPage: Decodable { let runners: [Runner] }
struct WorkflowPage: Decodable { let workflows: [Workflow] }
