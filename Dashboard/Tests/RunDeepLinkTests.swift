import Foundation

@main struct RunDeepLinkTests {
    static func main() {
        let valid = "nyerahworks://run/NyerahMT/ARM64-Lab/47544867330"
        let parsed = RunDeepLink(url: URL(string: valid)!)
        precondition(parsed?.fullName == "NyerahMT/ARM64-Lab")
        precondition(parsed?.runID == 47544867330)
        precondition(RunDeepLink.url(repository: "NyerahMT/ARM64-Lab", runID: 47544867330)?.absoluteString == valid)
        let invalid = [
            "https://run/NyerahMT/ARM64-Lab/1",
            "nyerahworks://install/NyerahMT/ARM64-Lab/1",
            "nyerahworks://run/NyerahMT/ARM64-Lab/0",
            "nyerahworks://run/NyerahMT/ARM64-Lab/-1",
            "nyerahworks://run/NyerahMT/ARM64-Lab/9223372036854775808",
            "nyerahworks://run/NyerahMT/ARM64-Lab/1?install=true",
            "nyerahworks://run/NyerahMT/ARM64-Lab/1#action",
            "nyerahworks://run/NyerahMT/ARM64-Lab/1/extra",
            "nyerahworks://run/NyerahMT/../1",
            "nyerahworks://run/NyerahMT/ARM64%2FLab/1",
            "nyerahworks://run/NyerahMT//1",
            "nyerahworks://user@run/NyerahMT/ARM64-Lab/1",
            "nyerahworks://run:443/NyerahMT/ARM64-Lab/1"
        ]
        for input in invalid {
            if let url = URL(string: input) { precondition(RunDeepLink(url: url) == nil, "Accepted invalid link: \(input)") }
        }
        print("Run link parser: valid round trip and \(invalid.count) rejection cases passed")
    }
}
