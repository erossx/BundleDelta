import Darwin
import Foundation

private let help = """
Usage: bundledelta [--json] [--fail-on-change] [--] OLD.app NEW.app

Compare the signing metadata, entitlements and privacy usage descriptions of
two built macOS apps, including their embedded code. No app is launched.

  --json            Write a machine-readable report (schema version 1).
  --fail-on-change  Return exit code 1 when differences are found.
  --version         Print the BundleDelta version.
  -h, --help        Show this help.

Exit codes: 0 completed, 1 differences with --fail-on-change, 2 inspection or usage error.
"""

private func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data(("bundledelta: " + message + "\n").utf8))
    exit(2)
}

let arguments = Array(CommandLine.arguments.dropFirst())
if arguments == ["--help"] || arguments == ["-h"] {
    print(help)
    exit(0)
}
if arguments == ["--version"] {
    print("BundleDelta 0.1.0")
    exit(0)
}

var json = false
var failOnChange = false
var parseFlags = true
var paths: [String] = []
for argument in arguments {
    if parseFlags {
        switch argument {
        case "--": parseFlags = false; continue
        case "--json": json = true; continue
        case "--fail-on-change": failOnChange = true; continue
        default:
            if argument.hasPrefix("-") { fail("Unknown option \(displayText(argument)). Use --help for usage.") }
        }
    }
    paths.append(argument)
}
guard paths.count == 2 else { fail(help) }

func inspect(_ url: URL, role: String) -> [String: [String: String]] {
    do {
        return try snapshot(of: url)
    } catch {
        fail("Cannot inspect \(role) \(displayText(url.path)): \(displayText(error.localizedDescription))")
    }
}

let baseline = URL(fileURLWithPath: paths[0])
let candidate = URL(fileURLWithPath: paths[1])
let old = inspect(baseline, role: "baseline")
let new = inspect(candidate, role: "candidate")
let report = Report(baseline: baseline.lastPathComponent, candidate: candidate.lastPathComponent,
                    changes: differences(between: old, and: new))
if json {
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
    do {
        let data = try encoder.encode(report)
        FileHandle.standardOutput.write(data)
        FileHandle.standardOutput.write(Data([0x0a]))
    } catch {
        fail(error.localizedDescription)
    }
} else {
    printSummary(report)
}
exit(failOnChange && !report.changes.isEmpty ? 1 : 0)
