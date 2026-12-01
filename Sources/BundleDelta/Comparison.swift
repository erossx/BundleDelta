import Foundation

struct Change: Encodable {
    enum Kind: String, Encodable {
        case added, removed, changed
    }

    let path: String
    let field: String
    let kind: Kind
    let before: String?
    let after: String?
}

struct Report: Encodable {
    let schemaVersion = 1
    let baseline: String
    let candidate: String
    let changes: [Change]
}

func differences(
    between baseline: [String: [String: String]],
    and candidate: [String: [String: String]]
) -> [Change] {
    var changes: [Change] = []
    for path in Set(baseline.keys).union(candidate.keys).sorted() {
        let old = baseline[path] ?? [:]
        let new = candidate[path] ?? [:]
        for key in Set(old.keys).union(new.keys).sorted() {
            let before = old[key]
            let after = new[key]
            guard before != after else { continue }
            let kind: Change.Kind
            if before == nil {
                kind = .added
            } else if after == nil {
                kind = .removed
            } else {
                kind = .changed
            }
            changes.append(Change(path: path, field: key, kind: kind, before: before, after: after))
        }
    }
    return changes
}

// Keep each path and value on a single terminal line, even when read from an arbitrary plist.
func displayText(_ value: String) -> String {
    var result = ""
    for scalar in value.unicodeScalars {
        switch scalar.value {
        case 0x09: result += "\\t"
        case 0x0a: result += "\\n"
        case 0x0d: result += "\\r"
        case 0x00...0x1f, 0x7f...0x9f, 0x2028...0x202e, 0x2066...0x2069:
            result += "\\u{\(String(scalar.value, radix: 16))}"
        default: result.unicodeScalars.append(scalar)
        }
    }
    return result
}

func printSummary(_ report: Report) {
    guard !report.changes.isEmpty else {
        print("No signing or permission differences.")
        return
    }
    let count = report.changes.count
    print("\(count) field change\(count == 1 ? "" : "s")")
    var previousPath: String?
    for change in report.changes {
        if previousPath != change.path {
            let label = change.path == "." ? ". (main app)" : displayText(change.path)
            print("\n\(label)")
            previousPath = change.path
        }
        let field = displayText(change.field)
        switch (change.before, change.after) {
        case let (.some(old), .some(new)): print("  ~ \(field): \(displayText(old)) → \(displayText(new))")
        case let (.some(old), nil): print("  - \(field): \(displayText(old))")
        case let (nil, .some(new)): print("  + \(field): \(displayText(new))")
        case (nil, nil): break
        }
    }
}
