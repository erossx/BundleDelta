import Foundation
import Darwin

private struct InventoryError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

/// Reads metadata and code signatures without launching any executable.
func snapshot(of url: URL) throws -> [String: [String: String]] {
    guard url.pathExtension.lowercased() == "app" else {
        throw InventoryError(message: "Expected a macOS .app bundle: \(url.path)")
    }
    return try BundleInventory(root: url).collect()
}

private final class BundleInventory {
    private let fm = FileManager.default
    private let root: URL
    private var records: [String: [String: String]] = [:]
    private var representedExecutables = Set<String>()
    private var binaries: [URL] = []
    private let bundleExtensions: Set<String> = ["app", "appex", "xpc", "framework", "bundle", "plugin", "kext"]

    init(root: URL) throws {
        self.root = try Self.realURL(root)
        guard try fm.attributesOfItem(atPath: self.root.path)[.type] as? FileAttributeType == .typeDirectory else {
            throw InventoryError(message: "App bundle is not a directory: \(root.path)")
        }
    }

    func collect() throws -> [String: [String: String]] {
        try addBundle(root, isMain: true)
        try walk(root)
        for binary in binaries where !representedExecutables.contains(binary.path) {
            var fields = try signatureFields(at: binary)
            fields["component"] = "mach-o"
            records[relative(binary)] = fields
        }
        return records
    }

    private func walk(_ directory: URL) throws {
        // Manual traversal deliberately does not follow directory or file symlinks.
        // Real framework Versions/A trees are visited once; their aliases are not.
        let children = try fm.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
        for child in children {
            let attributes = try fm.attributesOfItem(atPath: child.path)
            switch attributes[.type] as? FileAttributeType {
            case .typeDirectory:
                if bundleExtensions.contains(child.pathExtension.lowercased()) {
                    try addBundle(child, isMain: false)
                }
                try walk(child)
            case .typeRegular:
                if try isMachOCode(child) { binaries.append(child) }
            default:
                break
            }
        }
    }

    private func addBundle(_ bundle: URL, isMain: Bool) throws {
        let kind = bundle.pathExtension.lowercased()
        let candidates: [String]
        if isMain {
            candidates = ["Contents/Info.plist"]
        } else if kind == "framework" {
            candidates = ["Resources/Info.plist", "Versions/Current/Resources/Info.plist", "Info.plist"]
        } else {
            candidates = ["Contents/Info.plist", "Info.plist"]
        }
        let infoURL = try firstExisting(candidates, in: bundle)
        let info: [String: Any]
        if let infoURL {
            info = try readDictionary(infoURL)
        } else if kind == "framework" {
            // Some code frameworks omit Info.plist but retain a conventional binary.
            info = ["CFBundleExecutable": bundle.deletingPathExtension().lastPathComponent]
        } else {
            if kind == "bundle" || kind == "plugin" { return }
            throw InventoryError(message: "Missing Info.plist in bundle: \(relative(bundle))")
        }
        guard let executableName = info["CFBundleExecutable"] as? String, !executableName.isEmpty else {
            if (kind == "bundle" || kind == "plugin"), info["CFBundleExecutable"] == nil { return }
            throw InventoryError(message: "Missing or invalid CFBundleExecutable: \(relative(infoURL ?? bundle))")
        }
        guard executableName != ".", executableName != "..", !executableName.contains("/"), !executableName.contains("\0") else {
            throw InventoryError(message: "Unsafe CFBundleExecutable in \(relative(infoURL ?? bundle))")
        }
        if isMain, let packageType = info["CFBundlePackageType"], (packageType as? String) != "APPL" {
            throw InventoryError(message: "Main app CFBundlePackageType must be APPL: \(relative(infoURL ?? bundle))")
        }
        let executableCandidates: [String]
        if kind == "framework" {
            executableCandidates = [executableName, "Versions/Current/" + executableName]
        } else if isMain || infoURL?.deletingLastPathComponent().lastPathComponent == "Contents" {
            executableCandidates = ["Contents/MacOS/" + executableName]
        } else {
            executableCandidates = [executableName]
        }
        guard let executable = try firstExisting(executableCandidates, in: bundle) else {
            throw InventoryError(message: "Bundle executable is missing: \(relative(bundle))/\(executableName)")
        }
        let attributes = try fm.attributesOfItem(atPath: executable.path)
        guard attributes[.type] as? FileAttributeType == .typeRegular else {
            throw InventoryError(message: "Bundle executable is not a regular file: \(relative(executable))")
        }
        guard try isMachOCode(executable) || isExecutableScript(executable, attributes: attributes) else {
            throw InventoryError(message: "Bundle executable is neither Mach-O code nor executable: \(relative(executable))")
        }
        representedExecutables.insert(executable.path)
        var fields = try signatureFields(at: bundle)
        fields["component"] = kind
        if let identifier = info["CFBundleIdentifier"] as? String { fields["bundle.identifier"] = identifier }
        collectPrivacy(info, path: [], into: &fields)
        try collectLocalizedPrivacy(in: bundle, kind: kind, into: &fields)
        records[relative(bundle)] = fields
    }

    private func readDictionary(_ url: URL) throws -> [String: Any] {
        do {
            let object = try PropertyListSerialization.propertyList(from: Data(contentsOf: url), options: [], format: nil)
            guard let dictionary = object as? [String: Any] else {
                throw InventoryError(message: "Property list must be a dictionary")
            }
            return dictionary
        } catch {
            throw InventoryError(message: "Cannot read \(relative(url)): \(error.localizedDescription)")
        }
    }

    private func isExecutableScript(_ url: URL, attributes: [FileAttributeKey: Any]) throws -> Bool {
        guard ((attributes[.posixPermissions] as? NSNumber)?.intValue ?? 0) & 0o111 != 0 else { return false }
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        return try file.read(upToCount: 2) == Data([0x23, 0x21])
    }

    private func collectLocalizedPrivacy(in bundle: URL, kind: String, into fields: inout [String: String]) throws {
        let resourcePaths = kind == "framework" ? ["Resources", "Versions/Current/Resources"] : ["Contents/Resources", "Resources", "."]
        guard let resources = try firstExisting(resourcePaths, in: bundle) else { return }
        for locale in try fm.contentsOfDirectory(at: resources, includingPropertiesForKeys: nil).sorted(by: { $0.path < $1.path }) {
            guard locale.pathExtension == "lproj" else { continue }
            // Localized metadata is deliberately resolved with the same containment
            // rules as Info.plist, even though generic resource symlinks are skipped.
            let localPath = resources.pathComponents.dropFirst(bundle.pathComponents.count).joined(separator: "/")
            let stringsPath = [localPath, locale.lastPathComponent, "InfoPlist.strings"].filter { !$0.isEmpty }.joined(separator: "/")
            if let strings = try firstExisting([stringsPath], in: bundle) {
                collectPrivacy(try readDictionary(strings), path: ["localized", locale.deletingPathExtension().lastPathComponent], into: &fields)
            }
        }
    }

    private func collectPrivacy(_ dictionary: [String: Any], path: [String], into fields: inout [String: String]) {
        for key in dictionary.keys.sorted() {
            guard let value = dictionary[key] else { continue }
            let next = path + [key]
            // Includes NSLocationTemporaryUsageDescriptionDictionary and device variants.
            if key.hasPrefix("NS") && key.contains("UsageDescription") {
                flattenPrivacy(value, path: next, into: &fields)
            } else if let nested = value as? [String: Any] {
                collectPrivacy(nested, path: next, into: &fields)
            } else if let array = value as? [Any] {
                for (index, element) in array.enumerated() {
                    if let nested = element as? [String: Any] {
                        collectPrivacy(nested, path: next + [String(index)], into: &fields)
                    }
                }
            }
        }
    }

    private func flattenPrivacy(_ value: Any, path: [String], into fields: inout [String: String]) {
        if let dictionary = value as? [String: Any] {
            if dictionary.isEmpty { fields["privacy." + path.joined(separator: ".")] = "{}" }
            for key in dictionary.keys.sorted() {
                flattenPrivacy(dictionary[key]!, path: path + [key], into: &fields)
            }
        } else if let array = value as? [Any] {
            if array.isEmpty { fields["privacy." + path.joined(separator: ".")] = "[]" }
            for (index, element) in array.enumerated() {
                flattenPrivacy(element, path: path + [String(index)], into: &fields)
            }
        } else {
            fields["privacy." + path.joined(separator: ".")] = String(describing: value)
        }
    }

    private func firstExisting(_ paths: [String], in bundle: URL) throws -> URL? {
        for path in paths {
            let candidate = bundle.appendingPathComponent(path)
            let resolved: URL
            do { resolved = try Self.realURL(candidate) }
            catch let error as NSError where error.domain == NSPOSIXErrorDomain && error.code == Int(ENOENT) { continue }
            // Component comparison is case sensitive, including on case-sensitive volumes.
            guard contains(resolved, within: root), contains(resolved, within: bundle) else {
                throw InventoryError(message: "Bundle metadata or executable points outside its bundle: \(relative(candidate))")
            }
            return resolved
        }
        return nil
    }

    private func contains(_ url: URL, within base: URL) -> Bool {
        let baseComponents = base.standardizedFileURL.pathComponents
        return url.standardizedFileURL.pathComponents.starts(with: baseComponents)
    }

    private static func realURL(_ url: URL) throws -> URL {
        guard let path = realpath(url.path, nil) else {
            let code = errno
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(code), userInfo: [NSFilePathErrorKey: url.path])
        }
        defer { free(path) }
        return URL(fileURLWithPath: String(cString: path))
    }

    private func relative(_ url: URL) -> String {
        let suffix = url.pathComponents.dropFirst(root.pathComponents.count)
        return suffix.isEmpty ? "." : suffix.joined(separator: "/")
    }
}
