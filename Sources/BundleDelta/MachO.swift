import Foundation

struct MachOArchitecture {
    let cpu: UInt32
    let subtype: UInt32
    var name: String {
        switch (cpu, subtype) {
        case (0x0100000c, 0): return "arm64"
        case (0x0100000c, 2): return "arm64e"
        case (0x01000007, 3): return "x86_64"
        case (0x01000007, 8): return "x86_64h"
        case (7, 3): return "i386"
        default: return "cpu\(cpu)-subtype\(subtype)"
        }
    }
}

struct MachOImage {
    let architectures: [MachOArchitecture]
    /// Executables, dylibs, loadable bundles, and kernel extensions only.
    /// Object files, dSYM data, and other Mach-O containers are not code inventory.
    let isCode: Bool
}

struct MachOReadError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

/// A bounded header reader shared by inventory classification and signature slices.
/// Returns nil for ordinary resources/scripts. Malformed Mach-O-like data throws
/// MachOReadError; filesystem failures retain their original errors.
func readMachO(at url: URL) throws -> MachOImage? {
    let file = try FileHandle(forReadingFrom: url)
    defer { try? file.close() }
    let length = try file.seekToEnd()
    func read(_ offset: UInt64, _ count: Int) throws -> [UInt8] {
        try file.seek(toOffset: offset)
        return Array(try file.read(upToCount: count) ?? Data())
    }
    func word(_ bytes: [UInt8], _ offset: Int, little: Bool = false) -> UInt32 {
        let values = bytes[offset..<(offset + 4)]
        return (little ? Array(values.reversed()) : Array(values)).reduce(0) { ($0 << 8) | UInt32($1) }
    }
    func thin(_ bytes: [UInt8], size: UInt64) throws -> (MachOArchitecture, Bool)? {
        guard bytes.count >= 4 else { return nil }
        let magic = word(bytes, 0)
        guard [UInt32(0xfeedface), 0xcefaedfe, 0xfeedfacf, 0xcffaedfe].contains(magic) else { return nil }
        let headerSize = magic == 0xfeedfacf || magic == 0xcffaedfe ? 32 : 28
        guard bytes.count >= headerSize, size >= headerSize else { throw MachOReadError(message: "Truncated Mach-O header") }
        let little = magic == 0xcefaedfe || magic == 0xcffaedfe
        let commands = word(bytes, 16, little: little)
        let commandBytes = word(bytes, 20, little: little)
        guard UInt64(commandBytes) <= size - UInt64(headerSize), commands <= commandBytes / 8 else {
            throw MachOReadError(message: "Invalid Mach-O load-command bounds")
        }
        let architecture = MachOArchitecture(cpu: word(bytes, 4, little: little), subtype: word(bytes, 8, little: little))
        return (architecture, [UInt32(2), 6, 8, 11].contains(word(bytes, 12, little: little)))
    }

    let header = try read(0, 32)
    if let (architecture, isCode) = try thin(header, size: length) {
        return MachOImage(architectures: [architecture], isCode: isCode)
    }
    guard header.count >= 4 else { return nil }
    let magic = word(header, 0)
    guard [UInt32(0xcafebabe), 0xbebafeca, 0xcafebabf, 0xbfbafeca].contains(magic) else { return nil }
    guard header.count >= 8 else { throw MachOReadError(message: "Truncated universal Mach-O header") }
    let little = magic == 0xbebafeca || magic == 0xbfbafeca
    let wide = magic == 0xcafebabf || magic == 0xbfbafeca
    let count = Int(word(header, 4, little: little))
    // One shared cap keeps reads small even for hostile files with huge counts.
    guard count > 0, count <= 64 else { throw MachOReadError(message: "Unsupported universal Mach-O slice count: \(count)") }
    let stride = wide ? 32 : 20
    let table = try read(8, count * stride)
    guard table.count == count * stride else { throw MachOReadError(message: "Truncated universal Mach-O architecture table") }
    func number(_ offset: Int) -> UInt64 {
        if !wide { return UInt64(word(table, offset, little: little)) }
        let first = UInt64(word(table, offset, little: little))
        let second = UInt64(word(table, offset + 4, little: little))
        return little ? (second << 32) | first : (first << 32) | second
    }
    var architectures: [MachOArchitecture] = []
    var names = Set<String>()
    var ranges: [Range<UInt64>] = []
    var isCode = true
    for index in 0..<count {
        let start = index * stride
        let architecture = MachOArchitecture(cpu: word(table, start, little: little), subtype: word(table, start + 4, little: little))
        guard names.insert(architecture.name).inserted else { throw MachOReadError(message: "Ambiguous duplicate universal architecture: \(architecture.name)") }
        let offset = number(start + 8)
        let size = number(start + (wide ? 16 : 12))
        guard offset >= UInt64(8 + table.count), offset <= length, size >= 28, size <= length - offset else {
            throw MachOReadError(message: "Invalid universal Mach-O slice bounds")
        }
        let range = offset..<(offset + size)
        guard !ranges.contains(where: { $0.overlaps(range) }) else { throw MachOReadError(message: "Overlapping universal Mach-O slices") }
        ranges.append(range)
        guard let (actual, sliceIsCode) = try thin(read(offset, Int(min(size, 32))), size: size) else {
            throw MachOReadError(message: "Universal slice is not Mach-O")
        }
        guard actual.cpu == architecture.cpu, actual.subtype == architecture.subtype else {
            throw MachOReadError(message: "Universal architecture table disagrees with slice header")
        }
        architectures.append(architecture)
        isCode = isCode && sliceIsCode
    }
    return MachOImage(architectures: architectures.sorted { $0.name < $1.name }, isCode: isCode)
}

/// Inventory sees arbitrary resources, including Java CAFEBABE class files.
/// Reject malformed/non-code containers without swallowing actual read failures.
func isMachOCode(_ url: URL) throws -> Bool {
    do { return try readMachO(at: url)?.isCode ?? false }
    catch is MachOReadError { return false }
}
