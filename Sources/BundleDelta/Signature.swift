import Foundation
import Security
import CryptoKit

/// Reads and verifies on-disk code without launching it or enabling network trust checks.
/// The caller must keep the input unchanged for the duration of inspection.
func signatureFields(at url: URL) throws -> [String: String] {
    let code = try signatureCode(at: url)
    // Verify before requesting metadata: corrupt signatures may make metadata
    // extraction fail, but recognized verification failures are still reportable.
    let aggregateStatus = try verifySignature(code, allArchitectures: true)
    let initial: [String: Any]
    do { initial = try signatureInformation(code) }
    catch let error as SignatureInspectionError where signatureIsInvalid(aggregateStatus) && error.isKnownInvalid {
        return invalidSignatureFields(aggregateStatus)
    }
    guard let executable = initial[kSecCodeInfoMainExecutable as String] as? URL else {
        if signatureIsInvalid(aggregateStatus) { return invalidSignatureFields(aggregateStatus) }
        throw SignatureInspectionError.message("Security.framework did not identify the main executable: \(url.path)")
    }
    let slices = try readMachO(at: executable)?.architectures ?? []
    if slices.count <= 1 {
        var fields = try inspectSignature(code, validationStatus: aggregateStatus)
        if let slice = slices.first { fields["signature.architectures"] = try signatureJSON([slice.name]) }
        return fields
    }

    // Never silently report only the host's preferred slice of a universal executable.
    var perSlice: [(MachOArchitecture, [String: String])] = []
    for slice in slices {
        let selected = try signatureCode(at: url, architecture: slice)
        perSlice.append((slice, try inspectSignature(selected)))
    }
    var result: [String: String] = ["signature.architectures": try signatureJSON(slices.map(\.name).sorted())]
    let keys = Set(perSlice.flatMap { $0.1.keys })
    for key in keys {
        let values = perSlice.map { $0.1[key] }
        if values.allSatisfy({ $0 == values.first! }), let common = values.first! {
            result[key] = common
        } else {
            for (slice, fields) in perSlice {
                if let value = fields[key] { result["slice.\(slice.name).\(key)"] = value }
            }
        }
    }
    let states = Set(perSlice.compactMap { $0.1["signature.state"] })
    result["signature.state"] = states.contains("invalid") ? "invalid" : (states.count == 1 ? states.first! : "mixed")
    if signatureIsInvalid(aggregateStatus) {
        result["signature.state"] = "invalid"
        result["signature.validationStatus"] = String(aggregateStatus)
    }
    return result
}

private enum SignatureInspectionError: LocalizedError {
    case message(String)
    case security(String, OSStatus)
    var isKnownInvalid: Bool {
        if case .security(_, let status) = self { return signatureIsInvalid(status) }
        return false
    }
    var errorDescription: String? {
        switch self {
        case .message(let text): return text
        case .security(let action, let status):
            let detail = SecCopyErrorMessageString(status, nil) as String? ?? "unknown Security.framework error"
            return "\(action) failed (OSStatus \(status)): \(detail)"
        }
    }
}

private func signatureError(_ action: String, _ status: OSStatus) -> SignatureInspectionError {
    return .security(action, status)
}

private func invalidSignatureFields(_ status: OSStatus) -> [String: String] {
    ["signature.state": "invalid", "signature.validationStatus": String(status)]
}

private func signatureCode(at url: URL, architecture: MachOArchitecture? = nil) throws -> SecStaticCode {
    var code: SecStaticCode?
    let status: OSStatus
    if let architecture {
        let attributes = [
            kSecCodeAttributeArchitecture as String: NSNumber(value: Int32(bitPattern: architecture.cpu)),
            kSecCodeAttributeSubarchitecture as String: NSNumber(value: Int32(bitPattern: architecture.subtype))
        ]
        status = SecStaticCodeCreateWithPathAndAttributes(url as CFURL, [], attributes as CFDictionary, &code)
    } else {
        status = SecStaticCodeCreateWithPath(url as CFURL, [], &code)
    }
    guard status == errSecSuccess, let code else { throw signatureError("Opening code signature", status) }
    return code
}

private func signatureInformation(_ code: SecStaticCode) throws -> [String: Any] {
    var information: CFDictionary?
    let status = SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &information)
    guard status == errSecSuccess, let result = information as? [String: Any] else {
        throw signatureError("Reading code signature", status)
    }
    return result
}

private func verifySignature(_ code: SecStaticCode, allArchitectures: Bool = false) throws -> OSStatus {
    // Validate each explicitly selected architecture, sealed resources, and nested code.
    // Explicitly disable network trust checks; retain executable/resource checks.
    // Aggregate validation also traverses all architectures of nested code.
    let validationFlags = SecCSFlags(rawValue: kSecCSStrictValidate | kSecCSCheckNestedCode | (allArchitectures ? kSecCSCheckAllArchitectures : 0)).union(.noNetworkAccess)
    let status = SecStaticCodeCheckValidity(code, validationFlags, nil)
    guard status == errSecSuccess || status == errSecCSUnsigned || signatureIsInvalid(status) else {
        throw signatureError("Verifying code signature", status)
    }
    return status
}

private func inspectSignature(_ code: SecStaticCode, validationStatus: OSStatus? = nil) throws -> [String: String] {
    let status = try validationStatus ?? verifySignature(code)
    let info: [String: Any]
    do { info = try signatureInformation(code) }
    catch let error as SignatureInspectionError where signatureIsInvalid(status) && error.isKnownInvalid {
        return invalidSignatureFields(status)
    }
    let flags = (info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
    let state: String
    if status == errSecCSUnsigned { state = "unsigned" }
    else if status != errSecSuccess { state = "invalid" }
    // Public CSCommon.h CodeDirectory bits (not imported as global Swift constants).
    else { state = flags & 0x0002 != 0 ? "ad-hoc" : "signed" }
    var fields = [
        "signature.state": state,
        "signature.hardenedRuntime": flags & 0x10000 != 0 ? "true" : "false"
    ]
    if state == "invalid" { fields["signature.validationStatus"] = String(status) }
    if let team = info[kSecCodeInfoTeamIdentifier as String] as? String { fields["signature.team"] = team }
    if let identifier = info[kSecCodeInfoIdentifier as String] as? String { fields["signature.identifier"] = identifier }
    if let certificates = info[kSecCodeInfoCertificates as String] as? [SecCertificate], !certificates.isEmpty {
        fields["signature.authority"] = try signatureJSON(certificates.map { SecCertificateCopySubjectSummary($0) as String? ?? "" })
        fields["signature.leafCertificateSHA256"] = SHA256.hash(data: SecCertificateCopyData(certificates[0]) as Data).map { String(format: "%02x", $0) }.joined()
    }
    if let entitlements = info[kSecCodeInfoEntitlementsDict as String] as? [String: Any] {
        for (key, value) in entitlements { fields["entitlement.\(key)"] = try canonicalEntitlement(value) }
    }
    return fields
}

/// Only verification failures become `invalid`. Unsupported formats, permissions,
/// I/O failures, and unexpected API statuses remain inspection errors.
private func signatureIsInvalid(_ status: OSStatus) -> Bool {
    let statuses: Set<OSStatus> = [
        errSecCSSignatureFailed, errSecCSSignatureInvalid, errSecCSBadDictionaryFormat,
        errSecCSResourcesNotSealed, errSecCSResourcesNotFound, errSecCSResourcesInvalid,
        errSecCSBadResource, errSecCSResourceRulesInvalid, errSecCSReqInvalid, errSecCSReqFailed,
        errSecCSInfoPlistFailed, errSecCSResourceDirectoryFailed, errSecCSUnsignedNestedCode,
        errSecCSBadNestedCode, errSecCSRegularFile, errSecCSUnsealedAppRoot,
        errSecCSWeakResourceRules, errSecCSDSStoreSymlink, errSecCSBadMainExecutable,
        errSecCSBadFrameworkVersion, errSecCSUnsealedFrameworkRoot, errSecCSWeakResourceEnvelope,
        errSecCSInvalidSymlink, errSecCSInvalidAssociatedFileData, errSecCSInvalidTeamIdentifier,
        errSecCSBadTeamIdentifier, errSecCSSignatureUntrusted, errSecCSInvalidEntitlements,
        errSecCertificateExpired, errSecCertificateNotValidYet, errSecCertificateRevoked,
        errSecNotTrusted
    ]
    return statuses.contains(status)
}

private func signatureJSON(_ value: Any) throws -> String {
    let bytes = try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .fragmentsAllowed, .withoutEscapingSlashes])
    guard let result = String(data: bytes, encoding: .utf8) else { throw SignatureInspectionError.message("Invalid UTF-8 in signature metadata") }
    return result
}

private func canonicalEntitlement(_ value: Any) throws -> String {
    // Preserve array order and scalar types; sort dictionary keys recursively.
    // Data and date values use typed syntax so they cannot collide with strings.
    if let data = value as? Data { return "data(\(data.base64EncodedString()))" }
    if let date = value as? Date { return "date(\(date.timeIntervalSinceReferenceDate))" }
    if let dictionary = value as? [String: Any] {
        return "{" + (try dictionary.keys.sorted().map { try signatureJSON($0) + ":" + canonicalEntitlement(dictionary[$0]!) }).joined(separator: ",") + "}"
    }
    if let array = value as? [Any] { return "[" + (try array.map(canonicalEntitlement)).joined(separator: ",") + "]" }
    return try signatureJSON(value)
}
