import AppKit
import ApplicationServices
import CoreGraphics
import CryptoKit
import Darwin
import Foundation
import Security

// MARK: - Constants & Models

let kKeychainService = "dev.onenod.system-auth.se-key"
let kKeychainAccount = "device-se-p256-v1"
let kSealVersion = "onenod-system-auth-v1"
let kLAUIAgentBundleID = "com.apple.LocalAuthentication.UIAgent"
let kDefaultMayPath = (NSHomeDirectory() as NSString).appendingPathComponent(".onenod/bin/may")

struct SealedEnvelope: Codable {
    let version: String
    let deviceID: String
    let hostUUID: String
    let uid: UInt32
    let username: String
    let keyFingerprint: String
    let ephemeralPublicKeyB64: String
    let combinedCiphertextB64: String
    let createdAt: String
}

struct CallerInfo: Codable {
    let pid: Int32
    let path: String?
    let signingID: String?
    let teamID: String?
    let validSignature: Bool
}

// MARK: - Utilities

func logErr(_ msg: String) {
    FileHandle.standardError.write(Data(("[OneNodSystemAuth] " + msg + "\n").utf8))
}

func emitJSON<T: Encodable>(_ value: T) {
    let enc = JSONEncoder()
    enc.outputFormatting = [.prettyPrinted, .sortedKeys]
    if let data = try? enc.encode(value), let str = String(data: data, encoding: .utf8) {
        print(str)
        fflush(stdout)
    }
}

func hardwareUUID() -> String {
    let service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"))
    defer { if service != 0 { IOObjectRelease(service) } }
    guard service != 0,
          let prop = IORegistryEntryCreateCFProperty(service, kIOPlatformUUIDKey as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() as? String else {
        return "unknown-host"
    }
    return prop
}

func checkConsoleSession(allowLockedScreen: Bool) -> (ok: Bool, detail: String, locked: Bool) {
    guard getuid() != 0 else {
        return (false, "running as root is disallowed", false)
    }
    guard let info = CGSessionCopyCurrentDictionary() as? [String: Any] else {
        return (false, "CGSessionCopyCurrentDictionary unavailable", false)
    }
    let uid = info[kCGSessionUserIDKey as String] as? UInt32
    let loginDone = info[kCGSessionLoginDoneKey as String] as? Bool ?? false
    let onConsole = info[kCGSessionOnConsoleKey as String] as? Bool ?? false
    let locked = info["CGSSessionScreenIsLocked"] as? Bool ?? false
    if uid != getuid() {
        return (false, "console uid mismatch (\(String(describing: uid)) != \(getuid()))", locked)
    }
    if !loginDone || !onConsole {
        return (false, "not active console session", locked)
    }
    if locked && !allowLockedScreen {
        return (false, "screen is locked", true)
    }
    return (true, locked ? "logged-in console session (screen locked) uid=\(getuid())" : "unlocked console session uid=\(getuid())", locked)
}

func isUnlockedConsoleSession() -> (ok: Bool, detail: String) {
    let s = checkConsoleSession(allowLockedScreen: false)
    return (s.ok, s.detail)
}

func sha256Hex(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
}

func makeAAD(
    deviceID: String,
    hostUUID: String,
    uid: UInt32,
    username: String,
    keyFingerprint: String,
    ephPub: Data,
    devPub: Data
) -> Data {
    var d = Data()
    d.append(Data("\(kSealVersion)|\(deviceID)|\(hostUUID)|\(uid)|\(username)|\(keyFingerprint)|".utf8))
    d.append(ephPub)
    d.append(devPub)
    return d
}

func zeroData(_ data: inout Data) {
    data.withUnsafeMutableBytes { buf in
        if let base = buf.baseAddress {
            memset_s(base, buf.count, 0, buf.count)
        }
    }
    data.removeAll(keepingCapacity: false)
}

// MARK: - Secure Enclave Persistence (Keychain ACL restricted strictly to self)

enum KeyError: Error, CustomStringConvertible {
    case seUnavailable
    case keychainError(String, OSStatus)
    case notFound
    case cryptoError(String)

    var description: String {
        switch self {
        case .seUnavailable: return "Secure Enclave is unavailable on this Mac"
        case .keychainError(let op, let st):
            let msg = SecCopyErrorMessageString(st, nil) as String? ?? "OSStatus \(st)"
            return "Keychain \(op) failed (\(st)): \(msg)"
        case .notFound: return "Device Secure Enclave key is not initialized (run init-key first)"
        case .cryptoError(let s): return s
        }
    }
}

func loadSEKeyBlob() throws -> Data {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: kKeychainService,
        kSecAttrAccount as String: kKeychainAccount,
        kSecReturnData as String: true,
        kSecMatchLimit as String: kSecMatchLimitOne,
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound {
        throw KeyError.notFound
    }
    guard status == errSecSuccess, let data = item as? Data else {
        throw KeyError.keychainError("load", status)
    }
    return data
}

func saveSEKeyBlob(_ blob: Data) throws {
    var trustedSelf: SecTrustedApplication?
    let taStatus = SecTrustedApplicationCreateFromPath(nil, &trustedSelf)
    var accessRef: SecAccess?
    if taStatus == errSecSuccess, let trusted = trustedSelf {
        let _ = SecAccessCreate("OneNod System Auth SE Key" as CFString, [trusted] as CFArray, &accessRef)
    }

    var addQuery: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: kKeychainService,
        kSecAttrAccount as String: kKeychainAccount,
        kSecAttrLabel as String: "OneNod System Auth Device SE Key",
        kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        kSecValueData as String: blob,
    ]
    if let access = accessRef {
        addQuery[kSecAttrAccess as String] = access
    }
    let status = SecItemAdd(addQuery as CFDictionary, nil)
    guard status == errSecSuccess else {
        throw KeyError.keychainError("save", status)
    }
}

func deleteSEKeyBlob() throws {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: kKeychainService,
        kSecAttrAccount as String: kKeychainAccount,
    ]
    let status = SecItemDelete(query as CFDictionary)
    guard status == errSecSuccess || status == errSecItemNotFound else {
        throw KeyError.keychainError("delete", status)
    }
}

func replaceSEKeyBlob(_ blob: Data) throws {
    try deleteSEKeyBlob()
    try saveSEKeyBlob(blob)
}

func createDeviceSEKey() throws -> SecureEnclave.P256.KeyAgreement.PrivateKey {
    guard SecureEnclave.isAvailable else { throw KeyError.seUnavailable }
    var err: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(
        nil,
        kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        [],
        &err
    ) else {
        throw KeyError.cryptoError("SecAccessControlCreateWithFlags failed")
    }
    return try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: ac)
}

func initOrLoadSEKey(createIfMissing: Bool) throws -> SecureEnclave.P256.KeyAgreement.PrivateKey {
    guard SecureEnclave.isAvailable else { throw KeyError.seUnavailable }
    do {
        let blob = try loadSEKeyBlob()
        return try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: blob)
    } catch KeyError.notFound {
        guard createIfMissing else { throw KeyError.notFound }
        let key = try createDeviceSEKey()
        do {
            try saveSEKeyBlob(key.dataRepresentation)
            return key
        } catch KeyError.keychainError("save", errSecDuplicateItem) {
            // Another concurrent first-run instance created the device key first; load and use it.
            let existingBlob = try loadSEKeyBlob()
            return try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: existingBlob)
        }
    }
}

func sealData(
    _ secretBytes: Data,
    deviceID: String,
    using publicKey: P256.KeyAgreement.PublicKey
) throws -> SealedEnvelope {
    let host = hardwareUUID()
    let uid = getuid()
    let username = NSUserName()
    let devPub = publicKey.x963Representation
    let fp = sha256Hex(devPub)

    let eph = P256.KeyAgreement.PrivateKey()
    let ephPub = eph.publicKey.x963Representation
    let shared = try eph.sharedSecretFromKeyAgreement(with: publicKey)
    let aad = makeAAD(
        deviceID: deviceID,
        hostUUID: host,
        uid: uid,
        username: username,
        keyFingerprint: fp,
        ephPub: ephPub,
        devPub: devPub
    )
    let sym = shared.hkdfDerivedSymmetricKey(
        using: SHA256.self,
        salt: Data(kSealVersion.utf8),
        sharedInfo: aad,
        outputByteCount: 32
    )
    let box = try AES.GCM.seal(secretBytes, using: sym, authenticating: aad)
    guard let combined = box.combined else {
        throw KeyError.cryptoError("AES.GCM.seal produced empty representation")
    }
    let iso = ISO8601DateFormatter()
    return SealedEnvelope(
        version: kSealVersion,
        deviceID: deviceID,
        hostUUID: host,
        uid: uid,
        username: username,
        keyFingerprint: fp,
        ephemeralPublicKeyB64: ephPub.base64EncodedString(),
        combinedCiphertextB64: combined.base64EncodedString(),
        createdAt: iso.string(from: Date())
    )
}

func decodeEnvelopeString(_ raw: String) throws -> SealedEnvelope {
    let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    let jsonData: Data
    if let b64 = Data(base64Encoded: trimmed) {
        jsonData = b64
    } else {
        jsonData = Data(trimmed.utf8)
    }
    return try JSONDecoder().decode(SealedEnvelope.self, from: jsonData)
}

func unsealToData(
    _ env: SealedEnvelope,
    expectedDeviceID: String,
    using privateKey: SecureEnclave.P256.KeyAgreement.PrivateKey,
    allowLockedScreen: Bool = false
) throws -> Data {
    let session = checkConsoleSession(allowLockedScreen: allowLockedScreen)
    guard session.ok else {
        throw KeyError.cryptoError("Refusing to unseal: \(session.detail)")
    }
    guard env.version == kSealVersion else {
        throw KeyError.cryptoError("Unsupported envelope version: \(env.version)")
    }
    guard !expectedDeviceID.isEmpty, env.deviceID == expectedDeviceID else {
        throw KeyError.cryptoError("Requester device ID mismatch or missing")
    }
    let host = hardwareUUID()
    guard env.hostUUID == host else {
        throw KeyError.cryptoError("Device hardware UUID mismatch")
    }
    guard env.uid == getuid(), env.username == NSUserName() else {
        throw KeyError.cryptoError("Local account mismatch")
    }
    let devPub = privateKey.publicKey.x963Representation
    let fp = sha256Hex(devPub)
    guard env.keyFingerprint == fp else {
        throw KeyError.cryptoError("Device key fingerprint mismatch")
    }
    guard let ephPubData = Data(base64Encoded: env.ephemeralPublicKeyB64),
          let combinedData = Data(base64Encoded: env.combinedCiphertextB64) else {
        throw KeyError.cryptoError("Invalid base64 in sealed envelope")
    }
    let ephPub = try P256.KeyAgreement.PublicKey(x963Representation: ephPubData)
    let shared = try privateKey.sharedSecretFromKeyAgreement(with: ephPub)
    let aad = makeAAD(
        deviceID: env.deviceID,
        hostUUID: host,
        uid: env.uid,
        username: env.username,
        keyFingerprint: fp,
        ephPub: ephPubData,
        devPub: devPub
    )
    let sym = shared.hkdfDerivedSymmetricKey(
        using: SHA256.self,
        salt: Data(kSealVersion.utf8),
        sharedInfo: aad,
        outputByteCount: 32
    )
    let box = try AES.GCM.SealedBox(combined: combinedData)
    return try AES.GCM.open(box, using: sym, authenticating: aad)
}

// MARK: - Code Signing Inspection

func inspectPID(_ pid: Int32) -> CallerInfo {
    var pathBuf = [CChar](repeating: 0, count: 4096)
    let pathLen = proc_pidpath(pid, &pathBuf, UInt32(pathBuf.count))
    let path = pathLen > 0 ? String(cString: pathBuf) : nil

    let attrs: [String: Any] = [kSecGuestAttributePid as String: NSNumber(value: pid)]
    var code: SecCode?
    guard SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, [], &code) == errSecSuccess,
          let secCode = code else {
        return CallerInfo(pid: pid, path: path, signingID: nil, teamID: nil, validSignature: false)
    }
    let valid = SecCodeCheckValidity(secCode, SecCSFlags(), nil) == errSecSuccess
    var staticCode: SecStaticCode?
    var signingID: String?
    var teamID: String?
    if SecCodeCopyStaticCode(secCode, [], &staticCode) == errSecSuccess, let sc = staticCode {
        var infoCF: CFDictionary?
        if SecCodeCopySigningInformation(sc, SecCSFlags(rawValue: kSecCSSigningInformation), &infoCF) == errSecSuccess,
           let dict = infoCF as? [String: Any] {
            signingID = dict[kSecCodeInfoIdentifier as String] as? String
            teamID = dict[kSecCodeInfoTeamIdentifier as String] as? String
        }
    }
    return CallerInfo(pid: pid, path: path, signingID: signingID, teamID: teamID, validSignature: valid)
}

func isVerifiedAppleLAUIAgent(pid: pid_t) -> Bool {
    let attrs: [String: Any] = [kSecGuestAttributePid as String: NSNumber(value: pid)]
    var code: SecCode?
    guard SecCodeCopyGuestWithAttributes(nil, attrs as CFDictionary, [], &code) == errSecSuccess,
          let secCode = code else {
        return false
    }
    var req: SecRequirement?
    let reqStr = "anchor apple and identifier \"\(kLAUIAgentBundleID)\"" as CFString
    guard SecRequirementCreateWithString(reqStr, [], &req) == errSecSuccess,
          let requirement = req else {
        return false
    }
    return SecCodeCheckValidity(secCode, SecCSFlags(), requirement) == errSecSuccess
}

func parseAuthorizedUntil(_ raw: String?) -> Date? {
    guard let raw = raw, !raw.isEmpty else { return nil }
    let withFrac = ISO8601DateFormatter()
    withFrac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    if let d = withFrac.date(from: raw) { return d }
    let plain = ISO8601DateFormatter()
    plain.formatOptions = [.withInternetDateTime]
    return plain.date(from: raw)
}

func isStdoutPipe() -> Bool {
    var st = stat()
    guard fstat(STDOUT_FILENO, &st) == 0 else { return false }
    return (st.st_mode & S_IFMT) == S_IFIFO
}

func processPathForPID(_ pid: pid_t) -> String? {
    var buf = [CChar](repeating: 0, count: 4096)
    let len = proc_pidpath(pid, &buf, UInt32(buf.count))
    return len > 0 ? String(cString: buf) : nil
}

func parentPIDOf(_ pid: pid_t) -> pid_t? {
    var info = proc_bsdinfo()
    let size = Int32(MemoryLayout<proc_bsdinfo>.size)
    let ret = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size)
    guard ret == size else { return nil }
    return pid_t(info.pbi_ppid)
}

func hasTrustedSudoAncestor() -> Bool {
    var cur = getppid()
    for _ in 0..<2 {
        if cur <= 1 { return false }
        if processPathForPID(cur) == "/usr/bin/sudo" {
            return true
        }
        guard let next = parentPIDOf(cur) else { return false }
        cur = next
    }
    return false
}

// MARK: - Accessibility Helpers

func axAttr<T>(_ el: AXUIElement, _ name: String) -> T? {
    var val: CFTypeRef?
    let err = AXUIElementCopyAttributeValue(el, name as CFString, &val)
    guard err == .success, let v = val as? T else { return nil }
    return v
}

func axString(_ el: AXUIElement, _ name: String) -> String? {
    axAttr(el, name)
}

func axChildren(_ el: AXUIElement) -> [AXUIElement] {
    axAttr(el, kAXChildrenAttribute) ?? []
}

func axIsSettable(_ el: AXUIElement, _ name: String) -> Bool {
    var settable: DarwinBoolean = false
    let err = AXUIElementIsAttributeSettable(el, name as CFString, &settable)
    return err == .success && settable.boolValue
}

func axIsAlive(_ el: AXUIElement) -> Bool {
    var val: CFTypeRef?
    let err = AXUIElementCopyAttributeValue(el, kAXRoleAttribute as CFString, &val)
    return err == .success
}

func axIsConfirmedGone(_ el: AXUIElement) -> Bool {
    var val: CFTypeRef?
    let err = AXUIElementCopyAttributeValue(el, kAXRoleAttribute as CFString, &val)
    return err == .invalidUIElement || err == .noValue || err == .attributeUnsupported
}

struct LADialogMatch {
    let uiAgentPID: pid_t
    let window: AXUIElement
    let secureField: AXUIElement?
    let confirmButton: AXUIElement?
    let usePasswordButton: AXUIElement?
    let title: String
    let staticTexts: [String]
}

struct LAWindowInspection {
    let secureField: AXUIElement?
    let confirmButton: AXUIElement?
    let usePasswordButton: AXUIElement?
    let title: String
    let staticTexts: [String]
}

func normalizedButtonTitle(_ raw: String) -> String {
    var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    while s.hasSuffix("…") || s.hasSuffix(".") {
        s.removeLast()
    }
    return s.trimmingCharacters(in: .whitespacesAndNewlines)
}

func isUsePasswordButtonTitle(_ raw: String) -> Bool {
    let switchTitles: Set<String> = [
        "使用密码", "输入密码", "使用密碼", "輸入密碼",
        "Use Password", "Enter Password"
    ]
    return switchTitles.contains(normalizedButtonTitle(raw))
}

func inspectLAWindow(_ win: AXUIElement) -> LAWindowInspection {
    var secureFields: [AXUIElement] = []
    var buttons: [AXUIElement] = []
    var texts: [String] = []
    var queue: [AXUIElement] = [win]
    while !queue.isEmpty {
        let cur = queue.removeFirst()
        let role = axString(cur, kAXRoleAttribute) ?? ""
        let subrole = axString(cur, kAXSubroleAttribute) ?? ""
        if role == kAXTextFieldRole && subrole == kAXSecureTextFieldSubrole {
            secureFields.append(cur)
        } else if role == kAXButtonRole {
            buttons.append(cur)
        } else if role == kAXStaticTextRole {
            if let t = axString(cur, kAXValueAttribute), !t.isEmpty {
                texts.append(t)
            }
        }
        queue.append(contentsOf: axChildren(cur))
    }

    let settableField: AXUIElement? =
        (secureFields.count == 1 && axIsSettable(secureFields[0], kAXValueAttribute))
        ? secureFields[0]
        : nil

    var confirmBtn: AXUIElement? = nil
    var usePasswordBtn: AXUIElement? = nil
    if settableField != nil {
        confirmBtn = axAttr(win, kAXDefaultButtonAttribute)
        if confirmBtn == nil {
            let okTitles: Set<String> = [
                "好", "OK", "确定", "確定", "解锁", "解鎖", "Unlock",
                "使用密码", "使用密碼", "Use Password", "允许", "允許", "Allow"
            ]
            confirmBtn = buttons.first { btn in
                let raw = axString(btn, kAXTitleAttribute) ?? axString(btn, kAXDescriptionAttribute) ?? ""
                return okTitles.contains(normalizedButtonTitle(raw))
            }
        }
    } else {
        usePasswordBtn = buttons.first { btn in
            let raw = axString(btn, kAXTitleAttribute) ?? axString(btn, kAXDescriptionAttribute) ?? ""
            return isUsePasswordButtonTitle(raw)
        }
    }

    let winTitle = axString(win, kAXTitleAttribute) ?? texts.first ?? "macOS System Authentication"
    return LAWindowInspection(
        secureField: settableField,
        confirmButton: confirmBtn,
        usePasswordButton: usePasswordBtn,
        title: winTitle,
        staticTexts: texts
    )
}

func findLADialog(reasonContains: String? = nil) -> LADialogMatch? {
    let apps = NSRunningApplication.runningApplications(withBundleIdentifier: kLAUIAgentBundleID)
    var biometricFallback: LADialogMatch? = nil
    for app in apps {
        guard isVerifiedAppleLAUIAgent(pid: app.processIdentifier) else {
            continue
        }
        let appEl = AXUIElementCreateApplication(app.processIdentifier)
        let windows: [AXUIElement] = axAttr(appEl, kAXWindowsAttribute) ?? []
        for win in windows {
            let info = inspectLAWindow(win)
            if let sub = reasonContains, !sub.isEmpty {
                let joined = ([info.title] + info.staticTexts).joined(separator: " ")
                if !joined.contains(sub) {
                    continue
                }
            }
            if let field = info.secureField {
                return LADialogMatch(
                    uiAgentPID: app.processIdentifier,
                    window: win,
                    secureField: field,
                    confirmButton: info.confirmButton,
                    usePasswordButton: nil,
                    title: info.title,
                    staticTexts: info.staticTexts
                )
            }
            if biometricFallback == nil, let switchBtn = info.usePasswordButton {
                biometricFallback = LADialogMatch(
                    uiAgentPID: app.processIdentifier,
                    window: win,
                    secureField: nil,
                    confirmButton: nil,
                    usePasswordButton: switchBtn,
                    title: info.title,
                    staticTexts: info.staticTexts
                )
            }
        }
    }
    return biometricFallback
}

func findPasswordWindowInPID(_ pid: pid_t, reasonContains: String?) -> (AXUIElement, LAWindowInspection)? {
    guard isVerifiedAppleLAUIAgent(pid: pid) else { return nil }
    let appEl = AXUIElementCreateApplication(pid)
    let windows: [AXUIElement] = axAttr(appEl, kAXWindowsAttribute) ?? []
    var candidates: [(AXUIElement, LAWindowInspection)] = []
    for win in windows {
        let info = inspectLAWindow(win)
        guard info.secureField != nil else { continue }
        if let sub = reasonContains, !sub.isEmpty {
            let joined = ([info.title] + info.staticTexts).joined(separator: " ")
            if !joined.contains(sub) {
                continue
            }
        }
        candidates.append((win, info))
    }
    return candidates.count == 1 ? candidates[0] : nil
}

// MARK: - Live Log Stream for LA Caller PID Detection

final class LACallerTracker {
    private let lock = NSLock()
    private var proc: Process?
    private var recentPIDs: [(Date, Int32)] = []

    func start() {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/log")
        p.arguments = [
            "stream",
            "--style", "compact",
            "--level", "debug",
            "--predicate",
            "subsystem == \"com.apple.LocalAuthentication\" OR process == \"coreauthd\""
        ]
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = FileHandle.nullDevice

        let regex = try? NSRegularExpression(pattern: #"(?:pid[=:\s]+|caller[:\s]+|client\s+pid[:\s]+|\[pid:)(\d+)"#, options: [.caseInsensitive])
        let selfPID = getpid()

        pipe.fileHandleForReading.readabilityHandler = { [weak self] fh in
            let data = fh.availableData
            guard !data.isEmpty, let text = String(data: data, encoding: .utf8) else { return }
            for lineSub in text.split(separator: "\n") {
                let line = String(lineSub)
                if line.contains("evaluatePolicy") || line.contains("ACM") || line.contains("Mechanism") || line.contains("Client") || line.contains("LAContext") || line.contains("pid") {
                    let ns = line as NSString
                    if let matches = regex?.matches(in: line, range: NSRange(location: 0, length: ns.length)) {
                        for m in matches {
                            if m.numberOfRanges >= 2, let pid = Int32(ns.substring(with: m.range(at: 1))), pid > 1, pid != selfPID {
                                self?.record(pid: pid)
                            }
                        }
                    }
                }
            }
        }
        try? p.run()
        self.proc = p
    }

    private func record(pid: Int32) {
        lock.lock()
        defer { lock.unlock() }
        let now = Date()
        recentPIDs.append((now, pid))
        recentPIDs.removeAll { now.timeIntervalSince($0.0) > 15 }
    }

    func latestCaller() -> CallerInfo? {
        lock.lock()
        let copy = recentPIDs
        lock.unlock()
        var seen = Set<Int32>()
        for (_, pid) in copy.reversed() {
            if seen.insert(pid).inserted {
                let info = inspectPID(pid)
                if let p = info.path,
                   !p.contains("LocalAuthentication.UIAgent"),
                   !p.contains("coreautha"),
                   !p.contains("coreauthd") {
                    return info
                }
            }
        }
        return nil
    }

    func stop() {
        proc?.terminate()
        proc = nil
    }
}

// MARK: - Unix Domain Socket Helper

func connectUnixSocket(path: String) throws -> Int32 {
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else {
        throw KeyError.cryptoError("socket() failed: \(errno)")
    }
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let bytes = path.utf8CString
    guard bytes.count <= MemoryLayout.size(ofValue: addr.sun_path) else {
        close(fd)
        throw KeyError.cryptoError("Unix socket path too long")
    }
    withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
        ptr.withMemoryRebound(to: CChar.self, capacity: bytes.count) { dst in
            for i in 0..<bytes.count { dst[i] = bytes[i] }
        }
    }
    let len = socklen_t(MemoryLayout<sockaddr_un>.size)
    let rc = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
            connect(fd, sa, len)
        }
    }
    guard rc == 0 else {
        let e = errno
        close(fd)
        throw KeyError.cryptoError("connect(\(path)) failed: \(e)")
    }
    return fd
}

func sendSocketJSON(_ fd: Int32, _ dict: [String: Any]) {
    guard let data = try? JSONSerialization.data(withJSONObject: dict, options: [.sortedKeys]) else { return }
    var payload = data
    payload.append(0x0A)
    payload.withUnsafeBytes { buf in
        guard let base = buf.baseAddress else { return }
        var sent = 0
        while sent < buf.count {
            let n = write(fd, base.advanced(by: sent), buf.count - sent)
            if n <= 0 { break }
            sent += n
        }
    }
}

// MARK: - GUI Seal Window

func saveSealedEnvelopeToOneNod(
    mayBin: String,
    gatewayOrigin: String?,
    title: String,
    existingItemID: String?,
    env: SealedEnvelope
) throws -> String {
    let enc = JSONEncoder()
    enc.outputFormatting = [.sortedKeys]
    let envJSON = try enc.encode(env)
    let envB64 = envJSON.base64EncodedString()

    let specData: Data
    var mayArgs: [String] = []
    if let origin = gatewayOrigin, !origin.isEmpty {
        mayArgs.append(contentsOf: ["--origin", origin])
    }
    if let itemID = existingItemID, !itemID.isEmpty {
        let patchSpec: [String: Any] = [
            "operations": [
                ["op": "replace", "field_id": "sealed_envelope", "value": envB64],
                ["op": "replace", "field_id": "device_id", "value": env.deviceID],
                ["op": "replace", "field_id": "host_uuid", "value": env.hostUUID],
                ["op": "replace", "field_id": "key_fingerprint", "value": env.keyFingerprint],
                ["op": "replace", "field_id": "format_version", "value": env.version],
            ]
        ]
        specData = try JSONSerialization.data(withJSONObject: patchSpec, options: [])
        mayArgs.append(contentsOf: ["item", "patch", "--item", itemID, "--spec", "-"])
    } else {
        let spec: [String: Any] = [
            "category": "SecureNote",
            "title": title,
            "fields": [
                [
                    "field_id": "sealed_envelope",
                    "field_type": "Concealed",
                    "label": "Sealed Envelope",
                    "value": envB64
                ],
                [
                    "field_id": "device_id",
                    "field_type": "Text",
                    "label": "Requester Device ID",
                    "value": env.deviceID
                ],
                [
                    "field_id": "host_uuid",
                    "field_type": "Text",
                    "label": "Host UUID",
                    "value": env.hostUUID
                ],
                [
                    "field_id": "key_fingerprint",
                    "field_type": "Text",
                    "label": "Key Fingerprint",
                    "value": env.keyFingerprint
                ],
                [
                    "field_id": "format_version",
                    "field_type": "Text",
                    "label": "Format Version",
                    "value": env.version
                ]
            ]
        ]
        specData = try JSONSerialization.data(withJSONObject: spec, options: [])
        mayArgs.append(contentsOf: ["item", "create", "--spec", "-"])
    }

    let p = Process()
    p.executableURL = URL(fileURLWithPath: mayBin)
    p.arguments = mayArgs
    let inPipe = Pipe()
    let outPipe = Pipe()
    let errPipe = Pipe()
    p.standardInput = inPipe
    p.standardOutput = outPipe
    p.standardError = errPipe
    try p.run()
    inPipe.fileHandleForWriting.write(specData)
    inPipe.fileHandleForWriting.closeFile()
    p.waitUntilExit()

    let outStr = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
    let errStr = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
    guard p.terminationStatus == 0 else {
        let opName = (existingItemID?.isEmpty == false) ? "may item patch" : "may item create"
        throw KeyError.cryptoError("\(opName) failed (exit \(p.terminationStatus)): \(errStr.trimmingCharacters(in: .whitespacesAndNewlines))")
    }
    return outStr.trimmingCharacters(in: .whitespacesAndNewlines)
}

func extractMayItemID(from mayOutput: String) -> String? {
    guard let data = mayOutput.data(using: .utf8),
          let obj = try? JSONSerialization.jsonObject(with: data, options: []) as? [String: Any],
          let rawID = obj["item_id"] as? String else {
        return nil
    }
    let trimmed = rawID.trimmingCharacters(in: .whitespacesAndNewlines)
    return trimmed.isEmpty ? nil : trimmed
}

final class SealWindowController: NSObject, NSApplicationDelegate, NSWindowDelegate {
    let titleText: String?
    let deviceID: String
    let mayBin: String
    let gatewayOrigin: String?
    let existingItemID: String?
    let publicKey: P256.KeyAgreement.PublicKey
    let pendingRotatedKeyBlob: Data?
    var window: NSWindow!
    var field: NSSecureTextField!
    var statusLabel: NSTextField!
    var okBtn: NSButton!
    var exitCode: Int32 = 1

    init(
        titleText: String?,
        deviceID: String,
        mayBin: String,
        gatewayOrigin: String?,
        existingItemID: String?,
        publicKey: P256.KeyAgreement.PublicKey,
        pendingRotatedKeyBlob: Data?
    ) {
        self.titleText = titleText
        self.deviceID = deviceID
        self.mayBin = mayBin
        self.gatewayOrigin = gatewayOrigin
        self.existingItemID = existingItemID
        self.publicKey = publicKey
        self.pendingRotatedKeyBlob = pendingRotatedKeyBlob
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let rect = NSRect(x: 0, y: 0, width: 490, height: 210)
        window = NSWindow(
            contentRect: rect,
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        window.title = "OneNod — Seal Mac System Password"
        window.center()
        window.level = .floating

        let content = NSView(frame: rect)
        let desc: String
        if let itemID = existingItemID, !itemID.isEmpty {
            desc = "Enter this Mac's login password.\nIt is encrypted immediately with this Mac's Secure Enclave public key and updates item \(itemID) in 1Password Agent Vault. Plaintext never touches disk, terminal, or any Agent."
        } else {
            let targetTitle = titleText ?? "OneNod System Auth — \(Host.current().localizedName ?? "Mac")"
            desc = "Enter this Mac's login password.\nIt is encrypted immediately with this Mac's Secure Enclave public key and saved as ciphertext in 1Password Agent Vault (“\(targetTitle)”). Plaintext never touches disk, terminal, or any Agent."
        }
        let lbl = NSTextField(wrappingLabelWithString: desc)
        lbl.frame = NSRect(x: 20, y: 120, width: 450, height: 72)
        content.addSubview(lbl)

        field = NSSecureTextField(frame: NSRect(x: 20, y: 80, width: 450, height: 26))
        field.placeholderString = "Mac login password"
        field.target = self
        field.action = #selector(onSeal)
        content.addSubview(field)

        statusLabel = NSTextField(labelWithString: "Key: \(sha256Hex(publicKey.x963Representation).prefix(16))... · Device: \(deviceID.prefix(8))...")
        statusLabel.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
        statusLabel.textColor = .secondaryLabelColor
        statusLabel.frame = NSRect(x: 20, y: 50, width: 450, height: 18)
        content.addSubview(statusLabel)

        let cancelBtn = NSButton(title: "Cancel", target: self, action: #selector(onCancel))
        cancelBtn.frame = NSRect(x: 240, y: 14, width: 90, height: 28)
        content.addSubview(cancelBtn)

        okBtn = NSButton(title: "Seal & Save", target: self, action: #selector(onSeal))
        okBtn.keyEquivalent = "\r"
        okBtn.frame = NSRect(x: 340, y: 14, width: 130, height: 28)
        content.addSubview(okBtn)

        window.contentView = content
        window.delegate = self
        window.makeKeyAndOrderFront(nil)
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
        window.makeFirstResponder(field)
    }

    func windowWillClose(_ notification: Notification) {
        field.stringValue = ""
        NSApp.terminate(nil)
    }

    @objc func onCancel() {
        field.stringValue = ""
        exitCode = 1
        NSApp.terminate(nil)
    }

    @objc func onSeal() {
        var pw = field.stringValue
        field.stringValue = ""
        guard !pw.isEmpty else {
            statusLabel.stringValue = "Password cannot be empty."
            return
        }
        var raw = Data(pw.utf8)
        pw = ""
        do {
            let env = try sealData(raw, deviceID: deviceID, using: publicKey)
            zeroData(&raw)
            okBtn.isEnabled = false
            field.isEnabled = false
            statusLabel.stringValue = (existingItemID?.isEmpty == false)
                ? "Encrypted locally! Approve item update on your phone..."
                : "Encrypted locally! Approve item creation on your phone..."
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let isUpdate = self.existingItemID?.isEmpty == false
                    let createTitle = self.titleText ?? "OneNod System Auth — \(Host.current().localizedName ?? "Mac")"
                    let mayOut = try saveSealedEnvelopeToOneNod(
                        mayBin: self.mayBin,
                        gatewayOrigin: self.gatewayOrigin,
                        title: createTitle,
                        existingItemID: self.existingItemID,
                        env: env
                    )
                    let savedItemID = extractMayItemID(from: mayOut) ?? self.existingItemID ?? ""
                    if let rotatedBlob = self.pendingRotatedKeyBlob {
                        try replaceSEKeyBlob(rotatedBlob)
                    }
                    DispatchQueue.main.async {
                        struct SealResult: Encodable {
                            let status: String
                            let title: String?
                            let itemID: String
                            let rotatedKey: Bool
                            let deviceID: String
                            let hostUUID: String
                            let keyFingerprint: String
                            let mayOutput: String
                        }
                        emitJSON(SealResult(
                            status: "sealed",
                            title: isUpdate ? nil : createTitle,
                            itemID: savedItemID,
                            rotatedKey: self.pendingRotatedKeyBlob != nil,
                            deviceID: env.deviceID,
                            hostUUID: env.hostUUID,
                            keyFingerprint: env.keyFingerprint,
                            mayOutput: mayOut
                        ))
                        self.exitCode = 0
                        NSApp.terminate(nil)
                    }
                } catch {
                    DispatchQueue.main.async {
                        logErr("Save to OneNod failed: \(error)")
                        self.statusLabel.stringValue = "Failed: \(error)"
                        self.okBtn.isEnabled = true
                        self.field.isEnabled = true
                    }
                }
            }
        } catch {
            zeroData(&raw)
            logErr("Seal failed: \(error)")
            exitCode = 2
            NSApp.terminate(nil)
        }
    }
}

// MARK: - Subcommands

func cmdStatus() {
    struct StatusReport: Codable {
        let bundleID: String?
        let executablePath: String
        let axTrusted: Bool
        let secureEnclaveAvailable: Bool
        let consoleLoggedIn: Bool
        let consoleUnlocked: Bool
        let consoleDetail: String
        let hostUUID: String
        let uid: UInt32
        let username: String
        let keyInitialized: Bool
        let keyFingerprint: String?
        let selfCodeInfo: CallerInfo
    }
    let loggedIn = checkConsoleSession(allowLockedScreen: true)
    let session = isUnlockedConsoleSession()
    var keyInit = false
    var fp: String? = nil
    if let k = try? initOrLoadSEKey(createIfMissing: false) {
        keyInit = true
        fp = sha256Hex(k.publicKey.x963Representation)
    }
    emitJSON(StatusReport(
        bundleID: Bundle.main.bundleIdentifier,
        executablePath: CommandLine.arguments[0],
        axTrusted: AXIsProcessTrusted(),
        secureEnclaveAvailable: SecureEnclave.isAvailable,
        consoleLoggedIn: loggedIn.ok,
        consoleUnlocked: session.ok,
        consoleDetail: session.detail,
        hostUUID: hardwareUUID(),
        uid: getuid(),
        username: NSUserName(),
        keyInitialized: keyInit,
        keyFingerprint: fp,
        selfCodeInfo: inspectPID(getpid())
    ))
}

func cmdRequestAX() {
    let opts = [kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: true] as CFDictionary
    let trusted = AXIsProcessTrustedWithOptions(opts)
    emitJSON(["axTrusted": trusted])
}

func cmdInitKey(args: [String]) {
    let rotate = args.contains("--rotate-key")
    do {
        let key: SecureEnclave.P256.KeyAgreement.PrivateKey
        if rotate {
            key = try createDeviceSEKey()
            try replaceSEKeyBlob(key.dataRepresentation)
        } else {
            key = try initOrLoadSEKey(createIfMissing: true)
        }
        let pub = key.publicKey.x963Representation
        emitJSON([
            "status": rotate ? "rotated" : "ready",
            "hostUUID": hardwareUUID(),
            "keyFingerprint": sha256Hex(pub),
            "publicKeyX963B64": pub.base64EncodedString()
        ])
    } catch {
        logErr("init-key failed: \(error)")
        exit(1)
    }
}

func cmdSealGUI(args: [String]) {
    var explicitTitle: String? = nil
    var deviceID = ""
    var mayBin = kDefaultMayPath
    var gatewayOrigin: String? = nil
    var existingItemID: String? = nil
    var rotateKey = false
    var i = 0
    while i < args.count {
        switch args[i] {
        case "--title": if i + 1 < args.count { explicitTitle = args[i + 1]; i += 2 } else { i += 1 }
        case "--device-id": if i + 1 < args.count { deviceID = args[i + 1]; i += 2 } else { i += 1 }
        case "--may-bin": if i + 1 < args.count { mayBin = args[i + 1]; i += 2 } else { i += 1 }
        case "--origin": if i + 1 < args.count { gatewayOrigin = args[i + 1]; i += 2 } else { i += 1 }
        case "--item": if i + 1 < args.count { existingItemID = args[i + 1]; i += 2 } else { i += 1 }
        case "--rotate-key": rotateKey = true; i += 1
        default: i += 1
        }
    }
    guard !deviceID.isEmpty else {
        logErr("Missing --device-id")
        exit(2)
    }
    let trimmedItemID = existingItemID?.trimmingCharacters(in: .whitespacesAndNewlines)
    let normalizedItemID = (trimmedItemID?.isEmpty == false) ? trimmedItemID : nil
    let trimmedTitle = explicitTitle?.trimmingCharacters(in: .whitespacesAndNewlines)
    let normalizedTitle = (trimmedTitle?.isEmpty == false) ? trimmedTitle : nil
    if normalizedItemID != nil && normalizedTitle != nil {
        logErr("--title cannot be combined with --item")
        exit(2)
    }
    let titleText: String? = (normalizedItemID != nil)
        ? nil
        : (normalizedTitle ?? "OneNod System Auth — \(Host.current().localizedName ?? "Mac")")
    do {
        let key: SecureEnclave.P256.KeyAgreement.PrivateKey
        let pendingBlob: Data?
        if rotateKey {
            // Defer replacing the Keychain entry until the new ciphertext is persisted to 1Password.
            key = try createDeviceSEKey()
            pendingBlob = key.dataRepresentation
        } else {
            key = try initOrLoadSEKey(createIfMissing: true)
            pendingBlob = nil
        }
        let app = NSApplication.shared
        let delegate = SealWindowController(
            titleText: titleText,
            deviceID: deviceID,
            mayBin: mayBin,
            gatewayOrigin: gatewayOrigin,
            existingItemID: normalizedItemID,
            publicKey: key.publicKey,
            pendingRotatedKeyBlob: pendingBlob
        )
        app.delegate = delegate
        app.run()
        exit(delegate.exitCode)
    } catch {
        logErr("seal-gui failed: \(error)")
        exit(1)
    }
}

func cmdDialogSession(args: [String]) -> Int32 {
    var socketPath = ""
    var reasonContains: String? = nil
    var timeoutSec = 30.0
    var i = 0
    while i < args.count {
        switch args[i] {
        case "--socket": if i + 1 < args.count { socketPath = args[i + 1]; i += 2 } else { i += 1 }
        case "--reason-contains": if i + 1 < args.count { reasonContains = args[i + 1]; i += 2 } else { i += 1 }
        case "--timeout": if i + 1 < args.count { timeoutSec = Double(args[i + 1]) ?? 30.0; i += 2 } else { i += 1 }
        default: i += 1
        }
    }
    guard !socketPath.isEmpty else {
        logErr("Missing --socket <path>")
        return 2
    }
    let fd: Int32
    do {
        fd = try connectUnixSocket(path: socketPath)
    } catch {
        logErr("Socket connect error: \(error)")
        return 1
    }
    defer { close(fd) }

    guard AXIsProcessTrusted() else {
        sendSocketJSON(fd, ["event": "error", "error": "accessibility_permission_missing"])
        return 1
    }
    let session0 = isUnlockedConsoleSession()
    guard session0.ok else {
        sendSocketJSON(fd, ["event": "error", "error": "console_session_locked"])
        return 1
    }

    let tracker = LACallerTracker()
    tracker.start()
    defer { tracker.stop() }

    let waitDeadline = Date().addingTimeInterval(timeoutSec)
    var matched: LADialogMatch? = nil
    while Date() < waitDeadline {
        if let m = findLADialog(reasonContains: reasonContains) {
            matched = m
            break
        }
        Thread.sleep(forTimeInterval: 0.1)
    }
    guard let dialog = matched else {
        sendSocketJSON(fd, ["event": "error", "error": "dialog_not_found"])
        return 1
    }

    let caller = tracker.latestCaller()
    let initiator = dialog.title.isEmpty ? (caller?.signingID ?? "macOS") : dialog.title
    // Drop the first static text only when it duplicates the already-shown window title.
    let effectiveTexts: [String]
    if let first = dialog.staticTexts.first, first == dialog.title, dialog.staticTexts.count > 1 {
        effectiveTexts = Array(dialog.staticTexts.dropFirst())
    } else {
        effectiveTexts = dialog.staticTexts
    }
    let reasonText = effectiveTexts.isEmpty ? initiator : effectiveTexts.joined(separator: " ")

    var observedEvent: [String: Any] = [
        "event": "dialog_observed",
        "initiator": initiator,
        "reason": reasonText,
        "ui_agent_pid": Int(dialog.uiAgentPID),
        "auth_mode": dialog.secureField != nil ? "password" : "biometric_fallback"
    ]
    if let c = caller {
        observedEvent["caller_pid"] = Int(c.pid)
        // Log stream PIDs are advisory observations without cryptographic binding to the AX window.
        observedEvent["initiator_verified"] = false
        if let sid = c.signingID { observedEvent["initiator_signing_id"] = sid }
        if let tid = c.teamID { observedEvent["initiator_team_id"] = tid }
    }
    sendSocketJSON(fd, observedEvent)

    // Monitor dialog liveness while waiting for may's command over socket.
    // Keep Touch ID / Apple Watch prompts untouched so the user can approve locally faster;
    // if the user completes or dismisses the dialog locally, report dialog_lost immediately.
    let flags = fcntl(fd, F_GETFL, 0)
    _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

    var buffer = Data()
    var readChunk = [UInt8](repeating: 0, count: 4096)
    let commandDeadline = Date().addingTimeInterval(150.0)

    while Date() < commandDeadline {
        let sess = isUnlockedConsoleSession()
        let fieldGone = dialog.secureField.map { axIsConfirmedGone($0) } ?? false
        if !sess.ok || axIsConfirmedGone(dialog.window) || fieldGone {
            sendSocketJSON(fd, ["event": "dialog_lost", "reason": sess.ok ? "dialog_closed" : "session_locked"])
            return 0
        }
        let n = read(fd, &readChunk, readChunk.count)
        if n > 0 {
            buffer.append(readChunk, count: n)
            if let nlIdx = buffer.firstIndex(of: 0x0A) {
                let lineData = buffer.subdata(in: 0..<nlIdx)
                guard let obj = try? JSONSerialization.jsonObject(with: lineData) as? [String: Any],
                      let cmd = obj["cmd"] as? String else {
                    sendSocketJSON(fd, ["event": "error", "error": "invalid_command"])
                    return 1
                }
                if cmd == "cancel" {
                    return 0
                }
                if cmd == "unseal_and_fill" {
                    guard let envStr = obj["envelope"] as? String else {
                        sendSocketJSON(fd, ["event": "filled", "ok": false, "error": "missing_envelope"])
                        return 1
                    }
                    guard let authDeadline = parseAuthorizedUntil(obj["authorized_until"] as? String),
                          Date() < authDeadline else {
                        sendSocketJSON(fd, ["event": "filled", "ok": false, "error": "approval_expired"])
                        return 1
                    }
                    let expectedDeviceID = obj["device_id"] as? String ?? ""
                    // Final liveness, Apple UIAgent signature, deadline, and console session check before transitioning/decrypting
                    let finalSession = isUnlockedConsoleSession()
                    guard finalSession.ok,
                          Date() < authDeadline,
                          isVerifiedAppleLAUIAgent(pid: dialog.uiAgentPID),
                          axIsAlive(dialog.window) else {
                        sendSocketJSON(fd, ["event": "filled", "ok": false, "error": "dialog_or_session_invalidated"])
                        return 1
                    }

                    // Resolve the password field: if the sheet is still in Touch ID / Apple Watch mode,
                    // press "Use Password..." only now (after explicit Passkey approval) and wait for the field.
                    var activeWindow = dialog.window
                    let currentInfo = inspectLAWindow(activeWindow)
                    var activeField = currentInfo.secureField
                    var activeConfirmButton = currentInfo.confirmButton ?? dialog.confirmButton

                    if activeField == nil {
                        guard let switchBtn = currentInfo.usePasswordButton ?? dialog.usePasswordButton,
                              axIsAlive(switchBtn) else {
                            sendSocketJSON(fd, ["event": "filled", "ok": false, "error": "password_fallback_unavailable"])
                            return 1
                        }
                        let switchErr = AXUIElementPerformAction(switchBtn, kAXPressAction as CFString)
                        guard switchErr == .success else {
                            sendSocketJSON(fd, ["event": "filled", "ok": false, "error": "ax_switch_password_failed_\(switchErr.rawValue)"])
                            return 1
                        }
                        let transitionDeadline = min(authDeadline, Date().addingTimeInterval(3.0))
                        while Date() < transitionDeadline {
                            guard isUnlockedConsoleSession().ok,
                                  isVerifiedAppleLAUIAgent(pid: dialog.uiAgentPID) else {
                                sendSocketJSON(fd, ["event": "filled", "ok": false, "error": "dialog_or_session_invalidated"])
                                return 1
                            }
                            if axIsAlive(activeWindow) {
                                let updated = inspectLAWindow(activeWindow)
                                if let f = updated.secureField {
                                    activeField = f
                                    activeConfirmButton = updated.confirmButton
                                    break
                                }
                            } else if let (newWin, newInfo) = findPasswordWindowInPID(
                                dialog.uiAgentPID,
                                reasonContains: reasonContains
                            ), let f = newInfo.secureField {
                                activeWindow = newWin
                                activeField = f
                                activeConfirmButton = newInfo.confirmButton
                                break
                            }
                            Thread.sleep(forTimeInterval: 0.05)
                        }
                    }

                    guard let targetField = activeField,
                          isUnlockedConsoleSession().ok,
                          Date() < authDeadline,
                          isVerifiedAppleLAUIAgent(pid: dialog.uiAgentPID),
                          axIsAlive(activeWindow),
                          axIsAlive(targetField),
                          axIsSettable(targetField, kAXValueAttribute) else {
                        sendSocketJSON(fd, ["event": "filled", "ok": false, "error": "password_field_not_ready"])
                        return 1
                    }

                    do {
                        let envelope = try decodeEnvelopeString(envStr)
                        let key = try initOrLoadSEKey(createIfMissing: false)
                        var secretBytes = try unsealToData(envelope, expectedDeviceID: expectedDeviceID, using: key)
                        defer { zeroData(&secretBytes) }
                        guard var secretStr = String(data: secretBytes, encoding: .utf8) else {
                            throw KeyError.cryptoError("non_utf8_secret")
                        }
                        defer { secretStr = "" }

                        guard Date() < authDeadline, isVerifiedAppleLAUIAgent(pid: dialog.uiAgentPID) else {
                            sendSocketJSON(fd, ["event": "filled", "ok": false, "error": "approval_expired"])
                            return 1
                        }
                        let setErr = AXUIElementSetAttributeValue(
                            targetField,
                            kAXValueAttribute as CFString,
                            secretStr as CFTypeRef
                        )
                        secretStr = ""
                        zeroData(&secretBytes)
                        guard setErr == .success else {
                            sendSocketJSON(fd, ["event": "filled", "ok": false, "error": "ax_set_failed_\(setErr.rawValue)"])
                            return 1
                        }
                        Thread.sleep(forTimeInterval: 0.08)
                        guard Date() < authDeadline, isVerifiedAppleLAUIAgent(pid: dialog.uiAgentPID) else {
                            sendSocketJSON(fd, ["event": "filled", "ok": false, "error": "approval_expired"])
                            return 1
                        }
                        let submitSession = isUnlockedConsoleSession()
                        guard submitSession.ok else {
                            sendSocketJSON(fd, ["event": "filled", "ok": false, "error": submitSession.detail])
                            return 1
                        }
                        var submitErr: AXError = .failure
                        if let btn = activeConfirmButton {
                            submitErr = AXUIElementPerformAction(btn, kAXPressAction as CFString)
                        } else {
                            submitErr = AXUIElementPerformAction(targetField, kAXConfirmAction as CFString)
                        }
                        let closeDeadline = Date().addingTimeInterval(5.0)
                        var closed = false
                        while Date() < closeDeadline {
                            if axIsConfirmedGone(targetField) || axIsConfirmedGone(activeWindow) {
                                closed = true
                                break
                            }
                            Thread.sleep(forTimeInterval: 0.1)
                        }
                        sendSocketJSON(fd, [
                            "event": "filled",
                            "ok": submitErr == .success && closed,
                            "dialog_closed": closed,
                            "submit_ax_error": Int(submitErr.rawValue)
                        ])
                        return submitErr == .success && closed ? 0 : 1
                    } catch {
                        sendSocketJSON(fd, ["event": "filled", "ok": false, "error": "\(error)"])
                        return 1
                    }
                }
            }
        } else if n == 0 {
            // Peer closed connection
            return 0
        } else if errno != EAGAIN && errno != EWOULDBLOCK {
            return 1
        }
        Thread.sleep(forTimeInterval: 0.1)
    }
    sendSocketJSON(fd, ["event": "dialog_lost", "reason": "timeout"])
    return 1
}

func readEnvelopeFromSocket(path: String) throws -> String {
    let fd = try connectUnixSocket(path: path)
    defer { close(fd) }
    var data = Data()
    var buf = [UInt8](repeating: 0, count: 4096)
    while true {
        let n = read(fd, &buf, buf.count)
        if n > 0 {
            data.append(buf, count: n)
            if data.count > 65536 {
                throw KeyError.cryptoError("envelope too large")
            }
        } else if n == 0 {
            break
        } else {
            throw KeyError.cryptoError("socket read error: \(errno)")
        }
    }
    guard let s = String(data: data, encoding: .utf8) else {
        throw KeyError.cryptoError("invalid utf8 envelope")
    }
    return s
}

func cmdSudoUnseal(args: [String]) -> Int32 {
    var expectedDeviceID = ""
    var authorizedUntilStr = ""
    var socketPath = ""
    var i = 0
    while i < args.count {
        switch args[i] {
        case "--device-id":
            if i + 1 < args.count { expectedDeviceID = args[i + 1]; i += 2 } else { i += 1 }
        case "--authorized-until":
            if i + 1 < args.count { authorizedUntilStr = args[i + 1]; i += 2 } else { i += 1 }
        case "--socket":
            if i + 1 < args.count { socketPath = args[i + 1]; i += 2 } else { i += 1 }
        default:
            i += 1
        }
    }
    guard !expectedDeviceID.isEmpty else {
        logErr("Refusing sudo unseal: missing --device-id")
        return 1
    }
    guard let deadline = parseAuthorizedUntil(authorizedUntilStr), Date() < deadline else {
        logErr("Refusing sudo unseal: missing or expired --authorized-until")
        return 1
    }
    guard isStdoutPipe() else {
        logErr("Refusing sudo unseal: stdout must be a pipe")
        return 1
    }
    guard hasTrustedSudoAncestor() else {
        logErr("Refusing sudo unseal: must be invoked by /usr/bin/sudo")
        return 1
    }
    let session = checkConsoleSession(allowLockedScreen: true)
    guard session.ok else {
        logErr("Refusing sudo unseal: \(session.detail)")
        return 1
    }
    let rawStr: String
    if !socketPath.isEmpty {
        do {
            rawStr = try readEnvelopeFromSocket(path: socketPath)
        } catch {
            logErr("Failed reading envelope from socket: \(error)")
            return 1
        }
    } else {
        let rawData = FileHandle.standardInput.readDataToEndOfFile()
        guard let decoded = String(data: rawData, encoding: .utf8) else {
            logErr("Invalid UTF-8 envelope on stdin")
            return 1
        }
        rawStr = decoded
    }
    guard !rawStr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
        logErr("Empty sealed envelope")
        return 1
    }
    do {
        guard Date() < deadline else {
            logErr("Refusing sudo unseal: approval expired")
            return 1
        }
        let envelope = try decodeEnvelopeString(rawStr)
        let key = try initOrLoadSEKey(createIfMissing: false)
        var secretBytes = try unsealToData(envelope, expectedDeviceID: expectedDeviceID, using: key, allowLockedScreen: true)
        defer { zeroData(&secretBytes) }
        FileHandle.standardOutput.write(secretBytes)
        FileHandle.standardOutput.write(Data([0x0A]))
        return 0
    } catch {
        logErr("sudo-unseal failed: \(error)")
        return 1
    }
}

// MARK: - Entry Point

let rawArgs = Array(CommandLine.arguments.dropFirst())
let cmd = rawArgs.first ?? "status"
let rest = Array(rawArgs.dropFirst())

switch cmd {
case "status":
    cmdStatus()
case "request-ax":
    cmdRequestAX()
case "init-key":
    cmdInitKey(args: rest)
case "seal-gui":
    cmdSealGUI(args: rest)
case "dialog-session":
    exit(cmdDialogSession(args: rest))
case "sudo-unseal":
    exit(cmdSudoUnseal(args: rest))
default:
    logErr("Unknown subcommand: \(cmd)")
    exit(2)
}
