import SwiftUI
import CryptoKit
import CommonCrypto
import Security

/// Install passcode, chosen by the user at first setup. Only a salted
/// PBKDF2-HMAC-SHA256 verifier is kept, in the Keychain — never the
/// passcode itself, and nothing is baked into the app. Note honestly:
/// a 6-digit code has only 1,000,000 possibilities, so this stops
/// casual use of the installed app, it is not strong secrecy.
/// Forgot it? Delete and reinstall the app: setup runs again (the
/// configured flag lives in app data, which reinstall clears).
enum InstallPasscode {
    private static let iterations = 120_000
    private static let account = "install-passcode"
    private static let configuredKey = "installPasscodeConfigured"

    private struct Record: Codable {
        var saltHex: String
        var verifierHex: String
        var iterations: Int
    }

    static var isSet: Bool {
        UserDefaults.standard.bool(forKey: configuredKey) && load() != nil
    }

    /// Stores a fresh salted verifier for `code` in the Keychain.
    @discardableResult
    static func set(_ code: String) -> Bool {
        let salt = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
        let record = Record(saltHex: salt.hexString,
                            verifierHex: derive(code, salt: salt,
                                                iterations: iterations).hexString,
                            iterations: iterations)
        guard let data = try? JSONEncoder().encode(record) else { return false }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)
        var add = query
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        guard SecItemAdd(add as CFDictionary, nil) == errSecSuccess else { return false }
        UserDefaults.standard.set(true, forKey: configuredKey)
        return true
    }

    static func matches(_ code: String) -> Bool {
        guard let record = load() else { return false }
        let derived = derive(code, salt: Data(hexString: record.saltHex),
                             iterations: record.iterations)
        let expected = Data(hexString: record.verifierHex)
        guard derived.count == expected.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<derived.count { diff |= derived[i] ^ expected[i] }
        return diff == 0
    }

    private static func load() -> Record? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data else { return nil }
        return try? JSONDecoder().decode(Record.self, from: data)
    }

    private static func derive(_ code: String, salt: Data, iterations: Int) -> Data {
        var derived = Data(count: 32)
        let password = Array(code.utf8)
        _ = derived.withUnsafeMutableBytes { out in
            salt.withUnsafeBytes { saltBytes in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2), password, password.count,
                    saltBytes.baseAddress?.assumingMemoryBound(to: UInt8.self),
                    salt.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                    UInt32(iterations),
                    out.baseAddress?.assumingMemoryBound(to: UInt8.self), 32)
            }
        }
        return derived
    }
}

private extension Data {
    init(hexString: String) {
        var data = Data()
        var index = hexString.startIndex
        while index < hexString.endIndex {
            let next = hexString.index(index, offsetBy: 2)
            data.append(UInt8(hexString[index..<next], radix: 16) ?? 0)
            index = next
        }
        self = data
    }
    var hexString: String { map { String(format: "%02x", $0) }.joined() }
}

/// One passcode entry screen (create / confirm / unlock / change steps
/// all reuse it). Calls `onComplete` with the 6 digits entered; the
/// caller decides whether they were right and can shake via `shake`.
struct PasscodeEntryView: View {
    var title: String
    var subtitle: String? = nil
    @Binding var shake: Int
    var lockedUntil: Date? = nil
    var cancelTitle: String = "Cancel"
    var onCancel: () -> Void
    var onComplete: (String) -> Void

    @State private var entry = ""

    var body: some View {
        ZStack {
            LinearGradient(colors: [.blue.opacity(0.55), .purple.opacity(0.45), .black],
                           startPoint: .topLeading, endPoint: .bottomTrailing)
                .ignoresSafeArea()
            VStack(spacing: 28) {
                Spacer()
                VStack(spacing: 8) {
                    Text(title)
                        .font(.title3.weight(.semibold)).foregroundStyle(.white)
                    if let subtitle {
                        Text(subtitle)
                            .font(.footnote).foregroundStyle(.white.opacity(0.8))
                            .multilineTextAlignment(.center)
                    }
                }
                HStack(spacing: 18) {
                    ForEach(0..<6, id: \.self) { i in
                        Circle()
                            .strokeBorder(.white, lineWidth: 1.5)
                            .background(Circle().fill(i < entry.count ? .white : .clear))
                            .frame(width: 13, height: 13)
                    }
                }
                .modifier(ShakeEffect(animatableData: CGFloat(shake)))
                keypad
                if let lockedUntil, lockedUntil > Date() {
                    Text("Try again in \(Int(lockedUntil.timeIntervalSinceNow) + 1)s")
                        .font(.footnote).foregroundStyle(.white.opacity(0.8))
                }
                Spacer()
                Button(cancelTitle) { entry = ""; onCancel() }
                    .foregroundStyle(.white).padding(.bottom, 12)
            }
            .padding()
            .glassScreen()
        }
        .onChange(of: shake) { _, _ in entry = "" }
    }

    private var keypad: some View {
        let rows: [[String]] = [["1","2","3"],["4","5","6"],["7","8","9"],["","0","⌫"]]
        let letters = ["1":"","2":"ABC","3":"DEF","4":"GHI","5":"JKL","6":"MNO",
                       "7":"PQRS","8":"TUV","9":"WXYZ","0":""]
        return VStack(spacing: 18) {
            ForEach(rows, id: \.self) { row in
                HStack(spacing: 24) {
                    ForEach(row, id: \.self) { key in
                        if key.isEmpty {
                            Color.clear.frame(width: 76, height: 76)
                        } else {
                            Button { tap(key) } label: {
                                VStack(spacing: 0) {
                                    Text(key).font(.system(size: key == "⌫" ? 26 : 34, weight: .regular))
                                    if let sub = letters[key], !sub.isEmpty {
                                        Text(sub).font(.system(size: 10, weight: .semibold))
                                            .tracking(2)
                                    }
                                }
                                .foregroundStyle(.white)
                                .frame(width: 76, height: 76)
                                .glassCircle()
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            }
        }
    }

    private func tap(_ key: String) {
        if let lockedUntil, lockedUntil > Date() { return }
        if key == "⌫" { if !entry.isEmpty { entry.removeLast() }; return }
        guard entry.count < 6 else { return }
        entry += key
        guard entry.count == 6 else { return }
        let code = entry
        entry = ""
        onComplete(code)
    }
}

/// The install gate. First run: choose a 6-digit passcode and confirm
/// it, then straight in. Later runs: enter it to unlock.
struct PasscodeGateView<Content: View>: View {
    @ViewBuilder var content: () -> Content
    @State private var unlocked = false
    @State private var shake = 0
    @State private var failures = 0
    @State private var lockedUntil: Date?
    /// The first entry during setup, waiting for its confirmation.
    @State private var pendingSetup: String?
    @State private var setupNote: String?

    var body: some View {
        if unlocked {
            content()
        } else if !InstallPasscode.isSet {
            if let pendingSetup {
                PasscodeEntryView(title: "Confirm Passcode",
                                  subtitle: setupNote,
                                  shake: $shake,
                                  onCancel: { self.pendingSetup = nil }) { code in
                    if code == pendingSetup {
                        if InstallPasscode.set(code) {
                            withAnimation(.smooth) { unlocked = true }
                        } else {
                            setupNote = "Couldn't save it. Try again."
                            self.pendingSetup = nil
                        }
                    } else {
                        withAnimation(.default) { shake += 1 }
                        setupNote = "Those didn't match. Choose again."
                        self.pendingSetup = nil
                    }
                }
            } else {
                PasscodeEntryView(title: "Create Passcode",
                                  subtitle: setupNote ?? "Choose a 6-digit passcode. You'll need it to install apps.",
                                  shake: $shake,
                                  onCancel: {}) { code in
                    setupNote = nil
                    pendingSetup = code
                }
            }
        } else {
            PasscodeEntryView(title: "Enter Passcode",
                              subtitle: "Forgot it? Delete and reinstall the app to set a new one.",
                              shake: $shake,
                              lockedUntil: lockedUntil,
                              onCancel: {}) { code in
                if InstallPasscode.matches(code) {
                    withAnimation(.smooth) { unlocked = true }
                } else {
                    failures += 1
                    withAnimation(.default) { shake += 1 }
                    if failures >= 5 {
                        lockedUntil = Date().addingTimeInterval(60)
                        failures = 0
                    }
                }
            }
        }
    }
}

/// Settings section: change the install passcode (current one first).
struct PasscodeSettingsSection: View {
    @State private var showChange = false

    var body: some View {
        Section {
            Button {
                showChange = true
            } label: {
                Label("Change install passcode", systemImage: "lock")
            }
        } header: {
            Text("Install Passcode")
        } footer: {
            Text("Asked before installing. Forgot it? Delete and reinstall the app to set a new one.")
        }
        .sheet(isPresented: $showChange) { ChangePasscodeView() }
    }
}

/// Current passcode, then new, then confirm. Same glass keypad.
private struct ChangePasscodeView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var shake = 0
    @State private var failures = 0
    @State private var lockedUntil: Date?
    @State private var step = 0  // 0 current, 1 new, 2 confirm
    @State private var pendingNew: String?
    @State private var note: String?

    var body: some View {
        switch step {
        case 0:
            PasscodeEntryView(title: "Enter Current Passcode",
                              subtitle: note,
                              shake: $shake,
                              lockedUntil: lockedUntil,
                              onCancel: { dismiss() }) { code in
                if InstallPasscode.matches(code) {
                    note = nil
                    step = 1
                } else {
                    failures += 1
                    withAnimation(.default) { shake += 1 }
                    if failures >= 5 {
                        lockedUntil = Date().addingTimeInterval(60)
                        failures = 0
                    }
                }
            }
        case 1:
            PasscodeEntryView(title: "Create New Passcode",
                              subtitle: note,
                              shake: $shake,
                              onCancel: { dismiss() }) { code in
                note = nil
                pendingNew = code
                step = 2
            }
        default:
            PasscodeEntryView(title: "Confirm New Passcode",
                              shake: $shake,
                              onCancel: { dismiss() }) { code in
                if code == pendingNew, InstallPasscode.set(code) {
                    dismiss()
                } else {
                    withAnimation(.default) { shake += 1 }
                    note = "Those didn't match. Choose again."
                    pendingNew = nil
                    step = 1
                }
            }
        }
    }
}

private struct ShakeEffect: GeometryEffect {
    var animatableData: CGFloat
    func effectValue(size: CGSize) -> ProjectionTransform {
        ProjectionTransform(CGAffineTransform(
            translationX: 10 * sin(animatableData * .pi * 4), y: 0))
    }
}

private extension View {
    @ViewBuilder func glassCircle() -> some View {
        if #available(iOS 26.0, *) {
            self.glassEffect(.regular.interactive(), in: .circle)
        } else {
            self.background(.ultraThinMaterial, in: Circle())
                .overlay(Circle().strokeBorder(.white.opacity(0.35), lineWidth: 0.5))
        }
    }
    @ViewBuilder func glassScreen() -> some View {
        if #available(iOS 26.0, *) {
            self.glassEffect(.regular, in: .rect(cornerRadius: 0))
        } else {
            self.background(.ultraThinMaterial)
        }
    }
}
