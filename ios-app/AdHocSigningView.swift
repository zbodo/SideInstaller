import Foundation
import SideInstallerFFI
import SwiftUI
import UniformTypeIdentifiers

/// The install's source (download vs. imported IPA) is separate from its signer.
enum InstallSigningMethod: String, CaseIterable {
    case appleID
    case localAdHoc

    var title: String {
        switch self {
        case .appleID: return "Apple ID"
        case .localAdHoc: return signingText("Local Ad Hoc", "本地 Ad Hoc")
        }
    }
}

enum InstallSigningPlan {
    case appleID
    case localAdHoc(AdHocCredentials, bundleID: String)

    init?(method: InstallSigningMethod, credentials: AdHocCredentials?, bundleID: String) {
        switch method {
        case .appleID:
            self = .appleID
        case .localAdHoc:
            guard let credentials else { return nil }
            self = .localAdHoc(credentials, bundleID: bundleID.trimmingCharacters(in: .whitespacesAndNewlines))
        }
    }
}

/// Keep this fork's new labels available in English and Simplified Chinese.
func signingText(_ english: String, _ chinese: String) -> String {
    Localizer.locale.language.languageCode?.identifier == "zh" ? chinese : english
}

/// A snapshot used in memory while signing. AdHocCredentialStore persists
/// the files and password separately. None of them enters the activity log.
struct AdHocCredentials {
    let p12: Data
    let profile: Data
    let password: String

    func sign(ipa: URL, scratch: URL, bundleID: String, udid: String) throws -> String {
        guard !password.utf8.contains(0), !bundleID.utf8.contains(0) else {
            throw EngineError.message("The password or Bundle ID contains an invalid character.")
        }
        var signed: UnsafeMutablePointer<CChar>?
        var error: UnsafeMutablePointer<CChar>?
        let rc = p12.withUnsafeBytes { keyBytes in
            profile.withUnsafeBytes { profileBytes in
                si_sign_adhoc(ipa.path, scratch.path, keyBytes.bindMemory(to: UInt8.self).baseAddress,
                              p12.count, password, profileBytes.bindMemory(to: UInt8.self).baseAddress,
                              profile.count, bundleID, udid, &signed, &error)
            }
        }
        defer {
            if let signed { si_string_free(signed) }
            if let error { si_string_free(error) }
        }
        guard rc == 0, let signed else {
            throw EngineError.message(error.map { String(cString: $0) } ?? "Local Ad Hoc signing failed.")
        }
        return String(cString: signed)
    }
}

struct AdHocSigningView: View {
    let onSelect: (AdHocCredentials) throws -> Void
    @Environment(\.dismiss) private var dismiss
    @State private var p12: (String, Data)?
    @State private var profile: (String, Data)?
    @State private var password = ""
    @State private var picking = false
    @State private var kind = FileKind.identity
    @State private var failure: String?

    private enum FileKind {
        case identity, profile
        var suffix: String { self == .identity ? "p12" : "mobileprovision" }
        var type: UTType { UTType(filenameExtension: suffix) ?? .data }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Button(p12?.0 ?? signingText("Choose PKCS#12 (.p12)", "选择 PKCS#12（.p12）")) {
                        kind = .identity
                        picking = true
                    }
                    SecureField(signingText("PKCS#12 password (if set)", "PKCS#12 密码（如有）"), text: $password)
                        .textContentType(.password)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    Button(profile?.0 ?? signingText("Choose Ad Hoc profile (.mobileprovision)", "选择 Ad Hoc 描述文件（.mobileprovision）")) {
                        kind = .profile
                        picking = true
                    }
                } footer: {
                    Text(signingText("Use an Apple Distribution identity and a wildcard Ad Hoc profile that includes this device. The files are saved privately in the app and the password stays in this device’s Keychain.", "使用 Apple Distribution 证书，以及包含当前设备的通配 Ad Hoc 描述文件。文件保存在应用私有目录，密码保存在本机钥匙串。"))
                }
                Section {
                    Text(signingText("This mode does not register App IDs, create or revoke certificates, or sign in to Apple.",
                                     "此方式不会注册 App ID、创建或吊销证书，也不需要登录 Apple。"))
                    Text(signingText("App-specific capabilities and SideStore’s automatic setup are not carried over. Apple Watch and App Clips are not supported.",
                                     "不会保留应用专属权限，也不会自动配置 SideStore。不支持 Apple Watch 应用和轻 App。"))
                }
                if let failure { Text(failure).foregroundStyle(.red) }
            }
            .navigationTitle(signingText("Local Ad Hoc Signing", "本地 Ad Hoc 签名"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(L("Cancel")) { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(signingText("Save Signing Files", "保存签名文件")) {
                        guard let p12, let profile else { return }
                        do {
                            try onSelect(AdHocCredentials(p12: p12.1, profile: profile.1, password: password))
                            password = ""
                            dismiss()
                        } catch {
                            failure = error.localizedDescription
                        }
                    }
                    .disabled(p12 == nil || profile == nil)
                }
            }
            .fileImporter(isPresented: $picking, allowedContentTypes: [kind.type], allowsMultipleSelection: false) {
                load($0, kind: kind)
            }
        }
    }

    private func load(_ result: Result<[URL], any Error>, kind: FileKind) {
        failure = nil
        do {
            guard let url = try result.get().first else { return }
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            guard url.pathExtension.lowercased() == kind.suffix else {
                failure = "Choose a .\(kind.suffix) file."
                return
            }
            let handle = try FileHandle(forReadingFrom: url)
            defer { try? handle.close() }
            let limit = 8 * 1024 * 1024
            guard let data = try handle.read(upToCount: limit + 1),
                  !data.isEmpty, data.count <= limit else {
                failure = "The signing file is empty or larger than 8 MB."
                return
            }
            if kind == .identity { p12 = (url.lastPathComponent, data) }
            else { profile = (url.lastPathComponent, data) }
        } catch {
            failure = "Couldn't read that file. Download it in Files and try again."
        }
    }
}
