import Foundation
import SideInstallerFFI
import SwiftUI
import UniformTypeIdentifiers

/// These inputs live only in memory for the current app session. File paths,
/// passwords and the contents of either file never enter the activity log.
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
    let onSelect: (AdHocCredentials) -> Void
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
                    Button(p12?.0 ?? "Choose PKCS#12 (.p12)") {
                        kind = .identity
                        picking = true
                    }
                    SecureField("PKCS#12 password (if set)", text: $password)
                        .textContentType(.password)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    Button(profile?.0 ?? "Choose Ad Hoc profile (.mobileprovision)") {
                        kind = .profile
                        picking = true
                    }
                } footer: {
                    Text("Use an Apple Distribution identity and a wildcard Ad Hoc profile that includes this device. The files and password stay on this device and are kept in memory only until you clear them or quit the app.")
                }
                Section {
                    Text("Choose an IPA you are permitted to sign. This mode does not register App IDs, create or revoke certificates, or sign in to Apple.")
                    Text("App Groups, Push Notifications and other app-specific permissions are not carried over. Apple Watch and App Clips are not supported in this mode.")
                }
                if let failure { Text(failure).foregroundStyle(.red) }
            }
            .navigationTitle("Local Ad Hoc Signing")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Use for This Session") {
                        guard let p12, let profile else { return }
                        onSelect(AdHocCredentials(p12: p12.1, profile: profile.1, password: password))
                        dismiss()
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
