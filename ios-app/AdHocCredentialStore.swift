import Foundation
import Security

/// A single local signing identity. The app's protected, backup-excluded
/// Application Support directory holds only the files and an active UUID.
/// The Keychain has the matching password, including an intentionally empty one.
struct AdHocCredentialStore {
    struct Passwords {
        let read: (UUID) throws -> String
        let add: (UUID, String) throws -> Void
        let remove: (UUID) throws -> Void
        let removeAll: () throws -> Void

        static let keychain = Passwords(
            read: AdHocKeychain.read, add: AdHocKeychain.add,
            remove: AdHocKeychain.remove, removeAll: AdHocKeychain.removeAll
        )
    }

    enum StorageError: Error {
        case invalidFile
        case passwordUnavailable
        case keychain(OSStatus)
    }

    let directory: URL
    var passwords: Passwords = .keychain

    static func standard() throws -> Self {
        let support = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                   appropriateFor: nil, create: true)
        return Self(directory: support.appendingPathComponent("LocalAdHoc", isDirectory: true))
    }

    private var current: URL { directory.appendingPathComponent("current") }
    private static let maxFileBytes = 8 * 1024 * 1024

    private var protectedWrite: Data.WritingOptions {
        #if os(iOS)
        [.atomic, .completeFileProtectionUntilFirstUserAuthentication]
        #else
        [.atomic]
        #endif
    }

    func load() throws -> AdHocCredentials? {
        guard let id = try activeIdentity() else { return nil }
        let version = identityDirectory(id)
        return try AdHocCredentials(
            p12: readSigningFile(version.appendingPathComponent("identity.p12")),
            profile: readSigningFile(version.appendingPathComponent("profile.mobileprovision")),
            password: passwords.read(id)
        )
    }

    func save(_ credentials: AdHocCredentials) throws {
        guard Self.isValidFile(credentials.p12), Self.isValidFile(credentials.profile),
              !credentials.password.utf8.contains(0) else {
            throw StorageError.invalidFile
        }
        let fm = FileManager.default
        try fm.createDirectory(at: directory, withIntermediateDirectories: true,
                               attributes: [.posixPermissions: 0o700])
        #if os(iOS)
        var root = directory
        var resourceValues = URLResourceValues()
        resourceValues.isExcludedFromBackup = true
        // A parent directory exclusion applies to the marker and every version.
        try root.setResourceValues(resourceValues)
        #endif

        let id = UUID()
        let version = identityDirectory(id)
        try fm.createDirectory(at: version, withIntermediateDirectories: false,
                               attributes: [.posixPermissions: 0o700])
        var didSavePassword = false
        do {
            try credentials.p12.write(to: version.appendingPathComponent("identity.p12"), options: protectedWrite)
            try credentials.profile.write(to: version.appendingPathComponent("profile.mobileprovision"), options: protectedWrite)
            try passwords.add(id, credentials.password)
            didSavePassword = true
            // Activate the new pair only after both halves have been stored.
            // A failed replacement does not remove the previously active pair.
            try Data(id.uuidString.utf8).write(to: current, options: protectedWrite)
        } catch {
            if didSavePassword {
                // Leave the directory discoverable for a later cleanup if
                // Keychain is temporarily unable to delete this item.
                if (try? passwords.remove(id)) != nil { try? fm.removeItem(at: version) }
            } else {
                try? fm.removeItem(at: version)
            }
            throw error
        }
        removeSupersededIdentities(keeping: id)
    }

    func clear() throws {
        // Delete the password entries first. A disk failure afterward cannot
        // leave a usable credential behind or reactivate it on next launch.
        try passwords.removeAll()
        do { try FileManager.default.removeItem(at: directory) }
        catch let error as CocoaError where error.code == .fileNoSuchFile {}
    }

    private func activeIdentity() throws -> UUID? {
        let data: Data
        do { data = try Data(contentsOf: current) }
        catch let error as CocoaError where error.code == .fileReadNoSuchFile || error.code == .fileNoSuchFile { return nil }
        guard data.count == 36, let value = String(data: data, encoding: .utf8),
              let id = UUID(uuidString: value) else {
            throw StorageError.invalidFile
        }
        return id
    }

    private func identityDirectory(_ id: UUID) -> URL {
        directory.appendingPathComponent(id.uuidString, isDirectory: true)
    }

    static func isValidFile(_ data: Data) -> Bool {
        !data.isEmpty && data.count <= maxFileBytes
    }

    private func readSigningFile(_ url: URL) throws -> Data {
        if let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize, size > Self.maxFileBytes {
            throw StorageError.invalidFile
        }
        let data = try Data(contentsOf: url)
        guard Self.isValidFile(data) else { throw StorageError.invalidFile }
        return data
    }

    private func removeSupersededIdentities(keeping active: UUID) {
        let fm = FileManager.default
        let entries = (try? fm.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? []
        for entry in entries {
            guard let id = UUID(uuidString: entry.lastPathComponent), id != active else { continue }
            // A cleanup failure must not report a valid, newly activated
            // credential as unsaved. The next save or explicit clear retries.
            if (try? passwords.remove(id)) != nil { try? fm.removeItem(at: entry) }
        }
    }
}

private enum AdHocKeychain {
    private static let service = "com.frizzle.SideInstaller.localAdHoc"

    private static func query(_ id: UUID? = nil) -> [String: Any] {
        var result: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrSynchronizable as String: false
        ]
        if let id { result[kSecAttrAccount as String] = id.uuidString }
        return result
    }

    static func read(_ id: UUID) throws -> String {
        var q = query(id)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &item)
        guard status != errSecItemNotFound else { throw AdHocCredentialStore.StorageError.passwordUnavailable }
        guard status == errSecSuccess else { throw AdHocCredentialStore.StorageError.keychain(status) }
        // A leading byte lets us store an empty password without depending
        // on how a particular Keychain version treats empty data.
        guard let data = item as? Data, data.first == 1,
              let password = String(data: data.dropFirst(), encoding: .utf8) else {
            throw AdHocCredentialStore.StorageError.passwordUnavailable
        }
        return password
    }

    static func add(_ id: UUID, _ password: String) throws {
        var q = query(id)
        q[kSecValueData as String] = Data([1]) + Data(password.utf8)
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let status = SecItemAdd(q as CFDictionary, nil)
        guard status == errSecSuccess else { throw AdHocCredentialStore.StorageError.keychain(status) }
    }

    static func remove(_ id: UUID) throws { try delete(query(id)) }
    static func removeAll() throws { try delete(query()) }

    private static func delete(_ query: [String: Any]) throws {
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw AdHocCredentialStore.StorageError.keychain(status)
        }
    }
}
