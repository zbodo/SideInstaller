import Foundation
import Testing
@testable import SideInstaller

struct AdHocCredentialStoreTests {
    @Test func restoresAfterRecreationWithoutWritingThePasswordToDisk() throws {
        let files = try Fixture()
        defer { files.clean() }
        let secret = "test-keychain-only-password"
        try files.store.save(credentials(password: secret))

        let restoredResult = try files.store.load()
        let restored = try #require(restoredResult)
        #expect(restored.p12 == Data([1]))
        #expect(restored.profile == Data([2]))
        #expect(restored.password == secret)
        #expect(files.keychain.values.count == 1)

        let walker = try #require(FileManager.default.enumerator(at: files.root, includingPropertiesForKeys: nil))
        for case let url as URL in walker where url.pathExtension == "p12" || url.pathExtension == "mobileprovision"
            || url.lastPathComponent == "current" {
            #expect(try Data(contentsOf: url).range(of: Data(secret.utf8)) == nil)
        }
    }

    @Test func failedReplacementKeepsThePreviousFilesAndPassword() throws {
        let files = try Fixture()
        defer { files.clean() }

        try files.store.save(credentials(password: "original"))
        files.keychain.rejectWrites = true
        #expect(throws: InjectedFailure.self) {
            try files.store.save(credentials(password: "replacement", stamp: 9))
        }
        let oldResult = try files.store.load()
        let old = try #require(oldResult)
        #expect(old.p12 == Data([1]))
        #expect(old.password == "original")
        #expect(files.keychain.values.count == 1)
    }

    @Test func interruptedActivationKeepsExistingStoreAndDiscardsNewKey() throws {
        let files = try Fixture()
        defer { files.clean() }

        // A directory at the marker's destination makes the last disk write
        // fail after the new password is already in the Keychain.
        let marker = files.root.appendingPathComponent("current", isDirectory: true)
        try FileManager.default.createDirectory(at: marker, withIntermediateDirectories: true)
        #expect(throws: (any Error).self) { try files.store.save(credentials(password: "not-activated")) }
        #expect(files.keychain.values.isEmpty)
        let folders = try FileManager.default.contentsOfDirectory(atPath: files.root.path)
        #expect(folders == ["current"])
    }

    @Test func replacementAndClearRemoveOldPasswordsAndFiles() throws {
        let files = try Fixture()
        defer { files.clean() }

        try files.store.save(credentials(password: "old"))
        // An empty password is valid when the PKCS#12 was exported without one.
        try files.store.save(credentials(password: "", stamp: 3))
        #expect(files.keychain.values.count == 1)
        let savedResult = try files.store.load()
        let saved = try #require(savedResult)
        #expect(saved.p12 == Data([3]))
        #expect(saved.password.isEmpty)

        try files.store.clear()
        try files.store.clear() // Clearing twice is harmless.
        #expect(try files.store.load() == nil)
        #expect(files.keychain.values.isEmpty)
        #expect(!FileManager.default.fileExists(atPath: files.root.path))
    }

    @Test func missingPasswordDoesNotTreatAnExistingIdentityAsPasswordless() throws {
        let files = try Fixture()
        defer { files.clean() }

        try files.store.save(credentials(password: "not-empty"))
        files.keychain.values.removeAll()
        #expect(throws: AdHocCredentialStore.StorageError.self) { try files.store.load() }
    }

    private func credentials(password: String, stamp: UInt8 = 1) -> AdHocCredentials {
        AdHocCredentials(p12: Data([stamp]), profile: Data([stamp + 1]), password: password)
    }

    private struct InjectedFailure: Error {}
    private final class TestPasswords {
        var values: [UUID: String] = [:]
        var rejectWrites = false

        var api: AdHocCredentialStore.Passwords {
            .init(read: { id in
                guard let password = self.values[id] else { throw AdHocCredentialStore.StorageError.passwordUnavailable }
                return password
            }, add: { id, password in
                if self.rejectWrites { throw InjectedFailure() }
                self.values[id] = password
            }, remove: { id in
                self.values.removeValue(forKey: id)
            }, removeAll: {
                self.values.removeAll()
            })
        }
    }

    private struct Fixture {
        let root: URL
        let keychain = TestPasswords()
        var store: AdHocCredentialStore { .init(directory: root, passwords: keychain.api) }

        init() throws {
            root = FileManager.default.temporaryDirectory
                .appendingPathComponent("local-adhoc-test-" + UUID().uuidString, isDirectory: true)
        }

        func clean() { try? FileManager.default.removeItem(at: root) }
    }
}
