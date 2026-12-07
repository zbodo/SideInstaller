import Foundation
import Testing
@testable import SideInstaller

struct InstallSigningPlanTests {
    @Test func aRememberedLocalModeWithoutFilesCannotFallBackToAppleID() {
        #expect(InstallSigningPlan(method: .localAdHoc, credentials: nil, bundleID: "") == nil)
    }

    @Test func selectingAppleIDDoesNotUseLoadedLocalCredentials() {
        let plan = InstallSigningPlan(method: .appleID, credentials: fixture, bundleID: "com.xu.sample")
        guard case .appleID? = plan else {
            Issue.record("Expected Apple ID, not the cached Ad Hoc credentials")
            return
        }
    }

    @Test func localModeUsesTheFilesAndTrimsAnOptionalBundleID() {
        let plan = InstallSigningPlan(method: .localAdHoc, credentials: fixture, bundleID: "  com.xu.sample\n")
        guard case .localAdHoc(let key, let bundleID)? = plan else {
            Issue.record("Expected local signing")
            return
        }
        #expect(key.p12 == fixture.p12)
        #expect(key.profile == fixture.profile)
        #expect(bundleID == "com.xu.sample")
    }

    private var fixture: AdHocCredentials {
        AdHocCredentials(p12: Data([1]), profile: Data([2]), password: "not-a-real-password")
    }
}
