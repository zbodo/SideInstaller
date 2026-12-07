# Local Ad Hoc signing / 本地 Ad Hoc 签装

This branch adds a separate on-device signing path for IPAs you are authorized to sign.
The default Apple ID signing path is unchanged. Local signing never signs in to Apple,
registers an App ID or device, or creates or revokes a certificate.

1. In **Install → Custom .ipa**, import your IPA.
2. Tap **Use Local Ad Hoc Signing…**. Pick a password-protected `.p12` containing
   your Apple Distribution certificate **and private key** (enter its password)
   and the corresponding wildcard Ad Hoc `.mobileprovision`.
3. Leave Bundle ID empty to retain the original. It must match the wildcard.
   If it doesn't, enter a matching ID such as `com.xu.nx2apple` for `com.xu.*`.
   Use a distinct, unused ID for each different app. Changing it installs a
   separate app; your old app's data and saves are not migrated.
4. Tap **Sign & Install with Ad Hoc**. Pairing and the loopback VPN work like
   other SideInstaller installs. Your device's UDID must already be included
   in the Ad Hoc profile. iOS still verifies the Apple-signed profile at install.
5. Reuse the same credentials for other matching IPAs during this session.
   Clear them with **Clear Credentials and Use Apple ID**, or quit the app.

The credential files and password are held in memory only. The temporary signed
bundle is removed after the installation attempt. This mode keeps only the basic
signing entitlements and profile-granted memory/address-space options; it does
not transfer App Groups, push, or other app-specific permissions. Extensions
receive their own concrete identifiers under the same wildcard. Apple Watch,
App Clips and archives containing symbolic links are not supported. The normal
SideStore/AltStore post-install setup does not run in this mode.

中文：导入 IPA 后选 **Use Local Ad Hoc Signing…**，导入自己的 `.p12` 和
通配 Ad Hoc 描述文件，填密码。原包名匹配就留空，不匹配才填新包名。
描述文件必须包含当前设备的 UDID。换包名不会迁移旧版数据。

## Developer checks

- `cargo test --locked --manifest-path rust-core/Cargo.toml --lib adhoc::`
- On a Mac, build the iOS app with `CODE_SIGNING_ALLOWED=NO`, then run
  `scripts/test-adhoc-signing.sh /path/to/SideInstaller.app`. This signs the app
  and its widget with a test identity and checks both embedded profiles. It
  does not test installation on a physical device.
