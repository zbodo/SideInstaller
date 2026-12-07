# Local Ad Hoc signing / 本地 Ad Hoc 签装

This branch adds a separate on-device signing path for IPAs you are authorized to sign.
The default Apple ID signing path is unchanged. Local signing never signs in to Apple,
registers an App ID or device, or creates or revokes a certificate.

1. Open **Settings → Signing Method**, next to Apple ID, and select **Local Ad Hoc**.
   A fresh install can also select it instead of Apple ID during setup.
2. Tap **Import Signing Files**. Pick a password-protected `.p12` containing your
   Apple Distribution certificate **and private key** (enter its password) and
   the matching wildcard Ad Hoc `.mobileprovision`.
3. Pick the IPA on the Install tab. **Custom .ipa** only selects an imported
   file; downloads and imports use the same selected signer.
4. Leave Bundle ID blank in Settings to retain the original. If the original
   does not match the profile, set a matching ID such as `com.xu.nx2apple` for
   `com.xu.*` after choosing the IPA. Changing it installs a separate app and
   does not migrate data or saves. Use a distinct ID per app.
5. Tap **Install**. Pairing and the loopback VPN work like other SideInstaller
   installs. The device UDID must already be listed in the profile.
6. The .p12 and provisioning profile are saved in the app’s private, protected
   Application Support directory and excluded from backups. The password is
   saved only in this device’s non-synchronizing Keychain, separately from both
   files. Relaunching the app does not require reimporting them.
7. To remove both saved files and the password, tap **Clear Signing Files** in
   Settings. This does not uninstall any apps or revoke the certificate. To go
   back to Apple ID signing, explicitly select **Apple ID**.

The temporary signed bundle is removed after the installation attempt. This mode keeps only the basic
signing entitlements and profile-granted memory/address-space options; it does
not transfer App Groups, push, or other app-specific permissions. Extensions
receive their own concrete identifiers under the same wildcard. Apple Watch,
App Clips and archives containing symbolic links are not supported. The normal
SideStore/AltStore post-install setup does not run in this mode.

中文：在「设置 → 签名方式」选「本地 Ad Hoc」，导入 `.p12` 和
通配 Ad Hoc 描述文件，再返回安装页选择 IPA。首次设置也可以直接选择本地
Ad Hoc。原包名匹配就留空，不匹配才填新包名；换包名不会迁移旧版数据。
文件和密码保存在本机，重启无需重新导入。清除签名文件时会同时删除钥匙串密码，不会自动切回 Apple ID。

## Developer checks

- `cargo test --locked --manifest-path rust-core/Cargo.toml --lib adhoc::`
- On a Mac, build the iOS app with `CODE_SIGNING_ALLOWED=NO`, then run
  `scripts/test-adhoc-signing.sh /path/to/SideInstaller.app`. This signs the app
  and its widget with a test identity and checks both embedded profiles. It
  does not test installation on a physical device.
