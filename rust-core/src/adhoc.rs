//! Offline Ad Hoc preparation. iOS still verifies the embedded Apple profile
//! and enforces its device, certificate and entitlement restrictions at install.
use apple_codesign_quick::{
    sign_bundle, BundleSigningSettings, ProvisioningProfile, RustCryptoCmsSigner,
};
use der::{Decode, Encode};
use isideload::sideload::{application::Application, cert_identity::CertificateIdentity};
use p12_keystore::{KeyStore, KeyStoreEntry, Pkcs12ImportPolicy};
use plist::{Dictionary, Value};
use rsa::{
    pkcs8::{DecodePrivateKey, EncodePublicKey},
    RsaPrivateKey, RsaPublicKey,
};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    time::SystemTime,
};
use x509_cert::Certificate;

fn text<'a>(dict: &'a Dictionary, key: &str) -> Option<&'a str> {
    dict.get(key).and_then(Value::as_string)
}
fn includes(dict: &Dictionary, key: &str, test: impl Fn(&Value) -> bool) -> bool {
    dict.get(key)
        .and_then(Value::as_array)
        .is_some_and(|items| items.iter().any(test))
}

fn check_profile(
    profile: &Dictionary,
    grants: &Dictionary,
    udid: &str,
    now: SystemTime,
) -> Result<(), String> {
    let expires = profile
        .get("ExpirationDate")
        .and_then(Value::as_date)
        .ok_or("The provisioning profile has no expiration date.")?;
    if SystemTime::from(expires) <= now {
        return Err("The provisioning profile has expired.".into());
    }
    if grants.get("get-task-allow").and_then(Value::as_boolean) != Some(false)
        || profile
            .get("ProvisionsAllDevices")
            .and_then(Value::as_boolean)
            == Some(true)
    {
        return Err("Choose an Ad Hoc profile, not a Development or Enterprise profile.".into());
    }
    if udid.is_empty()
        || !includes(profile, "ProvisionedDevices", |v| {
            v.as_string().is_some_and(|s| s.eq_ignore_ascii_case(udid))
        })
    {
        return Err("This device's UDID is not in the Ad Hoc profile.".into());
    }
    Ok(())
}

fn app_prefix<'a>(
    profile: &'a Dictionary,
    grants: &'a Dictionary,
    team: &str,
) -> Result<(&'a str, &'a str), String> {
    let (prefix, pattern) = text(grants, "application-identifier")
        .and_then(|s| s.split_once('.'))
        .ok_or("The profile has no application identifier.")?;
    if !includes(profile, "ApplicationIdentifierPrefix", |v| {
        v.as_string() == Some(prefix)
    }) || !includes(profile, "TeamIdentifier", |v| v.as_string() == Some(team))
        || text(grants, "com.apple.developer.team-identifier") != Some(team)
    {
        return Err("The profile does not have consistent team and App ID prefixes.".into());
    }
    if pattern != "*" && !pattern.strip_suffix(".*").is_some_and(valid_id) {
        return Err("Choose a wildcard Ad Hoc profile (for example com.xu.*).".into());
    }
    Ok((prefix, pattern))
}

fn valid_id(id: &str) -> bool {
    id.len() <= 255
        && id.split('.').all(|part| {
            !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn allows(pattern: &str, id: &str) -> bool {
    pattern == id
        || pattern
            .strip_suffix('*')
            .is_some_and(|prefix| id.starts_with(prefix) && id.len() > prefix.len())
}

fn entitlements(
    grants: &Dictionary,
    prefix: &str,
    team: &str,
    pattern: &str,
    id: &str,
) -> Result<Dictionary, String> {
    if !valid_id(id) || !allows(pattern, id) {
        return Err(format!(
            "Bundle ID {id} does not match the profile's {pattern}."
        ));
    }
    let application_id = format!("{prefix}.{id}");
    let mut ent = Dictionary::new();
    ent.insert(
        "application-identifier".into(),
        Value::String(application_id.clone()),
    );
    ent.insert(
        "com.apple.developer.team-identifier".into(),
        Value::String(team.into()),
    );
    ent.insert("get-task-allow".into(), Value::Boolean(false));
    if includes(grants, "keychain-access-groups", |v| {
        v.as_string()
            .is_some_and(|allowed| allows(allowed, &application_id))
    }) {
        ent.insert(
            "keychain-access-groups".into(),
            Value::Array(vec![Value::String(application_id)]),
        );
    }
    for key in [
        "com.apple.developer.kernel.increased-memory-limit",
        "com.apple.developer.kernel.extended-virtual-addressing",
    ] {
        if grants.get(key).and_then(Value::as_boolean) == Some(true) {
            ent.insert(key.into(), Value::Boolean(true));
        }
    }
    Ok(ent)
}

fn identity(
    p12: &[u8],
    password: &str,
    profile: &Dictionary,
    now: SystemTime,
) -> Result<CertificateIdentity, String> {
    let store = KeyStore::from_pkcs12(p12, password, Pkcs12ImportPolicy::Relaxed)
        .map_err(|_| "Could not open the .p12. Check its password and file format.")?;
    let mut authorized = Vec::new();
    for (_, entry) in store.entries() {
        let KeyStoreEntry::PrivateKeyChain(chain) = entry else {
            continue;
        };
        let Some(leaf) = chain.certs().first() else {
            continue;
        };
        if !includes(profile, "DeveloperCertificates", |v| {
            v.as_data() == Some(leaf.as_der())
        }) {
            continue;
        }
        let key = RsaPrivateKey::from_pkcs8_der(chain.key().as_der())
            .map_err(|_| "The matching .p12 entry must contain an RSA private key.")?;
        let certificate = Certificate::from_der(leaf.as_der())
            .map_err(|_| "Could not read the signing certificate.")?;
        let validity = &certificate.tbs_certificate().validity();
        if now < validity.not_before.to_system_time() || now > validity.not_after.to_system_time() {
            return Err("The matching signing certificate is not currently valid.".into());
        }
        let public_der = RsaPublicKey::from(&key)
            .to_public_key_der()
            .map_err(|_| "Could not derive the certificate's public key.")?;
        if certificate
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .map_err(|_| "Could not read the certificate's public key.")?
            != public_der.as_bytes()
        {
            return Err("The .p12 private key does not match its certificate.".into());
        }
        authorized.push(
            CertificateIdentity::from_local_key(key, leaf.as_der())
                .map_err(|_| "Could not load the local signing identity.")?,
        );
    }
    if authorized.len() != 1 {
        return Err(
            "The .p12 must contain exactly one signing identity authorized by the profile.".into(),
        );
    }
    Ok(authorized.remove(0))
}

fn extension_id(original: &str, target: &str, id: &str) -> Result<String, String> {
    let suffix = id
        .strip_prefix(original)
        .filter(|suffix| suffix.starts_with('.'))
        .ok_or_else(|| format!("Extension {id} is not a child of {original}."))?;
    Ok(format!("{target}{suffix}"))
}

fn clear_signature(path: &Path) -> Result<(), String> {
    let dir = path.join("_CodeSignature");
    if dir.exists() {
        std::fs::remove_dir_all(dir).map_err(|_| "Could not remove an old bundle signature.")?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn sign(
    ipa: &Path,
    scratch: &Path,
    p12: &[u8],
    password: &str,
    profile_der: &[u8],
    bundle_id: &str,
    udid: &str,
) -> Result<PathBuf, String> {
    let now = SystemTime::now();
    let profile = ProvisioningProfile::parse(profile_der)
        .map_err(|_| "Could not read the .mobileprovision file.")?;
    let grants = profile.entitlements();
    let team = profile.team_id();
    check_profile(profile.plist(), grants, udid, now)?;
    let (prefix, pattern) = app_prefix(profile.plist(), grants, team)?;
    let identity = identity(p12, password, profile.plist(), now)?;
    let chain = identity
        .profile_to_certificate_chain(&profile)
        .map_err(|e| format!("{e}"))?;
    let signer = RustCryptoCmsSigner::new(identity.private_key, identity.certificate, chain);
    let mut app = Application::open_local_ipa(ipa, scratch).map_err(|e| format!("{e}"))?;
    let original = app.main_bundle_id().map_err(|e| format!("{e}"))?;
    let target = if bundle_id.is_empty() {
        original.as_str()
    } else {
        bundle_id
    };
    let mut settings = BundleSigningSettings::new(
        team,
        entitlements(grants, prefix, team, pattern, target)?,
        Some(&signer),
    );
    settings.embedded_mobileprovision = Some(profile_der);
    let mut ids = HashSet::from([target.to_owned()]);
    clear_signature(&app.bundle.bundle_dir)?;
    for mut nested in app.bundle.collect_nested_bundles() {
        if !nested.bundle_dir.is_dir() {
            continue;
        }
        clear_signature(&nested.bundle_dir)?;
        match nested.bundle_dir.extension().and_then(|s| s.to_str()) {
            Some("appex") => {
                let id = extension_id(
                    &original,
                    target,
                    nested
                        .bundle_identifier()
                        .ok_or("Missing extension Bundle ID.")?,
                )?;
                if !ids.insert(id.clone()) {
                    return Err(format!("Duplicate Bundle ID: {id}."));
                }
                let ent = entitlements(grants, prefix, team, pattern, &id)?;
                if nested.bundle_identifier() != Some(&id) {
                    nested.set_bundle_identifier(&id);
                    nested.write_info().map_err(|e| format!("{e}"))?;
                }
                settings
                    .embedded_mobileprovisions_by_bundle_id
                    .insert(id.clone(), profile_der);
                settings.entitlements_by_bundle_id.insert(id, ent);
            }
            Some("framework") => {
                if nested.bundle_dir.join("embedded.mobileprovision").is_file() {
                    std::fs::remove_file(nested.bundle_dir.join("embedded.mobileprovision"))
                        .map_err(|_| "Could not remove an old framework profile.")?;
                }
            }
            _ => {
                return Err(
                    "Local wildcard signing does not support this nested app bundle.".into(),
                )
            }
        }
    }
    if target != original {
        app.bundle.set_bundle_identifier(target);
        app.bundle.write_info().map_err(|e| format!("{e}"))?;
    }
    sign_bundle(&app.bundle.bundle_dir, &settings)
        .map_err(|e| format!("Could not sign the IPA: {e}"))?;
    Ok(app.bundle.bundle_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn wildcard_boundary_and_concrete_entitlements() {
        let mut grants = Dictionary::new();
        grants.insert(
            "keychain-access-groups".into(),
            Value::Array(vec![Value::String("PREFIX.*".into())]),
        );
        grants.insert("aps-environment".into(), Value::String("production".into()));
        assert!(entitlements(&grants, "PREFIX", "TEAM", "com.xu.*", "com.xu").is_err());
        assert!(entitlements(&grants, "PREFIX", "TEAM", "com.xu.*", "com.xuxin.foo").is_err());
        assert!(entitlements(&grants, "PREFIX", "TEAM", "com.xu.*", "com.xu..foo").is_err());
        let ent = entitlements(&grants, "PREFIX", "TEAM", "com.xu.*", "com.xu.foo.Widget").unwrap();
        assert_eq!(
            text(&ent, "application-identifier"),
            Some("PREFIX.com.xu.foo.Widget")
        );
        assert_eq!(
            text(&ent, "com.apple.developer.team-identifier"),
            Some("TEAM")
        );
        assert!(includes(&ent, "keychain-access-groups", |v| v.as_string()
            == Some("PREFIX.com.xu.foo.Widget")));
        assert!(!ent.contains_key("aps-environment"));
    }

    #[test]
    fn the_identity_must_be_in_the_profile_and_match_its_private_key() {
        let der = include_bytes!("../testdata/p12/cert.der");
        let good =
            RsaPrivateKey::from_pkcs8_der(include_bytes!("../testdata/p12/key.pk8")).unwrap();
        let bad =
            RsaPrivateKey::from_pkcs8_der(include_bytes!("../testdata/p12/other-key.pk8")).unwrap();
        let cert = Certificate::from_der(der).unwrap();
        let now = cert
            .tbs_certificate()
            .validity()
            .not_before
            .to_system_time()
            + Duration::from_secs(1);
        let good = crate::p12::archive(der, &good, "fixture", "test-password").unwrap();
        let bad = crate::p12::archive(der, &bad, "fixture", "test-password").unwrap();
        let mut profile = Dictionary::new();
        assert!(identity(&good, "test-password", &profile, now).is_err());
        profile.insert(
            "DeveloperCertificates".into(),
            Value::Array(vec![Value::Data(der.to_vec())]),
        );
        assert!(identity(&good, "test-password", &profile, now).is_ok());
        assert!(identity(&good, "wrong", &profile, now).is_err());
        assert!(identity(&bad, "test-password", &profile, now).is_err());
    }

    #[test]
    fn extension_id_must_be_a_child() {
        assert_eq!(
            extension_id("org.a", "com.xu.a", "org.a.Widget").unwrap(),
            "com.xu.a.Widget"
        );
        assert!(extension_id("org.a", "com.xu.a", "org.attacker.Widget").is_err());
    }

    #[test]
    fn expired_development_and_wrong_device_are_rejected() {
        let now = SystemTime::now();
        let mut profile = Dictionary::new();
        let mut grants = Dictionary::new();
        grants.insert("get-task-allow".into(), Value::Boolean(false));
        profile.insert(
            "ExpirationDate".into(),
            Value::Date((now + Duration::from_secs(60)).into()),
        );
        profile.insert(
            "ProvisionedDevices".into(),
            Value::Array(vec![Value::String("DEVICE".into())]),
        );
        assert!(check_profile(&profile, &grants, "device", now).is_ok());
        assert!(check_profile(&profile, &grants, "other", now).is_err());
        grants.insert("get-task-allow".into(), Value::Boolean(true));
        assert!(check_profile(&profile, &grants, "device", now).is_err());
        grants.insert("get-task-allow".into(), Value::Boolean(false));
        assert!(
            check_profile(&profile, &grants, "device", now + Duration::from_secs(120)).is_err()
        );
    }

    /// An optional end-to-end fixture: an unsigned IPA with an extension
    /// and a synthetic CMS profile generated using the repository's test key.
    /// A mock profile exercises signing but will not install on a real device.
    #[test]
    #[ignore = "requires a synthetic CMS profile and unsigned IPA"]
    fn signs_a_real_fixture_ipa() {
        let fixture = PathBuf::from(std::env::var_os("SI_ADHOC_FIXTURE_DIR").unwrap());
        let scratch = fixture.join("scratch");
        std::fs::create_dir(&scratch).unwrap();
        let profile = std::fs::read(fixture.join("fixture.mobileprovision")).unwrap();
        let result = sign(
            &fixture.join("fixture.ipa"),
            &scratch,
            include_bytes!("../testdata/p12/openssl.p12"),
            "5A3C9F01D2E4B6A8",
            &profile,
            "com.fixture.signed",
            "FIXTURE-UDID",
        )
        .unwrap();
        let app = Application::new(result.clone()).unwrap();
        assert_eq!(app.bundle.bundle_identifier(), Some("com.fixture.signed"));
        assert_eq!(
            std::fs::read(result.join("embedded.mobileprovision")).unwrap(),
            profile
        );
        assert!(result.join("_CodeSignature/CodeResources").is_file());
        let extensions = app.bundle.app_extensions();
        assert!(!extensions.is_empty());
        for extension in extensions {
            assert!(extension
                .bundle_identifier()
                .unwrap()
                .starts_with("com.fixture.signed."));
            assert_eq!(
                std::fs::read(extension.bundle_dir.join("embedded.mobileprovision")).unwrap(),
                profile
            );
            assert!(extension
                .bundle_dir
                .join("_CodeSignature/CodeResources")
                .is_file());
        }
    }
}
