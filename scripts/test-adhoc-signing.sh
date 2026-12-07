#!/bin/bash
# Smoke-test Ad Hoc signing with an unsigned iOS .app containing an extension.
# Uses only the repository's test certificate/key. The resulting mock profile
# is not Apple-issued and cannot be used to install anything on a device.
set -euo pipefail

if [ "$#" -ne 1 ] || [ ! -d "$1" ]; then
    echo "Usage: $0 /path/to/unsigned/SideInstaller.app" >&2
    exit 2
fi
app="$(cd "$1" && pwd)"
root="$(cd "$(dirname "$0")/.." && pwd)"
fixture="$(mktemp -d)"
trap 'rm -rf "$fixture"' EXIT
cd "$root"
mkdir "$fixture/Payload"
ditto "$app" "$fixture/Payload/$(basename "$app")"
ditto -c -k --keepParent "$fixture/Payload" "$fixture/fixture.ipa"

cert=rust-core/testdata/p12/cert.der
openssl x509 -inform DER -in "$cert" -out "$fixture/cert.pem"
openssl pkcs8 -inform DER -in rust-core/testdata/p12/key.pk8 -nocrypt -out "$fixture/key.pem"
python3 - "$fixture" "$cert" <<'PY'
import datetime
import pathlib
import plistlib
import sys

folder, cert = map(pathlib.Path, sys.argv[1:])
profile = {
    "ExpirationDate": datetime.datetime(2035, 1, 1),
    "ProvisionedDevices": ["FIXTURE-UDID"],
    "TeamIdentifier": ["FIXTURE123"],
    "ApplicationIdentifierPrefix": ["FIXTURE123"],
    "DeveloperCertificates": [cert.read_bytes()],
    "Entitlements": {
        "get-task-allow": False,
        "application-identifier": "FIXTURE123.com.fixture.*",
        "com.apple.developer.team-identifier": "FIXTURE123",
        "keychain-access-groups": ["FIXTURE123.*"],
    },
}
(folder / "profile.plist").write_bytes(plistlib.dumps(profile))
PY
openssl smime -sign -nodetach -binary -in "$fixture/profile.plist" \
    -signer "$fixture/cert.pem" -inkey "$fixture/key.pem" \
    -outform DER -out "$fixture/fixture.mobileprovision"
SI_ADHOC_FIXTURE_DIR="$fixture" cargo test --locked --manifest-path rust-core/Cargo.toml \
    --lib adhoc::tests::signs_a_real_fixture_ipa -- --ignored
