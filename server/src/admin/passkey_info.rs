//! Descriptive details about admin passkeys, shown in the passkey list.
//!
//! None of this is used for authentication: it only labels a credential so an
//! admin can tell their passkeys apart (which password manager or key holds it,
//! whether it syncs, and the browser and OS it was registered and last used from).

use serde_json::Value;

/// Extracts the authenticator's AAGUID from a WebAuthn attestation object.
///
/// The attestation object is a CBOR map whose `authData` entry holds the
/// authenticator data: rpIdHash (32) | flags (1) | signCount (4) |
/// attested credential data (AAGUID (16) | ...). Returns `None` when the data is
/// malformed, carries no attested credential data, or the AAGUID is all zeros
/// (authenticators and browsers that hide their identity).
pub(crate) fn aaguid_from_attestation_object(bytes: &[u8]) -> Option<String> {
    let mut cur = Cbor { buf: bytes, pos: 0 };
    let (major, entries) = cur.head()?;
    if major != 5 {
        return None;
    }
    for _ in 0..entries {
        let key = cur.text()?;
        if key == b"authData" {
            let auth_data = cur.bytes()?;
            return aaguid_from_auth_data(auth_data);
        }
        cur.skip()?;
    }
    None
}

fn aaguid_from_auth_data(auth: &[u8]) -> Option<String> {
    const ATTESTED_CREDENTIAL_DATA: u8 = 0x40;
    let flags = *auth.get(32)?;
    if flags & ATTESTED_CREDENTIAL_DATA == 0 {
        return None;
    }
    let raw = auth.get(37..53)?;
    if raw.iter().all(|b| *b == 0) {
        return None;
    }
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    Some(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

/// Just enough of a CBOR reader to walk the attestation object's top-level map.
struct Cbor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cbor<'a> {
    const MAX_DEPTH: u8 = 16;

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let out = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(out)
    }

    /// Reads an item head: (major type, argument). Indefinite lengths are rejected.
    fn head(&mut self) -> Option<(u8, u64)> {
        let first = *self.take(1)?.first()?;
        let major = first >> 5;
        let info = first & 0x1f;
        let arg = match info {
            0..=23 => u64::from(info),
            24 => u64::from(self.take(1)?[0]),
            25 => u64::from(u16::from_be_bytes(self.take(2)?.try_into().ok()?)),
            26 => u64::from(u32::from_be_bytes(self.take(4)?.try_into().ok()?)),
            27 => u64::from_be_bytes(self.take(8)?.try_into().ok()?),
            _ => return None,
        };
        Some((major, arg))
    }

    fn string(&mut self, want: u8) -> Option<&'a [u8]> {
        let (major, len) = self.head()?;
        if major != want {
            return None;
        }
        self.take(usize::try_from(len).ok()?)
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        self.string(2)
    }

    fn text(&mut self) -> Option<&'a [u8]> {
        self.string(3)
    }

    fn skip(&mut self) -> Option<()> {
        self.skip_at(0)
    }

    fn skip_at(&mut self, depth: u8) -> Option<()> {
        if depth > Self::MAX_DEPTH {
            return None;
        }
        let (major, arg) = self.head()?;
        match major {
            0 | 1 | 7 => Some(()),
            2 | 3 => self.take(usize::try_from(arg).ok()?).map(|_| ()),
            4 => (0..arg).try_for_each(|_| self.skip_at(depth + 1)),
            5 => (0..arg).try_for_each(|_| {
                self.skip_at(depth + 1)?;
                self.skip_at(depth + 1)
            }),
            6 => self.skip_at(depth + 1),
            _ => None,
        }
    }
}

/// Well-known passkey providers and security keys, by AAGUID.
///
/// A small subset of the community list at
/// github.com/passkeydeveloper/passkey-authenticator-aaguids; unknown AAGUIDs
/// fall back to a description based on transports.
const PROVIDERS: &[(&str, &str)] = &[
    (
        "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4",
        "Google Password Manager",
    ),
    ("adce0002-35bc-c60a-648b-0b25f1f05503", "Chrome on Mac"),
    ("b5397666-4885-aa6b-cebf-e52262a439a2", "Chromium Browser"),
    ("771b48fd-d3d4-4f74-9232-fc157ab0507a", "Edge on Mac"),
    ("fbfc3007-154e-4ecc-8c0b-6e020557d7bd", "iCloud Keychain"),
    (
        "dd4ec289-e01d-41c9-bb89-70fa845d4bf2",
        "iCloud Keychain (Managed)",
    ),
    ("08987058-cadc-4b81-b6e1-30de50dcbe96", "Windows Hello"),
    ("9ddd1817-af5a-4672-a2b9-3e3dd95000a9", "Windows Hello"),
    ("6028b017-b1d4-4c02-b4b3-afcdafc96bb2", "Windows Hello"),
    ("bada5566-a7aa-401f-bd96-45619a55120d", "1Password"),
    ("d548826e-79b4-db40-a3d8-11116f7e8349", "Bitwarden"),
    ("531126d6-e717-415c-9320-3d9aa6981239", "Dashlane"),
    ("0ea242b4-43c4-4a1b-8b17-dd6d0b6baec6", "Keeper"),
    ("b84e4048-15dc-4dd0-8640-f4f60813c8af", "NordPass"),
    ("f3809540-7f14-49c1-a8b3-8f813b225541", "Enpass"),
    ("53414d53-554e-4700-0000-000000000000", "Samsung Pass"),
    ("cb69481e-8ff7-4039-93ec-0a2729a154a8", "YubiKey 5"),
    ("ee882879-721c-4913-9775-3dfcce97072a", "YubiKey 5 NFC"),
    ("fa2b99dc-9e39-4257-8f92-4a30d23c4118", "YubiKey 5 NFC"),
    ("2fc0579f-8113-47ea-b116-bb5a8db9202a", "YubiKey 5 NFC"),
    ("c5ef55ff-ad9a-4b9f-b580-adebafe026d0", "YubiKey 5Ci"),
    (
        "149a2021-8ef6-4133-96b8-81f8d5b7f1f5",
        "Security Key by Yubico",
    ),
    (
        "a4e9fc6d-4cbe-4758-b8ba-37598bb5bbaa",
        "Security Key NFC by Yubico",
    ),
];

pub(crate) fn provider_name(aaguid: &str) -> Option<&'static str> {
    PROVIDERS
        .iter()
        .find(|(id, _)| id.eq_ignore_ascii_case(aaguid))
        .map(|(_, name)| *name)
}

/// How the credential is held, from the flags and transports the authenticator
/// reported at registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PasskeyKind {
    /// Backed up and synced across the user's devices by a passkey provider.
    Synced,
    /// Bound to one device's platform authenticator (Touch ID, Windows Hello...).
    Device,
    /// A roaming hardware key (USB, NFC or Bluetooth).
    SecurityKey,
    Unknown,
}

/// Reads the kind from a stored passkey's serialised credential
/// (`{"cred": {"backup_eligible": .., "transports": [..]}}`). The credential
/// internals are not public in webauthn-rs, so this reads its JSON form.
pub(crate) fn passkey_kind(passkey_json: &str) -> PasskeyKind {
    let Ok(value) = serde_json::from_str::<Value>(passkey_json) else {
        return PasskeyKind::Unknown;
    };
    let cred = &value["cred"];
    if cred["backup_eligible"].as_bool() == Some(true) {
        return PasskeyKind::Synced;
    }
    let transports: Vec<&str> = cred["transports"]
        .as_array()
        .map(|list| list.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let has = |t: &str| transports.contains(&t);
    if has("internal") {
        PasskeyKind::Device
    } else if has("usb") || has("nfc") || has("ble") {
        PasskeyKind::SecurityKey
    } else {
        PasskeyKind::Unknown
    }
}

/// "Browser on OS" from a User-Agent header, e.g. "Chrome on macOS". Only the
/// product names are kept; versions and the raw header are not stored.
pub(crate) fn describe_user_agent(ua: &str) -> Option<String> {
    let has = |needle: &str| ua.contains(needle);
    let os = if has("iPhone") {
        "iOS"
    } else if has("iPad") {
        "iPadOS"
    } else if has("Android") {
        "Android"
    } else if has("CrOS") {
        "ChromeOS"
    } else if has("Mac OS X") || has("Macintosh") {
        "macOS"
    } else if has("Windows") {
        "Windows"
    } else if has("Linux") {
        "Linux"
    } else {
        ""
    };
    let browser = if has("Edg/") || has("EdgA/") || has("EdgiOS/") {
        "Edge"
    } else if has("OPR/") || has("Opera") {
        "Opera"
    } else if has("SamsungBrowser/") {
        "Samsung Internet"
    } else if has("Firefox/") || has("FxiOS/") {
        "Firefox"
    } else if has("Chrome/") || has("CriOS/") {
        "Chrome"
    } else if has("Safari/") {
        "Safari"
    } else {
        ""
    };
    match (browser, os) {
        ("", "") => None,
        ("", os) => Some(os.to_string()),
        (browser, "") => Some(browser.to_string()),
        (browser, os) => Some(format!("{browser} on {os}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth_data(flags: u8, aaguid: [u8; 16]) -> Vec<u8> {
        let mut out = vec![0xaa; 32];
        out.push(flags);
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(&aaguid);
        out.extend_from_slice(&[0, 2, 0xde, 0xad]);
        out
    }

    /// {"fmt": "packed", "attStmt": {"alg": -7, "x5c": [h'0102']}, "authData": h'..'}
    fn attestation_object(auth: &[u8]) -> Vec<u8> {
        let mut out = vec![0xa3];
        out.push(0x63);
        out.extend_from_slice(b"fmt");
        out.push(0x66);
        out.extend_from_slice(b"packed");
        out.push(0x67);
        out.extend_from_slice(b"attStmt");
        out.push(0xa2);
        out.push(0x63);
        out.extend_from_slice(b"alg");
        out.push(0x26);
        out.push(0x63);
        out.extend_from_slice(b"x5c");
        out.extend_from_slice(&[0x81, 0x42, 0x01, 0x02]);
        out.push(0x68);
        out.extend_from_slice(b"authData");
        out.push(0x58);
        out.push(u8::try_from(auth.len()).expect("short auth data"));
        out.extend_from_slice(auth);
        out
    }

    const GPM: [u8; 16] = [
        0xea, 0x9b, 0x8d, 0x66, 0x4d, 0x01, 0x1d, 0x21, 0x3c, 0xe4, 0xb6, 0xb4, 0x8c, 0xb5, 0x75,
        0xd4,
    ];

    #[test]
    fn reads_aaguid_after_other_entries() {
        let obj = attestation_object(&auth_data(0x45, GPM));
        let aaguid = aaguid_from_attestation_object(&obj).expect("aaguid");
        assert_eq!(aaguid, "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4");
        assert_eq!(provider_name(&aaguid), Some("Google Password Manager"));
    }

    #[test]
    fn zero_or_missing_aaguid_is_none() {
        assert_eq!(
            aaguid_from_attestation_object(&attestation_object(&auth_data(0x45, [0; 16]))),
            None
        );
        // AT flag clear: no attested credential data.
        assert_eq!(
            aaguid_from_attestation_object(&attestation_object(&auth_data(0x05, GPM))),
            None
        );
    }

    #[test]
    fn malformed_input_is_none() {
        let obj = attestation_object(&auth_data(0x45, GPM));
        for len in 0..obj.len() {
            assert_eq!(
                aaguid_from_attestation_object(&obj[..len]),
                None,
                "len {len}"
            );
        }
        assert_eq!(aaguid_from_attestation_object(&[0x9f, 0xff]), None);
        // Deep nesting is bounded.
        let mut deep = vec![0xa1, 0x61, b'x'];
        deep.extend(std::iter::repeat_n(0x81, 64));
        deep.push(0x00);
        assert_eq!(aaguid_from_attestation_object(&deep), None);
    }

    #[test]
    fn kind_from_stored_credential() {
        let kind = |cred: &str| passkey_kind(&format!("{{\"cred\":{cred}}}"));
        assert_eq!(
            kind(r#"{"backup_eligible":true,"transports":["internal","hybrid"]}"#),
            PasskeyKind::Synced
        );
        assert_eq!(
            kind(r#"{"backup_eligible":false,"transports":["internal"]}"#),
            PasskeyKind::Device
        );
        assert_eq!(
            kind(r#"{"backup_eligible":false,"transports":["usb","nfc"]}"#),
            PasskeyKind::SecurityKey
        );
        assert_eq!(
            kind(r#"{"backup_eligible":false,"transports":null}"#),
            PasskeyKind::Unknown
        );
        assert_eq!(passkey_kind("not json"), PasskeyKind::Unknown);
    }

    #[test]
    fn unknown_aaguid_has_no_provider() {
        assert_eq!(provider_name("00000000-0000-0000-0000-000000000001"), None);
    }

    #[test]
    fn describes_common_user_agents() {
        let cases = [
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                Some("Chrome on macOS"),
            ),
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
                Some("Safari on macOS"),
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
                Some("Edge on Windows"),
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
                Some("Safari on iOS"),
            ),
            (
                "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
                Some("Chrome on Android"),
            ),
            (
                "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
                Some("Firefox on Linux"),
            ),
            ("curl/8.5.0", None),
        ];
        for (ua, want) in cases {
            assert_eq!(describe_user_agent(ua).as_deref(), want, "{ua}");
        }
    }
}
