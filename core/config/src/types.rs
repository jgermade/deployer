//! Validated scalar types used by the schema. They can only be built through
//! validation, so holding one is proof that the value is well formed.

use std::fmt;
use std::sync::LazyLock;

use regex::Regex;
use serde::Deserialize;

/// Project, environment and issuer names: lowercase ASCII letters, digits and
/// inner hyphens, at most 63 characters. Safe to use in paths, logs and argv.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Name(String);

static NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z").expect("static regex is valid")
});

impl TryFrom<String> for Name {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if NAME_RE.is_match(&value) {
            Ok(Self(value))
        } else {
            Err(format!(
                "invalid name {value:?}: use 1-63 lowercase letters, digits and inner hyphens"
            ))
        }
    }
}

impl Name {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

// Sound because `Name` derives `Eq`, `Ord` and `Hash` from its inner `String`,
// which agree with `str`. Lets maps keyed by `Name` be queried with `&str`.
impl std::borrow::Borrow<str> for Name {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Upper bound on any requested version, independent of the project's pattern.
const MAX_VERSION_LEN: usize = 128;

/// Characters a version may ever contain, independent of the project's pattern.
/// Keeps versions safe as an argv element and as an OCI tag.
static VERSION_CHARSET_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[A-Za-z0-9][A-Za-z0-9._-]*\z").expect("static regex is valid"));

/// A project's allowed version pattern.
///
/// The pattern must be written anchored (`^...$`) so the intent is explicit, and it
/// is compiled as `\A(?:...)\z` so that alternations or multi-line flags can never
/// make it match a substring.
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "String")]
pub struct VersionPattern {
    source: String,
    regex: Regex,
}

impl TryFrom<String> for VersionPattern {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if !(value.starts_with('^') && value.ends_with('$')) || value.len() < 2 {
            return Err(format!(
                "version_pattern {value:?} must be anchored with ^ and $"
            ));
        }
        let regex = Regex::new(&format!(r"\A(?:{value})\z"))
            .map_err(|e| format!("version_pattern {value:?} is not a valid regex: {e}"))?;
        Ok(Self {
            source: value,
            regex,
        })
    }
}

impl VersionPattern {
    /// The pattern as written in the configuration.
    pub fn as_str(&self) -> &str {
        &self.source
    }

    /// Whether `version` is acceptable: it must match both the global safe
    /// charset/length limit and this project's pattern.
    pub fn is_match(&self, version: &str) -> bool {
        version.len() <= MAX_VERSION_LEN
            && VERSION_CHARSET_RE.is_match(version)
            && self.regex.is_match(version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(p: &str) -> VersionPattern {
        VersionPattern::try_from(p.to_owned()).expect("valid pattern")
    }

    #[test]
    fn names() {
        for ok in ["a", "my-app", "prod1", "a1-b2"] {
            assert!(Name::try_from(ok.to_owned()).is_ok(), "{ok}");
        }
        let too_long = "a".repeat(64);
        for bad in [
            "",
            "-a",
            "a-",
            "My-App",
            "a_b",
            "a.b",
            "a b",
            "../x",
            too_long.as_str(),
        ] {
            assert!(Name::try_from(bad.to_owned()).is_err(), "{bad}");
        }
    }

    #[test]
    fn version_pattern_must_be_anchored_and_valid() {
        for bad in [r"v\d+", r"^v\d+", r"v\d+$", "^$x", "^($", "$", "^"] {
            assert!(VersionPattern::try_from(bad.to_owned()).is_err(), "{bad}");
        }
    }

    #[test]
    fn version_pattern_matches_whole_string() {
        let p = pattern(r"^v\d+\.\d+\.\d+$");
        assert!(p.is_match("v1.2.3"));
        assert!(!p.is_match("v1.2.3-evil"));
        assert!(!p.is_match("xv1.2.3"));
        assert!(!p.is_match("v1.2.3\n"));
    }

    #[test]
    fn alternation_cannot_escape_anchors() {
        // Written naively this would match any string ending in "b".
        let p = pattern("^a|b$");
        assert!(p.is_match("a"));
        assert!(p.is_match("b"));
        assert!(!p.is_match("xb"));
        assert!(!p.is_match("ax"));
    }

    #[test]
    fn multiline_flag_cannot_escape_anchors() {
        let p = pattern(r"^(?m)v\d+$");
        assert!(!p.is_match("v1\nrm"));
    }

    #[test]
    fn global_charset_applies_even_to_permissive_patterns() {
        let p = pattern("^.*$");
        assert!(p.is_match("v1.0.0-rc.1"));
        for bad in ["", "-v1", "v1;rm", "v1 2", "v1/2", "v1$(x)", "v1\n"] {
            assert!(!p.is_match(bad), "{bad:?}");
        }
        assert!(!p.is_match(&"a".repeat(MAX_VERSION_LEN + 1)));
    }
}
