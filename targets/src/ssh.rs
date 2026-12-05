//! `ssh`: run a fixed command on a remote host with the server's own key.
//!
//! The remote side should pin the key to its deploy script with `command=` in
//! `authorized_keys`; the requested words then arrive in `SSH_ORIGINAL_COMMAND`.
//! Because ssh joins the remote words into one string for the remote shell,
//! every word must consist of shell-safe characters only.

use std::path::Path;
use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;

use crate::Job;
use crate::process::{self, Spec};

pub(crate) struct Remote<'a> {
    pub host: &'a str,
    pub user: &'a str,
    pub port: Option<u16>,
    pub command: &'a [String],
}

static SAFE_WORD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\A[A-Za-z0-9._/:@=+,-]+\z").expect("static regex is valid"));

/// The argv passed to ssh (without the program itself).
pub(crate) fn args(remote: &Remote<'_>, job: &Job) -> Result<Vec<String>, String> {
    let mut words: Vec<String> = remote.command.to_vec();
    words.push(job.reference());
    words.push(job.version.clone());
    if let Some(bad) = words.iter().find(|w| !SAFE_WORD.is_match(w)) {
        return Err(format!(
            "remote command word {bad:?} contains characters that are not shell-safe"
        ));
    }

    let mut args: Vec<String> = [
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ConnectTimeout=15",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=4",
    ]
    .map(String::from)
    .to_vec();
    if let Some(ref key_path) = job.ssh_identity_file {
        if !key_path.is_absolute() {
            return Err(format!(
                "ssh identity file {:?} must be an absolute path",
                key_path
            ));
        }
        let key_str = key_path
            .to_str()
            .ok_or_else(|| "ssh identity file path is not valid UTF-8".to_owned())?;
        args.extend([
            "-i".into(),
            key_str.to_owned(),
            "-o".into(),
            "IdentitiesOnly=yes".into(),
        ]);
    }
    if let Some(port) = remote.port {
        args.extend(["-p".into(), port.to_string()]);
    }
    args.extend([
        "-l".into(),
        remote.user.into(),
        "--".into(),
        remote.host.into(),
    ]);
    args.extend(words);
    Ok(args)
}

pub(crate) async fn run(
    ssh: &Path,
    remote: &Remote<'_>,
    job: &Job,
    timeout: Duration,
) -> Result<(), String> {
    let spec = Spec::new(ssh, timeout).args(args(remote, job)?);
    process::run(spec).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(version: &str) -> Job {
        Job {
            deploy_id: 7,
            project: "app".into(),
            environment: "prod".into(),
            version: version.into(),
            image: "ghcr.io/owner/app".into(),
            digest: format!("sha256:{}", "a".repeat(64)),
            trigger: crate::TriggerContext::default(),
            transforms: Vec::new(),
            ssh_identity_file: None,
            fetch: None,
        }
    }

    #[test]
    fn builds_hardened_argv() {
        let command = vec!["deploy-compose".to_owned(), "app".to_owned()];
        let remote = Remote {
            host: "prod1.example.com",
            user: "deploy",
            port: Some(2222),
            command: &command,
        };
        let args = args(&remote, &job("v1.2.3")).expect("args");
        let tail = &args[args.len() - 10..args.len() - 2];
        assert_eq!(
            tail,
            [
                "-p",
                "2222",
                "-l",
                "deploy",
                "--",
                "prod1.example.com",
                "deploy-compose",
                "app",
            ]
            .map(String::from)
        );
        assert!(args.contains(&"BatchMode=yes".to_owned()));
        assert!(args.contains(&"StrictHostKeyChecking=yes".to_owned()));
    }

    #[test]
    fn appends_reference_and_version() {
        let command = vec!["deploy".to_owned()];
        let remote = Remote {
            host: "h",
            user: "u",
            port: None,
            command: &command,
        };
        let args = args(&remote, &job("v1.2.3")).expect("args");
        assert_eq!(
            args[args.len() - 2..],
            [job("v1.2.3").reference(), "v1.2.3".to_owned()]
        );
        assert!(!args.contains(&"-p".to_owned()));
    }

    #[test]
    fn rejects_shell_metacharacters_in_remote_words() {
        for word in [
            "a b", "a;b", "$(x)", "`x`", "a|b", "a&b", "a>b", "'a'", "\"a\"",
        ] {
            let command = vec![word.to_owned()];
            let remote = Remote {
                host: "h",
                user: "u",
                port: None,
                command: &command,
            };
            assert!(args(&remote, &job("v1")).is_err(), "{word}");
        }
    }

    #[test]
    fn pins_identity_file_and_rejects_relative_key_paths() {
        let command = vec!["deploy-web".to_owned()];
        let remote = Remote {
            host: "10.0.0.10",
            user: "deploy",
            port: Some(2222),
            command: &command,
        };
        let mut j = job("v1.0.0");
        j.ssh_identity_file = Some(std::path::PathBuf::from("/var/lib/deployer/keys/prod"));
        let argv = args(&remote, &j).expect("absolute key path allowed");
        let idx = argv.iter().position(|a| a == "-i").expect("-i flag");
        assert_eq!(argv[idx + 1], "/var/lib/deployer/keys/prod");
        assert_eq!(argv[idx + 2], "-o");
        assert_eq!(argv[idx + 3], "IdentitiesOnly=yes");

        j.ssh_identity_file = Some(std::path::PathBuf::from("relative/id_ed25519"));
        let err = args(&remote, &j).expect_err("relative key path rejected");
        assert!(err.contains("absolute"));
    }
}
