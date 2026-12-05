//! Helm deploy target (`helm upgrade --install --atomic --wait`).
//!
//! Pins the release to the verified digest using `--set-string` so Helm never
//! coerces versions or digests into YAML scalars.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::Job;
use crate::process::{self, Spec};

pub struct TargetSpec<'a> {
    pub release: &'a str,
    pub namespace: &'a str,
    pub chart: &'a str,
    pub values_files: &'a [PathBuf],
    pub set_image: Option<&'a str>,
    pub set_digest: Option<&'a str>,
    pub set_version: Option<&'a str>,
    pub kubeconfig: Option<&'a Path>,
    pub context: Option<&'a str>,
}

pub async fn run(
    helm: &Path,
    spec: &TargetSpec<'_>,
    job: &Job,
    timeout: Duration,
) -> Result<(), String> {
    let timeout_secs = timeout.as_secs().max(1);
    let mut args: Vec<OsString> = vec![
        OsString::from("upgrade"),
        OsString::from("--install"),
        OsString::from("--atomic"),
        OsString::from("--wait"),
        OsString::from("--timeout"),
        OsString::from(format!("{timeout_secs}s")),
        OsString::from("--namespace"),
        OsString::from(spec.namespace),
    ];

    if let Some(kc) = spec.kubeconfig {
        args.push(OsString::from("--kubeconfig"));
        args.push(kc.as_os_str().to_owned());
    }
    if let Some(ctx) = spec.context {
        args.push(OsString::from("--kube-context"));
        args.push(OsString::from(ctx));
    }
    for vf in spec.values_files {
        args.push(OsString::from("-f"));
        args.push(vf.as_os_str().to_owned());
    }
    if let Some(key) = spec.set_image {
        args.push(OsString::from("--set-string"));
        args.push(OsString::from(format!("{key}={}", job.reference())));
    }
    if let Some(key) = spec.set_digest {
        args.push(OsString::from("--set-string"));
        args.push(OsString::from(format!("{key}={}", job.digest)));
    }
    if let Some(key) = spec.set_version {
        args.push(OsString::from("--set-string"));
        args.push(OsString::from(format!("{key}={}", job.version)));
    }
    args.push(OsString::from(spec.release));
    args.push(OsString::from(spec.chart));

    let proc_timeout = timeout.saturating_add(Duration::from_secs(15));
    process::run(Spec::new(helm, proc_timeout).args(args))
        .await
        .map_err(|e| format!("helm upgrade failed: {e}"))?;
    Ok(())
}
