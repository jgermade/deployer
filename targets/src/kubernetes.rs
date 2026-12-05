//! Kubernetes deploy target (`kubectl set image` + `kubectl rollout status`).
//!
//! Updates a workload container image to the verified `image@digest` reference
//! and waits for the rollout to complete.

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use crate::Job;
use crate::process::{self, Spec};

pub struct TargetSpec<'a> {
    pub namespace: &'a str,
    pub workload: &'a str,
    pub container: &'a str,
    pub kubeconfig: Option<&'a Path>,
    pub context: Option<&'a str>,
}

fn base_args(spec: &TargetSpec<'_>) -> Vec<OsString> {
    let mut args = Vec::new();
    if let Some(kc) = spec.kubeconfig {
        args.push(OsString::from("--kubeconfig"));
        args.push(kc.as_os_str().to_owned());
    }
    if let Some(ctx) = spec.context {
        args.push(OsString::from("--context"));
        args.push(OsString::from(ctx));
    }
    args.push(OsString::from("--namespace"));
    args.push(OsString::from(spec.namespace));
    args
}

pub async fn run(
    kubectl: &Path,
    spec: &TargetSpec<'_>,
    job: &Job,
    timeout: Duration,
) -> Result<(), String> {
    let mut set_args = base_args(spec);
    set_args.push(OsString::from("set"));
    set_args.push(OsString::from("image"));
    set_args.push(OsString::from(spec.workload));
    set_args.push(OsString::from(format!(
        "{}={}",
        spec.container,
        job.reference()
    )));

    process::run(Spec::new(kubectl, timeout).args(set_args))
        .await
        .map_err(|e| format!("kubectl set image failed: {e}"))?;

    let timeout_secs = timeout.as_secs().max(1);
    let mut rollout_args = base_args(spec);
    rollout_args.push(OsString::from("rollout"));
    rollout_args.push(OsString::from("status"));
    rollout_args.push(OsString::from(spec.workload));
    rollout_args.push(OsString::from(format!("--timeout={timeout_secs}s")));

    // Give the subprocess a small grace buffer over kubectl's own --timeout so
    // kubectl can report a structured rollout timeout error cleanly.
    let proc_timeout = timeout.saturating_add(Duration::from_secs(15));
    process::run(Spec::new(kubectl, proc_timeout).args(rollout_args))
        .await
        .map_err(|e| format!("kubectl rollout status failed: {e}"))?;
    Ok(())
}
