//! `compose`: deploy with `docker compose` on this host, pinned to the digest.
//!
//! The compose file must take the image from `${DEPLOYER_IMAGE}` (which is
//! `image@digest`). Before pulling, the resolved compose configuration is checked
//! to really reference that pinned image, so a compose file with a hard-coded or
//! mutable tag fails instead of silently deploying something else.

use std::ffi::OsString;
use std::path::Path;
use std::time::Duration;

use crate::Job;
use crate::process::{self, Spec};

/// How long `up --wait` waits for services to become healthy, in seconds.
const WAIT_TIMEOUT_SECS: u32 = 300;

fn compose(docker: &Path, project_dir: &Path, job: &Job, timeout: Duration) -> Spec {
    Spec::new(docker, timeout)
        .cwd(project_dir)
        .env(job.env())
        .args([
            OsString::from("compose"),
            OsString::from("--project-directory"),
            project_dir.as_os_str().to_owned(),
        ])
}

pub(crate) async fn run(
    docker: &Path,
    project_dir: &Path,
    job: &Job,
    timeout: Duration,
) -> Result<(), String> {
    let reference = job.reference();

    let images =
        process::run(compose(docker, project_dir, job, timeout).args(["config", "--images"]))
            .await?
            .stdout;
    if !images.lines().any(|line| line.trim() == reference) {
        return Err(format!(
            "compose project {} does not use ${{DEPLOYER_IMAGE}} ({reference}); images: {}",
            project_dir.display(),
            images.lines().collect::<Vec<_>>().join(", ")
        ));
    }

    process::run(compose(docker, project_dir, job, timeout).args(["pull", "--quiet"])).await?;
    process::run(compose(docker, project_dir, job, timeout).args([
        "up".to_owned(),
        "--detach".to_owned(),
        "--wait".to_owned(),
        "--wait-timeout".to_owned(),
        WAIT_TIMEOUT_SECS.to_string(),
    ]))
    .await?;
    Ok(())
}
