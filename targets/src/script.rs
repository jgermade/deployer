//! `script`: run a fixed local program. Its argv is the configured command
//! followed by `<image@digest> <version>`; the job is also described in
//! `DEPLOYER_*` environment variables.

use std::path::Path;
use std::time::Duration;

use crate::Job;
use crate::process::{self, Spec};

pub(crate) async fn run(command: &[String], job: &Job, timeout: Duration) -> Result<(), String> {
    let (program, fixed) = command.split_first().ok_or("empty script command")?;
    let spec = Spec::new(Path::new(program), timeout)
        .args(fixed)
        .args([job.reference(), job.version.clone()])
        .env(job.env());
    process::run(spec).await.map(|_| ())
}
