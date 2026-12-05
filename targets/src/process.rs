//! Running external programs safely: absolute program path, argument list, no
//! shell, no stdin, scrubbed environment, timeout, bounded output.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;

/// Variables passed through from deployer's own environment; everything else
/// is dropped.
pub const ENV_ALLOWLIST: &[&str] = &[
    "HOME",
    "PATH",
    "LANG",
    "TZ",
    "SSH_AUTH_SOCK",
    "DOCKER_HOST",
    "DOCKER_CONFIG",
    "DOCKER_CERT_PATH",
    "DOCKER_TLS_VERIFY",
    "KUBECONFIG",
    "KUBERNETES_SERVICE_HOST",
    "KUBERNETES_SERVICE_PORT",
    "HTTPS_PROXY",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
];

/// Only this much of a program's stdout/stderr is kept (the tail).
pub const MAX_OUTPUT_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone)]
pub struct Spec {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub env: Vec<(String, String)>,
    pub cwd: Option<PathBuf>,
    pub timeout: Duration,
}

impl Spec {
    pub fn new(program: &Path, timeout: Duration) -> Self {
        Self {
            program: program.to_owned(),
            args: Vec::new(),
            env: Vec::new(),
            cwd: None,
            timeout,
        }
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    pub fn env(mut self, env: Vec<(String, String)>) -> Self {
        self.env.extend(env);
        self
    }

    pub fn cwd(mut self, cwd: &Path) -> Self {
        self.cwd = Some(cwd.to_owned());
        self
    }
}

/// Output of a program that exited successfully.
#[derive(Debug)]
pub struct Output {
    pub stdout: String,
}

fn tail(bytes: &[u8]) -> String {
    let start = bytes.len().saturating_sub(MAX_OUTPUT_BYTES);
    String::from_utf8_lossy(&bytes[start..]).trim().to_owned()
}

/// Runs `spec` to completion. Fails unless the program exits with status 0.
pub async fn run(spec: Spec) -> Result<Output, String> {
    let name = spec.program.display().to_string();
    if !spec.program.is_absolute() {
        return Err(format!("{name}: program path must be absolute"));
    }
    let mut command = Command::new(&spec.program);
    command
        .args(&spec.args)
        .env_clear()
        .envs(
            ENV_ALLOWLIST
                .iter()
                .filter_map(|k| std::env::var_os(k).map(|v| (k, v))),
        )
        .envs(spec.env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(cwd) = &spec.cwd {
        command.current_dir(cwd);
    }

    let child = command
        .spawn()
        .map_err(|e| format!("cannot run {name}: {e}"))?;
    let output = tokio::time::timeout(spec.timeout, child.wait_with_output())
        .await
        .map_err(|_| format!("{name} timed out after {:?}", spec.timeout))?
        .map_err(|e| format!("{name}: {e}"))?;

    let stdout = tail(&output.stdout);
    let stderr = tail(&output.stderr);
    if !stderr.is_empty() {
        tracing::info!(program = %name, %stderr, "program stderr");
    }
    if output.status.success() {
        Ok(Output { stdout })
    } else {
        let detail = if stderr.is_empty() { &stdout } else { &stderr };
        Err(format!("{name} exited with {}: {detail}", output.status))
    }
}
