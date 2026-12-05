//! Deploy targets for deployer.
//!
//! A target receives a [`Job`] whose every field has already been validated
//! (names by the config, the version by policy, the digest by the resolver) and
//! the target's own configuration. Targets only run external programs through
//! [`process`], with an argument list and a scrubbed environment, never a shell.

mod compose;
mod helm;
mod kubernetes;
pub mod process;
pub mod s3;
mod script;
mod ssh;
pub mod transform;
pub mod webhook;

use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::Duration;

use deployer_config::Target;

pub use s3::{ArtifactSource, AwsObjectStore, ObjectStore, OciArtifactSource, Unavailable};

/// One artifact to deploy to one project/environment.
#[derive(Debug, Clone)]
pub struct Job {
    pub deploy_id: i64,
    pub project: String,
    pub environment: String,
    pub version: String,
    /// OCI repository, without tag or digest.
    pub image: String,
    /// `sha256:<hex>`.
    pub digest: String,
}

impl Job {
    /// `image@digest`: the only form of the artifact handed to targets.
    pub fn reference(&self) -> String {
        format!("{}@{}", self.image, self.digest)
    }

    /// Environment variables describing the job, for local programs.
    pub fn env(&self) -> Vec<(String, String)> {
        vec![
            ("DEPLOYER_DEPLOY_ID".into(), self.deploy_id.to_string()),
            ("DEPLOYER_PROJECT".into(), self.project.clone()),
            ("DEPLOYER_ENVIRONMENT".into(), self.environment.clone()),
            ("DEPLOYER_VERSION".into(), self.version.clone()),
            ("DEPLOYER_IMAGE".into(), self.reference()),
            ("DEPLOYER_DIGEST".into(), self.digest.clone()),
        ]
    }
}

/// Executes a configured target.
pub trait TargetRunner: Send + Sync {
    fn run(&self, target: &Target, job: &Job) -> impl Future<Output = Result<(), String>> + Send;
}

/// Directories searched for helper programs. `PATH` is deliberately not used.
const TRUSTED_DIRS: &[&str] = &["/usr/local/bin", "/usr/bin", "/bin"];

/// Absolute paths of the helper programs targets run.
#[derive(Debug, Clone, Default)]
pub struct Tools {
    pub docker: Option<PathBuf>,
    pub ssh: Option<PathBuf>,
    pub kubectl: Option<PathBuf>,
    pub helm: Option<PathBuf>,
}

impl Tools {
    /// Looks for each tool in [`TRUSTED_DIRS`].
    pub fn discover() -> Self {
        Self {
            docker: find_tool("docker"),
            ssh: find_tool("ssh"),
            kubectl: find_tool("kubectl"),
            helm: find_tool("helm"),
        }
    }
}

fn find_tool(name: &str) -> Option<PathBuf> {
    TRUSTED_DIRS
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|path| path.is_file())
}

fn require<'a>(tool: &'a Option<PathBuf>, name: &str) -> Result<&'a Path, String> {
    tool.as_deref()
        .ok_or_else(|| format!("{name} not found in {}", TRUSTED_DIRS.join(", ")))
}

/// Time limits per target type.
#[derive(Debug, Clone)]
pub struct Timeouts {
    pub compose: Duration,
    pub ssh: Duration,
    pub script: Duration,
    pub webhook: Duration,
    pub kubernetes: Duration,
    pub helm: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            compose: Duration::from_secs(15 * 60),
            ssh: Duration::from_secs(30 * 60),
            script: Duration::from_secs(30 * 60),
            webhook: Duration::from_secs(60),
            kubernetes: Duration::from_secs(5 * 60),
            helm: Duration::from_secs(5 * 60),
        }
    }
}

/// Dispatches each target type to its implementation.
pub struct Runner<A = Unavailable, S = Unavailable> {
    pub tools: Tools,
    pub timeouts: Timeouts,
    /// Source of artifact files for the `s3` target.
    pub artifacts: A,
    /// S3/CloudFront access for the `s3` target.
    pub objects: S,
}

impl Runner {
    /// A runner without S3 support.
    pub fn new(tools: Tools) -> Self {
        Self::with_s3(tools, Unavailable, Unavailable)
    }
}

impl<A: ArtifactSource, S: ObjectStore> Runner<A, S> {
    pub fn with_s3(tools: Tools, artifacts: A, objects: S) -> Self {
        Self {
            tools,
            timeouts: Timeouts::default(),
            artifacts,
            objects,
        }
    }
}

impl<A: ArtifactSource, S: ObjectStore> TargetRunner for Runner<A, S> {
    async fn run(&self, target: &Target, job: &Job) -> Result<(), String> {
        match target {
            Target::Compose { project_dir } => {
                let docker = require(&self.tools.docker, "docker")?;
                compose::run(docker, project_dir, job, self.timeouts.compose).await
            }
            Target::Ssh {
                host,
                user,
                port,
                command,
            } => {
                let ssh = require(&self.tools.ssh, "ssh")?;
                let remote = ssh::Remote {
                    host,
                    user,
                    port: *port,
                    command,
                };
                ssh::run(ssh, &remote, job, self.timeouts.ssh).await
            }
            Target::Script { command } => script::run(command, job, self.timeouts.script).await,
            Target::S3 {
                bucket,
                prefix,
                region,
                cloudfront_distribution_id,
            } => {
                let bucket = s3::Bucket {
                    bucket,
                    prefix: prefix.as_deref(),
                    region: region.as_deref(),
                    cloudfront_distribution_id: cloudfront_distribution_id.as_deref(),
                };
                s3::sync(&self.artifacts, &self.objects, bucket, job)
                    .await
                    .map(|_| ())
            }
            Target::Webhook {
                url,
                secret_env,
                timeout_secs,
            } => {
                let timeout = timeout_secs
                    .map(Duration::from_secs)
                    .unwrap_or(self.timeouts.webhook);
                webhook::run(url, secret_env.as_deref(), job, timeout).await
            }
            Target::Kubernetes {
                namespace,
                workload,
                container,
                kubeconfig,
                context,
                timeout_secs,
            } => {
                let kubectl = require(&self.tools.kubectl, "kubectl")?;
                let timeout = timeout_secs
                    .map(Duration::from_secs)
                    .unwrap_or(self.timeouts.kubernetes);
                let spec = kubernetes::TargetSpec {
                    namespace,
                    workload,
                    container,
                    kubeconfig: kubeconfig.as_deref(),
                    context: context.as_deref(),
                };
                kubernetes::run(kubectl, &spec, job, timeout).await
            }
            Target::Helm {
                release,
                namespace,
                chart,
                values_files,
                set_image,
                set_digest,
                set_version,
                kubeconfig,
                context,
                timeout_secs,
            } => {
                let helm_bin = require(&self.tools.helm, "helm")?;
                let timeout = timeout_secs
                    .map(Duration::from_secs)
                    .unwrap_or(self.timeouts.helm);
                let spec = helm::TargetSpec {
                    release,
                    namespace,
                    chart,
                    values_files,
                    set_image: set_image.as_deref(),
                    set_digest: set_digest.as_deref(),
                    set_version: set_version.as_deref(),
                    kubeconfig: kubeconfig.as_deref(),
                    context: context.as_deref(),
                };
                helm::run(helm_bin, &spec, job, timeout).await
            }
        }
    }
}
