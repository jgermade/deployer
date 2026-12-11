//! Deploy targets for deployer.
//!
//! A target receives a [`Job`] whose every field has already been validated
//! (names by the config, the version by policy, the digest by the resolver) and
//! the target's own configuration. Targets only run external programs through
//! [`process`], with an argument list and a scrubbed environment, never a shell.

mod compose;
pub mod fetch;
mod helm;
pub mod js_transform;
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

pub use fetch::FetchSource;
pub use s3::{ArtifactSource, AwsObjectStore, ObjectStore, OciArtifactSource, Unavailable};
pub use transform::TransformStep;

/// Validated trigger metadata captured in Stage 01 (Trigger) and propagated
/// through Stage 02 (Fetch), Stage 03 (Transform), and Stage 04 (Delivery).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TriggerContext {
    /// Trigger kind (`oidc`, `github_deployment`, `github_release`, `github_push`,
    /// `custom_webhook`, `manual`, `rollback`).
    pub kind: String,
    /// Git tag name without `refs/tags/` prefix, when triggered by a tag or release.
    pub tag: Option<String>,
    /// Git branch name without `refs/heads/` prefix, when triggered by a branch push.
    pub branch: Option<String>,
    /// Git commit SHA (hex), when supplied by the trigger event.
    pub sha: Option<String>,
    /// Source repository (`owner/repo`), when known.
    pub repo: Option<String>,
}

impl TriggerContext {
    /// Serializes the trigger context to a compact JSON object (omitting unset fields).
    pub fn to_json(&self) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        map.insert("kind".into(), serde_json::Value::String(self.kind.clone()));
        if let Some(ref tag) = self.tag {
            map.insert("tag".into(), serde_json::Value::String(tag.clone()));
        }
        if let Some(ref branch) = self.branch {
            map.insert("branch".into(), serde_json::Value::String(branch.clone()));
        }
        if let Some(ref sha) = self.sha {
            map.insert("sha".into(), serde_json::Value::String(sha.clone()));
        }
        if let Some(ref repo) = self.repo {
            map.insert("repo".into(), serde_json::Value::String(repo.clone()));
        }
        serde_json::Value::Object(map)
    }

    /// Returns `true` if `value` is a safe, non-empty ref/tag/branch/sha token
    /// (no control chars, whitespace, path traversal `..`, or shell metacharacters).
    pub fn is_safe_value(value: &str) -> bool {
        !value.is_empty()
            && value.len() <= 128
            && !value.contains("..")
            && !value.starts_with('/')
            && !value.ends_with('/')
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/'))
    }

    /// Sanitizes an optional trigger metadata string, returning `None` if empty
    /// or unsafe.
    pub fn clean(value: Option<&str>) -> Option<String> {
        value
            .map(str::trim)
            .filter(|v| Self::is_safe_value(v))
            .map(str::to_owned)
    }

    /// Renders a safe template string by substituting only explicit allowlisted
    /// placeholders (`{{version}}`, `{{tag}}`, `{{branch}}`, `{{sha}}`,
    /// `{{short_sha}}`, `{{repo}}`). Never evaluates expressions or invokes a shell.
    pub fn render_template(&self, template: &str, version: &str) -> String {
        let short_sha = self
            .sha
            .as_deref()
            .map(|s| &s[..s.len().min(7)])
            .unwrap_or("");
        template
            .replace("{{version}}", version)
            .replace("{{tag}}", self.tag.as_deref().unwrap_or(""))
            .replace("{{branch}}", self.branch.as_deref().unwrap_or(""))
            .replace("{{sha}}", self.sha.as_deref().unwrap_or(""))
            .replace("{{short_sha}}", short_sha)
            .replace("{{repo}}", self.repo.as_deref().unwrap_or(""))
    }
}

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
    /// Structured metadata from Stage 01 (Trigger) for downstream stages.
    pub trigger: TriggerContext,
    /// Ordered Stage 03 (Transform) steps to run before file delivery.
    pub transforms: Vec<TransformStep>,
    /// Optional absolute path to a dedicated SSH private key (`-i <path> -o IdentitiesOnly=yes`).
    pub ssh_identity_file: Option<PathBuf>,
    /// Optional Stage 02 (Fetch) source override (HTTPS archive or GitHub Release asset).
    pub fetch: Option<FetchSource>,
}

impl Job {
    /// `image@digest`: the only form of the artifact handed to targets.
    pub fn reference(&self) -> String {
        format!("{}@{}", self.image, self.digest)
    }

    /// Environment variables describing the job, for local programs.
    pub fn env(&self) -> Vec<(String, String)> {
        let mut vars = vec![
            ("DEPLOYER_DEPLOY_ID".into(), self.deploy_id.to_string()),
            ("DEPLOYER_PROJECT".into(), self.project.clone()),
            ("DEPLOYER_ENVIRONMENT".into(), self.environment.clone()),
            ("DEPLOYER_VERSION".into(), self.version.clone()),
            ("DEPLOYER_IMAGE".into(), self.reference()),
            ("DEPLOYER_DIGEST".into(), self.digest.clone()),
        ];
        if !self.trigger.kind.is_empty() {
            vars.push(("DEPLOYER_TRIGGER_KIND".into(), self.trigger.kind.clone()));
        }
        if let Some(ref tag) = self.trigger.tag {
            vars.push(("DEPLOYER_TAG".into(), tag.clone()));
        }
        if let Some(ref branch) = self.trigger.branch {
            vars.push(("DEPLOYER_BRANCH".into(), branch.clone()));
        }
        if let Some(ref sha) = self.trigger.sha {
            vars.push(("DEPLOYER_SHA".into(), sha.clone()));
        }
        if let Some(ref repo) = self.trigger.repo {
            vars.push(("DEPLOYER_REPO".into(), repo.clone()));
        }
        vars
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
                cache_control,
                no_cache,
                acl,
            } => {
                let bucket = s3::Bucket {
                    bucket,
                    prefix: prefix.as_deref(),
                    region: region.as_deref(),
                    cloudfront_distribution_id: cloudfront_distribution_id.as_deref(),
                    cache_control: cache_control.as_deref(),
                    no_cache,
                    acl: *acl,
                };
                s3::sync(&self.artifacts, &self.objects, bucket, job)
                    .await
                    .map(|_| ())
            }
            Target::Webhook {
                url,
                secret_env,
                signing_secret,
                timeout_secs,
            } => {
                let timeout = timeout_secs
                    .map(Duration::from_secs)
                    .unwrap_or(self.timeouts.webhook);
                let secret = match signing_secret {
                    Some(stored) => webhook::Secret::Stored(
                        stored
                            .resolve()
                            .map_err(|e| format!("webhook target {e}"))?,
                    ),
                    None => match secret_env.as_deref() {
                        Some(var) => webhook::Secret::Env(var),
                        None => webhook::Secret::None,
                    },
                };
                webhook::run(url, secret, job, timeout).await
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
