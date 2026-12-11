//! `s3`: publish a signed OCI artifact as files in an S3 bucket.
//!
//! The artifact is an ORAS-style OCI manifest with **one layer per file**, each
//! named by its `org.opencontainers.image.title` annotation, e.g. built with
//! `oras push ghcr.io/owner/site:v1 index.html css/site.css` and signed with
//! cosign. The manifest is fetched by the verified digest and every blob is
//! checked against its own digest, so the uploaded bytes are exactly the signed ones.
//!
//! Sync order: upload non-HTML files, then HTML files (pages never point at
//! assets that are not there yet), then delete objects under the prefix that are
//! not in the artifact, then invalidate CloudFront if configured.
//! AWS credentials come from the host (instance role, environment, profile).

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use deployer_artifact::RegistryCredentials;
use oci_client::manifest::OciManifest;
use oci_client::{Client, Reference};

use crate::Job;

/// Annotation that names a file layer.
pub const TITLE_ANNOTATION: &str = "org.opencontainers.image.title";
/// Annotation ORAS sets on directory layers (tarballs); those are refused.
const UNPACK_ANNOTATION: &str = "io.deis.oras.content.unpack";
pub const MAX_FILES: usize = 10_000;
pub const MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
const MAX_PATH_BYTES: usize = 1024;
/// S3 `DeleteObjects` accepts at most this many keys per call.
const DELETE_BATCH: usize = 1000;

/// One file of an artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactFile {
    pub path: String,
    pub bytes: Vec<u8>,
}

/// Where the files of a verified artifact come from.
pub trait ArtifactSource: Send + Sync {
    fn files(
        &self,
        image: &str,
        digest: &str,
    ) -> impl Future<Output = Result<Vec<ArtifactFile>, String>> + Send;
}

/// The subset of S3 and CloudFront that the target needs.
pub trait ObjectStore: Send + Sync {
    fn list(
        &self,
        region: Option<&str>,
        bucket: &str,
        prefix: &str,
    ) -> impl Future<Output = Result<Vec<String>, String>> + Send;

    fn put(
        &self,
        region: Option<&str>,
        bucket: &str,
        object: Object<'_>,
    ) -> impl Future<Output = Result<(), String>> + Send;

    fn delete(
        &self,
        region: Option<&str>,
        bucket: &str,
        keys: &[String],
    ) -> impl Future<Output = Result<(), String>> + Send;

    fn invalidate(
        &self,
        distribution_id: &str,
        path: &str,
        caller_reference: &str,
    ) -> impl Future<Output = Result<(), String>> + Send;
}

impl<S: ObjectStore> ObjectStore for Option<S> {
    async fn list(
        &self,
        region: Option<&str>,
        bucket: &str,
        prefix: &str,
    ) -> Result<Vec<String>, String> {
        match self {
            Some(store) => store.list(region, bucket, prefix).await,
            None => Err("S3 target is not configured".into()),
        }
    }

    async fn put(
        &self,
        region: Option<&str>,
        bucket: &str,
        object: Object<'_>,
    ) -> Result<(), String> {
        match self {
            Some(store) => store.put(region, bucket, object).await,
            None => Err("S3 target is not configured".into()),
        }
    }

    async fn delete(
        &self,
        region: Option<&str>,
        bucket: &str,
        keys: &[String],
    ) -> Result<(), String> {
        match self {
            Some(store) => store.delete(region, bucket, keys).await,
            None => Err("S3 target is not configured".into()),
        }
    }

    async fn invalidate(
        &self,
        distribution_id: &str,
        path: &str,
        caller_reference: &str,
    ) -> Result<(), String> {
        match self {
            Some(store) => {
                store
                    .invalidate(distribution_id, path, caller_reference)
                    .await
            }
            None => Err("S3 target is not configured".into()),
        }
    }
}

/// An object to upload.
#[derive(Debug, Clone, Copy)]
pub struct Object<'a> {
    pub key: &'a str,
    pub bytes: &'a [u8],
    pub content_type: &'static str,
    pub cache_control: Option<&'a str>,
    /// Canned ACL (`x-amz-acl`), if any.
    pub acl: Option<&'static str>,
}

/// Placeholder used when S3 support is not wired in (e.g. in tests of other targets).
pub struct Unavailable;

impl ArtifactSource for Unavailable {
    async fn files(&self, _image: &str, _digest: &str) -> Result<Vec<ArtifactFile>, String> {
        Err("s3 target is not available".into())
    }
}

impl ObjectStore for Unavailable {
    async fn list(&self, _: Option<&str>, _: &str, _: &str) -> Result<Vec<String>, String> {
        Err("s3 target is not available".into())
    }
    async fn put(&self, _: Option<&str>, _: &str, _: Object<'_>) -> Result<(), String> {
        Err("s3 target is not available".into())
    }
    async fn delete(&self, _: Option<&str>, _: &str, _: &[String]) -> Result<(), String> {
        Err("s3 target is not available".into())
    }
    async fn invalidate(&self, _: &str, _: &str, _: &str) -> Result<(), String> {
        Err("s3 target is not available".into())
    }
}

// ---------------------------------------------------------------- pure helpers

/// A file path inside the artifact: relative, `/`-separated, no empty, `.` or
/// `..` segments, no backslashes or control characters.
pub fn validate_path(path: &str) -> Result<(), String> {
    let ok = !path.is_empty()
        && path.len() <= MAX_PATH_BYTES
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..");
    if ok {
        Ok(())
    } else {
        Err(format!("invalid file path in artifact: {path:?}"))
    }
}

/// The configured prefix as a key prefix: `""` or `"dir/sub/"`.
pub fn key_prefix(prefix: Option<&str>) -> String {
    match prefix.map(|p| p.trim_end_matches('/')) {
        None | Some("") => String::new(),
        Some(p) => format!("{p}/"),
    }
}

fn is_html(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".html") || lower.ends_with(".htm")
}

/// Matches an artifact path against a file glob, ignoring ASCII case. A glob
/// without `/` is matched against the file name only, at any depth. `*` and `?`
/// stay within one path segment; `**` matches across segments.
pub fn glob_matches(glob: &str, path: &str) -> bool {
    let glob = glob.to_ascii_lowercase();
    let path = path.to_ascii_lowercase();
    let subject = if glob.contains('/') {
        path.as_str()
    } else {
        path.rsplit('/').next().unwrap_or_default()
    };
    match_bytes(glob.as_bytes(), subject.as_bytes())
}

fn match_bytes(glob: &[u8], text: &[u8]) -> bool {
    match glob {
        [] => text.is_empty(),
        [b'*', b'*', b'/', rest @ ..] => {
            // `**/` also matches zero directories.
            match_bytes(rest, text)
                || text
                    .iter()
                    .enumerate()
                    .filter(|(_, b)| **b == b'/')
                    .any(|(i, _)| match_bytes(rest, &text[i + 1..]))
        }
        [b'*', b'*', rest @ ..] => (0..=text.len()).any(|i| match_bytes(rest, &text[i..])),
        [b'*', rest @ ..] => {
            let segment = text.iter().position(|b| *b == b'/').unwrap_or(text.len());
            (0..=segment).any(|i| match_bytes(rest, &text[i..]))
        }
        [b'?', rest @ ..] => {
            matches!(text, [c, tail @ ..] if *c != b'/' && match_bytes(rest, tail))
        }
        [g, rest @ ..] => matches!(text, [c, tail @ ..] if c == g && match_bytes(rest, tail)),
    }
}

/// Content type by file extension; unknown types are served as bytes.
pub fn content_type(path: &str) -> &'static str {
    let ext = path
        .rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "xml" => "application/xml",
        "txt" => "text/plain; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "md" => "text/markdown; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "pdf" => "application/pdf",
        "wasm" => "application/wasm",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mp3" => "audio/mpeg",
        _ => "application/octet-stream",
    }
}

/// Checks the whole file set before anything is uploaded.
pub fn validate_files(files: &[ArtifactFile]) -> Result<(), String> {
    if files.is_empty() {
        return Err("artifact has no files".into());
    }
    if files.len() > MAX_FILES {
        return Err(format!("artifact has more than {MAX_FILES} files"));
    }
    let mut seen = BTreeSet::new();
    let mut total: u64 = 0;
    for file in files {
        validate_path(&file.path)?;
        if !seen.insert(file.path.as_str()) {
            return Err(format!("duplicate file in artifact: {:?}", file.path));
        }
        total = total.saturating_add(file.bytes.len() as u64);
    }
    if total > MAX_TOTAL_BYTES {
        return Err(format!("artifact is larger than {MAX_TOTAL_BYTES} bytes"));
    }
    Ok(())
}

/// What a sync did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    pub uploaded: Vec<String>,
    pub deleted: Vec<String>,
    pub invalidated: Option<String>,
}

/// The S3 target's configuration.
#[derive(Debug, Clone, Copy)]
pub struct Bucket<'a> {
    pub bucket: &'a str,
    pub prefix: Option<&'a str>,
    pub region: Option<&'a str>,
    pub cloudfront_distribution_id: Option<&'a str>,
    /// `Cache-Control` for objects that `no_cache` does not match.
    pub cache_control: Option<&'a str>,
    /// Globs of files uploaded with `Cache-Control: no-cache`.
    pub no_cache: &'a [String],
    pub acl: Option<deployer_config::S3Acl>,
}

/// Publishes the artifact's files to the bucket (see the module docs for the order).
pub async fn sync<A: ArtifactSource, S: ObjectStore>(
    source: &A,
    store: &S,
    bucket: Bucket<'_>,
    job: &Job,
) -> Result<SyncReport, String> {
    let raw_files = match job.fetch.as_ref() {
        Some(fetch_src) => {
            crate::fetch::fetch_archive(fetch_src, &job.trigger, &job.version)
                .await?
                .files
        }
        None => source.files(&job.image, &job.digest).await?,
    };
    let mut files = if job.transforms.is_empty() {
        raw_files
    } else {
        let transforms = job.transforms.clone();
        let trigger = job.trigger.clone();
        let version = job.version.clone();
        tokio::task::spawn_blocking(move || {
            crate::transform::apply_with_context(raw_files, &transforms, &trigger, &version)
        })
        .await
        .map_err(|e| format!("transform task failed: {e}"))??
    };
    validate_files(&files)?;
    // Assets first, pages last; stable order otherwise.
    files.sort_by(|a, b| (is_html(&a.path), &a.path).cmp(&(is_html(&b.path), &b.path)));

    let prefix = key_prefix(bucket.prefix);
    let region = bucket.region;
    let mut uploaded = Vec::with_capacity(files.len());
    for file in &files {
        let key = format!("{prefix}{}", file.path);
        let object = Object {
            key: &key,
            bytes: &file.bytes,
            content_type: content_type(&file.path),
            cache_control: if bucket.no_cache.iter().any(|g| glob_matches(g, &file.path)) {
                Some("no-cache")
            } else {
                bucket.cache_control
            },
            acl: bucket.acl.map(deployer_config::S3Acl::as_str),
        };
        store
            .put(region, bucket.bucket, object)
            .await
            .map_err(|e| format!("upload of s3://{}/{key} failed: {e}", bucket.bucket))?;
        uploaded.push(key);
    }

    let keep: BTreeSet<&str> = uploaded.iter().map(String::as_str).collect();
    let stale: Vec<String> = store
        .list(region, bucket.bucket, &prefix)
        .await?
        .into_iter()
        .filter(|key| key.starts_with(&prefix) && !keep.contains(key.as_str()))
        .collect();
    for batch in stale.chunks(DELETE_BATCH) {
        store.delete(region, bucket.bucket, batch).await?;
    }

    let invalidated = match bucket.cloudfront_distribution_id {
        Some(distribution) => {
            let path = format!("/{prefix}*");
            let caller_reference = format!("deployer-{}-{}", job.deploy_id, job.digest);
            store
                .invalidate(distribution, &path, &caller_reference)
                .await?;
            Some(path)
        }
        None => None,
    };

    tracing::info!(
        bucket = bucket.bucket,
        %prefix,
        uploaded = uploaded.len(),
        deleted = stale.len(),
        invalidated = ?invalidated,
        "s3 sync done"
    );
    Ok(SyncReport {
        uploaded,
        deleted: stale,
        invalidated,
    })
}

// ---------------------------------------------------------------- OCI source

/// Reads ORAS-style file artifacts from an OCI registry (anonymous access).
pub struct OciArtifactSource {
    client: Client,
    credentials: RegistryCredentials,
}

impl OciArtifactSource {
    pub fn new() -> Self {
        Self::with_credentials(RegistryCredentials::default())
    }

    pub fn with_credentials(credentials: RegistryCredentials) -> Self {
        let config = oci_client::client::ClientConfig {
            connect_timeout: Some(std::time::Duration::from_secs(10)),
            read_timeout: Some(std::time::Duration::from_secs(60)),
            ..Default::default()
        };
        Self {
            client: Client::new(config),
            credentials,
        }
    }

    /// A source with a custom client configuration (e.g. plain HTTP in tests).
    pub fn with_config(config: oci_client::client::ClientConfig) -> Self {
        Self::with_config_and_credentials(config, RegistryCredentials::default())
    }

    /// A source with custom client configuration and private registry credentials.
    pub fn with_config_and_credentials(
        config: oci_client::client::ClientConfig,
        credentials: RegistryCredentials,
    ) -> Self {
        Self {
            client: Client::new(config),
            credentials,
        }
    }
}

impl Default for OciArtifactSource {
    fn default() -> Self {
        Self::new()
    }
}

/// An in-memory sink that fails instead of growing past `limit`.
struct CappedBuffer {
    bytes: Vec<u8>,
    limit: usize,
}

impl tokio::io::AsyncWrite for CappedBuffer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.bytes.len() + data.len() > self.limit {
            return Poll::Ready(Err(std::io::Error::other("blob larger than declared")));
        }
        self.bytes.extend_from_slice(data);
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl ArtifactSource for OciArtifactSource {
    async fn files(&self, image: &str, digest: &str) -> Result<Vec<ArtifactFile>, String> {
        let (registry, repository) = image
            .split_once('/')
            .ok_or_else(|| format!("invalid image {image:?}"))?;
        let reference = Reference::with_digest(registry.into(), repository.into(), digest.into());
        let auth = self.credentials.auth_for_registry(registry);

        // The client checks the manifest body against `digest`.
        let (manifest, manifest_digest) = self
            .client
            .pull_manifest(&reference, &auth)
            .await
            .map_err(|e| format!("cannot fetch manifest {image}@{digest}: {e}"))?;
        if manifest_digest != digest {
            return Err(format!(
                "registry returned manifest {manifest_digest} for {digest}"
            ));
        }
        let OciManifest::Image(manifest) = manifest else {
            return Err("expected a single artifact manifest, found an image index".into());
        };
        if manifest.layers.len() > MAX_FILES {
            return Err(format!("artifact has more than {MAX_FILES} files"));
        }

        let mut total: u64 = 0;
        let mut files = Vec::with_capacity(manifest.layers.len());
        for layer in &manifest.layers {
            let annotations = layer.annotations.as_ref();
            let path = annotations
                .and_then(|a| a.get(TITLE_ANNOTATION))
                .ok_or_else(|| format!("layer {} has no {TITLE_ANNOTATION}", layer.digest))?;
            if annotations.is_some_and(|a| a.contains_key(UNPACK_ANNOTATION)) {
                return Err(format!(
                    "layer {path:?} is a packed directory; push files individually"
                ));
            }
            validate_path(path)?;
            let size = u64::try_from(layer.size).map_err(|_| "negative layer size")?;
            total = total.saturating_add(size);
            if total > MAX_TOTAL_BYTES {
                return Err(format!("artifact is larger than {MAX_TOTAL_BYTES} bytes"));
            }
            let limit = usize::try_from(size).map_err(|_| "layer too large")?;
            let mut sink = CappedBuffer {
                bytes: Vec::with_capacity(limit),
                limit,
            };
            // The client checks the blob against the layer digest.
            self.client
                .pull_blob(&reference, layer, &mut sink)
                .await
                .map_err(|e| format!("cannot fetch {path:?}: {e}"))?;
            files.push(ArtifactFile {
                path: path.clone(),
                bytes: sink.bytes,
            });
        }
        Ok(files)
    }
}

// ---------------------------------------------------------------- AWS

/// S3 and CloudFront through the AWS SDK, with credentials from the host.
pub struct AwsObjectStore {
    config: aws_config::SdkConfig,
}

impl AwsObjectStore {
    /// Loads region and credentials with the SDK's default provider chain.
    pub async fn from_env() -> Self {
        Self {
            config: aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await,
        }
    }

    fn s3(&self, region: Option<&str>) -> aws_sdk_s3::Client {
        let mut builder = aws_sdk_s3::config::Builder::from(&self.config);
        if let Some(region) = region {
            builder = builder.region(aws_sdk_s3::config::Region::new(region.to_owned()));
        }
        aws_sdk_s3::Client::from_conf(builder.build())
    }
}

fn aws_error<E: std::error::Error>(e: E) -> String {
    aws_sdk_s3::error::DisplayErrorContext(e).to_string()
}

impl ObjectStore for AwsObjectStore {
    async fn list(
        &self,
        region: Option<&str>,
        bucket: &str,
        prefix: &str,
    ) -> Result<Vec<String>, String> {
        let mut pages = self
            .s3(region)
            .list_objects_v2()
            .bucket(bucket)
            .prefix(prefix)
            .into_paginator()
            .send();
        let mut keys = Vec::new();
        while let Some(page) = pages.next().await {
            let page = page.map_err(aws_error)?;
            keys.extend(
                page.contents()
                    .iter()
                    .filter_map(|o| o.key().map(str::to_owned)),
            );
        }
        Ok(keys)
    }

    async fn put(
        &self,
        region: Option<&str>,
        bucket: &str,
        object: Object<'_>,
    ) -> Result<(), String> {
        self.s3(region)
            .put_object()
            .bucket(bucket)
            .key(object.key)
            .body(object.bytes.to_vec().into())
            .content_type(object.content_type)
            .set_cache_control(object.cache_control.map(str::to_owned))
            .set_acl(object.acl.map(aws_sdk_s3::types::ObjectCannedAcl::from))
            .send()
            .await
            .map_err(aws_error)?;
        Ok(())
    }

    async fn delete(
        &self,
        region: Option<&str>,
        bucket: &str,
        keys: &[String],
    ) -> Result<(), String> {
        use aws_sdk_s3::types::{Delete, ObjectIdentifier};
        let objects = keys
            .iter()
            .map(|key| {
                ObjectIdentifier::builder()
                    .key(key)
                    .build()
                    .map_err(aws_error)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let delete = Delete::builder()
            .set_objects(Some(objects))
            .quiet(true)
            .build()
            .map_err(aws_error)?;
        let output = self
            .s3(region)
            .delete_objects()
            .bucket(bucket)
            .delete(delete)
            .send()
            .await
            .map_err(aws_error)?;
        match output.errors().first() {
            Some(error) => Err(format!(
                "cannot delete {}: {}",
                error.key().unwrap_or("?"),
                error.message().unwrap_or("unknown error")
            )),
            None => Ok(()),
        }
    }

    async fn invalidate(
        &self,
        distribution_id: &str,
        path: &str,
        caller_reference: &str,
    ) -> Result<(), String> {
        use aws_sdk_cloudfront::types::{InvalidationBatch, Paths};
        let paths = Paths::builder()
            .quantity(1)
            .items(path)
            .build()
            .map_err(aws_error)?;
        let batch = InvalidationBatch::builder()
            .paths(paths)
            .caller_reference(caller_reference)
            .build()
            .map_err(aws_error)?;
        aws_sdk_cloudfront::Client::new(&self.config)
            .create_invalidation()
            .distribution_id(distribution_id)
            .invalidation_batch(batch)
            .send()
            .await
            .map_err(aws_error)?;
        Ok(())
    }
}
