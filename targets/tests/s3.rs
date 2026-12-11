//! S3 sync logic against an in-memory artifact source and object store.

use std::sync::{LazyLock, Mutex};

use deployer_config::{S3Acl, Target, default_no_cache};
use deployer_targets::s3::{
    self, ArtifactFile, ArtifactSource, Bucket, Object, ObjectStore, content_type, glob_matches,
    key_prefix, validate_path,
};
use deployer_targets::{Job, Runner, TargetRunner, Tools};

fn job() -> Job {
    Job {
        deploy_id: 9,
        project: "website".into(),
        environment: "production".into(),
        version: "2026.12.04".into(),
        image: "ghcr.io/owner/website".into(),
        digest: format!("sha256:{}", "b".repeat(64)),
        trigger: deployer_targets::TriggerContext::default(),
        transforms: Vec::new(),
        ssh_identity_file: None,
        fetch: None,
    }
}

struct FakeSource(Result<Vec<ArtifactFile>, String>);

fn files(paths: &[&str]) -> FakeSource {
    FakeSource(Ok(paths
        .iter()
        .map(|p| ArtifactFile {
            path: (*p).to_owned(),
            bytes: format!("content of {p}").into_bytes(),
        })
        .collect()))
}

impl ArtifactSource for FakeSource {
    async fn files(&self, image: &str, digest: &str) -> Result<Vec<ArtifactFile>, String> {
        assert_eq!(image, "ghcr.io/owner/website");
        assert_eq!(digest, job().digest, "files are fetched by digest");
        self.0.clone()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Op {
    Put {
        key: String,
        content_type: String,
        cache_control: Option<String>,
    },
    List(String),
    Delete(Vec<String>),
    Invalidate {
        distribution: String,
        path: String,
        caller_reference: String,
    },
}

#[derive(Default)]
struct FakeStore {
    existing: Vec<String>,
    fail_put: Option<String>,
    ops: Mutex<Vec<Op>>,
    bodies: Mutex<std::collections::HashMap<String, Vec<u8>>>,
    acls: Mutex<std::collections::HashMap<String, Option<String>>>,
}

impl FakeStore {
    fn with_existing(keys: &[&str]) -> Self {
        Self {
            existing: keys.iter().map(|k| (*k).to_owned()).collect(),
            ..Default::default()
        }
    }

    fn ops(&self) -> Vec<Op> {
        self.ops.lock().expect("lock").clone()
    }

    fn put_keys(&self) -> Vec<String> {
        self.ops()
            .into_iter()
            .filter_map(|op| match op {
                Op::Put { key, .. } => Some(key),
                _ => None,
            })
            .collect()
    }
}

impl ObjectStore for FakeStore {
    async fn list(
        &self,
        region: Option<&str>,
        bucket: &str,
        prefix: &str,
    ) -> Result<Vec<String>, String> {
        assert_eq!((region, bucket), (Some("eu-west-1"), "www.example.com"));
        self.ops.lock().expect("lock").push(Op::List(prefix.into()));
        // A real listing only returns keys under the prefix.
        Ok(self
            .existing
            .iter()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect())
    }

    async fn put(&self, _: Option<&str>, _: &str, object: Object<'_>) -> Result<(), String> {
        if self.fail_put.as_deref() == Some(object.key) {
            return Err("access denied".into());
        }
        self.bodies
            .lock()
            .expect("lock")
            .insert(object.key.to_owned(), object.bytes.to_vec());
        self.acls
            .lock()
            .expect("lock")
            .insert(object.key.to_owned(), object.acl.map(Into::into));
        self.ops.lock().expect("lock").push(Op::Put {
            key: object.key.into(),
            content_type: object.content_type.into(),
            cache_control: object.cache_control.map(Into::into),
        });
        Ok(())
    }

    async fn delete(&self, _: Option<&str>, _: &str, keys: &[String]) -> Result<(), String> {
        self.ops
            .lock()
            .expect("lock")
            .push(Op::Delete(keys.to_vec()));
        Ok(())
    }

    async fn invalidate(
        &self,
        distribution: &str,
        path: &str,
        caller_reference: &str,
    ) -> Result<(), String> {
        self.ops.lock().expect("lock").push(Op::Invalidate {
            distribution: distribution.into(),
            path: path.into(),
            caller_reference: caller_reference.into(),
        });
        Ok(())
    }
}

static DEFAULT_NO_CACHE: LazyLock<Vec<String>> = LazyLock::new(default_no_cache);

fn bucket(prefix: Option<&'static str>, cloudfront: Option<&'static str>) -> Bucket<'static> {
    Bucket {
        bucket: "www.example.com",
        prefix,
        region: Some("eu-west-1"),
        cloudfront_distribution_id: cloudfront,
        cache_control: None,
        no_cache: &DEFAULT_NO_CACHE,
        acl: None,
    }
}

fn cache_controls(store: &FakeStore) -> Vec<(String, Option<String>)> {
    store
        .ops()
        .into_iter()
        .filter_map(|op| match op {
            Op::Put {
                key, cache_control, ..
            } => Some((key, cache_control)),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn cache_control_applies_to_files_outside_the_no_cache_patterns() {
    let source = files(&["index.html", "assets/app.3f2a.js", "sw.js", "docs/a.json"]);
    let store = FakeStore::default();
    let no_cache = vec![
        "*.html".to_owned(),
        "sw.js".to_owned(),
        "docs/**".to_owned(),
    ];
    let config = Bucket {
        cache_control: Some("public, max-age=31536000, immutable"),
        no_cache: &no_cache,
        ..bucket(None, None)
    };
    s3::sync(&source, &store, config, &job())
        .await
        .expect("synced");
    let immutable = Some("public, max-age=31536000, immutable".to_owned());
    let no = Some("no-cache".to_owned());
    assert_eq!(
        cache_controls(&store),
        [
            ("assets/app.3f2a.js".to_owned(), immutable),
            ("docs/a.json".to_owned(), no.clone()),
            ("sw.js".to_owned(), no.clone()),
            ("index.html".to_owned(), no),
        ]
    );
}

#[tokio::test]
async fn an_empty_no_cache_list_caches_pages_too_and_the_acl_is_sent() {
    let source = files(&["index.html", "app.js"]);
    let store = FakeStore::default();
    let config = Bucket {
        cache_control: Some("max-age=60"),
        no_cache: &[],
        acl: Some(S3Acl::PublicRead),
        ..bucket(None, None)
    };
    s3::sync(&source, &store, config, &job())
        .await
        .expect("synced");
    assert!(
        cache_controls(&store)
            .iter()
            .all(|(_, cc)| cc.as_deref() == Some("max-age=60"))
    );
    let acls = store.acls.lock().expect("lock").clone();
    assert_eq!(acls["index.html"].as_deref(), Some("public-read"));
    assert_eq!(acls["app.js"].as_deref(), Some("public-read"));
}

#[test]
fn file_globs() {
    // Without '/', the file name is matched at any depth.
    assert!(glob_matches("*.html", "index.html"));
    assert!(glob_matches("*.html", "a/b/page.HTML"));
    assert!(!glob_matches("*.html", "index.html.bak"));
    assert!(glob_matches("sw.js", "sw.js"));
    assert!(glob_matches("sw.js", "nested/sw.js"));
    assert!(glob_matches("app.?.js", "app.1.js"));
    // With '/', the whole path; '*' stays in a segment, '**' crosses them.
    assert!(glob_matches("docs/*.json", "docs/a.json"));
    assert!(!glob_matches("docs/*.json", "docs/v1/a.json"));
    assert!(glob_matches("docs/**/*.json", "docs/a.json"));
    assert!(glob_matches("docs/**/*.json", "docs/v1/v2/a.json"));
    assert!(glob_matches("docs/**", "docs/v1/a.json"));
    assert!(!glob_matches("docs/**", "other/docs/a.json"));
    assert!(!glob_matches("docs/*", "docs/v1/a.json"));
}

#[tokio::test]
async fn sync_uploads_assets_then_pages_deletes_stale_and_invalidates() {
    let source = files(&[
        "index.html",
        "css/site.css",
        "about/index.html",
        "img/logo.svg",
    ]);
    let store = FakeStore::with_existing(&[
        "site/index.html",
        "site/old.js",
        "site/css/site.css",
        "other/keep.txt",
    ]);
    let report = s3::sync(
        &source,
        &store,
        bucket(Some("site/"), Some("E2ABC")),
        &job(),
    )
    .await
    .expect("synced");

    assert_eq!(
        store.put_keys(),
        [
            "site/css/site.css",
            "site/img/logo.svg",
            "site/about/index.html",
            "site/index.html",
        ]
    );
    assert_eq!(report.deleted, ["site/old.js"]);
    assert_eq!(report.invalidated.as_deref(), Some("/site/*"));

    let ops = store.ops();
    assert_eq!(
        ops[0],
        Op::Put {
            key: "site/css/site.css".into(),
            content_type: "text/css; charset=utf-8".into(),
            cache_control: None,
        }
    );
    assert_eq!(
        ops[3],
        Op::Put {
            key: "site/index.html".into(),
            content_type: "text/html; charset=utf-8".into(),
            cache_control: Some("no-cache".into()),
        }
    );
    assert_eq!(
        ops[4..],
        [
            Op::List("site/".into()),
            Op::Delete(vec!["site/old.js".into()]),
            Op::Invalidate {
                distribution: "E2ABC".into(),
                path: "/site/*".into(),
                caller_reference: format!("deployer-9-{}", job().digest),
            },
        ]
    );
}

#[tokio::test]
async fn sync_without_prefix_or_cloudfront() {
    let source = files(&["index.html"]);
    let store = FakeStore::with_existing(&["index.html"]);
    let report = s3::sync(&source, &store, bucket(None, None), &job())
        .await
        .expect("synced");
    assert_eq!(report.uploaded, ["index.html"]);
    assert!(report.deleted.is_empty());
    assert_eq!(report.invalidated, None);
    assert!(!store.ops().iter().any(|op| matches!(op, Op::Delete(_))));
}

#[tokio::test]
async fn stale_deletions_are_batched() {
    let source = files(&["index.html"]);
    let existing: Vec<String> = (0..2500).map(|i| format!("site/old-{i}.js")).collect();
    let store = FakeStore {
        existing,
        ..Default::default()
    };
    s3::sync(&source, &store, bucket(Some("site"), None), &job())
        .await
        .expect("synced");
    let batches: Vec<usize> = store
        .ops()
        .into_iter()
        .filter_map(|op| match op {
            Op::Delete(keys) => Some(keys.len()),
            _ => None,
        })
        .collect();
    assert_eq!(batches, [1000, 1000, 500]);
}

#[tokio::test]
async fn unsafe_paths_are_rejected_before_any_upload() {
    for bad in [
        "../escape.html",
        "/abs.html",
        "a//b.html",
        "a/./b",
        "a\\b",
        "x/..",
    ] {
        let source = files(&["index.html", bad]);
        let store = FakeStore::default();
        let err = s3::sync(&source, &store, bucket(Some("site/"), None), &job())
            .await
            .expect_err("unsafe path");
        assert!(err.contains("invalid file path"), "{bad}: {err}");
        assert!(store.ops().is_empty(), "{bad}: nothing touched");
    }
}

#[tokio::test]
async fn duplicate_and_empty_artifacts_are_rejected() {
    let store = FakeStore::default();
    let err = s3::sync(
        &files(&["a.html", "a.html"]),
        &store,
        bucket(None, None),
        &job(),
    )
    .await
    .expect_err("duplicate");
    assert!(err.contains("duplicate"), "{err}");
    let err = s3::sync(&files(&[]), &store, bucket(None, None), &job())
        .await
        .expect_err("empty");
    assert!(err.contains("no files"), "{err}");
    assert!(store.ops().is_empty());
}

#[tokio::test]
async fn failed_upload_stops_before_deleting_anything() {
    let source = files(&["index.html", "app.js"]);
    let store = FakeStore {
        existing: vec!["old.js".into()],
        fail_put: Some("index.html".into()),
        ..Default::default()
    };
    let err = s3::sync(&source, &store, bucket(None, Some("E2ABC")), &job())
        .await
        .expect_err("upload failed");
    assert!(err.contains("s3://www.example.com/index.html"), "{err}");
    assert_eq!(store.put_keys(), ["app.js"]);
    assert!(
        !store
            .ops()
            .iter()
            .any(|op| matches!(op, Op::Delete(_) | Op::Invalidate { .. }))
    );
}

#[tokio::test]
async fn source_errors_propagate() {
    let source = FakeSource(Err("layer has no title".into()));
    let store = FakeStore::default();
    let err = s3::sync(&source, &store, bucket(None, None), &job())
        .await
        .expect_err("source");
    assert_eq!(err, "layer has no title");
}

#[tokio::test]
async fn runner_dispatches_s3_targets() {
    let runner = Runner::with_s3(
        Tools::default(),
        files(&["index.html"]),
        FakeStore::default(),
    );
    let target = Target::S3 {
        bucket: "www.example.com".into(),
        prefix: None,
        region: Some("eu-west-1".into()),
        cloudfront_distribution_id: None,
        cache_control: None,
        no_cache: default_no_cache(),
        acl: None,
    };
    runner.run(&target, &job()).await.expect("deployed");
    assert_eq!(runner.objects.put_keys(), ["index.html"]);

    let without_s3 = Runner::new(Tools::default());
    let err = without_s3.run(&target, &job()).await.expect_err("no s3");
    assert!(err.contains("not available"), "{err}");
}

#[test]
fn path_validation() {
    for ok in [
        "index.html",
        "a/b/c.txt",
        ".well-known/security.txt",
        "a..b",
    ] {
        assert!(validate_path(ok).is_ok(), "{ok}");
    }
    let long = "a".repeat(1025);
    for bad in [
        "",
        "/a",
        "a/",
        "../a",
        "a/../b",
        ".",
        "a\\b",
        "a\nb",
        long.as_str(),
    ] {
        assert!(validate_path(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn prefix_normalization() {
    assert_eq!(key_prefix(None), "");
    assert_eq!(key_prefix(Some("")), "");
    assert_eq!(key_prefix(Some("site")), "site/");
    assert_eq!(key_prefix(Some("site/")), "site/");
    assert_eq!(key_prefix(Some("a/b/")), "a/b/");
}

#[test]
fn content_types() {
    assert_eq!(content_type("INDEX.HTML"), "text/html; charset=utf-8");
    assert_eq!(content_type("app.mjs"), "text/javascript; charset=utf-8");
    assert_eq!(content_type("logo.svg"), "image/svg+xml");
    assert_eq!(content_type("font.woff2"), "font/woff2");
    assert_eq!(content_type("LICENSE"), "application/octet-stream");
    assert_eq!(content_type("archive.tar.gz"), "application/octet-stream");
}

#[tokio::test]
async fn sync_applies_subdir_rename_and_js_transforms_with_trigger_context_before_upload() {
    let source = FakeSource(Ok(vec![
        ArtifactFile {
            path: "README.md".into(),
            bytes: b"ignored outside dist".to_vec(),
        },
        ArtifactFile {
            path: "dist/home.html".into(),
            bytes: b"<h1>hi</h1>".to_vec(),
        },
        ArtifactFile {
            path: "dist/config.json".into(),
            bytes: b"{}".to_vec(),
        },
    ]));
    let store = FakeStore::default();
    let mut j = job();
    j.version = "v2.0.0".into();
    j.trigger = deployer_targets::TriggerContext {
        kind: "github_release".into(),
        tag: Some("v2.0.0".into()),
        branch: Some("main".into()),
        sha: Some("1234567890abcdef".into()),
        repo: Some("owner/website".into()),
    };
    j.transforms = vec![
        deployer_targets::TransformStep::Subdir {
            path: "dist".into(),
        },
        deployer_targets::TransformStep::Rename {
            from: "home.html".into(),
            to: "index.html".into(),
        },
        deployer_targets::TransformStep::Js {
            script: r#"(files, ctx) => files.map(f => f.path === "config.json" ? { path: f.path, text: JSON.stringify({ version: ctx.version, branch: ctx.branch, sha: ctx.short_sha }) } : f)"#.into(),
            timeout_ms: Some(1_000),
        },
    ];

    let report = s3::sync(
        &source,
        &store,
        Bucket {
            bucket: "www.example.com",
            prefix: None,
            region: Some("eu-west-1"),
            cloudfront_distribution_id: None,
            cache_control: None,
            no_cache: &DEFAULT_NO_CACHE,
            acl: None,
        },
        &j,
    )
    .await
    .expect("s3 sync with transforms");

    assert_eq!(report.uploaded, vec!["config.json", "index.html"]);
    let bodies = store.bodies.lock().expect("lock");
    let cfg_bytes = bodies.get("config.json").expect("config.json uploaded");
    assert_eq!(
        std::str::from_utf8(cfg_bytes).expect("utf8"),
        r#"{"version":"v2.0.0","branch":"main","sha":"1234567"}"#
    );
}

#[tokio::test]
async fn sync_fetches_github_release_zip_verifies_sha256_transforms_and_delivers() {
    use std::io::Write as _;

    use axum::Router;
    use axum::routing::get;
    use sha2::{Digest as _, Sha256};

    // Build a real .zip release bundle in memory.
    let mut zip_buf = std::io::Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut zip_buf);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zw.start_file("release/index.html", opts).expect("start");
        zw.write_all(b"<h1>hello</h1>").expect("write");
        zw.start_file("release/meta.json", opts).expect("start");
        zw.write_all(b"{}").expect("write");
        zw.finish().expect("finish zip");
    }
    let zip_bytes = zip_buf.into_inner();
    let expected_sha = format!("sha256:{}", hex::encode(Sha256::digest(&zip_bytes)));

    let served = zip_bytes.clone();
    let app = Router::new().route(
        "/acme/site/releases/download/v2.1.0/site-v2.1.0.zip",
        get(move || {
            let body = served.clone();
            async move { body }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await });

    let store = FakeStore::default();
    let mut j = job();
    j.version = "v2.1.0".into();
    j.trigger = deployer_targets::TriggerContext {
        kind: "github_release".into(),
        tag: Some("v2.1.0".into()),
        branch: Some("main".into()),
        sha: Some("deadbeef9999".into()),
        repo: Some("acme/site".into()),
    };
    j.fetch = Some(deployer_targets::FetchSource::GitHubRelease {
        repo: "acme/site".into(),
        asset_template: "site-{{version}}.zip".into(),
        base_url: Some(format!("http://{addr}")),
        expected_sha256: Some(expected_sha),
        asset_wait_secs: 0,
    });
    j.transforms = vec![
        deployer_targets::TransformStep::ExtractZip {
            strip_components: 1,
        },
        deployer_targets::TransformStep::Js {
            script: r#"(files, ctx) => files.map(f => f.path === "meta.json" ? { path: f.path, text: JSON.stringify({ tag: ctx.tag, sha: ctx.short_sha }) } : f)"#.into(),
            timeout_ms: Some(1_000),
        },
    ];

    let report = s3::sync(
        &deployer_targets::Unavailable,
        &store,
        Bucket {
            bucket: "www.example.com",
            prefix: None,
            region: Some("eu-west-1"),
            cloudfront_distribution_id: None,
            cache_control: None,
            no_cache: &DEFAULT_NO_CACHE,
            acl: None,
        },
        &j,
    )
    .await
    .expect("full 4-stage fetch -> transform -> s3 delivery");
    assert_eq!(report.uploaded, vec!["meta.json", "index.html"]);
    {
        let bodies = store.bodies.lock().expect("lock");
        assert_eq!(
            std::str::from_utf8(bodies.get("meta.json").expect("meta")).expect("utf8"),
            r#"{"tag":"v2.1.0","sha":"deadbee"}"#
        );
    }

    // Tampered SHA-256 must fail before any transform or S3 upload.
    j.fetch = Some(deployer_targets::FetchSource::GitHubRelease {
        repo: "acme/site".into(),
        asset_template: "site-{{version}}.zip".into(),
        base_url: Some(format!("http://{addr}")),
        expected_sha256: Some(
            "sha256:0000000000000000000000000000000000000000000000000000000000000000".into(),
        ),
        asset_wait_secs: 0,
    });
    let err = s3::sync(
        &deployer_targets::Unavailable,
        &FakeStore::default(),
        Bucket {
            bucket: "www.example.com",
            prefix: None,
            region: Some("eu-west-1"),
            cloudfront_distribution_id: None,
            cache_control: None,
            no_cache: &DEFAULT_NO_CACHE,
            acl: None,
        },
        &j,
    )
    .await
    .expect_err("checksum mismatch must fail");
    assert!(err.contains("SHA-256 mismatch"), "unexpected: {err}");

    // Plain http:// to a non-localhost host must be rejected.
    let bad_url = deployer_targets::fetch::validate_fetch_url("http://evil.example.com/app.tar.gz")
        .expect_err("non-https remote URL must be rejected");
    assert!(bad_url.contains("https://"));
}
