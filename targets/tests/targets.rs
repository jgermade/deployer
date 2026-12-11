//! Targets run against fake `docker`, `ssh` and script executables that record
//! how they were called.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use deployer_config::Target;
use deployer_targets::{Job, Runner, TargetRunner, Tools};

const DIGEST_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn job() -> Job {
    Job {
        deploy_id: 42,
        project: "app".into(),
        environment: "production".into(),
        version: "v1.2.3".into(),
        image: "ghcr.io/owner/app".into(),
        digest: format!("sha256:{DIGEST_HEX}"),
        trigger: deployer_targets::TriggerContext {
            kind: "github_release".into(),
            tag: Some("v1.2.3".into()),
            branch: None,
            sha: Some("deadbeef1234567".into()),
            repo: Some("owner/app".into()),
        },
        transforms: Vec::new(),
        ssh_identity_file: None,
        fetch: None,
    }
}

fn reference() -> String {
    format!("ghcr.io/owner/app@sha256:{DIGEST_HEX}")
}

/// A fresh directory for one test.
fn test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "deployer-targets-test-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

/// Writes an executable that appends one line per call to `<self>.calls`
/// (args separated by `|`, then ` @ <cwd>`), dumps its environment to
/// `<self>.env`, then runs `body`.
fn fake(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    let script = format!(
        "#!/bin/sh\n\
         line=''\n\
         for a in \"$@\"; do line=\"$line|$a\"; done\n\
         echo \"$line @ $(pwd)\" >> \"$0.calls\"\n\
         env > \"$0.env\"\n\
         {body}\n"
    );
    std::fs::write(&path, script).expect("write fake");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

fn calls(program: &Path) -> Vec<String> {
    std::fs::read_to_string(program.with_extension("calls"))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

fn env(program: &Path) -> String {
    std::fs::read_to_string(program.with_extension("env")).expect("env")
}

fn runner(tools: Tools) -> Runner {
    let mut runner = Runner::new(tools);
    runner.timeouts.script = Duration::from_secs(10);
    runner.timeouts.ssh = Duration::from_secs(10);
    runner.timeouts.compose = Duration::from_secs(10);
    runner
}

/// Serializes tests that write and execute temporary shell scripts so another
/// thread cannot `fork()` while a script file descriptor is still open for
/// writing (which triggers Linux `ETXTBSY`).
static SCRIPT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// ---------------------------------------------------------------- script

#[tokio::test]
async fn script_gets_fixed_args_reference_version_and_env() {
    let _guard = SCRIPT_LOCK.lock().await;
    let dir = test_dir("script-ok");
    let program = fake(&dir, "deploy", "exit 0");
    let target = Target::Script {
        command: vec![program.display().to_string(), "--env".into(), "prod".into()],
    };
    runner(Tools::default())
        .run(&target, &job())
        .await
        .expect("deployed");

    let call = &calls(&program)[0];
    assert!(
        call.starts_with(&format!("|--env|prod|{}|v1.2.3 @ ", reference())),
        "{call}"
    );
    let env = env(&program);
    assert!(
        env.contains(&format!("DEPLOYER_IMAGE={}", reference())),
        "{env}"
    );
    assert!(env.contains("DEPLOYER_VERSION=v1.2.3"));
    assert!(env.contains("DEPLOYER_DEPLOY_ID=42"));
    assert!(env.contains("DEPLOYER_ENVIRONMENT=production"));
    assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
    assert!(
        !env.contains("CARGO_MANIFEST_DIR"),
        "environment is scrubbed"
    );
}

#[tokio::test]
async fn script_failure_reports_stderr() {
    let _guard = SCRIPT_LOCK.lock().await;
    let dir = test_dir("script-fail");
    let program = fake(&dir, "deploy", "echo 'disk full' >&2; exit 3");
    let target = Target::Script {
        command: vec![program.display().to_string()],
    };
    let err = runner(Tools::default())
        .run(&target, &job())
        .await
        .expect_err("failed");
    assert!(err.contains("disk full"), "{err}");
}

#[tokio::test]
async fn script_timeout_kills_the_program() {
    let _guard = SCRIPT_LOCK.lock().await;
    let dir = test_dir("script-slow");
    let program = fake(&dir, "deploy", "sleep 5");
    let target = Target::Script {
        command: vec![program.display().to_string()],
    };
    let mut runner = runner(Tools::default());
    runner.timeouts.script = Duration::from_millis(200);
    let err = runner.run(&target, &job()).await.expect_err("timeout");
    assert!(err.contains("timed out"), "{err}");
}

#[tokio::test]
async fn script_with_relative_program_is_refused() {
    let target = Target::Script {
        command: vec!["deploy".into()],
    };
    let err = runner(Tools::default())
        .run(&target, &job())
        .await
        .expect_err("relative");
    assert!(err.contains("absolute"), "{err}");
}

// ---------------------------------------------------------------- compose

/// Fake docker: `compose ... config --images` prints `$IMAGES` (default: the
/// pinned image from the environment); other subcommands succeed.
fn fake_docker(dir: &Path, images: Option<&str>) -> PathBuf {
    let print = match images {
        Some(images) => format!("echo '{images}'"),
        None => "echo \"$DEPLOYER_IMAGE\"; echo 'postgres:16'".to_owned(),
    };
    fake(
        dir,
        "docker",
        &format!("case \"$*\" in *'config --images'*) {print};; esac\nexit 0"),
    )
}

#[tokio::test]
async fn compose_checks_pins_pulls_and_starts() {
    let _guard = SCRIPT_LOCK.lock().await;
    let dir = test_dir("compose-ok");
    let docker = fake_docker(&dir, None);
    let project_dir = dir.join("project");
    std::fs::create_dir_all(&project_dir).expect("project dir");
    let target = Target::Compose {
        project_dir: project_dir.clone(),
    };
    runner(Tools {
        docker: Some(docker.clone()),
        ..Default::default()
    })
    .run(&target, &job())
    .await
    .expect("deployed");

    let prefix = format!("|compose|--project-directory|{}|", project_dir.display());
    let suffix = format!(" @ {}", project_dir.display());
    let calls = calls(&docker);
    assert_eq!(
        calls,
        [
            format!("{prefix}config|--images{suffix}"),
            format!("{prefix}pull|--quiet{suffix}"),
            format!("{prefix}up|--detach|--wait|--wait-timeout|300{suffix}"),
        ]
    );
    assert!(env(&docker).contains(&format!("DEPLOYER_IMAGE={}", reference())));
}

#[tokio::test]
async fn compose_refuses_project_not_using_the_pinned_image() {
    let _guard = SCRIPT_LOCK.lock().await;
    let dir = test_dir("compose-unpinned");
    let docker = fake_docker(&dir, Some("ghcr.io/owner/app:latest"));
    let target = Target::Compose {
        project_dir: dir.clone(),
    };
    let err = runner(Tools {
        docker: Some(docker.clone()),
        ..Default::default()
    })
    .run(&target, &job())
    .await
    .expect_err("unpinned");
    assert!(err.contains("DEPLOYER_IMAGE"), "{err}");
    assert_eq!(
        calls(&docker).len(),
        1,
        "no pull or up after the check fails"
    );
}

#[tokio::test]
async fn compose_without_docker_fails() {
    let target = Target::Compose {
        project_dir: PathBuf::from("/srv/app"),
    };
    let err = runner(Tools::default())
        .run(&target, &job())
        .await
        .expect_err("no docker");
    assert!(err.contains("docker not found"), "{err}");
}

// ---------------------------------------------------------------- ssh

#[tokio::test]
async fn ssh_runs_the_fixed_remote_command() {
    let _guard = SCRIPT_LOCK.lock().await;
    let dir = test_dir("ssh-ok");
    let ssh = fake(&dir, "ssh", "exit 0");
    let target = Target::Ssh {
        host: "prod1.example.com".into(),
        user: "deploy".into(),
        port: None,
        command: vec!["deploy-compose".into(), "app".into()],
    };
    runner(Tools {
        ssh: Some(ssh.clone()),
        ..Default::default()
    })
    .run(&target, &job())
    .await
    .expect("deployed");

    let call = &calls(&ssh)[0];
    assert!(
        call.starts_with("|-T|-o|BatchMode=yes|-o|StrictHostKeyChecking=yes|"),
        "{call}"
    );
    assert!(
        call.contains(&format!(
            "|-l|deploy|--|prod1.example.com|deploy-compose|app|{}|v1.2.3 @ ",
            reference()
        )),
        "{call}"
    );
}

#[tokio::test]
async fn ssh_refuses_unsafe_remote_words_without_connecting() {
    let _guard = SCRIPT_LOCK.lock().await;
    let dir = test_dir("ssh-unsafe");
    let ssh = fake(&dir, "ssh", "exit 0");
    let target = Target::Ssh {
        host: "prod1.example.com".into(),
        user: "deploy".into(),
        port: None,
        command: vec!["deploy; rm -rf /".into()],
    };
    let err = runner(Tools {
        ssh: Some(ssh.clone()),
        ..Default::default()
    })
    .run(&target, &job())
    .await
    .expect_err("unsafe");
    assert!(err.contains("shell-safe"), "{err}");
    assert!(calls(&ssh).is_empty());
}

#[tokio::test]
async fn ssh_failure_reports_stderr() {
    let _guard = SCRIPT_LOCK.lock().await;
    let dir = test_dir("ssh-fail");
    let ssh = fake(
        &dir,
        "ssh",
        "echo 'Host key verification failed.' >&2; exit 255",
    );
    let target = Target::Ssh {
        host: "prod1.example.com".into(),
        user: "deploy".into(),
        port: Some(2222),
        command: vec!["deploy".into()],
    };
    let err = runner(Tools {
        ssh: Some(ssh),
        ..Default::default()
    })
    .run(&target, &job())
    .await
    .expect_err("failed");
    assert!(err.contains("Host key verification failed"), "{err}");
}

#[tokio::test]
async fn webhook_target_posts_digest_payload_and_handles_errors() {
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::body::Bytes;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;

    let received: Arc<Mutex<Vec<(String, String, serde_json::Value)>>> = Arc::default();
    let captured = Arc::clone(&received);

    let app = Router::new()
        .route(
            "/ok",
            post(move |headers: HeaderMap, body: Bytes| {
                let captured = Arc::clone(&captured);
                async move {
                    let ev = headers
                        .get("x-deployer-event")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let delivery = headers
                        .get("x-deployer-delivery")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let json: serde_json::Value = serde_json::from_slice(&body).expect("json body");
                    captured.lock().expect("lock").push((ev, delivery, json));
                    StatusCode::NO_CONTENT
                }
            }),
        )
        .route(
            "/fail",
            post(|| async { (StatusCode::BAD_GATEWAY, "upstream unavailable") }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await });

    let ok_target = Target::Webhook {
        url: format!("http://{addr}/ok"),
        secret_env: None,
        signing_secret: None,
        timeout_secs: Some(5),
    };
    runner(Tools::default())
        .run(&ok_target, &job())
        .await
        .expect("webhook ok");

    {
        let items = received.lock().expect("lock");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].0, "deploy");
        assert_eq!(items[0].1, "42");
        assert_eq!(items[0].2["project"], "app");
        assert_eq!(items[0].2["environment"], "production");
        assert_eq!(items[0].2["version"], "v1.2.3");
        assert_eq!(items[0].2["image"], job().reference());
        assert_eq!(items[0].2["digest"], job().digest);
    }

    // Non-2xx fails with status + body snippet.
    let fail_target = Target::Webhook {
        url: format!("http://{addr}/fail"),
        secret_env: None,
        signing_secret: None,
        timeout_secs: Some(5),
    };
    let err = runner(Tools::default())
        .run(&fail_target, &job())
        .await
        .expect_err("must fail on 502");
    assert!(err.contains("502"), "{err}");
    assert!(err.contains("upstream unavailable"), "{err}");

    // Missing secret_env fails before sending any request.
    let missing_secret = Target::Webhook {
        url: format!("http://{addr}/ok"),
        secret_env: Some("DEPLOYER_TEST_UNSET_WEBHOOK_SECRET_9999".into()),
        signing_secret: None,
        timeout_secs: Some(5),
    };
    let err = runner(Tools::default())
        .run(&missing_secret, &job())
        .await
        .expect_err("must fail when secret_env missing");
    assert!(err.contains("is not set"), "{err}");

    // A stored secret that no longer exists fails before sending anything.
    let gone = Target::Webhook {
        url: format!("http://{addr}/ok"),
        secret_env: None,
        signing_secret: Some(deployer_config::SecretRef {
            name: "hook-key".into(),
            value: None,
        }),
        timeout_secs: Some(5),
    };
    let sent_before = received.lock().expect("lock").len();
    let err = runner(Tools::default())
        .run(&gone, &job())
        .await
        .expect_err("must fail when the stored secret is gone");
    assert!(err.contains("\"hook-key\" does not exist"), "{err}");
    assert_eq!(received.lock().expect("lock").len(), sent_before);

    // Verify RFC 4231 HMAC-SHA256 test vector.
    assert_eq!(
        deployer_targets::webhook::hmac_sha256_hex(
            b"key",
            b"The quick brown fox jumps over the lazy dog"
        ),
        "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
    );
}

// ---------------------------------------------------------------- kubernetes & helm

#[tokio::test]
async fn kubernetes_sets_digest_image_and_waits_for_rollout() {
    let _guard = SCRIPT_LOCK.lock().await;
    let dir = test_dir("k8s-ok");
    let kubectl = fake(&dir, "kubectl", "exit 0");
    let target = Target::Kubernetes {
        namespace: "prod".into(),
        workload: "deployment/api".into(),
        container: "app".into(),
        kubeconfig: Some(PathBuf::from("/etc/deployer/kubeconfig")),
        context: Some("prod-ctx".into()),
        timeout_secs: Some(120),
    };
    runner(Tools {
        kubectl: Some(kubectl.clone()),
        ..Default::default()
    })
    .run(&target, &job())
    .await
    .expect("k8s deployed");

    let recorded = calls(&kubectl);
    assert_eq!(recorded.len(), 2);
    assert!(
        recorded[0].starts_with(&format!(
            "|--kubeconfig|/etc/deployer/kubeconfig|--context|prod-ctx|--namespace|prod|set|image|deployment/api|app={} @ ",
            reference()
        )),
        "{}",
        recorded[0]
    );
    assert!(
        recorded[1].starts_with(
            "|--kubeconfig|/etc/deployer/kubeconfig|--context|prod-ctx|--namespace|prod|rollout|status|deployment/api|--timeout=120s @ "
        ),
        "{}",
        recorded[1]
    );
}

#[tokio::test]
async fn kubernetes_without_kubectl_fails() {
    let target = Target::Kubernetes {
        namespace: "prod".into(),
        workload: "deployment/api".into(),
        container: "app".into(),
        kubeconfig: None,
        context: None,
        timeout_secs: None,
    };
    let err = runner(Tools::default())
        .run(&target, &job())
        .await
        .expect_err("no kubectl");
    assert!(err.contains("kubectl not found"), "{err}");
}

#[tokio::test]
async fn helm_upgrades_with_atomic_wait_and_digest_set_string() {
    let _guard = SCRIPT_LOCK.lock().await;
    let dir = test_dir("helm-ok");
    let helm = fake(&dir, "helm", "exit 0");
    let target = Target::Helm {
        release: "api".into(),
        namespace: "prod".into(),
        chart: "oci://ghcr.io/owner/charts/api".into(),
        values_files: vec![PathBuf::from("/etc/deployer/values-prod.yaml")],
        set_image: Some("image.ref".into()),
        set_digest: Some("image.digest".into()),
        set_version: Some("image.tag".into()),
        kubeconfig: Some(PathBuf::from("/etc/deployer/kubeconfig")),
        context: Some("prod-ctx".into()),
        timeout_secs: Some(240),
    };
    runner(Tools {
        helm: Some(helm.clone()),
        ..Default::default()
    })
    .run(&target, &job())
    .await
    .expect("helm deployed");

    let recorded = calls(&helm);
    assert_eq!(recorded.len(), 1);
    let expected_prefix = format!(
        "|upgrade|--install|--atomic|--wait|--timeout|240s|--namespace|prod|--kubeconfig|/etc/deployer/kubeconfig|--kube-context|prod-ctx|-f|/etc/deployer/values-prod.yaml|--set-string|image.ref={}|--set-string|image.digest={}|--set-string|image.tag=v1.2.3|api|oci://ghcr.io/owner/charts/api @ ",
        reference(),
        job().digest
    );
    assert!(
        recorded[0].starts_with(&expected_prefix),
        "actual:   {}\nexpected: {expected_prefix}",
        recorded[0]
    );
}

#[tokio::test]
async fn helm_without_binary_fails() {
    let target = Target::Helm {
        release: "api".into(),
        namespace: "prod".into(),
        chart: "/srv/charts/api".into(),
        values_files: vec![],
        set_image: Some("image.ref".into()),
        set_digest: None,
        set_version: None,
        kubeconfig: None,
        context: None,
        timeout_secs: None,
    };
    let err = runner(Tools::default())
        .run(&target, &job())
        .await
        .expect_err("no helm");
    assert!(err.contains("helm not found"), "{err}");
}

/// A stored signing secret signs the body like `secret_env` does, and never
/// shows up in `Debug` output.
#[tokio::test]
async fn webhook_signs_with_a_stored_secret() {
    use axum::Router;
    use axum::body::Bytes;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use std::sync::{Arc, Mutex};

    // (signature header, body) of each request.
    type Seen = Arc<Mutex<Vec<(String, Vec<u8>)>>>;
    let seen: Seen = Arc::default();
    let captured = Arc::clone(&seen);
    let app = Router::new().route(
        "/hook",
        post(move |headers: HeaderMap, body: Bytes| {
            let captured = Arc::clone(&captured);
            async move {
                let sig = headers
                    .get("x-deployer-signature")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                captured.lock().expect("lock").push((sig, body.to_vec()));
                StatusCode::NO_CONTENT
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await });

    let target = Target::Webhook {
        url: format!("http://{addr}/hook"),
        secret_env: None,
        signing_secret: Some(deployer_config::SecretRef {
            name: "hook-key".into(),
            value: Some(deployer_config::SecretValue::new("s3cr3t-value")),
        }),
        timeout_secs: Some(5),
    };
    assert!(!format!("{target:?}").contains("s3cr3t-value"));
    runner(Tools::default())
        .run(&target, &job())
        .await
        .expect("webhook signed");

    let items = seen.lock().expect("lock");
    assert_eq!(items.len(), 1);
    let expected = deployer_targets::webhook::hmac_sha256_hex(b"s3cr3t-value", &items[0].1);
    assert_eq!(items[0].0, format!("sha256={expected}"));
}
