//! Real-environment smoke tests for `docker compose` and `ssh` targets.
//!
//! Run explicitly with:
//! `cargo test -p deployer-targets --test smoke -- --ignored --nocapture`

use std::fs;
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use deployer_artifact::{OciResolver, Resolver};
use deployer_config::Target;
use deployer_targets::{Job, Runner, TargetRunner, Tools};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "deployer-smoke-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ComposeGuard {
    docker: PathBuf,
    project_dir: PathBuf,
}

impl Drop for ComposeGuard {
    fn drop(&mut self) {
        let _ = Command::new(&self.docker)
            .env("DEPLOYER_IMAGE", "ghcr.io/linuxcontainers/alpine:latest")
            .args(["compose", "--project-directory"])
            .arg(&self.project_dir)
            .args(["down", "-v", "--remove-orphans"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn write_executable(path: &Path, content: &str) {
    fs::write(path, content).expect("write script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod 755");
}

#[tokio::test]
#[ignore = "requires live Docker daemon and network access to ghcr.io"]
async fn docker_compose_real_pull_and_up_wait() {
    let tools = Tools::discover();
    let docker = tools.docker.clone().expect("docker binary in trusted dirs");

    let image = "ghcr.io/linuxcontainers/alpine";
    let digest = OciResolver::new()
        .resolve(image, "latest")
        .await
        .expect("resolve live ghcr.io digest");

    let dir = TempDir::new("compose");
    let _guard = ComposeGuard {
        docker: docker.clone(),
        project_dir: dir.path().to_path_buf(),
    };

    let job = Job {
        deploy_id: 1,
        project: "smoke".into(),
        environment: "local".into(),
        version: "latest".into(),
        image: image.into(),
        digest: digest.as_str().into(),
        trigger: deployer_targets::TriggerContext::default(),
        transforms: Vec::new(),
        ssh_identity_file: None,
        fetch: None,
    };
    let runner = Runner::new(tools);
    let target = Target::Compose {
        project_dir: dir.path().to_path_buf(),
    };

    // 1. A compose file with a mutable tag instead of `${DEPLOYER_IMAGE}` must be refused.
    fs::write(
        dir.path().join("compose.yaml"),
        "services:\n  smoke:\n    image: ghcr.io/linuxcontainers/alpine:latest\n    command: [\"sh\", \"-c\", \"sleep 60\"]\n",
    )
    .expect("write unpinned compose.yaml");
    let err = runner
        .run(&target, &job)
        .await
        .expect_err("unpinned compose file must be refused");
    assert!(
        err.contains("DEPLOYER_IMAGE"),
        "unexpected error for unpinned compose: {err}"
    );

    // 2. A compose file pinned to `${DEPLOYER_IMAGE}` pulls by digest and waits for healthcheck.
    fs::write(
        dir.path().join("compose.yaml"),
        "services:\n\
         \x20\x20smoke:\n\
         \x20\x20\x20\x20image: ${DEPLOYER_IMAGE}\n\
         \x20\x20\x20\x20command: [\"sh\", \"-c\", \"sleep 60\"]\n\
         \x20\x20\x20\x20healthcheck:\n\
         \x20\x20\x20\x20\x20\x20test: [\"CMD\", \"true\"]\n\
         \x20\x20\x20\x20\x20\x20interval: 1s\n\
         \x20\x20\x20\x20\x20\x20timeout: 2s\n\
         \x20\x20\x20\x20\x20\x20retries: 5\n\
         \x20\x20\x20\x20\x20\x20start_period: 0s\n",
    )
    .expect("write pinned compose.yaml");

    runner
        .run(&target, &job)
        .await
        .expect("compose deploy with pinned digest");

    let ps = Command::new(&docker)
        .env("DEPLOYER_IMAGE", job.reference())
        .args(["compose", "--project-directory"])
        .arg(dir.path())
        .args(["ps", "--status", "running", "--services"])
        .output()
        .expect("docker compose ps");
    assert!(
        ps.status.success(),
        "docker compose ps failed: {}",
        String::from_utf8_lossy(&ps.stderr)
    );
    let services = String::from_utf8_lossy(&ps.stdout);
    assert!(
        services.lines().any(|l| l.trim() == "smoke"),
        "expected running service `smoke`, got: {services:?}"
    );
}

#[tokio::test]
#[ignore = "requires local ssh, sshd, and ssh-keygen binaries"]
async fn ssh_real_sshd_with_command_pinning() {
    let dir = TempDir::new("ssh");
    let host_key = dir.path().join("host_ed25519");
    let client_key = dir.path().join("client_ed25519");
    let known_hosts = dir.path().join("known_hosts");
    let authorized_keys = dir.path().join("authorized_keys");
    let captured = dir.path().join("captured.txt");
    let deploy_hook = dir.path().join("deploy-hook.sh");
    let ssh_wrapper = dir.path().join("ssh-wrapper.sh");

    for key in [&host_key, &client_key] {
        let status = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(key)
            .status()
            .expect("run ssh-keygen");
        assert!(status.success(), "ssh-keygen failed for {}", key.display());
    }

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);

    let host_pub = fs::read_to_string(dir.path().join("host_ed25519.pub")).expect("host pub");
    let client_pub = fs::read_to_string(dir.path().join("client_ed25519.pub")).expect("client pub");

    fs::write(&known_hosts, format!("[127.0.0.1]:{port} {host_pub}")).expect("write known_hosts");

    write_executable(
        &deploy_hook,
        &format!(
            "#!/bin/sh\nprintf '%s' \"$SSH_ORIGINAL_COMMAND\" > {}\n",
            captured.display()
        ),
    );
    fs::write(
        &authorized_keys,
        format!(
            "command=\"{}\",restrict {client_pub}",
            deploy_hook.display()
        ),
    )
    .expect("write authorized_keys");
    fs::set_permissions(&authorized_keys, fs::Permissions::from_mode(0o600)).expect("chmod 600");

    let real_ssh = Tools::discover().ssh.expect("ssh binary in trusted dirs");
    write_executable(
        &ssh_wrapper,
        &format!(
            "#!/bin/sh\nexec {} -i {} -o UserKnownHostsFile={} -o IdentitiesOnly=yes \"$@\"\n",
            real_ssh.display(),
            client_key.display(),
            known_hosts.display(),
        ),
    );

    let sshd = Command::new("/usr/sbin/sshd")
        .args([
            "-D",
            "-e",
            "-p",
            &port.to_string(),
            "-h",
            host_key.to_str().expect("utf8 path"),
            "-o",
            &format!("AuthorizedKeysFile={}", authorized_keys.display()),
            "-o",
            "StrictModes=no",
            "-o",
            "PidFile=none",
            "-o",
            "UsePAM=no",
            "-o",
            "PasswordAuthentication=no",
            "-o",
            "KbdInteractiveAuthentication=no",
            "-o",
            "ListenAddress=127.0.0.1",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sshd");
    let _sshd_guard = ChildGuard(sshd);

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let user = String::from_utf8(Command::new("whoami").output().expect("whoami").stdout)
        .expect("utf8 user")
        .trim()
        .to_owned();

    let job = Job {
        deploy_id: 42,
        project: "my-app".into(),
        environment: "production".into(),
        version: "v1.2.3".into(),
        image: "ghcr.io/owner/my-app".into(),
        digest: format!("sha256:{}", "b".repeat(64)),
        trigger: deployer_targets::TriggerContext::default(),
        transforms: Vec::new(),
        ssh_identity_file: None,
        fetch: None,
    };
    let target = Target::Ssh {
        host: "127.0.0.1".into(),
        user,
        port: Some(port),
        command: vec!["deploy-compose".into(), "my-app".into()],
    };
    let runner = Runner::new(Tools {
        ssh: Some(ssh_wrapper),
        ..Tools::discover()
    });

    runner
        .run(&target, &job)
        .await
        .expect("ssh target deploy against live sshd");

    let got = fs::read_to_string(&captured).expect("read captured SSH_ORIGINAL_COMMAND");
    let expected = format!("deploy-compose my-app {} v1.2.3", job.reference());
    assert_eq!(got, expected);
}
