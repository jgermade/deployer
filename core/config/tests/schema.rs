//! Schema v0 tests: the example config loads, and every invalid shape is rejected.

use deployer_config::{Config, ConfigError, Target};

const EXAMPLE: &str = include_str!("../../../examples/deployer.yaml");
const LOCAL_EXAMPLE: &str = include_str!("../../../examples/local.yaml");

/// Minimal valid config; tests replace one marked fragment to break it.
const BASE: &str = r#"
server:
  listen: 127.0.0.1:8080
  database: /var/lib/deployer/deployer.db
  cosign_binary: /usr/local/bin/cosign
issuers:
  github:
    url: https://token.actions.githubusercontent.com
projects:
  app:
    artifact:
      image: ghcr.io/owner/app
      version_pattern: '^v\d+$'
      cosign:
        identity: https://github.com/owner/app/.github/workflows/build.yml@refs/heads/main
        issuer: https://token.actions.githubusercontent.com
    environments:
      prod:
        allow:
          - issuer: github
            audience: https://deploy.example.com
            claims:
              sub: repo:owner/app:environment:prod
        target:
          type: script
          command: [/usr/local/bin/deploy, app]
"#;

fn with(from: &str, to: &str) -> String {
    assert!(BASE.contains(from), "fragment not in BASE: {from}");
    BASE.replacen(from, to, 1)
}

fn invalid_paths(yaml: &str) -> Vec<String> {
    match Config::from_yaml(yaml) {
        Err(ConfigError::Invalid(errors)) => errors.into_iter().map(|e| e.path).collect(),
        Err(e) => panic!("expected validation error, got: {e}"),
        Ok(_) => panic!("expected validation error, config was accepted"),
    }
}

fn assert_parse_error(yaml: &str) {
    match Config::from_yaml(yaml) {
        Err(ConfigError::Parse(_)) => {}
        Err(e) => panic!("expected parse error, got: {e}"),
        Ok(_) => panic!("expected parse error, config was accepted"),
    }
}

#[test]
fn example_config_is_valid() {
    let config = Config::from_yaml(EXAMPLE).expect("example config is valid");
    assert_eq!(config.projects.len(), 2);
    let app = config.projects.values().next().expect("one project");
    assert!(app.artifact.version_pattern.is_match("v1.2.3"));
    assert!(!app.artifact.version_pattern.is_match("latest"));

    let local = Config::from_yaml(LOCAL_EXAMPLE).expect("local example config is valid");
    assert!(local.admin.is_some());
}

#[test]
fn base_config_is_valid() {
    let config = Config::from_yaml(BASE).expect("base config is valid");
    let issuer = config.issuers.values().next().expect("one issuer");
    assert_eq!(issuer.max_token_age_secs, 300);
    let env = config
        .projects
        .values()
        .next()
        .expect("project")
        .environments
        .values()
        .next()
        .expect("env");
    assert!(matches!(env.target, Target::Script { .. }));
}

#[test]
fn unknown_fields_are_rejected() {
    assert_parse_error(&with("        allow:", "        alow:"));
    assert_parse_error(&with("  github:\n", "  github:\n    extra: 1\n"));
    assert_parse_error(&with(
        "          type: script\n",
        "          type: script\n          shell: true\n",
    ));
    assert_parse_error(&format!("{BASE}extra: 1\n"));
}

#[test]
fn unknown_target_type_is_rejected() {
    assert_parse_error(&with("type: script", "type: ftp"));
}

#[test]
fn invalid_names_are_rejected() {
    assert_parse_error(&with("  app:\n", "  My_App:\n"));
    assert_parse_error(&with("      prod:\n", "      ../prod:\n"));
}

#[test]
fn duplicate_keys_are_rejected() {
    assert_parse_error(&with("  app:\n", "  app:\n    artifact: {}\n  app:\n"));
}

#[test]
fn unanchored_version_pattern_is_rejected() {
    assert_parse_error(&with(r"'^v\d+$'", r"'v\d+'"));
}

#[test]
fn allow_rule_requires_sub_claim() {
    // Issuer + audience alone would let any GitHub repository deploy.
    let yaml = with(
        "              sub: repo:owner/app:environment:prod",
        "              repository: owner/app",
    );
    assert_eq!(
        invalid_paths(&yaml),
        ["projects.app.environments.prod.allow[0].claims"]
    );
}

#[test]
fn reserved_claims_are_rejected() {
    let yaml = with(
        "              sub: repo:owner/app:environment:prod",
        "              sub: repo:owner/app:environment:prod\n              aud: x",
    );
    assert_eq!(
        invalid_paths(&yaml),
        ["projects.app.environments.prod.allow[0].claims.aud"]
    );
}

#[test]
fn empty_claim_value_is_rejected() {
    let yaml = with("sub: repo:owner/app:environment:prod", "sub: ' '");
    assert_eq!(
        invalid_paths(&yaml),
        ["projects.app.environments.prod.allow[0].claims.sub"]
    );
}

#[test]
fn unknown_issuer_reference_is_rejected() {
    let yaml = with("          - issuer: github", "          - issuer: gitlab");
    assert_eq!(
        invalid_paths(&yaml),
        ["projects.app.environments.prod.allow[0].issuer"]
    );
}

#[test]
fn empty_allow_list_is_rejected() {
    let yaml = with(
        "        allow:\n          - issuer: github\n            audience: https://deploy.example.com\n            claims:\n              sub: repo:owner/app:environment:prod\n",
        "        allow: []\n",
    );
    assert_eq!(
        invalid_paths(&yaml),
        ["projects.app.environments.prod.allow"]
    );
}

#[test]
fn non_https_urls_are_rejected() {
    let yaml = with(
        "    url: https://token.actions.githubusercontent.com",
        "    url: http://token.actions.githubusercontent.com",
    );
    assert_eq!(invalid_paths(&yaml), ["issuers.github.url"]);

    let yaml = with(
        "        issuer: https://token.actions.githubusercontent.com",
        "        issuer: token.actions.githubusercontent.com",
    );
    assert_eq!(
        invalid_paths(&yaml),
        ["projects.app.artifact.cosign.issuer"]
    );
}

#[test]
fn token_age_limits() {
    for bad in ["0", "3601"] {
        let yaml = with(
            "    url: https://token.actions.githubusercontent.com\n",
            &format!(
                "    url: https://token.actions.githubusercontent.com\n    max_token_age_secs: {bad}\n"
            ),
        );
        assert_eq!(invalid_paths(&yaml), ["issuers.github.max_token_age_secs"]);
    }
}

#[test]
fn image_with_tag_or_digest_is_rejected() {
    for bad in [
        "ghcr.io/owner/app:latest",
        "ghcr.io/owner/app@sha256:abc",
        "app",
        "GHCR.io/owner/app",
    ] {
        let yaml = with("image: ghcr.io/owner/app", &format!("image: '{bad}'"));
        assert_eq!(
            invalid_paths(&yaml),
            ["projects.app.artifact.image"],
            "{bad}"
        );
    }
    let yaml = with(
        "image: ghcr.io/owner/app",
        "image: registry.local:5000/team/my_app",
    );
    Config::from_yaml(&yaml).expect("registry with port is valid");
}

#[test]
fn relative_cosign_binary_is_rejected() {
    let yaml = with(
        "cosign_binary: /usr/local/bin/cosign",
        "cosign_binary: cosign",
    );
    assert_eq!(invalid_paths(&yaml), ["server.cosign_binary"]);
}

#[test]
fn script_command_must_be_absolute_and_non_empty() {
    let yaml = with(
        "command: [/usr/local/bin/deploy, app]",
        "command: [deploy, app]",
    );
    assert_eq!(
        invalid_paths(&yaml),
        ["projects.app.environments.prod.target.command[0]"]
    );

    let yaml = with("command: [/usr/local/bin/deploy, app]", "command: []");
    assert_eq!(
        invalid_paths(&yaml),
        ["projects.app.environments.prod.target.command"]
    );

    let yaml = with(
        "command: [/usr/local/bin/deploy, app]",
        "command: [/usr/local/bin/deploy, \"a\\nb\"]",
    );
    assert_eq!(
        invalid_paths(&yaml),
        ["projects.app.environments.prod.target.command[1]"]
    );
}

#[test]
fn ssh_target_rejects_option_like_host_and_bad_user() {
    let target = |host: &str, user: &str| {
        with(
            "          type: script\n          command: [/usr/local/bin/deploy, app]",
            &format!(
                "          type: ssh\n          host: '{host}'\n          user: '{user}'\n          command: [deploy, app]"
            ),
        )
    };
    Config::from_yaml(&target("prod1.example.com", "deploy")).expect("valid ssh target");
    assert_eq!(
        invalid_paths(&target("-oProxyCommand=x", "deploy")),
        ["projects.app.environments.prod.target.host"]
    );
    assert_eq!(
        invalid_paths(&target("prod1.example.com", "root@x")),
        ["projects.app.environments.prod.target.user"]
    );
}

#[test]
fn compose_target_requires_absolute_dir() {
    let yaml = with(
        "          type: script\n          command: [/usr/local/bin/deploy, app]",
        "          type: compose\n          project_dir: srv/app",
    );
    assert_eq!(
        invalid_paths(&yaml),
        ["projects.app.environments.prod.target.project_dir"]
    );
}

#[test]
fn s3_target_validation() {
    let target = |extra: &str| {
        with(
            "          type: script\n          command: [/usr/local/bin/deploy, app]",
            &format!("          type: s3\n          bucket: my-bucket\n{extra}"),
        )
    };
    Config::from_yaml(&target(
        "          prefix: site/v1/\n          region: eu-west-1\n",
    ))
    .expect("valid s3 target");
    assert_eq!(
        invalid_paths(&target("          prefix: ../other\n")),
        ["projects.app.environments.prod.target.prefix"]
    );
    assert_eq!(
        invalid_paths(&target("          region: Europe\n")),
        ["projects.app.environments.prod.target.region"]
    );
    Config::from_yaml(&target(
        "          cache_control: public, max-age=31536000, immutable\n          no_cache: ['*.html', sw.js, 'docs/**']\n          acl: public-read\n",
    ))
    .expect("valid s3 cache settings");
    assert_eq!(
        invalid_paths(&target(
            "          cache_control: \"max-age=60\\r\\nX-Evil: 1\"\n          no_cache: [/abs.html, '../up.html', 'a//b', '*.js']\n"
        )),
        [
            "projects.app.environments.prod.target.cache_control",
            "projects.app.environments.prod.target.no_cache[0]",
            "projects.app.environments.prod.target.no_cache[1]",
            "projects.app.environments.prod.target.no_cache[2]",
        ]
    );
    assert_parse_error(&target("          acl: authenticated-read\n"));
    let yaml = with(
        "          type: script\n          command: [/usr/local/bin/deploy, app]",
        "          type: s3\n          bucket: My_Bucket",
    );
    assert_eq!(
        invalid_paths(&yaml),
        ["projects.app.environments.prod.target.bucket"]
    );
}

#[test]
fn all_errors_are_reported_together() {
    let yaml = with(
        "cosign_binary: /usr/local/bin/cosign",
        "cosign_binary: cosign",
    )
    .replacen("image: ghcr.io/owner/app", "image: app", 1);
    assert_eq!(
        invalid_paths(&yaml),
        ["server.cosign_binary", "projects.app.artifact.image"]
    );
}

#[test]
fn missing_file_is_an_io_error() {
    let err =
        Config::load(std::path::Path::new("/nonexistent/deployer.yaml")).expect_err("missing file");
    assert!(matches!(err, ConfigError::Io { .. }));
}

#[test]
fn valid_admin_config_parses_and_derives_rp_id() {
    let yaml = format!(
        "{BASE}\nadmin:\n  public_url: https://deploy.example.com:8443\n  emails:\n    - ops@example.com\n  smtp:\n    host: smtp.example.com\n    from: deployer@example.com\n    username: mailer\n    password_env: DEPLOYER_SMTP_PASSWORD\n"
    );
    let config = Config::from_yaml(&yaml).expect("valid admin config");
    let admin = config.admin.expect("admin present");
    assert_eq!(admin.rp_id(), "deploy.example.com");
    assert!(admin.is_https());
    assert_eq!(admin.session_ttl_secs, 28_800);
    assert_eq!(admin.smtp.expect("smtp").port, 587);

    // Minimal admin config (setup mode: no emails or smtp in YAML).
    let minimal = format!("{BASE}\nadmin:\n  public_url: http://localhost:8787\n");
    let cfg = Config::from_yaml(&minimal).expect("minimal setup-mode admin config");
    let admin = cfg.admin.expect("admin");
    assert!(admin.emails.is_empty());
    assert!(admin.smtp.is_none());
}

#[test]
fn admin_allows_http_localhost_only() {
    for good in [
        "http://localhost:8080",
        "http://127.0.0.1:8080",
        "https://deploy.example.com",
    ] {
        let yaml = format!(
            "{BASE}\nadmin:\n  public_url: {good}\n  emails: [ops@example.com]\n  smtp:\n    host: smtp.example.com\n    from: deployer@example.com\n"
        );
        Config::from_yaml(&yaml).expect(good);
    }
    for bad in [
        "http://deploy.example.com",
        "https://deploy.example.com/admin",
        "https://deploy.example.com/",
        "ftp://deploy.example.com",
        "https://deploy.example.com:0",
    ] {
        let yaml = format!(
            "{BASE}\nadmin:\n  public_url: '{bad}'\n  emails: [ops@example.com]\n  smtp:\n    host: smtp.example.com\n    from: deployer@example.com\n"
        );
        assert_eq!(invalid_paths(&yaml), ["admin.public_url"], "{bad}");
    }
}

#[test]
fn admin_rejects_bad_emails_duplicates_ttl_and_smtp() {
    let yaml = format!(
        "{BASE}\nadmin:\n  public_url: https://deploy.example.com\n  emails:\n    - Ops@example.com\n    - ops@example.com\n    - not-an-email\n  session_ttl_secs: 10\n  smtp:\n    host: -badhost\n    port: 0\n    from: bad\n    username: mailer\n"
    );
    assert_eq!(
        invalid_paths(&yaml),
        [
            "admin.emails[1]",
            "admin.emails[2]",
            "admin.session_ttl_secs",
            "admin.smtp.host",
            "admin.smtp.port",
            "admin.smtp.from",
            "admin.smtp",
        ]
    );
}

#[test]
fn valid_github_config_parses_with_defaults() {
    let yaml = format!(
        "{BASE}\ngithub:\n  app_id: 12345\n  installation_id: 67890\n  private_key_path: /etc/deployer/app.pem\n"
    )
    .replacen(
        "  app:\n    artifact:",
        "  app:\n    github_repo: owner/app\n    artifact:",
        1,
    )
    .replacen(
        "      prod:\n        allow:",
        "      prod:\n        github_environment: production\n        allow:",
        1,
    );
    let config = Config::from_yaml(&yaml).expect("valid github config");
    let gh = config.github.expect("github present");
    assert_eq!(gh.app_id, 12345);
    assert_eq!(gh.installation_id, 67890);
    assert_eq!(gh.api_base, "https://api.github.com");
    assert_eq!(
        config.projects["app"].github_repo.as_deref(),
        Some("owner/app")
    );
    assert_eq!(
        config.projects["app"].environments["prod"]
            .github_environment
            .as_deref(),
        Some("production")
    );
}

#[test]
fn invalid_github_config_is_rejected() {
    let yaml = format!(
        "{BASE}\ngithub:\n  app_id: 0\n  installation_id: 0\n  private_key_path: relative.pem\n  api_base: https://api.github.com/\n"
    )
    .replacen(
        "  app:\n    artifact:",
        "  app:\n    github_repo: owner/..\n    artifact:",
        1,
    )
    .replacen(
        "      prod:\n        allow:",
        "      prod:\n        github_environment: ' '\n        allow:",
        1,
    );
    assert_eq!(
        invalid_paths(&yaml),
        [
            "github.app_id",
            "github.installation_id",
            "github.private_key_path",
            "github.api_base",
            "projects.app.github_repo",
            "projects.app.environments.prod.github_environment",
        ]
    );
}

#[test]
fn valid_notifications_parse_with_defaults() {
    let yaml = format!(
        "{BASE}\nnotifications:\n  - type: webhook\n    url: https://hooks.example.com/deploy\n    secret_env: DEPLOYER_WEBHOOK_SECRET\n    projects: [app]\n  - type: slack\n    url: https://hooks.slack.com/services/T000/B000/XXXX\n    events: [failed, canceled]\n"
    );
    let config = Config::from_yaml(&yaml).expect("valid notifications");
    assert_eq!(config.notifications.len(), 2);
}

#[test]
fn invalid_notifications_are_rejected() {
    let yaml = format!(
        "{BASE}\nnotifications:\n  - type: webhook\n    url: http://hooks.example.com/deploy\n    secret_env: 123BAD\n    events: [succeeded, succeeded]\n    projects: [missing]\n  - type: slack\n    url: https://hooks.slack.com/ok\n    events: []\n"
    );
    assert_eq!(
        invalid_paths(&yaml),
        [
            "notifications[0].url",
            "notifications[0].secret_env",
            "notifications[0].events[1]",
            "notifications[0].projects[0]",
            "notifications[1].events",
        ]
    );
}

#[test]
fn messaging_notifications_parse_and_validate() {
    let yaml = format!(
        "{BASE}\nnotifications:\n  - type: teams\n    url: https://example.logic.azure.com/workflows/1\n  - type: discord\n    url: https://discord.com/api/webhooks/1/x\n  - type: google_chat\n    url: https://chat.googleapis.com/v1/spaces/X/messages\n  - type: telegram\n    bot_token_env: DEPLOYER_TELEGRAM_TOKEN\n    chat_id: '-1001234567890'\n  - type: telegram\n    bot_token_env: DEPLOYER_TELEGRAM_TOKEN\n    chat_id: '@deploys_channel'\n"
    );
    let config = Config::from_yaml(&yaml).expect("valid messaging notifications");
    assert_eq!(config.notifications.len(), 5);

    let yaml = format!(
        "{BASE}\nnotifications:\n  - type: teams\n    url: http://example.com/x\n  - type: telegram\n    bot_token_env: 1BAD\n    chat_id: my chat\n    api_base: https://api.telegram.org/\n    events: []\n"
    );
    assert_eq!(
        invalid_paths(&yaml),
        [
            "notifications[0].url",
            "notifications[1].bot_token_env",
            "notifications[1].chat_id",
            "notifications[1].api_base",
            "notifications[1].events",
        ]
    );
}

#[test]
fn valid_registries_parse() {
    let yaml = format!(
        "{BASE}\nregistries:\n  ghcr.io:\n    username: my-bot\n    password_env: DEPLOYER_GHCR_TOKEN\n  registry.local:5000:\n    username_env: REG_USER\n    password_env: REG_PASS\n"
    );
    let config = Config::from_yaml(&yaml).expect("valid registries");
    assert_eq!(config.registries.len(), 2);
}

#[test]
fn invalid_registries_are_rejected() {
    let yaml = format!(
        "{BASE}\nregistries:\n  GHCR.IO:\n    username: bad:user\n    password_env: 123BAD\n  registry.local:5000:\n    username: a\n    username_env: B\n    password_env: OK_PASS\n  other.io:\n    password_env: OK_PASS\n"
    );
    assert_eq!(
        invalid_paths(&yaml),
        [
            "registries.GHCR.IO",
            "registries.GHCR.IO.username",
            "registries.GHCR.IO.password_env",
            "registries.other.io",
            "registries.registry.local:5000",
        ]
    );
}

#[test]
fn github_deployment_webhook_rules_validate() {
    let yaml = format!(
        "{BASE}\ngithub:\n  app_id: 1\n  installation_id: 2\n  private_key_path: /etc/app.pem\n  webhook_secret_env: GH_WEBHOOK_SECRET\n"
    )
    .replacen(
        "  app:\n    artifact:",
        "  app:\n    github_repo: owner/app\n    artifact:",
        1,
    )
    .replacen(
        "      prod:\n        allow:",
        "      prod:\n        allow_github_deployments:\n          - creators: [octocat, 'github-actions[bot]']\n            ref_pattern: '^v\\d+$'\n        allow:",
        1,
    );
    Config::from_yaml(&yaml).expect("valid webhook rules");

    // Missing github_repo + invalid creator + bad webhook_secret_env
    let bad = format!(
        "{BASE}\ngithub:\n  app_id: 1\n  installation_id: 2\n  private_key_path: /etc/app.pem\n  webhook_secret_env: 9BAD\n"
    )
    .replacen(
        "      prod:\n        allow:",
        "      prod:\n        allow_github_deployments:\n          - creators: ['bad user']\n        allow:",
        1,
    );
    assert_eq!(
        invalid_paths(&bad),
        [
            "github.webhook_secret_env",
            "projects.app.environments.prod.allow_github_deployments",
            "projects.app.environments.prod.allow_github_deployments[0].creators[0]",
        ]
    );
}

#[test]
fn webhook_target_validation() {
    let valid = with(
        "          type: script\n          command: [/usr/local/bin/deploy, app]",
        "          type: webhook\n          url: https://hooks.example.com/deploy\n          secret_env: DEPLOY_HOOK_SECRET\n          timeout_secs: 30",
    );
    Config::from_yaml(&valid).expect("valid webhook target");

    let bad = with(
        "          type: script\n          command: [/usr/local/bin/deploy, app]",
        "          type: webhook\n          url: http://hooks.example.com/deploy\n          secret_env: 9INVALID\n          timeout_secs: 0",
    );
    assert_eq!(
        invalid_paths(&bad),
        [
            "projects.app.environments.prod.target.url",
            "projects.app.environments.prod.target.secret_env",
            "projects.app.environments.prod.target.timeout_secs",
        ]
    );
}

#[test]
fn kubernetes_and_helm_target_validation() {
    let valid_k8s = with(
        "          type: script\n          command: [/usr/local/bin/deploy, app]",
        "          type: kubernetes\n          namespace: prod\n          workload: deployment/api\n          container: app\n          kubeconfig: /etc/deployer/kubeconfig\n          context: prod-cluster\n          timeout_secs: 180",
    );
    Config::from_yaml(&valid_k8s).expect("valid kubernetes target");

    let bad_k8s = with(
        "          type: script\n          command: [/usr/local/bin/deploy, app]",
        "          type: kubernetes\n          namespace: PROD_NS\n          workload: pod/api\n          container: -bad\n          kubeconfig: relative.yaml\n          context: --evil\n          timeout_secs: 0",
    );
    assert_eq!(
        invalid_paths(&bad_k8s),
        [
            "projects.app.environments.prod.target.namespace",
            "projects.app.environments.prod.target.workload",
            "projects.app.environments.prod.target.container",
            "projects.app.environments.prod.target.kubeconfig",
            "projects.app.environments.prod.target.context",
            "projects.app.environments.prod.target.timeout_secs",
        ]
    );

    let valid_helm = with(
        "          type: script\n          command: [/usr/local/bin/deploy, app]",
        "          type: helm\n          release: my-app\n          namespace: prod\n          chart: oci://ghcr.io/owner/charts/app\n          values_files: [/etc/deployer/values-prod.yaml]\n          set_image: image.ref\n          set_digest: image.digest\n          set_version: image.tag\n          timeout_secs: 300",
    );
    Config::from_yaml(&valid_helm).expect("valid helm target");

    let bad_helm = with(
        "          type: script\n          command: [/usr/local/bin/deploy, app]",
        "          type: helm\n          release: BAD_REL\n          namespace: prod\n          chart: ./relative-chart\n          values_files: [relative.yaml]\n          set_version: bad,key=1",
    );
    assert_eq!(
        invalid_paths(&bad_helm),
        [
            "projects.app.environments.prod.target.release",
            "projects.app.environments.prod.target.chart",
            "projects.app.environments.prod.target.values_files[0]",
            "projects.app.environments.prod.target",
            "projects.app.environments.prod.target.set_version",
        ]
    );
}
