//! Policy decisions, with one test per rejection case.

use deployer_config::Config;
use deployer_policy::{Action, CLOCK_SKEW_SECS, Claims, Denial, authorize};
use serde_json::json;

const GITHUB: &str = "https://token.actions.githubusercontent.com";
const GITLAB: &str = "https://gitlab.example.com";
const AUD: &str = "https://deploy.example.com";
const SUB: &str = "repo:owner/app:environment:production";
const WORKFLOW: &str = "owner/app/.github/workflows/deploy.yml@refs/heads/main";
const NOW: u64 = 1_800_000_000;

const CONFIG: &str = r#"
server:
  listen: 127.0.0.1:8080
  database: /tmp/deployer.db
  cosign_binary: /usr/local/bin/cosign
issuers:
  github:
    url: https://token.actions.githubusercontent.com
    max_token_age_secs: 300
  gitlab:
    url: https://gitlab.example.com
projects:
  app:
    artifact:
      image: ghcr.io/owner/app
      version_pattern: '^v\d+\.\d+\.\d+$'
      cosign:
        identity: https://github.com/owner/app/.github/workflows/build.yml@refs/heads/main
        issuer: https://token.actions.githubusercontent.com
    environments:
      production:
        allow:
          - issuer: github
            audience: https://deploy.example.com
            claims:
              sub: repo:owner/app:environment:production
              job_workflow_ref: owner/app/.github/workflows/deploy.yml@refs/heads/main
          - issuer: gitlab
            audience: https://deploy.example.com
            claims:
              sub: project_path:owner/app:ref_type:branch:ref:main
        target:
          type: compose
          project_dir: /srv/app
      staging:
        allow:
          - issuer: github
            audience: https://deploy.example.com
            claims:
              sub: repo:owner/app:environment:staging
        target:
          type: compose
          project_dir: /srv/app-staging
"#;

fn config() -> Config {
    Config::from_yaml(CONFIG).expect("valid test config")
}

fn claims(value: serde_json::Value) -> Claims {
    serde_json::from_value(value).expect("valid claims")
}

/// A token that the first production rule accepts at `NOW`.
fn github_token() -> serde_json::Value {
    json!({
        "iss": GITHUB,
        "aud": AUD,
        "sub": SUB,
        "job_workflow_ref": WORKFLOW,
        "repository": "owner/app",
        "iat": NOW - 10,
        "nbf": NOW - 10,
        "exp": NOW + 290,
        "jti": "abc",
    })
}

fn with(mut token: serde_json::Value, key: &str, value: serde_json::Value) -> Claims {
    token[key] = value;
    claims(token)
}

fn without(mut token: serde_json::Value, key: &str) -> Claims {
    token.as_object_mut().expect("object").remove(key);
    claims(token)
}

const DEPLOY: Action<'static> = Action::Deploy { version: "v1.2.3" };

fn deploy(claims: &Claims) -> Result<deployer_policy::Grant, Denial> {
    authorize(&config(), claims, "app", "production", DEPLOY, NOW)
}

#[test]
fn matching_token_is_allowed() {
    let grant = deploy(&claims(github_token())).expect("allowed");
    assert_eq!(grant.project.as_str(), "app");
    assert_eq!(grant.environment.as_str(), "production");
    assert_eq!(grant.issuer.as_str(), "github");
    assert_eq!(grant.rule, 0);
}

#[test]
fn audience_may_be_a_list() {
    let token = with(github_token(), "aud", json!(["other", AUD]));
    assert!(deploy(&token).is_ok());
}

#[test]
fn second_rule_for_another_issuer_matches() {
    let token = json!({
        "iss": GITLAB,
        "aud": AUD,
        "sub": "project_path:owner/app:ref_type:branch:ref:main",
        "iat": NOW,
        "exp": NOW + 60,
    });
    let grant = deploy(&claims(token)).expect("allowed");
    assert_eq!(grant.issuer.as_str(), "gitlab");
    assert_eq!(grant.rule, 1);
}

// --- Rejections: audience -------------------------------------------------

#[test]
fn wrong_audience_is_denied() {
    let token = with(github_token(), "aud", json!("https://other.example.com"));
    assert_eq!(deploy(&token), Err(Denial::NoMatchingRule));
}

#[test]
fn audience_match_is_exact() {
    for aud in [
        "https://deploy.example.com/",
        "HTTPS://deploy.example.com",
        "https://deploy.example.com.evil",
    ] {
        let token = with(github_token(), "aud", json!(aud));
        assert_eq!(deploy(&token), Err(Denial::NoMatchingRule), "{aud}");
    }
}

#[test]
fn empty_audience_list_is_denied() {
    let token = with(github_token(), "aud", json!([]));
    assert_eq!(deploy(&token), Err(Denial::NoMatchingRule));
}

// --- Rejections: repository -----------------------------------------------

#[test]
fn wrong_repo_is_denied() {
    let token = with(
        github_token(),
        "sub",
        json!("repo:attacker/app:environment:production"),
    );
    assert_eq!(deploy(&token), Err(Denial::NoMatchingRule));
}

#[test]
fn subject_match_is_exact() {
    for sub in [
        "repo:owner/app:environment:production2",
        "repo:Owner/app:environment:production",
        "repo:owner/app:environment:*",
        "",
    ] {
        let token = with(github_token(), "sub", json!(sub));
        assert_eq!(deploy(&token), Err(Denial::NoMatchingRule), "{sub}");
    }
}

#[test]
fn missing_sub_is_denied() {
    assert_eq!(
        deploy(&without(github_token(), "sub")),
        Err(Denial::NoMatchingRule)
    );
}

#[test]
fn non_string_claim_is_denied() {
    let token = with(github_token(), "sub", json!([SUB]));
    assert_eq!(deploy(&token), Err(Denial::NoMatchingRule));
}

#[test]
fn token_for_other_environment_is_denied() {
    let token = with(
        github_token(),
        "sub",
        json!("repo:owner/app:environment:staging"),
    );
    assert_eq!(deploy(&token), Err(Denial::NoMatchingRule));
    // ...but it is accepted for staging, which only checks `sub`.
    assert!(authorize(&config(), &token, "app", "staging", DEPLOY, NOW).is_ok());
}

// --- Rejections: ref / workflow -------------------------------------------

#[test]
fn wrong_ref_is_denied() {
    let token = with(
        github_token(),
        "job_workflow_ref",
        json!("owner/app/.github/workflows/deploy.yml@refs/heads/feature"),
    );
    assert_eq!(deploy(&token), Err(Denial::NoMatchingRule));
}

#[test]
fn wrong_workflow_is_denied() {
    let token = with(
        github_token(),
        "job_workflow_ref",
        json!("owner/app/.github/workflows/other.yml@refs/heads/main"),
    );
    assert_eq!(deploy(&token), Err(Denial::NoMatchingRule));
}

#[test]
fn missing_workflow_ref_is_denied() {
    assert_eq!(
        deploy(&without(github_token(), "job_workflow_ref")),
        Err(Denial::NoMatchingRule)
    );
}

// --- Rejections: issuer ----------------------------------------------------

#[test]
fn unknown_issuer_is_denied() {
    let token = with(github_token(), "iss", json!("https://evil.example.com"));
    assert_eq!(
        deploy(&token),
        Err(Denial::UnknownIssuer("https://evil.example.com".into()))
    );
}

#[test]
fn rule_of_another_issuer_does_not_apply() {
    // Same claims as the GitHub rule, but issued by GitLab: the GitHub rule must
    // not match, and the GitLab rule's `sub` differs.
    let token = with(github_token(), "iss", json!(GITLAB));
    assert_eq!(deploy(&token), Err(Denial::NoMatchingRule));
}

// --- Rejections: time --------------------------------------------------------

#[test]
fn expired_token_is_denied() {
    let token = with(github_token(), "exp", json!(NOW - CLOCK_SKEW_SECS));
    assert_eq!(deploy(&token), Err(Denial::Expired));
}

#[test]
fn token_within_clock_skew_is_allowed() {
    let token = with(github_token(), "exp", json!(NOW - CLOCK_SKEW_SECS + 1));
    assert!(deploy(&token).is_ok());
}

#[test]
fn token_too_old_is_denied() {
    let mut token = github_token();
    token["iat"] = json!(NOW - 301);
    token["nbf"] = json!(NOW - 301);
    token["exp"] = json!(NOW + 3600);
    assert_eq!(
        deploy(&claims(token)),
        Err(Denial::TooOld {
            age_secs: 301,
            max_secs: 300
        })
    );
}

#[test]
fn token_issued_in_future_is_denied() {
    let token = with(github_token(), "iat", json!(NOW + CLOCK_SKEW_SECS + 1));
    assert_eq!(deploy(&token), Err(Denial::IssuedInFuture));
}

#[test]
fn token_not_yet_valid_is_denied() {
    let token = with(github_token(), "nbf", json!(NOW + CLOCK_SKEW_SECS + 1));
    assert_eq!(deploy(&token), Err(Denial::NotYetValid));
}

#[test]
fn time_is_checked_before_rules() {
    // An expired token is reported as expired even if nothing else matches.
    let mut token = github_token();
    token["exp"] = json!(NOW - 1000);
    token["sub"] = json!("repo:attacker/x:ref:refs/heads/main");
    assert_eq!(deploy(&claims(token)), Err(Denial::Expired));
}

// --- Rejections: target ------------------------------------------------------

#[test]
fn unknown_project_is_denied() {
    let token = claims(github_token());
    assert_eq!(
        authorize(&config(), &token, "other", "production", DEPLOY, NOW),
        Err(Denial::UnknownProject("other".into()))
    );
}

#[test]
fn unknown_environment_is_denied() {
    let token = claims(github_token());
    assert_eq!(
        authorize(&config(), &token, "app", "dev", DEPLOY, NOW),
        Err(Denial::UnknownEnvironment("dev".into()))
    );
}

#[test]
fn invalid_version_is_denied() {
    let token = claims(github_token());
    for version in ["latest", "v1.2", "v1.2.3;rm -rf /", "v1.2.3\n", "../v1.2.3"] {
        assert_eq!(
            authorize(
                &config(),
                &token,
                "app",
                "production",
                Action::Deploy { version },
                NOW
            ),
            Err(Denial::InvalidVersion(version.into())),
            "{version:?}"
        );
    }
}

#[test]
fn read_needs_a_matching_rule_but_no_version() {
    let token = claims(github_token());
    assert!(authorize(&config(), &token, "app", "production", Action::Read, NOW).is_ok());

    let other = with(github_token(), "sub", json!("repo:attacker/app:ref:main"));
    assert_eq!(
        authorize(&config(), &other, "app", "production", Action::Read, NOW),
        Err(Denial::NoMatchingRule)
    );
}

#[test]
fn claims_require_registered_fields() {
    for field in ["iss", "aud", "exp", "iat"] {
        let mut token = github_token();
        token.as_object_mut().expect("object").remove(field);
        assert!(
            serde_json::from_value::<Claims>(token).is_err(),
            "missing {field}"
        );
    }
}

// --- Admin policy ---------------------------------------------------------

fn config_with_admin() -> Config {
    let yaml = format!("{CONFIG}\nadmin:\n  public_url: https://deploy.example.com\n");
    Config::from_yaml(&yaml).expect("valid config with admin")
}

#[test]
fn admin_login_rejects_when_disabled_or_unknown() {
    use deployer_config::AdminRole;
    use deployer_policy::{AdminDenial, authorize_admin_login};

    assert_eq!(
        authorize_admin_login(&config(), "ops@example.com", Some(AdminRole::Owner)),
        Err(AdminDenial::AdminDisabled)
    );
    assert_eq!(
        authorize_admin_login(&config_with_admin(), "attacker@example.com", None),
        Err(AdminDenial::UnknownAdmin("attacker@example.com".into()))
    );
    assert_eq!(
        authorize_admin_login(&config_with_admin(), "   ", Some(AdminRole::Owner)),
        Err(AdminDenial::UnknownAdmin(String::new()))
    );
    assert_eq!(
        authorize_admin_login(
            &config_with_admin(),
            "  OPS@example.com ",
            Some(AdminRole::Admin)
        ),
        Ok(("ops@example.com".into(), AdminRole::Admin))
    );
}

#[test]
fn admin_action_checks_session_expiry_roles_and_target() {
    use deployer_config::AdminRole;
    use deployer_policy::{AdminAction, AdminDenial, authorize_admin};

    let cfg = config_with_admin();
    let expires = NOW + 600;

    // Session expiry and unknown user checks.
    assert_eq!(
        authorize_admin(
            &cfg,
            "ops@example.com",
            Some(AdminRole::Owner),
            NOW,
            AdminAction::ViewDashboard,
            NOW
        ),
        Err(AdminDenial::SessionExpired)
    );
    assert_eq!(
        authorize_admin(
            &cfg,
            "ops@example.com",
            Some(AdminRole::Owner),
            NOW - 1,
            AdminAction::ManageOwnPasskeys,
            NOW
        ),
        Err(AdminDenial::SessionExpired)
    );
    assert_eq!(
        authorize_admin(
            &cfg,
            "removed@example.com",
            None,
            expires,
            AdminAction::ViewDashboard,
            NOW
        ),
        Err(AdminDenial::UnknownAdmin("removed@example.com".into()))
    );

    // Member: dashboard and own passkeys allowed; deploy actions and owner actions denied.
    let member_dash = authorize_admin(
        &cfg,
        "member@example.com",
        Some(AdminRole::Member),
        expires,
        AdminAction::ViewDashboard,
        NOW,
    )
    .expect("member dashboard");
    assert_eq!(member_dash.role, AdminRole::Member);
    assert!(
        authorize_admin(
            &cfg,
            "member@example.com",
            Some(AdminRole::Member),
            expires,
            AdminAction::ManageOwnPasskeys,
            NOW,
        )
        .is_ok()
    );
    assert_eq!(
        authorize_admin(
            &cfg,
            "member@example.com",
            Some(AdminRole::Member),
            expires,
            AdminAction::CancelQueuedDeploy {
                project: "app",
                environment: "production",
            },
            NOW,
        ),
        Err(AdminDenial::InsufficientRole {
            role: AdminRole::Member,
            required: AdminRole::Admin,
        })
    );
    assert_eq!(
        authorize_admin(
            &cfg,
            "member@example.com",
            Some(AdminRole::Member),
            expires,
            AdminAction::Rollback {
                project: "app",
                environment: "production",
            },
            NOW,
        ),
        Err(AdminDenial::InsufficientRole {
            role: AdminRole::Member,
            required: AdminRole::Admin,
        })
    );
    assert_eq!(
        authorize_admin(
            &cfg,
            "member@example.com",
            Some(AdminRole::Member),
            expires,
            AdminAction::ManageUsers,
            NOW,
        ),
        Err(AdminDenial::InsufficientRole {
            role: AdminRole::Member,
            required: AdminRole::Owner,
        })
    );
    assert_eq!(
        authorize_admin(
            &cfg,
            "member@example.com",
            Some(AdminRole::Member),
            expires,
            AdminAction::ManageSettings,
            NOW,
        ),
        Err(AdminDenial::InsufficientRole {
            role: AdminRole::Member,
            required: AdminRole::Owner,
        })
    );

    // Admin: dashboard, passkeys, cancel, rollback allowed; users and settings denied.
    let rollback = authorize_admin(
        &cfg,
        "admin@example.com",
        Some(AdminRole::Admin),
        expires,
        AdminAction::Rollback {
            project: "app",
            environment: "production",
        },
        NOW,
    )
    .expect("rollback allowed for admin");
    assert_eq!(rollback.role, AdminRole::Admin);
    assert_eq!(rollback.project.as_ref().map(|n| n.as_str()), Some("app"));
    assert_eq!(
        rollback.environment.as_ref().map(|n| n.as_str()),
        Some("production")
    );
    assert_eq!(
        authorize_admin(
            &cfg,
            "admin@example.com",
            Some(AdminRole::Admin),
            expires,
            AdminAction::ManageUsers,
            NOW,
        ),
        Err(AdminDenial::InsufficientRole {
            role: AdminRole::Admin,
            required: AdminRole::Owner,
        })
    );
    assert_eq!(
        authorize_admin(
            &cfg,
            "admin@example.com",
            Some(AdminRole::Admin),
            expires,
            AdminAction::ManageSettings,
            NOW,
        ),
        Err(AdminDenial::InsufficientRole {
            role: AdminRole::Admin,
            required: AdminRole::Owner,
        })
    );

    // Owner: everything allowed, still validates project/environment targets.
    assert!(
        authorize_admin(
            &cfg,
            "owner@example.com",
            Some(AdminRole::Owner),
            expires,
            AdminAction::ManageUsers,
            NOW,
        )
        .is_ok()
    );
    assert!(
        authorize_admin(
            &cfg,
            "owner@example.com",
            Some(AdminRole::Owner),
            expires,
            AdminAction::ManageSettings,
            NOW,
        )
        .is_ok()
    );
    assert_eq!(
        authorize_admin(
            &cfg,
            "owner@example.com",
            Some(AdminRole::Owner),
            expires,
            AdminAction::Rollback {
                project: "missing",
                environment: "production",
            },
            NOW
        ),
        Err(AdminDenial::UnknownProject("missing".into()))
    );
    assert_eq!(
        authorize_admin(
            &cfg,
            "owner@example.com",
            Some(AdminRole::Owner),
            expires,
            AdminAction::CancelQueuedDeploy {
                project: "app",
                environment: "missing",
            },
            NOW
        ),
        Err(AdminDenial::UnknownEnvironment("missing".into()))
    );
}

// --- GitHub deployment webhook policy -------------------------------------

#[test]
fn github_deployment_policy_checks_all_grant_and_rejection_cases() {
    use deployer_policy::{
        GitHubDeploymentDenial, GitHubDeploymentEvent, authorize_github_deployment,
    };

    // Disabled when github.webhook_secret_env is absent.
    let ev = GitHubDeploymentEvent {
        repo: "owner/app",
        environment: "production",
        git_ref: "v1.2.3",
        creator: "octocat",
    };
    assert_eq!(
        authorize_github_deployment(&config(), &ev),
        Err(GitHubDeploymentDenial::WebhookDisabled)
    );

    let yaml = format!(
        "{CONFIG}\ngithub:\n  app_id: 1\n  installation_id: 2\n  private_key_path: /etc/app.pem\n  webhook_secret_env: GH_SECRET\n"
    )
    .replacen(
        "  app:\n    artifact:",
        "  app:\n    github_repo: owner/app\n    artifact:",
        1,
    )
    .replacen(
        "      production:\n        allow:",
        "      production:\n        allow_github_deployments:\n          - creators: [octocat]\n            ref_pattern: '^v1\\.\\d+\\.\\d+$'\n        allow:",
        1,
    );
    let cfg = Config::from_yaml(&yaml).expect("valid config");

    // Matching event is granted (case-insensitive repo & creator).
    let grant = authorize_github_deployment(
        &cfg,
        &GitHubDeploymentEvent {
            repo: "Owner/App",
            environment: "production",
            git_ref: "v1.2.3",
            creator: "Octocat",
        },
    )
    .expect("granted");
    assert_eq!(grant.project.as_str(), "app");
    assert_eq!(grant.environment.as_str(), "production");
    assert_eq!(grant.rule, 0);

    // Staging has no allow_github_deployments rules -> default deny.
    assert_eq!(
        authorize_github_deployment(
            &cfg,
            &GitHubDeploymentEvent {
                environment: "staging",
                ..ev
            },
        ),
        Err(GitHubDeploymentDenial::NoMatchingRule)
    );

    // Unknown repo or environment -> UnknownTarget.
    assert!(matches!(
        authorize_github_deployment(
            &cfg,
            &GitHubDeploymentEvent {
                repo: "other/app",
                ..ev
            },
        ),
        Err(GitHubDeploymentDenial::UnknownTarget { .. })
    ));

    // Ref failing artifact.version_pattern -> InvalidVersion.
    assert_eq!(
        authorize_github_deployment(
            &cfg,
            &GitHubDeploymentEvent {
                git_ref: "main",
                ..ev
            },
        ),
        Err(GitHubDeploymentDenial::InvalidVersion("main".into()))
    );

    // Ref matching version_pattern but failing rule.ref_pattern -> NoMatchingRule.
    assert_eq!(
        authorize_github_deployment(
            &cfg,
            &GitHubDeploymentEvent {
                git_ref: "v2.0.0",
                ..ev
            },
        ),
        Err(GitHubDeploymentDenial::NoMatchingRule)
    );

    // Unauthorized creator -> NoMatchingRule.
    assert_eq!(
        authorize_github_deployment(
            &cfg,
            &GitHubDeploymentEvent {
                creator: "stranger",
                ..ev
            },
        ),
        Err(GitHubDeploymentDenial::NoMatchingRule)
    );
}

#[test]
fn admin_trigger_deploy_checks_role_target_and_version_pattern() {
    use deployer_config::AdminRole;
    use deployer_policy::{AdminAction, AdminDenial, authorize_admin};

    let cfg = config_with_admin();
    let expires = NOW + 600;

    // Member is denied.
    assert_eq!(
        authorize_admin(
            &cfg,
            "member@example.com",
            Some(AdminRole::Member),
            expires,
            AdminAction::TriggerDeploy {
                project: "app",
                environment: "production",
                version: "v1.2.3",
            },
            NOW,
        ),
        Err(AdminDenial::InsufficientRole {
            role: AdminRole::Member,
            required: AdminRole::Admin,
        })
    );

    // Admin is allowed for a valid version.
    let grant = authorize_admin(
        &cfg,
        "admin@example.com",
        Some(AdminRole::Admin),
        expires,
        AdminAction::TriggerDeploy {
            project: "app",
            environment: "production",
            version: "v1.2.3",
        },
        NOW,
    )
    .expect("admin can trigger deploy");
    assert_eq!(grant.role, AdminRole::Admin);
    assert_eq!(grant.project.as_ref().map(|n| n.as_str()), Some("app"));
    assert_eq!(
        grant.environment.as_ref().map(|n| n.as_str()),
        Some("production")
    );

    // Invalid version fails version_pattern.
    assert_eq!(
        authorize_admin(
            &cfg,
            "owner@example.com",
            Some(AdminRole::Owner),
            expires,
            AdminAction::TriggerDeploy {
                project: "app",
                environment: "production",
                version: "latest",
            },
            NOW,
        ),
        Err(AdminDenial::InvalidVersion("latest".into()))
    );

    // Unknown project / environment.
    assert_eq!(
        authorize_admin(
            &cfg,
            "owner@example.com",
            Some(AdminRole::Owner),
            expires,
            AdminAction::TriggerDeploy {
                project: "missing",
                environment: "production",
                version: "v1.2.3",
            },
            NOW,
        ),
        Err(AdminDenial::UnknownProject("missing".into()))
    );
    assert_eq!(
        authorize_admin(
            &cfg,
            "owner@example.com",
            Some(AdminRole::Owner),
            expires,
            AdminAction::TriggerDeploy {
                project: "app",
                environment: "missing",
                version: "v1.2.3",
            },
            NOW,
        ),
        Err(AdminDenial::UnknownEnvironment("missing".into()))
    );
}

#[test]
fn github_ref_event_policy_matches_environments_and_checks_rules() {
    use deployer_policy::{GitHubDeploymentDenial, authorize_github_ref_event};

    assert_eq!(
        authorize_github_ref_event(&config(), "owner/app", "v1.2.3", "octocat"),
        Err(GitHubDeploymentDenial::WebhookDisabled)
    );

    let yaml = format!(
        "{CONFIG}\ngithub:\n  app_id: 1\n  installation_id: 2\n  private_key_path: /etc/app.pem\n  webhook_secret_env: GH_SECRET\n"
    )
    .replacen(
        "  app:\n    artifact:",
        "  app:\n    github_repo: owner/app\n    artifact:",
        1,
    )
    .replacen(
        "      production:\n        allow:",
        "      production:\n        allow_github_deployments:\n          - creators: [octocat]\n            ref_pattern: '^v1\\.\\d+\\.\\d+$'\n        allow:",
        1,
    );
    let cfg = Config::from_yaml(&yaml).expect("valid config");

    let grants =
        authorize_github_ref_event(&cfg, "Owner/App", "v1.4.0", "Octocat").expect("granted");
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].project.as_str(), "app");
    assert_eq!(grants[0].environment.as_str(), "production");

    // Unknown repo -> UnknownTarget.
    assert!(matches!(
        authorize_github_ref_event(&cfg, "other/app", "v1.4.0", "octocat"),
        Err(GitHubDeploymentDenial::UnknownTarget { .. })
    ));

    // Invalid version -> InvalidVersion.
    assert_eq!(
        authorize_github_ref_event(&cfg, "owner/app", "not-a-tag", "octocat"),
        Err(GitHubDeploymentDenial::InvalidVersion("not-a-tag".into()))
    );

    // Wrong creator or ref_pattern -> NoMatchingRule.
    assert_eq!(
        authorize_github_ref_event(&cfg, "owner/app", "v1.4.0", "stranger"),
        Err(GitHubDeploymentDenial::NoMatchingRule)
    );
    assert_eq!(
        authorize_github_ref_event(&cfg, "owner/app", "v2.0.0", "octocat"),
        Err(GitHubDeploymentDenial::NoMatchingRule)
    );
}

#[test]
fn custom_webhook_policy_checks_project_env_and_version() {
    use deployer_policy::{CustomWebhookDenial, authorize_custom_webhook};

    let cfg = config();
    let (project, env) =
        authorize_custom_webhook(&cfg, "app", "production", "v1.2.3").expect("allowed");
    assert_eq!(project.as_str(), "app");
    assert_eq!(env.as_str(), "production");

    assert_eq!(
        authorize_custom_webhook(&cfg, "unknown", "production", "v1.2.3"),
        Err(CustomWebhookDenial::UnknownProject("unknown".into()))
    );
    assert_eq!(
        authorize_custom_webhook(&cfg, "app", "unknown", "v1.2.3"),
        Err(CustomWebhookDenial::UnknownEnvironment("unknown".into()))
    );
    assert_eq!(
        authorize_custom_webhook(&cfg, "app", "production", "latest"),
        Err(CustomWebhookDenial::InvalidVersion("latest".into()))
    );
}

#[test]
fn admin_trigger_deploy_follows_the_projects_manual_dispatch_role() {
    use deployer_config::AdminRole;
    use deployer_policy::{AdminAction, AdminDenial, authorize_admin};

    let expires = NOW + 600;
    let dispatch = |cfg: &Config, role: AdminRole| {
        authorize_admin(
            cfg,
            "someone@example.com",
            Some(role),
            expires,
            AdminAction::TriggerDeploy {
                project: "app",
                environment: "production",
                version: "v1.2.3",
            },
            NOW,
        )
        .map(|g| g.role)
    };
    let with_manual = |min: Option<AdminRole>| {
        let mut cfg = config_with_admin();
        for project in cfg.projects.values_mut() {
            project.manual_dispatch = min;
        }
        cfg
    };

    // YAML projects keep the historical minimum: admin and above.
    let yaml = config_with_admin();
    assert!(
        yaml.projects
            .values()
            .all(|p| p.manual_dispatch == Some(AdminRole::Admin))
    );

    // "Anyone": members may dispatch.
    let anyone = with_manual(Some(AdminRole::Member));
    for role in [AdminRole::Member, AdminRole::Admin, AdminRole::Owner] {
        assert_eq!(dispatch(&anyone, role), Ok(role));
    }

    // "Owners only": members and admins are denied with the project's minimum.
    let owners = with_manual(Some(AdminRole::Owner));
    for role in [AdminRole::Member, AdminRole::Admin] {
        assert_eq!(
            dispatch(&owners, role),
            Err(AdminDenial::InsufficientRole {
                role,
                required: AdminRole::Owner,
            })
        );
    }
    assert_eq!(dispatch(&owners, AdminRole::Owner), Ok(AdminRole::Owner));

    // No manual trigger: nobody may dispatch, owners included.
    let off = with_manual(None);
    for role in [AdminRole::Member, AdminRole::Admin, AdminRole::Owner] {
        assert_eq!(
            dispatch(&off, role),
            Err(AdminDenial::ManualDispatchDisabled("app".to_owned()))
        );
    }

    // Unknown targets are still reported before the dispatch setting.
    assert_eq!(
        authorize_admin(
            &off,
            "owner@example.com",
            Some(AdminRole::Owner),
            expires,
            AdminAction::TriggerDeploy {
                project: "nope",
                environment: "production",
                version: "v1.2.3",
            },
            NOW,
        ),
        Err(AdminDenial::UnknownProject("nope".to_owned()))
    );
}

// --- `sub` patterns --------------------------------------------------------

#[test]
fn sub_pattern_star_matches_within_one_segment() {
    use deployer_policy::sub_matches;
    let tag = "project_path:owner/app:ref_type:tag:ref:v*";
    assert!(sub_matches(
        tag,
        "project_path:owner/app:ref_type:tag:ref:v1.2.3"
    ));
    assert!(sub_matches(
        tag,
        "project_path:owner/app:ref_type:tag:ref:v"
    ));
    assert!(sub_matches(
        "repo:owner/app:ref:refs/tags/v*",
        "repo:owner/app:ref:refs/tags/v1/rc"
    ));
    assert!(sub_matches(
        "repo:owner/app:environment:prod-*-eu",
        "repo:owner/app:environment:prod-1-eu"
    ));
    for denied in [
        // Another tag shape, branch, project, or an extra segment.
        "project_path:owner/app:ref_type:tag:ref:1.2.3",
        "project_path:owner/app:ref_type:branch:ref:v1",
        "project_path:owner/other:ref_type:tag:ref:v1",
        "project_path:owner/app:ref_type:tag:ref:v1:extra",
        "project_path:owner/app:ref_type:tag",
    ] {
        assert!(!sub_matches(tag, denied), "{denied}");
    }
    // Exact values stay exact.
    assert!(!sub_matches(SUB, "repo:owner/app:environment:production2"));
    assert!(!sub_matches(
        "repo:owner/app:environment:prod-*-eu",
        "repo:owner/app:environment:prod-1-us"
    ));
}

#[test]
fn sub_pattern_allows_matching_tokens_only() {
    let yaml = CONFIG.replace(
        "sub: project_path:owner/app:ref_type:branch:ref:main",
        "sub: project_path:owner/app:ref_type:tag:ref:v*",
    );
    let cfg = Config::from_yaml(&yaml).expect("config with a sub pattern");
    let token = |sub: &str| {
        claims(json!({
            "iss": GITLAB, "aud": AUD, "sub": sub, "iat": NOW, "exp": NOW + 60,
        }))
    };
    let decide = |c: &Claims| authorize(&cfg, c, "app", "production", DEPLOY, NOW);
    assert!(decide(&token("project_path:owner/app:ref_type:tag:ref:v1.2.3")).is_ok());
    assert_eq!(
        decide(&token("project_path:owner/app:ref_type:branch:ref:v1")),
        Err(Denial::NoMatchingRule)
    );
    assert_eq!(
        decide(&token("project_path:owner/evil:ref_type:tag:ref:v1")),
        Err(Denial::NoMatchingRule)
    );
}

#[test]
fn sub_patterns_that_widen_trust_are_rejected_by_config() {
    for sub in [
        "*",
        "repo:*",
        "repo:owner/*:environment:production",
        "repo:owner/app:*",
        "repo:owner/app:*:production",
        "project_path:*/app:ref_type:tag:ref:v*",
    ] {
        let yaml = CONFIG.replace(
            "sub: repo:owner/app:environment:staging",
            &format!("sub: '{sub}'"),
        );
        let err = Config::from_yaml(&yaml).expect_err(sub);
        assert!(err.to_string().contains("claims.sub"), "{sub}: {err}");
    }
}
