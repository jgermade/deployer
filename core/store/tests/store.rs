use deployer_store::{Denial, NewDeploy, Status, Store, StoreError};
use serde_json::json;

fn store() -> Store {
    Store::open_in_memory().expect("store")
}

fn new_deploy<'a>(claims: &'a serde_json::Value, env: &'a str, version: &'a str) -> NewDeploy<'a> {
    NewDeploy {
        project: "app",
        environment: env,
        version,
        issuer: "https://token.actions.githubusercontent.com",
        subject: Some("repo:owner/app:environment:prod"),
        claims,
        requested_at: 100,
    }
}

#[test]
fn deploy_lifecycle() {
    let store = store();
    let claims = json!({"sub": "repo:owner/app:environment:prod"});
    let id = store
        .create_deploy(&new_deploy(&claims, "prod", "v1.0.0"))
        .expect("create");

    let record = store.get(id).expect("get").expect("exists");
    assert_eq!(record.status, Status::Queued);
    assert_eq!(record.digest, None);

    store.set_status(id, Status::Resolving).expect("status");
    store.set_digest(id, "sha256:abc").expect("digest");
    store.set_status(id, Status::Deploying).expect("status");
    store.finish(id, None, 200).expect("finish");

    let record = store.get(id).expect("get").expect("exists");
    assert_eq!(record.status, Status::Succeeded);
    assert_eq!(record.digest.as_deref(), Some("sha256:abc"));
    assert_eq!(record.finished_at, Some(200));
    assert_eq!(record.error, None);
}

#[test]
fn failed_deploy_keeps_error() {
    let store = store();
    let claims = json!({});
    let id = store
        .create_deploy(&new_deploy(&claims, "prod", "v1.0.0"))
        .expect("create");
    store
        .finish(id, Some("signature invalid"), 150)
        .expect("finish");
    let record = store.get(id).expect("get").expect("exists");
    assert_eq!(record.status, Status::Failed);
    assert_eq!(record.error.as_deref(), Some("signature invalid"));
}

#[test]
fn current_is_latest_success_per_environment() {
    let store = store();
    let claims = json!({});
    let v1 = store
        .create_deploy(&new_deploy(&claims, "prod", "v1"))
        .expect("v1");
    store.finish(v1, None, 1).expect("finish");
    let v2 = store
        .create_deploy(&new_deploy(&claims, "prod", "v2"))
        .expect("v2");
    store.finish(v2, Some("boom"), 2).expect("finish");
    let staging = store
        .create_deploy(&new_deploy(&claims, "staging", "v3"))
        .expect("v3");
    store.finish(staging, None, 3).expect("finish");

    let current = store
        .current("app", "prod")
        .expect("current")
        .expect("some");
    assert_eq!(current.version, "v1");
    assert_eq!(store.current("app", "dev").expect("current"), None);

    let history = store.history("app", "prod", 10).expect("history");
    let versions: Vec<_> = history.iter().map(|r| r.version.as_str()).collect();
    assert_eq!(versions, ["v2", "v1"]);
    assert_eq!(store.history("app", "prod", 1).expect("history").len(), 1);
}

#[test]
fn token_ids_are_single_use() {
    let store = store();
    let iss = "https://token.actions.githubusercontent.com";
    assert!(store.consume_token(iss, "jti-1", 1000, 900).expect("first"));
    assert!(
        !store
            .consume_token(iss, "jti-1", 1000, 950)
            .expect("replay")
    );
    // Same jti from another issuer is a different token.
    assert!(
        store
            .consume_token("https://other", "jti-1", 1000, 950)
            .expect("other")
    );
    // Once expired the entry is purged (the token itself is rejected anyway).
    assert!(
        store
            .consume_token(iss, "jti-1", 2000, 1001)
            .expect("after expiry")
    );
}

#[test]
fn interrupted_deploys_are_failed_on_startup() {
    let store = store();
    let claims = json!({});
    let done = store
        .create_deploy(&new_deploy(&claims, "prod", "v1"))
        .expect("v1");
    store.finish(done, None, 1).expect("finish");
    let running = store
        .create_deploy(&new_deploy(&claims, "prod", "v2"))
        .expect("v2");
    store
        .set_status(running, Status::Deploying)
        .expect("status");

    assert_eq!(store.fail_interrupted(5).expect("fail"), 1);
    let record = store.get(running).expect("get").expect("exists");
    assert_eq!(record.status, Status::Failed);
    assert_eq!(record.error.as_deref(), Some("interrupted by restart"));
    assert_eq!(
        store.get(done).expect("get").expect("exists").status,
        Status::Succeeded
    );
}

#[test]
fn unknown_deploy_is_not_found() {
    let store = store();
    assert_eq!(store.get(42).expect("get"), None);
    assert!(matches!(
        store.set_status(42, Status::Failed),
        Err(StoreError::NotFound(42))
    ));
}

#[test]
fn denials_are_recorded() {
    let store = store();
    store
        .record_denial(&Denial {
            at: 1,
            issuer: "https://token.actions.githubusercontent.com",
            subject: Some("repo:attacker/x:ref:refs/heads/main"),
            project: "app",
            environment: "prod",
            version: Some("v1"),
            reason: "no allow rule matches the token",
        })
        .expect("record");
    assert_eq!(store.denial_count().expect("count"), 1);
}

#[test]
fn reopening_a_file_database_keeps_data() {
    let path = std::env::temp_dir().join(format!("deployer-store-test-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let claims = json!({});
    let id = {
        let store = Store::open(&path).expect("open");
        store
            .create_deploy(&new_deploy(&claims, "prod", "v1"))
            .expect("create")
    };
    let store = Store::open(&path).expect("reopen");
    assert_eq!(store.get(id).expect("get").expect("exists").version, "v1");
    drop(store);
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

#[test]
fn cancel_and_claim_queued_are_mutually_exclusive() {
    let store = Store::open_in_memory().expect("open");
    let claims = json!({ "sub": "repo:o/r" });
    let id1 = store
        .create_deploy(&new_deploy(&claims, "prod", "v1"))
        .expect("create1");
    let id2 = store
        .create_deploy(&new_deploy(&claims, "prod", "v2"))
        .expect("create2");

    assert!(
        store
            .cancel_queued(id1, "canceled by admin", 200)
            .expect("cancel")
    );
    assert!(
        !store
            .claim_queued(id1, Status::Resolving)
            .expect("claim after cancel")
    );
    let rec = store.get(id1).expect("get").expect("exists");
    assert_eq!(rec.status, Status::Canceled);
    assert_eq!(rec.error.as_deref(), Some("canceled by admin"));
    assert_eq!(rec.finished_at, Some(200));

    // Canceled deploys are not overwritten by fail_interrupted.
    assert_eq!(store.fail_interrupted(300).expect("fail_interrupted"), 1); // only id2
    assert_eq!(
        store.get(id1).expect("get").expect("exists").status,
        Status::Canceled
    );
    assert_eq!(
        store.get(id2).expect("get").expect("exists").status,
        Status::Failed
    );
}

#[test]
fn admin_otp_session_and_passkey_lifecycle() {
    use deployer_store::AdminSession;

    let store = Store::open_in_memory().expect("open");
    let first = store
        .create_admin_otp("ops@example.com", "s1", "h1", 100, 700)
        .expect("otp1");
    let second = store
        .create_admin_otp("ops@example.com", "s2", "h2", 110, 710)
        .expect("otp2");
    assert_ne!(first, second);

    // Only the latest OTP is active.
    let active = store
        .latest_active_admin_otp("ops@example.com", 120)
        .expect("query")
        .expect("active");
    assert_eq!(active.id, second);
    assert_eq!(active.code_hash, "h2");
    assert_eq!(store.increment_admin_otp_attempts(second).expect("inc"), 1);
    assert!(store.consume_admin_otp(second, 130).expect("consume"));
    assert!(!store.consume_admin_otp(second, 131).expect("consume twice"));
    assert!(
        store
            .latest_active_admin_otp("ops@example.com", 132)
            .expect("query")
            .is_none()
    );

    // Sessions
    let session = AdminSession {
        token_hash: "tokhash".into(),
        email: "ops@example.com".into(),
        csrf_token: "csrf123".into(),
        created_at: 200,
        expires_at: 500,
    };
    store
        .create_admin_session(&session)
        .expect("create session");
    assert_eq!(
        store.get_admin_session("tokhash").expect("get").as_ref(),
        Some(&session)
    );
    store.delete_admin_session("tokhash").expect("delete");
    assert!(store.get_admin_session("tokhash").expect("get").is_none());

    // Passkeys
    let pk_id = store
        .insert_admin_passkey(
            "ops@example.com",
            "00000000-0000-0000-0000-000000000001",
            "cred-1",
            "Laptop",
            "{}",
            200,
        )
        .expect("insert passkey");
    assert_eq!(
        store
            .list_admin_passkeys("ops@example.com")
            .expect("list")
            .len(),
        1
    );
    assert!(
        !store
            .rename_admin_passkey(pk_id, "other@example.com", "Hijack")
            .expect("rename other")
    );
    assert!(
        store
            .rename_admin_passkey(pk_id, "ops@example.com", "MacBook")
            .expect("rename own")
    );
    let fresh = &store.list_admin_passkeys("ops@example.com").expect("list")[0];
    assert_eq!(fresh.aaguid, None);
    assert_eq!(fresh.created_device, None);
    store
        .set_admin_passkey_details(
            pk_id,
            Some("ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4"),
            Some("Chrome on macOS"),
        )
        .expect("details");
    store
        .update_admin_passkey_auth(pk_id, "{\"v\":1}", 250, Some("Safari on iOS"))
        .expect("update");
    // A sign-in without a recognisable User-Agent keeps the last known device.
    store
        .update_admin_passkey_auth(pk_id, "{\"v\":1}", 260, None)
        .expect("update again");
    let found = store
        .find_admin_passkey_by_credential_id("cred-1")
        .expect("find")
        .expect("exists");
    assert_eq!(found.name, "MacBook");
    assert_eq!(
        found.aaguid.as_deref(),
        Some("ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4")
    );
    assert_eq!(found.created_device.as_deref(), Some("Chrome on macOS"));
    assert_eq!(found.last_used_device.as_deref(), Some("Safari on iOS"));
    assert_eq!(found.last_used_at, Some(260));
    assert!(
        !store
            .delete_admin_passkey(pk_id, "other@example.com")
            .expect("del other")
    );
    assert!(
        store
            .delete_admin_passkey(pk_id, "ops@example.com")
            .expect("del own")
    );
    assert!(
        store
            .list_admin_passkeys("ops@example.com")
            .expect("list")
            .is_empty()
    );
}

#[test]
fn initial_setup_and_admin_user_lifecycle() {
    use deployer_config::AdminRole;
    use deployer_store::{AdminSession, StoreError};

    let store = Store::open_in_memory().expect("open");
    assert!(!store.has_owner().expect("has_owner"));
    assert!(store.get_admin_setting("smtp").expect("setting").is_none());

    // Complete initial setup atomically.
    store
        .complete_initial_setup("owner@example.com", r#"{"host":"127.0.0.1"}"#, 100)
        .expect("complete setup");
    assert!(store.has_owner().expect("has_owner"));
    assert_eq!(
        store
            .get_admin_user("owner@example.com")
            .expect("get owner")
            .expect("exists")
            .role,
        AdminRole::Owner
    );
    assert_eq!(
        store
            .get_admin_setting("smtp")
            .expect("get smtp")
            .as_deref(),
        Some(r#"{"host":"127.0.0.1"}"#)
    );

    // Repeating initial setup is rejected once an owner exists.
    assert!(matches!(
        store.complete_initial_setup("attacker@example.com", "{}", 101),
        Err(StoreError::SetupAlreadyCompleted)
    ));

    // Cannot demote or delete the last owner.
    assert!(matches!(
        store.set_admin_user_role("owner@example.com", AdminRole::Admin),
        Err(StoreError::LastOwner)
    ));
    assert!(matches!(
        store.upsert_admin_user(
            "owner@example.com",
            AdminRole::Member,
            Some("owner@example.com"),
            102
        ),
        Err(StoreError::LastOwner)
    ));
    assert!(matches!(
        store.delete_admin_user("owner@example.com"),
        Err(StoreError::LastOwner)
    ));

    // Add admin and member, plus a second owner.
    store
        .upsert_admin_user(
            "admin@example.com",
            AdminRole::Admin,
            Some("owner@example.com"),
            110,
        )
        .expect("add admin");
    store
        .upsert_admin_user(
            "member@example.com",
            AdminRole::Member,
            Some("owner@example.com"),
            111,
        )
        .expect("add member");
    store
        .upsert_admin_user(
            "owner2@example.com",
            AdminRole::Owner,
            Some("owner@example.com"),
            112,
        )
        .expect("add owner2");

    let users = store.list_admin_users().expect("list");
    assert_eq!(users.len(), 4);
    assert_eq!(users[0].role, AdminRole::Owner);
    assert_eq!(users[1].role, AdminRole::Owner);
    assert_eq!(users[2].role, AdminRole::Admin);
    assert_eq!(users[3].role, AdminRole::Member);

    // With two owners, one can be demoted and the remaining one is still protected.
    store
        .set_admin_user_role("owner2@example.com", AdminRole::Admin)
        .expect("demote owner2");
    assert!(matches!(
        store.delete_admin_user("owner@example.com"),
        Err(StoreError::LastOwner)
    ));

    // Deleting a user removes their active sessions and passkeys.
    store
        .create_admin_session(&AdminSession {
            token_hash: "member-sess".into(),
            email: "member@example.com".into(),
            csrf_token: "csrf".into(),
            created_at: 120,
            expires_at: 500,
        })
        .expect("create session");
    store
        .insert_admin_passkey(
            "member@example.com",
            "00000000-0000-0000-0000-000000000002",
            "cred-member",
            "Key",
            "{}",
            120,
        )
        .expect("insert passkey");
    store
        .delete_admin_user("member@example.com")
        .expect("delete member");
    assert!(
        store
            .get_admin_user("member@example.com")
            .expect("get")
            .is_none()
    );
    assert!(
        store
            .get_admin_session("member-sess")
            .expect("sess")
            .is_none()
    );
    assert!(
        store
            .list_admin_passkeys("member@example.com")
            .expect("passkeys")
            .is_empty()
    );

    // Settings can be updated.
    store
        .set_admin_setting("smtp", r#"{"host":"smtp.example.com"}"#, 200)
        .expect("update smtp");
    assert_eq!(
        store
            .get_admin_setting("smtp")
            .expect("get smtp")
            .as_deref(),
        Some(r#"{"host":"smtp.example.com"}"#)
    );
}

#[test]
fn filtered_deploys_matches_project_env_and_status() {
    use deployer_store::DeployFilter;

    let store = Store::open_in_memory().expect("open");
    let claims = json!({});
    let id1 = store
        .create_deploy(&new_deploy(&claims, "prod", "v1"))
        .expect("d1");
    store.finish(id1, None, 10).expect("finish d1");

    let id2 = store
        .create_deploy(&new_deploy(&claims, "staging", "v2"))
        .expect("d2");
    store
        .finish(id2, Some("boom"), 20)
        .expect("finish d2 failed");

    let id3 = store
        .create_deploy(&NewDeploy {
            project: "other",
            environment: "prod",
            version: "v3",
            issuer: "https://token.actions.githubusercontent.com",
            subject: None,
            claims: &claims,
            requested_at: 30,
        })
        .expect("d3");

    let prod_only = store
        .filtered_deploys(
            &DeployFilter {
                environment: Some("prod"),
                ..Default::default()
            },
            10,
        )
        .expect("prod");
    assert_eq!(
        prod_only.iter().map(|d| d.id).collect::<Vec<_>>(),
        vec![id3, id1]
    );

    let failed_only = store
        .filtered_deploys(
            &DeployFilter {
                status: Some(Status::Failed),
                ..Default::default()
            },
            10,
        )
        .expect("failed");
    assert_eq!(
        failed_only.iter().map(|d| d.id).collect::<Vec<_>>(),
        vec![id2]
    );

    let app_prod_ok = store
        .filtered_deploys(
            &DeployFilter {
                project: Some("app"),
                environment: Some("prod"),
                status: Some(Status::Succeeded),
            },
            10,
        )
        .expect("app prod ok");
    assert_eq!(
        app_prod_ok.iter().map(|d| d.id).collect::<Vec<_>>(),
        vec![id1]
    );
}

#[test]
fn audit_log_ssh_keys_targets_and_projects_lifecycle() {
    use deployer_store::{
        AuditFilter, ManagedProjectRecord, ManagedTargetRecord, NewAuditEntry, SshKeyRecord,
    };

    let store = Store::open_in_memory().expect("open");

    // Audit log preserves actor_email + actor_role snapshot and supports filtering.
    store
        .record_audit(&NewAuditEntry {
            at: 1000,
            actor_email: "alice@example.com",
            actor_role: "owner",
            action: "ssh_key.generate",
            resource_type: "ssh_key",
            resource_id: "prod-eu",
            details: &json!({ "fingerprint": "SHA256:abc" }),
        })
        .expect("record audit 1");
    store
        .record_audit(&NewAuditEntry {
            at: 1005,
            actor_email: "bob@example.com",
            actor_role: "admin",
            action: "user.upsert",
            resource_type: "user",
            resource_id: "carol@example.com",
            details: &json!({ "role": "member" }),
        })
        .expect("record audit 2");

    let all = store
        .list_audit_logs(&AuditFilter::default(), 50)
        .expect("list all");
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].actor_email, "bob@example.com");
    assert_eq!(all[0].actor_role, "admin");
    assert_eq!(all[1].actor_email, "alice@example.com");
    assert_eq!(all[1].actor_role, "owner");

    let only_alice = store
        .list_audit_logs(
            &AuditFilter {
                actor_email: Some("alice@example.com"),
                ..Default::default()
            },
            50,
        )
        .expect("filter actor");
    assert_eq!(only_alice.len(), 1);
    assert_eq!(only_alice[0].resource_id, "prod-eu");

    // SSH key + managed target + managed project lifecycle.
    let key = SshKeyRecord {
        name: "prod-eu".into(),
        public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest deployer:prod-eu".into(),
        private_key_path: "/var/lib/deployer/ssh-keys/prod-eu".into(),
        fingerprint: "SHA256:abc".into(),
        created_at: 1000,
        created_by: "alice@example.com".into(),
    };
    store.insert_ssh_key(&key).expect("insert key");
    assert_eq!(store.list_ssh_keys().expect("list keys").len(), 1);

    let target = ManagedTargetRecord {
        name: "eu-web".into(),
        kind: "ssh".into(),
        config_json: r#"{"host":"10.0.0.5","user":"deploy","port":22,"command":["deploy-web"]}"#
            .into(),
        ssh_key_name: Some("prod-eu".into()),
        updated_at: 1001,
        updated_by: "alice@example.com".into(),
    };
    store.upsert_managed_target(&target).expect("upsert target");
    assert_eq!(store.list_managed_targets().expect("list targets").len(), 1);

    let project = ManagedProjectRecord {
        name: "web-app".into(),
        config_json: r#"{"image":"ghcr.io/org/web","version_pattern":"^v\\d+\\.\\d+\\.\\d+$"}"#
            .into(),
        updated_at: 1002,
        updated_by: "alice@example.com".into(),
    };
    store
        .upsert_managed_project(&project)
        .expect("upsert project");
    assert_eq!(
        store.list_managed_projects().expect("list projects").len(),
        1
    );

    assert!(store.delete_managed_project("web-app").expect("del proj"));
    assert!(store.delete_managed_target("eu-web").expect("del target"));
    assert!(store.delete_ssh_key("prod-eu").expect("del key").is_some());
}

#[test]
fn schema_v4_database_gains_passkey_detail_columns() {
    let dir = std::env::temp_dir().join(format!(
        "deployer-store-v4-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let path = dir.join("deployer.db");

    // Build a current database, then turn it back into a v4 one with a passkey.
    drop(Store::open(&path).expect("create"));
    {
        let conn = rusqlite::Connection::open(&path).expect("raw open");
        conn.execute_batch(
            "DROP TABLE managed_secrets;
             ALTER TABLE admin_passkeys DROP COLUMN aaguid;
             ALTER TABLE admin_passkeys DROP COLUMN created_device;
             ALTER TABLE admin_passkeys DROP COLUMN last_used_device;
             INSERT INTO admin_passkeys (email, user_uuid, credential_id, name, passkey_json, created_at)
               VALUES ('ops@example.com', 'u', 'cred-old', 'Old key', '{}', 10);
             PRAGMA user_version = 4;",
        )
        .expect("downgrade");
    }

    let store = Store::open(&path).expect("migrate");
    let list = store.list_admin_passkeys("ops@example.com").expect("list");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "Old key");
    assert_eq!(list[0].aaguid, None);
    assert_eq!(list[0].last_used_device, None);
    store
        .set_admin_passkey_details(list[0].id, None, Some("Firefox on Linux"))
        .expect("details after migration");
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

/// v5 databases gain the `managed_secrets` table; secret values are only
/// reachable through `managed_secret_values`.
#[test]
fn v5_database_migrates_and_stores_secrets() {
    let dir = std::env::temp_dir().join(format!(
        "deployer-store-v5-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let path = dir.join("deployer.db");
    drop(Store::open(&path).expect("create"));
    {
        let conn = rusqlite::Connection::open(&path).expect("raw open");
        conn.execute_batch("DROP TABLE managed_secrets; PRAGMA user_version = 5;")
            .expect("downgrade");
    }

    let store = Store::open(&path).expect("migrate");
    store
        .upsert_managed_secret("artifact-token", "v1", 10, "ops@example.com")
        .expect("insert");
    store
        .upsert_managed_secret("artifact-token", "v2", 20, "ops@example.com")
        .expect("replace");
    let meta = store.list_managed_secrets().expect("list");
    assert_eq!(meta.len(), 1);
    assert_eq!(meta[0].name, "artifact-token");
    assert_eq!(meta[0].updated_at, 20);
    assert_eq!(
        store
            .managed_secret_values()
            .expect("values")
            .get("artifact-token")
            .map(String::as_str),
        Some("v2")
    );
    assert!(
        store
            .delete_managed_secret("artifact-token")
            .expect("delete")
    );
    assert!(
        !store
            .delete_managed_secret("artifact-token")
            .expect("delete again")
    );
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}
