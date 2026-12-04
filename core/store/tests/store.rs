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
