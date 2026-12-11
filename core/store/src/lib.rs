//! SQLite persistence for deployer: deploy history (which doubles as the audit
//! log and as "what runs where"), denied requests, and single-use token IDs.
//!
//! The API is synchronous; async callers should run it on a blocking thread.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use deployer_config::AdminRole;
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::Serialize;

const SCHEMA_VERSION: i64 = 6;

const SCHEMA_V1: &str = "
CREATE TABLE deploys (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    project      TEXT    NOT NULL,
    environment  TEXT    NOT NULL,
    version      TEXT    NOT NULL,
    digest       TEXT,
    status       TEXT    NOT NULL,
    error        TEXT,
    issuer       TEXT    NOT NULL,
    subject      TEXT,
    claims       TEXT    NOT NULL,
    requested_at INTEGER NOT NULL,
    finished_at  INTEGER
);
CREATE INDEX deploys_target ON deploys (project, environment, id);

CREATE TABLE denials (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    at          INTEGER NOT NULL,
    issuer      TEXT    NOT NULL,
    subject     TEXT,
    project     TEXT    NOT NULL,
    environment TEXT    NOT NULL,
    version     TEXT,
    reason      TEXT    NOT NULL
);

CREATE TABLE used_tokens (
    issuer     TEXT    NOT NULL,
    jti        TEXT    NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (issuer, jti)
);
";

const SCHEMA_V2: &str = "
CREATE TABLE admin_otps (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    email       TEXT    NOT NULL,
    code_salt   TEXT    NOT NULL,
    code_hash   TEXT    NOT NULL,
    attempts    INTEGER NOT NULL DEFAULT 0,
    created_at  INTEGER NOT NULL,
    expires_at  INTEGER NOT NULL,
    consumed_at INTEGER
);
CREATE INDEX admin_otps_email ON admin_otps (email, id);

CREATE TABLE admin_sessions (
    token_hash TEXT    PRIMARY KEY,
    email      TEXT    NOT NULL,
    csrf_token TEXT    NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX admin_sessions_email ON admin_sessions (email);
CREATE INDEX admin_sessions_expires ON admin_sessions (expires_at);

CREATE TABLE admin_passkeys (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    email         TEXT    NOT NULL,
    user_uuid     TEXT    NOT NULL,
    credential_id TEXT    NOT NULL UNIQUE,
    name          TEXT    NOT NULL,
    passkey_json  TEXT    NOT NULL,
    created_at    INTEGER NOT NULL,
    last_used_at  INTEGER
);
CREATE INDEX admin_passkeys_email ON admin_passkeys (email);
";

const SCHEMA_V3: &str = "
CREATE TABLE admin_users (
    email      TEXT    PRIMARY KEY,
    role       TEXT    NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
    created_at INTEGER NOT NULL,
    created_by TEXT
);

CREATE TABLE admin_settings (
    key        TEXT    PRIMARY KEY,
    value      TEXT    NOT NULL,
    updated_at INTEGER NOT NULL
);
";

/// Descriptive passkey details shown in the admin UI (provider AAGUID and the
/// "browser on OS" each passkey was registered and last used from).
const SCHEMA_V5: &str = "
ALTER TABLE admin_passkeys ADD COLUMN aaguid TEXT;
ALTER TABLE admin_passkeys ADD COLUMN created_device TEXT;
ALTER TABLE admin_passkeys ADD COLUMN last_used_device TEXT;
";

/// Named secrets that UI-managed deploys reference (fetch tokens, webhook
/// signing secrets). Values never leave the server through the admin API.
const SCHEMA_V6: &str = "
CREATE TABLE managed_secrets (
    name        TEXT    PRIMARY KEY,
    value       TEXT    NOT NULL,
    updated_at  INTEGER NOT NULL,
    updated_by  TEXT    NOT NULL
);
";

const SCHEMA_V4: &str = "
CREATE TABLE admin_audit_log (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    at            INTEGER NOT NULL,
    actor_email   TEXT    NOT NULL,
    actor_role    TEXT    NOT NULL CHECK (actor_role IN ('owner', 'admin', 'member', 'setup')),
    action        TEXT    NOT NULL,
    resource_type TEXT    NOT NULL,
    resource_id   TEXT    NOT NULL,
    details_json  TEXT    NOT NULL
);
CREATE INDEX admin_audit_log_at ON admin_audit_log (at DESC);
CREATE INDEX admin_audit_log_actor ON admin_audit_log (actor_email, at DESC);
CREATE INDEX admin_audit_log_resource ON admin_audit_log (resource_type, resource_id, at DESC);

CREATE TABLE ssh_keys (
    name             TEXT    PRIMARY KEY,
    public_key       TEXT    NOT NULL,
    private_key_path TEXT    NOT NULL,
    fingerprint      TEXT    NOT NULL,
    created_at       INTEGER NOT NULL,
    created_by       TEXT    NOT NULL
);

CREATE TABLE managed_targets (
    name         TEXT    PRIMARY KEY,
    kind         TEXT    NOT NULL CHECK (kind IN ('ssh', 'compose', 's3', 'kubernetes', 'helm', 'webhook', 'script')),
    config_json  TEXT    NOT NULL,
    ssh_key_name TEXT    REFERENCES ssh_keys(name) ON DELETE SET NULL,
    updated_at   INTEGER NOT NULL,
    updated_by   TEXT    NOT NULL
);

CREATE TABLE managed_projects (
    name         TEXT    PRIMARY KEY,
    config_json  TEXT    NOT NULL,
    updated_at   INTEGER NOT NULL,
    updated_by   TEXT    NOT NULL
);
";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("database schema version {0} is newer than supported version {SCHEMA_VERSION}")]
    UnsupportedSchema(i64),
    #[error("invalid status {0:?} in database")]
    InvalidStatus(String),
    #[error("invalid admin role {0:?} in database")]
    InvalidRole(String),
    #[error("deploy {0} not found")]
    NotFound(i64),
    #[error("initial setup has already been completed")]
    SetupAlreadyCompleted,
    #[error("cannot remove or demote the last owner")]
    LastOwner,
    #[error("admin user {0:?} not found")]
    UserNotFound(String),
}

/// Lifecycle of a deploy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Queued,
    Resolving,
    Verifying,
    Deploying,
    Succeeded,
    Failed,
    Canceled,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Resolving => "resolving",
            Self::Verifying => "verifying",
            Self::Deploying => "deploying",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Canceled => "canceled",
        }
    }

    fn parse(value: &str) -> Result<Self, StoreError> {
        Ok(match value {
            "queued" => Self::Queued,
            "resolving" => Self::Resolving,
            "verifying" => Self::Verifying,
            "deploying" => Self::Deploying,
            "succeeded" => Self::Succeeded,
            "failed" => Self::Failed,
            "canceled" => Self::Canceled,
            other => return Err(StoreError::InvalidStatus(other.to_owned())),
        })
    }

    pub fn parse_opt(value: &str) -> Option<Self> {
        Self::parse(value).ok()
    }

    pub fn is_final(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Canceled)
    }
}

/// Optional filters for querying recent deploys.
#[derive(Debug, Default, Clone, Copy)]
pub struct DeployFilter<'a> {
    pub project: Option<&'a str>,
    pub environment: Option<&'a str>,
    pub status: Option<Status>,
}

/// A deploy request accepted by policy.
#[derive(Debug, Clone)]
pub struct NewDeploy<'a> {
    pub project: &'a str,
    pub environment: &'a str,
    pub version: &'a str,
    pub issuer: &'a str,
    pub subject: Option<&'a str>,
    /// Full verified claims, kept for audit only (never returned by the API).
    pub claims: &'a serde_json::Value,
    pub requested_at: i64,
}

/// A request that was authenticated but denied by policy.
#[derive(Debug, Clone)]
pub struct Denial<'a> {
    pub at: i64,
    pub issuer: &'a str,
    pub subject: Option<&'a str>,
    pub project: &'a str,
    pub environment: &'a str,
    pub version: Option<&'a str>,
    pub reason: &'a str,
}

/// A deploy as stored, without the audit-only claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeployRecord {
    pub id: i64,
    pub project: String,
    pub environment: String,
    pub version: String,
    pub digest: Option<String>,
    pub status: Status,
    pub error: Option<String>,
    pub issuer: String,
    pub subject: Option<String>,
    pub requested_at: i64,
    pub finished_at: Option<i64>,
}

/// A denial as stored in the audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DenialRecord {
    pub id: i64,
    pub at: i64,
    pub issuer: String,
    pub subject: Option<String>,
    pub project: String,
    pub environment: String,
    pub version: Option<String>,
    pub reason: String,
}

/// An unconsumed one-time login code for an admin email.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminOtpRecord {
    pub id: i64,
    pub email: String,
    pub code_salt: String,
    pub code_hash: String,
    pub attempts: i64,
    pub created_at: i64,
    pub expires_at: i64,
}

/// An active admin session (indexed by SHA-256 hash of the session cookie).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminSession {
    pub token_hash: String,
    pub email: String,
    pub csrf_token: String,
    pub created_at: i64,
    pub expires_at: i64,
}

/// A registered WebAuthn passkey belonging to an admin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdminPasskeyRecord {
    pub id: i64,
    pub email: String,
    pub user_uuid: String,
    pub credential_id: String,
    pub name: String,
    #[serde(skip_serializing)]
    pub passkey_json: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    /// Authenticator AAGUID reported at registration, when not hidden.
    pub aaguid: Option<String>,
    /// "Browser on OS" the passkey was registered from.
    pub created_device: Option<String>,
    /// "Browser on OS" the passkey was last used from.
    pub last_used_device: Option<String>,
}

/// An admin panel user with a role (`owner`, `admin`, or `member`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdminUser {
    pub email: String,
    pub role: AdminRole,
    pub created_at: i64,
    pub created_by: Option<String>,
}

const RECORD_COLUMNS: &str = "id, project, environment, version, digest, status, error, \
                              issuer, subject, requested_at, finished_at";

fn record(row: &Row<'_>) -> rusqlite::Result<(DeployRecord, String)> {
    let status: String = row.get(5)?;
    Ok((
        DeployRecord {
            id: row.get(0)?,
            project: row.get(1)?,
            environment: row.get(2)?,
            version: row.get(3)?,
            digest: row.get(4)?,
            status: Status::Queued, // replaced below after validation
            error: row.get(6)?,
            issuer: row.get(7)?,
            subject: row.get(8)?,
            requested_at: row.get(9)?,
            finished_at: row.get(10)?,
        },
        status,
    ))
}

fn with_status((mut record, status): (DeployRecord, String)) -> Result<DeployRecord, StoreError> {
    record.status = Status::parse(&status)?;
    Ok(record)
}

fn denial_record(row: &Row<'_>) -> rusqlite::Result<DenialRecord> {
    Ok(DenialRecord {
        id: row.get(0)?,
        at: row.get(1)?,
        issuer: row.get(2)?,
        subject: row.get(3)?,
        project: row.get(4)?,
        environment: row.get(5)?,
        version: row.get(6)?,
        reason: row.get(7)?,
    })
}

fn passkey_record(row: &Row<'_>) -> rusqlite::Result<AdminPasskeyRecord> {
    Ok(AdminPasskeyRecord {
        id: row.get(0)?,
        email: row.get(1)?,
        user_uuid: row.get(2)?,
        credential_id: row.get(3)?,
        name: row.get(4)?,
        passkey_json: row.get(5)?,
        created_at: row.get(6)?,
        last_used_at: row.get(7)?,
        aaguid: row.get(8)?,
        created_device: row.get(9)?,
        last_used_device: row.get(10)?,
    })
}

fn admin_user_row(row: &Row<'_>) -> rusqlite::Result<(String, String, i64, Option<String>)> {
    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
}

fn with_role(
    (email, role, created_at, created_by): (String, String, i64, Option<String>),
) -> Result<AdminUser, StoreError> {
    let role = AdminRole::parse(&role).ok_or(StoreError::InvalidRole(role))?;
    Ok(AdminUser {
        email,
        role,
        created_at,
        created_by,
    })
}

pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    /// Opens (creating if needed) the database at `path`.
    /// On Unix, restricts the database file permissions to `0600` because
    /// `admin_settings` may hold SMTP credentials.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let store = Self::init(Connection::open(path)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(store)
    }

    /// An in-memory database, for tests.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self, StoreError> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        match version {
            0 => {
                conn.execute_batch(&format!(
                    "BEGIN; {SCHEMA_V1} {SCHEMA_V2} {SCHEMA_V3} {SCHEMA_V4} {SCHEMA_V5} {SCHEMA_V6} \
                     PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
                ))?;
            }
            1 => {
                conn.execute_batch(&format!(
                    "BEGIN; {SCHEMA_V2} {SCHEMA_V3} {SCHEMA_V4} {SCHEMA_V5} {SCHEMA_V6} \
                     PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
                ))?;
            }
            2 => {
                conn.execute_batch(&format!(
                    "BEGIN; {SCHEMA_V3} {SCHEMA_V4} {SCHEMA_V5} {SCHEMA_V6} \
                     PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
                ))?;
            }
            3 => {
                conn.execute_batch(&format!(
                    "BEGIN; {SCHEMA_V4} {SCHEMA_V5} {SCHEMA_V6} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
                ))?;
            }
            4 => {
                conn.execute_batch(&format!(
                    "BEGIN; {SCHEMA_V5} {SCHEMA_V6} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
                ))?;
            }
            5 => {
                conn.execute_batch(&format!(
                    "BEGIN; {SCHEMA_V6} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
                ))?;
            }
            SCHEMA_VERSION => {}
            newer => return Err(StoreError::UnsupportedSchema(newer)),
        }
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        // A panic while holding the lock cannot leave SQLite inconsistent:
        // every write is a single statement or an explicit transaction.
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Records a token ID as used. Returns `false` if it was already used
    /// (replay). Expired entries are purged first.
    pub fn consume_token(
        &self,
        issuer: &str,
        jti: &str,
        expires_at: i64,
        now: i64,
    ) -> Result<bool, StoreError> {
        let conn = self.conn();
        conn.execute(
            "DELETE FROM used_tokens WHERE expires_at < ?1",
            params![now],
        )?;
        let inserted = conn.execute(
            "INSERT OR IGNORE INTO used_tokens (issuer, jti, expires_at) VALUES (?1, ?2, ?3)",
            params![issuer, jti, expires_at],
        )?;
        Ok(inserted == 1)
    }

    pub fn create_deploy(&self, deploy: &NewDeploy<'_>) -> Result<i64, StoreError> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO deploys (project, environment, version, status, issuer, subject, \
             claims, requested_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                deploy.project,
                deploy.environment,
                deploy.version,
                Status::Queued.as_str(),
                deploy.issuer,
                deploy.subject,
                deploy.claims.to_string(),
                deploy.requested_at,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn set_status(&self, id: i64, status: Status) -> Result<(), StoreError> {
        let changed = self.conn().execute(
            "UPDATE deploys SET status = ?2 WHERE id = ?1",
            params![id, status.as_str()],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound(id));
        }
        Ok(())
    }

    pub fn set_digest(&self, id: i64, digest: &str) -> Result<(), StoreError> {
        let changed = self.conn().execute(
            "UPDATE deploys SET digest = ?2 WHERE id = ?1",
            params![id, digest],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound(id));
        }
        Ok(())
    }

    /// Marks a deploy as finished: succeeded if `error` is `None`, failed otherwise.
    pub fn finish(&self, id: i64, error: Option<&str>, now: i64) -> Result<(), StoreError> {
        let status = if error.is_some() {
            Status::Failed
        } else {
            Status::Succeeded
        };
        let changed = self.conn().execute(
            "UPDATE deploys SET status = ?2, error = ?3, finished_at = ?4 WHERE id = ?1",
            params![id, status.as_str(), error, now],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound(id));
        }
        Ok(())
    }

    /// Fails every deploy left unfinished by a previous process. Returns how many.
    pub fn fail_interrupted(&self, now: i64) -> Result<usize, StoreError> {
        Ok(self.conn().execute(
            "UPDATE deploys SET status = 'failed', error = 'interrupted by restart', \
             finished_at = ?1 WHERE status NOT IN ('succeeded', 'failed', 'canceled')",
            params![now],
        )?)
    }

    /// Atomically transitions a deploy from `queued` to `next`.
    /// Returns `false` if the deploy is no longer queued (e.g. canceled while waiting).
    pub fn claim_queued(&self, id: i64, next: Status) -> Result<bool, StoreError> {
        let changed = self.conn().execute(
            "UPDATE deploys SET status = ?2 WHERE id = ?1 AND status = 'queued'",
            params![id, next.as_str()],
        )?;
        Ok(changed == 1)
    }

    /// Cancels a deploy if it is still `queued`. Returns `true` if canceled.
    pub fn cancel_queued(&self, id: i64, reason: &str, now: i64) -> Result<bool, StoreError> {
        let changed = self.conn().execute(
            "UPDATE deploys SET status = 'canceled', error = ?2, finished_at = ?3 \
             WHERE id = ?1 AND status = 'queued'",
            params![id, reason, now],
        )?;
        Ok(changed == 1)
    }

    pub fn get(&self, id: i64) -> Result<Option<DeployRecord>, StoreError> {
        self.conn()
            .query_row(
                &format!("SELECT {RECORD_COLUMNS} FROM deploys WHERE id = ?1"),
                params![id],
                record,
            )
            .optional()?
            .map(with_status)
            .transpose()
    }

    /// Most recent deploys of a project/environment, newest first.
    pub fn history(
        &self,
        project: &str,
        environment: &str,
        limit: u32,
    ) -> Result<Vec<DeployRecord>, StoreError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {RECORD_COLUMNS} FROM deploys WHERE project = ?1 AND environment = ?2 \
             ORDER BY id DESC LIMIT ?3"
        ))?;
        let rows = stmt.query_map(params![project, environment, limit], record)?;
        rows.map(|row| with_status(row?)).collect()
    }

    /// Most recent deploys across all projects/environments, newest first.
    pub fn recent_deploys(&self, limit: u32) -> Result<Vec<DeployRecord>, StoreError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {RECORD_COLUMNS} FROM deploys ORDER BY id DESC LIMIT ?1"
        ))?;
        let rows = stmt.query_map(params![limit], record)?;
        rows.map(|row| with_status(row?)).collect()
    }

    /// Most recent deploys matching optional project, environment, and status filters.
    pub fn filtered_deploys(
        &self,
        filter: &DeployFilter<'_>,
        limit: u32,
    ) -> Result<Vec<DeployRecord>, StoreError> {
        let conn = self.conn();
        let status = filter.status.map(Status::as_str);
        let mut stmt = conn.prepare(&format!(
            "SELECT {RECORD_COLUMNS} FROM deploys \
             WHERE (?1 IS NULL OR project = ?1) \
               AND (?2 IS NULL OR environment = ?2) \
               AND (?3 IS NULL OR status = ?3) \
             ORDER BY id DESC LIMIT ?4"
        ))?;
        let rows = stmt.query_map(
            params![filter.project, filter.environment, status, limit],
            record,
        )?;
        rows.map(|row| with_status(row?)).collect()
    }

    /// The deploy currently live in a project/environment: the latest success.
    pub fn current(
        &self,
        project: &str,
        environment: &str,
    ) -> Result<Option<DeployRecord>, StoreError> {
        self.conn()
            .query_row(
                &format!(
                    "SELECT {RECORD_COLUMNS} FROM deploys WHERE project = ?1 AND environment = ?2 \
                     AND status = 'succeeded' ORDER BY id DESC LIMIT 1"
                ),
                params![project, environment],
                record,
            )
            .optional()?
            .map(with_status)
            .transpose()
    }

    pub fn record_denial(&self, denial: &Denial<'_>) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT INTO denials (at, issuer, subject, project, environment, version, reason) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                denial.at,
                denial.issuer,
                denial.subject,
                denial.project,
                denial.environment,
                denial.version,
                denial.reason,
            ],
        )?;
        Ok(())
    }

    /// Most recent policy denials, newest first.
    pub fn recent_denials(&self, limit: u32) -> Result<Vec<DenialRecord>, StoreError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, at, issuer, subject, project, environment, version, reason \
             FROM denials ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], denial_record)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    /// Number of recorded denials (for tests and diagnostics).
    pub fn denial_count(&self) -> Result<i64, StoreError> {
        Ok(self
            .conn()
            .query_row("SELECT COUNT(*) FROM denials", [], |r| r.get(0))?)
    }

    // --- Admin OTPs --------------------------------------------------------

    /// Stores a new one-time login code for `email`, invalidating any earlier
    /// unconsumed code for the same address and purging expired entries.
    pub fn create_admin_otp(
        &self,
        email: &str,
        code_salt: &str,
        code_hash: &str,
        created_at: i64,
        expires_at: i64,
    ) -> Result<i64, StoreError> {
        let conn = self.conn();
        conn.execute(
            "DELETE FROM admin_otps WHERE expires_at < ?1",
            params![created_at],
        )?;
        conn.execute(
            "UPDATE admin_otps SET consumed_at = ?2 WHERE email = ?1 AND consumed_at IS NULL",
            params![email, created_at],
        )?;
        conn.execute(
            "INSERT INTO admin_otps (email, code_salt, code_hash, created_at, expires_at) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![email, code_salt, code_hash, created_at, expires_at],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Returns the newest active (unconsumed and unexpired) OTP for `email`.
    pub fn latest_active_admin_otp(
        &self,
        email: &str,
        now: i64,
    ) -> Result<Option<AdminOtpRecord>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id, email, code_salt, code_hash, attempts, created_at, expires_at \
                 FROM admin_otps \
                 WHERE email = ?1 AND consumed_at IS NULL AND expires_at > ?2 \
                 ORDER BY id DESC LIMIT 1",
                params![email, now],
                |row| {
                    Ok(AdminOtpRecord {
                        id: row.get(0)?,
                        email: row.get(1)?,
                        code_salt: row.get(2)?,
                        code_hash: row.get(3)?,
                        attempts: row.get(4)?,
                        created_at: row.get(5)?,
                        expires_at: row.get(6)?,
                    })
                },
            )
            .optional()?)
    }

    /// Increments the failed-attempt counter on an OTP and returns the new count.
    pub fn increment_admin_otp_attempts(&self, id: i64) -> Result<i64, StoreError> {
        let conn = self.conn();
        conn.execute(
            "UPDATE admin_otps SET attempts = attempts + 1 WHERE id = ?1",
            params![id],
        )?;
        Ok(conn.query_row(
            "SELECT attempts FROM admin_otps WHERE id = ?1",
            params![id],
            |r| r.get(0),
        )?)
    }

    /// Atomically marks an OTP as consumed. Returns `true` if it had not been consumed yet.
    pub fn consume_admin_otp(&self, id: i64, now: i64) -> Result<bool, StoreError> {
        let changed = self.conn().execute(
            "UPDATE admin_otps SET consumed_at = ?2 WHERE id = ?1 AND consumed_at IS NULL",
            params![id, now],
        )?;
        Ok(changed == 1)
    }

    // --- Admin sessions ----------------------------------------------------

    /// Inserts a new admin session and purges expired sessions.
    pub fn create_admin_session(&self, session: &AdminSession) -> Result<(), StoreError> {
        let conn = self.conn();
        conn.execute(
            "DELETE FROM admin_sessions WHERE expires_at <= ?1",
            params![session.created_at],
        )?;
        conn.execute(
            "INSERT INTO admin_sessions (token_hash, email, csrf_token, created_at, expires_at) \
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                session.token_hash,
                session.email,
                session.csrf_token,
                session.created_at,
                session.expires_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_admin_session(&self, token_hash: &str) -> Result<Option<AdminSession>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT token_hash, email, csrf_token, created_at, expires_at \
                 FROM admin_sessions WHERE token_hash = ?1",
                params![token_hash],
                |row| {
                    Ok(AdminSession {
                        token_hash: row.get(0)?,
                        email: row.get(1)?,
                        csrf_token: row.get(2)?,
                        created_at: row.get(3)?,
                        expires_at: row.get(4)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn delete_admin_session(&self, token_hash: &str) -> Result<(), StoreError> {
        self.conn().execute(
            "DELETE FROM admin_sessions WHERE token_hash = ?1",
            params![token_hash],
        )?;
        Ok(())
    }

    // --- Admin passkeys ----------------------------------------------------

    pub fn list_admin_passkeys(&self, email: &str) -> Result<Vec<AdminPasskeyRecord>, StoreError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, email, user_uuid, credential_id, name, passkey_json, created_at, last_used_at, \
             aaguid, created_device, last_used_device \
             FROM admin_passkeys WHERE email = ?1 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![email], passkey_record)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(Into::into)
    }

    pub fn find_admin_passkey_by_credential_id(
        &self,
        credential_id: &str,
    ) -> Result<Option<AdminPasskeyRecord>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT id, email, user_uuid, credential_id, name, passkey_json, created_at, last_used_at, \
             aaguid, created_device, last_used_device \
                 FROM admin_passkeys WHERE credential_id = ?1",
                params![credential_id],
                passkey_record,
            )
            .optional()?)
    }

    pub fn insert_admin_passkey(
        &self,
        email: &str,
        user_uuid: &str,
        credential_id: &str,
        name: &str,
        passkey_json: &str,
        now: i64,
    ) -> Result<i64, StoreError> {
        let conn = self.conn();
        conn.execute(
            "INSERT INTO admin_passkeys (email, user_uuid, credential_id, name, passkey_json, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![email, user_uuid, credential_id, name, passkey_json, now],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Stores the descriptive details captured at registration.
    pub fn set_admin_passkey_details(
        &self,
        id: i64,
        aaguid: Option<&str>,
        created_device: Option<&str>,
    ) -> Result<(), StoreError> {
        let changed = self.conn().execute(
            "UPDATE admin_passkeys SET aaguid = ?2, created_device = ?3 WHERE id = ?1",
            params![id, aaguid, created_device],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound(id));
        }
        Ok(())
    }

    /// Records a successful sign-in: the updated credential state, when, and from
    /// which device (kept as is when `device` is `None`).
    pub fn update_admin_passkey_auth(
        &self,
        id: i64,
        passkey_json: &str,
        now: i64,
        device: Option<&str>,
    ) -> Result<(), StoreError> {
        let changed = self.conn().execute(
            "UPDATE admin_passkeys SET passkey_json = ?2, last_used_at = ?3, \
             last_used_device = COALESCE(?4, last_used_device) WHERE id = ?1",
            params![id, passkey_json, now, device],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound(id));
        }
        Ok(())
    }

    pub fn rename_admin_passkey(
        &self,
        id: i64,
        email: &str,
        name: &str,
    ) -> Result<bool, StoreError> {
        let changed = self.conn().execute(
            "UPDATE admin_passkeys SET name = ?3 WHERE id = ?1 AND email = ?2",
            params![id, email, name],
        )?;
        Ok(changed == 1)
    }

    pub fn delete_admin_passkey(&self, id: i64, email: &str) -> Result<bool, StoreError> {
        let changed = self.conn().execute(
            "DELETE FROM admin_passkeys WHERE id = ?1 AND email = ?2",
            params![id, email],
        )?;
        Ok(changed == 1)
    }

    // --- Admin users & initial setup ---------------------------------------

    /// Returns `true` if at least one `owner` exists in `admin_users`.
    pub fn has_owner(&self) -> Result<bool, StoreError> {
        let count: i64 = self.conn().query_row(
            "SELECT COUNT(*) FROM admin_users WHERE role = 'owner'",
            [],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn get_admin_user(&self, email: &str) -> Result<Option<AdminUser>, StoreError> {
        self.conn()
            .query_row(
                "SELECT email, role, created_at, created_by FROM admin_users WHERE email = ?1",
                params![email],
                admin_user_row,
            )
            .optional()?
            .map(with_role)
            .transpose()
    }

    /// Lists all admin users ordered by role (owners first) then email.
    pub fn list_admin_users(&self) -> Result<Vec<AdminUser>, StoreError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT email, role, created_at, created_by FROM admin_users \
             ORDER BY CASE role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, email ASC",
        )?;
        let rows = stmt.query_map([], admin_user_row)?;
        rows.map(|row| with_role(row?)).collect()
    }

    /// Inserts a new admin user or updates an existing user's role.
    /// Refuses to demote the last remaining `owner`.
    pub fn upsert_admin_user(
        &self,
        email: &str,
        role: AdminRole,
        created_by: Option<&str>,
        now: i64,
    ) -> Result<(), StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT role FROM admin_users WHERE email = ?1",
                params![email],
                |r| r.get(0),
            )
            .optional()?;

        if let Some(current_role) = existing {
            if current_role == "owner" && role != AdminRole::Owner {
                let owners: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM admin_users WHERE role = 'owner'",
                    [],
                    |r| r.get(0),
                )?;
                if owners <= 1 {
                    return Err(StoreError::LastOwner);
                }
            }
            tx.execute(
                "UPDATE admin_users SET role = ?2 WHERE email = ?1",
                params![email, role.as_str()],
            )?;
        } else {
            tx.execute(
                "INSERT INTO admin_users (email, role, created_at, created_by) \
                 VALUES (?1, ?2, ?3, ?4)",
                params![email, role.as_str(), now, created_by],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Changes an existing user's role. Refuses to demote the last remaining `owner`.
    pub fn set_admin_user_role(&self, email: &str, role: AdminRole) -> Result<(), StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let current_role: String = tx
            .query_row(
                "SELECT role FROM admin_users WHERE email = ?1",
                params![email],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| StoreError::UserNotFound(email.to_owned()))?;

        if current_role == "owner" && role != AdminRole::Owner {
            let owners: i64 = tx.query_row(
                "SELECT COUNT(*) FROM admin_users WHERE role = 'owner'",
                [],
                |r| r.get(0),
            )?;
            if owners <= 1 {
                return Err(StoreError::LastOwner);
            }
        }
        tx.execute(
            "UPDATE admin_users SET role = ?2 WHERE email = ?1",
            params![email, role.as_str()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Deletes an admin user along with their active sessions, OTPs, and passkeys.
    /// Refuses to delete the last remaining `owner`.
    pub fn delete_admin_user(&self, email: &str) -> Result<(), StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let current_role: String = tx
            .query_row(
                "SELECT role FROM admin_users WHERE email = ?1",
                params![email],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| StoreError::UserNotFound(email.to_owned()))?;

        if current_role == "owner" {
            let owners: i64 = tx.query_row(
                "SELECT COUNT(*) FROM admin_users WHERE role = 'owner'",
                [],
                |r| r.get(0),
            )?;
            if owners <= 1 {
                return Err(StoreError::LastOwner);
            }
        }
        tx.execute(
            "DELETE FROM admin_sessions WHERE email = ?1",
            params![email],
        )?;
        tx.execute(
            "DELETE FROM admin_passkeys WHERE email = ?1",
            params![email],
        )?;
        tx.execute("DELETE FROM admin_otps WHERE email = ?1", params![email])?;
        tx.execute("DELETE FROM admin_users WHERE email = ?1", params![email])?;
        tx.commit()?;
        Ok(())
    }

    /// Atomically completes first-boot setup by creating the initial `owner` and
    /// saving the verified SMTP configuration. Fails if an `owner` already exists.
    pub fn complete_initial_setup(
        &self,
        owner_email: &str,
        smtp_json: &str,
        now: i64,
    ) -> Result<(), StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let owners: i64 = tx.query_row(
            "SELECT COUNT(*) FROM admin_users WHERE role = 'owner'",
            [],
            |r| r.get(0),
        )?;
        if owners > 0 {
            return Err(StoreError::SetupAlreadyCompleted);
        }
        tx.execute(
            "INSERT OR REPLACE INTO admin_users (email, role, created_at, created_by) \
             VALUES (?1, 'owner', ?2, NULL)",
            params![owner_email, now],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO admin_settings (key, value, updated_at) \
             VALUES ('smtp', ?1, ?2)",
            params![smtp_json, now],
        )?;
        tx.commit()?;
        Ok(())
    }

    // --- Admin settings ----------------------------------------------------

    pub fn get_admin_setting(&self, key: &str) -> Result<Option<String>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT value FROM admin_settings WHERE key = ?1",
                params![key],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn set_admin_setting(&self, key: &str, value: &str, now: i64) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT OR REPLACE INTO admin_settings (key, value, updated_at) VALUES (?1, ?2, ?3)",
            params![key, value, now],
        )?;
        Ok(())
    }

    // --- Metrics -----------------------------------------------------------

    /// Aggregate deploy counts by status, denial count, and admin user counts by role.
    pub fn metrics_snapshot(&self) -> Result<MetricsSnapshot, StoreError> {
        let conn = self.conn();
        let mut deploys_by_status = Vec::new();
        {
            let mut stmt = conn
                .prepare("SELECT status, COUNT(*) FROM deploys GROUP BY status ORDER BY status")?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
            for row in rows {
                let (status_str, count) = row?;
                deploys_by_status.push((Status::parse(&status_str)?, count));
            }
        }
        let denials_total: i64 =
            conn.query_row("SELECT COUNT(*) FROM denials", [], |r| r.get(0))?;
        let mut users_by_role = Vec::new();
        {
            let mut stmt =
                conn.prepare("SELECT role, COUNT(*) FROM admin_users GROUP BY role ORDER BY role")?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
            for row in rows {
                let (role_str, count) = row?;
                let role = AdminRole::parse(&role_str).ok_or(StoreError::InvalidRole(role_str))?;
                users_by_role.push((role, count));
            }
        }
        Ok(MetricsSnapshot {
            deploys_by_status,
            denials_total,
            users_by_role,
        })
    }

    // --- Config & admin audit log (append-only) ----------------------------

    /// Appends an immutable configuration/admin audit entry capturing the actor
    /// email and the exact role they held at the time of the change.
    pub fn record_audit(&self, entry: &NewAuditEntry<'_>) -> Result<i64, StoreError> {
        let details = entry.details.to_string();
        let conn = self.conn();
        conn.execute(
            "INSERT INTO admin_audit_log
                (at, actor_email, actor_role, action, resource_type, resource_id, details_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                entry.at,
                entry.actor_email,
                entry.actor_role,
                entry.action,
                entry.resource_type,
                entry.resource_id,
                details,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Lists recent audit entries in reverse chronological order, optionally
    /// filtered by actor email, action prefix/exact, or resource type.
    pub fn list_audit_logs(
        &self,
        filter: &AuditFilter<'_>,
        limit: u32,
    ) -> Result<Vec<AuditEntry>, StoreError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT id, at, actor_email, actor_role, action, resource_type, resource_id, details_json
             FROM admin_audit_log
             WHERE (?1 IS NULL OR actor_email = ?1)
               AND (?2 IS NULL OR action = ?2)
               AND (?3 IS NULL OR resource_type = ?3)
             ORDER BY id DESC
             LIMIT ?4",
        )?;
        let rows = stmt.query_map(
            params![
                filter.actor_email,
                filter.action,
                filter.resource_type,
                i64::from(limit),
            ],
            |r| {
                let details_raw: String = r.get(7)?;
                let details = serde_json::from_str(&details_raw)
                    .unwrap_or(serde_json::Value::String(details_raw));
                Ok(AuditEntry {
                    id: r.get(0)?,
                    at: r.get(1)?,
                    actor_email: r.get(2)?,
                    actor_role: r.get(3)?,
                    action: r.get(4)?,
                    resource_type: r.get(5)?,
                    resource_id: r.get(6)?,
                    details,
                })
            },
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    // --- SSH keypairs ------------------------------------------------------

    pub fn insert_ssh_key(&self, key: &SshKeyRecord) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT INTO ssh_keys (name, public_key, private_key_path, fingerprint, created_at, created_by)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                key.name,
                key.public_key,
                key.private_key_path,
                key.fingerprint,
                key.created_at,
                key.created_by,
            ],
        )?;
        Ok(())
    }

    pub fn list_ssh_keys(&self) -> Result<Vec<SshKeyRecord>, StoreError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT name, public_key, private_key_path, fingerprint, created_at, created_by
             FROM ssh_keys
             ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(SshKeyRecord {
                name: r.get(0)?,
                public_key: r.get(1)?,
                private_key_path: r.get(2)?,
                fingerprint: r.get(3)?,
                created_at: r.get(4)?,
                created_by: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_ssh_key(&self, name: &str) -> Result<Option<SshKeyRecord>, StoreError> {
        Ok(self
            .conn()
            .query_row(
                "SELECT name, public_key, private_key_path, fingerprint, created_at, created_by
                 FROM ssh_keys WHERE name = ?1",
                params![name],
                |r| {
                    Ok(SshKeyRecord {
                        name: r.get(0)?,
                        public_key: r.get(1)?,
                        private_key_path: r.get(2)?,
                        fingerprint: r.get(3)?,
                        created_at: r.get(4)?,
                        created_by: r.get(5)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn delete_ssh_key(&self, name: &str) -> Result<Option<SshKeyRecord>, StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let existing: Option<SshKeyRecord> = tx
            .query_row(
                "SELECT name, public_key, private_key_path, fingerprint, created_at, created_by
                 FROM ssh_keys WHERE name = ?1",
                params![name],
                |r| {
                    Ok(SshKeyRecord {
                        name: r.get(0)?,
                        public_key: r.get(1)?,
                        private_key_path: r.get(2)?,
                        fingerprint: r.get(3)?,
                        created_at: r.get(4)?,
                        created_by: r.get(5)?,
                    })
                },
            )
            .optional()?;
        if existing.is_some() {
            tx.execute("DELETE FROM ssh_keys WHERE name = ?1", params![name])?;
        }
        tx.commit()?;
        Ok(existing)
    }

    // --- Managed deploy targets --------------------------------------------

    pub fn upsert_managed_target(&self, target: &ManagedTargetRecord) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT OR REPLACE INTO managed_targets
                (name, kind, config_json, ssh_key_name, updated_at, updated_by)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                target.name,
                target.kind,
                target.config_json,
                target.ssh_key_name,
                target.updated_at,
                target.updated_by,
            ],
        )?;
        Ok(())
    }

    pub fn list_managed_targets(&self) -> Result<Vec<ManagedTargetRecord>, StoreError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT name, kind, config_json, ssh_key_name, updated_at, updated_by
             FROM managed_targets
             ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ManagedTargetRecord {
                name: r.get(0)?,
                kind: r.get(1)?,
                config_json: r.get(2)?,
                ssh_key_name: r.get(3)?,
                updated_at: r.get(4)?,
                updated_by: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn delete_managed_target(&self, name: &str) -> Result<bool, StoreError> {
        let n = self
            .conn()
            .execute("DELETE FROM managed_targets WHERE name = ?1", params![name])?;
        Ok(n > 0)
    }

    // --- Managed secrets ---------------------------------------------------

    pub fn upsert_managed_secret(
        &self,
        name: &str,
        value: &str,
        updated_at: i64,
        updated_by: &str,
    ) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT OR REPLACE INTO managed_secrets (name, value, updated_at, updated_by)
             VALUES (?1, ?2, ?3, ?4)",
            params![name, value, updated_at, updated_by],
        )?;
        Ok(())
    }

    /// Secret names and metadata, without their values.
    pub fn list_managed_secrets(&self) -> Result<Vec<ManagedSecretMeta>, StoreError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT name, updated_at, updated_by FROM managed_secrets ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ManagedSecretMeta {
                name: r.get(0)?,
                updated_at: r.get(1)?,
                updated_by: r.get(2)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Every secret value by name, for resolving references at deploy time.
    pub fn managed_secret_values(
        &self,
    ) -> Result<std::collections::HashMap<String, String>, StoreError> {
        let conn = self.conn();
        let mut stmt = conn.prepare("SELECT name, value FROM managed_secrets")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let mut out = std::collections::HashMap::new();
        for row in rows {
            let (name, value) = row?;
            out.insert(name, value);
        }
        Ok(out)
    }

    pub fn delete_managed_secret(&self, name: &str) -> Result<bool, StoreError> {
        let n = self
            .conn()
            .execute("DELETE FROM managed_secrets WHERE name = ?1", params![name])?;
        Ok(n > 0)
    }

    // --- Managed projects & triggers ---------------------------------------

    pub fn upsert_managed_project(&self, project: &ManagedProjectRecord) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT OR REPLACE INTO managed_projects (name, config_json, updated_at, updated_by)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                project.name,
                project.config_json,
                project.updated_at,
                project.updated_by,
            ],
        )?;
        Ok(())
    }

    pub fn list_managed_projects(&self) -> Result<Vec<ManagedProjectRecord>, StoreError> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT name, config_json, updated_at, updated_by
             FROM managed_projects
             ORDER BY name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ManagedProjectRecord {
                name: r.get(0)?,
                config_json: r.get(1)?,
                updated_at: r.get(2)?,
                updated_by: r.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn delete_managed_project(&self, name: &str) -> Result<bool, StoreError> {
        let n = self.conn().execute(
            "DELETE FROM managed_projects WHERE name = ?1",
            params![name],
        )?;
        Ok(n > 0)
    }
}

/// Aggregate counters exposed via `/metrics`. Contains no PII, claims, or project names.
#[derive(Debug, Clone, Default)]
pub struct MetricsSnapshot {
    pub deploys_by_status: Vec<(Status, i64)>,
    pub denials_total: i64,
    pub users_by_role: Vec<(AdminRole, i64)>,
}

/// Input for recording an append-only configuration/admin audit entry.
#[derive(Debug, Clone)]
pub struct NewAuditEntry<'a> {
    pub at: i64,
    pub actor_email: &'a str,
    pub actor_role: &'a str,
    pub action: &'a str,
    pub resource_type: &'a str,
    pub resource_id: &'a str,
    pub details: &'a serde_json::Value,
}

/// One recorded configuration/admin audit log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditEntry {
    pub id: i64,
    pub at: i64,
    pub actor_email: String,
    pub actor_role: String,
    pub action: String,
    pub resource_type: String,
    pub resource_id: String,
    pub details: serde_json::Value,
}

/// Optional filters for listing audit log entries.
#[derive(Debug, Default, Clone)]
pub struct AuditFilter<'a> {
    pub actor_email: Option<&'a str>,
    pub action: Option<&'a str>,
    pub resource_type: Option<&'a str>,
}

/// Dedicated SSH keypair generated and managed by deployer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SshKeyRecord {
    pub name: String,
    pub public_key: String,
    pub private_key_path: String,
    pub fingerprint: String,
    pub created_at: i64,
    pub created_by: String,
}

/// UI-managed deploy target destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ManagedTargetRecord {
    pub name: String,
    pub kind: String,
    pub config_json: String,
    pub ssh_key_name: Option<String>,
    pub updated_at: i64,
    pub updated_by: String,
}

/// A managed secret's name and metadata; the value is never part of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ManagedSecretMeta {
    pub name: String,
    pub updated_at: i64,
    pub updated_by: String,
}

/// UI-managed project with environments and triggers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ManagedProjectRecord {
    pub name: String,
    pub config_json: String,
    pub updated_at: i64,
    pub updated_by: String,
}
