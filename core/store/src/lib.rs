//! SQLite persistence for deployer: deploy history (which doubles as the audit
//! log and as "what runs where"), denied requests, and single-use token IDs.
//!
//! The API is synchronous; async callers should run it on a blocking thread.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use rusqlite::{Connection, OptionalExtension, Row, params};
use serde::Serialize;

const SCHEMA_VERSION: i64 = 1;

const SCHEMA: &str = "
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

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("database schema version {0} is newer than supported version {SCHEMA_VERSION}")]
    UnsupportedSchema(i64),
    #[error("invalid status {0:?} in database")]
    InvalidStatus(String),
    #[error("deploy {0} not found")]
    NotFound(i64),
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
            other => return Err(StoreError::InvalidStatus(other.to_owned())),
        })
    }

    pub fn is_final(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed)
    }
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

pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    /// Opens (creating if needed) the database at `path`.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        Self::init(Connection::open(path)?)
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
                    "BEGIN; {SCHEMA} PRAGMA user_version = {SCHEMA_VERSION}; COMMIT;"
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
             finished_at = ?1 WHERE status NOT IN ('succeeded', 'failed')",
            params![now],
        )?)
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

    /// Number of recorded denials (for tests and diagnostics).
    pub fn denial_count(&self) -> Result<i64, StoreError> {
        Ok(self
            .conn()
            .query_row("SELECT COUNT(*) FROM denials", [], |r| r.get(0))?)
    }
}
