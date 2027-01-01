//! Backup and restore: the whole panel database as one `SQLite` file.
//!
//! * `GET /summary` — what a backup would hold right now, for the download tab.
//! * `GET /` — the file itself: a `VACUUM INTO` snapshot, consistent under WAL
//!   without stopping the panel, stamped with a one-row `rxui_backup` table that
//!   says when and by which panel version it was made.
//! * `POST /inspect` — read an uploaded file without touching anything: what it
//!   holds and when it was made, next to what the panel holds now.
//! * `POST /restore` — replace every table's rows with the file's in a single
//!   transaction, then rebuild xray from the result.
//!
//! An upload is first migrated to this build's schema in a scratch copy, so a
//! backup from an older panel restores as is, and one from a newer panel (a
//! migration this build has never heard of) is refused before anything changes.
//! Scratch files live next to the live database and are removed on every path.

use crate::{
    AppState,
    auth::AuthUser,
    db::{DbPool, MIGRATOR},
    error::{AppError, AppResult},
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::header,
    response::IntoResponse,
    routing::{get, post},
};
use serde::Serialize;
use sqlx::{
    AssertSqlSafe, Connection,
    migrate::MigrateError,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};
use std::path::{Path, PathBuf};

/// Upload ceiling. A backup is the panel database, which is small — even with
/// years of traffic history it stays in the low megabytes — so this only has to
/// keep a wrong file from filling the disk.
const MAX_UPLOAD: usize = 256 * 1024 * 1024;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(download))
        .route("/summary", get(summary))
        .route("/inspect", post(inspect))
        .route("/restore", post(restore))
        .layer(DefaultBodyLimit::max(MAX_UPLOAD))
}

/// What a database holds, in the units the operator thinks in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ts_rs::TS)]
#[ts(export, export_to = "../../frontend/src/api/types/backup.ts")]
pub struct BackupCounts {
    pub inbounds: u32,
    /// Distinct client emails — one client on three inbounds is one client, as
    /// on the Clients page.
    pub clients: u32,
    pub outbounds: u32,
    /// Custom routing rules.
    pub rules: u32,
}

/// The download tab: the live panel's counts and roughly how big the file is.
#[derive(Debug, Serialize, ts_rs::TS)]
#[ts(export, export_to = "../../frontend/src/api/types/backup.ts")]
pub struct BackupSummary {
    pub counts: BackupCounts,
    /// Used pages only — what `VACUUM INTO` writes, give or take the stamp.
    #[ts(type = "number")]
    pub size_bytes: u64,
}

/// An uploaded file, read but not applied.
#[derive(Debug, Serialize, ts_rs::TS)]
#[ts(export, export_to = "../../frontend/src/api/types/backup.ts")]
pub struct BackupInspect {
    /// What the file holds.
    pub backup: BackupCounts,
    /// What the panel holds now — what the restore would replace.
    pub current: BackupCounts,
    /// RFC 3339. Absent on a plain copy of `panel.db` rather than a download.
    pub created_at: Option<String>,
    pub panel_version: Option<String>,
}

/// What the restore left for the operator to do.
#[derive(Debug, Serialize, ts_rs::TS)]
#[ts(export, export_to = "../../frontend/src/api/types/backup.ts")]
pub struct RestoreResult {
    /// The backup moves the panel's own listener (port, URL prefix, HTTPS,
    /// subscription port): those bind at startup, so they apply on a restart.
    pub panel_restart: bool,
    /// The data is restored, but xray could not be rebuilt from it — the text
    /// is what failed. The operator can retry from the dashboard.
    pub xray_error: Option<String>,
}

async fn summary(_user: AuthUser, State(state): State<AppState>) -> AppResult<Json<BackupSummary>> {
    let counts = count(&state.db).await?;
    let size: i64 = sqlx::query_scalar(
        "SELECT (p.page_count - f.freelist_count) * s.page_size \
         FROM pragma_page_count() p, pragma_freelist_count() f, pragma_page_size() s",
    )
    .fetch_one(&state.db)
    .await?;
    Ok(Json(BackupSummary {
        counts,
        size_bytes: u64::try_from(size).unwrap_or(0),
    }))
}

async fn download(_user: AuthUser, State(state): State<AppState>) -> AppResult<impl IntoResponse> {
    let path = scratch_path(&state.db).await?;
    let bytes = snapshot(&state.db, &path).await;
    remove_scratch(&path).await;
    let name = format!("rx-ui-{}.db", chrono::Local::now().format("%Y-%m-%d-%H%M"));
    Ok((
        [
            (header::CONTENT_TYPE, "application/vnd.sqlite3".to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
        ],
        bytes?,
    ))
}

async fn inspect(
    _user: AuthUser,
    State(state): State<AppState>,
    body: Bytes,
) -> AppResult<Json<BackupInspect>> {
    let upload = Upload::open(&state.db, &body).await?;
    let read = async {
        let (created_at, panel_version) = read_stamp(&upload.pool).await;
        Ok::<_, AppError>(BackupInspect {
            backup: count(&upload.pool).await?,
            current: count(&state.db).await?,
            created_at,
            panel_version,
        })
    }
    .await;
    upload.discard().await;
    read.map(Json)
}

async fn restore(
    _user: AuthUser,
    State(state): State<AppState>,
    body: Bytes,
) -> AppResult<Json<RestoreResult>> {
    let upload = Upload::open(&state.db, &body).await?;
    // The scratch pool has done its job (validated + migrated); the live
    // connection reads the file through ATTACH from here on.
    upload.pool.close().await;
    let path = upload.path.clone();
    // Detached: rebuilding xray cuts every tunnel, including the one the
    // operator may be reaching the panel through — a dropped request must not
    // leave the rows replaced and the core serving nobody. See `uncancellable`.
    let applied = crate::uncancellable(apply(state, path)).await;
    remove_scratch(&upload.path).await;
    applied
        .map_err(|e| AppError::Internal(anyhow::anyhow!("restore task did not finish: {e}")))?
        .map(Json)
}

/// Replace the live rows, then bring xray in line with them.
async fn apply(state: AppState, file: PathBuf) -> AppResult<RestoreResult> {
    // Same lock as start/stop/restart/install: nothing else may rebuild xray
    // while its inbounds are being swapped underneath it.
    let _apply = state.xray_apply.lock().await;
    let listener_before = listener_fingerprint(&state.db).await?;
    copy_rows(&state.db, &file).await?;
    let panel_restart = listener_fingerprint(&state.db).await? != listener_before;
    tracing::warn!("panel database restored from a backup");
    // Before the core restarts below, so it comes up on the restored roots.
    if let Err(e) = crate::trust_store::apply(&state.db).await {
        tracing::warn!("trust store not applied after the restore: {e:#}");
    }
    // The inbounds built below read their certificates from these files.
    crate::acme::write_all_files(&state.db).await;
    let xray_error = rebuild_xray(&state).await.err();
    Ok(RestoreResult {
        panel_restart,
        xray_error,
    })
}

/// The core's config, process and runtime inbounds/outbounds all derive from
/// the database: regenerate and restart, as the dashboard's restart does. A
/// stopped core stays stopped — only its config is rewritten.
async fn rebuild_xray(state: &AppState) -> Result<(), String> {
    let has_ipv4 = crate::xray::reload::write_bootstrap_config(state)
        .await
        .map_err(|e| format!("{e:#}"))?;
    if !state.xray.status().await.running {
        return Ok(());
    }
    state.xray.restart().await.map_err(|e| format!("{e:#}"))?;
    crate::xray::reload::note_live_ipv4(state, has_ipv4);
    crate::xray::reload::note_routing_in_sync(state).await;
    crate::resync_xray_state(state).await;
    Ok(())
}

/// Everything the panel binds at startup. Different after the restore means the
/// listener the operator is talking to no longer matches the stored one.
async fn listener_fingerprint(db: &DbPool) -> AppResult<String> {
    Ok(sqlx::query_scalar(
        "SELECT panel_port || '|' || panel_base_path || '|' || sub_port || '|' \
         || panel_tls_enabled || '|' || panel_tls_cert || '|' || panel_tls_key || '|' \
         || sub_tls_mode || '|' || sub_cert_pem || '|' || sub_key_pem \
         FROM panel_settings WHERE id = 1",
    )
    .fetch_optional(db)
    .await?
    .unwrap_or_default())
}

/// Swap every table's rows for the attached file's, in one write transaction on
/// one connection. All deletes run before any insert: the trigger that clears a
/// departed email's subscription aliases fires on DELETE FROM clients, and
/// would otherwise eat aliases already copied in.
async fn copy_rows(db: &DbPool, file: &Path) -> AppResult<()> {
    let mut conn = db.acquire().await?;
    // This connection ends up with a database attached and foreign keys
    // toggled; never hand it back to the pool in that state.
    conn.close_on_drop();
    // Row order inside the copy is arbitrary, so references are checked by
    // nothing but the source having been consistent. The pragma is a no-op
    // inside a transaction, hence before BEGIN.
    sqlx::query("PRAGMA foreign_keys = OFF")
        .execute(&mut *conn)
        .await?;
    sqlx::query("ATTACH DATABASE ? AS src")
        .bind(file.to_string_lossy().into_owned())
        .execute(&mut *conn)
        .await?;
    let mut tx = conn.begin_with("BEGIN IMMEDIATE").await?;
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM main.sqlite_master WHERE type = 'table' \
         AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' AND name <> '_sqlx_migrations' \
         ORDER BY name",
    )
    .fetch_all(&mut *tx)
    .await?;
    // Dynamic SQL, audited: every name below comes from this database's own
    // catalogue (sqlite_master / table_info), never from the request, and goes
    // through `ident`'s quoting regardless.
    for table in &tables {
        sqlx::query(AssertSqlSafe(format!("DELETE FROM main.{}", ident(table))))
            .execute(&mut *tx)
            .await?;
    }
    for table in &tables {
        // Both sides are on the same schema after the upload's migration; the
        // join only guards against a column one side lacks.
        let columns: Vec<String> = sqlx::query_scalar(
            "SELECT m.name FROM pragma_table_info(?1, 'main') m \
             JOIN pragma_table_info(?1, 'src') s ON s.name = m.name ORDER BY m.cid",
        )
        .bind(table)
        .fetch_all(&mut *tx)
        .await?;
        if columns.is_empty() {
            continue;
        }
        let list = columns
            .iter()
            .map(|c| ident(c))
            .collect::<Vec<_>>()
            .join(", ");
        let table = ident(table);
        sqlx::query(AssertSqlSafe(format!(
            "INSERT INTO main.{table} ({list}) SELECT {list} FROM src.{table}"
        )))
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

fn ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

async fn count(db: &DbPool) -> AppResult<BackupCounts> {
    let scalar = |sql: &'static str| async move {
        let n: i64 = sqlx::query_scalar(sql).fetch_one(db).await?;
        Ok::<_, AppError>(u32::try_from(n).unwrap_or(u32::MAX))
    };
    let rules: String =
        sqlx::query_scalar("SELECT xray_custom_rules FROM panel_settings WHERE id = 1")
            .fetch_optional(db)
            .await?
            .unwrap_or_default();
    let rules = serde_json::from_str::<Vec<serde_json::Value>>(&rules).map_or(0, |r| r.len());
    // Custom outbounds are a JSON column too; the loader reads it the same way
    // on the live database and on an upload.
    let outbounds = crate::api::outbounds::load_custom_outbounds(db)
        .await?
        .len();
    Ok(BackupCounts {
        inbounds: scalar("SELECT COUNT(*) FROM inbounds").await?,
        clients: scalar("SELECT COUNT(DISTINCT email) FROM clients").await?,
        outbounds: u32::try_from(outbounds).unwrap_or(u32::MAX),
        rules: u32::try_from(rules).unwrap_or(u32::MAX),
    })
}

/// `VACUUM INTO` the scratch path, stamp the copy, read it back.
async fn snapshot(db: &DbPool, path: &Path) -> AppResult<Vec<u8>> {
    sqlx::query("VACUUM INTO ?")
        .bind(path.to_string_lossy().into_owned())
        .execute(db)
        .await?;
    let copy = open_scratch(path).await?;
    let stamped = async {
        sqlx::query(
            "CREATE TABLE rxui_backup (created_at TEXT NOT NULL, panel_version TEXT NOT NULL)",
        )
        .execute(&copy)
        .await?;
        sqlx::query("INSERT INTO rxui_backup (created_at, panel_version) VALUES (?, ?)")
            .bind(chrono::Utc::now().to_rfc3339())
            .bind(env!("CARGO_PKG_VERSION"))
            .execute(&copy)
            .await?;
        Ok::<_, AppError>(())
    }
    .await;
    copy.close().await;
    stamped?;
    tokio::fs::read(path)
        .await
        .map_err(|e| AppError::Internal(anyhow::anyhow!("read the snapshot back: {e}")))
}

/// When and by what the file was made. A raw `panel.db` copy has no stamp.
async fn read_stamp(db: &DbPool) -> (Option<String>, Option<String>) {
    sqlx::query_as::<_, (String, String)>(
        "SELECT created_at, panel_version FROM rxui_backup LIMIT 1",
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten()
    .map_or((None, None), |(at, version)| (Some(at), Some(version)))
}

/// An uploaded file, written to a scratch path and migrated to this build's
/// schema. [`Upload::discard`] removes it; every caller ends with it.
struct Upload {
    path: PathBuf,
    pool: DbPool,
}

impl Upload {
    async fn open(live: &DbPool, bytes: &[u8]) -> AppResult<Self> {
        if !bytes.starts_with(b"SQLite format 3\0") {
            return Err(AppError::BadRequest(
                "not a panel backup: the file is not an SQLite database".into(),
            ));
        }
        let path = scratch_path(live).await?;
        if let Err(e) = tokio::fs::write(&path, bytes).await {
            remove_scratch(&path).await;
            return Err(AppError::Internal(anyhow::anyhow!("store the upload: {e}")));
        }
        let pool = match open_scratch(&path).await {
            Ok(pool) => pool,
            Err(e) => {
                remove_scratch(&path).await;
                return Err(e);
            }
        };
        let upload = Self { path, pool };
        match upload.prepare().await {
            Ok(()) => Ok(upload),
            Err(e) => {
                upload.discard().await;
                Err(e)
            }
        }
    }

    /// Refuse what is not ours, then bring the rest up to this schema.
    async fn prepare(&self) -> AppResult<()> {
        let ours: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' \
             AND name IN ('_sqlx_migrations', 'panel_settings', 'inbounds')",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|_| AppError::BadRequest("not a panel backup: the file is damaged".into()))?;
        if ours < 3 {
            return Err(AppError::BadRequest(
                "not a panel backup: the database has none of the panel's tables".into(),
            ));
        }
        MIGRATOR.run(&self.pool).await.map_err(|e| match e {
            MigrateError::VersionMissing(v) => AppError::BadRequest(format!(
                "the backup was made by a newer panel (migration {v} is unknown here) — update this panel first"
            )),
            MigrateError::VersionMismatch(v) => AppError::BadRequest(format!(
                "not a backup of this panel: its migration {v} differs from this build's"
            )),
            other => AppError::Internal(anyhow::anyhow!("migrate the backup: {other}")),
        })
    }

    async fn discard(self) {
        self.pool.close().await;
        remove_scratch(&self.path).await;
    }
}

/// One connection, rollback journal: no `-wal`/`-shm` siblings to clean up,
/// and the file is complete on disk the moment the pool closes.
async fn open_scratch(path: &Path) -> AppResult<DbPool> {
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .journal_mode(SqliteJournalMode::Delete)
        .foreign_keys(true);
    Ok(SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await?)
}

/// A fresh file name beside the live database: same disk, same permissions, and
/// inside the data volume under Docker.
async fn scratch_path(live: &DbPool) -> AppResult<PathBuf> {
    let main: String =
        sqlx::query_scalar("SELECT file FROM pragma_database_list WHERE name = 'main'")
            .fetch_one(live)
            .await?;
    let dir = Path::new(&main)
        .parent()
        .filter(|d| !main.is_empty() && !d.as_os_str().is_empty())
        .ok_or_else(|| AppError::Internal(anyhow::anyhow!("the panel database has no file")))?;
    Ok(dir.join(format!(".backup-{}.db", uuid::Uuid::new_v4())))
}

async fn remove_scratch(path: &Path) {
    // The journal only exists if a write was cut short; absence is the norm.
    let journal = PathBuf::from(format!("{}-journal", path.display()));
    for file in [path, journal.as_path()] {
        if let Err(e) = tokio::fs::remove_file(file).await
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(
                "could not remove backup scratch file {}: {e}",
                file.display()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file-backed panel database, as at boot: `VACUUM INTO`, ATTACH and the
    /// scratch files all need a real file, not `:memory:`.
    async fn panel(dir: &Path, name: &str) -> DbPool {
        let url = format!(
            "sqlite://{}",
            dir.join(name).to_string_lossy().replace('\\', "/")
        );
        crate::db::init_pool(&url).await.unwrap()
    }

    fn scratch_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rxui-backup-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn run(db: &DbPool, sql: &'static str) {
        sqlx::query(sql).execute(db).await.unwrap();
    }

    async fn backup_of(db: &DbPool) -> Vec<u8> {
        let path = scratch_path(db).await.unwrap();
        let bytes = snapshot(db, &path).await.unwrap();
        remove_scratch(&path).await;
        bytes
    }

    #[tokio::test]
    async fn a_backup_restores_into_another_panel() {
        let dir = scratch_dir();
        let a = panel(&dir, "a.db").await;
        run(&a, r#"INSERT INTO inbounds (id, tag, port, protocol_config) VALUES ('A', 'A', 2000, '{"kind":"vless"}')"#).await;
        run(
            &a,
            "INSERT INTO clients (id, inbound_id, email, uuid) VALUES ('c1', 'A', 'carol', 'u1')",
        )
        .await;
        run(
            &a,
            "INSERT INTO sub_token_aliases (token, email) VALUES ('old', 'carol')",
        )
        .await;
        run(
            &a,
            r#"UPDATE panel_settings SET xray_custom_rules = '[{"n":1},{"n":2}]' WHERE id = 1"#,
        )
        .await;
        let b = panel(&dir, "b.db").await;
        run(&b, r#"INSERT INTO inbounds (id, tag, port, protocol_config) VALUES ('Z', 'Z', 3000, '{"kind":"vless"}')"#).await;
        run(
            &b,
            "INSERT INTO clients (id, inbound_id, email, uuid) VALUES ('z1', 'Z', 'zed', 'u2')",
        )
        .await;

        let upload = Upload::open(&b, &backup_of(&a).await).await.unwrap();
        let (created_at, version) = read_stamp(&upload.pool).await;
        assert!(created_at.is_some());
        assert_eq!(version.as_deref(), Some(env!("CARGO_PKG_VERSION")));
        let expected = BackupCounts {
            inbounds: 1,
            clients: 1,
            outbounds: 0,
            rules: 2,
        };
        assert_eq!(count(&upload.pool).await.unwrap(), expected);
        upload.pool.close().await;
        copy_rows(&b, &upload.path).await.unwrap();
        remove_scratch(&upload.path).await;

        assert_eq!(count(&b).await.unwrap(), expected);
        let tags: Vec<String> = sqlx::query_scalar("SELECT tag FROM inbounds")
            .fetch_all(&b)
            .await
            .unwrap();
        assert_eq!(tags, ["A"], "the panel's own rows are replaced, not merged");
        // Deleting the old clients fires the alias-cleanup trigger; it must not
        // reach the aliases the restore copies in.
        let owner: Option<String> =
            sqlx::query_scalar("SELECT email FROM sub_token_aliases WHERE token = 'old'")
                .fetch_optional(&b)
                .await
                .unwrap();
        assert_eq!(owner.as_deref(), Some("carol"));
        let stamp: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE name = 'rxui_backup'")
                .fetch_one(&b)
                .await
                .unwrap();
        assert_eq!(stamp, 0, "the stamp table stays in the file");
        a.close().await;
        b.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn what_is_not_a_panel_backup_is_refused_before_anything_changes() {
        let dir = scratch_dir();
        let live = panel(&dir, "live.db").await;
        let not_sqlite = Upload::open(&live, b"PK\x03\x04 a zip")
            .await
            .err()
            .unwrap();
        assert!(matches!(not_sqlite, AppError::BadRequest(m) if m.contains("not an SQLite")));

        let other = dir.join("other.db");
        let pool = SqlitePoolOptions::new()
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(&other)
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        run(&pool, "CREATE TABLE notes (body TEXT)").await;
        pool.close().await;
        let bytes = std::fs::read(&other).unwrap();
        let foreign = Upload::open(&live, &bytes).await.err().unwrap();
        assert!(
            matches!(foreign, AppError::BadRequest(m) if m.contains("none of the panel's tables"))
        );

        let left: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.starts_with(".backup-"))
            .collect();
        assert!(left.is_empty(), "scratch files left behind: {left:?}");
        live.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_backup_from_a_newer_panel_is_refused() {
        let dir = scratch_dir();
        let live = panel(&dir, "live.db").await;
        let path = scratch_path(&live).await.unwrap();
        snapshot(&live, &path).await.unwrap();
        let copy = open_scratch(&path).await.unwrap();
        run(
            &copy,
            "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) \
             VALUES (99999, 'from the future', 1, x'00', 0)",
        )
        .await;
        copy.close().await;
        let bytes = std::fs::read(&path).unwrap();
        remove_scratch(&path).await;
        let err = Upload::open(&live, &bytes).await.err().unwrap();
        assert!(matches!(err, AppError::BadRequest(m) if m.contains("newer panel")));
        live.close().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
