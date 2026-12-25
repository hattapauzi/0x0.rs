use std::{collections::HashMap, time::Duration};

use sqlx::{
    ConnectOptions, Connection, PgConnection, PgPool,
    migrate::MigrateError,
    postgres::{PgConnectOptions, PgPoolOptions},
};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!();

pub const DEFAULT_MAX_CONNECTIONS: u32 = 32;

#[cfg(test)]
pub async fn connect(options: PgConnectOptions) -> Result<PgPool, sqlx::Error> {
    connect_with_max(options, DEFAULT_MAX_CONNECTIONS).await
}

pub async fn connect_with_max(
    options: PgConnectOptions,
    max_connections: u32,
) -> Result<PgPool, sqlx::Error> {
    let options = options.disable_statement_logging();
    PgPoolOptions::new()
        .max_connections(max_connections.max(1))
        .acquire_timeout(Duration::from_secs(2))
        .connect_with(options)
        .await
}

pub async fn migrate(pool: &PgPool) -> Result<(), MigrateError> {
    let mut conn = PgConnection::connect_with(&pool.connect_options()).await?;
    let result = match sqlx::query("SET search_path TO public")
        .execute(&mut conn)
        .await
    {
        Ok(_) => MIGRATOR.run(&mut conn).await,
        Err(err) => Err(err.into()),
    };
    let _ = conn.close().await;
    result
}

pub async fn ready(pool: &PgPool) -> bool {
    tokio::time::timeout(Duration::from_secs(2), check_ready(pool))
        .await
        .unwrap_or(false)
}

async fn check_ready(pool: &PgPool) -> bool {
    let Ok(mut conn) = pool.acquire().await else {
        return false;
    };

    let Ok(present) = sqlx::query_scalar::<_, bool>(
        "SELECT to_regnamespace('fhost') IS NOT NULL AND to_regclass('public._sqlx_migrations') IS NOT NULL",
    )
    .fetch_one(&mut *conn)
    .await
    else {
        return false;
    };
    if !present {
        return false;
    }

    let rows = match sqlx::query_as::<_, (i64, bool, Vec<u8>)>(
        "SELECT version, success, checksum FROM public._sqlx_migrations",
    )
    .fetch_all(&mut *conn)
    .await
    {
        Ok(rows) => rows,
        Err(sqlx::Error::Database(db_err)) if db_err.code().as_deref() == Some("42P01") => {
            return false;
        }
        Err(_) => return false,
    };

    let mut applied = HashMap::with_capacity(rows.len());
    for (version, success, checksum) in rows {
        if !success {
            return false;
        }
        applied.insert(version, checksum);
    }

    MIGRATOR
        .iter()
        .filter(|migration| !migration.migration_type.is_down_migration())
        .all(|migration| {
            applied
                .get(&migration.version)
                .is_some_and(|checksum| checksum.as_slice() == migration.checksum.as_ref())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[sqlx::test(migrations = false)]
    async fn concurrent_migrations_converge(pool: PgPool) {
        assert!(!ready(&pool).await);
        let second_pool = connect(pool.connect_options().as_ref().clone())
            .await
            .unwrap();
        // A deadlock would hang for ever; a loaded machine only takes long.
        let (a, b) = tokio::time::timeout(Duration::from_secs(60), async {
            tokio::join!(migrate(&pool), migrate(&second_pool))
        })
        .await
        .unwrap();
        a.unwrap();
        b.unwrap();
        migrate(&pool).await.unwrap();
        assert!(ready(&pool).await);
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM _sqlx_migrations WHERE success")
                .fetch_one(&pool)
                .await
                .unwrap(),
            MIGRATOR.iter().count() as i64
        );
        second_pool.close().await;
    }

    #[sqlx::test]
    async fn reject_changed_history(pool: PgPool) {
        let version = MIGRATOR.iter().next().unwrap().version;
        sqlx::query("UPDATE _sqlx_migrations SET checksum = $1 WHERE version = $2")
            .bind(vec![0u8; 48])
            .bind(version)
            .execute(&pool)
            .await
            .unwrap();
        assert!(!ready(&pool).await);
        assert!(migrate(&pool).await.is_err());
    }

    #[sqlx::test]
    async fn failed_row(pool: PgPool) {
        let version = MIGRATOR.iter().next().unwrap().version;
        sqlx::query("UPDATE _sqlx_migrations SET success = false WHERE version = $1")
            .bind(version)
            .execute(&pool)
            .await
            .unwrap();
        assert!(!ready(&pool).await);
    }

    #[sqlx::test]
    async fn missing_row(pool: PgPool) {
        let version = MIGRATOR.iter().next().unwrap().version;
        sqlx::query("DELETE FROM _sqlx_migrations WHERE version = $1")
            .bind(version)
            .execute(&pool)
            .await
            .unwrap();
        assert!(!ready(&pool).await);
    }

    #[sqlx::test]
    async fn missing_schema(pool: PgPool) {
        sqlx::query("DROP SCHEMA fhost CASCADE")
            .execute(&pool)
            .await
            .unwrap();
        assert!(!ready(&pool).await);
    }

    #[sqlx::test]
    async fn blocked_query_has_deadline(pool: PgPool) {
        let mut lock_tx = pool.begin().await.unwrap();
        sqlx::query("LOCK TABLE public._sqlx_migrations IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *lock_tx)
            .await
            .unwrap();
        let started = tokio::time::Instant::now();
        assert!(
            !tokio::time::timeout(Duration::from_secs(3), ready(&pool))
                .await
                .unwrap()
        );
        assert!(started.elapsed() >= Duration::from_secs(2));
        lock_tx.rollback().await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(3), ready(&pool))
                .await
                .unwrap()
        );
    }

    #[sqlx::test(migrations = false)]
    async fn repeat_migrations_ignore_fhost_search_path(pool: PgPool) {
        let fhost_first = connect(
            pool.connect_options()
                .as_ref()
                .clone()
                .options([("search_path", "fhost,public")]),
        )
        .await
        .unwrap();
        migrate(&fhost_first).await.unwrap();
        migrate(&fhost_first).await.unwrap();
        assert!(ready(&fhost_first).await);
        assert!(
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT to_regclass('fhost._sqlx_migrations')::text"
            )
            .fetch_one(&fhost_first)
            .await
            .unwrap()
            .is_none()
        );
        fhost_first.close().await;
    }

    #[sqlx::test(migrations = false)]
    async fn v03_database_upgrades_to_ready(pool: PgPool) {
        let v03_dir = tempfile::tempdir().unwrap();
        let src_migrations = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        for name in [
            "0001_namespace.sql",
            "0002_generations.sql",
            "0003_links.sql",
            "0004_recovery.sql",
            "0005_file_facts.sql",
        ] {
            std::fs::copy(src_migrations.join(name), v03_dir.path().join(name)).unwrap();
        }
        let v03_migrator = sqlx::migrate::Migrator::new(v03_dir.path()).await.unwrap();
        v03_migrator.run(&pool).await.unwrap();
        assert!(!ready(&pool).await);
        migrate(&pool).await.unwrap();
        assert!(ready(&pool).await);
    }
}
