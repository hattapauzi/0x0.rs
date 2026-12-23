use std::time::Duration;

use sqlx::{Connection, PgConnection, PgPool};
use tokio::time::timeout;
use zero_host::{
    catalog::{Catalog, Limits},
    storage::Store,
};

pub const WAIT: Duration = Duration::from_secs(10);

pub fn catalog(pool: &PgPool, limits: Limits) -> (tempfile::TempDir, Catalog) {
    let root = tempfile::tempdir().unwrap();
    let store = Store::local(root.path()).unwrap();
    (root, Catalog::new(pool.clone(), store, limits).unwrap())
}

pub async fn session(pool: &PgPool) -> PgConnection {
    PgConnection::connect_with(&pool.connect_options())
        .await
        .unwrap()
}

// Each integration test target compiles this module; not all need lock observation.
#[allow(dead_code)]
pub async fn wait_for_blocker(pool: &PgPool, pid: i32) {
    timeout(WAIT, async {
        while !sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid)))")
            .bind(pid).fetch_one(pool).await.unwrap() {}
    }).await.unwrap();
}
