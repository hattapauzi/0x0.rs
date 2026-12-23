use std::time::Duration;

use sqlx::{Connection, PgConnection, PgPool};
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
