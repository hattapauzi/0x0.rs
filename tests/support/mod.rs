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

// Retrieval and recovery use a local S3 HTTP fault endpoint.
#[allow(dead_code)]
pub async fn s3_endpoint(router: axum::Router) -> (Store, tokio::task::JoinHandle<()>) {
    use object_store::{ClientOptions, RetryConfig, aws::AmazonS3Builder};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let store = Store::s3(
        AmazonS3Builder::new()
            .with_endpoint(endpoint)
            .with_bucket_name("test-bucket")
            .with_disable_bulk_delete(true)
            .with_region("us-east-1")
            .with_client_options(ClientOptions::new().with_timeout(Duration::from_secs(1)))
            .with_allow_http(true)
            .with_skip_signature(true)
            .with_retry(RetryConfig {
                max_retries: 0,
                ..RetryConfig::default()
            }),
    )
    .unwrap();
    (store, server)
}
