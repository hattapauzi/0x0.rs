use std::time::Duration;

use sqlx::{Connection, PgConnection, PgPool};
use tokio::time::timeout;
use zero_host::{
    catalog::{Catalog, Limits},
    storage::Store,
};

pub const WAIT: Duration = Duration::from_secs(10);

#[allow(dead_code)]
pub fn catalog(pool: &PgPool, limits: Limits) -> (tempfile::TempDir, Catalog) {
    let root = tempfile::tempdir().unwrap();
    let store = Store::local(root.path()).unwrap();
    (root, Catalog::new(pool.clone(), store, limits).unwrap())
}

#[allow(dead_code)]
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

// Used only by storage_contract; each integration target compiles this module.
#[allow(dead_code)]
pub struct S3Fixture {
    endpoint: String,
    access: String,
    secret: String,
}

#[allow(dead_code)]
impl S3Fixture {
    pub fn from_env() -> Self {
        let required = |name| {
            std::env::var(name)
                .ok()
                .filter(|value| !value.is_empty())
                .expect("missing private S3 fixture; run bash tests/storage-s3.sh")
        };
        let endpoint = required("STORAGE_S3_ENDPOINT");
        assert!(
            matches!(
                endpoint
                    .strip_prefix("http://127.0.0.1:")
                    .and_then(|port| port.parse::<u16>().ok()),
                Some(1..)
            ),
            "S3 fixture must use HTTP on a loopback port"
        );
        let access: String = required("STORAGE_S3_ACCESS");
        let secret: String = required("STORAGE_S3_SECRET");
        assert!(
            [&access, &secret]
                .into_iter()
                .all(|value| value.bytes().all(|byte| byte.is_ascii_hexdigit())),
            "invalid disposable fixture credentials"
        );
        Self {
            endpoint,
            access,
            secret,
        }
    }

    pub fn store(&self) -> Store {
        Store::s3(
            object_store::aws::AmazonS3Builder::new()
                .with_endpoint(&self.endpoint)
                .with_bucket_name("storage-contract")
                .with_region("us-east-1")
                .with_access_key_id(&self.access)
                .with_secret_access_key(&self.secret)
                .with_allow_http(true),
        )
        .unwrap()
    }

    fn get(&self, suffix: &str, signed: bool) -> (u16, String) {
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        let mut command = Command::new("curl")
            .args([
                "-q",
                "--silent",
                "--noproxy",
                "*",
                "--max-time",
                "10",
                "--write-out",
                "\n%{http_code}",
            ])
            .arg(format!("{}/storage-contract{}", self.endpoint, suffix))
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .stdin(Stdio::piped())
            .args(["--config", "-"])
            .spawn()
            .expect("run fixture curl");
        if signed {
            writeln!(
                command.stdin.take().unwrap(),
                "aws-sigv4 = \"aws:amz:us-east-1:s3\"\nuser = \"{}:{}\"",
                self.access,
                self.secret
            )
            .unwrap();
        } else {
            drop(command.stdin.take());
        }
        let output = command.wait_with_output().unwrap();
        assert!(output.status.success(), "fixture curl transport failed");
        let text = String::from_utf8_lossy(&output.stdout);
        let (body, status) = text.rsplit_once('\n').unwrap();
        (status.parse().unwrap(), body.to_owned())
    }

    pub fn has_upload(&self, id: uuid::Uuid) -> bool {
        let (status, body) = self.get(&format!("?uploads&prefix=private%2F{id}"), true);
        assert_eq!(status, 200);
        assert!(
            body.contains("ListMultipartUploadsResult"),
            "expected multipart inventory"
        );
        body.contains(&format!("<Key>private/{id}</Key>"))
    }

    pub fn assert_private(&self, id: uuid::Uuid) {
        let (status, _) = self.get(&format!("/private/{id}"), false);
        assert!(
            matches!(status, 401 | 403),
            "anonymous GET was not denied: {status}"
        );
    }
}
