use std::time::Duration;

use sqlx::{Connection, PgConnection, PgPool};
use tokio::time::timeout;
use zero_host::{
    catalog::{Catalog, Limits},
    storage::Store,
};

#[allow(dead_code)]
pub mod clamd;
#[allow(dead_code)]
pub mod replica;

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
            .with_client_options(ClientOptions::new().with_timeout(Duration::from_secs(10)))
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

    fn get(&self, suffix: &str, signed: bool, query: Option<&str>) -> (u16, String) {
        use std::{
            io::Write,
            process::{Command, Stdio},
        };
        let mut command = Command::new("curl");
        command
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
            .args(["--config", "-"]);
        if let Some(query) = query {
            command.args(["--get", "--data-urlencode", query]);
        }
        let mut command = command.spawn().expect("run fixture curl");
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

    pub fn upload_id(&self, id: uuid::Uuid) -> Option<String> {
        let (status, body) = self.get(&format!("?uploads&prefix=private%2F{id}"), true, None);
        assert_eq!(status, 200);
        assert!(
            body.contains("ListMultipartUploadsResult"),
            "expected multipart inventory"
        );
        body.split("<Upload>").skip(1).find_map(|entry| {
            let (upload, _) = entry.split_once("</Upload>").expect("multipart entry");
            upload
                .contains(&format!("<Key>private/{id}</Key>"))
                .then(|| {
                    let (_, upload_id) = upload.split_once("<UploadId>").expect("upload ID");
                    upload_id
                        .split_once("</UploadId>")
                        .expect("upload ID end")
                        .0
                        .to_owned()
                })
        })
    }

    pub fn assert_first_part(&self, id: uuid::Uuid, upload_id: &str, size: u64) {
        let (status, body) = self.get(
            &format!("/private/{id}"),
            true,
            Some(&format!("uploadId={upload_id}")),
        );
        assert_eq!(status, 200);
        assert!(body.contains("ListPartsResult"));
        let mut parts = body.split("<Part>").skip(1);
        let (part, _) = parts
            .next()
            .expect("uploaded part")
            .split_once("</Part>")
            .expect("part end");
        assert!(part.contains("<PartNumber>1</PartNumber>"));
        assert!(part.contains(&format!("<Size>{size}</Size>")));
        assert!(parts.next().is_none());
    }

    pub fn assert_private(&self, id: uuid::Uuid) {
        let (status, _) = self.get(&format!("/private/{id}"), false, None);
        assert!(
            matches!(status, 401 | 403),
            "anonymous GET was not denied: {status}"
        );
    }
}

/// A PDF of square pages, of which the first is filled with `colour` and the others are blank.
/// Its title tries to pass for a page count.
#[allow(dead_code)]
pub fn pdf(pages: usize, colour: [u8; 3]) -> Vec<u8> {
    let fill = colour.map(|part| f32::from(part) / 255.0);
    let draw = format!("{} {} {} rg 0 0 300 300 re f", fill[0], fill[1], fill[2]);
    let kids: String = (5..5 + pages).map(|at| format!("{at} 0 R ")).collect();
    let mut objects = vec![
        "<</Type/Catalog/Pages 2 0 R>>".to_owned(),
        format!("<</Type/Pages/Count {pages}/MediaBox[0 0 300 300]/Kids[{kids}]>>"),
        format!("<</Length {}>>stream\n{draw}\nendstream", draw.len()),
        r"<</Title(a\nPages: 99)>>".to_owned(),
        "<</Type/Page/Parent 2 0 R/Contents 3 0 R>>".to_owned(),
    ];
    objects.resize(4 + pages, "<</Type/Page/Parent 2 0 R>>".to_owned());
    let (mut out, mut table) = ("%PDF-1.4\n".to_owned(), String::new());
    for (index, object) in objects.iter().enumerate() {
        table += &format!("{:010} 00000 n \n", out.len());
        out += &format!("{} 0 obj\n{object}\nendobj\n", index + 1);
    }
    let (size, at) = (objects.len() + 1, out.len());
    out += &format!("xref\n0 {size}\n0000000000 65535 f \n{table}");
    out += &format!("trailer<</Size {size}/Root 1 0 R/Info 4 0 R>>\nstartxref\n{at}\n%%EOF\n");
    out.into_bytes()
}
