use std::{net::IpAddr, path::Path, time::Duration};

use sqlx::{PgPool, Row, migrate::Migrator, postgres::PgPoolOptions};
use tokio::time::timeout;
use zero_host::{
    limits::RateKey,
    staff::{
        AuditAction, AuditActor, AuditEvent, AuditReason, MAX_PASSWORD_BYTES, Role, Secret, Staff,
        StaffError, audit, normalize_name,
    },
};

const WAIT: Duration = Duration::from_secs(10);

async fn second_pool(pool: &PgPool) -> PgPool {
    PgPoolOptions::new()
        .max_connections(8)
        .acquire_timeout(Duration::from_secs(2))
        .connect_with(pool.connect_options().as_ref().clone())
        .await
        .unwrap()
}

#[sqlx::test]
async fn bootstrap_race(pool_a: PgPool) {
    let pool_b = second_pool(&pool_a).await;
    let staff_a = Staff::new(pool_a.clone());
    let staff_b = Staff::new(pool_b.clone());

    let (res_a, res_b) = timeout(WAIT, async {
        tokio::join!(
            staff_a.bootstrap("Admin", Secret::new("first-admin-secret".into())),
            staff_b.bootstrap("admin2", Secret::new("second-admin-secret".into())),
        )
    })
    .await
    .unwrap();

    let winner_id = match (res_a, res_b) {
        (Ok(id), Err(err)) | (Err(err), Ok(id)) => {
            assert_eq!(err, StaffError::AlreadyBootstrapped);
            id
        }
        (Ok(_), Ok(_)) => panic!("both concurrent bootstrap attempts succeeded"),
        (Err(e1), Err(e2)) => panic!("both bootstrap attempts failed: {e1:?}, {e2:?}"),
    };

    let row =
        sqlx::query("SELECT id, name, role, enabled, auth_revision FROM fhost.staff_accounts")
            .fetch_one(&pool_a)
            .await
            .unwrap();
    let stored_id: uuid::Uuid = row.get("id");
    let stored_name: String = row.get("name");
    let stored_role: String = row.get("role");
    let enabled: bool = row.get("enabled");
    let auth_revision: i64 = row.get("auth_revision");
    assert_eq!(stored_id, winner_id);
    assert!(stored_name == "admin" || stored_name == "admin2");
    assert_eq!(stored_role, Role::Admin.as_str());
    assert!(enabled);
    assert_eq!(auth_revision, 1);

    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM fhost.staff_audit WHERE subject_id = $1 AND action = $2 AND reason = $3",
    )
    .bind(winner_id)
    .bind(AuditAction::StaffBootstrap.as_str())
    .bind(AuditReason::Bootstrap.as_str())
    .fetch_one(&pool_a)
    .await
    .unwrap();
    assert_eq!(audit_count, 1);

    // Disabling the first admin must never reopen bootstrap.
    sqlx::query("UPDATE fhost.staff_accounts SET enabled = false WHERE id = $1")
        .bind(winner_id)
        .execute(&pool_a)
        .await
        .unwrap();

    let reopened = staff_a
        .bootstrap("backup-admin", Secret::new("third-admin-secret".into()))
        .await;
    assert_eq!(reopened, Err(StaffError::AlreadyBootstrapped));

    pool_b.close().await;
}

#[sqlx::test]
async fn salted_credentials(pool: PgPool) {
    let staff = Staff::new(pool.clone());
    let password_text = "same-password-sentinel-value";

    let first_id = staff
        .bootstrap("Alice", Secret::new(password_text.into()))
        .await
        .unwrap();
    let hash1: String =
        sqlx::query_scalar("SELECT password_hash FROM fhost.staff_accounts WHERE id = $1")
            .bind(first_id)
            .fetch_one(&pool)
            .await
            .unwrap();

    assert_ne!(hash1, password_text);
    assert!(!hash1.contains(password_text));
    assert!(
        hash1.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
        "unexpected PHC parameters: {hash1}"
    );
    assert!(
        staff
            .verify_password_hash(Secret::new(password_text.into()), &hash1)
            .await
            .unwrap()
    );
    assert!(
        !staff
            .verify_password_hash(Secret::new("wrong-password".into()), &hash1)
            .await
            .unwrap()
    );
    // Reject non-Argon2id or older-version PHC hashes.
    let v16_hash = hash1.replacen("$v=19$", "$v=16$", 1);
    assert!(
        !staff
            .verify_password_hash(Secret::new(password_text.into()), &v16_hash)
            .await
            .unwrap()
    );
    let argon2i_hash = hash1.replacen("$argon2id$", "$argon2i$", 1);
    assert!(
        !staff
            .verify_password_hash(Secret::new(password_text.into()), &argon2i_hash)
            .await
            .unwrap()
    );

    // Clear account row (audit has no FK to accounts) to bootstrap a second time with the same password.
    sqlx::query("DELETE FROM fhost.staff_accounts")
        .execute(&pool)
        .await
        .unwrap();

    let second_id = staff
        .bootstrap("Bob", Secret::new(password_text.into()))
        .await
        .unwrap();
    let hash2: String =
        sqlx::query_scalar("SELECT password_hash FROM fhost.staff_accounts WHERE id = $1")
            .bind(second_id)
            .fetch_one(&pool)
            .await
            .unwrap();

    assert_ne!(hash1, hash2, "salts must be distinct per account");
    let salt1 = hash1.split('$').nth(4).unwrap();
    let salt2 = hash2.split('$').nth(4).unwrap();
    assert_ne!(salt1, salt2);
    assert!(
        staff
            .verify_password_hash(Secret::new(password_text.into()), &hash2)
            .await
            .unwrap()
    );
}

#[sqlx::test]
async fn audit_atomic(pool: PgPool) {
    // Force every insert into fhost.staff_audit to fail at the SQL level.
    sqlx::raw_sql(
        r#"
        CREATE FUNCTION fhost.fail_staff_audit_insert() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'forced audit failure';
        END;
        $$ LANGUAGE plpgsql;

        CREATE TRIGGER fail_audit_insert_trigger
            BEFORE INSERT ON fhost.staff_audit
            FOR EACH ROW EXECUTE FUNCTION fhost.fail_staff_audit_insert();
        "#,
    )
    .execute(&pool)
    .await
    .unwrap();

    let staff = Staff::new(pool.clone());
    let err = staff
        .bootstrap("admin", Secret::new("bootstrap-password".into()))
        .await
        .unwrap_err();
    assert_eq!(err, StaffError::Unavailable);

    let account_count: i64 = sqlx::query_scalar("SELECT count(*) FROM fhost.staff_accounts")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        account_count, 0,
        "account creation must roll back with audit"
    );
}

#[sqlx::test]
async fn redaction(pool: PgPool) {
    let staff = Staff::new(pool.clone());

    let name_sentinel = "SentinelUserName";
    let pw_sentinel = "pw-sentinel-987654321";
    let ip_sentinel = "198.51.100.77";
    let path_sentinel = "/srv/private/secret/file.bin";
    let reason_sentinel = "free-text-reason-sentinel";

    let secret = Secret::new(pw_sentinel.to_string());
    let secret_dbg = format!("{secret:?}");
    assert!(!secret_dbg.contains(pw_sentinel));
    assert!(secret_dbg.contains("REDACTED"));

    let rate_key = RateKey::account(&normalize_name(name_sentinel).unwrap());
    let rate_dbg = format!("{rate_key:?}");
    assert!(!rate_dbg.contains(name_sentinel));
    assert!(!rate_dbg.contains("sentinelusername"));

    let account_id = staff.bootstrap(name_sentinel, secret).await.unwrap();

    // Failing repeat bootstrap must not leak name or password.
    let second_pw = Secret::new(format!("{pw_sentinel}-second"));
    let second_err = staff
        .bootstrap("OtherNameSentinel", second_pw)
        .await
        .unwrap_err();
    let err_text = format!("{second_err} {second_err:?}");
    assert!(!err_text.contains("OtherNameSentinel"));
    assert!(!err_text.contains(pw_sentinel));

    // Invalid name/password errors must not leak inputs or arbitrary sentinels.
    let bad_name_err = normalize_name(&format!("{ip_sentinel}:{path_sentinel}")).unwrap_err();
    let bad_name_text = format!("{bad_name_err} {bad_name_err:?}");
    assert!(!bad_name_text.contains(ip_sentinel));
    assert!(!bad_name_text.contains(path_sentinel));

    let bad_pw_err = staff
        .bootstrap(
            "third",
            Secret::new(format!("{pw_sentinel}{}", "x".repeat(MAX_PASSWORD_BYTES))),
        )
        .await
        .unwrap_err();
    let bad_pw_text = format!("{bad_pw_err} {bad_pw_err:?}");
    assert!(!bad_pw_text.contains(pw_sentinel));

    // Audit table must contain only structured fields and none of the sentinels.
    let audit_rows = sqlx::query(
        "SELECT seq, occurred_at::text AS ts, actor_kind, actor_id::text AS actor_id, subject_id::text AS subject_id, action, reason FROM fhost.staff_audit",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(audit_rows.len(), 1);
    for row in &audit_rows {
        let joined = format!(
            "{} {} {:?} {} {} {}",
            row.get::<String, _>("ts"),
            row.get::<String, _>("actor_kind"),
            row.get::<Option<String>, _>("actor_id"),
            row.get::<String, _>("subject_id"),
            row.get::<String, _>("action"),
            row.get::<String, _>("reason"),
        );
        for sentinel in [
            name_sentinel,
            "sentinelusername",
            pw_sentinel,
            ip_sentinel,
            path_sentinel,
            reason_sentinel,
            &IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 77)).to_string(),
        ] {
            assert!(!joined.contains(sentinel), "audit leaked {sentinel}");
        }
    }

    // Also verify AuditEvent Debug output has no sentinels.
    let ev = AuditEvent::new(
        AuditActor::Staff(account_id),
        uuid::Uuid::new_v4(),
        AuditAction::ContentBan,
        AuditReason::PolicyViolation,
    );
    let ev_dbg = format!("{ev:?}");
    assert!(!ev_dbg.contains(name_sentinel));
    assert!(!ev_dbg.contains(pw_sentinel));
    assert!(!ev_dbg.contains(ip_sentinel));
    assert!(!ev_dbg.contains(path_sentinel));
    assert!(!ev_dbg.contains(reason_sentinel));
}

#[sqlx::test]
async fn name_normalization_and_validation(pool: PgPool) {
    assert_eq!(normalize_name("Admin").unwrap(), "admin");
    assert_eq!(
        normalize_name("Alice_01-ops.team").unwrap(),
        "alice_01-ops.team"
    );
    assert_eq!(
        RateKey::account(&normalize_name("Alice").unwrap()),
        RateKey::account(&normalize_name("ALICE").unwrap())
    );

    for invalid in [
        "",
        " admin",
        "admin ",
        "ad min",
        ".admin",
        "-admin",
        "_admin",
        "admin\n",
        "admin\x1b[31m",
        "admin\u{202e}",
        "álice",
        "admin/root",
        &"a".repeat(65),
    ] {
        assert_eq!(
            normalize_name(invalid),
            Err(StaffError::InvalidName),
            "expected invalid name for {invalid:?}"
        );
    }

    let staff = Staff::new(pool);
    assert_eq!(
        staff.bootstrap("admin", Secret::new(String::new())).await,
        Err(StaffError::InvalidPassword)
    );
    assert_eq!(
        staff
            .bootstrap("admin", Secret::new("x".repeat(MAX_PASSWORD_BYTES + 1)))
            .await,
        Err(StaffError::InvalidPassword)
    );
    assert_eq!(
        staff
            .bootstrap("admin", Secret::new("pass\0word".into()))
            .await,
        Err(StaffError::InvalidPassword)
    );
}

#[sqlx::test]
async fn argon2_concurrency_bound(pool: PgPool) {
    let staff = Staff::with_hash_concurrency(pool, 1);
    let _permit = staff.acquire_hash_permit_for_test().await;
    let err = staff
        .bootstrap("admin", Secret::new("bounded-secret".into()))
        .await
        .unwrap_err();
    assert_eq!(err, StaffError::Busy);

    let verify_err = staff
        .verify_password_hash(
            Secret::new("bounded-secret".into()),
            "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
        .await
        .unwrap_err();
    assert_eq!(verify_err, StaffError::Busy);
}

#[sqlx::test]
async fn audit_is_immutable(pool: PgPool) {
    let mut tx = pool.begin().await.unwrap();
    let subject = uuid::Uuid::new_v4();
    audit::append(
        &mut tx,
        AuditEvent::new(
            AuditActor::System,
            subject,
            AuditAction::StaffBootstrap,
            AuditReason::Bootstrap,
        ),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let update_err = sqlx::query("UPDATE fhost.staff_audit SET reason = 'abuse'")
        .execute(&pool)
        .await
        .unwrap_err();
    assert!(update_err.to_string().contains("immutable"));

    let delete_err = sqlx::query("DELETE FROM fhost.staff_audit")
        .execute(&pool)
        .await
        .unwrap_err();
    assert!(delete_err.to_string().contains("immutable"));
}

#[sqlx::test(migrations = false)]
async fn v03_upgrade_readiness(pool: PgPool) {
    let v03_dir = tempfile::tempdir().unwrap();
    let manifest_migrations = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
    for name in [
        "0001_namespace.sql",
        "0002_generations.sql",
        "0003_links.sql",
        "0004_recovery.sql",
        "0005_file_facts.sql",
    ] {
        std::fs::copy(manifest_migrations.join(name), v03_dir.path().join(name)).unwrap();
    }

    let v03_migrator = Migrator::new(v03_dir.path()).await.unwrap();
    // A database user named fhost would otherwise look for the history inside the new schema.
    let mut conn = pool.acquire().await.unwrap();
    sqlx::query("SET search_path TO public")
        .execute(&mut *conn)
        .await
        .unwrap();
    v03_migrator.run(&mut *conn).await.unwrap();

    // Seed sample v0.3 data to ensure 0006/0007 upgrade cleanly over live rows.
    let gen_id = uuid::Uuid::new_v4();
    let digest = vec![0xabu8; 32];
    sqlx::query(
        "INSERT INTO fhost.generations (generation, storage_key, zone, state, owner_token, lease_until, digest, size)
         VALUES ($1, $2, 'ordinary', 'present', $3, now() + interval '1 hour', $4, 42)",
    )
    .bind(gen_id)
    .bind(format!("private/{gen_id}"))
    .bind(uuid::Uuid::new_v4())
    .bind(&digest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO fhost.payloads (digest, size, kind, generation) VALUES ($1, 42, 'text', $2)",
    )
    .bind(&digest)
    .bind(gen_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO fhost.links (id, digest, canonical_name, extension, state)
         VALUES ('0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.txt', $1, 'note.txt', '.txt', 'active')",
    )
    .bind(&digest)
    .execute(&pool)
    .await
    .unwrap();

    // Apply remaining v0.4 migrations (0006..=0007).
    sqlx::migrate!().run(&mut *conn).await.unwrap();
    drop(conn);

    let staff = Staff::new(pool.clone());
    let admin_id = staff
        .bootstrap("Admin", Secret::new("upgrade-admin-pass".into()))
        .await
        .unwrap();
    assert!(!admin_id.is_nil());
}
