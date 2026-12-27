use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

use sqlx::{PgPool, Row, postgres::PgPoolOptions};
use tokio::time::{sleep, timeout};
use zero_host::limits::{Class, LimitConfig, LimitError, Limiter, RateKey};

const WAIT: Duration = Duration::from_secs(5);

fn test_config() -> LimitConfig {
    LimitConfig {
        login_attempts: 3,
        login_window: Duration::from_secs(60),
        account_login_attempts: 2,
        upload_starts_per_hour: 10,
        upload_bytes_per_hour: 1024,
        uploads_per_client: 2,
        uploads_global: 4,
        costly_jobs_per_client: 2,
        costly_jobs_global: 4,
        fetch_starts_per_hour: 10,
        fetch_bytes_per_hour: 1024,
        fetch_per_client: 2,
        fetch_global: 4,
        upload_window: Duration::from_secs(60),
        fetch_window: Duration::from_secs(60),
        upload_lease_ttl: Duration::from_secs(10),
        costly_lease_ttl: Duration::from_secs(10),
        fetch_lease_ttl: Duration::from_secs(10),
        rotation_interval: Duration::from_secs(3600),
        max_keys_per_scope: 100,
        prune_batch: 64,
        charge_block_bytes: 256,
    }
}

async fn second_pool(pool: &PgPool) -> PgPool {
    PgPoolOptions::new()
        .max_connections(8)
        .acquire_timeout(Duration::from_secs(2))
        .connect_with(pool.connect_options().as_ref().clone())
        .await
        .unwrap()
}

#[sqlx::test]
async fn two_pools_one_slot(pool_a: PgPool) {
    let pool_b = second_pool(&pool_a).await;
    let cfg = LimitConfig {
        uploads_per_client: 1,
        uploads_global: 1,
        ..test_config()
    };
    let limiter_a = Limiter::new(pool_a, cfg.clone());
    let limiter_b = Limiter::new(pool_b.clone(), cfg);

    // Race two distinct clients across two independent pools for 1 global slot.
    let key_a = RateKey::client(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));
    let key_b = RateKey::client(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)));
    let (res_a, res_b) = timeout(WAIT, async {
        tokio::join!(
            limiter_a.reserve(key_a, Class::Upload),
            limiter_b.reserve(key_b, Class::Upload),
        )
    })
    .await
    .unwrap();

    let (winner, loser) = match (res_a, res_b) {
        (Ok(permit), Err(err)) | (Err(err), Ok(permit)) => (permit, err),
        (Ok(_), Ok(_)) => panic!("both independent pools won the single global slot"),
        (Err(e1), Err(e2)) => panic!("neither pool won the single slot: {e1:?}, {e2:?}"),
    };
    assert!(
        matches!(loser, LimitError::GlobalSaturated { .. }),
        "{loser:?}"
    );

    winner.release().await.unwrap();

    // Now race the same client across two independent pools for 1 per-client slot.
    let same_key_1 = RateKey::client(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)));
    let same_key_2 = RateKey::client(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)));
    let (res_1, res_2) = timeout(WAIT, async {
        tokio::join!(
            limiter_a.reserve(same_key_1, Class::Upload),
            limiter_b.reserve(same_key_2, Class::Upload),
        )
    })
    .await
    .unwrap();
    let (winner2, loser2) = match (res_1, res_2) {
        (Ok(permit), Err(err)) | (Err(err), Ok(permit)) => (permit, err),
        (Ok(_), Ok(_)) => panic!("both pools won single per-client slot"),
        (Err(e1), Err(e2)) => panic!("neither won: {e1:?}, {e2:?}"),
    };
    assert!(
        matches!(loser2, LimitError::ClientRateLimited { .. }),
        "{loser2:?}"
    );
    winner2.release().await.unwrap();
    pool_b.close().await;
}

#[sqlx::test]
async fn permit_lifetime(pool: PgPool) {
    let pool_b = second_pool(&pool).await;
    let cfg = LimitConfig {
        uploads_per_client: 1,
        uploads_global: 2,
        upload_starts_per_hour: 100,
        upload_bytes_per_hour: 1000,
        upload_lease_ttl: Duration::from_millis(250),
        charge_block_bytes: 100,
        ..test_config()
    };
    let limiter = Limiter::new(pool.clone(), cfg.clone());
    let limiter_b = Limiter::new(pool_b.clone(), cfg);
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42));

    // 1. Dropped future / disconnect: dropping Permit settles unused credit and releases slot.
    {
        let mut p = limiter
            .reserve(RateKey::client(ip), Class::Upload)
            .await
            .unwrap();
        p.charge(30).await.unwrap();
        // Drop without calling release() (simulates cancelled future / disconnect).
    }
    // Wait briefly for the Drop-spawned bounded release task.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM fhost.rate_leases")
            .fetch_one(&pool)
            .await
            .unwrap();
        if count == 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "drop did not release slot"
        );
        sleep(Duration::from_millis(10)).await;
    }
    // Attempted 30 bytes must NOT be refunded; unused 70-byte pre-reservation WAS settled.
    let bytes_recorded: i64 = sqlx::query_scalar("SELECT bytes FROM fhost.rate_windows")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(bytes_recorded, 30);

    // 1b. Timeout cancellation of an in-flight reserve/charge future settles unused credit
    //     and releases the slot without refunding attempted bytes.
    let timed_out = timeout(Duration::from_millis(50), async {
        let mut p = limiter
            .reserve(RateKey::client(ip), Class::Upload)
            .await
            .unwrap();
        p.charge(25).await.unwrap();
        sleep(Duration::from_secs(5)).await;
    })
    .await;
    assert!(timed_out.is_err(), "future must time out");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM fhost.rate_leases")
            .fetch_one(&pool)
            .await
            .unwrap();
        if count == 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timeout cancellation did not release slot"
        );
        sleep(Duration::from_millis(10)).await;
    }
    let bytes_after_timeout: i64 = sqlx::query_scalar("SELECT bytes FROM fhost.rate_windows")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(bytes_after_timeout, 55);

    // 2. Process loss: forget Permit so Drop never runs; lease expires after TTL.
    let lost = limiter
        .reserve(RateKey::client(ip), Class::Upload)
        .await
        .unwrap();
    std::mem::forget(lost);
    assert!(matches!(
        limiter.reserve(RateKey::client(ip), Class::Upload).await,
        Err(LimitError::ClientRateLimited { .. })
    ));
    sleep(Duration::from_millis(320)).await;

    // 3. Late release after reuse: new permit takes slot; late release of old slot_id
    //    must NOT disturb the new live slot.
    let expired_old = limiter
        .reserve(RateKey::client(ip), Class::Upload)
        .await
        .unwrap();
    let old_slot_id = expired_old.slot_id_for_test().unwrap();
    sleep(Duration::from_millis(320)).await;

    let active_new = limiter
        .reserve(RateKey::client(ip), Class::Upload)
        .await
        .unwrap();
    // Simulate late release of the expired old permit.
    expired_old.release().await.unwrap();
    let new_slot_still_present: bool =
        sqlx::query_scalar("SELECT count(*) > 0 FROM fhost.rate_leases WHERE slot_id <> $1")
            .bind(old_slot_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        new_slot_still_present,
        "late release must never delete another permit's slot"
    );
    assert!(matches!(
        limiter.reserve(RateKey::client(ip), Class::Upload).await,
        Err(LimitError::ClientRateLimited { .. })
    ));
    active_new.release().await.unwrap();

    // 4. Rotation across a live lease: no double capacity and no reset of active slots.
    let mut live = limiter
        .reserve(RateKey::client(ip), Class::Upload)
        .await
        .unwrap();
    live.charge(50).await.unwrap();
    limiter_b.rotate().await.unwrap();

    // During overlap, second slot for same client must still be denied.
    assert!(matches!(
        limiter.reserve(RateKey::client(ip), Class::Upload).await,
        Err(LimitError::ClientRateLimited { .. })
    ));
    // Slow upload renews lease TTL across rotation via charge().
    sleep(Duration::from_millis(150)).await;
    live.charge(10).await.unwrap();
    sleep(Duration::from_millis(150)).await;
    live.charge(10).await.unwrap();

    // Still live after >250ms total because charge() renewed the TTL.
    assert!(matches!(
        limiter_b.reserve(RateKey::client(ip), Class::Upload).await,
        Err(LimitError::ClientRateLimited { .. })
    ));
    live.release().await.unwrap();

    // Now slot is free under the new epoch!
    let after = limiter_b
        .reserve(RateKey::client(ip), Class::Upload)
        .await
        .unwrap();
    after.release().await.unwrap();

    // 5. Lazy re-initialization after PostgreSQL crash truncates UNLOGGED tables.
    sqlx::query(
        "TRUNCATE fhost.rate_epochs, fhost.rate_scopes, fhost.rate_windows, fhost.rate_leases",
    )
    .execute(&pool)
    .await
    .unwrap();
    let recovered = limiter
        .reserve(RateKey::client(ip), Class::Upload)
        .await
        .unwrap();
    recovered.release().await.unwrap();

    pool_b.close().await;
}

#[sqlx::test]
async fn bounded_keys(pool: PgPool) {
    let cfg = LimitConfig {
        max_keys_per_scope: 5,
        upload_window: Duration::from_millis(250),
        upload_lease_ttl: Duration::from_secs(5),
        prune_batch: 64,
        ..test_config()
    };
    let limiter = Limiter::new(pool.clone(), cfg);

    let mut ips = Vec::new();
    for i in 1..=5u8 {
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, i));
        ips.push(ip);
        let key = RateKey::client(ip);
        let debug = format!("{key:?}");
        assert!(
            !debug.contains("198.51.100"),
            "raw IP leaked in Debug: {debug}"
        );
        let permit = limiter.reserve(key, Class::Upload).await.unwrap();
        let p_debug = format!("{permit:?}");
        assert!(
            !p_debug.contains("198.51.100"),
            "raw IP leaked in Permit Debug"
        );
        permit.release().await.unwrap();
    }

    // 6th distinct client hits key cap -> fails closed with GlobalSaturated (503).
    let overflow_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 6));
    let overflow = limiter
        .reserve(RateKey::client(overflow_ip), Class::Upload)
        .await;
    assert!(
        matches!(overflow, Err(LimitError::GlobalSaturated { .. })),
        "{overflow:?}"
    );
    let err_debug = format!("{:?}", overflow.unwrap_err());
    assert!(!err_debug.contains("198.51.100"));

    // Verify no raw IPv4 octets or ASCII strings exist in rate tables.
    let rows = sqlx::query("SELECT key_hmac FROM fhost.rate_windows")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(rows.len(), 5);
    for row in &rows {
        let hmac: Vec<u8> = row.get("key_hmac");
        assert_eq!(hmac.len(), 32);
        for i in 1..=5u8 {
            assert!(
                !hmac.windows(4).any(|w| w == [198, 51, 100, i]),
                "raw IP octets found in key_hmac"
            );
        }
    }

    // Verify account RateKey never stores raw account name.
    let acct = RateKey::account("sentinel-staff-user");
    let acct_debug = format!("{acct:?}");
    assert!(!acct_debug.contains("sentinel-staff-user"));
    let _ = limiter.reserve(acct, Class::Login).await.unwrap();
    let login_rows = sqlx::query("SELECT key_hmac FROM fhost.rate_windows WHERE scope <> 1")
        .fetch_all(&pool)
        .await
        .unwrap();
    for row in &login_rows {
        let hmac: Vec<u8> = row.get("key_hmac");
        assert!(
            !hmac.windows(8).any(|w| w == b"sentinel"),
            "raw account name found in key_hmac"
        );
    }

    // After window expiry, bounded pruning reclaims expired keys and admits new key.
    sleep(Duration::from_millis(320)).await;
    let admitted = limiter
        .reserve(RateKey::client(overflow_ip), Class::Upload)
        .await
        .unwrap();
    admitted.release().await.unwrap();
}

#[sqlx::test]
async fn ipv6_bucketing_and_domain_separation(pool: PgPool) {
    let cfg = LimitConfig {
        login_attempts: 2,
        account_login_attempts: 1,
        ..test_config()
    };
    let limiter = Limiter::new(pool, cfg);

    // Two IPv6 addresses in the same /64 share one client bucket; mapped IPv4 matches IPv4.
    let v6_a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0, 0, 0, 1));
    let v6_b = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 0xffff, 0, 0, 9));
    let v6_other = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 3, 0, 0, 0, 1));

    limiter
        .reserve(RateKey::client(v6_a), Class::Login)
        .await
        .unwrap();
    limiter
        .reserve(RateKey::client(v6_b), Class::Login)
        .await
        .unwrap();
    assert!(matches!(
        limiter.reserve(RateKey::client(v6_a), Class::Login).await,
        Err(LimitError::ClientRateLimited { .. })
    ));
    // Different /64 still admitted.
    limiter
        .reserve(RateKey::client(v6_other), Class::Login)
        .await
        .unwrap();

    // Same IPv6 /64 still has independent Upload, ExpensiveWork, and Fetch classes.
    let p_up = limiter
        .reserve(RateKey::client(v6_a), Class::Upload)
        .await
        .unwrap();
    let p_work = limiter
        .reserve(RateKey::client(v6_a), Class::ExpensiveWork)
        .await
        .unwrap();
    let p_fetch = limiter
        .reserve(RateKey::client(v6_a), Class::Fetch)
        .await
        .unwrap();
    p_up.release().await.unwrap();
    p_work.release().await.unwrap();
    p_fetch.release().await.unwrap();

    // Account login bucket is separate from client login bucket.
    limiter
        .reserve(RateKey::account("alice"), Class::Login)
        .await
        .unwrap();
    assert!(matches!(
        limiter
            .reserve(RateKey::account("alice"), Class::Login)
            .await,
        Err(LimitError::ClientRateLimited { .. })
    ));
}

#[sqlx::test]
async fn tiny_frames_batching_and_db_loss(pool: PgPool) {
    let cfg = LimitConfig {
        upload_bytes_per_hour: 4096,
        charge_block_bytes: 2048,
        ..test_config()
    };
    let limiter = Limiter::new(pool.clone(), cfg);
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77));

    let mut permit = limiter
        .reserve(RateKey::client(ip), Class::Upload)
        .await
        .unwrap();
    // First tiny frame acquires one bounded increment (2048 bytes).
    permit.charge(1).await.unwrap();
    let xmin_after_first: String = sqlx::query_scalar("SELECT xmin::text FROM fhost.rate_windows")
        .fetch_one(&pool)
        .await
        .unwrap();

    // 999 more 1-byte frames require zero SQL round trips.
    for _ in 0..999 {
        permit.charge(1).await.unwrap();
    }
    let xmin_after_1000: String = sqlx::query_scalar("SELECT xmin::text FROM fhost.rate_windows")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        xmin_after_first, xmin_after_1000,
        "tiny frames within charge_block_bytes must not hit PostgreSQL per frame"
    );

    // Release settles unused credit (2048 - 1000 = 1048), leaving exact 1000 attempted bytes.
    permit.release().await.unwrap();
    let recorded_bytes: i64 = sqlx::query_scalar("SELECT bytes FROM fhost.rate_windows")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(recorded_bytes, 1000);

    // Database loss fails closed.
    pool.close().await;
    assert_eq!(
        limiter
            .reserve(RateKey::client(ip), Class::Upload)
            .await
            .err(),
        Some(LimitError::Unavailable)
    );
}

#[sqlx::test]
async fn concurrent_prune_charge_and_release_no_deadlock(pool_a: PgPool) {
    let pool_b = second_pool(&pool_a).await;
    let cfg = LimitConfig {
        uploads_per_client: 4,
        uploads_global: 32,
        upload_starts_per_hour: 1000,
        upload_bytes_per_hour: 100_000,
        upload_window: Duration::from_millis(40),
        upload_lease_ttl: Duration::from_millis(40),
        charge_block_bytes: 32,
        prune_batch: 4,
        ..test_config()
    };
    let limiter_a = Limiter::new(pool_a, cfg.clone());
    let limiter_b = Limiter::new(pool_b.clone(), cfg);

    // Rapidly race reserve (lock_scope + prune_scope) against charge() and release()
    // across expired and active windows/leases on two independent pools.
    for round in 0..16u8 {
        let mut active = Vec::new();
        for i in 0..4u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, (round % 4) * 4 + i + 1));
            if let Ok(p) = limiter_a.reserve(RateKey::client(ip), Class::Upload).await {
                active.push(p);
            }
        }
        sleep(Duration::from_millis(45)).await;

        let futs = active.into_iter().enumerate().map(|(idx, mut permit)| {
            let limiter_b = limiter_b.clone();
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, idx as u8 + 1));
            async move {
                let r1 = async {
                    let _ = permit.charge(16).await;
                    let _ = permit.release().await;
                };
                let r2 = async {
                    if let Ok(p) = limiter_b.reserve(RateKey::client(ip), Class::Upload).await {
                        let _ = p.release().await;
                    }
                };
                tokio::join!(r1, r2);
            }
        });
        timeout(WAIT, futures_util::future::join_all(futs))
            .await
            .expect("concurrent prune/charge/release must not deadlock");
    }

    // Confirm both pools remain healthy and never hit a deadlock error.
    let final_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
    let p = limiter_a
        .reserve(RateKey::client(final_ip), Class::Upload)
        .await
        .unwrap();
    p.release().await.unwrap();
    pool_b.close().await;
}

async fn login_starts(pool: &PgPool) -> Vec<i32> {
    sqlx::query_scalar("SELECT starts FROM fhost.rate_windows ORDER BY expires_at, starts")
        .fetch_all(pool)
        .await
        .unwrap()
}

#[sqlx::test]
async fn refund_returns_only_its_own_window(pool: PgPool) {
    let limiter = Limiter::new(pool.clone(), test_config());
    let charge = || limiter.reserve(RateKey::account("alice"), Class::Login);
    let reset = async || {
        sqlx::query("TRUNCATE fhost.rate_windows")
            .execute(&pool)
            .await
            .unwrap();
    };
    // One failure is on record, so exactly one more attempt fits.
    let one_left = async || {
        charge().await.unwrap();
        assert!(matches!(
            charge().await,
            Err(LimitError::ClientRateLimited { .. })
        ));
    };

    // Key rotation between charge and refund: the failure under the new key still counts.
    let success = charge().await.unwrap();
    limiter.rotate().await.unwrap();
    let _failure = charge().await.unwrap();
    success.refund().await.unwrap();
    assert_eq!(login_starts(&pool).await, [0, 1]);
    one_left().await;

    // The window expires between charge and refund: the new window keeps its failure.
    reset().await;
    let success = charge().await.unwrap();
    sqlx::query("UPDATE fhost.rate_windows SET expires_at = clock_timestamp()")
        .execute(&pool)
        .await
        .unwrap();
    let _failure = charge().await.unwrap();
    success.refund().await.unwrap();
    assert_eq!(login_starts(&pool).await, [1]);
    one_left().await;

    // A window that vanished (database crash) is not recreated or driven below zero.
    reset().await;
    let success = charge().await.unwrap();
    reset().await;
    success.refund().await.unwrap();
    assert!(login_starts(&pool).await.is_empty());

    // Successes leave no window behind for later failures to inherit.
    charge().await.unwrap().refund().await.unwrap();
    let ended: bool = sqlx::query_scalar(
        "SELECT bool_and(expires_at <= clock_timestamp()) FROM fhost.rate_windows",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(ended);
}

#[sqlx::test]
async fn keep_alive_renews_idle_permit_until_dropped(pool: PgPool) {
    let cfg = LimitConfig {
        uploads_per_client: 1,
        uploads_global: 1,
        upload_lease_ttl: Duration::from_millis(180),
        ..test_config()
    };
    let limiter = Limiter::new(pool.clone(), cfg);
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88));
    let permit = limiter
        .reserve(RateKey::client(ip), Class::Upload)
        .await
        .unwrap();
    let keep = permit.keep_alive().expect("upload permit has lease");

    // Longer than 180ms TTL without any charge() or renew() calls: slot stays held.
    sleep(Duration::from_millis(300)).await;
    assert!(matches!(
        limiter.reserve(RateKey::client(ip), Class::Upload).await,
        Err(LimitError::ClientRateLimited { .. })
    ));

    // Dropping keep_alive stops renewal, so the lease expires after TTL.
    drop(keep);
    sleep(Duration::from_millis(250)).await;
    let next = limiter
        .reserve(RateKey::client(ip), Class::Upload)
        .await
        .unwrap();
    next.release().await.unwrap();
    permit.release().await.unwrap();
}

/// A reservation reads the clock before it can see the row a concurrent refund is emptying.
/// Its charge must still open a live window rather than join the one being ended.
#[sqlx::test]
async fn refund_racing_a_charge_does_not_lose_it(pool: PgPool) {
    let cfg = LimitConfig {
        account_login_attempts: 2,
        ..test_config()
    };
    let limiter = Limiter::new(pool.clone(), cfg);
    let success = limiter
        .reserve(RateKey::account("alice"), Class::Login)
        .await
        .unwrap();
    let waiting = async |count: i64| {
        let queued = async {
            while sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM pg_stat_activity
                 WHERE datname = current_database() AND wait_event_type = 'Lock'",
            )
            .fetch_one(&pool)
            .await
            .unwrap()
                < count
            {
                sleep(Duration::from_millis(10)).await;
            }
        };
        timeout(WAIT, queued).await.expect("writers never queued");
    };

    // Queue the refund, then the next charge, behind one writer of the row, so that the
    // refund computes its new values after the charge has read the clock.
    let mut blocker = pool.begin().await.unwrap();
    sqlx::query("UPDATE fhost.rate_windows SET bytes = bytes")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let refund = tokio::spawn(success.refund());
    waiting(1).await;
    let failure = tokio::spawn({
        let limiter = limiter.clone();
        async move {
            limiter
                .reserve(RateKey::account("alice"), Class::Login)
                .await
        }
    });
    waiting(2).await;
    blocker.commit().await.unwrap();
    refund.await.unwrap().unwrap();
    let _failure = failure.await.unwrap().unwrap();

    limiter
        .reserve(RateKey::account("alice"), Class::Login)
        .await
        .unwrap();
    assert!(matches!(
        limiter
            .reserve(RateKey::account("alice"), Class::Login)
            .await,
        Err(LimitError::ClientRateLimited { .. })
    ));
}
