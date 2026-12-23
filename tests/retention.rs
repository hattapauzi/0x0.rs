use zero_host::retention::{InvalidPolicy, Retention, later};

#[test]
fn cubic_deadlines() {
    assert_eq!(
        Retention::default().deadline(0, 268435456, 536870912),
        Ok(Some(6_210_000_000))
    );
    assert_eq!(
        Retention::default().deadline(0, 536870912, 536870912),
        Ok(Some(2_592_000_000))
    );
    assert_eq!(
        Retention::default().deadline(0, 1, 536870912),
        Ok(Some(31_535_999_838))
    );
    let deadlines: Vec<_> = (1..=8)
        .map(|size| Retention::default().deadline(0, size, 8).unwrap().unwrap())
        .collect();
    assert!(deadlines.windows(2).all(|pair| pair[0] > pair[1]));
}

#[test]
fn fixed_and_permanent_deadlines() {
    assert_eq!(
        Retention::Fixed { days: 7 }.deadline(42, 1, 8),
        Ok(Some(604_800_042))
    );
    assert_eq!(Retention::Permanent.deadline(i64::MAX, 1, 8), Ok(None));
}

#[test]
fn invalid_policy() {
    for policy in [
        Retention::default(),
        Retention::Fixed { days: 7 },
        Retention::Permanent,
    ] {
        for (size, limit) in [(1, 0), (0, 8), (9, 8)] {
            assert_eq!(policy.deadline(0, size, limit), Err(InvalidPolicy));
        }
    }
    for policy in [
        Retention::Dynamic {
            min_days: 2,
            max_days: 1,
        },
        Retention::Dynamic {
            min_days: 0,
            max_days: 1,
        },
        Retention::Fixed { days: 0 },
    ] {
        assert_eq!(policy.deadline(0, 1, 8), Err(InvalidPolicy));
    }
    assert_eq!(
        Retention::Fixed { days: 1 }.deadline(i64::MAX, 1, 8),
        Err(InvalidPolicy)
    );
    assert_eq!(
        Retention::default().deadline(i64::MAX, 1, 8),
        Err(InvalidPolicy)
    );
}

#[test]
fn reuse_only_extends() {
    assert_eq!(later(Some(41), Some(42)), Some(42));
    assert_eq!(later(Some(42), Some(41)), Some(42));
    assert_eq!(later(Some(42), Some(42)), Some(42));
    assert_eq!(later(None, Some(42)), None);
    assert_eq!(later(Some(42), None), None);
    assert_eq!(later(None, None), None);
}
