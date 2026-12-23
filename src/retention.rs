use num_bigint::BigUint;

const DAY_MS: u32 = 86_400_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retention {
    Dynamic { min_days: u32, max_days: u32 },
    Fixed { days: u32 },
    Permanent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidPolicy;

impl Default for Retention {
    fn default() -> Self {
        Self::Dynamic {
            min_days: 30,
            max_days: 365,
        }
    }
}

impl Retention {
    /// Calculates a deadline from the supplied database time. `None` means permanent.
    pub fn deadline(
        self,
        now_ms: i64,
        size: u64,
        limit: u64,
    ) -> Result<Option<i64>, InvalidPolicy> {
        if size == 0 || size > limit {
            return Err(InvalidPolicy);
        }

        let duration_ms = match self {
            Self::Dynamic { min_days, max_days } if min_days > 0 && min_days <= max_days => {
                let denominator = BigUint::from(limit).pow(3);
                let numerator = BigUint::from(limit - size).pow(3)
                    * (u64::from(max_days - min_days) * u64::from(DAY_MS));
                // Adding half the denominator before division rounds positive ties up.
                let extra_ms = (numerator + (&denominator >> 1u32)) / denominator;
                let extra_ms = i64::try_from(extra_ms).map_err(|_| InvalidPolicy)?;
                i64::from(min_days) * i64::from(DAY_MS) + extra_ms
            }
            Self::Fixed { days } if days > 0 => i64::from(days) * i64::from(DAY_MS),
            Self::Permanent => return Ok(None),
            _ => return Err(InvalidPolicy),
        };
        now_ms
            .checked_add(duration_ms)
            .map(Some)
            .ok_or(InvalidPolicy)
    }
}

/// Returns the later deadline, treating `None` as permanent.
pub fn later(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    Some(a?.max(b?))
}
