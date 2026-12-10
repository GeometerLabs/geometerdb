// Purpose: Datomic/XTDB-style bitemporal visibility algebra (ADR 0004).
// Architectural layer: crates/geometerdb-core (pure deterministic kernel).

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Open-ended timestamp sentinel representing infinity (`2^53 - 1`, IEEE-754 / RFC 8785 safe
/// integer so JavaScript, TypeScript, Python, Go, and Rust JSON parsers round-trip receipts
/// byte-for-byte without float64 rounding; ~year 285,422,891 AD).
pub const INFINITY_TS: i64 = 9_007_199_254_740_991;

/// Half-open bitemporal interval `[valid_from, valid_to) × [recorded_at, superseded_at)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BitemporalWindow {
    pub valid_from: i64,
    pub valid_to: i64,
    pub recorded_at: i64,
    pub superseded_at: i64,
}

impl BitemporalWindow {
    /// Construct an active (un-superseded) bitemporal window.
    pub fn active(valid_from: i64, valid_to: i64, recorded_at: i64) -> Self {
        Self {
            valid_from,
            valid_to,
            recorded_at,
            superseded_at: INFINITY_TS,
        }
    }
}

/// Point-in-time query coordinate over valid time (`as_of`) and optional transaction time (`recorded_as_of`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TemporalQuery {
    pub as_of: i64,
    pub recorded_as_of: Option<i64>,
}

/// Validation errors for malformed bitemporal intervals.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BitemporalError {
    #[error("invalid valid-time window: valid_from ({valid_from}) must be < valid_to ({valid_to})")]
    InvalidValidWindow { valid_from: i64, valid_to: i64 },
    #[error(
        "invalid transaction-time window: recorded_at ({recorded_at}) must be <= superseded_at ({superseded_at})"
    )]
    InvalidTransactionWindow { recorded_at: i64, superseded_at: i64 },
}

/// Validate that a bitemporal window is well-formed (`valid_from < valid_to` and `recorded_at <= superseded_at`).
pub fn validate_window(window: &BitemporalWindow) -> Result<(), BitemporalError> {
    if window.valid_from >= window.valid_to {
        return Err(BitemporalError::InvalidValidWindow {
            valid_from: window.valid_from,
            valid_to: window.valid_to,
        });
    }
    if window.recorded_at > window.superseded_at {
        return Err(BitemporalError::InvalidTransactionWindow {
            recorded_at: window.recorded_at,
            superseded_at: window.superseded_at,
        });
    }
    Ok(())
}

/// Pure bitemporal visibility predicate (ADR 0004).
///
/// Fails closed (`false`) if the window itself is malformed.
/// - Valid time: `valid_from <= as_of < valid_to`
/// - Transaction time:
///   - `recorded_as_of == None`: `superseded_at == INFINITY_TS`
///   - `recorded_as_of == Some(t)`: `recorded_at <= t < superseded_at`
pub fn is_visible(window: &BitemporalWindow, query: &TemporalQuery) -> bool {
    if validate_window(window).is_err() {
        return false;
    }
    let valid_ok = window.valid_from <= query.as_of && query.as_of < window.valid_to;
    if !valid_ok {
        return false;
    }
    match query.recorded_as_of {
        None => window.superseded_at == INFINITY_TS,
        Some(t) => window.recorded_at <= t && t < window.superseded_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_and_historical_replay_visibility() {
        // Policy v1 valid Jan(100)..Jul(700), recorded Jan(100), superseded Jul(700).
        let v1 = BitemporalWindow {
            valid_from: 100,
            valid_to: 700,
            recorded_at: 100,
            superseded_at: 700,
        };
        // Policy v2 valid Jul(700)..INF, recorded Jul(700), active.
        let v2 = BitemporalWindow::active(700, INFINITY_TS, 700);

        // Live query in August (800): only v2 visible.
        let live_aug = TemporalQuery {
            as_of: 800,
            recorded_as_of: None,
        };
        assert!(!is_visible(&v1, &live_aug));
        assert!(is_visible(&v2, &live_aug));

        // Audit replay for a May (500) incident as known in May (500): only v1 visible.
        let audit_may = TemporalQuery {
            as_of: 500,
            recorded_as_of: Some(500),
        };
        assert!(is_visible(&v1, &audit_may));
        assert!(!is_visible(&v2, &audit_may));

        // Half-open boundary checks at exact endpoints.
        assert!(is_visible(
            &v1,
            &TemporalQuery {
                as_of: 100,
                recorded_as_of: Some(100),
            }
        ));
        assert!(!is_visible(
            &v1,
            &TemporalQuery {
                as_of: 700,
                recorded_as_of: Some(500),
            }
        ));
        assert!(!is_visible(
            &v1,
            &TemporalQuery {
                as_of: 500,
                recorded_as_of: Some(700),
            }
        ));
    }

    #[test]
    fn malformed_windows_fail_validation_and_close() {
        let bad_valid = BitemporalWindow {
            valid_from: 200,
            valid_to: 200,
            recorded_at: 100,
            superseded_at: INFINITY_TS,
        };
        assert!(matches!(
            validate_window(&bad_valid),
            Err(BitemporalError::InvalidValidWindow { .. })
        ));
        assert!(!is_visible(
            &bad_valid,
            &TemporalQuery {
                as_of: 200,
                recorded_as_of: None
            }
        ));

        let bad_tx = BitemporalWindow {
            valid_from: 100,
            valid_to: 300,
            recorded_at: 500,
            superseded_at: 400,
        };
        assert!(matches!(
            validate_window(&bad_tx),
            Err(BitemporalError::InvalidTransactionWindow { .. })
        ));
        assert!(!is_visible(
            &bad_tx,
            &TemporalQuery {
                as_of: 200,
                recorded_as_of: Some(450)
            }
        ));
    }
}
