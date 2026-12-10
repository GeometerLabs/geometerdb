// Purpose: Seven-state typed verification status and verification report types.
// Architectural layer: crates/geometerdb-core (pure deterministic kernel).

use serde::{Deserialize, Serialize};

/// Seven-state typed verification outcome shared across GeometerDB verifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyStatus {
    /// A concrete policy or integrity violation was discovered.
    Finding,
    /// A concrete falsifying witness / tampered artefact was discovered.
    Counterexample,
    /// No violation found within the bounded verification scope.
    BoundedNonFinding,
    /// Verified exhaustively for the formal model / cryptographic statement.
    ProvedForModel,
    /// Verification could not reach a definitive conclusion.
    #[default]
    Unknown,
    /// Verification was explicitly refused (e.g. policy or malformed input gate).
    Refused,
    /// Internal or structural error prevented verification.
    Error,
}

impl VerifyStatus {
    /// Canonical snake_case string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Finding => "finding",
            Self::Counterexample => "counterexample",
            Self::BoundedNonFinding => "bounded_non_finding",
            Self::ProvedForModel => "proved_for_model",
            Self::Unknown => "unknown",
            Self::Refused => "refused",
            Self::Error => "error",
        }
    }

    /// Returns `true` when the verification succeeded (`ProvedForModel` or `BoundedNonFinding`).
    pub fn is_verified(&self) -> bool {
        matches!(self, Self::ProvedForModel | Self::BoundedNonFinding)
    }

    /// Returns `true` when verification detected a violation, refusal, or error.
    pub fn is_failure(&self) -> bool {
        matches!(
            self,
            Self::Finding | Self::Counterexample | Self::Refused | Self::Error
        )
    }
}

/// Aggregated deterministic verification report with counts and boundary disclosures.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VerifyReport {
    pub status: VerifyStatus,
    pub checked: u64,
    pub passed: u64,
    pub quarantined: u64,
    pub refused: u64,
    pub untested_boundaries: Vec<String>,
    pub details: Vec<String>,
}

impl VerifyReport {
    /// Construct a new empty report with the given initial status.
    pub fn new(status: VerifyStatus) -> Self {
        Self {
            status,
            ..Self::default()
        }
    }

    /// Append a human-readable verification detail line.
    pub fn add_detail(&mut self, detail: impl Into<String>) {
        self.details.push(detail.into());
    }

    /// Record an untested boundary explicitly (never silent).
    pub fn add_untested_boundary(&mut self, boundary: impl Into<String>) {
        self.untested_boundaries.push(boundary.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_status_serializes_as_snake_case() {
        let cases = [
            (VerifyStatus::Finding, "\"finding\""),
            (VerifyStatus::Counterexample, "\"counterexample\""),
            (VerifyStatus::BoundedNonFinding, "\"bounded_non_finding\""),
            (VerifyStatus::ProvedForModel, "\"proved_for_model\""),
            (VerifyStatus::Unknown, "\"unknown\""),
            (VerifyStatus::Refused, "\"refused\""),
            (VerifyStatus::Error, "\"error\""),
        ];

        for (status, expected) in cases {
            let json = serde_json::to_string(&status).expect("serialize status");
            assert_eq!(json, expected);
            let roundtrip: VerifyStatus =
                serde_json::from_str(&json).expect("deserialize status");
            assert_eq!(roundtrip, status);
            assert_eq!(format!("\"{}\"", status.as_str()), expected);
        }
    }

    #[test]
    fn verify_report_roundtrip_and_helpers() {
        let mut report = VerifyReport::new(VerifyStatus::ProvedForModel);
        report.checked = 10;
        report.passed = 8;
        report.quarantined = 1;
        report.refused = 1;
        report.add_untested_boundary("external_idp_jwt_jwks");
        report.add_detail("All Ed25519 signatures valid");

        let json = serde_json::to_string(&report).expect("serialize report");
        let parsed: VerifyReport = serde_json::from_str(&json).expect("deserialize report");
        assert_eq!(parsed, report);
        assert!(parsed.status.is_verified());
        assert!(!parsed.status.is_failure());
    }
}
