// Purpose: Five-tier authority lattice and protected namespace enforcement (ADR 0003).
// Architectural layer: crates/geometerdb-core (pure deterministic kernel).

use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};

use crate::epistemic::EpistemicPlane;

/// Five-tier authority lattice ordered strictly from least authoritative (0) to most (4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum AuthorityTier {
    /// Rank 0: direct user chat claim or agent scratchpad note.
    UserClaim = 0,
    /// Rank 1: single-pass LLM/NLP extraction from ingested episodes.
    ExtractedProposed = 1,
    /// Rank 2: verified deterministic computation, Guard outcome, or ETC rule fold.
    DeterministicRule = 2,
    /// Rank 3: quarantine promotion or explicit human operator curation.
    HumanApproved = 3,
    /// Rank 4: authoritative enterprise DB, ERP, CRM, or signed taxonomy bundle.
    Supplied = 4,
}

impl AuthorityTier {
    /// Numeric lattice rank (`0..=4`).
    pub fn rank(&self) -> u8 {
        *self as u8
    }

    /// Construct from numeric rank (`0..=4`), returning `None` for out-of-range values.
    pub fn from_rank(rank: u8) -> Option<Self> {
        match rank {
            0 => Some(Self::UserClaim),
            1 => Some(Self::ExtractedProposed),
            2 => Some(Self::DeterministicRule),
            3 => Some(Self::HumanApproved),
            4 => Some(Self::Supplied),
            _ => None,
        }
    }

    /// Canonical snake_case identifier.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::UserClaim => "user_claim",
            Self::ExtractedProposed => "extracted_proposed",
            Self::DeterministicRule => "deterministic_rule",
            Self::HumanApproved => "human_approved",
            Self::Supplied => "supplied",
        }
    }
}

/// Default enterprise protected predicate namespaces (ADR 0003).
pub const DEFAULT_PROTECTED_NAMESPACES: &[&str] = &[
    "taxonomy.*",
    "rbac.*",
    "pricing.*",
    "billing.*",
    "policy.*",
];

/// Compiled glob matcher for protected predicate namespaces that refuse tier 0–1 writes outright.
#[derive(Debug, Clone)]
pub struct ProtectedNamespaces {
    patterns: Vec<String>,
    matcher: GlobSet,
}

impl ProtectedNamespaces {
    /// Build the default enterprise protected namespace set.
    pub fn default_enterprise() -> Self {
        Self::from_patterns(DEFAULT_PROTECTED_NAMESPACES.iter().copied())
            .expect("default enterprise protected namespace globs are valid")
    }

    /// Compile a custom set of glob patterns.
    pub fn from_patterns<I, S>(patterns: I) -> Result<Self, globset::Error>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut builder = GlobSetBuilder::new();
        let mut stored = Vec::new();
        for pat in patterns {
            let s = pat.into();
            builder.add(Glob::new(&s)?);
            stored.push(s);
        }
        Ok(Self {
            patterns: stored,
            matcher: builder.build()?,
        })
    }

    /// Returns `true` if `predicate` matches any protected namespace pattern.
    pub fn is_protected(&self, predicate: &str) -> bool {
        self.matcher.is_match(predicate)
    }

    /// Return the configured glob patterns.
    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }
}

impl Default for ProtectedNamespaces {
    fn default() -> Self {
        Self::default_enterprise()
    }
}

/// Returns `true` iff `fact_tier` satisfies the caller's minimum authority threshold.
pub fn min_authority_allows(fact_tier: AuthorityTier, min_required: AuthorityTier) -> bool {
    fact_tier >= min_required
}

/// Verbatim ADR 0003 authority-to-plane direct write matrix.
///
/// - `Supplied (4)`: `world`
/// - `HumanApproved (3)`: `world`, `observation`
/// - `DeterministicRule (2)`: `experience`, `observation`, `world` (derived predicates only)
/// - `ExtractedProposed (1)`: `opinion`, `observation` (targeting `world` routes through Guard)
/// - `UserClaim (0)`: `opinion` only
pub fn plane_allowed_for_tier(
    tier: AuthorityTier,
    plane: EpistemicPlane,
    is_derived_world: bool,
) -> bool {
    match tier {
        AuthorityTier::Supplied => matches!(plane, EpistemicPlane::World),
        AuthorityTier::HumanApproved => {
            matches!(plane, EpistemicPlane::World | EpistemicPlane::Observation)
        }
        AuthorityTier::DeterministicRule => match plane {
            EpistemicPlane::Experience | EpistemicPlane::Observation => true,
            EpistemicPlane::World => is_derived_world,
            EpistemicPlane::Opinion => false,
        },
        AuthorityTier::ExtractedProposed => {
            matches!(plane, EpistemicPlane::Opinion | EpistemicPlane::Observation)
        }
        AuthorityTier::UserClaim => matches!(plane, EpistemicPlane::Opinion),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_ordering_and_rank_roundtrip() {
        let tiers = [
            AuthorityTier::UserClaim,
            AuthorityTier::ExtractedProposed,
            AuthorityTier::DeterministicRule,
            AuthorityTier::HumanApproved,
            AuthorityTier::Supplied,
        ];
        for (i, &tier) in tiers.iter().enumerate() {
            assert_eq!(tier.rank(), i as u8);
            assert_eq!(AuthorityTier::from_rank(i as u8), Some(tier));
        }
        assert_eq!(AuthorityTier::from_rank(5), None);
        assert!(AuthorityTier::Supplied > AuthorityTier::HumanApproved);
        assert!(min_authority_allows(
            AuthorityTier::Supplied,
            AuthorityTier::HumanApproved
        ));
        assert!(!min_authority_allows(
            AuthorityTier::ExtractedProposed,
            AuthorityTier::HumanApproved
        ));
    }

    #[test]
    fn protected_namespaces_match_expected_predicates() {
        let ns = ProtectedNamespaces::default_enterprise();
        assert!(ns.is_protected("pricing.discount_pct"));
        assert!(ns.is_protected("billing.iban"));
        assert!(ns.is_protected("rbac.role_grant"));
        assert!(ns.is_protected("policy.refund_limit"));
        assert!(ns.is_protected("taxonomy.parent"));
        assert!(!ns.is_protected("customer.preference"));
        assert!(!ns.is_protected("ticket.credit_status"));
    }

    #[test]
    fn plane_allowed_matches_adr_0003_table() {
        use AuthorityTier::*;
        use EpistemicPlane::*;

        assert!(plane_allowed_for_tier(Supplied, World, false));
        assert!(!plane_allowed_for_tier(Supplied, Opinion, false));

        assert!(plane_allowed_for_tier(HumanApproved, World, false));
        assert!(plane_allowed_for_tier(HumanApproved, Observation, false));
        assert!(!plane_allowed_for_tier(HumanApproved, Experience, false));

        assert!(plane_allowed_for_tier(DeterministicRule, Experience, false));
        assert!(plane_allowed_for_tier(DeterministicRule, Observation, false));
        assert!(plane_allowed_for_tier(DeterministicRule, World, true));
        assert!(!plane_allowed_for_tier(DeterministicRule, World, false));

        assert!(plane_allowed_for_tier(ExtractedProposed, Opinion, false));
        assert!(plane_allowed_for_tier(ExtractedProposed, Observation, false));
        assert!(!plane_allowed_for_tier(ExtractedProposed, World, false));

        assert!(plane_allowed_for_tier(UserClaim, Opinion, false));
        assert!(!plane_allowed_for_tier(UserClaim, World, false));
        assert!(!plane_allowed_for_tier(UserClaim, Experience, false));
    }
}
