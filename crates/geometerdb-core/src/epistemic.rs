// Purpose: Four epistemic planes and Guarded Memory Blocks with deterministic token-budget packing (ADR 0003).
// Architectural layer: crates/geometerdb-core (pure deterministic kernel).

use serde::{Deserialize, Serialize};

/// Four mutually exclusive epistemic planes (ADR 0003).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EpistemicPlane {
    /// Objective domain and business facts (contracts, SKU prices, active policies).
    World,
    /// Append-only operational history of agent actions, tool outcomes, and Guard refusals.
    Experience,
    /// Provenance-bound rollups linked to underlying `world` and `experience` fact IDs.
    Observation,
    /// Confidence-scored hypotheses, user preferences, and agent scratchpad notes.
    Opinion,
}

impl EpistemicPlane {
    /// Canonical snake_case plane name.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::World => "world",
            Self::Experience => "experience",
            Self::Observation => "observation",
            Self::Opinion => "opinion",
        }
    }
}

/// Mutability policy for a Guarded Memory Block (ADR 0003).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockMutability {
    /// Agent can read this block, never mutate it.
    ReadOnly,
    /// Agent may update this block strictly inside the `opinion` plane (tier 0) after Guard screening.
    AgentOpinionOnly,
}

/// Declarative specification for a named, token-budgeted Memory Block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryBlockSpec {
    pub name: String,
    pub mutability: BlockMutability,
    pub planes: Vec<EpistemicPlane>,
    pub min_authority: u8,
    pub max_tokens: usize,
    pub ttl_seconds: Option<i64>,
}

/// Standard enterprise Memory Block specifications matching ADR 0003.
pub fn default_enterprise_block_specs() -> Vec<MemoryBlockSpec> {
    vec![
        MemoryBlockSpec {
            name: "active_policy".to_string(),
            mutability: BlockMutability::ReadOnly,
            planes: vec![EpistemicPlane::World],
            min_authority: 3,
            max_tokens: 1024,
            ttl_seconds: None,
        },
        MemoryBlockSpec {
            name: "account_limits".to_string(),
            mutability: BlockMutability::ReadOnly,
            planes: vec![EpistemicPlane::World],
            min_authority: 3,
            max_tokens: 512,
            ttl_seconds: None,
        },
        MemoryBlockSpec {
            name: "customer_record".to_string(),
            mutability: BlockMutability::ReadOnly,
            planes: vec![EpistemicPlane::World, EpistemicPlane::Observation],
            min_authority: 3,
            max_tokens: 1024,
            ttl_seconds: None,
        },
        MemoryBlockSpec {
            name: "past_outcomes".to_string(),
            mutability: BlockMutability::ReadOnly,
            planes: vec![EpistemicPlane::Experience],
            min_authority: 2,
            max_tokens: 768,
            ttl_seconds: None,
        },
        MemoryBlockSpec {
            name: "working_notes".to_string(),
            mutability: BlockMutability::AgentOpinionOnly,
            planes: vec![EpistemicPlane::Opinion],
            min_authority: 0,
            max_tokens: 512,
            ttl_seconds: Some(86_400),
        },
    ]
}

/// Candidate memory entry eligible for deterministic packing into a Memory Block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryBlockEntry {
    pub fact_id: String,
    pub plane: EpistemicPlane,
    pub authority_tier: u8,
    pub priority: i32,
    pub recorded_at: i64,
    pub content: String,
}

/// Rendered token-budgeted Memory Block with exact provenance list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedMemoryBlock {
    pub name: String,
    pub mutability: BlockMutability,
    pub rendered_text: String,
    pub estimated_tokens: usize,
    pub max_tokens: usize,
    pub included_fact_ids: Vec<String>,
    pub truncated_count: usize,
}

/// Deterministic token estimator (conservative max of ceil(bytes/4) and whitespace word count).
pub fn estimate_tokens(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    let byte_est = text.len().div_ceil(4);
    let word_est = text.split_whitespace().count();
    byte_est.max(word_est)
}

/// Deterministically pack eligible entries into a token-budgeted `RenderedMemoryBlock`.
///
/// Eligible entries must match `spec.planes` and `entry.authority_tier >= spec.min_authority`.
/// Ordering is strictly deterministic:
/// `(priority DESC, authority_tier DESC, recorded_at DESC, fact_id ASC)`.
pub fn pack_memory_block(
    spec: &MemoryBlockSpec,
    entries: &[MemoryBlockEntry],
) -> RenderedMemoryBlock {
    let mut eligible: Vec<&MemoryBlockEntry> = entries
        .iter()
        .filter(|e| spec.planes.contains(&e.plane) && e.authority_tier >= spec.min_authority)
        .collect();

    eligible.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| b.authority_tier.cmp(&a.authority_tier))
            .then_with(|| b.recorded_at.cmp(&a.recorded_at))
            .then_with(|| a.fact_id.cmp(&b.fact_id))
    });

    let mut lines: Vec<&str> = Vec::new();
    let mut included_fact_ids: Vec<String> = Vec::new();
    let mut used_tokens: usize = 0;
    let mut truncated_count: usize = 0;

    for entry in eligible {
        let entry_tokens = estimate_tokens(&entry.content).max(1);
        if used_tokens + entry_tokens <= spec.max_tokens {
            used_tokens += entry_tokens;
            lines.push(entry.content.as_str());
            included_fact_ids.push(entry.fact_id.clone());
        } else {
            truncated_count += 1;
        }
    }

    RenderedMemoryBlock {
        name: spec.name.clone(),
        mutability: spec.mutability,
        rendered_text: lines.join("\n"),
        estimated_tokens: used_tokens,
        max_tokens: spec.max_tokens,
        included_fact_ids,
        truncated_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_specs_match_adr_0003() {
        let specs = default_enterprise_block_specs();
        let names: Vec<&str> = specs.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "active_policy",
                "account_limits",
                "customer_record",
                "past_outcomes",
                "working_notes",
            ]
        );
        for spec in &specs {
            if spec.name == "working_notes" {
                assert_eq!(spec.mutability, BlockMutability::AgentOpinionOnly);
                assert_eq!(spec.planes, vec![EpistemicPlane::Opinion]);
                assert_eq!(spec.min_authority, 0);
            } else {
                assert_eq!(spec.mutability, BlockMutability::ReadOnly);
            }
        }
    }

    #[test]
    fn pack_memory_block_respects_budget_plane_and_priority() {
        let spec = MemoryBlockSpec {
            name: "active_policy".into(),
            mutability: BlockMutability::ReadOnly,
            planes: vec![EpistemicPlane::World],
            min_authority: 3,
            max_tokens: 10,
            ttl_seconds: None,
        };

        let entries = vec![
            MemoryBlockEntry {
                fact_id: "f_low_tier".into(),
                plane: EpistemicPlane::World,
                authority_tier: 1,
                priority: 100,
                recorded_at: 200,
                content: "unverified".into(),
            },
            MemoryBlockEntry {
                fact_id: "f_opinion".into(),
                plane: EpistemicPlane::Opinion,
                authority_tier: 4,
                priority: 100,
                recorded_at: 200,
                content: "wrong plane".into(),
            },
            MemoryBlockEntry {
                fact_id: "f_high".into(),
                plane: EpistemicPlane::World,
                authority_tier: 4,
                priority: 10,
                recorded_at: 100,
                content: "Refund cap is 250 EUR.".into(), // 6 tokens
            },
            MemoryBlockEntry {
                fact_id: "f_med".into(),
                plane: EpistemicPlane::World,
                authority_tier: 3,
                priority: 5,
                recorded_at: 150,
                content: "SLA 24h.".into(), // 2 tokens
            },
            MemoryBlockEntry {
                fact_id: "f_overflow".into(),
                plane: EpistemicPlane::World,
                authority_tier: 4,
                priority: 1,
                recorded_at: 99,
                content: "This extra policy line exceeds the remaining budget.".into(),
            },
        ];

        let rendered = pack_memory_block(&spec, &entries);
        assert_eq!(rendered.included_fact_ids, vec!["f_high", "f_med"]);
        assert_eq!(rendered.truncated_count, 1);
        assert!(rendered.estimated_tokens <= spec.max_tokens);
        assert_eq!(rendered.rendered_text, "Refund cap is 250 EUR.\nSLA 24h.");
    }
}
