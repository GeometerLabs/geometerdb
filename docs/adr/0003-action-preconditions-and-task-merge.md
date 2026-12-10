# ADR 0003 — Action-Time Preconditions (`ActionReceipt`) and Task-Scoped Re-Validated Merge

**Date:** 2026-12-10
**Status:** Accepted — Public alpha (v0.1.0-alpha, Apache-2.0)

## Context

Existing governed-context engines (such as Zep Context Lake) stop at the retrieval boundary and leave external tool authorization and commit-time validation to the application. Meanwhile, an agent taking a real business action (e.g., issuing a ₹5,000 billing credit) faces two gaps:
1. **Read-to-Action TOCTOU gap:** Policy rules, customer balances, or employee delegations can change between retrieval and downstream tool execution. A valid signed `ContextReceipt` of the read does not prevent a stale write.
2. **Untrusted Agent Write gap:** Agents reading tickets, emails, or chats need a way to record claims and propose updates without overwriting `world` truth or bypassing revoked permissions. Full copy-on-write database cloning (Neon/Turso style) is overkill when what enterprises actually need is a **re-validated merge gate**.

## Decision

1. **First-class Action Preconditions & Commit Receipts (`prepare_action` + `commit_action_outcome`):**
   - `prepare_action` returns authorized facts, a signed `ContextReceipt`, `acl_revision`, `taxonomy_snapshot_id`, a short `valid_until_ms` TTL, and explicit `ActionPrecondition` entries (`fact_id`, `fact_digest`, `entity_id`, `predicate`, `expected_valid_from`, `expected_recorded_at`, optional `external_version_token`).
   - Downstream tools enforce those preconditions atomically inside their own transaction (SQL `WHERE version = ...`, HTTP `If-Match`, or billing ledger CAS) and call `commit_action_outcome`.
   - GeometerDB re-checks `acl_revision`, precondition freshness, and TTL, logs the commit result into `action_commits` + `audit_chain`, and issues a signed **`ActionReceipt`** (`kind = "action_receipt"`) cryptographically linked to `context_receipt_hash`.
   - **Strict honesty rule for legacy targets:** When a downstream system cannot enforce conditional writes, `commit_action_outcome` MUST record `source_enforcement_mode = AdvisoryOnly` and outcome `CommittedUnconditionalWarning` (never silently marking it as CAS-enforced), and `geometerdb-verify` surfaces that boundary prominently.
2. **Task-Scoped Proposed Writes & Re-Validated Merge (`open_task` / `propose_write` / `merge_task`):**
   - Agents open a task bound to `(task_id, base_snapshot_id, base_acl_revision)` and attach sourced proposals (`episode_sha256`, `span_start..span_end`).
   - Proposals never mutate `world` directly.
   - `merge_task` re-validates live permissions, delegation status, and source fact versions against `base_snapshot_id`, deterministically classifying each proposal as `Accepted`, `RejectedStale`, `RejectedRevoked`, or `Quarantined` (for human review).
   - Full queryable copy-on-write multi-branch forks remain deferred (`GDB-D3`) until pilot customers require parallel multi-branch simulations.

## Consequences

- Closes the exact read-to-action gap left open by general memory and context-lake competitors.
- Enables sub-second disputed-action reconstruction (`geometerdb explain-action`) backed by offline-verifiable `ContextReceipt` + `ActionReceipt` pairs.
- Gives agents a safe write loop that respects revocations and policy updates without the operational complexity of full CoW database forks.
