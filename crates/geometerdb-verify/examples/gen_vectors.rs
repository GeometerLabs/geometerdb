// Purpose: Deterministic shared test vector generator for `vectors/*.json` using Ed25519 seed `[0x42u8; 32]`.
// Architectural layer: crates/geometerdb-verify, standalone zero-dependency offline verifier, Apache-2.0.

use std::env;
use std::fs;
use std::path::PathBuf;

use ed25519_dalek::{Signer, SigningKey};
use serde::Serialize;

use geometerdb_verify::{
    compute_memory_snapshot_id, receipt_chain_hash, sha256_hex, signing_preimage, ContextReceipt,
    ContextReceiptPayload, ErasureReceipt, ErasureReceiptPayload, ReceiptFactEntry,
    SnapshotManifest, SnapshotManifestPayload, KIND_CONTEXT_RECEIPT, KIND_ERASURE_RECEIPT,
    KIND_SNAPSHOT_MANIFEST, PRIVACY_MODE_STANDARD_VPC, SCHEMA_VERSION,
};

const TEST_ED25519_SEED: [u8; 32] = [0x42u8; 32];

fn sign_payload<T: Serialize>(signing_key: &SigningKey, payload: &T) -> (String, String) {
    let preimage = signing_preimage(payload).expect("payload must canonicalize via JCS");
    let sig = signing_key.sign(&preimage);
    let pk_hex = hex::encode(signing_key.verifying_key().to_bytes());
    let sig_hex = hex::encode(sig.to_bytes());
    (pk_hex, sig_hex)
}

fn flip_last_hex_nibble(hex_str: &str) -> String {
    let mut chars: Vec<char> = hex_str.chars().collect();
    if let Some(last) = chars.last_mut() {
        *last = if *last == '0' { '1' } else { '0' };
    }
    chars.into_iter().collect()
}

fn main() {
    let out_dir = env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("vectors")
        });

    fs::create_dir_all(&out_dir).expect("create vectors directory");

    let signing_key = SigningKey::from_bytes(&TEST_ED25519_SEED);

    let taxonomy_snapshot_id = sha256_hex(b"geometer-memory-vector/taxonomy-v1");
    let ep_1 = sha256_hex(b"geometer-memory-vector/episode-1");
    let ep_2 = sha256_hex(b"geometer-memory-vector/episode-2");
    let fact_digest_1 = sha256_hex(b"geometer-memory-vector/fact-1");
    let fact_digest_2 = sha256_hex(b"geometer-memory-vector/fact-2");
    let fact_digest_3 = sha256_hex(b"geometer-memory-vector/fact-3");
    let query_digest_1 = sha256_hex(b"geometer-memory-vector/query-1");
    let query_digest_2 = sha256_hex(b"geometer-memory-vector/query-2");
    let segment_manifest_digest = sha256_hex(b"geometer-memory-vector/segment-manifest-1");
    let subject_digest_hmac = sha256_hex(b"geometer-memory-vector/subject-hmac-sub-418");

    let mut active_fact_digests = vec![
        fact_digest_1.clone(),
        fact_digest_2.clone(),
        fact_digest_3.clone(),
    ];
    active_fact_digests.sort();

    let memory_snapshot_id =
        compute_memory_snapshot_id(&taxonomy_snapshot_id, &active_fact_digests);

    let fact_entry_1 = ReceiptFactEntry {
        fact_id: "fact_0001".to_string(),
        fact_digest: fact_digest_1,
        plane: "world".to_string(),
        authority_tier: 4,
        valid_from: 1765000000,
        valid_to: 1796600000,
        episode_sha256s: vec![ep_1.clone()],
        ppr_hop_path: vec!["ent_org_india".to_string(), "ent_policy_refund".to_string()],
    };
    let fact_entry_2 = ReceiptFactEntry {
        fact_id: "fact_0002".to_string(),
        fact_digest: fact_digest_2,
        plane: "world".to_string(),
        authority_tier: 3,
        valid_from: 1765000000,
        valid_to: 1796600000,
        episode_sha256s: vec![ep_1, ep_2.clone()],
        ppr_hop_path: vec!["ent_org_india".to_string(), "ent_sla_gold".to_string()],
    };
    let proposal_entry = ReceiptFactEntry {
        fact_id: "fact_0003".to_string(),
        fact_digest: fact_digest_3,
        plane: "opinion".to_string(),
        authority_tier: 1,
        valid_from: 1765000000,
        valid_to: 1796600000,
        episode_sha256s: vec![ep_2],
        ppr_hop_path: vec!["ent_pref_contact".to_string()],
    };

    // 1. Valid ContextReceipt (genesis in chain)
    let ctx_payload_1 = ContextReceiptPayload {
        schema_version: SCHEMA_VERSION.to_string(),
        kind: KIND_CONTEXT_RECEIPT.to_string(),
        receipt_id: "rcpt_ctx_0001".to_string(),
        tenant_id: "tenant_acme".to_string(),
        principal_id: "svc_support_agent".to_string(),
        delegated_subject_id: Some("sub_418".to_string()),
        as_of: 1765100000,
        recorded_as_of: 1765100000,
        taxonomy_snapshot_id: taxonomy_snapshot_id.clone(),
        memory_snapshot_id: memory_snapshot_id.clone(),
        prev_receipt_hash: None,
        min_authority: 3,
        planes: vec!["world".to_string()],
        facts: vec![fact_entry_1.clone(), fact_entry_2],
        unverified_proposals: vec![proposal_entry],
        query_digest: query_digest_1,
        privacy_mode: PRIVACY_MODE_STANDARD_VPC.to_string(),
        privacy_note: None,
        sealed_attestation_digest: None,
    };
    let (pk_hex, sig_hex) = sign_payload(&signing_key, &ctx_payload_1);
    let context_receipt_valid = ContextReceipt {
        payload: ctx_payload_1,
        signer_public_key_hex: pk_hex,
        signature_hex: sig_hex,
    };

    // 2. Tampered ContextReceipt (1-nibble modification to facts[0].fact_digest after signing)
    let mut context_receipt_tampered = context_receipt_valid.clone();
    context_receipt_tampered.payload.facts[0].fact_digest =
        flip_last_hex_nibble(&context_receipt_tampered.payload.facts[0].fact_digest);

    // 3. Valid SnapshotManifest
    let manifest_payload = SnapshotManifestPayload {
        schema_version: SCHEMA_VERSION.to_string(),
        kind: KIND_SNAPSHOT_MANIFEST.to_string(),
        tenant_id: "tenant_acme".to_string(),
        taxonomy_snapshot_id: taxonomy_snapshot_id.clone(),
        active_fact_digests,
        memory_snapshot_id: memory_snapshot_id.clone(),
        fact_count: 3,
        segment_manifest_digest,
    };
    let (pk_hex, sig_hex) = sign_payload(&signing_key, &manifest_payload);
    let snapshot_manifest_valid = SnapshotManifest {
        payload: manifest_payload,
        signer_public_key_hex: pk_hex,
        signature_hex: sig_hex,
    };

    // 4. Valid ErasureReceipt (chained to context_receipt_valid)
    let hash_rcpt_0 = receipt_chain_hash(&context_receipt_valid).expect("hash rcpt 0");
    let erasure_payload = ErasureReceiptPayload {
        schema_version: SCHEMA_VERSION.to_string(),
        kind: KIND_ERASURE_RECEIPT.to_string(),
        receipt_id: "rcpt_erase_0001".to_string(),
        tenant_id: "tenant_acme".to_string(),
        subject_digest_hmac,
        request_ref: "dsar-2026-0042".to_string(),
        key_epoch_destroyed: 1,
        erased_at: 1765103600,
        probe_sql_hits: 0,
        probe_bm25_hits: 0,
        probe_vector_hits: 0,
        probe_ppr_hits: 0,
        compaction_completed: true,
        prev_receipt_hash: Some(hash_rcpt_0),
        privacy_mode: PRIVACY_MODE_STANDARD_VPC.to_string(),
        privacy_note: None,
        sealed_attestation_digest: None,
    };
    let (pk_hex, sig_hex) = sign_payload(&signing_key, &erasure_payload);
    let erasure_receipt_valid = ErasureReceipt {
        payload: erasure_payload,
        signer_public_key_hex: pk_hex,
        signature_hex: sig_hex,
    };

    // 5. Valid 3-receipt chain: [context_receipt_valid, erasure_receipt_valid, context_receipt_2]
    let hash_rcpt_1 = receipt_chain_hash(&erasure_receipt_valid).expect("hash rcpt 1");
    let ctx_payload_2 = ContextReceiptPayload {
        schema_version: SCHEMA_VERSION.to_string(),
        kind: KIND_CONTEXT_RECEIPT.to_string(),
        receipt_id: "rcpt_ctx_0002".to_string(),
        tenant_id: "tenant_acme".to_string(),
        principal_id: "svc_support_agent".to_string(),
        delegated_subject_id: None,
        as_of: 1765107200,
        recorded_as_of: 1765107200,
        taxonomy_snapshot_id: taxonomy_snapshot_id.clone(),
        memory_snapshot_id: memory_snapshot_id.clone(),
        prev_receipt_hash: Some(hash_rcpt_1),
        min_authority: 3,
        planes: vec!["world".to_string()],
        facts: vec![fact_entry_1.clone()],
        unverified_proposals: Vec::new(),
        query_digest: query_digest_2.clone(),
        privacy_mode: PRIVACY_MODE_STANDARD_VPC.to_string(),
        privacy_note: None,
        sealed_attestation_digest: None,
    };
    let (pk_hex, sig_hex) = sign_payload(&signing_key, &ctx_payload_2);
    let context_receipt_2 = ContextReceipt {
        payload: ctx_payload_2.clone(),
        signer_public_key_hex: pk_hex,
        signature_hex: sig_hex,
    };

    let chain_valid = serde_json::json!([
        &context_receipt_valid,
        &erasure_receipt_valid,
        &context_receipt_2,
    ]);

    // 6. Broken chain: receipt[2] is validly signed, but points to wrong prev_receipt_hash
    let mut ctx_payload_2_broken = ctx_payload_2;
    ctx_payload_2_broken.prev_receipt_hash = Some("0".repeat(64));
    let (pk_hex, sig_hex) = sign_payload(&signing_key, &ctx_payload_2_broken);
    let context_receipt_2_broken = ContextReceipt {
        payload: ctx_payload_2_broken,
        signer_public_key_hex: pk_hex,
        signature_hex: sig_hex,
    };

    let chain_broken = serde_json::json!([
        &context_receipt_valid,
        &erasure_receipt_valid,
        &context_receipt_2_broken,
    ]);

    write_pretty_json(
        &out_dir.join("context_receipt_valid.json"),
        &context_receipt_valid,
    );
    write_pretty_json(
        &out_dir.join("context_receipt_tampered.json"),
        &context_receipt_tampered,
    );
    write_pretty_json(
        &out_dir.join("snapshot_manifest_valid.json"),
        &snapshot_manifest_valid,
    );
    write_pretty_json(
        &out_dir.join("erasure_receipt_valid.json"),
        &erasure_receipt_valid,
    );
    write_pretty_json(&out_dir.join("receipt_chain_valid.json"), &chain_valid);
    write_pretty_json(&out_dir.join("receipt_chain_broken.json"), &chain_broken);

    println!(
        "Wrote 6 deterministic vectors to {} (signer pubkey: {})",
        out_dir.display(),
        hex::encode(signing_key.verifying_key().to_bytes())
    );
}

fn write_pretty_json<T: Serialize>(path: &PathBuf, value: &T) {
    let mut json = serde_json::to_string_pretty(value).expect("serialize vector");
    json.push('\n');
    fs::write(path, json).expect("write vector file");
}
