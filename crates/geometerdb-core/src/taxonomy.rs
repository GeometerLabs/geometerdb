// Purpose: Exact Ultrametric Prefix Skeleton (ADR 0002) — prefix-free sortable varint codes,
//          deterministic taxonomy compilation, LCA/subtree queries, and root-to-leaf rule folding.
// Architectural layer: crates/geometerdb-core (pure deterministic kernel).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::jcs::to_jcs_bytes;

/// Domain separation prefix for deterministic `taxonomy_snapshot_id` hashing.
pub const TAXONOMY_SNAPSHOT_DOMAIN: &[u8] = b"geometer-taxonomy-snapshot/1\0";

const RANGE_1_MAX: u32 = 127; // 0..=127 (1 byte: 0x00..=0x7F)
const RANGE_2_BASE: u32 = 128;
const RANGE_2_MAX: u32 = RANGE_2_BASE + (1 << 14) - 1; // 128..=16_511 (2 bytes: 0x80..=0xBF)
const RANGE_3_BASE: u32 = RANGE_2_MAX + 1; // 16_512
const RANGE_3_MAX: u32 = RANGE_3_BASE + (1 << 21) - 1; // 16_512..=2_113_663 (3 bytes: 0xC0..=0xDF)
const RANGE_4_BASE: u32 = RANGE_3_MAX + 1; // 2_113_664
const RANGE_4_MAX: u32 = RANGE_4_BASE + (1 << 28) - 1; // 2_113_664..=270_549_119 (4 bytes: 0xE0..=0xEF)

/// Errors emitted while encoding/decoding prefix codes or compiling a taxonomy skeleton.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TaxonomyError {
    #[error("taxonomy cannot be empty")]
    EmptyTaxonomy,
    #[error("duplicate taxonomy node uuid: {0}")]
    DuplicateNode(String),
    #[error("node '{node}' references missing parent '{parent}'")]
    MissingParent { node: String, parent: String },
    #[error("self-loop detected on node '{0}'")]
    SelfLoop(String),
    #[error("cycle detected involving nodes: {0:?}")]
    CycleDetected(Vec<String>),
    #[error("node not found: {0}")]
    NodeNotFound(String),
    #[error("malformed prefix code bytes: {0}")]
    InvalidPrefix(String),
}

/// Exact ultrametric positional prefix code for a rooted taxonomy node (ADR 0002).
///
/// ## Encoding Specification (Self-Delimiting, Prefix-Free, Order-Preserving Varint)
///
/// The root path is empty (`[]`). Each child index `k: u32` along the primary-parent path is
/// encoded using a UTF-8-style leading-tag big-endian variable-length integer:
/// - `0..=127`: 1 byte `0xxxxxxx` (`0x00..=0x7F`)
/// - `128..=16_511`: 2 bytes `10xxxxxx xxxxxxxx` (`0x80..=0xBF`, offset by `128`)
/// - `16_512..=2_113_663`: 3 bytes `110xxxxx ...` (`0xC0..=0xDF`, offset by `16_512`)
/// - `2_113_664..=270_549_119`: 4 bytes `1110xxxx ...` (`0xE0..=0xEF`, offset by `2_113_664`)
/// - `270_549_120..=u32::MAX`: 5 bytes `0xF0` followed by big-endian `u32`
///
/// ### Mathematical Invariants
/// 1. **Prefix-free segments:** Two segments of different lengths always differ in their first
///    byte, so no valid segment can ever be a byte-prefix of another segment.
/// 2. **Exact ancestry via byte-prefix:** `a.is_ancestor_of(b)` holds iff `b.0.starts_with(&a.0)`.
/// 3. **Exact lexicographic B-tree / SQL subtree range:** For any valid code `x`,
///    `lo <= x.0 && hi.map_or(true, |h| x.0 < h)` holds iff `a.is_ancestor_of(&x)`, where
///    `(lo, hi) = a.subtree_range()`.
/// 4. **Order preservation:** For all `i < j`, `encode_segment(i) < encode_segment(j)` byte-wise.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct PrefixCode(pub Vec<u8>);

impl Serialize for PrefixCode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&hex::encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for PrefixCode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct PrefixCodeVisitor;
        impl<'de> serde::de::Visitor<'de> for PrefixCodeVisitor {
            type Value = PrefixCode;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a lowercase hex string or byte array representing a PrefixCode")
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                hex::decode(v).map(PrefixCode).map_err(E::custom)
            }
            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut bytes = Vec::new();
                while let Some(b) = seq.next_element::<u8>()? {
                    bytes.push(b);
                }
                Ok(PrefixCode(bytes))
            }
        }
        deserializer.deserialize_any(PrefixCodeVisitor)
    }
}

impl PrefixCode {
    /// Returns the empty root prefix `[]`.
    pub fn root() -> Self {
        Self(Vec::new())
    }

    /// Returns `true` if this is the root prefix (`[]`).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Borrow the underlying canonical byte slice.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Encode a sequence of child indices into a `PrefixCode`.
    pub fn encode_path(path: &[u32]) -> Self {
        let mut bytes = Vec::with_capacity(path.len());
        for &idx in path {
            encode_segment(idx, &mut bytes);
        }
        Self(bytes)
    }

    /// Append a single child index to produce a child `PrefixCode`.
    pub fn push_child(&self, child_index: u32) -> Self {
        let mut bytes = self.0.clone();
        encode_segment(child_index, &mut bytes);
        Self(bytes)
    }

    /// Decode the `PrefixCode` back into its exact sequence of child indices.
    pub fn decode_path(&self) -> Result<Vec<u32>, TaxonomyError> {
        let mut path = Vec::new();
        let mut pos = 0usize;
        while pos < self.0.len() {
            let (val, len) = decode_segment(&self.0[pos..])?;
            path.push(val);
            pos += len;
        }
        Ok(path)
    }

    /// Exact ancestry check: returns `true` iff `self` is an ancestor of (or equal to) `other`.
    ///
    /// Because every segment encoding is strictly prefix-free, a byte-prefix match on valid
    /// `PrefixCode`s can never terminate inside a multi-byte segment.
    pub fn is_ancestor_of(&self, other: &PrefixCode) -> bool {
        other.0.starts_with(&self.0)
    }

    /// Returns the tree depth (number of varint segments; root has depth `0`).
    pub fn depth(&self) -> usize {
        let mut count = 0usize;
        let mut pos = 0usize;
        while pos < self.0.len() {
            match segment_len(self.0[pos]) {
                Some(len) if pos + len <= self.0.len() => {
                    count += 1;
                    pos += len;
                }
                _ => break,
            }
        }
        count
    }

    /// Exact Lowest Common Ancestor (longest common segment prefix).
    ///
    /// Compares at segment boundaries so two siblings sharing a leading byte (e.g. `128` and
    /// `129`) never produce a truncated mid-segment prefix.
    pub fn lca(&self, other: &PrefixCode) -> PrefixCode {
        let mut pos = 0usize;
        while pos < self.0.len() && pos < other.0.len() {
            let Some(len_a) = segment_len(self.0[pos]) else {
                break;
            };
            let Some(len_b) = segment_len(other.0[pos]) else {
                break;
            };
            if len_a != len_b || pos + len_a > self.0.len() || pos + len_b > other.0.len() {
                break;
            }
            if self.0[pos..pos + len_a] != other.0[pos..pos + len_b] {
                break;
            }
            pos += len_a;
        }
        PrefixCode(self.0[..pos].to_vec())
    }

    /// Exact lexicographic half-open range `[prefix, next_prefix)` for B-tree / SQL subtree scans.
    ///
    /// Returns `(self.0, None)` for the root prefix (matches all nodes) or when no lexicographic
    /// upper bound exists (all `0xFF` bytes).
    pub fn subtree_range(&self) -> (Vec<u8>, Option<Vec<u8>>) {
        let lo = self.0.clone();
        if lo.is_empty() {
            return (lo, None);
        }
        let mut hi = lo.clone();
        while let Some(last) = hi.pop() {
            if last < u8::MAX {
                hi.push(last + 1);
                return (lo, Some(hi));
            }
        }
        (lo, None)
    }

    /// Lowercase hex encoding useful for debugging and SQL/JSON display.
    pub fn to_hex(&self) -> String {
        hex::encode(&self.0)
    }
}

fn segment_len(first_byte: u8) -> Option<usize> {
    if first_byte < 0x80 {
        Some(1)
    } else if first_byte < 0xC0 {
        Some(2)
    } else if first_byte < 0xE0 {
        Some(3)
    } else if first_byte < 0xF0 {
        Some(4)
    } else if first_byte == 0xF0 {
        Some(5)
    } else {
        None
    }
}

fn encode_segment(value: u32, out: &mut Vec<u8>) {
    if value <= RANGE_1_MAX {
        out.push(value as u8);
    } else if value <= RANGE_2_MAX {
        let d = value - RANGE_2_BASE;
        out.push(0x80 | ((d >> 8) as u8));
        out.push((d & 0xFF) as u8);
    } else if value <= RANGE_3_MAX {
        let d = value - RANGE_3_BASE;
        out.push(0xC0 | ((d >> 16) as u8));
        out.push(((d >> 8) & 0xFF) as u8);
        out.push((d & 0xFF) as u8);
    } else if value <= RANGE_4_MAX {
        let d = value - RANGE_4_BASE;
        out.push(0xE0 | ((d >> 24) as u8));
        out.push(((d >> 16) & 0xFF) as u8);
        out.push(((d >> 8) & 0xFF) as u8);
        out.push((d & 0xFF) as u8);
    } else {
        out.push(0xF0);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

fn decode_segment(slice: &[u8]) -> Result<(u32, usize), TaxonomyError> {
    let first = *slice
        .first()
        .ok_or_else(|| TaxonomyError::InvalidPrefix("unexpected end of prefix".into()))?;
    let len = segment_len(first).ok_or_else(|| {
        TaxonomyError::InvalidPrefix(format!("invalid leading byte 0x{:02x}", first))
    })?;
    if slice.len() < len {
        return Err(TaxonomyError::InvalidPrefix(format!(
            "truncated segment: expected {len} bytes, got {}",
            slice.len()
        )));
    }
    let val = match len {
        1 => first as u32,
        2 => {
            let d = (((first & 0x3F) as u32) << 8) | (slice[1] as u32);
            RANGE_2_BASE + d
        }
        3 => {
            let d = (((first & 0x1F) as u32) << 16)
                | ((slice[1] as u32) << 8)
                | (slice[2] as u32);
            RANGE_3_BASE + d
        }
        4 => {
            let d = (((first & 0x0F) as u32) << 24)
                | ((slice[1] as u32) << 16)
                | ((slice[2] as u32) << 8)
                | (slice[3] as u32);
            RANGE_4_BASE + d
        }
        5 => {
            let raw = u32::from_be_bytes([slice[1], slice[2], slice[3], slice[4]]);
            if raw <= RANGE_4_MAX {
                return Err(TaxonomyError::InvalidPrefix(format!(
                    "non-canonical 5-byte encoding for {raw}"
                )));
            }
            raw
        }
        _ => unreachable!(),
    };
    Ok((val, len))
}

/// Uncompiled input descriptor for a taxonomy node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaxonomyNodeInput {
    pub node_uuid: String,
    pub label: String,
    pub parent_uuid: Option<String>,
    #[serde(default)]
    pub secondary_parents: Vec<String>,
    #[serde(default)]
    pub rules: BTreeMap<String, serde_json::Value>,
}

/// Compiled node on the Exact Ultrametric Prefix Skeleton.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaxonomyNode {
    pub node_uuid: String,
    pub label: String,
    pub parent_uuid: Option<String>,
    pub secondary_parents: Vec<String>,
    pub prefix: PrefixCode,
    pub depth: usize,
    pub rules: BTreeMap<String, serde_json::Value>,
}

/// Compiled deterministic taxonomy tree / forest with exact ultrametric prefix operators.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaxonomySkeleton {
    pub taxonomy_snapshot_id: String,
    pub has_virtual_forest_root: bool,
    nodes: BTreeMap<String, TaxonomyNode>,
    prefix_to_uuid: BTreeMap<PrefixCode, String>,
    roots: Vec<String>,
}

impl TaxonomySkeleton {
    /// Compile raw taxonomy nodes into a verified, deterministic ultrametric prefix skeleton.
    ///
    /// Enforces:
    /// - Non-empty input and unique `node_uuid`s
    /// - Zero self-loops (primary or secondary parents)
    /// - All referenced primary and secondary parents exist
    /// - Acyclic primary-parent tree and acyclic full DAG (including secondary parents)
    /// - Deterministic child ordering sorted lexicographically by `node_uuid`
    /// - Single root gets prefix `[]` (depth `0`); multiple roots sit under a virtual forest root
    ///   `[]` with prefixes `[0]`, `[1]`, ... (depth `1`).
    pub fn compile(inputs: Vec<TaxonomyNodeInput>) -> Result<Self, TaxonomyError> {
        if inputs.is_empty() {
            return Err(TaxonomyError::EmptyTaxonomy);
        }

        let mut by_id: BTreeMap<String, TaxonomyNodeInput> = BTreeMap::new();
        for mut item in inputs {
            if by_id.contains_key(&item.node_uuid) {
                return Err(TaxonomyError::DuplicateNode(item.node_uuid));
            }
            // Canonicalize secondary_parents deterministically.
            item.secondary_parents.sort();
            item.secondary_parents.dedup();
            by_id.insert(item.node_uuid.clone(), item);
        }

        // Validate self-loops and parent existence.
        for (id, node) in &by_id {
            if let Some(ref p) = node.parent_uuid {
                if p == id {
                    return Err(TaxonomyError::SelfLoop(id.clone()));
                }
                if !by_id.contains_key(p) {
                    return Err(TaxonomyError::MissingParent {
                        node: id.clone(),
                        parent: p.clone(),
                    });
                }
            }
            for sp in &node.secondary_parents {
                if sp == id {
                    return Err(TaxonomyError::SelfLoop(id.clone()));
                }
                if !by_id.contains_key(sp) {
                    return Err(TaxonomyError::MissingParent {
                        node: id.clone(),
                        parent: sp.clone(),
                    });
                }
            }
        }

        // Validate zero cycles in primary-parent graph AND full DAG (primary + secondary).
        detect_cycles(&by_id)?;

        // Build deterministic primary-parent adjacency lists (children sorted by node_uuid).
        let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut roots: Vec<String> = Vec::new();
        for (id, node) in &by_id {
            match &node.parent_uuid {
                Some(parent) => children.entry(parent.clone()).or_default().push(id.clone()),
                None => roots.push(id.clone()),
            }
        }
        roots.sort();
        for kids in children.values_mut() {
            kids.sort();
        }

        if roots.is_empty() {
            // Every node had a parent, which means a cycle must exist.
            let cycle_nodes: Vec<String> = by_id.keys().cloned().collect();
            return Err(TaxonomyError::CycleDetected(cycle_nodes));
        }

        let has_virtual_forest_root = roots.len() > 1;
        let mut compiled_nodes: BTreeMap<String, TaxonomyNode> = BTreeMap::new();
        let mut prefix_to_uuid: BTreeMap<PrefixCode, String> = BTreeMap::new();

        // Deterministic DFS assignment of PrefixCodes.
        let mut stack: Vec<(String, PrefixCode, usize)> = Vec::new();
        if has_virtual_forest_root {
            for (idx, root_id) in roots.iter().enumerate().rev() {
                let prefix = PrefixCode::encode_path(&[idx as u32]);
                stack.push((root_id.clone(), prefix, 1));
            }
        } else {
            stack.push((roots[0].clone(), PrefixCode::root(), 0));
        }

        while let Some((node_id, prefix, depth)) = stack.pop() {
            let input = &by_id[&node_id];
            if let Some(kids) = children.get(&node_id) {
                for (idx, child_id) in kids.iter().enumerate().rev() {
                    let child_prefix = prefix.push_child(idx as u32);
                    stack.push((child_id.clone(), child_prefix, depth + 1));
                }
            }
            let compiled = TaxonomyNode {
                node_uuid: input.node_uuid.clone(),
                label: input.label.clone(),
                parent_uuid: input.parent_uuid.clone(),
                secondary_parents: input.secondary_parents.clone(),
                prefix: prefix.clone(),
                depth,
                rules: input.rules.clone(),
            };
            prefix_to_uuid.insert(prefix, node_id.clone());
            compiled_nodes.insert(node_id, compiled);
        }

        if compiled_nodes.len() != by_id.len() {
            let unvisited: Vec<String> = by_id
                .keys()
                .filter(|k| !compiled_nodes.contains_key(*k))
                .cloned()
                .collect();
            return Err(TaxonomyError::CycleDetected(unvisited));
        }

        let taxonomy_snapshot_id = compute_taxonomy_snapshot_id(&compiled_nodes);

        Ok(Self {
            taxonomy_snapshot_id,
            has_virtual_forest_root,
            nodes: compiled_nodes,
            prefix_to_uuid,
            roots,
        })
    }

    /// Append a leaf to an already persisted taxonomy. Recompiling all siblings in
    /// lexical order would move existing ACL and fact prefixes onto unrelated branches.
    pub fn append_leaf(&mut self, id: &str, parent: &str) -> Result<(), TaxonomyError> {
        if self.nodes.contains_key(id) {
            return Err(TaxonomyError::DuplicateNode(id.into()));
        }
        let p = self.get(parent).ok_or_else(|| TaxonomyError::NodeNotFound(parent.into()))?;
        let count = self.nodes.values().filter(|n| n.parent_uuid.as_deref() == Some(parent)).count();
        if count > RANGE_4_MAX as usize {
            return Err(TaxonomyError::InvalidPrefix("too many siblings".into()));
        }
        let prefix = p.prefix.push_child(count as u32);
        if self.prefix_to_uuid.contains_key(&prefix) {
            return Err(TaxonomyError::InvalidPrefix("occupied child prefix".into()));
        }
        let leaf = TaxonomyNode {
            node_uuid: id.into(), label: id.into(), parent_uuid: Some(parent.into()),
            secondary_parents: vec![], prefix: prefix.clone(), depth: p.depth + 1, rules: BTreeMap::new(),
        };
        self.prefix_to_uuid.insert(prefix, id.into());
        self.nodes.insert(id.into(), leaf);
        self.taxonomy_snapshot_id = compute_taxonomy_snapshot_id(&self.nodes);
        Ok(())
    }

    /// Look up a compiled node by `node_uuid`.
    pub fn get(&self, node_uuid: &str) -> Option<&TaxonomyNode> {
        self.nodes.get(node_uuid)
    }

    /// Look up a compiled node by its exact `PrefixCode`.
    pub fn get_by_prefix(&self, prefix: &PrefixCode) -> Option<&TaxonomyNode> {
        self.prefix_to_uuid
            .get(prefix)
            .and_then(|id| self.nodes.get(id))
    }

    /// Borrow all compiled nodes keyed by `node_uuid`.
    pub fn nodes(&self) -> &BTreeMap<String, TaxonomyNode> {
        &self.nodes
    }

    /// Return the root `node_uuid` list (length 1 for a single-rooted tree, >1 for a forest).
    pub fn roots(&self) -> &[String] {
        &self.roots
    }

    /// Exact ancestry test: returns `true` iff `ancestor_id` is an ancestor of (or equal to)
    /// `descendant_id` on the primary prefix skeleton.
    pub fn is_ancestor(&self, ancestor_id: &str, descendant_id: &str) -> bool {
        let (Some(a), Some(b)) = (self.nodes.get(ancestor_id), self.nodes.get(descendant_id))
        else {
            return false;
        };
        a.prefix.is_ancestor_of(&b.prefix)
    }

    /// Exact Lowest Common Ancestor `node_uuid`.
    ///
    /// Returns `None` if either node does not exist, or if two nodes belong to disjoint trees
    /// under a virtual forest root.
    pub fn lca(&self, a_id: &str, b_id: &str) -> Option<String> {
        let a = self.nodes.get(a_id)?;
        let b = self.nodes.get(b_id)?;
        let lca_prefix = a.prefix.lca(&b.prefix);
        self.prefix_to_uuid.get(&lca_prefix).cloned()
    }

    /// Depth of a node on the compiled skeleton.
    pub fn depth(&self, node_uuid: &str) -> Option<usize> {
        self.nodes.get(node_uuid).map(|n| n.depth)
    }

    /// Exact subtree membership predicate with optional `max_depth_delta` bound.
    pub fn within_branch(
        &self,
        branch_id: &str,
        candidate_id: &str,
        max_depth_delta: Option<usize>,
    ) -> bool {
        let (Some(branch), Some(cand)) =
            (self.nodes.get(branch_id), self.nodes.get(candidate_id))
        else {
            return false;
        };
        if !branch.prefix.is_ancestor_of(&cand.prefix) {
            return false;
        }
        match max_depth_delta {
            Some(max_delta) => cand.depth.saturating_sub(branch.depth) <= max_delta,
            None => true,
        }
    }

    /// Returns `true` iff `node_id` exists and `min_depth <= depth(node_id) <= max_depth`.
    pub fn specificity_band(&self, node_id: &str, min_depth: usize, max_depth: usize) -> bool {
        self.nodes
            .get(node_id)
            .map(|n| n.depth >= min_depth && n.depth <= max_depth)
            .unwrap_or(false)
    }

    /// Collect the ancestor chain from root down to `node_id` (inclusive).
    pub fn ancestors_root_to_leaf(&self, node_id: &str) -> Option<Vec<&TaxonomyNode>> {
        let mut chain = Vec::new();
        let mut current = self.nodes.get(node_id)?;
        chain.push(current);
        while let Some(ref parent_id) = current.parent_uuid {
            current = self.nodes.get(parent_id)?;
            chain.push(current);
        }
        chain.reverse();
        Some(chain)
    }

    /// Deterministic root-to-leaf rule fold where descendant rule keys override ancestor keys.
    pub fn resolve_effective_rules(
        &self,
        node_id: &str,
    ) -> Option<BTreeMap<String, serde_json::Value>> {
        self.resolve_effective_rules_with_strict_min(node_id, &[])
    }

    /// Deterministic root-to-leaf rule fold supporting strictest-minimum semantics on specified
    /// numeric guard-limit keys (e.g. `max_refund_usd`), while all other keys use descendant
    /// override semantics.
    pub fn resolve_effective_rules_with_strict_min(
        &self,
        node_id: &str,
        strictest_min_keys: &[&str],
    ) -> Option<BTreeMap<String, serde_json::Value>> {
        let chain = self.ancestors_root_to_leaf(node_id)?;
        let strict_set: BTreeSet<&str> = strictest_min_keys.iter().copied().collect();
        let mut folded: BTreeMap<String, serde_json::Value> = BTreeMap::new();

        for node in chain {
            for (key, val) in &node.rules {
                if strict_set.contains(key.as_str()) {
                    if let Some(prev) = folded.get(key) {
                        if let (Some(prev_f), Some(curr_f)) = (prev.as_f64(), val.as_f64()) {
                            if curr_f < prev_f {
                                folded.insert(key.clone(), val.clone());
                            }
                            continue;
                        }
                    }
                }
                folded.insert(key.clone(), val.clone());
            }
        }
        Some(folded)
    }

    /// Enumerate all `node_uuid`s inside `branch_id`'s subtree using the exact `[lo, hi)`
    /// lexicographic range scan on `prefix_to_uuid`.
    pub fn subtree_members(&self, branch_id: &str) -> Vec<String> {
        let Some(branch) = self.nodes.get(branch_id) else {
            return Vec::new();
        };
        let (lo, hi) = branch.prefix.subtree_range();
        let lo_code = PrefixCode(lo);
        let range = match hi {
            Some(hi_bytes) => self
                .prefix_to_uuid
                .range((Bound::Included(lo_code), Bound::Excluded(PrefixCode(hi_bytes)))),
            None => self
                .prefix_to_uuid
                .range((Bound::Included(lo_code), Bound::Unbounded)),
        };
        range.map(|(_, uuid)| uuid.clone()).collect()
    }
}

fn detect_cycles(by_id: &BTreeMap<String, TaxonomyNodeInput>) -> Result<(), TaxonomyError> {
    // 0 = unvisited, 1 = visiting, 2 = visited
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    let mut path: Vec<String> = Vec::new();

    for start in by_id.keys() {
        if *state.get(start.as_str()).unwrap_or(&0) != 0 {
            continue;
        }
        dfs_cycle(start, by_id, &mut state, &mut path)?;
    }
    Ok(())
}

fn dfs_cycle<'a>(
    node_id: &'a str,
    by_id: &'a BTreeMap<String, TaxonomyNodeInput>,
    state: &mut BTreeMap<&'a str, u8>,
    path: &mut Vec<String>,
) -> Result<(), TaxonomyError> {
    state.insert(node_id, 1);
    path.push(node_id.to_string());

    let node = &by_id[node_id];
    let mut parents: Vec<&str> = Vec::new();
    if let Some(ref p) = node.parent_uuid {
        parents.push(p.as_str());
    }
    for sp in &node.secondary_parents {
        parents.push(sp.as_str());
    }

    for p in parents {
        match *state.get(p).unwrap_or(&0) {
            1 => {
                let start_pos = path.iter().position(|x| x == p).unwrap_or(0);
                let mut cycle = path[start_pos..].to_vec();
                cycle.push(p.to_string());
                return Err(TaxonomyError::CycleDetected(cycle));
            }
            0 => dfs_cycle(p, by_id, state, path)?,
            _ => {}
        }
    }

    path.pop();
    state.insert(node_id, 2);
    Ok(())
}

fn compute_taxonomy_snapshot_id(nodes: &BTreeMap<String, TaxonomyNode>) -> String {
    let canonical_records: Vec<serde_json::Value> = nodes
        .values()
        .map(|n| {
            serde_json::json!({
                "node_uuid": n.node_uuid,
                "label": n.label,
                "parent_uuid": n.parent_uuid,
                "secondary_parents": n.secondary_parents,
                "prefix_hex": n.prefix.to_hex(),
                "depth": n.depth,
                "rules": n.rules,
            })
        })
        .collect();
    let payload = serde_json::Value::Array(canonical_records);
    let jcs = to_jcs_bytes(&payload).expect("compiled taxonomy nodes serialize to valid JCS");
    let mut hasher = Sha256::new();
    hasher.update(TAXONOMY_SNAPSHOT_DOMAIN);
    hasher.update(&jcs);
    hex::encode(hasher.finalize().as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn prefix_code_roundtrip_and_strict_order_across_boundaries() {
        let values = [
            0u32,
            1,
            127,
            128,
            129,
            255,
            256,
            16_383,
            16_384,
            16_511,
            16_512,
            100_000,
            2_113_663,
            2_113_664,
            270_549_119,
            270_549_120,
            u32::MAX,
        ];

        let encoded: Vec<PrefixCode> = values
            .iter()
            .map(|&v| PrefixCode::encode_path(&[v]))
            .collect();

        for (v, code) in values.iter().zip(&encoded) {
            assert_eq!(code.decode_path().unwrap(), vec![*v]);
            assert_eq!(code.depth(), 1);
        }

        // Strict lexicographic order preservation.
        for pair in encoded.windows(2) {
            assert!(
                pair[0].as_bytes() < pair[1].as_bytes(),
                "expected {:?} < {:?}",
                pair[0],
                pair[1]
            );
            // Prefix-free: neither segment can be a prefix of the other.
            assert!(!pair[0].is_ancestor_of(&pair[1]));
            assert!(!pair[1].is_ancestor_of(&pair[0]));
        }
    }

    #[test]
    fn prefix_code_subtree_range_and_lca_exactness() {
        let samples = [
            vec![],
            vec![0],
            vec![0, 0],
            vec![0, 127],
            vec![0, 128],
            vec![1],
            vec![1, 127],
            vec![1, 128],
            vec![1, 128, 0],
            vec![1, 128, 16_384],
            vec![1, 129],
            vec![1, 129, 0],
            vec![1, 16_511],
            vec![1, 16_511, 100_000],
            vec![1, 16_512],
            vec![127],
            vec![128],
            vec![128, 1],
            vec![129],
            vec![100_000],
            vec![100_000, 128, 0],
        ];
        let codes: Vec<PrefixCode> = samples.iter().map(|p| PrefixCode::encode_path(p)).collect();

        // Verify subtree_range <=> is_ancestor_of for every pair!
        for a in &codes {
            let (lo, hi) = a.subtree_range();
            for b in &codes {
                let in_range = b.as_bytes() >= lo.as_slice()
                    && hi.as_ref().map_or(true, |h| b.as_bytes() < h.as_slice());
                assert_eq!(
                    in_range,
                    a.is_ancestor_of(b),
                    "range mismatch for a={:?} ({:?}) and b={:?} ({:?})",
                    a.decode_path(),
                    a.to_hex(),
                    b.decode_path(),
                    b.to_hex()
                );
            }
        }

        // Verify LCA does NOT split mid-segment for siblings 128 vs 129!
        let p128 = PrefixCode::encode_path(&[1, 128, 0]);
        let p129 = PrefixCode::encode_path(&[1, 129, 0]);
        assert_eq!(p128.lca(&p129), PrefixCode::encode_path(&[1]));
        assert_eq!(
            PrefixCode::encode_path(&[128]).lca(&PrefixCode::encode_path(&[129])),
            PrefixCode::root()
        );
    }

    #[test]
    fn compile_taxonomy_and_rule_folding() {
        let inputs = vec![
            TaxonomyNodeInput {
                node_uuid: "org".into(),
                label: "Org".into(),
                parent_uuid: None,
                secondary_parents: vec![],
                rules: BTreeMap::from([
                    ("max_refund_usd".into(), json!(500)),
                    ("currency".into(), json!("USD")),
                ]),
            },
            TaxonomyNodeInput {
                node_uuid: "emea".into(),
                label: "EMEA".into(),
                parent_uuid: Some("org".into()),
                secondary_parents: vec![],
                rules: BTreeMap::from([
                    ("max_refund_usd".into(), json!(250)),
                    ("currency".into(), json!("EUR")),
                ]),
            },
            TaxonomyNodeInput {
                node_uuid: "apac".into(),
                label: "APAC".into(),
                parent_uuid: Some("org".into()),
                secondary_parents: vec![],
                rules: BTreeMap::from([("max_refund_usd".into(), json!(1000))]),
            },
            TaxonomyNodeInput {
                node_uuid: "emea_billing".into(),
                label: "EMEA Billing".into(),
                parent_uuid: Some("emea".into()),
                secondary_parents: vec![],
                rules: BTreeMap::from([("max_refund_usd".into(), json!(400))]),
            },
        ];

        let skel = TaxonomySkeleton::compile(inputs.clone()).expect("compile");
        let skel2 = TaxonomySkeleton::compile(inputs.into_iter().rev().collect()).expect("compile");
        assert_eq!(skel.taxonomy_snapshot_id, skel2.taxonomy_snapshot_id);

        assert!(skel.is_ancestor("org", "emea_billing"));
        assert!(skel.is_ancestor("emea", "emea_billing"));
        assert!(!skel.is_ancestor("apac", "emea_billing"));
        assert_eq!(skel.lca("emea_billing", "apac").as_deref(), Some("org"));
        assert!(skel.within_branch("org", "emea_billing", Some(2)));
        assert!(!skel.within_branch("org", "emea_billing", Some(1)));
        assert!(skel.specificity_band("emea_billing", 1, 2));
        assert!(!skel.specificity_band("org", 1, 2));

        let emea_members = skel.subtree_members("emea");
        assert_eq!(emea_members, vec!["emea".to_string(), "emea_billing".to_string()]);

        // Default override fold: descendant wins
        let rules = skel.resolve_effective_rules("emea_billing").unwrap();
        assert_eq!(rules["currency"], json!("EUR"));
        assert_eq!(rules["max_refund_usd"], json!(400));

        // Strictest-min fold: ancestor's 250 cap cannot be loosened to 400
        let strict_rules = skel
            .resolve_effective_rules_with_strict_min("emea_billing", &["max_refund_usd"])
            .unwrap();
        assert_eq!(strict_rules["max_refund_usd"], json!(250));
    }

    #[test]
    fn rejects_self_loops_and_cycles() {
        let self_loop = vec![TaxonomyNodeInput {
            node_uuid: "a".into(),
            label: "A".into(),
            parent_uuid: Some("a".into()),
            secondary_parents: vec![],
            rules: BTreeMap::new(),
        }];
        assert_eq!(
            TaxonomySkeleton::compile(self_loop),
            Err(TaxonomyError::SelfLoop("a".into()))
        );

        let cycle = vec![
            TaxonomyNodeInput {
                node_uuid: "a".into(),
                label: "A".into(),
                parent_uuid: Some("b".into()),
                secondary_parents: vec![],
                rules: BTreeMap::new(),
            },
            TaxonomyNodeInput {
                node_uuid: "b".into(),
                label: "B".into(),
                parent_uuid: Some("a".into()),
                secondary_parents: vec![],
                rules: BTreeMap::new(),
            },
        ];
        assert!(matches!(
            TaxonomySkeleton::compile(cycle),
            Err(TaxonomyError::CycleDetected(_))
        ));
    }
}
