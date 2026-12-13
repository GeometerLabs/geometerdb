// Purpose: Pure-Rust, zero-external-dependency Compressed Minimal Acyclic Finite-State
//          Transducer (DAFSA / AliasFst) + deterministic Levenshtein edit-distance-1
//          automaton intersection mapping normalized UTF-8 alias strings to `u64`
//          canonical entity/taxonomy IDs with CRC-32-verified binary serialization.
// Architectural layer: crates/geometerdb-index (pure Rust; zero SQL, server, tokio, or CLI).

//! Pure-Rust compressed minimal acyclic alias FST (`AliasFst`) and Levenshtein-1 matcher.
//!
//! Maps normalized UTF-8 alias strings to canonical `u64` entity/taxonomy IDs using a
//! Mihov–Maurel / Daciuk incremental minimal acyclic transducer (DAFSA) with `(min, +)`
//! output pushing along shared prefixes and suffix state deduplication.
//!
//! Supported operations:
//! - [`AliasFstBuilder::build`]: deterministic canonical sorted build (order-independent)
//! - [`AliasFst::get`]: exact lookup in `O(|alias| log d)`
//! - [`AliasFst::prefix_search`]: bounded lexicographical prefix scan
//! - [`AliasFst::fuzzy_search_ed1`]: exact Levenshtein edit-distance-1 automaton intersection
//!   over Unicode scalar transitions (distance-0 exact matches first, then distance-1)
//! - [`AliasFst::to_bytes`] / [`AliasFst::from_bytes`]: deterministic binary codec with
//!   magic header, topological acyclicity check, and IEEE CRC-32 integrity verification.

use std::collections::{BTreeMap, HashMap};

use thiserror::Error;

/// 8-byte magic header identifying serialized `AliasFst` blobs.
pub const ALIAS_FST_MAGIC: &[u8; 8] = b"GMFST001";

/// Binary codec version for `AliasFst`.
pub const ALIAS_FST_VERSION: u32 = 1;

/// Minimum encoded byte length of an `AliasFst` image: 32-byte fixed header + 4-byte CRC-32.
const MIN_HEADER_CRC_BYTES: usize = 36;
/// Minimum encoded byte length per state: 1-byte flags + 4-byte `edge_len`.
const MIN_STATE_BYTES: usize = 5;
/// Exact encoded byte length per edge: 4-byte label + 8-byte output + 4-byte target.
const EDGE_BYTES: usize = 16;

/// Typed decode error for `AliasFst::from_bytes`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AliasFstError {
    #[error("truncated AliasFst binary payload")]
    Truncated,
    #[error("invalid AliasFst magic header")]
    BadMagic,
    #[error("unsupported AliasFst codec version: {0}")]
    UnsupportedVersion(u32),
    #[error("AliasFst CRC-32 checksum mismatch (expected {expected:#010x}, actual {actual:#010x})")]
    ChecksumMismatch { expected: u32, actual: u32 },
    #[error("invalid Unicode scalar value in FST edge: {0:#x}")]
    InvalidChar(u32),
    #[error("invalid state graph topology: {0}")]
    InvalidTopology(String),
    #[error("unexpected trailing bytes after AliasFst payload")]
    TrailingBytes,
}

/// Normalize an alias string deterministically:
/// trim outer whitespace, collapse internal Unicode whitespace runs to single ASCII `' '`,
/// and convert to Unicode lowercase.
pub fn normalize_alias(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_ws = false;
    for ch in input.trim().chars() {
        if ch.is_whitespace() {
            if !in_ws && !out.is_empty() {
                out.push(' ');
                in_ws = true;
            }
        } else {
            in_ws = false;
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FstState {
    edge_start: u32,
    edge_len: u32,
    is_final: bool,
    final_output: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FstEdge {
    label: char,
    output: u64,
    target: u32,
}

/// Compact, immutable, minimal acyclic Finite-State Transducer mapping normalized UTF-8
/// alias strings to `u64` canonical IDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasFst {
    states: Vec<FstState>,
    edges: Vec<FstEdge>,
    root: u32,
    entry_count: usize,
}

impl AliasFst {
    /// Construct an empty `AliasFst`.
    pub fn empty() -> Self {
        Self {
            states: vec![FstState {
                edge_start: 0,
                edge_len: 0,
                is_final: false,
                final_output: 0,
            }],
            edges: Vec::new(),
            root: 0,
            entry_count: 0,
        }
    }

    /// Number of unique normalized aliases stored in this FST.
    pub fn len(&self) -> usize {
        self.entry_count
    }

    /// True if this FST contains zero aliases.
    pub fn is_empty(&self) -> bool {
        self.entry_count == 0
    }

    /// Number of compressed DAFSA states in this FST.
    pub fn num_states(&self) -> usize {
        self.states.len()
    }

    /// Number of directed transitions in this FST.
    pub fn num_edges(&self) -> usize {
        self.edges.len()
    }

    #[inline]
    fn state_edges(&self, state_id: u32) -> &[FstEdge] {
        let st = &self.states[state_id as usize];
        let start = st.edge_start as usize;
        let end = start + st.edge_len as usize;
        &self.edges[start..end]
    }

    #[inline]
    fn find_edge(&self, state_id: u32, label: char) -> Option<FstEdge> {
        let slice = self.state_edges(state_id);
        slice
            .binary_search_by_key(&label, |e| e.label)
            .ok()
            .map(|idx| slice[idx])
    }

    /// Exact lookup of an alias (normalized via [`normalize_alias`]) returning its `u64` ID.
    pub fn get(&self, alias: &str) -> Option<u64> {
        let norm = normalize_alias(alias);
        if norm.is_empty() || self.entry_count == 0 {
            return None;
        }
        let mut state = self.root;
        let mut acc: u64 = 0;
        for ch in norm.chars() {
            let edge = self.find_edge(state, ch)?;
            acc = acc.wrapping_add(edge.output);
            state = edge.target;
        }
        let st = &self.states[state as usize];
        if st.is_final {
            Some(acc.wrapping_add(st.final_output))
        } else {
            None
        }
    }

    /// Lexicographically sorted prefix search returning up to `limit` `(normalized_alias, id)` pairs.
    pub fn prefix_search(&self, prefix: &str, limit: usize) -> Vec<(String, u64)> {
        if limit == 0 || self.entry_count == 0 {
            return Vec::new();
        }
        let norm = normalize_alias(prefix);
        let mut state = self.root;
        let mut acc: u64 = 0;
        let mut buf = String::with_capacity(norm.len() + 16);

        for ch in norm.chars() {
            let Some(edge) = self.find_edge(state, ch) else {
                return Vec::new();
            };
            acc = acc.wrapping_add(edge.output);
            state = edge.target;
            buf.push(ch);
        }

        let mut results = Vec::with_capacity(limit.min(32));
        self.collect_dfs(state, acc, &mut buf, limit, &mut results);
        results
    }

    fn collect_dfs(
        &self,
        state: u32,
        acc: u64,
        buf: &mut String,
        limit: usize,
        out: &mut Vec<(String, u64)>,
    ) {
        if out.len() >= limit {
            return;
        }
        let st = &self.states[state as usize];
        if st.is_final {
            out.push((buf.clone(), acc.wrapping_add(st.final_output)));
            if out.len() >= limit {
                return;
            }
        }
        let start = st.edge_start as usize;
        let end = start + st.edge_len as usize;
        for idx in start..end {
            if out.len() >= limit {
                break;
            }
            let edge = self.edges[idx];
            let prev_len = buf.len();
            buf.push(edge.label);
            self.collect_dfs(edge.target, acc.wrapping_add(edge.output), buf, limit, out);
            buf.truncate(prev_len);
        }
    }

    /// Deterministic Levenshtein edit-distance-1 automaton intersection over the FST graph.
    ///
    /// Returns `(normalized_alias, id, edit_distance)` tuples ordered deterministically by:
    /// 1. `edit_distance ASC` (exact distance-0 matches first, then distance-1 matches)
    /// 2. `normalized_alias ASC`
    /// 3. `id ASC`
    pub fn fuzzy_search_ed1(&self, query: &str, limit: usize) -> Vec<(String, u64, u8)> {
        if limit == 0 || self.entry_count == 0 {
            return Vec::new();
        }
        let norm = normalize_alias(query);
        let q_chars: Vec<char> = norm.chars().collect();
        let mut best: BTreeMap<String, (u64, u8)> = BTreeMap::new();
        let mut buf = String::with_capacity(norm.len() + 4);

        self.intersect_ed1(self.root, 0, &q_chars, 0, 0, &mut buf, &mut best);

        let mut results: Vec<(String, u64, u8)> = best
            .into_iter()
            .map(|(k, (id, dist))| (k, id, dist))
            .collect();
        results.sort_by(|a, b| {
            a.2.cmp(&b.2)
                .then_with(|| a.0.cmp(&b.0))
                .then_with(|| a.1.cmp(&b.1))
        });
        results.truncate(limit);
        results
    }

    #[allow(clippy::too_many_arguments)]
    fn intersect_ed1(
        &self,
        state: u32,
        q_idx: usize,
        q_chars: &[char],
        edits: u8,
        acc: u64,
        buf: &mut String,
        best: &mut BTreeMap<String, (u64, u8)>,
    ) {
        let m = q_chars.len();

        // Fast exact-suffix path once 1 edit has been spent.
        if edits == 1 {
            let mut cur_state = state;
            let mut cur_acc = acc;
            let saved_len = buf.len();
            for &ch in &q_chars[q_idx..] {
                let Some(edge) = self.find_edge(cur_state, ch) else {
                    buf.truncate(saved_len);
                    return;
                };
                cur_acc = cur_acc.wrapping_add(edge.output);
                cur_state = edge.target;
                buf.push(ch);
            }
            let st = &self.states[cur_state as usize];
            if st.is_final {
                let id = cur_acc.wrapping_add(st.final_output);
                record_best(best, buf, id, 1);
            }
            buf.truncate(saved_len);
            return;
        }

        // edits == 0: check exact termination if all query chars consumed
        let st = &self.states[state as usize];
        if q_idx == m {
            if st.is_final {
                let id = acc.wrapping_add(st.final_output);
                record_best(best, buf, id, 0);
            }
            // Trailing insertion into query (dictionary word has 1 extra trailing char)
            let start = st.edge_start as usize;
            let end = start + st.edge_len as usize;
            for idx in start..end {
                let edge = self.edges[idx];
                let target_st = &self.states[edge.target as usize];
                if target_st.is_final {
                    let saved_len = buf.len();
                    buf.push(edge.label);
                    let id = acc
                        .wrapping_add(edge.output)
                        .wrapping_add(target_st.final_output);
                    record_best(best, buf, id, 1);
                    buf.truncate(saved_len);
                }
            }
            return;
        }

        let target_ch = q_chars[q_idx];

        // 1. Deletion from query: skip q_chars[q_idx] with 1 edit used
        self.intersect_ed1(state, q_idx + 1, q_chars, 1, acc, buf, best);

        // 2. Outgoing FST edges: exact match (0 edits), substitution (1 edit), insertion (1 edit)
        let start = st.edge_start as usize;
        let end = start + st.edge_len as usize;
        for idx in start..end {
            let edge = self.edges[idx];
            let next_acc = acc.wrapping_add(edge.output);
            let saved_len = buf.len();
            buf.push(edge.label);

            if edge.label == target_ch {
                self.intersect_ed1(edge.target, q_idx + 1, q_chars, 0, next_acc, buf, best);
            } else {
                self.intersect_ed1(edge.target, q_idx + 1, q_chars, 1, next_acc, buf, best);
            }

            self.intersect_ed1(edge.target, q_idx, q_chars, 1, next_acc, buf, best);

            buf.truncate(saved_len);
        }
    }

    /// Serialize this `AliasFst` into a deterministic binary blob with magic header and CRC-32.
    pub fn to_bytes(&self) -> Vec<u8> {
        let est_size = 32 + self.states.len() * 13 + self.edges.len() * 16 + 4;
        let mut out = Vec::with_capacity(est_size);
        out.extend_from_slice(ALIAS_FST_MAGIC);
        out.extend_from_slice(&ALIAS_FST_VERSION.to_le_bytes());
        out.extend_from_slice(&(self.entry_count as u64).to_le_bytes());
        out.extend_from_slice(&self.root.to_le_bytes());
        out.extend_from_slice(&(self.states.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.edges.len() as u32).to_le_bytes());

        for st in &self.states {
            let flags: u8 = if st.is_final { 1 } else { 0 };
            out.push(flags);
            if st.is_final {
                out.extend_from_slice(&st.final_output.to_le_bytes());
            }
            out.extend_from_slice(&st.edge_len.to_le_bytes());
            let start = st.edge_start as usize;
            let end = start + st.edge_len as usize;
            for edge in &self.edges[start..end] {
                out.extend_from_slice(&(edge.label as u32).to_le_bytes());
                out.extend_from_slice(&edge.output.to_le_bytes());
                out.extend_from_slice(&edge.target.to_le_bytes());
            }
        }

        let crc = crc32_ieee(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    /// Deserialize and integrity-check an `AliasFst` from bytes produced by [`AliasFst::to_bytes`].
    pub fn from_bytes(data: &[u8]) -> Result<Self, AliasFstError> {
        if data.len() < MIN_HEADER_CRC_BYTES {
            return Err(AliasFstError::Truncated);
        }
        if &data[0..8] != ALIAS_FST_MAGIC {
            return Err(AliasFstError::BadMagic);
        }

        let body_len = data.len() - 4;
        let expected_crc = u32::from_le_bytes(data[body_len..].try_into().unwrap());
        let actual_crc = crc32_ieee(&data[..body_len]);
        if expected_crc != actual_crc {
            return Err(AliasFstError::ChecksumMismatch {
                expected: expected_crc,
                actual: actual_crc,
            });
        }

        let body = &data[..body_len];
        let mut cursor = 8usize;

        let version = read_u32(body, &mut cursor)?;
        if version != ALIAS_FST_VERSION {
            return Err(AliasFstError::UnsupportedVersion(version));
        }
        let entry_count = read_u64(body, &mut cursor)? as usize;
        let root = read_u32(body, &mut cursor)?;
        let num_states = read_u32(body, &mut cursor)? as usize;
        let num_edges = read_u32(body, &mut cursor)? as usize;

        if num_states == 0 || (root as usize) >= num_states {
            return Err(AliasFstError::InvalidTopology(
                "root state out of bounds".to_string(),
            ));
        }

        // Guard against allocation bombs from crafted headers before `Vec::with_capacity`.
        let remaining = body.len().saturating_sub(cursor);
        if num_states > remaining / MIN_STATE_BYTES || num_edges > remaining / EDGE_BYTES {
            return Err(AliasFstError::Truncated);
        }
        let min_payload_bytes = num_states
            .checked_mul(MIN_STATE_BYTES)
            .and_then(|s| num_edges.checked_mul(EDGE_BYTES).and_then(|e| s.checked_add(e)))
            .ok_or(AliasFstError::Truncated)?;
        if min_payload_bytes > remaining {
            return Err(AliasFstError::Truncated);
        }

        let mut states = Vec::with_capacity(num_states);
        let mut edges = Vec::with_capacity(num_edges);

        for sid in 0..num_states {
            let flags = read_u8(body, &mut cursor)?;
            if flags > 1 {
                return Err(AliasFstError::InvalidTopology(format!(
                    "invalid state flags {flags:#x} at state {sid}"
                )));
            }
            let is_final = flags == 1;
            let final_output = if is_final {
                read_u64(body, &mut cursor)?
            } else {
                0
            };
            let edge_len = read_u32(body, &mut cursor)?;
            let edge_start = edges.len() as u32;

            let mut prev_label: Option<char> = None;
            for _ in 0..edge_len {
                let raw_ch = read_u32(body, &mut cursor)?;
                let label = char::from_u32(raw_ch).ok_or(AliasFstError::InvalidChar(raw_ch))?;
                if let Some(prev) = prev_label {
                    if label <= prev {
                        return Err(AliasFstError::InvalidTopology(format!(
                            "unsorted or duplicate edge labels at state {sid}"
                        )));
                    }
                }
                prev_label = Some(label);
                let output = read_u64(body, &mut cursor)?;
                let target = read_u32(body, &mut cursor)?;
                if (target as usize) >= sid {
                    return Err(AliasFstError::InvalidTopology(format!(
                        "non-topological edge {sid} -> {target} violates acyclicity"
                    )));
                }
                edges.push(FstEdge {
                    label,
                    output,
                    target,
                });
            }

            states.push(FstState {
                edge_start,
                edge_len,
                is_final,
                final_output,
            });
        }

        if cursor != body.len() {
            return Err(AliasFstError::TrailingBytes);
        }
        if edges.len() != num_edges {
            return Err(AliasFstError::InvalidTopology(format!(
                "edge count mismatch: header={num_edges}, decoded={}",
                edges.len()
            )));
        }

        Ok(Self {
            states,
            edges,
            root,
            entry_count,
        })
    }
}

#[inline]
fn record_best(best: &mut BTreeMap<String, (u64, u8)>, key: &str, id: u64, dist: u8) {
    match best.get_mut(key) {
        Some(existing) => {
            if dist < existing.1 || (dist == existing.1 && id < existing.0) {
                *existing = (id, dist);
            }
        }
        None => {
            best.insert(key.to_string(), (id, dist));
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal Acyclic FST Builder (Mihov–Maurel / Daciuk incremental construction)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct UnfinishedState {
    is_final: bool,
    final_output: u64,
    edges: Vec<(char, u64, u32)>,
}

#[derive(Hash, PartialEq, Eq)]
struct FrozenStateKey {
    is_final: bool,
    final_output: u64,
    edges: Vec<(char, u64, u32)>,
}

/// Deterministic builder for [`AliasFst`].
///
/// Accepts entries in any order, normalizes aliases via [`normalize_alias`], sorts
/// canonically by `(normalized_alias ASC, id ASC)`, deduplicates collisions deterministically
/// (smallest `id` wins), and compiles a minimal acyclic transducer.
#[derive(Debug, Default, Clone)]
pub struct AliasFstBuilder {
    entries: Vec<(String, u64)>,
}

impl AliasFstBuilder {
    /// Create a new empty builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add one `(alias, id)` pair to the builder.
    pub fn insert(&mut self, alias: impl AsRef<str>, id: u64) -> &mut Self {
        let norm = normalize_alias(alias.as_ref());
        if !norm.is_empty() {
            self.entries.push((norm, id));
        }
        self
    }

    /// Finalize all inserted entries into a compact [`AliasFst`].
    pub fn finish(self) -> AliasFst {
        compile_canonical_entries(self.entries)
    }

    /// Build an [`AliasFst`] directly from any iterable of `(alias, id)` pairs.
    pub fn build<I, K>(entries: I) -> AliasFst
    where
        I: IntoIterator<Item = (K, u64)>,
        K: AsRef<str>,
    {
        let mut normalized = Vec::new();
        for (alias, id) in entries {
            let norm = normalize_alias(alias.as_ref());
            if !norm.is_empty() {
                normalized.push((norm, id));
            }
        }
        compile_canonical_entries(normalized)
    }
}

fn compile_canonical_entries(mut entries: Vec<(String, u64)>) -> AliasFst {
    if entries.is_empty() {
        return AliasFst::empty();
    }

    entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    entries.dedup_by(|later, earlier| later.0 == earlier.0);

    let entry_count = entries.len();
    let mut states: Vec<FstState> = Vec::new();
    let mut flat_edges: Vec<FstEdge> = Vec::new();
    let mut registry: HashMap<FrozenStateKey, u32> = HashMap::new();

    let freeze_state = |st: UnfinishedState,
                        states: &mut Vec<FstState>,
                        flat_edges: &mut Vec<FstEdge>,
                        registry: &mut HashMap<FrozenStateKey, u32>|
     -> u32 {
        let key = FrozenStateKey {
            is_final: st.is_final,
            final_output: st.final_output,
            edges: st.edges,
        };
        if let Some(&existing_id) = registry.get(&key) {
            return existing_id;
        }
        let edge_start = flat_edges.len() as u32;
        let edge_len = key.edges.len() as u32;
        for &(label, output, target) in &key.edges {
            flat_edges.push(FstEdge {
                label,
                output,
                target,
            });
        }
        let id = states.len() as u32;
        states.push(FstState {
            edge_start,
            edge_len,
            is_final: key.is_final,
            final_output: key.final_output,
        });
        registry.insert(key, id);
        id
    };

    let mut frontier: Vec<UnfinishedState> = vec![UnfinishedState::default()];
    let mut prev_chars: Vec<char> = Vec::new();

    for (alias, value) in entries {
        let cur_chars: Vec<char> = alias.chars().collect();
        let prefix_len = prev_chars
            .iter()
            .zip(cur_chars.iter())
            .take_while(|(a, b)| a == b)
            .count();

        for d in (prefix_len + 1..=prev_chars.len()).rev() {
            let finished = frontier.pop().expect("frontier depth invariant");
            let frozen_id = freeze_state(finished, &mut states, &mut flat_edges, &mut registry);
            let parent_edge = frontier[d - 1]
                .edges
                .last_mut()
                .expect("parent open edge invariant");
            parent_edge.2 = frozen_id;
        }

        let mut rem = value;
        for d in 0..prefix_len {
            let edge = frontier[d]
                .edges
                .last_mut()
                .expect("shared prefix edge invariant");
            let common = edge.1.min(rem);
            let word_suffix = edge.1 - common;
            edge.1 = common;
            if word_suffix > 0 {
                let child = &mut frontier[d + 1];
                for ce in &mut child.edges {
                    ce.1 += word_suffix;
                }
                if child.is_final {
                    child.final_output += word_suffix;
                }
            }
            rem -= common;
        }

        for (offset, &ch) in cur_chars[prefix_len..].iter().enumerate() {
            let edge_out = if offset == 0 { rem } else { 0 };
            frontier[prefix_len + offset].edges.push((ch, edge_out, 0));
            frontier.push(UnfinishedState::default());
        }

        let leaf = frontier
            .last_mut()
            .expect("frontier non-empty after suffix push");
        leaf.is_final = true;
        if cur_chars.len() == prefix_len {
            leaf.final_output = rem;
        }

        prev_chars = cur_chars;
    }

    for d in (1..=prev_chars.len()).rev() {
        let finished = frontier.pop().expect("final frontier unwind");
        let frozen_id = freeze_state(finished, &mut states, &mut flat_edges, &mut registry);
        let parent_edge = frontier[d - 1]
            .edges
            .last_mut()
            .expect("final parent open edge");
        parent_edge.2 = frozen_id;
    }

    let root_state = frontier.pop().expect("root state present");
    let root = freeze_state(root_state, &mut states, &mut flat_edges, &mut registry);

    AliasFst {
        states,
        edges: flat_edges,
        root,
        entry_count,
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust IEEE CRC-32 & little-endian decode helpers
// ---------------------------------------------------------------------------

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn read_u8(buf: &[u8], cursor: &mut usize) -> Result<u8, AliasFstError> {
    if *cursor >= buf.len() {
        return Err(AliasFstError::Truncated);
    }
    let v = buf[*cursor];
    *cursor += 1;
    Ok(v)
}

fn read_u32(buf: &[u8], cursor: &mut usize) -> Result<u32, AliasFstError> {
    if *cursor + 4 > buf.len() {
        return Err(AliasFstError::Truncated);
    }
    let v = u32::from_le_bytes(buf[*cursor..*cursor + 4].try_into().unwrap());
    *cursor += 4;
    Ok(v)
}

fn read_u64(buf: &[u8], cursor: &mut usize) -> Result<u64, AliasFstError> {
    if *cursor + 8 > buf.len() {
        return Err(AliasFstError::Truncated);
    }
    let v = u64::from_le_bytes(buf[*cursor..*cursor + 8].try_into().unwrap());
    *cursor += 8;
    Ok(v)
}

// ---------------------------------------------------------------------------
// Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_lookup_normalization_and_suffix_compression() {
        let entries = vec![
            ("Policy-Alpha-v2", 101u64),
            ("Policy-Beta-v2", 202),
            ("Policy-Gamma-v2", 303),
            ("Policy-Delta-v2", 404),
            ("  REFUND   POLICY  ", 505),
            ("cat", 10),
            ("catalog", 5),
            ("cats", 2),
            ("car", 99),
        ];
        let fst = AliasFstBuilder::build(entries);
        assert_eq!(fst.len(), 9);
        assert_eq!(fst.get("policy-alpha-v2"), Some(101));
        assert_eq!(fst.get("POLICY-BETA-V2"), Some(202));
        assert_eq!(fst.get("Policy-Gamma-v2"), Some(303));
        assert_eq!(fst.get("Policy-Delta-v2"), Some(404));
        assert_eq!(fst.get("refund policy"), Some(505));
        assert_eq!(fst.get("cat"), Some(10));
        assert_eq!(fst.get("catalog"), Some(5));
        assert_eq!(fst.get("cats"), Some(2));
        assert_eq!(fst.get("car"), Some(99));
        assert_eq!(fst.get("unknown"), None);
        assert_eq!(fst.get("   "), None);

        let total_chars: usize = [
            "policy-alpha-v2",
            "policy-beta-v2",
            "policy-gamma-v2",
            "policy-delta-v2",
            "refund policy",
            "cat",
            "catalog",
            "cats",
            "car",
        ]
        .iter()
        .map(|s| s.chars().count())
        .sum();
        assert!(fst.num_states() < total_chars);
    }

    #[test]
    fn prefix_search_is_sorted_and_bounded() {
        let fst = AliasFstBuilder::build(vec![
            ("refund policy", 1),
            ("refund window", 2),
            ("refund approval", 3),
            ("refunds", 4),
            ("billing cap", 5),
        ]);

        let all_refund = fst.prefix_search("REFUND", 10);
        assert_eq!(
            all_refund,
            vec![
                ("refund approval".to_string(), 3),
                ("refund policy".to_string(), 1),
                ("refund window".to_string(), 2),
                ("refunds".to_string(), 4),
            ]
        );

        let top2 = fst.prefix_search("refund", 2);
        assert_eq!(
            top2,
            vec![
                ("refund approval".to_string(), 3),
                ("refund policy".to_string(), 1),
            ]
        );

        assert!(fst.prefix_search("nonexistent", 5).is_empty());
        assert!(fst.prefix_search("refund", 0).is_empty());
    }

    #[test]
    fn fuzzy_search_ed1_handles_exact_insert_delete_and_substitute() {
        let fst = AliasFstBuilder::build(vec![
            ("refund", 10),
            ("refunds", 11),
            ("refond", 12),
            ("rfund", 13),
            ("refunded", 14),
            ("billing", 20),
            ("cat", 30),
            ("cats", 31),
            ("bat", 32),
            ("at", 33),
            ("cart", 34),
            ("cast", 35),
        ]);

        let hits = fst.fuzzy_search_ed1("refund", 10);
        assert_eq!(
            hits,
            vec![
                ("refund".to_string(), 10, 0),
                ("refond".to_string(), 12, 1),
                ("refunds".to_string(), 11, 1),
                ("rfund".to_string(), 13, 1),
            ]
        );

        let cat_hits = fst.fuzzy_search_ed1("cat", 10);
        assert_eq!(
            cat_hits,
            vec![
                ("cat".to_string(), 30, 0),
                ("at".to_string(), 33, 1),
                ("bat".to_string(), 32, 1),
                ("cart".to_string(), 34, 1),
                ("cast".to_string(), 35, 1),
                ("cats".to_string(), 31, 1),
            ]
        );

        let typo_hits = fst.fuzzy_search_ed1("refnd", 10);
        assert_eq!(
            typo_hits,
            vec![("refond".to_string(), 12, 1), ("refund".to_string(), 10, 1)]
        );

        let extra_hits = fst.fuzzy_search_ed1("rrefund", 10);
        assert_eq!(extra_hits, vec![("refund".to_string(), 10, 1)]);
    }

    #[test]
    fn unicode_multilingual_and_indic_fuzzy_ed1() {
        let fst = AliasFstBuilder::build(vec![
            ("café", 1),
            ("cafe", 2),
            ("नीति", 3),
            ("नीती", 4),
            ("കേരളം", 5),
            ("ಕನ್ನಡ", 6),
        ]);

        assert_eq!(fst.get("CAFÉ"), Some(1));
        assert_eq!(fst.get("नीति"), Some(3));
        assert_eq!(fst.get("കേരളം"), Some(5));
        assert_eq!(fst.get("ಕನ್ನಡ"), Some(6));

        let cafe_hits = fst.fuzzy_search_ed1("cafe", 5);
        assert_eq!(
            cafe_hits,
            vec![("cafe".to_string(), 2, 0), ("café".to_string(), 1, 1)]
        );

        let hindi_hits = fst.fuzzy_search_ed1("नीति", 5);
        assert_eq!(
            hindi_hits,
            vec![("नीति".to_string(), 3, 0), ("नीती".to_string(), 4, 1)]
        );
    }

    #[test]
    fn roundtrip_serialization_determinism_and_integrity_checks() {
        let forward = vec![
            ("Policy POL-100", 1000u64),
            ("Policy POL-200", 2000),
            ("Compliance Team", 3000),
            ("नीति POL-100", 4000),
            ("Finance Ops", u64::MAX - 7),
        ];
        let mut reversed = forward.clone();
        reversed.reverse();

        let fst_a = AliasFstBuilder::build(forward.clone());
        let fst_b = AliasFstBuilder::build(reversed);

        let bytes_a = fst_a.to_bytes();
        let bytes_b = fst_b.to_bytes();
        assert_eq!(bytes_a, bytes_b);
        assert_eq!(&bytes_a[0..8], ALIAS_FST_MAGIC);

        let decoded = AliasFst::from_bytes(&bytes_a).expect("valid decode");
        assert_eq!(decoded, fst_a);
        for (alias, id) in &forward {
            assert_eq!(decoded.get(alias), Some(*id));
        }

        let empty = AliasFst::empty();
        let empty_rt = AliasFst::from_bytes(&empty.to_bytes()).expect("empty decode");
        assert_eq!(empty_rt, empty);
        assert!(empty_rt.is_empty());

        let mut corrupted = bytes_a.clone();
        corrupted[12] ^= 0xFF;
        assert!(matches!(
            AliasFst::from_bytes(&corrupted),
            Err(AliasFstError::ChecksumMismatch { .. })
        ));

        let mut bad_magic = bytes_a.clone();
        bad_magic[0] = b'X';
        assert_eq!(AliasFst::from_bytes(&bad_magic), Err(AliasFstError::BadMagic));

        assert_eq!(
            AliasFst::from_bytes(&bytes_a[..10]),
            Err(AliasFstError::Truncated)
        );
    }
}
