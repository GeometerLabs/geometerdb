// Purpose: Pure deterministic subgraph-fenced sparse CSR Personalized PageRank (ADR 0005).
// Architectural layer: crates/geometerdb-core (pure deterministic kernel).

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};

use serde::{Deserialize, Serialize};

/// Compressed Sparse Row (CSR) directed transition graph pre-fenced to active nodes only.
///
/// ## T2 Zero-Leakage Invariant
/// Any edge whose source OR destination has `active_mask[u] == false` is stripped BEFORE building
/// CSR adjacency rows or computing degrees. Zero probability mass can ever enter, traverse, or
/// be shaped by an unauthorized, expired, or erased node.
#[derive(Debug, Clone, PartialEq)]
pub struct CsrGraph {
    pub num_nodes: usize,
    pub node_ids: Vec<String>,
    pub row_ptr: Vec<usize>,
    pub col_idx: Vec<usize>,
    pub weights: Vec<f64>,
    pub active_mask: Vec<bool>,
    pub in_degree: Vec<usize>,
    pub out_degree: Vec<usize>,
}

impl CsrGraph {
    /// Build a hub-damped, row-normalized CSR transition graph over active nodes only.
    pub fn from_fenced_edges(
        node_ids: Vec<String>,
        edges: &[(usize, usize, f64)],
        active_mask: &[bool],
    ) -> Self {
        Self::from_fenced_edges_with_options(node_ids, edges, active_mask, true)
    }

    /// Build a fenced CSR transition graph with configurable hub-degree damping.
    pub fn from_fenced_edges_with_options(
        node_ids: Vec<String>,
        edges: &[(usize, usize, f64)],
        active_mask: &[bool],
        hub_damping: bool,
    ) -> Self {
        let num_nodes = node_ids.len();
        let mut mask = vec![false; num_nodes];
        for (dst, &src) in mask.iter_mut().zip(active_mask.iter()) {
            *dst = src;
        }

        // 1. Strip every edge touching an inactive or out-of-bounds node (T2 invariant).
        let mut filtered: Vec<(usize, usize, f64)> = Vec::with_capacity(edges.len());
        for &(u, v, w) in edges {
            if u < num_nodes
                && v < num_nodes
                && mask[u]
                && mask[v]
                && w.is_finite()
                && w > 0.0
            {
                filtered.push((u, v, w));
            }
        }

        // 2. Deterministic sort by (src, dst) and merge parallel edges cleanly.
        filtered.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut merged: Vec<(usize, usize, f64)> = Vec::with_capacity(filtered.len());
        for (u, v, w) in filtered {
            if let Some(last) = merged.last_mut() {
                if last.0 == u && last.1 == v {
                    last.2 += w;
                    continue;
                }
            }
            merged.push((u, v, w));
        }

        // 3. Compute fenced degrees (strictly over active edges only).
        let mut in_degree = vec![0usize; num_nodes];
        let mut out_degree = vec![0usize; num_nodes];
        for &(u, v, _) in &merged {
            out_degree[u] += 1;
            in_degree[v] += 1;
        }

        // 4. Build CSR row_ptr, col_idx, and hub-damped row-normalized weights.
        let mut row_ptr = vec![0usize; num_nodes + 1];
        for u in 0..num_nodes {
            row_ptr[u + 1] = row_ptr[u] + out_degree[u];
        }

        let mut col_idx = Vec::with_capacity(merged.len());
        let mut weights = Vec::with_capacity(merged.len());
        for &(_, v, w) in &merged {
            col_idx.push(v);
            let adj = if hub_damping {
                w / (in_degree[v].max(1) as f64).sqrt()
            } else {
                w
            };
            weights.push(adj);
        }

        for u in 0..num_nodes {
            let start = row_ptr[u];
            let end = row_ptr[u + 1];
            if start < end {
                let row_sum: f64 = weights[start..end].iter().sum();
                if row_sum > 0.0 {
                    let inv = 1.0 / row_sum;
                    for w in &mut weights[start..end] {
                        *w *= inv;
                    }
                }
            }
        }

        Self {
            num_nodes,
            node_ids,
            row_ptr,
            col_idx,
            weights,
            active_mask: mask,
            in_degree,
            out_degree,
        }
    }
}

/// Configuration for deterministic power-iteration Personalized PageRank.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PprConfig {
    pub damping: f64,
    pub max_iters: usize,
    pub epsilon: f64,
    pub top_k: usize,
    pub max_path_hops: usize,
}

impl Default for PprConfig {
    fn default() -> Self {
        Self {
            damping: 0.85,
            max_iters: 25,
            epsilon: 1e-6,
            top_k: 20,
            max_path_hops: 6,
        }
    }
}

/// Highest-weight supporting multi-hop path from an active seed to a ranked target node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HopPath {
    pub target_idx: usize,
    pub target_id: String,
    pub node_indices: Vec<usize>,
    pub node_ids: Vec<String>,
    pub path_weight: f64,
}

/// Ranked node entry emitted by `run_ppr`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PprScore {
    pub node_idx: usize,
    pub node_id: String,
    pub score: f64,
    pub hop_path: Option<HopPath>,
}

/// Deterministic output of Personalized PageRank execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PprResult {
    pub scores: Vec<PprScore>,
    pub iterations: usize,
    pub residual_l1: f64,
    pub converged: bool,
}

/// Recognition-memory seed gate (ADR 0005): filters low-specificity seeds, applies hub-degree
/// suppression, aggregates duplicate seed indices deterministically, and normalizes to sum to 1.0.
pub fn recognition_filter_seeds(
    raw_seeds: &[(usize, f64)],
    degree: &[usize],
    min_score: f64,
    hub_penalty_alpha: f64,
) -> Vec<(usize, f64)> {
    let mut filtered: Vec<(usize, f64)> = raw_seeds
        .iter()
        .copied()
        .filter(|&(idx, score)| {
            idx < degree.len() && score.is_finite() && score > 0.0 && score >= min_score
        })
        .collect();

    if filtered.is_empty() {
        return Vec::new();
    }

    filtered.sort_unstable_by_key(|&(idx, _)| idx);

    let mut merged: Vec<(usize, f64)> = Vec::with_capacity(filtered.len());
    for (idx, score) in filtered {
        if let Some(last) = merged.last_mut() {
            if last.0 == idx {
                last.1 += score;
                continue;
            }
        }
        merged.push((idx, score));
    }

    let mut total = 0.0f64;
    for (idx, weight) in &mut merged {
        let deg = degree[*idx] as f64;
        if hub_penalty_alpha > 0.0 {
            *weight /= (1.0 + deg).powf(hub_penalty_alpha);
        }
        total += *weight;
    }

    if total <= 0.0 || !total.is_finite() {
        return Vec::new();
    }

    let inv = 1.0 / total;
    for (_, weight) in &mut merged {
        *weight *= inv;
    }
    merged
}

/// Run deterministic power-iteration Personalized PageRank over a pre-fenced `CsrGraph`.
///
/// Guarantees:
/// - Zero allocations inside the power-iteration loop.
/// - Zero probability mass enters or traverses any node with `active_mask[i] == false`.
/// - Bit-identical rankings and hop paths across runs on identical inputs.
pub fn run_ppr(graph: &CsrGraph, seeds: &[(usize, f64)], config: &PprConfig) -> PprResult {
    let n = graph.num_nodes;
    if n == 0 || seeds.is_empty() || config.top_k == 0 {
        return PprResult {
            scores: Vec::new(),
            iterations: 0,
            residual_l1: 0.0,
            converged: true,
        };
    }

    // Build canonical normalized personalization vector strictly over active nodes.
    let mut active_seeds: Vec<(usize, f64)> = seeds
        .iter()
        .copied()
        .filter(|&(idx, w)| idx < n && graph.active_mask[idx] && w.is_finite() && w > 0.0)
        .collect();

    if active_seeds.is_empty() {
        return PprResult {
            scores: Vec::new(),
            iterations: 0,
            residual_l1: 0.0,
            converged: true,
        };
    }

    active_seeds.sort_unstable_by_key(|&(idx, _)| idx);
    let mut merged_seeds: Vec<(usize, f64)> = Vec::with_capacity(active_seeds.len());
    for (idx, w) in active_seeds {
        if let Some(last) = merged_seeds.last_mut() {
            if last.0 == idx {
                last.1 += w;
                continue;
            }
        }
        merged_seeds.push((idx, w));
    }

    let seed_sum: f64 = merged_seeds.iter().map(|&(_, w)| w).sum();
    if seed_sum <= 0.0 || !seed_sum.is_finite() {
        return PprResult {
            scores: Vec::new(),
            iterations: 0,
            residual_l1: 0.0,
            converged: true,
        };
    }
    let inv_seed_sum = 1.0 / seed_sum;
    for (_, w) in &mut merged_seeds {
        *w *= inv_seed_sum;
    }

    let d = config.damping.clamp(0.0, 1.0);
    let one_minus_d = 1.0 - d;

    let mut rank = vec![0.0f64; n];
    for &(idx, w) in &merged_seeds {
        rank[idx] = w;
    }
    let mut next = vec![0.0f64; n];

    let row_ptr = graph.row_ptr.as_slice();
    let col_idx = graph.col_idx.as_slice();
    let weights = graph.weights.as_slice();

    let mut iterations = 0usize;
    let mut residual_l1 = 0.0f64;
    let mut converged = false;

    for iter in 0..config.max_iters {
        next.fill(0.0);
        let mut dangling_mass = 0.0f64;

        for u in 0..n {
            let r = rank[u];
            if r == 0.0 {
                continue;
            }
            let start = row_ptr[u];
            let end = row_ptr[u + 1];
            if start == end {
                dangling_mass += r;
            } else {
                let dr = d * r;
                for e in start..end {
                    next[col_idx[e]] += dr * weights[e];
                }
            }
        }

        let teleport_scale = one_minus_d + d * dangling_mass;
        for &(seed_idx, seed_prob) in &merged_seeds {
            next[seed_idx] += teleport_scale * seed_prob;
        }

        let mut l1 = 0.0f64;
        for i in 0..n {
            l1 += (next[i] - rank[i]).abs();
        }

        std::mem::swap(&mut rank, &mut next);
        iterations = iter + 1;
        residual_l1 = l1;

        if l1 < config.epsilon {
            converged = true;
            break;
        }
    }

    // Collect positive-mass active nodes and select deterministic top-k: (score DESC, node_id ASC).
    let mut ranked: Vec<(usize, f64)> = (0..n)
        .filter(|&i| graph.active_mask[i] && rank[i] > 0.0)
        .map(|i| (i, rank[i]))
        .collect();

    let cmp_ranked = |&(ia, sa): &(usize, f64), &(ib, sb): &(usize, f64)| {
        sb.total_cmp(&sa)
            .then_with(|| graph.node_ids[ia].cmp(&graph.node_ids[ib]))
            .then_with(|| ia.cmp(&ib))
    };
    if ranked.len() > config.top_k {
        ranked.select_nth_unstable_by(config.top_k, cmp_ranked);
        ranked.truncate(config.top_k);
    }
    ranked.sort_by(cmp_ranked);

    let target_indices: Vec<usize> = ranked.iter().map(|&(idx, _)| idx).collect();
    let mut paths = reconstruct_best_hop_paths(
        graph,
        &merged_seeds,
        &target_indices,
        config.max_path_hops,
    );

    let scores = ranked
        .into_iter()
        .map(|(node_idx, score)| PprScore {
            node_idx,
            node_id: graph.node_ids[node_idx].clone(),
            score,
            hop_path: paths.remove(&node_idx),
        })
        .collect();

    PprResult {
        scores,
        iterations,
        residual_l1,
        converged,
    }
}

#[derive(Debug, Clone, Copy)]
struct HeapState {
    weight: f64,
    hops: usize,
    node: usize,
}

impl PartialEq for HeapState {
    fn eq(&self, other: &Self) -> bool {
        self.weight.to_bits() == other.weight.to_bits()
            && self.hops == other.hops
            && self.node == other.node
    }
}
impl Eq for HeapState {}

impl Ord for HeapState {
    fn cmp(&self, other: &Self) -> Ordering {
        // Max-heap by path weight, then fewer hops, then smaller node index for strict determinism.
        self.weight
            .total_cmp(&other.weight)
            .then_with(|| other.hops.cmp(&self.hops))
            .then_with(|| other.node.cmp(&self.node))
    }
}

impl PartialOrd for HeapState {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Deterministic highest-weight path search (max-product Dijkstra bounded by `max_hops`) from
/// active seeds to the top-k ranked targets.
fn reconstruct_best_hop_paths(
    graph: &CsrGraph,
    seeds: &[(usize, f64)],
    targets: &[usize],
    max_hops: usize,
) -> HashMap<usize, HopPath> {
    let n = graph.num_nodes;
    if targets.is_empty() || seeds.is_empty() || n == 0 {
        return HashMap::new();
    }

    // 0 = not a target, 1 = pending target, 2 = settled target
    let mut target_state = vec![0u8; n];
    let mut total_targets = 0usize;
    for &t in targets {
        if t < n && target_state[t] == 0 {
            target_state[t] = 1;
            total_targets += 1;
        }
    }
    if total_targets == 0 {
        return HashMap::new();
    }
    let mut settled_targets = 0usize;

    let mut best_weight: Vec<Option<f64>> = vec![None; n];
    let mut parent: Vec<Option<usize>> = vec![None; n];
    let mut heap: BinaryHeap<HeapState> = BinaryHeap::with_capacity(seeds.len());

    for &(seed_idx, seed_prob) in seeds {
        if seed_idx < n {
            best_weight[seed_idx] = Some(seed_prob);
            parent[seed_idx] = None;
            heap.push(HeapState {
                weight: seed_prob,
                hops: 0,
                node: seed_idx,
            });
        }
    }

    while let Some(state) = heap.pop() {
        let Some(recorded) = best_weight[state.node] else {
            continue;
        };
        if state.weight.to_bits() != recorded.to_bits() {
            continue;
        }

        if target_state[state.node] == 1 {
            target_state[state.node] = 2;
            settled_targets += 1;
            if settled_targets == total_targets {
                break;
            }
        }

        if state.hops >= max_hops {
            continue;
        }

        let start = graph.row_ptr[state.node];
        let end = graph.row_ptr[state.node + 1];
        for e in start..end {
            let next_node = graph.col_idx[e];
            let cand_w = state.weight * graph.weights[e];
            let is_better = match best_weight[next_node] {
                None => true,
                Some(prev_w) => cand_w > prev_w,
            };
            if is_better {
                best_weight[next_node] = Some(cand_w);
                parent[next_node] = Some(state.node);
                heap.push(HeapState {
                    weight: cand_w,
                    hops: state.hops + 1,
                    node: next_node,
                });
            }
        }
    }

    let mut result = HashMap::with_capacity(total_targets);
    for &t in targets {
        if t >= n {
            continue;
        }
        let Some(path_weight) = best_weight[t] else {
            continue;
        };
        let mut indices = Vec::new();
        let mut cur = Some(t);
        let mut guard = 0usize;
        while let Some(node) = cur {
            indices.push(node);
            guard += 1;
            if guard > max_hops + 2 {
                break;
            }
            cur = parent[node];
        }
        indices.reverse();
        let node_ids = indices.iter().map(|&i| graph.node_ids[i].clone()).collect();
        result.insert(
            t,
            HopPath {
                target_idx: t,
                target_id: graph.node_ids[t].clone(),
                node_indices: indices,
                node_ids,
                path_weight,
            },
        );
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masked_bridge_node_leaks_zero_probability_mass() {
        // Graph: seed(0) -> bridge_forbidden(1) -> secret_target(2)
        //        seed(0) -> allowed_mid(3)      -> allowed_leaf(4)
        let node_ids = vec![
            "seed".into(),
            "bridge_forbidden".into(),
            "secret_target".into(),
            "allowed_mid".into(),
            "allowed_leaf".into(),
        ];
        let edges = vec![
            (0, 1, 10.0),
            (1, 2, 10.0),
            (0, 3, 1.0),
            (3, 4, 1.0),
            (2, 0, 1.0),
        ];
        // Mask out bridge_forbidden (1) — secret_target (2) is even marked active, yet
        // MUST receive literally 0.0 mass because the only bridge is fenced out!
        let active_mask = vec![true, false, true, true, true];
        let graph = CsrGraph::from_fenced_edges(node_ids, &edges, &active_mask);

        // Passing the masked bridge as a seed must ALSO be ignored!
        let res = run_ppr(&graph, &[(0, 1.0), (1, 5.0)], &PprConfig::default());
        let ids: Vec<&str> = res.scores.iter().map(|s| s.node_id.as_str()).collect();
        assert!(ids.contains(&"seed"));
        assert!(ids.contains(&"allowed_mid"));
        assert!(ids.contains(&"allowed_leaf"));
        assert!(!ids.contains(&"bridge_forbidden"));
        assert!(!ids.contains(&"secret_target"));

        // Verify reconstructed hop path for allowed_leaf goes seed -> allowed_mid -> allowed_leaf
        let leaf = res
            .scores
            .iter()
            .find(|s| s.node_id == "allowed_leaf")
            .expect("leaf present");
        let path = leaf.hop_path.as_ref().expect("hop path present");
        assert_eq!(path.node_ids, vec!["seed", "allowed_mid", "allowed_leaf"]);
    }

    #[test]
    fn recognition_filter_suppresses_noisy_hub_seeds() {
        let degrees = vec![2usize, 10_000usize, 5usize];
        let filtered = recognition_filter_seeds(&[(0, 0.8), (1, 0.9), (2, 0.1)], &degrees, 0.2, 0.5);
        assert_eq!(filtered.len(), 2);
        // Node 0 (low degree) should outweigh huge hub node 1 after hub suppression.
        let w0 = filtered.iter().find(|&&(i, _)| i == 0).unwrap().1;
        let w1 = filtered.iter().find(|&&(i, _)| i == 1).unwrap().1;
        assert!(w0 > w1);
        assert!(((w0 + w1) - 1.0).abs() < 1e-12);
    }

    #[test]
    fn fifty_thousand_edge_fixture_is_bit_identical_and_order_independent() {
        let num_nodes = 10_000usize;
        let num_edges = 50_000usize;
        let node_ids: Vec<String> = (0..num_nodes).map(|i| format!("n_{i:05}")).collect();
        let active_mask: Vec<bool> = (0..num_nodes).map(|i| i % 20 != 0).collect();

        // Deterministic SplitMix64 fixture generator (no external RNG).
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u64 = || {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };

        let mut edges = Vec::with_capacity(num_edges);
        for _ in 0..num_edges {
            let u = (next_u64() as usize) % num_nodes;
            let v = (next_u64() as usize) % num_nodes;
            let w = 0.25 + ((next_u64() % 100) as f64) * 0.05;
            edges.push((u, v, w));
        }

        let graph_a = CsrGraph::from_fenced_edges(node_ids.clone(), &edges, &active_mask);
        let mut reversed_edges = edges.clone();
        reversed_edges.reverse();
        let graph_b = CsrGraph::from_fenced_edges(node_ids, &reversed_edges, &active_mask);

        let seeds = vec![(1, 0.7), (3, 0.3)];
        let cfg = PprConfig {
            top_k: 25,
            max_iters: 25,
            epsilon: 1e-6,
            ..PprConfig::default()
        };

        let run1 = run_ppr(&graph_a, &seeds, &cfg);
        let run2 = run_ppr(&graph_b, &seeds, &cfg);

        assert_eq!(run1.iterations, run2.iterations);
        assert_eq!(run1.residual_l1.to_bits(), run2.residual_l1.to_bits());
        assert_eq!(run1.scores.len(), run2.scores.len());
        assert!(!run1.scores.is_empty());

        for (a, b) in run1.scores.iter().zip(&run2.scores) {
            assert_eq!(a.node_idx, b.node_idx);
            assert_eq!(a.node_id, b.node_id);
            assert_eq!(a.score.to_bits(), b.score.to_bits());
            assert!(active_mask[a.node_idx]);
        }
    }
}
