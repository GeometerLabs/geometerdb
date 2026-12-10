// Purpose: Server-side ACL-pre-pruned, bounded k-hop Visualiser neighborhood queries
//          enforcing zero `"redacted"` stubs and zero leaked degrees.
// Architectural layer: crates/geometerdb-query (ACL-fenced visualiser projection layer).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use geometerdb_core::acl::{evaluate_acl, AclTarget, Operation, PrincipalContext, Sensitivity};
use geometerdb_core::authority::AuthorityTier;
use geometerdb_core::bitemporal::{is_visible, TemporalQuery};
use geometerdb_core::epistemic::EpistemicPlane;
use geometerdb_index::MultiTenantIndex;
use geometerdb_sql::{GeometerSqlStore, ScopedFactQuery, StoredEntity};
use serde::{Deserialize, Serialize};

use crate::planner::{collect_erased_subjects, decode_prefix_opt, QueryError};

/// Maximum unclustered visualiser nodes before deterministic supernode clustering engages.
pub const VISUALISER_CLUSTER_THRESHOLD: usize = 500;

/// Request for an ACL-pre-pruned visualiser neighborhood subgraph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisualiserNeighborhoodRequest {
    pub center_id: String,
    #[serde(default = "default_vis_hops")]
    pub hops: usize,
    #[serde(default = "default_vis_limit")]
    pub limit: usize,
    pub as_of: i64,
    #[serde(default)]
    pub recorded_as_of: Option<i64>,
    #[serde(default)]
    pub planes: Vec<EpistemicPlane>,
}

fn default_vis_hops() -> usize {
    2
}

fn default_vis_limit() -> usize {
    VISUALISER_CLUSTER_THRESHOLD
}

/// Authorized node in a visualiser neighborhood response (zero denied or redacted stubs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisualiserNode {
    pub id: String,
    pub label: String,
    pub entity_kind: String,
    pub branch_prefix_hex: Option<String>,
    /// Degree counted strictly over authorized visible edges only.
    pub visible_degree: usize,
    pub is_cluster: bool,
    pub cluster_member_count: Option<usize>,
}

/// Authorized edge in a visualiser neighborhood response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisualiserEdge {
    pub edge_id: String,
    pub src: String,
    pub dst: String,
    pub relation: String,
    pub weight: f64,
    pub plane: EpistemicPlane,
    pub authority_tier: AuthorityTier,
}

fn default_privacy_mode_string() -> String {
    "standard-vpc".to_string()
}

/// Complete ACL-pre-pruned visualiser neighborhood graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VisualiserNeighborhoodResponse {
    pub center_id: String,
    pub nodes: Vec<VisualiserNode>,
    pub edges: Vec<VisualiserEdge>,
    pub clustered: bool,
    pub total_authorized_nodes: usize,
    #[serde(default = "default_privacy_mode_string")]
    pub privacy_mode: String,
}

/// Compute an ACL-pre-pruned, bounded k-hop visualiser neighborhood around `req.center_id`
/// without scanning unrelated tenant entities or edges.
pub fn visualiser_neighborhood(
    sql: &dyn GeometerSqlStore,
    index: &MultiTenantIndex,
    principal: &PrincipalContext,
    req: &VisualiserNeighborhoodRequest,
) -> Result<VisualiserNeighborhoodResponse, QueryError> {
    let tenant_id = principal.effective.tenant_id.clone();
    if principal.effective.tenant_mismatch
        || principal.effective.subject_scope_conflict
        || !principal
            .effective
            .allowed_operations
            .contains(&Operation::ViewVisualiser)
    {
        return Err(QueryError::AclDenied {
            reason_code: "role_operation_denied".to_string(),
            explanation: "effective principal does not permit Operation::ViewVisualiser"
                .to_string(),
        });
    }

    let query_time = TemporalQuery {
        as_of: req.as_of,
        recorded_as_of: req.recorded_as_of,
    };
    let allowed_planes: HashSet<EpistemicPlane> = if req.planes.is_empty() {
        [
            EpistemicPlane::World,
            EpistemicPlane::Experience,
            EpistemicPlane::Observation,
            EpistemicPlane::Opinion,
        ]
        .into_iter()
        .collect()
    } else {
        req.planes.iter().copied().collect()
    };
    let probe_plane = allowed_planes
        .iter()
        .copied()
        .find(|p| principal.effective.allowed_planes.contains(p))
        .unwrap_or(EpistemicPlane::World);

    let erased = collect_erased_subjects(sql, index, &tenant_id)?;

    // Scoped check of center entity + its facts (zero full-tenant entity scan!).
    let mut entities: HashMap<String, StoredEntity> = HashMap::new();
    let mut checked_entities: HashMap<String, bool> = HashMap::new();

    let evaluate_nodes_batch = |candidate_ids: &[String],
                                entities_map: &mut HashMap<String, StoredEntity>,
                                auth_cache: &mut HashMap<String, bool>|
     -> Result<(), QueryError> {
        let missing: Vec<String> = candidate_ids
            .iter()
            .filter(|id| !auth_cache.contains_key(*id))
            .cloned()
            .collect();
        if missing.is_empty() {
            return Ok(());
        }

        for ent in sql.get_entities_by_ids(&tenant_id, &missing)? {
            entities_map.insert(ent.entity_id.clone(), ent);
        }

        let scoped_facts = sql.query_facts_scoped(
            &tenant_id,
            &ScopedFactQuery {
                as_of: req.as_of,
                recorded_as_of: req.recorded_as_of,
                subject_id: None,
                include_global_policies: true,
                branch_prefix_ranges: Vec::new(),
                include_unbranched: true,
                entity_ids: Some(missing.clone()),
                include_erased: false,
            },
        )?;

        let mut eligible_fact_entities: HashSet<String> = HashSet::new();
        let mut denied_only_entities: HashSet<String> = HashSet::new();

        for f in scoped_facts {
            if f.erased
                || f.subject_id
                    .as_deref()
                    .is_some_and(|s| erased.contains(s))
                || !allowed_planes.contains(&f.plane)
            {
                denied_only_entities.insert(f.entity_id.clone());
                continue;
            }
            let prefix = decode_prefix_opt(f.branch_prefix_hex.as_deref());
            let dec = evaluate_acl(
                principal,
                &AclTarget {
                    tenant_id: tenant_id.clone(),
                    branch_prefix: prefix,
                    sensitivity: f.sensitivity,
                    plane: f.plane,
                    subject_id: f.subject_id.clone(),
                    operation: Operation::ReadFact,
                },
            );
            if dec.allowed {
                eligible_fact_entities.insert(f.entity_id.clone());
            } else {
                denied_only_entities.insert(f.entity_id.clone());
            }
        }

        for node_id in missing {
            let mut ok = true;
            if let Some(ent) = entities_map.get(&node_id) {
                let prefix = decode_prefix_opt(ent.branch_prefix_hex.as_deref());
                let dec = evaluate_acl(
                    principal,
                    &AclTarget {
                        tenant_id: tenant_id.clone(),
                        branch_prefix: prefix,
                        sensitivity: Sensitivity::Public,
                        plane: probe_plane,
                        subject_id: None,
                        operation: Operation::ReadFact,
                    },
                );
                if !dec.allowed {
                    ok = false;
                }
            }
            let authorized = if !ok {
                false
            } else if eligible_fact_entities.contains(&node_id) {
                true
            } else if denied_only_entities.contains(&node_id) {
                false
            } else {
                entities_map.contains_key(&node_id)
            };
            auth_cache.insert(node_id, authorized);
        }
        Ok(())
    };

    evaluate_nodes_batch(
        &[req.center_id.clone()],
        &mut entities,
        &mut checked_entities,
    )?;

    if !checked_entities.get(&req.center_id).copied().unwrap_or(false) {
        return Ok(VisualiserNeighborhoodResponse {
            center_id: req.center_id.clone(),
            nodes: Vec::new(),
            edges: Vec::new(),
            clustered: false,
            total_authorized_nodes: 0,
            privacy_mode: default_privacy_mode_string(),
        });
    }

    // Bounded k-hop BFS strictly over pre-pruned authorized edges & endpoints.
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<(String, usize)> = VecDeque::new();
    let mut seen_edge_ids: HashSet<String> = HashSet::new();
    let mut authorized_edges: Vec<VisualiserEdge> = Vec::new();

    visited.insert(req.center_id.clone());
    queue.push_back((req.center_id.clone(), 0));

    while !queue.is_empty() {
        let mut level_nodes: Vec<(String, usize)> = Vec::new();
        while let Some((curr, depth)) = queue.pop_front() {
            if depth < req.hops {
                level_nodes.push((curr, depth));
            }
        }
        if level_nodes.is_empty() {
            break;
        }
        let frontier_ids: Vec<String> = level_nodes.iter().map(|(id, _)| id.clone()).collect();
        let depth_by_node: HashMap<String, usize> = level_nodes.into_iter().collect();

        let raw_edges =
            sql.list_edges_for_entities(&tenant_id, &frontier_ids, req.as_of, req.recorded_as_of)?;

        let mut candidate_edges = Vec::new();
        let mut endpoint_ids: BTreeSet<String> = BTreeSet::new();
        for e in raw_edges {
            if !seen_edge_ids.insert(e.edge_id.clone()) {
                continue;
            }
            if e.erased
                || !allowed_planes.contains(&e.plane)
                || !is_visible(&e.bitemporal_window(), &query_time)
                || e.subject_id
                    .as_deref()
                    .is_some_and(|s| erased.contains(s))
            {
                continue;
            }
            let prefix = decode_prefix_opt(e.branch_prefix_hex.as_deref());
            let dec = evaluate_acl(
                principal,
                &AclTarget {
                    tenant_id: tenant_id.clone(),
                    branch_prefix: prefix,
                    sensitivity: e.sensitivity,
                    plane: e.plane,
                    subject_id: e.subject_id.clone(),
                    operation: Operation::ReadFact,
                },
            );
            if !dec.allowed {
                continue;
            }
            endpoint_ids.insert(e.src_entity_id.clone());
            endpoint_ids.insert(e.dst_entity_id.clone());
            candidate_edges.push(e);
        }

        let endpoint_vec: Vec<String> = endpoint_ids.into_iter().collect();
        evaluate_nodes_batch(&endpoint_vec, &mut entities, &mut checked_entities)?;

        for e in candidate_edges {
            if !checked_entities.get(&e.src_entity_id).copied().unwrap_or(false)
                || !checked_entities.get(&e.dst_entity_id).copied().unwrap_or(false)
            {
                continue;
            }
            let src_depth = depth_by_node.get(&e.src_entity_id).copied();
            let dst_depth = depth_by_node.get(&e.dst_entity_id).copied();
            if let Some(d) = src_depth {
                if visited.insert(e.dst_entity_id.clone()) && d + 1 < req.hops {
                    queue.push_back((e.dst_entity_id.clone(), d + 1));
                }
            }
            if let Some(d) = dst_depth {
                if visited.insert(e.src_entity_id.clone()) && d + 1 < req.hops {
                    queue.push_back((e.src_entity_id.clone(), d + 1));
                }
            }
            authorized_edges.push(VisualiserEdge {
                edge_id: e.edge_id,
                src: e.src_entity_id,
                dst: e.dst_entity_id,
                relation: e.relation,
                weight: e.weight,
                plane: e.plane,
                authority_tier: e.authority_tier,
            });
        }
    }

    let visible_edges: Vec<VisualiserEdge> = authorized_edges
        .into_iter()
        .filter(|e| visited.contains(&e.src) && visited.contains(&e.dst))
        .collect();

    let mut visible_degrees: HashMap<String, usize> = HashMap::new();
    for e in &visible_edges {
        *visible_degrees.entry(e.src.clone()).or_insert(0) += 1;
        *visible_degrees.entry(e.dst.clone()).or_insert(0) += 1;
    }

    let total_authorized_nodes = visited.len();
    let cap = req.limit.min(VISUALISER_CLUSTER_THRESHOLD).max(1);

    if total_authorized_nodes <= cap {
        let nodes: Vec<VisualiserNode> = visited
            .into_iter()
            .map(|id| {
                let ent = entities.get(&id);
                let label = ent
                    .map(|e| e.canonical_name.clone())
                    .unwrap_or_else(|| id.clone());
                VisualiserNode {
                    label,
                    entity_kind: ent
                        .map(|e| e.entity_kind.clone())
                        .unwrap_or_else(|| "entity".to_string()),
                    branch_prefix_hex: ent.and_then(|e| e.branch_prefix_hex.clone()),
                    visible_degree: visible_degrees.get(&id).copied().unwrap_or(0),
                    is_cluster: false,
                    cluster_member_count: None,
                    id,
                }
            })
            .collect();

        return Ok(VisualiserNeighborhoodResponse {
            center_id: req.center_id.clone(),
            nodes,
            edges: visible_edges,
            clustered: false,
            total_authorized_nodes,
            privacy_mode: default_privacy_mode_string(),
        });
    }

    // Deterministic supernode clustering above `cap`.
    let mut ranked_ids: Vec<String> = visited.into_iter().collect();
    ranked_ids.sort_by(|a, b| {
        let a_center = a == &req.center_id;
        let b_center = b == &req.center_id;
        b_center
            .cmp(&a_center)
            .then_with(|| {
                visible_degrees
                    .get(b)
                    .copied()
                    .unwrap_or(0)
                    .cmp(&visible_degrees.get(a).copied().unwrap_or(0))
            })
            .then_with(|| a.cmp(b))
    });

    let keep_count = cap.saturating_sub(1).max(1);
    let kept_set: HashSet<String> = ranked_ids.iter().take(keep_count).cloned().collect();

    let mut node_to_cluster: HashMap<String, String> = HashMap::new();
    let mut cluster_members: BTreeMap<(Option<String>, String), Vec<String>> = BTreeMap::new();
    for id in ranked_ids.iter().skip(keep_count) {
        let ent = entities.get(id);
        let branch = ent.and_then(|e| e.branch_prefix_hex.clone());
        let kind = ent
            .map(|e| e.entity_kind.clone())
            .unwrap_or_else(|| "entity".to_string());
        cluster_members
            .entry((branch, kind))
            .or_default()
            .push(id.clone());
    }

    let mut nodes: Vec<VisualiserNode> = Vec::with_capacity(keep_count + cluster_members.len());
    for id in ranked_ids.iter().take(keep_count) {
        let ent = entities.get(id);
        let label = ent
            .map(|e| e.canonical_name.clone())
            .unwrap_or_else(|| id.clone());
        nodes.push(VisualiserNode {
            id: id.clone(),
            label,
            entity_kind: ent
                .map(|e| e.entity_kind.clone())
                .unwrap_or_else(|| "entity".to_string()),
            branch_prefix_hex: ent.and_then(|e| e.branch_prefix_hex.clone()),
            visible_degree: visible_degrees.get(id).copied().unwrap_or(0),
            is_cluster: false,
            cluster_member_count: None,
        });
    }

    for ((branch, kind), members) in cluster_members {
        let cid = format!("cluster:{}:{}", branch.as_deref().unwrap_or("root"), kind);
        for m in &members {
            node_to_cluster.insert(m.clone(), cid.clone());
        }
        nodes.push(VisualiserNode {
            id: cid,
            label: format!("{} ({} nodes)", kind, members.len()),
            entity_kind: kind,
            branch_prefix_hex: branch,
            visible_degree: 0,
            is_cluster: true,
            cluster_member_count: Some(members.len()),
        });
    }

    let mut remapped_edges: Vec<VisualiserEdge> = Vec::new();
    let mut seen_edge_keys: HashSet<(String, String, String)> = HashSet::new();
    for e in visible_edges {
        let src = if kept_set.contains(&e.src) {
            e.src
        } else {
            node_to_cluster.get(&e.src).cloned().unwrap_or(e.src)
        };
        let dst = if kept_set.contains(&e.dst) {
            e.dst
        } else {
            node_to_cluster.get(&e.dst).cloned().unwrap_or(e.dst)
        };
        if src == dst {
            continue;
        }
        if seen_edge_keys.insert((src.clone(), dst.clone(), e.relation.clone())) {
            remapped_edges.push(VisualiserEdge { src, dst, ..e });
        }
    }

    let mut final_degrees: HashMap<String, usize> = HashMap::new();
    for e in &remapped_edges {
        *final_degrees.entry(e.src.clone()).or_insert(0) += 1;
        *final_degrees.entry(e.dst.clone()).or_insert(0) += 1;
    }
    for n in &mut nodes {
        n.visible_degree = final_degrees.get(&n.id).copied().unwrap_or(0);
    }

    Ok(VisualiserNeighborhoodResponse {
        center_id: req.center_id.clone(),
        nodes,
        edges: remapped_edges,
        clustered: true,
        total_authorized_nodes,
        privacy_mode: default_privacy_mode_string(),
    })
}
