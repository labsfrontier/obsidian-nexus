//! Attack-Graph Engine, Dijkstra Shortest Paths, Blast Radius & Exact/Greedy Min-Cut Solver.

use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};

use crate::model::{ChokePointDetail, HardeningReport, Topology, TopologyEdge, TopologySnapshot};

/// Maximum path hop length considered during bounded simple-path enumeration.
const MAX_PATH_DEPTH: usize = 8;

/// Maximum number of simple attack paths enumerated per snapshot.
const MAX_ENUMERATED_PATHS: usize = 64;

/// Maximum candidate edge count for exact combinatorial minimum-cut search.
const MAX_EXACT_CANDIDATES: usize = 22;

/// Maximum cut cardinality explored by exact combinatorial search before greedy fallback.
const MAX_EXACT_K: usize = 5;

/// Weighted shortest path from an entrypoint to a target node.
#[derive(Debug, Clone, PartialEq)]
pub struct AttackPath {
    pub source: String,
    pub target: String,
    pub nodes: Vec<String>,
    pub edge_ids: Vec<String>,
    pub total_cost: f64,
}

#[derive(Debug, Clone, Copy)]
struct OrderedCost(f64);

impl PartialEq for OrderedCost {
    fn eq(&self, other: &Self) -> bool {
        self.0.total_cmp(&other.0) == Ordering::Equal
    }
}

impl Eq for OrderedCost {}

impl PartialOrd for OrderedCost {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for OrderedCost {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.total_cmp(&other.0)
    }
}

/// Checks whether a node is active (exists and is not isolated).
fn is_node_active(topology: &Topology, node_id: &str) -> bool {
    topology.find_node(node_id).is_some_and(|n| !n.isolated)
}

/// Computes the lowest-cost directed attack path from `start` to `target` using Dijkstra.
///
/// Respects both `edge.blocked` and `node.isolated`.
pub fn dijkstra_shortest_path(
    topology: &Topology,
    start: &str,
    target: &str,
) -> Option<AttackPath> {
    if !is_node_active(topology, start) || !is_node_active(topology, target) {
        return None;
    }

    let mut adj: HashMap<&str, Vec<&TopologyEdge>> = HashMap::new();
    for edge in &topology.edges {
        if !edge.blocked
            && is_node_active(topology, &edge.from)
            && is_node_active(topology, &edge.to)
        {
            adj.entry(edge.from.as_str()).or_default().push(edge);
        }
    }

    let mut dist: HashMap<&str, f64> = HashMap::new();
    let mut prev: HashMap<&str, (&str, &str)> = HashMap::new();
    let mut heap: BinaryHeap<(Reverse<OrderedCost>, &str)> = BinaryHeap::new();

    dist.insert(start, 0.0);
    heap.push((Reverse(OrderedCost(0.0)), start));

    while let Some((Reverse(OrderedCost(cost)), node)) = heap.pop() {
        if node == target {
            break;
        }
        if dist
            .get(node)
            .is_some_and(|best| cost.total_cmp(best) == Ordering::Greater)
        {
            continue;
        }
        if let Some(edges) = adj.get(node) {
            for edge in edges {
                let next = edge.to.as_str();
                let next_cost = cost + edge.cost.max(0.0);
                let is_better = dist
                    .get(next)
                    .is_none_or(|best| next_cost.total_cmp(best) == Ordering::Less);
                if is_better {
                    dist.insert(next, next_cost);
                    prev.insert(next, (node, edge.id.as_str()));
                    heap.push((Reverse(OrderedCost(next_cost)), next));
                }
            }
        }
    }

    let total_cost = *dist.get(target)?;
    let mut nodes = vec![target.to_string()];
    let mut edge_ids = Vec::new();
    let mut cursor = target;
    while cursor != start {
        let (parent, eid) = *prev.get(cursor)?;
        nodes.push(parent.to_string());
        edge_ids.push(eid.to_string());
        cursor = parent;
    }
    nodes.reverse();
    edge_ids.reverse();

    Some(AttackPath {
        source: start.to_string(),
        target: target.to_string(),
        nodes,
        edge_ids,
        total_cost,
    })
}

/// Computes shortest attack paths from every entrypoint to every crown jewel.
pub fn shortest_paths_to_crown_jewels(topology: &Topology) -> Vec<AttackPath> {
    let mut paths = Vec::new();
    for entry in &topology.entrypoints {
        for jewel in &topology.crown_jewels {
            if let Some(path) = dijkstra_shortest_path(topology, entry, jewel) {
                paths.push(path);
            }
        }
    }
    paths.sort_by(|a, b| a.total_cost.total_cmp(&b.total_cost));
    paths
}

/// Enumerates bounded simple directed attack paths from entrypoints to crown jewels.
pub fn enumerate_simple_paths(
    topology: &Topology,
    blocked_extra: &HashSet<&str>,
) -> Vec<Vec<String>> {
    let crown_set: HashSet<&str> = topology.crown_jewels.iter().map(String::as_str).collect();
    let mut adj: HashMap<&str, Vec<&TopologyEdge>> = HashMap::new();
    for edge in &topology.edges {
        if !edge.blocked
            && !blocked_extra.contains(edge.id.as_str())
            && is_node_active(topology, &edge.from)
            && is_node_active(topology, &edge.to)
        {
            adj.entry(edge.from.as_str()).or_default().push(edge);
        }
    }

    let mut results: Vec<Vec<String>> = Vec::new();
    for entry in &topology.entrypoints {
        if !is_node_active(topology, entry) {
            continue;
        }
        let mut path = vec![entry.as_str()];
        let mut visited: HashSet<&str> = HashSet::new();
        visited.insert(entry.as_str());
        dfs_paths(
            entry.as_str(),
            &adj,
            &crown_set,
            &mut visited,
            &mut path,
            &mut results,
        );
        if results.len() >= MAX_ENUMERATED_PATHS {
            break;
        }
    }
    results
}

fn dfs_paths<'a>(
    current: &'a str,
    adj: &HashMap<&'a str, Vec<&'a TopologyEdge>>,
    crown_set: &HashSet<&'a str>,
    visited: &mut HashSet<&'a str>,
    path: &mut Vec<&'a str>,
    results: &mut Vec<Vec<String>>,
) {
    if results.len() >= MAX_ENUMERATED_PATHS {
        return;
    }
    if path.len() > 1 && crown_set.contains(current) {
        results.push(path.iter().map(|s| (*s).to_string()).collect());
        return;
    }
    if path.len() >= MAX_PATH_DEPTH {
        return;
    }
    if let Some(edges) = adj.get(current) {
        for edge in edges {
            let next = edge.to.as_str();
            if !visited.contains(next) {
                visited.insert(next);
                path.push(next);
                dfs_paths(next, adj, crown_set, visited, path, results);
                path.pop();
                visited.remove(next);
                if results.len() >= MAX_ENUMERATED_PATHS {
                    return;
                }
            }
        }
    }
}

/// Computes the set of node IDs reachable from the given seed hosts.
pub fn reachable_nodes_from(
    topology: &Topology,
    seeds: &[String],
    blocked_extra: &HashSet<&str>,
) -> HashSet<String> {
    let mut adj: HashMap<&str, Vec<&str>> = HashMap::new();
    for edge in &topology.edges {
        if !edge.blocked
            && !blocked_extra.contains(edge.id.as_str())
            && is_node_active(topology, &edge.from)
            && is_node_active(topology, &edge.to)
        {
            adj.entry(edge.from.as_str())
                .or_default()
                .push(edge.to.as_str());
        }
    }

    let mut visited: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<&str> = VecDeque::new();
    for seed in seeds {
        if is_node_active(topology, seed) && visited.insert(seed.clone()) {
            queue.push_back(seed.as_str());
        }
    }

    while let Some(node) = queue.pop_front() {
        if let Some(neighbors) = adj.get(node) {
            for &next in neighbors {
                if visited.insert(next.to_string()) {
                    queue.push_back(next);
                }
            }
        }
    }
    visited
}

/// Computes the blast radius (count of reachable nodes) from the given compromised hosts.
pub fn blast_radius_from(topology: &Topology, compromised_hosts: &[String]) -> usize {
    if compromised_hosts.is_empty() {
        return 0;
    }
    let empty = HashSet::new();
    reachable_nodes_from(topology, compromised_hosts, &empty).len()
}

/// Builds a live `TopologySnapshot` with attack paths, blast radius, and crown-jewel reachability.
pub fn topology_snapshot(topology: &Topology) -> TopologySnapshot {
    let empty = HashSet::new();
    let attack_paths = enumerate_simple_paths(topology, &empty);
    let reachable = reachable_nodes_from(topology, &topology.entrypoints, &empty);
    let reachable_crown_jewel_ids: Vec<String> = topology
        .crown_jewels
        .iter()
        .filter(|cj| reachable.contains(cj.as_str()))
        .cloned()
        .collect();

    TopologySnapshot {
        nodes: topology.nodes.clone(),
        edges: topology.edges.clone(),
        crown_jewels: topology.crown_jewels.clone(),
        entrypoints: topology.entrypoints.clone(),
        attack_paths,
        reachable_crown_jewels: reachable_crown_jewel_ids.len(),
        reachable_crown_jewel_ids,
        blast_radius: reachable.len(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CutEvaluation {
    reachable_crown_jewels: usize,
    remaining_paths: usize,
    criticality_exposure: u32,
    blast_radius: usize,
    edge_ids: Vec<String>,
}

impl CutEvaluation {
    fn is_better_than(&self, other: &Self) -> bool {
        (
            self.reachable_crown_jewels,
            self.remaining_paths,
            self.criticality_exposure,
            self.blast_radius,
            &self.edge_ids,
        ) < (
            other.reachable_crown_jewels,
            other.remaining_paths,
            other.criticality_exposure,
            other.blast_radius,
            &other.edge_ids,
        )
    }
}

fn evaluate_cut(topology: &Topology, cut_edges: &[&str]) -> CutEvaluation {
    let blocked_extra: HashSet<&str> = cut_edges.iter().copied().collect();
    let reachable = reachable_nodes_from(topology, &topology.entrypoints, &blocked_extra);
    let reachable_crown_jewels = topology
        .crown_jewels
        .iter()
        .filter(|cj| reachable.contains(cj.as_str()))
        .count();
    let remaining_paths = if reachable_crown_jewels == 0 {
        0
    } else {
        enumerate_simple_paths(topology, &blocked_extra).len()
    };
    let criticality_exposure: u32 = topology
        .nodes
        .iter()
        .filter(|n| reachable.contains(&n.id))
        .map(|n| u32::from(n.criticality))
        .sum();
    let mut edge_ids: Vec<String> = cut_edges.iter().map(|s| (*s).to_string()).collect();
    edge_ids.sort();

    CutEvaluation {
        reachable_crown_jewels,
        remaining_paths,
        criticality_exposure,
        blast_radius: reachable.len(),
        edge_ids,
    }
}

fn is_cut_candidate(edge: &TopologyEdge, pair_set: &HashSet<(&str, &str)>) -> bool {
    !edge.blocked && pair_set.contains(&(edge.from.as_str(), edge.to.as_str()))
}

fn path_participating_edge_ids(topology: &Topology, paths: &[Vec<String>]) -> Vec<String> {
    let mut pair_set: HashSet<(&str, &str)> = HashSet::new();
    for path in paths {
        for pair in path.windows(2) {
            pair_set.insert((pair[0].as_str(), pair[1].as_str()));
        }
    }
    let mut candidates: Vec<String> = topology
        .edges
        .iter()
        .filter(|e| is_cut_candidate(e, &pair_set))
        .map(|e| e.id.clone())
        .collect();
    candidates.sort();
    candidates
}

fn search_exact_k<'a>(
    topology: &Topology,
    candidates: &'a [String],
    k: usize,
    start: usize,
    chosen: &mut Vec<&'a str>,
    best: &mut Option<CutEvaluation>,
) {
    if chosen.len() == k {
        let eval = evaluate_cut(topology, chosen);
        let replace = best.as_ref().is_none_or(|c| eval.is_better_than(c));
        if replace {
            *best = Some(eval);
        }
        return;
    }

    let remaining_needed = k - chosen.len();
    if candidates.len().saturating_sub(start) < remaining_needed {
        return;
    }

    let end = candidates.len() - remaining_needed;
    for (offset, candidate) in candidates[start..=end].iter().enumerate() {
        chosen.push(candidate.as_str());
        search_exact_k(topology, candidates, k, start + offset + 1, chosen, best);
        chosen.pop();
    }
}

/// Computes the exact (for small cut cardinality) or greedy max-path-coverage minimum-cut
/// choke-point set disconnecting all entrypoints from all crown jewels.
///
/// When `apply` is `true`, marks each selected edge `is_choke_point = true` and `blocked = true`.
pub fn compute_min_cut_hardening(
    topology: &mut Topology,
    max_cuts: usize,
    apply: bool,
    vault_root_hex: String,
) -> HardeningReport {
    let before = topology_snapshot(topology);
    let before_paths = before.attack_paths.clone();
    let before_attack_paths = before_paths.len();
    let before_reachable_crown_jewels = before.reachable_crown_jewels;
    let before_blast_radius = before.blast_radius;

    if before_reachable_crown_jewels == 0 || max_cuts == 0 {
        return HardeningReport {
            applied: apply,
            max_cuts,
            solver_strategy: "already_hardened".into(),
            choke_point_edges: Vec::new(),
            choke_point_details: Vec::new(),
            before_attack_paths,
            after_attack_paths: before_attack_paths,
            before_reachable_crown_jewels,
            after_reachable_crown_jewels: before_reachable_crown_jewels,
            before_blast_radius,
            after_blast_radius: before_blast_radius,
            topology: before,
            vault_root_hex,
        };
    }

    let candidates = path_participating_edge_ids(topology, &before_paths);
    let (chosen_eval, strategy) =
        if candidates.len() <= MAX_EXACT_CANDIDATES && max_cuts <= MAX_EXACT_K {
            let mut best_overall: Option<CutEvaluation> = None;
            let limit = max_cuts.min(candidates.len());
            for k in 1..=limit {
                let mut best_k: Option<CutEvaluation> = None;
                let mut chosen = Vec::with_capacity(k);
                search_exact_k(topology, &candidates, k, 0, &mut chosen, &mut best_k);
                if let Some(eval_k) = best_k {
                    if eval_k.reachable_crown_jewels == 0 {
                        best_overall = Some(eval_k);
                        break;
                    }
                    let replace = best_overall
                        .as_ref()
                        .is_none_or(|prev| eval_k.is_better_than(prev));
                    if replace {
                        best_overall = Some(eval_k);
                    }
                }
            }
            let eval = best_overall.unwrap_or_else(|| evaluate_cut(topology, &[]));
            (eval, "exact_min_cut".to_string())
        } else {
            let eval = greedy_min_cut(topology, &candidates, max_cuts);
            (eval, "greedy_max_coverage".to_string())
        };

    let mut choke_point_details = Vec::new();
    for eid in &chosen_eval.edge_ids {
        if let Some(edge) = topology.edges.iter().find(|e| e.id == *eid) {
            let paths_eliminated = before_paths
                .iter()
                .filter(|p| {
                    p.windows(2)
                        .any(|pair| pair[0] == edge.from && pair[1] == edge.to)
                })
                .count();
            choke_point_details.push(ChokePointDetail {
                edge_id: edge.id.clone(),
                from: edge.from.clone(),
                to: edge.to.clone(),
                protocol: edge.protocol.clone(),
                mitre: edge.mitre.clone(),
                paths_eliminated,
            });
        }
    }

    let snapshot = if apply {
        for eid in &chosen_eval.edge_ids {
            if let Some(edge) = topology.find_edge_mut(eid) {
                edge.is_choke_point = true;
                edge.blocked = true;
            }
        }
        topology_snapshot(topology)
    } else {
        let mut preview = topology.clone();
        for eid in &chosen_eval.edge_ids {
            if let Some(edge) = preview.find_edge_mut(eid) {
                edge.is_choke_point = true;
            }
        }
        topology_snapshot(&preview)
    };

    HardeningReport {
        applied: apply,
        max_cuts,
        solver_strategy: strategy,
        choke_point_edges: chosen_eval.edge_ids,
        choke_point_details,
        before_attack_paths,
        after_attack_paths: chosen_eval.remaining_paths,
        before_reachable_crown_jewels,
        after_reachable_crown_jewels: chosen_eval.reachable_crown_jewels,
        before_blast_radius,
        after_blast_radius: chosen_eval.blast_radius,
        topology: snapshot,
        vault_root_hex,
    }
}

fn greedy_min_cut(topology: &Topology, candidates: &[String], max_cuts: usize) -> CutEvaluation {
    let mut selected: Vec<&str> = Vec::new();
    let mut used: HashSet<&str> = HashSet::new();

    for _ in 0..max_cuts {
        let current = evaluate_cut(topology, &selected);
        if current.reachable_crown_jewels == 0 {
            return current;
        }
        let mut best_next: Option<(&str, CutEvaluation)> = None;
        for cand in candidates {
            let cid = cand.as_str();
            if used.contains(cid) {
                continue;
            }
            selected.push(cid);
            let eval = evaluate_cut(topology, &selected);
            selected.pop();

            let better = best_next
                .as_ref()
                .is_none_or(|(_, prev)| eval.is_better_than(prev));
            if better {
                best_next = Some((cid, eval));
            }
        }
        if let Some((best_id, _)) = best_next {
            used.insert(best_id);
            selected.push(best_id);
        } else {
            break;
        }
    }

    evaluate_cut(topology, &selected)
}
