//! Autonomous Blue-Team SOAR Containment & Rollback Ledger.

use std::collections::HashSet;

use crate::model::{Alert, Severity, SoarAction, SoarActionType, Topology};

/// Single reversible topology mutation applied by autonomous SOAR containment.
#[derive(Debug, Clone)]
enum RollbackMutation {
    HostIsolated { host_id: String },
    EdgeBlocked { edge_id: String },
}

/// Deterministic SOAR policy executor with full state rollback tracking.
#[derive(Debug, Default)]
pub struct SoarEngine {
    seq: u64,
    executed_keys: HashSet<(SoarActionType, String)>,
    mutations: Vec<RollbackMutation>,
    history: Vec<SoarAction>,
}

impl SoarEngine {
    /// Creates an empty SOAR engine.
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluates an alert and executes deterministic containment actions on `topology`
    /// when `alert.severity >= Severity::High`.
    pub fn respond_to_alert(&mut self, alert: &Alert, topology: &mut Topology) -> Vec<SoarAction> {
        if alert.severity < Severity::High {
            return Vec::new();
        }

        let mut actions = Vec::new();
        let target_host = alert.host.clone();
        let is_crown_jewel = topology.crown_jewels.contains(&target_host);
        let is_external = target_host == "internet";

        match alert.technique.as_str() {
            "T1048" | "T1041" | "T1071" => {
                if !is_external {
                    if let Some(act) = self.block_outbound_edges(alert, &target_host, topology) {
                        actions.push(act);
                    }
                    if !is_crown_jewel {
                        if let Some(act) = self.isolate_host(alert, &target_host, topology) {
                            actions.push(act);
                        }
                    }
                }
            }
            "T1558" | "T1552" | "T1078" => {
                if let Some(act) = self.record_non_graph_action(
                    alert,
                    SoarActionType::RevokeSession,
                    &target_host,
                    "Revoked forged/abused privileged credentials and SSO sessions",
                ) {
                    actions.push(act);
                }
                if alert.severity == Severity::Critical && !is_external && !is_crown_jewel {
                    if let Some(act) = self.isolate_host(alert, &target_host, topology) {
                        actions.push(act);
                    }
                }
            }
            "T1059" | "T1195" => {
                if let Some(act) = self.record_non_graph_action(
                    alert,
                    SoarActionType::QuarantineArtifact,
                    &target_host,
                    "Quarantined suspicious binary/script artifact on host",
                ) {
                    actions.push(act);
                }
                if !is_external && !is_crown_jewel {
                    if let Some(act) = self.isolate_host(alert, &target_host, topology) {
                        actions.push(act);
                    }
                }
            }
            "T1486" | "T1565" | "T1000" => {
                if !is_external && !is_crown_jewel {
                    if let Some(act) = self.isolate_host(alert, &target_host, topology) {
                        actions.push(act);
                    }
                }
                if let Some(act) = self.record_non_graph_action(
                    alert,
                    SoarActionType::SealEvidence,
                    &target_host,
                    "Sealed forensic evidence checkpoint in BLAKE3/Ed25519 vault",
                ) {
                    actions.push(act);
                }
            }
            _ => {
                if !is_external && !is_crown_jewel {
                    if let Some(act) = self.isolate_host(alert, &target_host, topology) {
                        actions.push(act);
                    }
                }
            }
        }

        actions
    }

    /// Rolls back all SOAR-only topology mutations (host isolations and SOAR-blocked edges),
    /// leaving Min-Cut choke-point blocks (`is_choke_point == true`) intact unless `clear_all`.
    pub fn rollback_soar_actions(&mut self, topology: &mut Topology) -> usize {
        let mut reverted = 0usize;
        for mutation in self.mutations.drain(..) {
            match mutation {
                RollbackMutation::HostIsolated { host_id } => {
                    if let Some(node) = topology.find_node_mut(&host_id) {
                        node.isolated = false;
                        reverted += 1;
                    }
                }
                RollbackMutation::EdgeBlocked { edge_id } => {
                    if let Some(edge) = topology.find_edge_mut(&edge_id) {
                        if !edge.is_choke_point {
                            edge.blocked = false;
                            reverted += 1;
                        }
                    }
                }
            }
        }
        for action in &mut self.history {
            action.rolled_back = true;
        }
        self.executed_keys.clear();
        reverted
    }

    /// Fully clears the SOAR ledger and history (used on full twin reset).
    pub fn reset(&mut self) {
        self.seq = 0;
        self.executed_keys.clear();
        self.mutations.clear();
        self.history.clear();
    }

    /// Returns all recorded SOAR actions.
    pub fn history(&self) -> &[SoarAction] {
        &self.history
    }

    fn isolate_host(
        &mut self,
        alert: &Alert,
        host_id: &str,
        topology: &mut Topology,
    ) -> Option<SoarAction> {
        let key = (SoarActionType::IsolateHost, host_id.to_string());
        if self.executed_keys.contains(&key) {
            return None;
        }
        let node = topology.find_node_mut(host_id)?;
        if !node.isolated {
            node.isolated = true;
            self.mutations.push(RollbackMutation::HostIsolated {
                host_id: host_id.to_string(),
            });
        }
        self.executed_keys.insert(key);
        self.seq += 1;
        let action = SoarAction {
            id: format!("SOAR-{:05}", self.seq),
            timestamp_ms: alert.timestamp_ms + 25,
            action_type: SoarActionType::IsolateHost,
            target_host: host_id.to_string(),
            target_edge_id: String::new(),
            reason: format!(
                "Isolated compromised host {} after {} ({})",
                host_id, alert.rule_id, alert.technique
            ),
            alert_id: alert.id.clone(),
            rolled_back: false,
        };
        self.history.push(action.clone());
        Some(action)
    }

    fn block_outbound_edges(
        &mut self,
        alert: &Alert,
        host_id: &str,
        topology: &mut Topology,
    ) -> Option<SoarAction> {
        let key = (SoarActionType::BlockEgressIp, host_id.to_string());
        if self.executed_keys.contains(&key) {
            return None;
        }
        let mut first_edge = String::new();
        for edge in &mut topology.edges {
            if edge.from == host_id && !edge.blocked {
                edge.blocked = true;
                if first_edge.is_empty() {
                    first_edge = edge.id.clone();
                }
                self.mutations.push(RollbackMutation::EdgeBlocked {
                    edge_id: edge.id.clone(),
                });
            }
        }
        self.executed_keys.insert(key);
        self.seq += 1;
        let action = SoarAction {
            id: format!("SOAR-{:05}", self.seq),
            timestamp_ms: alert.timestamp_ms + 20,
            action_type: SoarActionType::BlockEgressIp,
            target_host: host_id.to_string(),
            target_edge_id: first_edge,
            reason: format!(
                "Blocked outbound egress/lateral edges from {} after {} ({})",
                host_id, alert.rule_id, alert.technique
            ),
            alert_id: alert.id.clone(),
            rolled_back: false,
        };
        self.history.push(action.clone());
        Some(action)
    }

    fn record_non_graph_action(
        &mut self,
        alert: &Alert,
        action_type: SoarActionType,
        host_id: &str,
        reason_prefix: &str,
    ) -> Option<SoarAction> {
        let key = (action_type, host_id.to_string());
        if !self.executed_keys.insert(key) {
            return None;
        }
        self.seq += 1;
        let action = SoarAction {
            id: format!("SOAR-{:05}", self.seq),
            timestamp_ms: alert.timestamp_ms + 20,
            action_type,
            target_host: host_id.to_string(),
            target_edge_id: String::new(),
            reason: format!("{reason_prefix} ({})", alert.technique),
            alert_id: alert.id.clone(),
            rolled_back: false,
        };
        self.history.push(action.clone());
        Some(action)
    }
}
