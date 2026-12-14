//! Canonical `snake_case` domain models and API DTOs for `obsidian-core`.

use serde::{Deserialize, Serialize};

/// Canonical author attribution for `obsidian-nexus`.
pub const AUTHOR_NAME: &str = "LIMITLESS (Barbu Mario-Mihael)";

/// Engine identifier reported on `/api/v1/health`.
pub const ENGINE_NAME: &str = "obsidian-core";

/// Engine crate version.
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Single host/enclave node in the Digital-Twin topology graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyNode {
    pub id: String,
    pub label: String,
    pub zone: String,
    pub criticality: u8,
    pub compromised: bool,
    pub isolated: bool,
    pub x: u32,
    pub y: u32,
}

/// Directed lateral/trust edge in the Digital-Twin topology graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TopologyEdge {
    pub id: String,
    pub from: String,
    pub to: String,
    pub protocol: String,
    pub cost: f64,
    pub mitre: String,
    pub blocked: bool,
    pub is_choke_point: bool,
}

/// Full mutable Digital-Twin network topology.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Topology {
    pub nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
    pub crown_jewels: Vec<String>,
    pub entrypoints: Vec<String>,
}

impl Default for Topology {
    fn default() -> Self {
        Self::default_enclave()
    }
}

impl Topology {
    /// Builds the default 10-node, 17-edge classified enterprise/enclave Digital Twin.
    ///
    /// Node `(x, y)` coordinates fit cleanly inside a `960x440` SVG viewBox.
    /// By Menger's theorem, there are 4 pairwise edge-disjoint directed paths from
    /// `{internet, corp-ws}` to `{vault-db, pki-root}`, yielding an exact minimum
    /// choke-point cut of 4 edges (`e13`, `e14`, `e15`, `e16`).
    pub fn default_enclave() -> Self {
        let nodes = vec![
            TopologyNode {
                id: "internet".into(),
                label: "External Threat Edge".into(),
                zone: "external".into(),
                criticality: 1,
                compromised: false,
                isolated: false,
                x: 75,
                y: 220,
            },
            TopologyNode {
                id: "dmz-gw".into(),
                label: "DMZ Edge Gateway".into(),
                zone: "dmz".into(),
                criticality: 4,
                compromised: false,
                isolated: false,
                x: 215,
                y: 140,
            },
            TopologyNode {
                id: "web-api".into(),
                label: "Public Web/API Tier".into(),
                zone: "dmz".into(),
                criticality: 6,
                compromised: false,
                isolated: false,
                x: 375,
                y: 110,
            },
            TopologyNode {
                id: "ci-runner".into(),
                label: "CI/CD Build Runner".into(),
                zone: "corp".into(),
                criticality: 6,
                compromised: false,
                isolated: false,
                x: 375,
                y: 230,
            },
            TopologyNode {
                id: "corp-ws".into(),
                label: "Corp Workstation".into(),
                zone: "corp".into(),
                criticality: 5,
                compromised: false,
                isolated: false,
                x: 215,
                y: 330,
            },
            TopologyNode {
                id: "idp-sso".into(),
                label: "Identity / SSO Core".into(),
                zone: "identity".into(),
                criticality: 9,
                compromised: false,
                isolated: false,
                x: 560,
                y: 145,
            },
            TopologyNode {
                id: "jump-bastion".into(),
                label: "Privileged Jump Bastion".into(),
                zone: "identity".into(),
                criticality: 8,
                compromised: false,
                isolated: false,
                x: 560,
                y: 310,
            },
            TopologyNode {
                id: "ot-plc".into(),
                label: "OT / SCADA PLC Bus".into(),
                zone: "ot".into(),
                criticality: 9,
                compromised: false,
                isolated: false,
                x: 735,
                y: 345,
            },
            TopologyNode {
                id: "vault-db".into(),
                label: "Classified Vault DB".into(),
                zone: "enclave".into(),
                criticality: 10,
                compromised: false,
                isolated: false,
                x: 855,
                y: 115,
            },
            TopologyNode {
                id: "pki-root".into(),
                label: "Root PKI / HSM CA".into(),
                zone: "enclave".into(),
                criticality: 10,
                compromised: false,
                isolated: false,
                x: 855,
                y: 235,
            },
        ];

        let edges = vec![
            TopologyEdge {
                id: "e01".into(),
                from: "internet".into(),
                to: "dmz-gw".into(),
                protocol: "HTTPS/443".into(),
                cost: 1.5,
                mitre: "T1190".into(),
                blocked: false,
                is_choke_point: false,
            },
            TopologyEdge {
                id: "e02".into(),
                from: "internet".into(),
                to: "ci-runner".into(),
                protocol: "WEBHOOK/443".into(),
                cost: 2.2,
                mitre: "T1195".into(),
                blocked: false,
                is_choke_point: false,
            },
            TopologyEdge {
                id: "e03".into(),
                from: "internet".into(),
                to: "jump-bastion".into(),
                protocol: "VPN-SSH/22".into(),
                cost: 3.0,
                mitre: "T1133".into(),
                blocked: false,
                is_choke_point: false,
            },
            TopologyEdge {
                id: "e04".into(),
                from: "dmz-gw".into(),
                to: "web-api".into(),
                protocol: "GRPC/8443".into(),
                cost: 1.2,
                mitre: "T1190".into(),
                blocked: false,
                is_choke_point: false,
            },
            TopologyEdge {
                id: "e05".into(),
                from: "dmz-gw".into(),
                to: "corp-ws".into(),
                protocol: "HTTP-PROXY/8080".into(),
                cost: 2.0,
                mitre: "T1071".into(),
                blocked: false,
                is_choke_point: false,
            },
            TopologyEdge {
                id: "e06".into(),
                from: "web-api".into(),
                to: "idp-sso".into(),
                protocol: "OIDC-TOKEN/443".into(),
                cost: 1.8,
                mitre: "T1558".into(),
                blocked: false,
                is_choke_point: false,
            },
            TopologyEdge {
                id: "e07".into(),
                from: "web-api".into(),
                to: "ci-runner".into(),
                protocol: "ARTIFACT/9000".into(),
                cost: 2.1,
                mitre: "T1021".into(),
                blocked: false,
                is_choke_point: false,
            },
            TopologyEdge {
                id: "e08".into(),
                from: "ci-runner".into(),
                to: "idp-sso".into(),
                protocol: "SVC-ACCT/443".into(),
                cost: 1.7,
                mitre: "T1078".into(),
                blocked: false,
                is_choke_point: false,
            },
            TopologyEdge {
                id: "e09".into(),
                from: "ci-runner".into(),
                to: "jump-bastion".into(),
                protocol: "DEPLOY-SSH/22".into(),
                cost: 2.3,
                mitre: "T1021".into(),
                blocked: false,
                is_choke_point: false,
            },
            TopologyEdge {
                id: "e10".into(),
                from: "corp-ws".into(),
                to: "idp-sso".into(),
                protocol: "KERBEROS/88".into(),
                cost: 1.6,
                mitre: "T1078".into(),
                blocked: false,
                is_choke_point: false,
            },
            TopologyEdge {
                id: "e11".into(),
                from: "corp-ws".into(),
                to: "jump-bastion".into(),
                protocol: "RDP-SSH/22".into(),
                cost: 2.2,
                mitre: "T1021".into(),
                blocked: false,
                is_choke_point: false,
            },
            TopologyEdge {
                id: "e12".into(),
                from: "corp-ws".into(),
                to: "ci-runner".into(),
                protocol: "GIT-SSH/22".into(),
                cost: 1.5,
                mitre: "T1195".into(),
                blocked: false,
                is_choke_point: false,
            },
            TopologyEdge {
                id: "e13".into(),
                from: "idp-sso".into(),
                to: "vault-db".into(),
                protocol: "DB-ADMIN/5432".into(),
                cost: 1.9,
                mitre: "T1041".into(),
                blocked: false,
                is_choke_point: false,
            },
            TopologyEdge {
                id: "e14".into(),
                from: "idp-sso".into(),
                to: "pki-root".into(),
                protocol: "CA-SIGN/8443".into(),
                cost: 2.4,
                mitre: "T1486".into(),
                blocked: false,
                is_choke_point: false,
            },
            TopologyEdge {
                id: "e15".into(),
                from: "jump-bastion".into(),
                to: "vault-db".into(),
                protocol: "BASTION-SQL/5432".into(),
                cost: 2.6,
                mitre: "T1552".into(),
                blocked: false,
                is_choke_point: false,
            },
            TopologyEdge {
                id: "e16".into(),
                from: "jump-bastion".into(),
                to: "ot-plc".into(),
                protocol: "MODBUS-TLS/502".into(),
                cost: 1.8,
                mitre: "T1565".into(),
                blocked: false,
                is_choke_point: false,
            },
            TopologyEdge {
                id: "e17".into(),
                from: "ot-plc".into(),
                to: "pki-root".into(),
                protocol: "MTLS-ENROLL/8443".into(),
                cost: 2.9,
                mitre: "T1021".into(),
                blocked: false,
                is_choke_point: false,
            },
        ];

        Self {
            nodes,
            edges,
            crown_jewels: vec!["vault-db".into(), "pki-root".into()],
            entrypoints: vec!["internet".into(), "corp-ws".into()],
        }
    }

    /// Finds a node by ID.
    pub fn find_node(&self, id: &str) -> Option<&TopologyNode> {
        self.nodes.iter().find(|n| n.id == id)
    }

    /// Finds a mutable node by ID.
    pub fn find_node_mut(&mut self, id: &str) -> Option<&mut TopologyNode> {
        self.nodes.iter_mut().find(|n| n.id == id)
    }

    /// Finds an edge connecting `from -> to`.
    pub fn find_edge_between(&self, from: &str, to: &str) -> Option<&TopologyEdge> {
        self.edges.iter().find(|e| e.from == from && e.to == to)
    }

    /// Finds a mutable edge by ID.
    pub fn find_edge_mut(&mut self, id: &str) -> Option<&mut TopologyEdge> {
        self.edges.iter_mut().find(|e| e.id == id)
    }
}

/// API snapshot of the Digital-Twin topology with live attack-graph metrics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TopologySnapshot {
    pub nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
    pub crown_jewels: Vec<String>,
    pub entrypoints: Vec<String>,
    pub attack_paths: Vec<Vec<String>>,
    pub reachable_crown_jewels: usize,
    pub reachable_crown_jewel_ids: Vec<String>,
    pub blast_radius: usize,
}

/// Telemetry event category emitted by the Digital-Twin simulation or external feeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TelemetryKind {
    Process,
    Network,
    Dns,
    Tls,
    Auth,
    FileIntegrity,
}

/// Synthetic security telemetry record evaluated by the Blue-Team engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryEvent {
    pub id: String,
    pub timestamp_ms: u64,
    pub source_host: String,
    pub dest_host: String,
    pub kind: TelemetryKind,
    #[serde(default)]
    pub process_name: String,
    #[serde(default)]
    pub parent_process: String,
    #[serde(default)]
    pub command_line: String,
    #[serde(default)]
    pub dns_query: String,
    #[serde(default)]
    pub ja3_hash: String,
    #[serde(default)]
    pub bytes_out: u64,
    #[serde(default)]
    pub interval_ms: u64,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub mitre_tactic: String,
    #[serde(default)]
    pub mitre_technique: String,
    #[serde(default)]
    pub campaign_step: u32,
    #[serde(default)]
    pub blocked: bool,
}

/// Alert and detection rule severity tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Returns the uppercase string tag for logging and TUI display.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }

    /// Numeric weight used for alert scoring and defense metrics.
    pub fn score_weight(self) -> f64 {
        match self {
            Self::Low => 25.0,
            Self::Medium => 50.0,
            Self::High => 80.0,
            Self::Critical => 100.0,
        }
    }
}

/// Declarative AST for Blue-Team detection rule evaluation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RuleCondition {
    /// Regular expression matched against `command_line` or `dns_query`.
    CommandRegex { pattern: String },
    /// Case-insensitive substring match against `command_line`.
    CommandContains { needle: String },
    /// Suspicious parent -> child process spawn lineage.
    ProcessLineage { parent: String, child: String },
    /// Shannon entropy threshold on the leftmost DNS label (tunneling/exfil).
    DnsEntropyAbove { threshold: f64, min_length: usize },
    /// Known suspicious TLS JA3 fingerprint match.
    Ja3Match { hashes: Vec<String> },
    /// Online Welford z-score egress byte volume anomaly.
    EgressZScoreAbove { z_threshold: f64, min_bytes: u64 },
    /// Event kind and optional host/destination match.
    KindTarget {
        kind: TelemetryKind,
        dest_contains: String,
        command_contains: String,
    },
    /// Stateful sliding-window multi-tactic kill-chain escalation.
    KillChainTactics {
        min_distinct_tactics: usize,
        window_ms: u64,
    },
    /// Logical conjunction of sub-conditions.
    All { conditions: Vec<RuleCondition> },
    /// Logical disjunction of sub-conditions.
    Any { conditions: Vec<RuleCondition> },
}

/// Declarative Blue-Team detection rule (baseline or Purple-Team auto-synthesized).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectionRule {
    pub id: String,
    pub name: String,
    pub tactic: String,
    pub technique: String,
    pub severity: Severity,
    pub enabled: bool,
    pub auto_synthesized: bool,
    pub hits: u64,
    pub description: String,
    pub condition: RuleCondition,
}

/// Blue-Team alert triggered when a detection rule matches telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub id: String,
    pub timestamp_ms: u64,
    pub rule_id: String,
    pub rule_name: String,
    pub tactic: String,
    pub technique: String,
    pub severity: Severity,
    pub host: String,
    pub summary: String,
    pub evidence_event_id: String,
    pub score: f64,
}

/// Autonomous SOAR containment action kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SoarActionType {
    IsolateHost,
    RevokeSession,
    BlockEgressIp,
    QuarantineArtifact,
    SealEvidence,
}

/// Recorded SOAR containment decision with rollback support.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoarAction {
    pub id: String,
    pub timestamp_ms: u64,
    pub action_type: SoarActionType,
    pub target_host: String,
    pub target_edge_id: String,
    pub reason: String,
    pub alert_id: String,
    pub rolled_back: bool,
}

/// Per-technique MITRE ATT&CK evaluation cell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MitreCoverageEntry {
    pub tactic: String,
    pub technique: String,
    pub name: String,
    /// One of `"PREVENTED"`, `"DETECTED"`, or `"MISSED"`.
    pub status: String,
    pub rule_ids: Vec<String>,
    pub hits: u64,
}

/// Metadata descriptor for a built-in synthetic Red-Team campaign.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CampaignDescriptor {
    pub id: String,
    pub name: String,
    pub description: String,
    pub entry_node: String,
    pub target_crown_jewel: String,
    pub techniques: Vec<String>,
    pub steps_count: usize,
}

/// Detailed report produced by a single Red-Team campaign emulation run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CampaignRunReport {
    pub campaign_id: String,
    pub campaign_name: String,
    pub seed: u64,
    pub autonomous_soar: bool,
    pub events_generated: usize,
    pub steps_executed: usize,
    pub steps_blocked: usize,
    pub alerts_triggered: usize,
    pub soar_actions_taken: usize,
    pub detection_rate_pct: f64,
    pub prevention_rate_pct: f64,
    pub mttd_ms: u64,
    pub mttr_ms: u64,
    pub blast_radius: usize,
    pub crown_jewel_reached: bool,
    pub reached_crown_jewels: Vec<String>,
    pub attack_path: Vec<String>,
    pub events: Vec<TelemetryEvent>,
    pub alerts: Vec<Alert>,
    pub soar_actions: Vec<SoarAction>,
    pub mitre_coverage: Vec<MitreCoverageEntry>,
    pub defense_score: f64,
    pub detected_techniques: Vec<String>,
    pub prevented_techniques: Vec<String>,
    pub missed_techniques: Vec<String>,
    pub vault_root_hex: String,
}

/// Metadata for a choke-point edge chosen by the Min-Cut solver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChokePointDetail {
    pub edge_id: String,
    pub from: String,
    pub to: String,
    pub protocol: String,
    pub mitre: String,
    pub paths_eliminated: usize,
}

/// Output of the Attack-Graph Min-Cut Choke-Point Hardening solver.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HardeningReport {
    pub applied: bool,
    pub max_cuts: usize,
    pub solver_strategy: String,
    pub choke_point_edges: Vec<String>,
    pub choke_point_details: Vec<ChokePointDetail>,
    pub before_attack_paths: usize,
    pub after_attack_paths: usize,
    pub before_reachable_crown_jewels: usize,
    pub after_reachable_crown_jewels: usize,
    pub before_blast_radius: usize,
    pub after_blast_radius: usize,
    pub topology: TopologySnapshot,
    pub vault_root_hex: String,
}

/// Aggregate telemetry and security metrics for a Purple-Team War-Game phase.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PhaseMetrics {
    pub defense_score: f64,
    pub detection_rate_pct: f64,
    pub prevention_rate_pct: f64,
    pub mttd_ms: u64,
    pub mttr_ms: u64,
    pub blast_radius: usize,
    pub crown_jewels_compromised: usize,
    pub total_events: usize,
    pub total_alerts: usize,
    pub total_soar_actions: usize,
    pub missed_techniques: Vec<String>,
    pub campaigns: Vec<CampaignRunReport>,
    pub mitre_coverage: Vec<MitreCoverageEntry>,
}

/// Cryptographic audit result for the RFC 6962 BLAKE3 + Ed25519 Evidence Vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultVerifyReport {
    pub valid: bool,
    pub entry_count: usize,
    pub root_hash_hex: String,
    pub sth_signature_hex: String,
    pub public_key_hex: String,
    pub sth_timestamp_ms: u64,
    pub signature_valid: bool,
    pub inclusion_proofs_checked: usize,
    pub consistency_proof_checked: bool,
    pub consistency_proofs_checked: usize,
    pub tamper_detected: bool,
    pub hash_algorithm: String,
    pub signature_algorithm: String,
    pub detail: String,
}

/// Full 3-phase Closed-Loop Purple-Team War-Game output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WargameReport {
    pub seed: u64,
    pub campaigns_run: Vec<String>,
    pub baseline: PhaseMetrics,
    pub hardening: HardeningReport,
    pub synthesized_rules: Vec<DetectionRule>,
    pub post_hardening: PhaseMetrics,
    pub score_delta: f64,
    pub detection_delta_pct: f64,
    pub prevention_delta_pct: f64,
    pub blast_radius_reduction: usize,
    pub vault_root_hex: String,
    pub vault_entries: usize,
    pub vault_verify: VaultVerifyReport,
}

/// Response returned by `GET /api/v1/health`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub engine: String,
    pub version: String,
    pub author: String,
    pub uptime_ms: u64,
    pub vault_entries: usize,
    pub vault_root_hex: String,
    pub active_rules: usize,
    pub total_rules: usize,
    pub defense_score: f64,
}

/// Response returned by `GET /api/v1/campaigns`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CampaignListResponse {
    pub campaigns: Vec<CampaignDescriptor>,
}

/// Response returned by `GET /api/v1/rules`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleListResponse {
    pub rules: Vec<DetectionRule>,
    pub active_count: usize,
    pub total_count: usize,
}

/// Optional payload for `POST /api/v1/rules/{id}/toggle`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToggleRuleRequest {
    pub enabled: Option<bool>,
}

/// Payload for `POST /api/v1/red/emulate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmulateRequest {
    pub campaign_id: String,
    #[serde(default = "default_seed")]
    pub seed: u64,
    #[serde(default = "default_true")]
    pub autonomous_soar: bool,
}

/// Payload for `POST /api/v1/blue/ingest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestRequest {
    pub events: Vec<TelemetryEvent>,
    #[serde(default)]
    pub autonomous_soar: bool,
}

/// Response returned by `POST /api/v1/blue/ingest`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IngestResponse {
    pub ingested: usize,
    pub alerts_triggered: usize,
    pub soar_actions_taken: usize,
    pub alerts: Vec<Alert>,
    pub soar_actions: Vec<SoarAction>,
    pub vault_entries: usize,
    pub vault_root_hex: String,
}

/// Payload for `POST /api/v1/graph/harden`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardenRequest {
    #[serde(default = "default_max_cuts")]
    pub max_cuts: usize,
    #[serde(default = "default_true")]
    pub apply: bool,
}

/// Payload for `POST /api/v1/purple/wargame`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WargameRequest {
    #[serde(default)]
    pub campaign_ids: Vec<String>,
    #[serde(default = "default_seed")]
    pub seed: u64,
    #[serde(default = "default_max_cuts")]
    pub max_cuts: usize,
}

/// Response returned by `POST /api/v1/reset`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResetResponse {
    pub status: String,
    pub topology_nodes: usize,
    pub topology_edges: usize,
    pub active_rules: usize,
    pub vault_entries: usize,
    pub vault_root_hex: String,
    pub topology: TopologySnapshot,
}

/// Server-Sent Event envelope broadcasted on `/api/v1/stream`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StreamEnvelope {
    pub event_type: String,
    pub timestamp_ms: u64,
    pub payload: serde_json::Value,
}

fn default_seed() -> u64 {
    2026
}

fn default_true() -> bool {
    true
}

fn default_max_cuts() -> usize {
    4
}

/// Human-readable MITRE ATT&CK technique names used across coverage reports.
pub fn technique_name(technique: &str) -> &'static str {
    match technique {
        "T1190" => "Exploit Public-Facing Application",
        "T1059" => "Command and Scripting Interpreter",
        "T1558" => "Steal or Forge Authentication Tokens",
        "T1021" => "Remote Services Lateral Movement",
        "T1048" => "Exfiltration Over Alternative Protocol (DNS)",
        "T1078" => "Valid Accounts Abuse",
        "T1087" => "Account and Directory Discovery",
        "T1552" => "Unsecured Credentials / Secret Harvest",
        "T1041" => "Exfiltration Over C2 / Vault Channel",
        "T1195" => "Supply Chain Compromise (CI/CD)",
        "T1071" => "Application Layer Protocol (JA3 C2)",
        "T1486" => "Data Encrypted / PKI Impact",
        "T1133" => "External Remote Services (VPN/SSH)",
        "T1046" => "Network Service Discovery",
        "T1565" => "Data Manipulation (OT/SCADA PLC)",
        "T1000" => "Multi-Stage Kill-Chain Correlation",
        _ => "Adversary Technique",
    }
}

/// Returns current UNIX epoch time in milliseconds without panicking.
pub fn now_ms() -> u64 {
    let millis = chrono::Utc::now().timestamp_millis();
    u64::try_from(millis).unwrap_or(0)
}
