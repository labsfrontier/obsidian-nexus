// Package client provides the pure-Go HTTP/JSON/SSE IPC client and process
// supervisor for the Rust obsidian-core cyber-range engine.
package client

import "encoding/json"

// Author identifies the creator of the obsidian-nexus suite.
const Author = "LIMITLESS (Barbu Mario-Mihael)"

// HealthResponse mirrors GET /api/v1/health from obsidian-core.
type HealthResponse struct {
	Status       string  `json:"status"`
	Engine       string  `json:"engine"`
	Version      string  `json:"version"`
	Author       string  `json:"author"`
	UptimeMs     uint64  `json:"uptime_ms"`
	VaultEntries uint64  `json:"vault_entries"`
	VaultRootHex string  `json:"vault_root_hex,omitempty"`
	ActiveRules  int     `json:"active_rules"`
	TotalRules   int     `json:"total_rules,omitempty"`
	DefenseScore float64 `json:"defense_score,omitempty"`
}

// TopologyNode represents a host or enclave asset in the digital-twin graph.
type TopologyNode struct {
	ID          string  `json:"id"`
	Label       string  `json:"label"`
	Zone        string  `json:"zone"`
	Criticality uint8   `json:"criticality"`
	Compromised bool    `json:"compromised"`
	Isolated    bool    `json:"isolated"`
	X           float64 `json:"x"`
	Y           float64 `json:"y"`
}

// TopologyEdge represents a directed trust or network traversal edge.
type TopologyEdge struct {
	ID           string  `json:"id"`
	From         string  `json:"from"`
	To           string  `json:"to"`
	Protocol     string  `json:"protocol"`
	Cost         float64 `json:"cost"`
	MITRE        string  `json:"mitre"`
	Blocked      bool    `json:"blocked"`
	IsChokePoint bool    `json:"is_choke_point"`
}

// Topology mirrors GET /api/v1/topology from obsidian-core.
type Topology struct {
	Nodes                []TopologyNode `json:"nodes"`
	Edges                []TopologyEdge `json:"edges"`
	CrownJewels          []string       `json:"crown_jewels"`
	AttackPaths          [][]string     `json:"attack_paths"`
	ReachableCrownJewels int            `json:"reachable_crown_jewels"`
	BlastRadius          int            `json:"blast_radius"`
}

// CampaignSummary describes an available synthetic Red-Team campaign.
type CampaignSummary struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Description      string   `json:"description"`
	EntryNode        string   `json:"entry_node"`
	TargetCrownJewel string   `json:"target_crown_jewel"`
	Techniques       []string `json:"techniques"`
	StepsCount       int      `json:"steps_count"`
}

// CampaignsResponse mirrors GET /api/v1/campaigns.
type CampaignsResponse struct {
	Campaigns []CampaignSummary `json:"campaigns"`
}

// DetectionRule describes a Blue-Team detection rule managed by obsidian-core.
type DetectionRule struct {
	ID              string          `json:"id"`
	Name            string          `json:"name"`
	Tactic          string          `json:"tactic"`
	Technique       string          `json:"technique"`
	Severity        string          `json:"severity"`
	Enabled         bool            `json:"enabled"`
	AutoSynthesized bool            `json:"auto_synthesized"`
	Hits            uint64          `json:"hits"`
	Description     string          `json:"description,omitempty"`
	Condition       json.RawMessage `json:"condition,omitempty"`
}

// RulesResponse mirrors GET /api/v1/rules.
type RulesResponse struct {
	Rules       []DetectionRule `json:"rules"`
	ActiveCount int             `json:"active_count,omitempty"`
	TotalCount  int             `json:"total_count,omitempty"`
}

// ToggleRuleRequest is the optional payload for POST /api/v1/rules/{id}/toggle.
type ToggleRuleRequest struct {
	Enabled *bool `json:"enabled,omitempty"`
}

// ToggleRuleResponse supports wrapped toggle responses alongside direct DetectionRule.
type ToggleRuleResponse struct {
	Rule DetectionRule `json:"rule"`
}

// TelemetryEvent represents a synthetic digital-twin telemetry record.
type TelemetryEvent struct {
	ID             string `json:"id"`
	TimestampMs    uint64 `json:"timestamp_ms"`
	SourceHost     string `json:"source_host"`
	DestHost       string `json:"dest_host"`
	Kind           string `json:"kind"`
	ProcessName    string `json:"process_name"`
	ParentProcess  string `json:"parent_process"`
	CommandLine    string `json:"command_line"`
	DNSQuery       string `json:"dns_query"`
	JA3Hash        string `json:"ja3_hash"`
	BytesOut       uint64 `json:"bytes_out"`
	IntervalMs     uint64 `json:"interval_ms"`
	User           string `json:"user"`
	MITRETactic    string `json:"mitre_tactic"`
	MITRETechnique string `json:"mitre_technique"`
	CampaignStep   uint32 `json:"campaign_step"`
	Blocked        bool   `json:"blocked,omitempty"`
}

// Alert represents a Blue-Team detection alert emitted by obsidian-core.
type Alert struct {
	ID              string `json:"id"`
	TimestampMs     uint64 `json:"timestamp_ms"`
	RuleID          string `json:"rule_id"`
	RuleName        string `json:"rule_name"`
	Tactic          string `json:"tactic"`
	Technique       string `json:"technique"`
	Severity        string `json:"severity"`
	Host            string `json:"host"`
	Summary         string `json:"summary"`
	EvidenceEventID string `json:"evidence_event_id"`
}

// SOARAction represents an autonomous containment or sealing action.
type SOARAction struct {
	ID           string `json:"id"`
	TimestampMs  uint64 `json:"timestamp_ms"`
	ActionType   string `json:"action_type"`
	TargetHost   string `json:"target_host"`
	TargetEdgeID string `json:"target_edge_id"`
	Reason       string `json:"reason"`
	AlertID      string `json:"alert_id"`
	RolledBack   bool   `json:"rolled_back"`
}

// MITRECoverageEntry reports per-technique posture within a campaign or phase.
type MITRECoverageEntry struct {
	Tactic    string   `json:"tactic"`
	Technique string   `json:"technique"`
	Name      string   `json:"name,omitempty"`
	Status    string   `json:"status"`
	RuleIDs   []string `json:"rule_ids"`
	Hits      uint64   `json:"hits"`
}

// EmulateRequest is the request body for POST /api/v1/red/emulate.
type EmulateRequest struct {
	CampaignID     string `json:"campaign_id"`
	Seed           uint64 `json:"seed,omitempty"`
	AutonomousSOAR bool   `json:"autonomous_soar"`
}

// CampaignRunReport mirrors POST /api/v1/red/emulate.
type CampaignRunReport struct {
	CampaignID         string               `json:"campaign_id"`
	CampaignName       string               `json:"campaign_name"`
	Seed               uint64               `json:"seed"`
	AutonomousSOAR     bool                 `json:"autonomous_soar"`
	EventsGenerated    int                  `json:"events_generated"`
	StepsExecuted      int                  `json:"steps_executed"`
	StepsBlocked       int                  `json:"steps_blocked"`
	AlertsTriggered    int                  `json:"alerts_triggered"`
	SOARActionsTaken   int                  `json:"soar_actions_taken"`
	DetectionRatePct   float64              `json:"detection_rate_pct"`
	PreventionRatePct  float64              `json:"prevention_rate_pct"`
	MTTDMs             float64              `json:"mttd_ms"`
	MTTRMs             float64              `json:"mttr_ms"`
	BlastRadius        int                  `json:"blast_radius"`
	CrownJewelReached  bool                 `json:"crown_jewel_reached"`
	ReachedCrownJewels []string             `json:"reached_crown_jewels"`
	AttackPath         []string             `json:"attack_path"`
	Events             []TelemetryEvent     `json:"events"`
	Alerts             []Alert              `json:"alerts"`
	SOARActions        []SOARAction         `json:"soar_actions"`
	MITRECoverage      []MITRECoverageEntry `json:"mitre_coverage"`
	DefenseScore       float64              `json:"defense_score"`
}

// IngestRequest is the request body for POST /api/v1/blue/ingest.
type IngestRequest struct {
	Events         []TelemetryEvent `json:"events"`
	AutonomousSOAR bool             `json:"autonomous_soar,omitempty"`
}

// IngestResponse mirrors POST /api/v1/blue/ingest.
type IngestResponse struct {
	Ingested         int          `json:"ingested"`
	AlertsTriggered  int          `json:"alerts_triggered"`
	SOARActionsTaken int          `json:"soar_actions_taken"`
	Alerts           []Alert      `json:"alerts"`
	SOARActions      []SOARAction `json:"soar_actions"`
	VaultEntries     uint64       `json:"vault_entries"`
	VaultRootHex     string       `json:"vault_root_hex,omitempty"`
}

// HardenRequest is the request body for POST /api/v1/graph/harden.
type HardenRequest struct {
	MaxCuts int  `json:"max_cuts,omitempty"`
	Apply   bool `json:"apply"`
}

// HardeningReport mirrors POST /api/v1/graph/harden.
type HardeningReport struct {
	Applied                    bool     `json:"applied"`
	MaxCuts                    int      `json:"max_cuts"`
	ChokePointEdges            []string `json:"choke_point_edges"`
	BeforeAttackPaths          int      `json:"before_attack_paths"`
	AfterAttackPaths           int      `json:"after_attack_paths"`
	BeforeReachableCrownJewels int      `json:"before_reachable_crown_jewels"`
	AfterReachableCrownJewels  int      `json:"after_reachable_crown_jewels"`
	BeforeBlastRadius          int      `json:"before_blast_radius"`
	AfterBlastRadius           int      `json:"after_blast_radius"`
	Topology                   Topology `json:"topology"`
}

// WargameRequest is the request body for POST /api/v1/purple/wargame.
type WargameRequest struct {
	CampaignIDs []string `json:"campaign_ids,omitempty"`
	Seed        uint64   `json:"seed,omitempty"`
}

// PhaseMetrics summarizes either the Baseline or Post-Hardening wargame phase.
type PhaseMetrics struct {
	DefenseScore           float64              `json:"defense_score"`
	DetectionRatePct       float64              `json:"detection_rate_pct"`
	PreventionRatePct      float64              `json:"prevention_rate_pct"`
	MTTDMs                 float64              `json:"mttd_ms"`
	MTTRMs                 float64              `json:"mttr_ms"`
	BlastRadius            int                  `json:"blast_radius"`
	CrownJewelsCompromised int                  `json:"crown_jewels_compromised"`
	TotalEvents            int                  `json:"total_events"`
	TotalAlerts            int                  `json:"total_alerts"`
	TotalSOARActions       int                  `json:"total_soar_actions"`
	MissedTechniques       []string             `json:"missed_techniques"`
	Campaigns              []CampaignRunReport  `json:"campaigns"`
	MITRECoverage          []MITRECoverageEntry `json:"mitre_coverage"`
}

// VaultVerifyReport mirrors GET /api/v1/vault/verify.
type VaultVerifyReport struct {
	Valid                   bool   `json:"valid"`
	EntryCount              uint64 `json:"entry_count"`
	RootHashHex             string `json:"root_hash_hex"`
	STHSignatureHex         string `json:"sth_signature_hex"`
	PublicKeyHex            string `json:"public_key_hex"`
	InclusionProofsChecked  int    `json:"inclusion_proofs_checked"`
	ConsistencyProofChecked bool   `json:"consistency_proof_checked"`
	TamperDetected          bool   `json:"tamper_detected"`
	Detail                  string `json:"detail"`
	SignatureValid          bool   `json:"signature_valid,omitempty"`
	HashAlgorithm           string `json:"hash_algorithm,omitempty"`
	SignatureAlgorithm      string `json:"signature_algorithm,omitempty"`
}

// WargameReport mirrors POST /api/v1/purple/wargame.
type WargameReport struct {
	Seed                 uint64             `json:"seed"`
	CampaignsRun         []string           `json:"campaigns_run"`
	Baseline             PhaseMetrics       `json:"baseline"`
	Hardening            HardeningReport    `json:"hardening"`
	SynthesizedRules     []DetectionRule    `json:"synthesized_rules"`
	PostHardening        PhaseMetrics       `json:"post_hardening"`
	ScoreDelta           float64            `json:"score_delta"`
	DetectionDeltaPct    float64            `json:"detection_delta_pct"`
	PreventionDeltaPct   float64            `json:"prevention_delta_pct"`
	BlastRadiusReduction int                `json:"blast_radius_reduction"`
	VaultRootHex         string             `json:"vault_root_hex"`
	VaultEntries         uint64             `json:"vault_entries"`
	VaultVerify          *VaultVerifyReport `json:"vault_verify,omitempty"`
}

// ResetResponse mirrors POST /api/v1/reset.
type ResetResponse struct {
	Status       string    `json:"status"`
	Topology     *Topology `json:"topology,omitempty"`
	ActiveRules  int       `json:"active_rules"`
	VaultEntries uint64    `json:"vault_entries"`
}

// StreamEvent represents one framed SSE event from GET /api/v1/stream.
type StreamEvent struct {
	Event string          `json:"event"`
	ID    string          `json:"id,omitempty"`
	Data  json.RawMessage `json:"data"`
}
