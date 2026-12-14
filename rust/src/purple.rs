//! Core `ObsidianEngine` state machine and 3-phase Closed-Loop Purple-Team Validation Engine.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::time::Instant;

use crate::blue_detect::BlueDetector;
use crate::blue_soar::SoarEngine;
use crate::error::Result;
use crate::graph::{blast_radius_from, compute_min_cut_hardening, topology_snapshot};
use crate::model::{
    technique_name, Alert, CampaignRunReport, HardeningReport, HealthResponse, IngestResponse,
    MitreCoverageEntry, PhaseMetrics, ResetResponse, SoarAction, TelemetryEvent, Topology,
    TopologySnapshot, VaultVerifyReport, WargameReport, WargameRequest, AUTHOR_NAME, ENGINE_NAME,
    ENGINE_VERSION,
};
use crate::red_sim::{campaign_rng, default_campaign_ids, emulate_step, find_campaign};
use crate::vault::EvidenceVault;

/// Maximum retained recent alerts/SOAR records for live TUI and status snapshots.
const MAX_RECENT_ITEMS: usize = 128;

/// Unified stateful engine coordinating Topology, Red Sim, Blue Detect, SOAR, and Crypto Vault.
pub struct ObsidianEngine {
    pub topology: Topology,
    pub detector: BlueDetector,
    pub soar: SoarEngine,
    pub vault: EvidenceVault,
    pub recent_alerts: Vec<Alert>,
    pub recent_soar: Vec<SoarAction>,
    pub last_wargame: Option<WargameReport>,
    pub last_defense_score: f64,
    started_at: Instant,
}

impl ObsidianEngine {
    /// Creates a fresh `ObsidianEngine` with default enclave topology, baseline rules, and vault.
    pub fn new(vault_seed: Option<u64>) -> Result<Self> {
        let topology = Topology::default_enclave();
        let detector = BlueDetector::new()?;
        let soar = SoarEngine::new();
        let vault = EvidenceVault::new(vault_seed)?;
        Ok(Self {
            topology,
            detector,
            soar,
            vault,
            recent_alerts: Vec::new(),
            recent_soar: Vec::new(),
            last_wargame: None,
            last_defense_score: 0.0,
            started_at: Instant::now(),
        })
    }

    /// Returns a live `HealthResponse` summarizing engine uptime, rules, vault, and posture.
    pub fn health(&self) -> HealthResponse {
        let elapsed = self.started_at.elapsed().as_millis();
        let uptime_ms = u64::try_from(elapsed).unwrap_or(u64::MAX);
        HealthResponse {
            status: "ok".into(),
            engine: ENGINE_NAME.into(),
            version: ENGINE_VERSION.into(),
            author: AUTHOR_NAME.into(),
            uptime_ms,
            vault_entries: self.vault.len(),
            vault_root_hex: self.vault.root_hash_hex(),
            active_rules: self.detector.active_rule_count(),
            total_rules: self.detector.rules().len(),
            defense_score: self.last_defense_score,
        }
    }

    /// Returns a computed `TopologySnapshot` of the current Digital-Twin graph.
    pub fn topology_snapshot(&self) -> TopologySnapshot {
        topology_snapshot(&self.topology)
    }

    /// Resets topology, baseline detection rules, and SOAR state while preserving the
    /// append-only cryptographic Merkle vault chain.
    pub fn reset_twin(&mut self) -> Result<ResetResponse> {
        self.topology = Topology::default_enclave();
        self.detector.reset_to_baseline()?;
        self.soar.reset();
        self.recent_alerts.clear();
        self.recent_soar.clear();
        self.last_defense_score = 0.0;

        self.vault.append_json(
            "TWIN_RESET",
            &serde_json::json!({
                "nodes": self.topology.nodes.len(),
                "edges": self.topology.edges.len(),
                "active_rules": self.detector.active_rule_count(),
            }),
        )?;
        self.vault.record_checkpoint();

        Ok(ResetResponse {
            status: "reset_complete".into(),
            topology_nodes: self.topology.nodes.len(),
            topology_edges: self.topology.edges.len(),
            active_rules: self.detector.active_rule_count(),
            vault_entries: self.vault.len(),
            vault_root_hex: self.vault.root_hash_hex(),
            topology: self.topology_snapshot(),
        })
    }

    /// Ingests external synthetic telemetry events through Blue-Team detection, optional SOAR,
    /// and the cryptographic BLAKE3/Ed25519 evidence vault.
    pub fn ingest_telemetry(
        &mut self,
        events: &[TelemetryEvent],
        autonomous_soar: bool,
    ) -> Result<IngestResponse> {
        let mut alerts = Vec::new();
        let mut soar_actions = Vec::new();

        for event in events {
            self.vault.append_json("TELEMETRY", event)?;
            let ev_alerts = self.detector.evaluate_event(event);
            for alert in ev_alerts {
                self.vault.append_json("ALERT", &alert)?;
                if autonomous_soar {
                    let actions = self.soar.respond_to_alert(&alert, &mut self.topology);
                    for action in actions {
                        self.vault.append_json("SOAR_ACTION", &action)?;
                        push_bounded(&mut self.recent_soar, action.clone());
                        soar_actions.push(action);
                    }
                }
                push_bounded(&mut self.recent_alerts, alert.clone());
                alerts.push(alert);
            }
        }

        Ok(IngestResponse {
            ingested: events.len(),
            alerts_triggered: alerts.len(),
            soar_actions_taken: soar_actions.len(),
            alerts,
            soar_actions,
            vault_entries: self.vault.len(),
            vault_root_hex: self.vault.root_hash_hex(),
        })
    }

    /// Runs the Attack-Graph Min-Cut Choke-Point Hardening solver and logs the decision to vault.
    pub fn harden_graph(&mut self, max_cuts: usize, apply: bool) -> Result<HardeningReport> {
        let effective_cuts = if max_cuts == 0 { 4 } else { max_cuts };
        let mut report = compute_min_cut_hardening(
            &mut self.topology,
            effective_cuts,
            apply,
            self.vault.root_hash_hex(),
        );
        self.vault.append_json(
            "GRAPH_HARDENING",
            &serde_json::json!({
                "applied": report.applied,
                "max_cuts": report.max_cuts,
                "choke_point_edges": report.choke_point_edges,
                "after_reachable_crown_jewels": report.after_reachable_crown_jewels,
            }),
        )?;
        self.vault.record_checkpoint();
        report.vault_root_hex = self.vault.root_hash_hex();
        Ok(report)
    }

    /// Runs a single Red-Team synthetic campaign against the live Digital-Twin topology,
    /// feeding all emitted telemetry through Blue-Team detection, optional SOAR, and vault.
    pub fn run_campaign(
        &mut self,
        campaign_id: &str,
        seed: u64,
        autonomous_soar: bool,
    ) -> Result<CampaignRunReport> {
        let spec = find_campaign(campaign_id)?;
        let mut rng = campaign_rng(seed, campaign_id);
        let base_ts = crate::model::now_ms();
        self.detector.clear_ephemeral_window();

        let mut reached_hosts = vec![spec.entry_node.to_string()];
        let mut attack_path = vec![spec.entry_node.to_string()];
        let mut events = Vec::with_capacity(spec.steps.len());
        let mut alerts = Vec::new();
        let mut soar_actions = Vec::new();
        let mut steps_executed = 0usize;
        let mut steps_blocked = 0usize;
        let mut detect_latencies: Vec<u64> = Vec::new();
        let mut response_latencies: Vec<u64> = Vec::new();

        for step in &spec.steps {
            let outcome = emulate_step(
                spec.id,
                step,
                &self.topology,
                &reached_hosts,
                base_ts,
                &mut rng,
            );
            if outcome.blocked {
                steps_blocked += 1;
            } else {
                steps_executed += 1;
                if let Some(ref reached) = outcome.reached_host {
                    if reached != "internet" {
                        if let Some(node) = self.topology.find_node_mut(reached) {
                            node.compromised = true;
                        }
                        if !reached_hosts.contains(reached) {
                            reached_hosts.push(reached.clone());
                        }
                        if attack_path.last().is_none_or(|last| last != reached) {
                            attack_path.push(reached.clone());
                        }
                    }
                }
            }

            self.vault.append_json("TELEMETRY", &outcome.event)?;
            let step_alerts = self.detector.evaluate_event(&outcome.event);
            for alert in step_alerts {
                let detect_ms = alert.timestamp_ms.saturating_sub(outcome.event.timestamp_ms);
                detect_latencies.push(detect_ms);
                self.vault.append_json("ALERT", &alert)?;
                if autonomous_soar {
                    let actions = self.soar.respond_to_alert(&alert, &mut self.topology);
                    for action in actions {
                        response_latencies
                            .push(action.timestamp_ms.saturating_sub(outcome.event.timestamp_ms));
                        self.vault.append_json("SOAR_ACTION", &action)?;
                        push_bounded(&mut self.recent_soar, action.clone());
                        soar_actions.push(action);
                    }
                }
                push_bounded(&mut self.recent_alerts, alert.clone());
                alerts.push(alert);
            }
            events.push(outcome.event);
        }

        let reached_crown_jewels: Vec<String> = self
            .topology
            .crown_jewels
            .iter()
            .filter(|cj| reached_hosts.contains(cj))
            .cloned()
            .collect();
        let crown_jewel_reached = !reached_crown_jewels.is_empty();

        let blast_radius = compute_campaign_blast_radius(&self.topology, &reached_hosts);
        let mitre = summarize_campaign_mitre(&events, &alerts);

        let total_techs = mitre.coverage.len().max(1);
        let covered_techs = mitre
            .coverage
            .iter()
            .filter(|m| m.status != "MISSED")
            .count();
        let detection_rate_pct = round1((covered_techs as f64 / total_techs as f64) * 100.0);
        let prevention_rate_pct = if !crown_jewel_reached && steps_blocked > 0 {
            100.0
        } else if steps_blocked > 0 {
            round1((steps_blocked as f64 / spec.steps.len().max(1) as f64) * 100.0)
        } else {
            0.0
        };

        let mttd_ms = mean_u64(&detect_latencies);
        let mttr_ms = mean_u64(&response_latencies);
        let defense_score = compute_defense_score(
            detection_rate_pct,
            prevention_rate_pct,
            reached_crown_jewels.len(),
            self.topology.crown_jewels.len(),
            blast_radius,
            self.topology.nodes.len(),
        );
        self.last_defense_score = defense_score;

        Ok(CampaignRunReport {
            campaign_id: spec.id.to_string(),
            campaign_name: spec.name.to_string(),
            seed,
            autonomous_soar,
            events_generated: events.len(),
            steps_executed,
            steps_blocked,
            alerts_triggered: alerts.len(),
            soar_actions_taken: soar_actions.len(),
            detection_rate_pct,
            prevention_rate_pct,
            mttd_ms,
            mttr_ms,
            blast_radius,
            crown_jewel_reached,
            reached_crown_jewels,
            attack_path,
            events,
            alerts,
            soar_actions,
            mitre_coverage: mitre.coverage,
            defense_score,
            detected_techniques: mitre.detected,
            prevented_techniques: mitre.prevented,
            missed_techniques: mitre.missed,
            vault_root_hex: self.vault.root_hash_hex(),
        })
    }

    /// Executes the full 3-phase Closed-Loop Purple-Team War-Game:
    /// 1. Baseline unhardened evaluation (exposes crown jewels and MITRE blind spots)
    /// 2. Autonomous Attack-Graph Min-Cut Hardening + Blue-Team Rule Auto-Synthesis
    /// 3. Post-Hardening Verification across all campaigns + Cryptographic Vault Audit
    pub fn run_wargame(&mut self, req: &WargameRequest) -> Result<WargameReport> {
        let campaigns_run = if req.campaign_ids.is_empty() {
            default_campaign_ids()
        } else {
            req.campaign_ids.clone()
        };
        for cid in &campaigns_run {
            find_campaign(cid)?;
        }
        let seed = if req.seed == 0 { 2026 } else { req.seed };
        let max_cuts = if req.max_cuts == 0 { 4 } else { req.max_cuts };

        // Phase 1: Baseline unhardened twin + initial baseline rules, passive monitoring.
        self.topology = Topology::default_enclave();
        self.detector.reset_to_baseline()?;
        self.soar.reset();
        self.recent_alerts.clear();
        self.recent_soar.clear();

        let mut baseline_reports = Vec::with_capacity(campaigns_run.len());
        let mut baseline_compromised_nodes: HashSet<String> = HashSet::new();
        for cid in &campaigns_run {
            clear_compromised_flags(&mut self.topology);
            let report = self.run_campaign(cid, seed, false)?;
            for node in &report.attack_path {
                baseline_compromised_nodes.insert(node.clone());
            }
            baseline_reports.push(report);
        }
        let baseline_seeds: Vec<String> = baseline_compromised_nodes.into_iter().collect();
        let baseline_blast = blast_radius_from(&self.topology, &baseline_seeds);
        let baseline = aggregate_phase_metrics(
            baseline_reports,
            baseline_blast,
            self.topology.crown_jewels.len(),
            self.topology.nodes.len(),
        );
        self.vault.record_checkpoint();

        // Phase 2: Autonomous Min-Cut Choke-Point Hardening + Auto-Rule Synthesis.
        clear_compromised_flags(&mut self.topology);
        let hardening = self.harden_graph(max_cuts, true)?;
        let synthesized_rules = self
            .detector
            .synthesize_rules_for_blind_spots(&baseline.missed_techniques)?;
        self.vault.append_json(
            "RULE_SYNTHESIS",
            &serde_json::json!({
                "synthesized_count": synthesized_rules.len(),
                "rule_ids": synthesized_rules.iter().map(|r| &r.id).collect::<Vec<_>>(),
            }),
        )?;
        self.vault.record_checkpoint();

        // Phase 3: Post-Hardening Verification across all campaigns with Autonomous SOAR.
        let mut post_reports = Vec::with_capacity(campaigns_run.len());
        let mut post_max_blast = 0usize;
        for cid in &campaigns_run {
            clear_compromised_flags(&mut self.topology);
            self.soar.rollback_soar_actions(&mut self.topology);
            let report = self.run_campaign(cid, seed, true)?;
            post_max_blast = post_max_blast.max(report.blast_radius);
            post_reports.push(report);
        }
        clear_compromised_flags(&mut self.topology);
        self.soar.rollback_soar_actions(&mut self.topology);
        let post_hardening = aggregate_phase_metrics(
            post_reports,
            post_max_blast,
            self.topology.crown_jewels.len(),
            self.topology.nodes.len(),
        );

        let score_delta = round1(post_hardening.defense_score - baseline.defense_score);
        let detection_delta_pct =
            round1(post_hardening.detection_rate_pct - baseline.detection_rate_pct);
        let prevention_delta_pct =
            round1(post_hardening.prevention_rate_pct - baseline.prevention_rate_pct);
        let blast_radius_reduction = baseline
            .blast_radius
            .saturating_sub(post_hardening.blast_radius);

        self.vault.append_json(
            "WARGAME_COMPLETE",
            &serde_json::json!({
                "seed": seed,
                "baseline_score": baseline.defense_score,
                "post_score": post_hardening.defense_score,
                "score_delta": score_delta,
                "crown_jewels_compromised_after": post_hardening.crown_jewels_compromised,
            }),
        )?;
        let vault_verify = self.vault.verify_vault();
        let vault_root_hex = vault_verify.root_hash_hex.clone();
        let vault_entries = vault_verify.entry_count;
        self.last_defense_score = post_hardening.defense_score;

        let report = WargameReport {
            seed,
            campaigns_run,
            baseline,
            hardening,
            synthesized_rules,
            post_hardening,
            score_delta,
            detection_delta_pct,
            prevention_delta_pct,
            blast_radius_reduction,
            vault_root_hex,
            vault_entries,
            vault_verify,
        };
        self.last_wargame = Some(report.clone());
        Ok(report)
    }

    /// Runs full cryptographic verification of the evidence vault.
    pub fn verify_vault(&mut self) -> VaultVerifyReport {
        self.vault.verify_vault()
    }
}

fn clear_compromised_flags(topology: &mut Topology) {
    for node in &mut topology.nodes {
        node.compromised = false;
    }
}

fn push_bounded<T>(buf: &mut Vec<T>, item: T) {
    if buf.len() >= MAX_RECENT_ITEMS {
        buf.remove(0);
    }
    buf.push(item);
}

fn compute_campaign_blast_radius(topology: &Topology, reached_hosts: &[String]) -> usize {
    let reachable_after = blast_radius_from(topology, reached_hosts);
    reachable_after.max(reached_hosts.len())
}

struct MitreSummary {
    coverage: Vec<MitreCoverageEntry>,
    detected: Vec<String>,
    prevented: Vec<String>,
    missed: Vec<String>,
}

fn summarize_campaign_mitre(events: &[TelemetryEvent], alerts: &[Alert]) -> MitreSummary {
    let mut entries: BTreeMap<String, MitreCoverageEntry> = BTreeMap::new();
    let mut detected_set: BTreeSet<String> = BTreeSet::new();
    let mut prevented_set: BTreeSet<String> = BTreeSet::new();

    for event in events {
        if event.mitre_technique.is_empty() {
            continue;
        }
        let tech = event.mitre_technique.clone();
        let entry = entries
            .entry(tech.clone())
            .or_insert_with(|| MitreCoverageEntry {
                tactic: event.mitre_tactic.clone(),
                technique: tech.clone(),
                name: technique_name(&tech).to_string(),
                status: "MISSED".into(),
                rule_ids: Vec::new(),
                hits: 0,
            });
        if event.blocked {
            prevented_set.insert(tech);
            entry.status = "PREVENTED".into();
        }
    }

    for alert in alerts {
        if alert.technique == "T1000" {
            continue;
        }
        if let Some(entry) = entries.get_mut(&alert.technique) {
            entry.hits += 1;
            if !entry.rule_ids.contains(&alert.rule_id) {
                entry.rule_ids.push(alert.rule_id.clone());
            }
            detected_set.insert(alert.technique.clone());
            if entry.status != "PREVENTED" {
                entry.status = "DETECTED".into();
            }
        }
    }

    let mut missed = Vec::new();
    let mut coverage = Vec::with_capacity(entries.len());
    for entry in entries.into_values() {
        if entry.status == "MISSED" {
            missed.push(entry.technique.clone());
        }
        coverage.push(entry);
    }

    MitreSummary {
        coverage,
        detected: detected_set.into_iter().collect(),
        prevented: prevented_set.into_iter().collect(),
        missed,
    }
}

fn aggregate_phase_metrics(
    campaigns: Vec<CampaignRunReport>,
    blast_radius: usize,
    total_crown_jewels: usize,
    total_nodes: usize,
) -> PhaseMetrics {
    let mut merged_mitre: BTreeMap<String, MitreCoverageEntry> = BTreeMap::new();
    let mut compromised_jewels: BTreeSet<String> = BTreeSet::new();
    let mut total_events = 0usize;
    let mut total_alerts = 0usize;
    let mut total_soar_actions = 0usize;
    let mut mttd_samples = Vec::new();
    let mut mttr_samples = Vec::new();
    let mut prevented_campaigns = 0usize;

    for report in &campaigns {
        total_events += report.events_generated;
        total_alerts += report.alerts_triggered;
        total_soar_actions += report.soar_actions_taken;
        if report.mttd_ms > 0 {
            mttd_samples.push(report.mttd_ms);
        }
        if report.mttr_ms > 0 {
            mttr_samples.push(report.mttr_ms);
        }
        if !report.crown_jewel_reached && report.steps_blocked > 0 {
            prevented_campaigns += 1;
        }
        for cj in &report.reached_crown_jewels {
            compromised_jewels.insert(cj.clone());
        }
        for cell in &report.mitre_coverage {
            let acc = merged_mitre
                .entry(cell.technique.clone())
                .or_insert_with(|| cell.clone());
            acc.hits = acc.hits.max(cell.hits);
            for rid in &cell.rule_ids {
                if !acc.rule_ids.contains(rid) {
                    acc.rule_ids.push(rid.clone());
                }
            }
            if status_rank(&cell.status) > status_rank(&acc.status) {
                acc.status = cell.status.clone();
            }
        }
    }

    let mitre_coverage: Vec<MitreCoverageEntry> = merged_mitre.into_values().collect();
    let missed_techniques: Vec<String> = mitre_coverage
        .iter()
        .filter(|m| m.status == "MISSED")
        .map(|m| m.technique.clone())
        .collect();
    let total_techs = mitre_coverage.len().max(1);
    let covered_techs = mitre_coverage
        .iter()
        .filter(|m| m.status != "MISSED")
        .count();

    let detection_rate_pct = round1((covered_techs as f64 / total_techs as f64) * 100.0);
    let prevention_rate_pct =
        round1((prevented_campaigns as f64 / campaigns.len().max(1) as f64) * 100.0);
    let crown_jewels_compromised = compromised_jewels.len();
    let defense_score = compute_defense_score(
        detection_rate_pct,
        prevention_rate_pct,
        crown_jewels_compromised,
        total_crown_jewels,
        blast_radius,
        total_nodes,
    );

    PhaseMetrics {
        defense_score,
        detection_rate_pct,
        prevention_rate_pct,
        mttd_ms: mean_u64(&mttd_samples),
        mttr_ms: mean_u64(&mttr_samples),
        blast_radius,
        crown_jewels_compromised,
        total_events,
        total_alerts,
        total_soar_actions,
        missed_techniques,
        campaigns,
        mitre_coverage,
    }
}

fn status_rank(status: &str) -> u8 {
    match status {
        "PREVENTED" => 2,
        "DETECTED" => 1,
        _ => 0,
    }
}

fn compute_defense_score(
    detection_rate_pct: f64,
    prevention_rate_pct: f64,
    compromised_jewels: usize,
    total_jewels: usize,
    blast_radius: usize,
    total_nodes: usize,
) -> f64 {
    let detect_pts = 35.0 * (detection_rate_pct / 100.0).clamp(0.0, 1.0);
    let prevent_pts = 35.0 * (prevention_rate_pct / 100.0).clamp(0.0, 1.0);
    let jewel_ratio = if total_jewels == 0 {
        1.0
    } else {
        1.0 - (compromised_jewels as f64 / total_jewels as f64).clamp(0.0, 1.0)
    };
    let jewel_pts = 20.0 * jewel_ratio;
    let blast_ratio = if total_nodes == 0 {
        1.0
    } else {
        1.0 - (blast_radius as f64 / total_nodes as f64).clamp(0.0, 1.0)
    };
    let blast_pts = 10.0 * blast_ratio;
    let raw = (detect_pts + prevent_pts + jewel_pts + blast_pts).clamp(0.0, 100.0);
    round1(raw)
}

fn mean_u64(samples: &[u64]) -> u64 {
    if samples.is_empty() {
        return 0;
    }
    let sum: u128 = samples.iter().map(|&v| u128::from(v)).sum();
    u64::try_from(sum / (samples.len() as u128)).unwrap_or(0)
}

fn round1(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}
