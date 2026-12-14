#![forbid(unsafe_code)]
//! Comprehensive 30-test verification suite for `obsidian-core`.

use std::collections::HashSet;
use std::error::Error;
use std::process::Command;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::Response;
use http_body_util::BodyExt;
use serde::de::DeserializeOwned;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;

use obsidian_core::api::{build_router, AppState};
use obsidian_core::blue_detect::{shannon_entropy, BlueDetector, WelfordTracker};
use obsidian_core::blue_soar::SoarEngine;
use obsidian_core::graph::{
    blast_radius_from, compute_min_cut_hardening, dijkstra_shortest_path, enumerate_simple_paths,
    shortest_paths_to_crown_jewels, topology_snapshot,
};
use obsidian_core::model::{
    Alert, CampaignListResponse, CampaignRunReport, DetectionRule, HardeningReport, HealthResponse,
    IngestResponse, ResetResponse, RuleListResponse, Severity, TelemetryEvent, TelemetryKind,
    Topology, TopologySnapshot, VaultVerifyReport, WargameReport, WargameRequest, AUTHOR_NAME,
    ENGINE_NAME,
};
use obsidian_core::purple::ObsidianEngine;
use obsidian_core::red_sim::default_campaign_ids;
use obsidian_core::tui::render_warroom_snapshot;
use obsidian_core::vault::{
    compute_merkle_root, generate_consistency_path, generate_inclusion_path, hash_leaf,
    verify_consistency_proof, verify_inclusion_proof, ConsistencyProof, EvidenceVault,
    InclusionProof,
};

type TestResult = Result<(), Box<dyn Error>>;

fn get_req(uri: &str) -> Result<Request<Body>, Box<dyn Error>> {
    Ok(Request::builder().uri(uri).body(Body::empty())?)
}

fn post_empty_req(uri: &str) -> Result<Request<Body>, Box<dyn Error>> {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .body(Body::empty())?;
    Ok(req)
}

fn post_json_req(uri: &str, body: &str) -> Result<Request<Body>, Box<dyn Error>> {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))?;
    Ok(req)
}

async fn body_json<T: DeserializeOwned>(resp: Response) -> Result<T, Box<dyn Error>> {
    let bytes = resp.into_body().collect().await?.to_bytes();
    Ok(serde_json::from_slice(&bytes)?)
}

fn sample_event(
    id: &str,
    ts: u64,
    kind: TelemetryKind,
    cmd: &str,
    tactic: &str,
    tech: &str,
) -> TelemetryEvent {
    TelemetryEvent {
        id: id.into(),
        timestamp_ms: ts,
        source_host: "web-api".into(),
        dest_host: "idp-sso".into(),
        kind,
        process_name: "sh".into(),
        parent_process: "nginx".into(),
        command_line: cmd.into(),
        dns_query: String::new(),
        ja3_hash: String::new(),
        bytes_out: 1_200,
        interval_ms: 1_000,
        user: "svc-sim".into(),
        mitre_tactic: tactic.into(),
        mitre_technique: tech.into(),
        campaign_step: 1,
        blocked: false,
    }
}

#[test]
fn test_01_default_topology_dimensions_and_svg_bounds() -> TestResult {
    let topo = Topology::default_enclave();
    assert_eq!(topo.nodes.len(), 10);
    assert_eq!(topo.edges.len(), 17);
    assert_eq!(topo.crown_jewels, ["vault-db", "pki-root"]);
    assert_eq!(topo.entrypoints, ["internet", "corp-ws"]);
    for node in &topo.nodes {
        assert!((10..=950).contains(&node.x));
        assert!((10..=430).contains(&node.y));
        assert!(!node.compromised);
        assert!(!node.isolated);
    }
    Ok(())
}

#[test]
fn test_02_dijkstra_shortest_path_unhardened() -> TestResult {
    let topo = Topology::default_enclave();
    let to_vault = dijkstra_shortest_path(&topo, "internet", "vault-db")
        .ok_or("expected path internet -> vault-db")?;
    assert_eq!(to_vault.nodes.first().map(String::as_str), Some("internet"));
    assert_eq!(to_vault.nodes.last().map(String::as_str), Some("vault-db"));
    assert!(to_vault.total_cost > 0.0);

    let all_shortest = shortest_paths_to_crown_jewels(&topo);
    assert_eq!(all_shortest.len(), 4);
    Ok(())
}

#[test]
fn test_03_dijkstra_respects_blocked_edges_and_isolated_nodes() -> TestResult {
    let mut topo = Topology::default_enclave();
    if let Some(node) = topo.find_node_mut("idp-sso") {
        node.isolated = true;
    }
    let rerouted = dijkstra_shortest_path(&topo, "internet", "vault-db")
        .ok_or("expected alternate path via jump-bastion")?;
    assert!(!rerouted.nodes.iter().any(|n| n == "idp-sso"));
    assert!(rerouted.nodes.iter().any(|n| n == "jump-bastion"));

    if let Some(edge) = topo.find_edge_mut("e15") {
        edge.blocked = true;
    }
    assert!(dijkstra_shortest_path(&topo, "internet", "vault-db").is_none());
    Ok(())
}

#[test]
fn test_04_blast_radius_and_simple_path_enumeration() -> TestResult {
    let topo = Topology::default_enclave();
    let empty = HashSet::new();
    let paths = enumerate_simple_paths(&topo, &empty);
    assert!(paths.len() >= 10);
    let blast = blast_radius_from(&topo, &topo.entrypoints);
    assert_eq!(blast, 10);
    let snap = topology_snapshot(&topo);
    assert_eq!(snap.reachable_crown_jewels, 2);
    assert_eq!(snap.blast_radius, 10);
    Ok(())
}

#[test]
fn test_05_min_cut_hardening_exact_disconnects_all_crown_jewels() -> TestResult {
    let mut topo = Topology::default_enclave();
    let report = compute_min_cut_hardening(&mut topo, 4, true, "deadbeef".into());
    assert!(report.applied);
    assert_eq!(report.solver_strategy, "exact_min_cut");
    assert_eq!(report.choke_point_edges, ["e13", "e14", "e15", "e16"]);
    assert!(report.before_attack_paths >= 10);
    assert_eq!(report.after_attack_paths, 0);
    assert_eq!(report.before_reachable_crown_jewels, 2);
    assert_eq!(report.after_reachable_crown_jewels, 0);
    assert!(report.after_blast_radius < report.before_blast_radius);

    for eid in &report.choke_point_edges {
        let edge = topo
            .edges
            .iter()
            .find(|e| e.id == *eid)
            .ok_or("missing cut edge")?;
        assert!(edge.blocked);
        assert!(edge.is_choke_point);
    }
    Ok(())
}

#[test]
fn test_06_min_cut_preview_does_not_mutate_live_topology() -> TestResult {
    let mut topo = Topology::default_enclave();
    let preview = compute_min_cut_hardening(&mut topo, 4, false, "cafebabe".into());
    assert!(!preview.applied);
    assert_eq!(preview.after_reachable_crown_jewels, 0);
    assert!(topo.edges.iter().all(|e| !e.blocked && !e.is_choke_point));
    Ok(())
}

#[test]
fn test_07_min_cut_partial_budget_max_cuts_3() -> TestResult {
    let mut topo = Topology::default_enclave();
    let partial = compute_min_cut_hardening(&mut topo, 3, true, "abcd".into());
    assert_eq!(partial.choke_point_edges.len(), 3);
    assert!(partial.after_attack_paths < partial.before_attack_paths);
    assert!(partial.after_reachable_crown_jewels >= 1);
    Ok(())
}

#[test]
fn test_08_red_campaign_apt_cloud_pivot_unhardened() -> TestResult {
    let mut engine = ObsidianEngine::new(Some(2026))?;
    let report = engine.run_campaign("apt-cloud-pivot", 2026, false)?;
    assert_eq!(report.events_generated, 5);
    assert_eq!(report.steps_executed, 5);
    assert_eq!(report.steps_blocked, 0);
    assert!(report.crown_jewel_reached);
    assert!(report.reached_crown_jewels.iter().any(|c| c == "vault-db"));
    assert!(report.missed_techniques.iter().any(|t| t == "T1048"));
    assert!(report.alerts_triggered >= 4);
    Ok(())
}

#[test]
fn test_09_red_campaign_insider_vault_exfil_unhardened() -> TestResult {
    let mut engine = ObsidianEngine::new(Some(2026))?;
    let report = engine.run_campaign("insider-vault-exfil", 2026, false)?;
    assert_eq!(report.events_generated, 4);
    assert!(report.crown_jewel_reached);
    assert!(report.detected_techniques.iter().any(|t| t == "T1041"));
    assert!(report.missed_techniques.iter().any(|t| t == "T1552"));
    Ok(())
}

#[test]
fn test_10_red_campaign_supply_chain_beacon_unhardened() -> TestResult {
    let mut engine = ObsidianEngine::new(Some(2026))?;
    let report = engine.run_campaign("supply-chain-beacon", 2026, false)?;
    assert_eq!(report.events_generated, 5);
    assert!(report.crown_jewel_reached);
    assert!(report.reached_crown_jewels.iter().any(|c| c == "pki-root"));
    assert!(report.detected_techniques.iter().any(|t| t == "T1071"));
    assert!(report.detected_techniques.iter().any(|t| t == "T1486"));
    Ok(())
}

#[test]
fn test_11_red_campaign_ot_scada_lateral_unhardened() -> TestResult {
    let mut engine = ObsidianEngine::new(Some(2026))?;
    let report = engine.run_campaign("ot-scada-lateral", 2026, false)?;
    assert_eq!(report.events_generated, 4);
    assert!(report.crown_jewel_reached);
    assert!(report.missed_techniques.iter().any(|t| t == "T1565"));
    Ok(())
}

#[test]
fn test_12_red_campaigns_blocked_edges_prevent_all_crown_jewel_reach() -> TestResult {
    let mut engine = ObsidianEngine::new(Some(2026))?;
    let hard = engine.harden_graph(4, true)?;
    assert_eq!(hard.after_reachable_crown_jewels, 0);

    for cid in default_campaign_ids() {
        let rep = engine.run_campaign(&cid, 2026, false)?;
        assert!(!rep.crown_jewel_reached, "campaign {cid} reached crown jewel");
        assert!(rep.steps_blocked > 0, "campaign {cid} had no blocked steps");
    }
    Ok(())
}

#[test]
fn test_13_red_campaign_determinism_same_seed_identical() -> TestResult {
    let mut e1 = ObsidianEngine::new(Some(99))?;
    let mut e2 = ObsidianEngine::new(Some(99))?;
    let r1 = e1.run_campaign("apt-cloud-pivot", 777, false)?;
    let r2 = e2.run_campaign("apt-cloud-pivot", 777, false)?;
    assert_eq!(r1.events.len(), r2.events.len());
    for (a, b) in r1.events.iter().zip(r2.events.iter()) {
        assert_eq!(a.id, b.id);
        assert_eq!(a.bytes_out, b.bytes_out);
        assert_eq!(a.command_line, b.command_line);
    }
    Ok(())
}

#[test]
fn test_14_blue_shannon_entropy_dns_tunneling_detection() -> TestResult {
    assert!(shannon_entropy("www") < 0.01);
    assert!((shannon_entropy("aaaaabbbbb") - 1.0).abs() < 1e-6);
    let high = "a9f4k2m8q7x3z1p6w5n0v8b4c2d7e9j1";
    assert!(shannon_entropy(high) > 4.0);

    let mut detector = BlueDetector::new()?;
    let synth = detector.synthesize_rules_for_blind_spots(&["T1048".into()])?;
    assert_eq!(synth.len(), 1);
    assert!(synth[0].auto_synthesized);

    let mut benign_clean = sample_event(
        "e1",
        1000,
        TelemetryKind::Dns,
        "dig example.com",
        "Exfiltration",
        "T1048",
    );
    benign_clean.dns_query = "www.example.com".into();
    benign_clean.bytes_out = 512;
    benign_clean.parent_process = "bash".into();
    let benign_alerts = detector.evaluate_event(&benign_clean);
    assert!(benign_alerts.iter().all(|a| a.technique != "T1048"));

    let mut tunnel = sample_event(
        "e2",
        2000,
        TelemetryKind::Dns,
        "dig exfil",
        "Exfiltration",
        "T1048",
    );
    tunnel.dns_query = "a9f4k2m8q7x3z1p6w5n0v8b4c2d7e9j1.exfil.sim.invalid".into();
    tunnel.bytes_out = 8192;
    tunnel.parent_process = "bash".into();
    let alerts = detector.evaluate_event(&tunnel);
    assert!(alerts.iter().any(|a| a.technique == "T1048"));
    Ok(())
}

#[test]
fn test_15_blue_ja3_and_process_lineage_detection() -> TestResult {
    let mut detector = BlueDetector::new()?;
    let mut ev = sample_event(
        "ev-ja3",
        10_000,
        TelemetryKind::Tls,
        "tls-beacon",
        "Command and Control",
        "T1071",
    );
    ev.ja3_hash = "e7d705a3286e19ea42f587b344ee6865".into();
    ev.bytes_out = 3000;
    let alerts = detector.evaluate_event(&ev);
    assert!(alerts.iter().any(|a| a.rule_id == "RULE-002"));
    assert!(alerts.iter().any(|a| a.rule_id == "RULE-009"));
    Ok(())
}

#[test]
fn test_16_blue_welford_z_score_egress_anomaly() -> TestResult {
    let tracker = WelfordTracker::with_enterprise_baseline();
    assert!(tracker.z_score(3_600.0).abs() < 1.0);
    assert!(tracker.z_score(485_000.0) > 50.0);

    let mut detector = BlueDetector::new()?;
    let mut exfil = sample_event(
        "ev-exfil",
        20_000,
        TelemetryKind::Network,
        "curl upload",
        "Exfiltration",
        "T1041",
    );
    exfil.bytes_out = 485_000;
    exfil.parent_process = "bash".into();
    let alerts = detector.evaluate_event(&exfil);
    assert!(alerts.iter().any(|a| a.rule_id == "RULE-007"));
    Ok(())
}

#[test]
fn test_17_blue_multi_tactic_kill_chain_correlator() -> TestResult {
    let mut detector = BlueDetector::new()?;
    let tactics = [
        ("Initial Access", "T1190"),
        ("Execution", "T1059"),
        ("Credential Access", "T1558"),
    ];
    let mut escalated = false;
    for (idx, (tactic, tech)) in tactics.iter().enumerate() {
        let mut ev = sample_event(
            &format!("kc-{idx}"),
            50_000 + (idx as u64) * 2_000,
            TelemetryKind::Process,
            "benign-step",
            tactic,
            tech,
        );
        ev.parent_process = "bash".into();
        let alerts = detector.evaluate_event(&ev);
        if alerts
            .iter()
            .any(|a| a.rule_id == "RULE-013" && a.severity == Severity::Critical)
        {
            escalated = true;
        }
    }
    assert!(escalated);
    Ok(())
}

#[test]
fn test_18_blue_rule_toggle_and_auto_synthesis() -> TestResult {
    let mut detector = BlueDetector::new()?;
    let off = detector.toggle_rule("RULE-009", Some(false))?;
    assert!(!off.enabled);

    let mut ev = sample_event(
        "ja3-off",
        1000,
        TelemetryKind::Tls,
        "tls-beacon",
        "Command and Control",
        "T1071",
    );
    ev.ja3_hash = "e7d705a3286e19ea42f587b344ee6865".into();
    ev.bytes_out = 1500;
    ev.parent_process = "bash".into();
    assert!(detector.evaluate_event(&ev).is_empty());

    let on = detector.toggle_rule("RULE-009", None)?;
    assert!(on.enabled);
    assert!(!detector.evaluate_event(&ev).is_empty());

    let blind_spots = ["T1048".into(), "T1552".into(), "T1565".into()];
    let created = detector.synthesize_rules_for_blind_spots(&blind_spots)?;
    assert_eq!(created.len(), 3);
    assert!(created.iter().all(|r| r.auto_synthesized && r.enabled));
    Ok(())
}

#[test]
fn test_19_soar_autonomous_containment_and_rollback() -> TestResult {
    let mut topo = Topology::default_enclave();
    if let Some(choke) = topo.find_edge_mut("e13") {
        choke.is_choke_point = true;
        choke.blocked = true;
    }

    let mut soar = SoarEngine::new();
    let alert = Alert {
        id: "ALT-00001".into(),
        timestamp_ms: 1000,
        rule_id: "RULE-009".into(),
        rule_name: "JA3 Beacon".into(),
        tactic: "Command and Control".into(),
        technique: "T1071".into(),
        severity: Severity::Critical,
        host: "ci-runner".into(),
        summary: "JA3 C2 beacon".into(),
        evidence_event_id: "evt-1".into(),
        score: 100.0,
    };

    let actions = soar.respond_to_alert(&alert, &mut topo);
    assert_eq!(actions.len(), 2);
    assert!(topo.find_node("ci-runner").is_some_and(|n| n.isolated));

    let reverted = soar.rollback_soar_actions(&mut topo);
    assert!(reverted >= 2);
    assert!(topo.find_node("ci-runner").is_some_and(|n| !n.isolated));
    assert!(topo
        .edges
        .iter()
        .find(|e| e.id == "e13")
        .is_some_and(|e| e.blocked && e.is_choke_point));
    Ok(())
}

#[test]
fn test_20_vault_rfc6962_merkle_inclusion_proofs_all_sizes() -> TestResult {
    for size in 1..=17usize {
        let leaves: Vec<[u8; 32]> = (0..size)
            .map(|i| hash_leaf(format!("obsidian-leaf-{i}").as_bytes()))
            .collect();
        let root = compute_merkle_root(&leaves);
        for (idx, &leaf_hash) in leaves.iter().enumerate() {
            let proof = InclusionProof {
                leaf_index: idx,
                tree_size: size,
                leaf_hash,
                audit_path: generate_inclusion_path(&leaves, idx),
            };
            assert!(verify_inclusion_proof(&proof, &root));

            let mut bad_root = root;
            bad_root[0] ^= 0xFF;
            assert!(!verify_inclusion_proof(&proof, &bad_root));
        }
    }
    Ok(())
}

#[test]
fn test_21_vault_rfc6962_consistency_proofs_all_pairs() -> TestResult {
    let leaves: Vec<[u8; 32]> = (0..17usize)
        .map(|i| hash_leaf(format!("checkpoint-leaf-{i}").as_bytes()))
        .collect();
    let pairs = [(1, 2), (1, 7), (3, 7), (4, 13), (7, 17), (8, 16)];
    for (old_n, new_n) in pairs.into_iter().chain(std::iter::once((17, 17))) {
        let old_root = compute_merkle_root(&leaves[..old_n]);
        let new_root = compute_merkle_root(&leaves[..new_n]);
        let proof = ConsistencyProof {
            old_size: old_n,
            new_size: new_n,
            proof_nodes: generate_consistency_path(&leaves[..new_n], old_n),
        };
        assert!(verify_consistency_proof(&proof, &old_root, &new_root));

        let mut forged = new_root;
        forged[31] ^= 0x01;
        assert!(!verify_consistency_proof(&proof, &old_root, &forged));
    }
    Ok(())
}

#[test]
fn test_22_vault_ed25519_sth_and_tamper_detection() -> TestResult {
    let mut vault = EvidenceVault::new(Some(2026))?;
    for i in 0..10 {
        vault.append_json("TEST_EVENT", &serde_json::json!({"seq": i}))?;
    }
    vault.record_checkpoint();

    let clean = vault.verify_vault();
    assert!(clean.valid);
    assert!(clean.signature_valid);
    assert!(clean.consistency_proof_checked);
    assert!(!clean.tamper_detected);
    assert_eq!(clean.inclusion_proofs_checked, clean.entry_count);

    assert!(vault.corrupt_entry_payload_for_audit(3, "{\"seq\":999999}"));
    let tampered = vault.verify_vault();
    assert!(!tampered.valid);
    assert!(tampered.tamper_detected);
    Ok(())
}

#[test]
fn test_23_purple_closed_loop_wargame_full_verification() -> TestResult {
    let mut engine = ObsidianEngine::new(Some(2026))?;
    let report = engine.run_wargame(&WargameRequest {
        campaign_ids: Vec::new(),
        seed: 2026,
        max_cuts: 4,
    })?;

    assert_eq!(report.campaigns_run.len(), 4);
    assert_eq!(report.baseline.crown_jewels_compromised, 2);
    assert_eq!(report.baseline.missed_techniques, ["T1048", "T1552", "T1565"]);
    assert!(report.baseline.detection_rate_pct < 90.0);

    assert_eq!(report.hardening.after_reachable_crown_jewels, 0);
    assert_eq!(report.hardening.after_attack_paths, 0);
    assert_eq!(report.synthesized_rules.len(), 3);

    assert_eq!(report.post_hardening.crown_jewels_compromised, 0);
    assert_eq!(report.post_hardening.detection_rate_pct, 100.0);
    assert_eq!(report.post_hardening.prevention_rate_pct, 100.0);
    assert!(report.post_hardening.missed_techniques.is_empty());
    assert!(report.score_delta > 40.0);
    assert!(report.blast_radius_reduction > 0);
    assert!(report.vault_verify.valid);
    assert!(report.vault_verify.consistency_proof_checked);
    Ok(())
}

#[tokio::test]
async fn test_24_api_health_topology_campaigns_rules_toggle() -> TestResult {
    let app = build_router(AppState::new(ObsidianEngine::new(Some(2026))?));

    let resp = app.clone().oneshot(get_req("/api/v1/health")?).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let health: HealthResponse = body_json(resp).await?;
    assert_eq!(health.status, "ok");
    assert_eq!(health.engine, ENGINE_NAME);
    assert_eq!(health.author, AUTHOR_NAME);

    let resp = app.clone().oneshot(get_req("/api/v1/topology")?).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let topo: TopologySnapshot = body_json(resp).await?;
    assert_eq!(topo.nodes.len(), 10);
    assert_eq!(topo.reachable_crown_jewels, 2);

    let resp = app.clone().oneshot(get_req("/api/v1/campaigns")?).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let camps: CampaignListResponse = body_json(resp).await?;
    assert_eq!(camps.campaigns.len(), 4);

    let resp = app.clone().oneshot(get_req("/api/v1/rules")?).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let rules: RuleListResponse = body_json(resp).await?;
    assert_eq!(rules.rules.len(), 13);

    let toggle_req = post_empty_req("/api/v1/rules/RULE-001/toggle")?;
    let resp = app.clone().oneshot(toggle_req).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let toggled: DetectionRule = body_json(resp).await?;
    assert!(!toggled.enabled);

    let missing_req = post_empty_req("/api/v1/rules/NO-SUCH-RULE/toggle")?;
    let not_found = app.oneshot(missing_req).await?;
    assert_eq!(not_found.status(), StatusCode::NOT_FOUND);
    Ok(())
}

#[tokio::test]
async fn test_25_api_red_emulate_and_blue_ingest_roundtrip() -> TestResult {
    let app = build_router(AppState::new(ObsidianEngine::new(Some(2026))?));

    let emu_req = post_json_req(
        "/api/v1/red/emulate",
        r#"{"campaign_id":"supply-chain-beacon","seed":2026,"autonomous_soar":true}"#,
    )?;
    let resp = app.clone().oneshot(emu_req).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let run: CampaignRunReport = body_json(resp).await?;
    assert_eq!(run.campaign_id, "supply-chain-beacon");
    assert!(run.alerts_triggered >= 3);
    assert!(run.soar_actions_taken >= 1);

    let mut ext_ev = sample_event(
        "ext-1",
        900_000,
        TelemetryKind::Tls,
        "tls-beacon",
        "Command and Control",
        "T1071",
    );
    ext_ev.ja3_hash = "e7d705a3286e19ea42f587b344ee6865".into();
    ext_ev.bytes_out = 4096;
    let ingest_body = serde_json::json!({
        "events": [ext_ev],
        "autonomous_soar": false
    });
    let payload = serde_json::to_string(&ingest_body)?;
    let ingest_req = post_json_req("/api/v1/blue/ingest", &payload)?;
    let resp = app.oneshot(ingest_req).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let ingest: IngestResponse = body_json(resp).await?;
    assert_eq!(ingest.ingested, 1);
    assert!(ingest.alerts_triggered >= 1);
    Ok(())
}

#[tokio::test]
async fn test_26_api_harden_wargame_vault_verify_and_reset() -> TestResult {
    let app = build_router(AppState::new(ObsidianEngine::new(Some(2026))?));

    let harden_req = post_json_req("/api/v1/graph/harden", r#"{"max_cuts":4,"apply":true}"#)?;
    let resp = app.clone().oneshot(harden_req).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let hard: HardeningReport = body_json(resp).await?;
    assert_eq!(hard.after_reachable_crown_jewels, 0);

    let wg_req = post_json_req(
        "/api/v1/purple/wargame",
        r#"{"campaign_ids":[],"seed":2026}"#,
    )?;
    let resp = app.clone().oneshot(wg_req).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let wg: WargameReport = body_json(resp).await?;
    assert_eq!(wg.post_hardening.crown_jewels_compromised, 0);
    assert_eq!(wg.post_hardening.detection_rate_pct, 100.0);

    let verify_req = get_req("/api/v1/vault/verify")?;
    let resp = app.clone().oneshot(verify_req).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let verify: VaultVerifyReport = body_json(resp).await?;
    assert!(verify.valid);
    assert!(verify.entry_count >= 40);

    let reset_req = post_empty_req("/api/v1/reset")?;
    let resp = app.oneshot(reset_req).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let reset: ResetResponse = body_json(resp).await?;
    assert_eq!(reset.status, "reset_complete");
    assert_eq!(reset.topology.reachable_crown_jewels, 2);
    Ok(())
}

#[tokio::test]
async fn test_27_api_live_tcp_http_and_sse_stream_roundtrip() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let router = build_router(AppState::new(ObsidianEngine::new(Some(2026))?));
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let mut sse_stream = tokio::net::TcpStream::connect(addr).await?;
    sse_stream
        .write_all(
            format!(
                "GET /api/v1/stream HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\n\r\n"
            )
            .as_bytes(),
        )
        .await?;

    let mut initial_buf = vec![0u8; 2048];
    let n = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        sse_stream.read(&mut initial_buf),
    )
    .await??;
    let first_chunk = String::from_utf8_lossy(&initial_buf[..n]).to_string();
    assert!(first_chunk.contains("200 OK"));
    assert!(first_chunk.contains("text/event-stream"));

    // Trigger an emulation over a second TCP connection and verify live SSE alert delivery.
    let mut post_stream = tokio::net::TcpStream::connect(addr).await?;
    let payload = r#"{"campaign_id":"apt-cloud-pivot","seed":2026,"autonomous_soar":true}"#;
    let req = format!(
        "POST /api/v1/red/emulate HTTP/1.1\r\nHost: {addr}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{payload}",
        payload.len()
    );
    post_stream.write_all(req.as_bytes()).await?;
    let mut post_resp = Vec::new();
    post_stream.read_to_end(&mut post_resp).await?;
    assert!(String::from_utf8_lossy(&post_resp).contains("200 OK"));

    let mut live_text = first_chunk;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline
        && !(live_text.contains("event: alert") && live_text.contains("event: soar"))
    {
        let mut buf = vec![0u8; 4096];
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if let Ok(Ok(read_n)) = tokio::time::timeout(remaining, sse_stream.read(&mut buf)).await {
            if read_n == 0 {
                break;
            }
            live_text.push_str(&String::from_utf8_lossy(&buf[..read_n]));
        }
    }
    assert!(live_text.contains("event: telemetry"));
    assert!(live_text.contains("event: alert"));
    assert!(live_text.contains("event: soar"));

    server.abort();
    Ok(())
}

#[test]
fn test_28_tui_warroom_snapshot_wide_120x35() -> TestResult {
    let mut engine = ObsidianEngine::new(Some(2026))?;
    let _ = engine.run_wargame(&WargameRequest {
        campaign_ids: Vec::new(),
        seed: 2026,
        max_cuts: 4,
    })?;
    let rendered = render_warroom_snapshot(&engine, 120, 35)?;
    assert!(rendered.contains("OBSIDIAN-NEXUS COMMAND"));
    assert!(rendered.contains("CROWN JEWELS: SAFE"));
    assert!(rendered.contains("POSTURE GAUGE"));
    assert!(rendered.contains("MITRE ATT&CK"));
    assert!(rendered.contains("LIVE ALERTS & SOAR"));
    assert!(rendered.contains("BLAKE3-RFC6962"));
    Ok(())
}

#[test]
fn test_29_tui_warroom_snapshot_narrow_50x14() -> TestResult {
    let mut engine = ObsidianEngine::new(Some(2026))?;
    let _ = engine.run_campaign("ot-scada-lateral", 2026, true)?;
    let rendered = render_warroom_snapshot(&engine, 50, 14)?;
    assert!(!rendered.trim().is_empty());
    assert!(rendered.contains("POSTURE GAUGE"));
    assert!(rendered.contains("CRYPTO VAULT"));
    Ok(())
}

#[test]
fn test_30_cli_wargame_tui_preview_and_verify_vault_smoke() -> TestResult {
    let bin = env!("CARGO_BIN_EXE_obsidian-core");

    let wg_out = Command::new(bin)
        .args(["wargame", "--seed", "2026", "--json"])
        .output()?;
    assert!(wg_out.status.success());
    let wg: WargameReport = serde_json::from_slice(&wg_out.stdout)?;
    assert_eq!(wg.post_hardening.crown_jewels_compromised, 0);
    assert_eq!(wg.post_hardening.detection_rate_pct, 100.0);
    assert!(wg.vault_verify.valid);

    let tui_out = Command::new(bin)
        .args(["tui-preview", "--seed", "2026"])
        .args(["--width", "100", "--height", "26"])
        .output()?;
    assert!(tui_out.status.success());
    let tui_text = String::from_utf8(tui_out.stdout)?;
    assert!(tui_text.contains("CROWN JEWELS: SAFE"));
    assert!(tui_text.contains("BLAKE3-RFC6962"));

    let vault_out = Command::new(bin)
        .args(["verify-vault", "--seed", "2026", "--json"])
        .output()?;
    assert!(vault_out.status.success());
    let verify: VaultVerifyReport = serde_json::from_slice(&vault_out.stdout)?;
    assert!(verify.valid);
    assert!(verify.signature_valid);
    Ok(())
}
