//! Stateful Blue-Team Detection, Behavioral Anomaly (Shannon Entropy, JA3, Welford Z-Score),
//! Multi-Tactic Kill-Chain Correlator, and Purple-Team Auto-Rule Synthesizer.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};

use regex::Regex;

use crate::error::{NexusError, Result};
use crate::model::{Alert, DetectionRule, RuleCondition, Severity, TelemetryEvent, TelemetryKind};

/// Suspicious JA3 fingerprints known to the Blue-Team TLS sensor.
const SUSPICIOUS_JA3_HASHES: &[&str] = &[
    "e7d705a3286e19ea42f587b344ee6865",
    "a0e9f5d64349fb13191bc781f81f42e1",
    "72a589da586844d7f0818ce684948eea",
];

/// Online Welford variance estimator for egress traffic volume anomaly detection.
#[derive(Debug, Clone)]
pub struct WelfordTracker {
    count: u64,
    mean: f64,
    m2: f64,
}

impl Default for WelfordTracker {
    fn default() -> Self {
        Self::with_enterprise_baseline()
    }
}

impl WelfordTracker {
    /// Seeds Welford statistics with realistic benign enterprise flow sizes (~3.5 KB +/- 1.5 KB).
    pub fn with_enterprise_baseline() -> Self {
        let mut tracker = Self {
            count: 0,
            mean: 0.0,
            m2: 0.0,
        };
        let baseline_samples: [f64; 16] = [
            1_800.0, 2_200.0, 2_600.0, 2_900.0, 3_100.0, 3_400.0, 3_600.0, 3_800.0, 4_100.0,
            4_300.0, 4_600.0, 4_900.0, 5_200.0, 5_600.0, 2_400.0, 3_200.0,
        ];
        for sample in baseline_samples {
            tracker.observe(sample);
        }
        tracker
    }

    /// Computes the z-score of `value` against the current online mean and standard deviation.
    pub fn z_score(&self, value: f64) -> f64 {
        if self.count < 2 {
            return 0.0;
        }
        let variance = self.m2 / (self.count as f64 - 1.0);
        let stddev = variance.sqrt();
        if stddev <= f64::EPSILON {
            return 0.0;
        }
        (value - self.mean) / stddev
    }

    /// Incorporates a new observation using Welford's numerically stable algorithm.
    pub fn observe(&mut self, value: f64) {
        self.count += 1;
        let delta = value - self.mean;
        self.mean += delta / (self.count as f64);
        let delta2 = value - self.mean;
        self.m2 += delta * delta2;
    }
}

/// Computes Shannon entropy in bits/character of an ASCII/UTF-8 string.
pub fn shannon_entropy(input: &str) -> f64 {
    if input.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total = 0usize;
    for ch in input.chars() {
        *counts.entry(ch).or_insert(0) += 1;
        total += 1;
    }
    let total_f = total as f64;
    let mut entropy = 0.0f64;
    for &count in counts.values() {
        let p = (count as f64) / total_f;
        if p > 0.0 {
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Extracts the leftmost DNS subdomain label for tunneling entropy analysis.
pub fn leftmost_dns_label(query: &str) -> &str {
    query.split('.').next().unwrap_or("")
}

/// Stateful Blue-Team detection & correlation engine.
pub struct BlueDetector {
    rules: Vec<DetectionRule>,
    regex_cache: HashMap<String, Regex>,
    welford_egress: WelfordTracker,
    tactic_window: VecDeque<(u64, String, String)>,
    last_killchain_count: usize,
    alert_seq: u64,
}

impl BlueDetector {
    /// Initializes the detector with 13 realistic baseline rules (leaving 3 intentional
    /// realistic blind spots `T1048`, `T1552`, `T1565` for Purple-Team auto-synthesis).
    pub fn new() -> Result<Self> {
        let rules = baseline_rules();
        let mut detector = Self {
            rules,
            regex_cache: HashMap::new(),
            welford_egress: WelfordTracker::with_enterprise_baseline(),
            tactic_window: VecDeque::new(),
            last_killchain_count: 0,
            alert_seq: 0,
        };
        detector.rebuild_regex_cache()?;
        Ok(detector)
    }

    /// Resets detector rules and stateful correlators back to baseline.
    pub fn reset_to_baseline(&mut self) -> Result<()> {
        self.rules = baseline_rules();
        self.welford_egress = WelfordTracker::with_enterprise_baseline();
        self.tactic_window.clear();
        self.last_killchain_count = 0;
        self.alert_seq = 0;
        self.rebuild_regex_cache()
    }

    /// Clears transient per-campaign kill-chain window while keeping active rules & hit counts.
    pub fn clear_ephemeral_window(&mut self) {
        self.tactic_window.clear();
        self.last_killchain_count = 0;
    }

    /// Returns a slice of all detection rules.
    pub fn rules(&self) -> &[DetectionRule] {
        &self.rules
    }

    /// Returns the number of currently enabled detection rules.
    pub fn active_rule_count(&self) -> usize {
        self.rules.iter().filter(|r| r.enabled).count()
    }

    /// Toggles (or explicitly sets) a detection rule's `enabled` state by ID.
    pub fn toggle_rule(&mut self, rule_id: &str, explicit: Option<bool>) -> Result<DetectionRule> {
        let rule = self
            .rules
            .iter_mut()
            .find(|r| r.id == rule_id)
            .ok_or_else(|| NexusError::NotFound(format!("detection rule {rule_id}")))?;
        rule.enabled = explicit.unwrap_or(!rule.enabled);
        Ok(rule.clone())
    }

    /// Adds a newly synthesized or custom detection rule and compiles any regexes.
    pub fn add_rule(&mut self, rule: DetectionRule) -> Result<()> {
        if self.rules.iter().any(|r| r.id == rule.id) {
            return Ok(());
        }
        collect_regexes(&rule.condition, &mut self.regex_cache)?;
        self.rules.push(rule);
        Ok(())
    }

    /// Auto-synthesizes and activates high-precision Blue-Team detection rules covering
    /// every missed MITRE ATT&CK technique discovered in Purple-Team Phase 1.
    pub fn synthesize_rules_for_blind_spots(
        &mut self,
        missed_techniques: &[String],
    ) -> Result<Vec<DetectionRule>> {
        let mut created = Vec::new();
        for tech in missed_techniques {
            if let Some(existing) = self.rules.iter_mut().find(|r| r.technique == *tech) {
                if !existing.enabled {
                    existing.enabled = true;
                    created.push(existing.clone());
                }
                continue;
            }
            let synth = build_synthesized_rule(tech);
            self.add_rule(synth.clone())?;
            created.push(synth);
        }
        Ok(created)
    }

    /// Evaluates a single `TelemetryEvent` against all enabled rules and updates correlator state.
    pub fn evaluate_event(&mut self, event: &TelemetryEvent) -> Vec<Alert> {
        let mut alerts = Vec::new();
        let egress_z = self.welford_egress.z_score(event.bytes_out as f64);

        if !event.mitre_tactic.is_empty() {
            self.tactic_window.push_back((
                event.timestamp_ms,
                event.mitre_tactic.clone(),
                event.dest_host.clone(),
            ));
        }

        let ctx = EvalContext {
            event,
            egress_z,
            regex_cache: &self.regex_cache,
            tactic_window: &self.tactic_window,
            last_killchain_count: self.last_killchain_count,
        };
        let mut matched_indices = Vec::new();
        for (idx, rule) in self.rules.iter().enumerate() {
            if !rule.enabled {
                continue;
            }
            if eval_condition(&rule.condition, &ctx) {
                matched_indices.push(idx);
            }
        }

        for idx in matched_indices {
            if let Some(rule) = self.rules.get_mut(idx) {
                rule.hits += 1;
                if matches!(rule.condition, RuleCondition::KillChainTactics { .. }) {
                    let distinct = count_distinct_tactics(
                        &self.tactic_window,
                        event.timestamp_ms,
                        600_000,
                    );
                    self.last_killchain_count = distinct;
                }
                self.alert_seq += 1;
                let host = if event.dest_host == "internet" {
                    event.source_host.clone()
                } else {
                    event.dest_host.clone()
                };
                let summary = format!(
                    "{} [{}] detected on {} (src={}, step={}, blocked={})",
                    rule.name,
                    rule.technique,
                    host,
                    event.source_host,
                    event.campaign_step,
                    event.blocked
                );
                alerts.push(Alert {
                    id: format!("ALT-{:05}", self.alert_seq),
                    timestamp_ms: event.timestamp_ms + 35,
                    rule_id: rule.id.clone(),
                    rule_name: rule.name.clone(),
                    tactic: rule.tactic.clone(),
                    technique: rule.technique.clone(),
                    severity: rule.severity,
                    host,
                    summary,
                    evidence_event_id: event.id.clone(),
                    score: rule.severity.score_weight(),
                });
            }
        }

        // Only fold normal non-anomalous egress into the online Welford baseline.
        if event.bytes_out > 0 && egress_z < 3.0 {
            self.welford_egress.observe(event.bytes_out as f64);
        }

        alerts
    }

    fn rebuild_regex_cache(&mut self) -> Result<()> {
        self.regex_cache.clear();
        for rule in &self.rules {
            collect_regexes(&rule.condition, &mut self.regex_cache)?;
        }
        Ok(())
    }
}

fn collect_regexes(cond: &RuleCondition, cache: &mut HashMap<String, Regex>) -> Result<()> {
    match cond {
        RuleCondition::CommandRegex { pattern } => {
            if let Entry::Vacant(slot) = cache.entry(pattern.clone()) {
                slot.insert(Regex::new(pattern)?);
            }
        }
        RuleCondition::All { conditions } | RuleCondition::Any { conditions } => {
            for c in conditions {
                collect_regexes(c, cache)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn count_distinct_tactics(
    window: &VecDeque<(u64, String, String)>,
    now_ts: u64,
    window_ms: u64,
) -> usize {
    let min_ts = now_ts.saturating_sub(window_ms);
    let unique: HashSet<&str> = window
        .iter()
        .filter(|(ts, _, _)| *ts >= min_ts)
        .map(|(_, tactic, _)| tactic.as_str())
        .collect();
    unique.len()
}

struct EvalContext<'a> {
    event: &'a TelemetryEvent,
    egress_z: f64,
    regex_cache: &'a HashMap<String, Regex>,
    tactic_window: &'a VecDeque<(u64, String, String)>,
    last_killchain_count: usize,
}

fn eval_condition(cond: &RuleCondition, ctx: &EvalContext<'_>) -> bool {
    let event = ctx.event;
    match cond {
        RuleCondition::CommandRegex { pattern } => {
            let Some(re) = ctx.regex_cache.get(pattern) else {
                return false;
            };
            re.is_match(&event.command_line) || re.is_match(&event.dns_query)
        }
        RuleCondition::CommandContains { needle } => event
            .command_line
            .to_ascii_lowercase()
            .contains(&needle.to_ascii_lowercase()),
        RuleCondition::ProcessLineage { parent, child } => {
            event.parent_process.eq_ignore_ascii_case(parent)
                && event.process_name.eq_ignore_ascii_case(child)
        }
        RuleCondition::DnsEntropyAbove {
            threshold,
            min_length,
        } => {
            if event.kind != TelemetryKind::Dns || event.dns_query.is_empty() {
                return false;
            }
            let label = leftmost_dns_label(&event.dns_query);
            label.len() >= *min_length && shannon_entropy(label) >= *threshold
        }
        RuleCondition::Ja3Match { hashes } => {
            !event.ja3_hash.is_empty()
                && hashes
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case(&event.ja3_hash))
        }
        RuleCondition::EgressZScoreAbove {
            z_threshold,
            min_bytes,
        } => event.bytes_out >= *min_bytes && ctx.egress_z >= *z_threshold,
        RuleCondition::KindTarget {
            kind,
            dest_contains,
            command_contains,
        } => {
            event.kind == *kind
                && (dest_contains.is_empty() || event.dest_host.contains(dest_contains.as_str()))
                && (command_contains.is_empty()
                    || event
                        .command_line
                        .to_ascii_lowercase()
                        .contains(&command_contains.to_ascii_lowercase()))
        }
        RuleCondition::KillChainTactics {
            min_distinct_tactics,
            window_ms,
        } => {
            let distinct =
                count_distinct_tactics(ctx.tactic_window, event.timestamp_ms, *window_ms);
            distinct >= *min_distinct_tactics && distinct > ctx.last_killchain_count
        }
        RuleCondition::All { conditions } => conditions.iter().all(|c| eval_condition(c, ctx)),
        RuleCondition::Any { conditions } => conditions.iter().any(|c| eval_condition(c, ctx)),
    }
}

/// Builds the 13 baseline Blue-Team rules (covering 12 MITRE techniques + Kill-Chain correlation,
/// leaving `T1048`, `T1552`, and `T1565` as realistic baseline blind spots).
pub fn baseline_rules() -> Vec<DetectionRule> {
    vec![
        DetectionRule {
            id: "RULE-001".into(),
            name: "Public Web/API Injection Probe".into(),
            tactic: "Initial Access".into(),
            technique: "T1190".into(),
            severity: Severity::High,
            enabled: true,
            auto_synthesized: false,
            hits: 0,
            description: "Detects SQLi/RCE exploitation probes targeting DMZ gateways.".into(),
            condition: RuleCondition::CommandRegex {
                pattern: r"(?i)(sqli_union_select|exploit_probe|/api/v1/login\?.*sim_probe)".into(),
            },
        },
        DetectionRule {
            id: "RULE-002".into(),
            name: "Suspicious Web/CI Shell Spawn Lineage".into(),
            tactic: "Execution".into(),
            technique: "T1059".into(),
            severity: Severity::High,
            enabled: true,
            auto_synthesized: false,
            hits: 0,
            description: "Detects nginx->sh or gitlab-runner->python3 execution chains.".into(),
            condition: RuleCondition::Any {
                conditions: vec![
                    RuleCondition::ProcessLineage {
                        parent: "nginx".into(),
                        child: "sh".into(),
                    },
                    RuleCondition::ProcessLineage {
                        parent: "gitlab-runner".into(),
                        child: "python3".into(),
                    },
                ],
            },
        },
        DetectionRule {
            id: "RULE-003".into(),
            name: "Forged OIDC / Golden JWT Token".into(),
            tactic: "Credential Access".into(),
            technique: "T1558".into(),
            severity: Severity::Critical,
            enabled: true,
            auto_synthesized: false,
            hits: 0,
            description: "Flags anomalous OIDC/Kerberos token forgery against Identity/SSO.".into(),
            condition: RuleCondition::CommandRegex {
                pattern: r"(?i)(oidc-forge-token|sim-golden-jwt|golden-ticket)".into(),
            },
        },
        DetectionRule {
            id: "RULE-004".into(),
            name: "Privileged Lateral Pivot Attempt".into(),
            tactic: "Lateral Movement".into(),
            technique: "T1021".into(),
            severity: Severity::High,
            enabled: true,
            auto_synthesized: false,
            hits: 0,
            description: "Detects unauthorized SSH/SQL lateral pivots into enclave/OT.".into(),
            condition: RuleCondition::CommandRegex {
                pattern: r"(?i)(psql\s+-h\s+vault-db|ssh\s+-i\s+/run/secrets|modbus-bridge)".into(),
            },
        },
        DetectionRule {
            id: "RULE-005".into(),
            name: "Suspicious Keytab / Valid Account Abuse".into(),
            tactic: "Initial Access".into(),
            technique: "T1078".into(),
            severity: Severity::Medium,
            enabled: true,
            auto_synthesized: false,
            hits: 0,
            description: "Detects non-standard Kerberos keytab usage from workstations.".into(),
            condition: RuleCondition::CommandRegex {
                pattern: r"(?i)(kinit\s+-kt\s+/tmp/|sim_privileged\.keytab)".into(),
            },
        },
        DetectionRule {
            id: "RULE-006".into(),
            name: "Privileged Group Directory Discovery".into(),
            tactic: "Discovery".into(),
            technique: "T1087".into(),
            severity: Severity::Medium,
            enabled: true,
            auto_synthesized: false,
            hits: 0,
            description: "Detects LDAP discovery of VaultAdmins and enclave groups.".into(),
            condition: RuleCondition::CommandRegex {
                pattern: r"(?i)(ldapsearch.*VaultAdmins|net\s+group\s+/domain)".into(),
            },
        },
        DetectionRule {
            id: "RULE-007".into(),
            name: "Welford Egress Volume Exfiltration Spike".into(),
            tactic: "Exfiltration".into(),
            technique: "T1041".into(),
            severity: Severity::Critical,
            enabled: true,
            auto_synthesized: false,
            hits: 0,
            description: "Online Welford z-score (>3.5 sigma) outbound exfiltration spike.".into(),
            condition: RuleCondition::EgressZScoreAbove {
                z_threshold: 3.5,
                min_bytes: 100_000,
            },
        },
        DetectionRule {
            id: "RULE-008".into(),
            name: "Unverified CI/CD Supply-Chain Artifact".into(),
            tactic: "Initial Access".into(),
            technique: "T1195".into(),
            severity: Severity::High,
            enabled: true,
            auto_synthesized: false,
            hits: 0,
            description: "Detects unverified build plugin ingestion on CI/CD runners.".into(),
            condition: RuleCondition::CommandRegex {
                pattern: r"(?i)(--unverified-pkg|obsidian-build-plugin-sim)".into(),
            },
        },
        DetectionRule {
            id: "RULE-009".into(),
            name: "Anomalous TLS JA3 C2 Beacon Fingerprint".into(),
            tactic: "Command and Control".into(),
            technique: "T1071".into(),
            severity: Severity::Critical,
            enabled: true,
            auto_synthesized: false,
            hits: 0,
            description: "Matches outbound TLS sessions to hostile JA3 beacon fingerprints.".into(),
            condition: RuleCondition::Ja3Match {
                hashes: SUSPICIOUS_JA3_HASHES
                    .iter()
                    .map(|h| (*h).to_string())
                    .collect(),
            },
        },
        DetectionRule {
            id: "RULE-010".into(),
            name: "Root PKI / HSM Keystore Tampering".into(),
            tactic: "Impact".into(),
            technique: "T1486".into(),
            severity: Severity::Critical,
            enabled: true,
            auto_synthesized: false,
            hits: 0,
            description: "Detects unauthorized HSM root CA revocation or keystore impact.".into(),
            condition: RuleCondition::CommandRegex {
                pattern: r"(?i)(hsm-tool.*--revoke-root-ca|--encrypt-keystore)".into(),
            },
        },
        DetectionRule {
            id: "RULE-011".into(),
            name: "External VPN MFA Bypass Attempt".into(),
            tactic: "Initial Access".into(),
            technique: "T1133".into(),
            severity: Severity::High,
            enabled: true,
            auto_synthesized: false,
            hits: 0,
            description: "Detects anomalous VPN logins bypassing MFA on Jump Bastion.".into(),
            condition: RuleCondition::CommandRegex {
                pattern: r"(?i)(sshd-vpn-login.*--mfa-bypass-sim)".into(),
            },
        },
        DetectionRule {
            id: "RULE-012".into(),
            name: "Internal OT/Enclave Port Scan".into(),
            tactic: "Discovery".into(),
            technique: "T1046".into(),
            severity: Severity::Medium,
            enabled: true,
            auto_synthesized: false,
            hits: 0,
            description: "Detects SYN scans targeting SCADA Modbus (502) and PKI ports.".into(),
            condition: RuleCondition::CommandRegex {
                pattern: r"(?i)(nmap\s+-sS.*502|sim-scan)".into(),
            },
        },
        DetectionRule {
            id: "RULE-013".into(),
            name: "Multi-Stage Kill-Chain Correlation Escalation".into(),
            tactic: "Correlation".into(),
            technique: "T1000".into(),
            severity: Severity::Critical,
            enabled: true,
            auto_synthesized: false,
            hits: 0,
            description: "Escalates when >=3 distinct MITRE tactics fire within 10 minutes.".into(),
            condition: RuleCondition::KillChainTactics {
                min_distinct_tactics: 3,
                window_ms: 600_000,
            },
        },
    ]
}

fn build_synthesized_rule(technique: &str) -> DetectionRule {
    match technique {
        "T1048" => DetectionRule {
            id: "RULE-AUTO-T1048".into(),
            name: "Auto-Synth: High-Entropy DNS Exfiltration Tunnel".into(),
            tactic: "Exfiltration".into(),
            technique: "T1048".into(),
            severity: Severity::Critical,
            enabled: true,
            auto_synthesized: true,
            hits: 0,
            description: "Synthesized Shannon entropy detector (>=3.8 b/ch) for DNS exfil.".into(),
            condition: RuleCondition::DnsEntropyAbove {
                threshold: 3.8,
                min_length: 20,
            },
        },
        "T1552" => DetectionRule {
            id: "RULE-AUTO-T1552".into(),
            name: "Auto-Synth: Unsecured Enclave Secret Harvest".into(),
            tactic: "Credential Access".into(),
            technique: "T1552".into(),
            severity: Severity::High,
            enabled: true,
            auto_synthesized: true,
            hits: 0,
            description: "Synthesized rule detecting secret scraping and vault-cli exports.".into(),
            condition: RuleCondition::CommandRegex {
                pattern: r"(?i)(/etc/obsidian/secrets\.env|vault-cli\s+export)".into(),
            },
        },
        "T1565" => DetectionRule {
            id: "RULE-AUTO-T1565".into(),
            name: "Auto-Synth: OT/SCADA Safety-PLC Write Manipulation".into(),
            tactic: "Impact".into(),
            technique: "T1565".into(),
            severity: Severity::Critical,
            enabled: true,
            auto_synthesized: true,
            hits: 0,
            description: "Synthesized ICS/OT rule detecting Modbus coil & PLC overrides.".into(),
            condition: RuleCondition::CommandRegex {
                pattern: r"(?i)(modbus-cli.*--write-coil|--override-safety-plc)".into(),
            },
        },
        other => DetectionRule {
            id: format!("RULE-AUTO-{other}"),
            name: format!("Auto-Synth: Guard for {other}"),
            tactic: "Defense Evasion".into(),
            technique: other.to_string(),
            severity: Severity::High,
            enabled: true,
            auto_synthesized: true,
            hits: 0,
            description: format!("Purple-Team synthesized telemetry guard for {other}."),
            condition: RuleCondition::KindTarget {
                kind: TelemetryKind::Process,
                dest_contains: String::new(),
                command_contains: other.to_string(),
            },
        },
    }
}
