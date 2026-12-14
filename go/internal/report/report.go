// Package report renders executive ASCII, Markdown, JSON, and standalone
// dark-ops HTML After-Action Reports from Purple-Team ExecutiveSnapshots.
package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"strings"
	"sync"
	"time"

	"github.com/limitless-mario/obsidian-nexus/go/internal/client"
	"github.com/limitless-mario/obsidian-nexus/go/internal/orchestrator"
)

const schemaVersion = "obsidian-nexus.report.v1"

// JSONDocument is the canonical machine-readable report envelope.
type JSONDocument struct {
	SchemaVersion string                       `json:"schema_version"`
	Generator     string                       `json:"generator"`
	Author        string                       `json:"author"`
	GeneratedAt   string                       `json:"generated_at"`
	Rollup        orchestrator.ExecutiveRollup `json:"rollup"`
	Wargame       *client.WargameReport        `json:"wargame"`
	Vault         *client.VaultVerifyReport    `json:"vault"`
	Stress        *orchestrator.StressMetrics  `json:"stress,omitempty"`
}

// RenderASCII produces a structured terminal War-Room Executive Summary.
func RenderASCII(snap *orchestrator.ExecutiveSnapshot) (string, error) {
	if snap == nil || snap.Wargame == nil {
		return "", errors.New("executive snapshot with wargame report is required")
	}

	r := snap.Rollup
	wg := snap.Wargame
	var b strings.Builder

	sep := strings.Repeat("=", 86)
	thin := strings.Repeat("-", 86)

	fmt.Fprintln(&b, sep)
	fmt.Fprintln(&b, "  OBSIDIAN-NEXUS // PURPLE-TEAM EXECUTIVE WAR-ROOM AFTER-ACTION REPORT")
	fmt.Fprintf(&b, "  Author: %-36s  Seed: %-10d  UTC: %s\n",
		authorOrDefault(snap.Author), wg.Seed, formatTimestamp(snap.GeneratedAt))
	fmt.Fprintln(&b, sep)

	fmt.Fprintln(&b, "\n[1] BASELINE VS POST-HARDENING EXECUTIVE SCORECARD")
	fmt.Fprintln(&b, thin)
	fmt.Fprintf(&b, "  %-30s | %-15s | %-15s | %-14s\n", "METRIC", "BASELINE", "POST-HARDENING", "DELTA")
	fmt.Fprintln(&b, thin)
	fmt.Fprintf(&b, "  %-30s | %10.1f /100 | %10.1f /100 | %+13.1f\n",
		"Defense Score", r.BaselineScore, r.PostHardeningScore, r.ScoreDelta)
	fmt.Fprintf(&b, "  %-30s | %14.1f%% | %14.1f%% | %+13.1f%%\n",
		"Detection Coverage", r.BaselineDetectionPct, r.PostDetectionPct, r.DetectionDeltaPct)
	fmt.Fprintf(&b, "  %-30s | %14.1f%% | %14.1f%% | %+13.1f%%\n",
		"Prevention Rate", r.BaselinePreventionPct, r.PostPreventionPct, r.PreventionDeltaPct)
	fmt.Fprintf(&b, "  %-30s | %12.1f ms | %12.1f ms | %+11.1f ms\n",
		"Mean Time to Detect (MTTD)", r.BaselineMTTDMs, r.PostMTTDMs, r.PostMTTDMs-r.BaselineMTTDMs)
	fmt.Fprintf(&b, "  %-30s | %12.1f ms | %12.1f ms | %+11.1f ms\n",
		"Mean Time to Respond (MTTR)", r.BaselineMTTRMs, r.PostMTTRMs, r.PostMTTRMs-r.BaselineMTTRMs)
	fmt.Fprintf(&b, "  %-30s | %15d | %15d | %+14d\n",
		"Blast Radius (Hosts)", r.BaselineBlastRadius, r.PostBlastRadius, r.PostBlastRadius-r.BaselineBlastRadius)
	fmt.Fprintf(&b, "  %-30s | %15d | %15d | %+14d\n",
		"Crown Jewels Compromised", r.BaselineCrownJewelsCompromised, r.PostCrownJewelsCompromised,
		r.PostCrownJewelsCompromised-r.BaselineCrownJewelsCompromised)
	fmt.Fprintf(&b, "  %-30s | %15d | %15d | %+14d\n",
		"Reachable Crown Jewels", r.ReachableCrownJewelsBefore, r.ReachableCrownJewelsAfter,
		r.ReachableCrownJewelsAfter-r.ReachableCrownJewelsBefore)
	fmt.Fprintf(&b, "  %-30s | %15d | %15d | %+14d\n",
		"Active Attack Paths", r.AttackPathsBefore, r.AttackPathsAfter,
		r.AttackPathsAfter-r.AttackPathsBefore)
	fmt.Fprintln(&b, thin)

	fmt.Fprintln(&b, "\n[2] AUTONOMOUS MIN-CUT HARDENING & RULE SYNTHESIS")
	fmt.Fprintln(&b, thin)
	chokeList := "none"
	if len(r.ChokePointsCut) > 0 {
		chokeList = strings.Join(r.ChokePointsCut, ", ")
	}
	fmt.Fprintf(&b, "  Choke-Point Edges Cut (%d): %s\n", len(r.ChokePointsCut), chokeList)
	fmt.Fprintf(&b, "  Synthesized Blue Rules (%d):\n", len(wg.SynthesizedRules))
	if len(wg.SynthesizedRules) == 0 {
		fmt.Fprintln(&b, "    (no blind spots required rule synthesis)")
	} else {
		for _, rule := range wg.SynthesizedRules {
			fmt.Fprintf(&b, "    - %-14s [%-8s] %-8s %s\n", rule.ID, rule.Severity, rule.Technique, rule.Name)
		}
	}

	if len(wg.Baseline.Campaigns) > 0 || len(wg.PostHardening.Campaigns) > 0 {
		fmt.Fprintln(&b, "\n[3] RED-TEAM CAMPAIGN COMPARISON (BASELINE -> POST-HARDENING)")
		fmt.Fprintln(&b, thin)
		fmt.Fprintf(&b, "  %-22s | %-18s | %-18s | %-14s\n", "CAMPAIGN", "BASE DET / PREV", "POST DET / PREV", "CROWN JEWEL")
		fmt.Fprintln(&b, thin)
		postByID := make(map[string]client.CampaignRunReport, len(wg.PostHardening.Campaigns))
		for _, c := range wg.PostHardening.Campaigns {
			postByID[c.CampaignID] = c
		}
		for _, base := range wg.Baseline.Campaigns {
			post, hasPost := postByID[base.CampaignID]
			postSummary := "N/A"
			cjVerdict := crownJewelVerdict(base.CrownJewelReached, false)
			if hasPost {
				postSummary = fmt.Sprintf("%5.1f%% / %5.1f%%", post.DetectionRatePct, post.PreventionRatePct)
				cjVerdict = crownJewelVerdict(base.CrownJewelReached, post.CrownJewelReached)
			}
			baseSummary := fmt.Sprintf("%5.1f%% / %5.1f%%", base.DetectionRatePct, base.PreventionRatePct)
			fmt.Fprintf(&b, "  %-22s | %-18s | %-18s | %-14s\n",
				truncate(base.CampaignID, 22), baseSummary, postSummary, cjVerdict)
		}
		fmt.Fprintln(&b, thin)
	}

	fmt.Fprintln(&b, "\n[4] MITRE ATT&CK COVERAGE MATRIX")
	fmt.Fprintln(&b, thin)
	fmt.Fprintf(&b, "  %-22s | %-10s | %-12s | %-12s | %s\n", "TACTIC", "TECHNIQUE", "BASELINE", "POST-HARDEN", "RULES")
	fmt.Fprintln(&b, thin)
	if len(r.MITREMatrix) == 0 {
		fmt.Fprintln(&b, "  (no MITRE technique entries recorded)")
	} else {
		for _, row := range r.MITREMatrix {
			rulesStr := "-"
			if len(row.RuleIDs) > 0 {
				rulesStr = strings.Join(row.RuleIDs, ",")
			}
			fmt.Fprintf(&b, "  %-22s | %-10s | %-12s | %-12s | %s\n",
				truncate(row.Tactic, 22), truncate(row.Technique, 10),
				row.BaselineStatus, row.PostStatus, truncate(rulesStr, 20))
		}
	}
	fmt.Fprintln(&b, thin)

	if snap.Stress != nil {
		st := snap.Stress
		fmt.Fprintln(&b, "\n[5] CROSS-LANGUAGE GO <-> RUST TELEMETRY BURST STRESS BENCHMARK")
		fmt.Fprintln(&b, thin)
		fmt.Fprintf(&b, "  Workers: %-4d  Batches: %-5d  Events Ingested: %-7d  Duration: %.2f ms\n",
			st.Workers, st.TotalBatches, st.TotalEvents, st.DurationMs)
		fmt.Fprintf(&b, "  Throughput: %.2f events/sec (%.2f batches/sec)  Alerts: %d\n",
			st.EventsPerSec, st.BatchesPerSec, st.TotalAlerts)
		fmt.Fprintf(&b, "  Batch Latency: p50=%.2f ms | p95=%.2f ms | p99=%.2f ms | max=%.2f ms\n",
			st.P50LatencyMs, st.P95LatencyMs, st.P99LatencyMs, st.MaxLatencyMs)
		fmt.Fprintln(&b, thin)
	}

	fmt.Fprintln(&b, "\n[6] CRYPTOGRAPHIC EVIDENCE VAULT ATTESTATION (BLAKE3 RFC-6962 + Ed25519)")
	fmt.Fprintln(&b, thin)
	verdict := "FAILED"
	if r.VaultVerified {
		verdict = "VERIFIED"
	}
	fmt.Fprintf(&b, "  Status: %-10s  Merkle Entries: %-8d  Merkle Root: %s\n",
		verdict, r.VaultEntries, shortHex(r.VaultRootHex, 32))
	if snap.Vault != nil {
		fmt.Fprintf(&b, "  Ed25519 STH Sig: %-34s  Inclusion Proofs: %d  Consistency: %t\n",
			shortHex(snap.Vault.STHSignatureHex, 32), snap.Vault.InclusionProofsChecked, snap.Vault.ConsistencyProofChecked)
		fmt.Fprintf(&b, "  Tamper Detected: %-6t  Detail: %s\n", snap.Vault.TamperDetected, snap.Vault.Detail)
	}
	fmt.Fprintln(&b, sep)

	return b.String(), nil
}

// RenderMarkdown produces a GitHub-Flavored Markdown Executive After-Action Report.
func RenderMarkdown(snap *orchestrator.ExecutiveSnapshot) (string, error) {
	if snap == nil || snap.Wargame == nil {
		return "", errors.New("executive snapshot with wargame report is required")
	}

	r := snap.Rollup
	wg := snap.Wargame
	var b strings.Builder

	fmt.Fprintln(&b, "# OBSIDIAN-NEXUS // Purple-Team Executive After-Action Report")
	fmt.Fprintln(&b)
	fmt.Fprintf(&b, "- **Author:** %s\n", authorOrDefault(snap.Author))
	fmt.Fprintf(&b, "- **Generated (UTC):** `%s`\n", formatTimestamp(snap.GeneratedAt))
	fmt.Fprintf(&b, "- **Deterministic Seed:** `%d`\n", wg.Seed)
	fmt.Fprintf(&b, "- **Campaigns Executed:** `%s`\n", strings.Join(wg.CampaignsRun, "`, `"))
	vaultBadge := "FAILED"
	if r.VaultVerified {
		vaultBadge = "VERIFIED"
	}
	fmt.Fprintf(&b, "- **Cryptographic Vault Status:** **%s** (`%d` entries, BLAKE3 root `%s`)\n\n",
		vaultBadge, r.VaultEntries, shortHex(r.VaultRootHex, 24))

	fmt.Fprintln(&b, "## Executive Scorecard (Baseline vs Post-Hardening)")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "| Metric | Baseline | Post-Hardening | Delta |")
	fmt.Fprintln(&b, "|---|---:|---:|---:|")
	fmt.Fprintf(&b, "| Defense Score | %.1f / 100 | **%.1f / 100** | %+.1f |\n", r.BaselineScore, r.PostHardeningScore, r.ScoreDelta)
	fmt.Fprintf(&b, "| Detection Coverage | %.1f%% | **%.1f%%** | %+.1f%% |\n", r.BaselineDetectionPct, r.PostDetectionPct, r.DetectionDeltaPct)
	fmt.Fprintf(&b, "| Prevention Rate | %.1f%% | **%.1f%%** | %+.1f%% |\n", r.BaselinePreventionPct, r.PostPreventionPct, r.PreventionDeltaPct)
	fmt.Fprintf(&b, "| MTTD (ms) | %.1f | %.1f | %+.1f |\n", r.BaselineMTTDMs, r.PostMTTDMs, r.PostMTTDMs-r.BaselineMTTDMs)
	fmt.Fprintf(&b, "| MTTR (ms) | %.1f | %.1f | %+.1f |\n", r.BaselineMTTRMs, r.PostMTTRMs, r.PostMTTRMs-r.BaselineMTTRMs)
	fmt.Fprintf(&b, "| Blast Radius (Hosts) | %d | **%d** | %+d |\n", r.BaselineBlastRadius, r.PostBlastRadius, r.PostBlastRadius-r.BaselineBlastRadius)
	fmt.Fprintf(&b, "| Crown Jewels Compromised | %d | **%d** | %+d |\n",
		r.BaselineCrownJewelsCompromised, r.PostCrownJewelsCompromised, r.PostCrownJewelsCompromised-r.BaselineCrownJewelsCompromised)
	fmt.Fprintf(&b, "| Reachable Crown Jewels | %d | **%d** | %+d |\n",
		r.ReachableCrownJewelsBefore, r.ReachableCrownJewelsAfter, r.ReachableCrownJewelsAfter-r.ReachableCrownJewelsBefore)
	fmt.Fprintf(&b, "| Active Attack Paths | %d | **%d** | %+d |\n\n",
		r.AttackPathsBefore, r.AttackPathsAfter, r.AttackPathsAfter-r.AttackPathsBefore)

	fmt.Fprintln(&b, "## Autonomous Min-Cut Hardening & Rule Synthesis")
	fmt.Fprintln(&b)
	if len(r.ChokePointsCut) > 0 {
		fmt.Fprintf(&b, "- **Choke-Point Edges Severed (%d):** `%s`\n", len(r.ChokePointsCut), strings.Join(r.ChokePointsCut, "`, `"))
	} else {
		fmt.Fprintln(&b, "- **Choke-Point Edges Severed:** None")
	}
	fmt.Fprintf(&b, "- **Blue-Team Rules Auto-Synthesized:** `%d`\n\n", len(wg.SynthesizedRules))
	if len(wg.SynthesizedRules) > 0 {
		fmt.Fprintln(&b, "| Rule ID | Technique | Severity | Rule Name |")
		fmt.Fprintln(&b, "|---|---|---|---|")
		for _, rule := range wg.SynthesizedRules {
			fmt.Fprintf(&b, "| `%s` | `%s` | %s | %s |\n",
				mdEscape(rule.ID), mdEscape(rule.Technique), mdEscape(rule.Severity), mdEscape(rule.Name))
		}
		fmt.Fprintln(&b)
	}

	fmt.Fprintln(&b, "## MITRE ATT&CK Coverage Matrix")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "| Tactic | Technique | Baseline | Post-Hardening | Detecting Rules |")
	fmt.Fprintln(&b, "|---|---|---|---|---|")
	for _, row := range r.MITREMatrix {
		rulesStr := "-"
		if len(row.RuleIDs) > 0 {
			rulesStr = "`" + strings.Join(row.RuleIDs, "`, `") + "`"
		}
		fmt.Fprintf(&b, "| %s | `%s` | %s | **%s** | %s |\n",
			mdEscape(row.Tactic), mdEscape(row.Technique), mdEscape(row.BaselineStatus), mdEscape(row.PostStatus), rulesStr)
	}
	fmt.Fprintln(&b)

	if snap.Stress != nil {
		st := snap.Stress
		fmt.Fprintln(&b, "## Cross-Language Go <-> Rust Telemetry Burst Benchmark")
		fmt.Fprintln(&b)
		fmt.Fprintln(&b, "| Workers | Batches | Events Ingested | Duration (ms) | Throughput (events/sec) | p50 (ms) | p95 (ms) | p99 (ms) |")
		fmt.Fprintln(&b, "|---:|---:|---:|---:|---:|---:|---:|---:|")
		fmt.Fprintf(&b, "| %d | %d | %d | %.2f | **%.2f** | %.2f | %.2f | %.2f |\n\n",
			st.Workers, st.TotalBatches, st.TotalEvents, st.DurationMs, st.EventsPerSec,
			st.P50LatencyMs, st.P95LatencyMs, st.P99LatencyMs)
	}

	fmt.Fprintln(&b, "## Cryptographic Evidence Vault Attestation")
	fmt.Fprintln(&b)
	fmt.Fprintf(&b, "- **Integrity Verdict:** `%s`\n", vaultBadge)
	fmt.Fprintf(&b, "- **Merkle Tree Size:** `%d` entries\n", r.VaultEntries)
	fmt.Fprintf(&b, "- **BLAKE3 Root Hash:** `%s`\n", r.VaultRootHex)
	if snap.Vault != nil {
		fmt.Fprintf(&b, "- **Ed25519 Public Key:** `%s`\n", snap.Vault.PublicKeyHex)
		fmt.Fprintf(&b, "- **Ed25519 STH Signature:** `%s`\n", snap.Vault.STHSignatureHex)
		fmt.Fprintf(&b, "- **Inclusion Proofs Verified:** `%d`\n", snap.Vault.InclusionProofsChecked)
		fmt.Fprintf(&b, "- **Consistency Proof Verified:** `%t`\n", snap.Vault.ConsistencyProofChecked)
		fmt.Fprintf(&b, "- **Tamper Detected:** `%t`\n", snap.Vault.TamperDetected)
	}

	return b.String(), nil
}

// RenderJSON produces a formatted, machine-readable JSON Executive Report.
func RenderJSON(snap *orchestrator.ExecutiveSnapshot) ([]byte, error) {
	if snap == nil || snap.Wargame == nil {
		return nil, errors.New("executive snapshot with wargame report is required")
	}

	doc := JSONDocument{
		SchemaVersion: schemaVersion,
		Generator:     "obsidian-ctl",
		Author:        authorOrDefault(snap.Author),
		GeneratedAt:   formatTimestamp(snap.GeneratedAt),
		Rollup:        snap.Rollup,
		Wargame:       snap.Wargame,
		Vault:         snap.Vault,
		Stress:        snap.Stress,
	}
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal JSON report: %w", err)
	}
	return append(encoded, '\n'), nil
}

type htmlViewModel struct {
	Author         string
	GeneratedAt    string
	Seed           uint64
	Campaigns      string
	Rollup         orchestrator.ExecutiveRollup
	Wargame        *client.WargameReport
	Vault          *client.VaultVerifyReport
	Stress         *orchestrator.StressMetrics
	VaultBadge     string
	VaultClass     string
	CrownBadge     string
	CrownClass     string
	ChokePointsStr string
}

var (
	htmlTplOnce sync.Once
	htmlTpl     *template.Template
	htmlTplErr  error
)

func getHTMLTemplate() (*template.Template, error) {
	htmlTplOnce.Do(func() {
		funcs := template.FuncMap{
			"fmt1": func(v float64) string { return fmt.Sprintf("%.1f", v) },
			"fmt2": func(v float64) string { return fmt.Sprintf("%.2f", v) },
			"signed1": func(v float64) string {
				return fmt.Sprintf("%+.1f", v)
			},
			"signedInt": func(a, b int) string {
				return fmt.Sprintf("%+d", b-a)
			},
			"join": func(items []string) string {
				if len(items) == 0 {
					return "-"
				}
				return strings.Join(items, ", ")
			},
			"statusClass": func(status string) string {
				switch strings.ToUpper(strings.TrimSpace(status)) {
				case "PREVENTED":
					return "badge-emerald"
				case "DETECTED":
					return "badge-cyan"
				case "MISSED":
					return "badge-crimson"
				default:
					return "badge-amber"
				}
			},
			"shortHex": func(hexStr string) string {
				return shortHex(hexStr, 28)
			},
		}
		htmlTpl, htmlTplErr = template.New("after-action-report").Funcs(funcs).Parse(darkOpsHTMLTemplate)
	})
	return htmlTpl, htmlTplErr
}

// RenderHTML produces a standalone, self-contained Dark-Ops HTML Executive
// After-Action Report safely escaped through html/template with zero external assets.
func RenderHTML(snap *orchestrator.ExecutiveSnapshot) (string, error) {
	if snap == nil || snap.Wargame == nil {
		return "", errors.New("executive snapshot with wargame report is required")
	}
	tpl, err := getHTMLTemplate()
	if err != nil {
		return "", fmt.Errorf("parse HTML report template: %w", err)
	}

	r := snap.Rollup
	vaultBadge, vaultClass := "VERIFICATION FAILED", "badge-crimson"
	if r.VaultVerified {
		vaultBadge, vaultClass = "CRYPTOGRAPHICALLY VERIFIED", "badge-emerald"
	}
	crownBadge, crownClass := "CROWN JEWELS EXPOSED", "badge-crimson"
	if r.PostCrownJewelsCompromised == 0 && r.ReachableCrownJewelsAfter == 0 {
		crownBadge, crownClass = "ZERO CROWN-JEWEL RISK", "badge-emerald"
	}

	chokes := "None"
	if len(r.ChokePointsCut) > 0 {
		chokes = strings.Join(r.ChokePointsCut, ", ")
	}

	vm := htmlViewModel{
		Author:         authorOrDefault(snap.Author),
		GeneratedAt:    formatTimestamp(snap.GeneratedAt),
		Seed:           snap.Wargame.Seed,
		Campaigns:      strings.Join(snap.Wargame.CampaignsRun, ", "),
		Rollup:         r,
		Wargame:        snap.Wargame,
		Vault:          snap.Vault,
		Stress:         snap.Stress,
		VaultBadge:     vaultBadge,
		VaultClass:     vaultClass,
		CrownBadge:     crownBadge,
		CrownClass:     crownClass,
		ChokePointsStr: chokes,
	}

	var buf bytes.Buffer
	if err := tpl.Execute(&buf, vm); err != nil {
		return "", fmt.Errorf("execute HTML report template: %w", err)
	}
	return buf.String(), nil
}

func authorOrDefault(a string) string {
	if strings.TrimSpace(a) == "" {
		return client.Author
	}
	return a
}

func formatTimestamp(t time.Time) string {
	if t.IsZero() {
		return time.Now().UTC().Format(time.RFC3339)
	}
	return t.UTC().Format(time.RFC3339)
}

func shortHex(s string, maxLen int) string {
	if s == "" {
		return "<none>"
	}
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return s[:maxLen]
	}
	return s[:maxLen-3] + "..."
}

func crownJewelVerdict(baseHit, postHit bool) string {
	if baseHit && !postHit {
		return "HIT -> SAFE"
	}
	if !baseHit && !postHit {
		return "SAFE -> SAFE"
	}
	if postHit {
		return "EXPOSED"
	}
	return "SAFE"
}

func mdEscape(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", " ")
}

const darkOpsHTMLTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OBSIDIAN-NEXUS // Executive After-Action Report</title>
<style>
  :root {
    --bg: #070B12;
    --panel: #0F1624;
    --panel-alt: #131C2E;
    --border: #1F2D45;
    --text: #E5ECF6;
    --muted: #8FA3BF;
    --cyan: #22D3EE;
    --crimson: #F43F5E;
    --violet: #A855F7;
    --emerald: #10B981;
    --amber: #F59E0B;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 28px;
    background: radial-gradient(circle at top right, #111B30 0%, var(--bg) 52%);
    color: var(--text);
    font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    line-height: 1.5;
  }
  .container { max-width: 1140px; margin: 0 auto; }
  header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    padding: 22px 26px;
    background: var(--panel);
    border: 1px solid var(--border);
    border-left: 4px solid var(--violet);
    border-radius: 12px;
    margin-bottom: 22px;
  }
  h1 { margin: 0 0 6px; font-size: 1.45rem; letter-spacing: 0.04em; color: #F8FAFC; }
  .subtitle { color: var(--muted); font-size: 0.9rem; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .badges { display: flex; flex-wrap: wrap; gap: 10px; }
  .badge {
    display: inline-block;
    padding: 5px 11px;
    border-radius: 999px;
    font-size: 0.76rem;
    font-weight: 700;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    border: 1px solid transparent;
  }
  .badge-emerald { background: rgba(16,185,129,0.14); color: var(--emerald); border-color: rgba(16,185,129,0.4); }
  .badge-cyan { background: rgba(34,211,238,0.14); color: var(--cyan); border-color: rgba(34,211,238,0.4); }
  .badge-crimson { background: rgba(244,63,94,0.14); color: var(--crimson); border-color: rgba(244,63,94,0.4); }
  .badge-violet { background: rgba(168,85,247,0.14); color: var(--violet); border-color: rgba(168,85,247,0.4); }
  .badge-amber { background: rgba(245,158,11,0.14); color: var(--amber); border-color: rgba(245,158,11,0.4); }
  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
    gap: 14px;
    margin-bottom: 22px;
  }
  .kpi {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 16px 18px;
  }
  .kpi-label { font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
  .kpi-val { font-size: 1.7rem; font-weight: 800; margin: 4px 0; color: var(--cyan); }
  .kpi-val.emerald { color: var(--emerald); }
  .kpi-val.violet { color: var(--violet); }
  .kpi-sub { font-size: 0.82rem; color: var(--muted); }
  section {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 20px 24px;
    margin-bottom: 20px;
  }
  h2 {
    margin: 0 0 14px;
    font-size: 1.05rem;
    letter-spacing: 0.05em;
    text-transform: uppercase;
    color: var(--cyan);
  }
  table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
  th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.05em; background: var(--panel-alt); }
  .num { text-align: right; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.84rem; word-break: break-all; }
  .delta-good { color: var(--emerald); font-weight: 700; }
  footer {
    text-align: center;
    color: var(--muted);
    font-size: 0.82rem;
    padding: 12px 0 6px;
  }
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>OBSIDIAN-NEXUS // EXECUTIVE AFTER-ACTION REPORT</h1>
      <div class="subtitle">Author: {{.Author}} &middot; Seed: {{.Seed}} &middot; UTC: {{.GeneratedAt}}</div>
    </div>
    <div class="badges">
      <span class="badge {{.CrownClass}}">{{.CrownBadge}}</span>
      <span class="badge {{.VaultClass}}">{{.VaultBadge}}</span>
      <span class="badge badge-violet">PURPLE-TEAM CLOSED LOOP</span>
    </div>
  </header>

  <div class="kpi-grid">
    <div class="kpi">
      <div class="kpi-label">Post-Hardening Score</div>
      <div class="kpi-val emerald">{{fmt1 .Rollup.PostHardeningScore}} / 100</div>
      <div class="kpi-sub">Baseline {{fmt1 .Rollup.BaselineScore}} ({{signed1 .Rollup.ScoreDelta}} delta)</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Detection Coverage</div>
      <div class="kpi-val">{{fmt1 .Rollup.PostDetectionPct}}%</div>
      <div class="kpi-sub">Baseline {{fmt1 .Rollup.BaselineDetectionPct}}% ({{signed1 .Rollup.DetectionDeltaPct}}%)</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Prevention Rate</div>
      <div class="kpi-val violet">{{fmt1 .Rollup.PostPreventionPct}}%</div>
      <div class="kpi-sub">Baseline {{fmt1 .Rollup.BaselinePreventionPct}}% ({{signed1 .Rollup.PreventionDeltaPct}}%)</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Blast Radius</div>
      <div class="kpi-val emerald">{{.Rollup.PostBlastRadius}} hosts</div>
      <div class="kpi-sub">Reduced from {{.Rollup.BaselineBlastRadius}} ({{signedInt .Rollup.BaselineBlastRadius .Rollup.PostBlastRadius}})</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Attack Paths</div>
      <div class="kpi-val emerald">{{.Rollup.AttackPathsAfter}}</div>
      <div class="kpi-sub">Eliminated from {{.Rollup.AttackPathsBefore}} active paths</div>
    </div>
  </div>

  <section>
    <h2>Baseline vs Post-Hardening Metrics</h2>
    <table>
      <thead>
        <tr>
          <th>Metric</th>
          <th class="num">Baseline</th>
          <th class="num">Post-Hardening</th>
          <th class="num">Delta</th>
        </tr>
      </thead>
      <tbody>
        <tr><td>Defense Score</td><td class="num">{{fmt1 .Rollup.BaselineScore}}</td><td class="num">{{fmt1 .Rollup.PostHardeningScore}}</td><td class="num delta-good">{{signed1 .Rollup.ScoreDelta}}</td></tr>
        <tr><td>Detection Coverage (%)</td><td class="num">{{fmt1 .Rollup.BaselineDetectionPct}}%</td><td class="num">{{fmt1 .Rollup.PostDetectionPct}}%</td><td class="num delta-good">{{signed1 .Rollup.DetectionDeltaPct}}%</td></tr>
        <tr><td>Prevention Rate (%)</td><td class="num">{{fmt1 .Rollup.BaselinePreventionPct}}%</td><td class="num">{{fmt1 .Rollup.PostPreventionPct}}%</td><td class="num delta-good">{{signed1 .Rollup.PreventionDeltaPct}}%</td></tr>
        <tr><td>Blast Radius (Hosts)</td><td class="num">{{.Rollup.BaselineBlastRadius}}</td><td class="num">{{.Rollup.PostBlastRadius}}</td><td class="num delta-good">{{signedInt .Rollup.BaselineBlastRadius .Rollup.PostBlastRadius}}</td></tr>
        <tr><td>Crown Jewels Compromised</td><td class="num">{{.Rollup.BaselineCrownJewelsCompromised}}</td><td class="num">{{.Rollup.PostCrownJewelsCompromised}}</td><td class="num delta-good">{{signedInt .Rollup.BaselineCrownJewelsCompromised .Rollup.PostCrownJewelsCompromised}}</td></tr>
        <tr><td>Reachable Crown Jewels</td><td class="num">{{.Rollup.ReachableCrownJewelsBefore}}</td><td class="num">{{.Rollup.ReachableCrownJewelsAfter}}</td><td class="num delta-good">{{signedInt .Rollup.ReachableCrownJewelsBefore .Rollup.ReachableCrownJewelsAfter}}</td></tr>
      </tbody>
    </table>
  </section>

  <section>
    <h2>Autonomous Graph Min-Cut Hardening &amp; Rule Synthesis</h2>
    <p><strong>Choke-Point Edges Severed:</strong> <span class="mono">{{.ChokePointsStr}}</span></p>
    <p><strong>Campaigns Verified:</strong> <span class="mono">{{.Campaigns}}</span></p>
    {{if .Wargame.SynthesizedRules}}
    <table>
      <thead>
        <tr><th>Rule ID</th><th>Technique</th><th>Severity</th><th>Name</th></tr>
      </thead>
      <tbody>
        {{range .Wargame.SynthesizedRules}}
        <tr>
          <td class="mono">{{.ID}}</td>
          <td class="mono">{{.Technique}}</td>
          <td><span class="badge badge-violet">{{.Severity}}</span></td>
          <td>{{.Name}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
    {{end}}
  </section>

  <section>
    <h2>MITRE ATT&amp;CK Coverage Matrix</h2>
    <table>
      <thead>
        <tr><th>Tactic</th><th>Technique</th><th>Baseline</th><th>Post-Hardening</th><th>Detecting Rules</th></tr>
      </thead>
      <tbody>
        {{range .Rollup.MITREMatrix}}
        <tr>
          <td>{{.Tactic}}</td>
          <td class="mono">{{.Technique}}</td>
          <td><span class="badge {{statusClass .BaselineStatus}}">{{.BaselineStatus}}</span></td>
          <td><span class="badge {{statusClass .PostStatus}}">{{.PostStatus}}</span></td>
          <td class="mono">{{join .RuleIDs}}</td>
        </tr>
        {{end}}
      </tbody>
    </table>
  </section>

  {{if .Stress}}
  <section>
    <h2>Cross-Language Go &harr; Rust Telemetry Burst Benchmark</h2>
    <table>
      <thead>
        <tr>
          <th class="num">Workers</th>
          <th class="num">Batches</th>
          <th class="num">Events</th>
          <th class="num">Duration (ms)</th>
          <th class="num">Throughput (ev/s)</th>
          <th class="num">p50 (ms)</th>
          <th class="num">p95 (ms)</th>
          <th class="num">p99 (ms)</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td class="num">{{.Stress.Workers}}</td>
          <td class="num">{{.Stress.TotalBatches}}</td>
          <td class="num">{{.Stress.TotalEvents}}</td>
          <td class="num">{{fmt2 .Stress.DurationMs}}</td>
          <td class="num delta-good">{{fmt2 .Stress.EventsPerSec}}</td>
          <td class="num">{{fmt2 .Stress.P50LatencyMs}}</td>
          <td class="num">{{fmt2 .Stress.P95LatencyMs}}</td>
          <td class="num">{{fmt2 .Stress.P99LatencyMs}}</td>
        </tr>
      </tbody>
    </table>
  </section>
  {{end}}

  <section>
    <h2>Cryptographic Evidence Vault Attestation (BLAKE3 RFC-6962 + Ed25519)</h2>
    <p><strong>Merkle Tree Size:</strong> <span class="mono">{{.Rollup.VaultEntries}}</span> entries</p>
    <p><strong>BLAKE3 Root Hash:</strong> <span class="mono">{{.Rollup.VaultRootHex}}</span></p>
    {{if .Vault}}
    <p><strong>Ed25519 Public Key:</strong> <span class="mono">{{shortHex .Vault.PublicKeyHex}}</span></p>
    <p><strong>Ed25519 STH Signature:</strong> <span class="mono">{{shortHex .Vault.STHSignatureHex}}</span></p>
    <p><strong>Proofs Checked:</strong> Inclusion={{.Vault.InclusionProofsChecked}}, Consistency={{.Vault.ConsistencyProofChecked}}, Tamper={{.Vault.TamperDetected}} &mdash; {{.Vault.Detail}}</p>
    {{end}}
  </section>

  <footer>
    OBSIDIAN-NEXUS Polyglot Rust + Go Cyber-Defense Assurance Suite &middot; Authored by {{.Author}}
  </footer>
</div>
</body>
</html>
`
