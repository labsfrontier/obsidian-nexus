package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/limitless-mario/obsidian-nexus/go/internal/client"
	"github.com/limitless-mario/obsidian-nexus/go/internal/orchestrator"
)

func sampleSnapshot() *orchestrator.ExecutiveSnapshot {
	wg := &client.WargameReport{
		Seed:         2026,
		CampaignsRun: []string{"apt-cloud-pivot", "insider-vault-exfil"},
		Baseline: client.PhaseMetrics{
			DefenseScore:           52.0,
			DetectionRatePct:       68.0,
			PreventionRatePct:      22.0,
			MTTDMs:                 31.5,
			MTTRMs:                 115.0,
			BlastRadius:            6,
			CrownJewelsCompromised: 2,
			Campaigns: []client.CampaignRunReport{
				{CampaignID: "apt-cloud-pivot", DetectionRatePct: 60.0, PreventionRatePct: 20.0, CrownJewelReached: true},
				{CampaignID: "insider-vault-exfil", DetectionRatePct: 76.0, PreventionRatePct: 24.0, CrownJewelReached: true},
			},
			MITRECoverage: []client.MITRECoverageEntry{
				{Tactic: "Exfiltration", Technique: "T1048", Status: "MISSED"},
				{Tactic: "Initial Access", Technique: "T1190", Status: "DETECTED", RuleIDs: []string{"R-001"}, Hits: 2},
			},
		},
		Hardening: client.HardeningReport{
			Applied:                    true,
			MaxCuts:                    4,
			ChokePointEdges:            []string{"e-idp-vault", "e-jump-pki"},
			BeforeAttackPaths:          8,
			AfterAttackPaths:           0,
			BeforeReachableCrownJewels: 2,
			AfterReachableCrownJewels:  0,
			BeforeBlastRadius:          6,
			AfterBlastRadius:           1,
		},
		SynthesizedRules: []client.DetectionRule{
			{ID: "AUTO-T1048", Name: "Auto High-Entropy DNS Exfil", Technique: "T1048", Severity: "CRITICAL", Enabled: true, AutoSynthesized: true},
		},
		PostHardening: client.PhaseMetrics{
			DefenseScore:           99.0,
			DetectionRatePct:       100.0,
			PreventionRatePct:      100.0,
			MTTDMs:                 11.0,
			MTTRMs:                 19.5,
			BlastRadius:            1,
			CrownJewelsCompromised: 0,
			Campaigns: []client.CampaignRunReport{
				{CampaignID: "apt-cloud-pivot", DetectionRatePct: 100.0, PreventionRatePct: 100.0, CrownJewelReached: false},
				{CampaignID: "insider-vault-exfil", DetectionRatePct: 100.0, PreventionRatePct: 100.0, CrownJewelReached: false},
			},
			MITRECoverage: []client.MITRECoverageEntry{
				{Tactic: "Exfiltration", Technique: "T1048", Status: "PREVENTED", RuleIDs: []string{"AUTO-T1048"}, Hits: 2},
				{Tactic: "Initial Access", Technique: "T1190", Status: "PREVENTED", RuleIDs: []string{"R-001"}, Hits: 2},
			},
		},
		ScoreDelta:           47.0,
		DetectionDeltaPct:    32.0,
		PreventionDeltaPct:   78.0,
		BlastRadiusReduction: 5,
		VaultRootHex:         "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		VaultEntries:         148,
	}

	vault := &client.VaultVerifyReport{
		Valid:                   true,
		EntryCount:              148,
		RootHashHex:             wg.VaultRootHex,
		PublicKeyHex:            "aabbccddeeff00112233445566778899",
		STHSignatureHex:         "ffeeddccbbaa99887766554433221100",
		InclusionProofsChecked:  16,
		ConsistencyProofChecked: true,
		SignatureValid:          true,
		TamperDetected:          false,
		Detail:                  "all BLAKE3 and Ed25519 checks passed",
	}

	stress := &orchestrator.StressMetrics{
		Workers:      8,
		TotalBatches: 200,
		TotalEvents:  4000,
		TotalAlerts:  250,
		DurationMs:   185.5,
		EventsPerSec: 21563.34,
		P50LatencyMs: 5.2,
		P95LatencyMs: 11.4,
		P99LatencyMs: 16.8,
	}

	return orchestrator.BuildSnapshot(wg, vault, stress, time.Date(2026, 12, 13, 18, 0, 0, 0, time.UTC))
}

func TestRenderAllFourFormats(t *testing.T) {
	snap := sampleSnapshot()

	ascii, err := RenderASCII(snap)
	if err != nil {
		t.Fatalf("RenderASCII failed: %v", err)
	}
	for _, want := range []string{
		"OBSIDIAN-NEXUS",
		client.Author,
		"AUTO-T1048",
		"e-idp-vault",
		"21563.34",
		"VERIFIED",
	} {
		if !strings.Contains(ascii, want) {
			t.Errorf("ASCII report missing %q", want)
		}
	}

	md, err := RenderMarkdown(snap)
	if err != nil {
		t.Fatalf("RenderMarkdown failed: %v", err)
	}
	for _, want := range []string{
		"# OBSIDIAN-NEXUS",
		client.Author,
		"| Defense Score |",
		"`AUTO-T1048`",
		"`T1048`",
		"21563.34",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("Markdown report missing %q", want)
		}
	}

	rawJSON, err := RenderJSON(snap)
	if err != nil {
		t.Fatalf("RenderJSON failed: %v", err)
	}
	var parsed JSONDocument
	if err := json.Unmarshal(rawJSON, &parsed); err != nil {
		t.Fatalf("RenderJSON produced invalid JSON: %v", err)
	}
	if parsed.Author != client.Author || parsed.Generator != "obsidian-ctl" || !parsed.Rollup.VaultVerified {
		t.Fatalf("unexpected JSON document fields: %+v", parsed)
	}

	htmlOut, err := RenderHTML(snap)
	if err != nil {
		t.Fatalf("RenderHTML failed: %v", err)
	}
	for _, want := range []string{
		"<!DOCTYPE html>",
		client.Author,
		"ZERO CROWN-JEWEL RISK",
		"CRYPTOGRAPHICALLY VERIFIED",
		"AUTO-T1048",
		"21563.34",
	} {
		if !strings.Contains(htmlOut, want) {
			t.Errorf("HTML report missing %q", want)
		}
	}
	if strings.Contains(htmlOut, "https://") || strings.Contains(htmlOut, "http://") {
		t.Error("HTML report must not reference external URLs")
	}
}

func TestRenderHTMLXSSEscaping(t *testing.T) {
	snap := sampleSnapshot()
	hostile := `<script>alert("xss")</script><img src=x onerror=alert(1)>`
	snap.Wargame.SynthesizedRules[0].Name = hostile
	snap.Vault.Detail = hostile
	snap.Rollup.ChokePointsCut = []string{hostile}

	htmlOut, err := RenderHTML(snap)
	if err != nil {
		t.Fatalf("RenderHTML failed: %v", err)
	}
	if strings.Contains(htmlOut, "<script>alert") || strings.Contains(htmlOut, "<img src=x") {
		t.Fatal("HTML report failed to escape hostile script/img injection!")
	}
	if !strings.Contains(htmlOut, "&lt;script&gt;alert") {
		t.Fatal("expected HTML-escaped payload to appear safely in output")
	}
}

func TestRenderNilSnapshotErrors(t *testing.T) {
	if _, err := RenderASCII(nil); err == nil {
		t.Fatal("expected error for nil snapshot in RenderASCII")
	}
	if _, err := RenderMarkdown(nil); err == nil {
		t.Fatal("expected error for nil snapshot in RenderMarkdown")
	}
	if _, err := RenderJSON(nil); err == nil {
		t.Fatal("expected error for nil snapshot in RenderJSON")
	}
	if _, err := RenderHTML(nil); err == nil {
		t.Fatal("expected error for nil snapshot in RenderHTML")
	}
}

func TestRenderWithoutStressAndTamperedVault(t *testing.T) {
	snap := sampleSnapshot()
	snap.Stress = nil
	snap.Vault.Valid = false
	snap.Vault.TamperDetected = true
	snap.Rollup.VaultVerified = false
	snap.Rollup.PostCrownJewelsCompromised = 1

	ascii, err := RenderASCII(snap)
	if err != nil {
		t.Fatalf("RenderASCII failed: %v", err)
	}
	if !strings.Contains(ascii, "FAILED") || strings.Contains(ascii, "BURST STRESS") {
		t.Fatalf("expected FAILED vault and omitted stress block in ASCII output")
	}

	htmlOut, err := RenderHTML(snap)
	if err != nil {
		t.Fatalf("RenderHTML failed: %v", err)
	}
	if !strings.Contains(htmlOut, "VERIFICATION FAILED") || !strings.Contains(htmlOut, "CROWN JEWELS EXPOSED") {
		t.Fatalf("expected failure badges in HTML output")
	}
}
