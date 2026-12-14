package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/limitless-mario/obsidian-nexus/go/internal/client"
)

func newMockEngineServer(t *testing.T, vaultValid bool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(client.HealthResponse{
			Status:       "ok",
			Engine:       "obsidian-core",
			Version:      "0.1.0",
			Author:       client.Author,
			VaultEntries: 50,
			ActiveRules:  12,
		})
	})

	mux.HandleFunc("GET /api/v1/campaigns", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(client.CampaignsResponse{
			Campaigns: []client.CampaignSummary{{ID: "apt-cloud-pivot", Name: "APT Cloud Pivot"}},
		})
	})

	mux.HandleFunc("POST /api/v1/blue/ingest", func(w http.ResponseWriter, r *http.Request) {
		var req client.IngestRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(client.IngestResponse{
			Ingested:        len(req.Events),
			AlertsTriggered: 1,
			VaultEntries:    50,
		})
	})

	mux.HandleFunc("POST /api/v1/purple/wargame", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(client.WargameReport{
			Seed:         2026,
			CampaignsRun: []string{"apt-cloud-pivot"},
			Baseline: client.PhaseMetrics{
				DefenseScore:           50.0,
				DetectionRatePct:       70.0,
				PreventionRatePct:      20.0,
				BlastRadius:            6,
				CrownJewelsCompromised: 2,
				MITRECoverage: []client.MITRECoverageEntry{
					{Tactic: "Exfiltration", Technique: "T1048", Status: "MISSED"},
				},
			},
			Hardening: client.HardeningReport{
				Applied:                    true,
				ChokePointEdges:            []string{"e13", "e14"},
				BeforeAttackPaths:          5,
				AfterAttackPaths:           0,
				BeforeReachableCrownJewels: 2,
				AfterReachableCrownJewels:  0,
			},
			SynthesizedRules: []client.DetectionRule{
				{ID: "AUTO-T1048", Name: "Auto DNS Entropy", Technique: "T1048", Severity: "CRITICAL", Enabled: true, AutoSynthesized: true},
			},
			PostHardening: client.PhaseMetrics{
				DefenseScore:           99.0,
				DetectionRatePct:       100.0,
				PreventionRatePct:      100.0,
				BlastRadius:            1,
				CrownJewelsCompromised: 0,
				MITRECoverage: []client.MITRECoverageEntry{
					{Tactic: "Exfiltration", Technique: "T1048", Status: "PREVENTED", RuleIDs: []string{"AUTO-T1048"}, Hits: 1},
				},
			},
			ScoreDelta:           49.0,
			DetectionDeltaPct:    30.0,
			PreventionDeltaPct:   80.0,
			BlastRadiusReduction: 5,
			VaultRootHex:         "00112233445566778899aabbccddeeff",
			VaultEntries:         88,
		})
	})

	mux.HandleFunc("GET /api/v1/vault/verify", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(client.VaultVerifyReport{
			Valid:                   vaultValid,
			EntryCount:              88,
			RootHashHex:             "00112233445566778899aabbccddeeff",
			PublicKeyHex:            "11223344",
			STHSignatureHex:         "55667788",
			InclusionProofsChecked:  10,
			ConsistencyProofChecked: vaultValid,
			TamperDetected:          !vaultValid,
			Detail:                  "mock verification status",
		})
	})

	return httptest.NewServer(mux)
}

func TestCLIHelpVersionAndUnknownSubcommand(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run(context.Background(), []string{"version"}, &out, &errBuf); code != 0 {
		t.Fatalf("version exited %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), client.Author) {
		t.Fatalf("version output missing author: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run(context.Background(), []string{"help"}, &out, &errBuf); code != 0 {
		t.Fatalf("help exited %d", code)
	}
	if !strings.Contains(out.String(), "wargame") || !strings.Contains(out.String(), "serve") {
		t.Fatalf("help output incomplete: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run(context.Background(), []string{"bogus"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit code 2 for unknown subcommand, got %d", code)
	}
}

func TestCLIWargameCommandWithExports(t *testing.T) {
	srv := newMockEngineServer(t, true)
	defer srv.Close()

	dir := t.TempDir()
	htmlPath := filepath.Join(dir, "report.html")
	mdPath := filepath.Join(dir, "report.md")
	jsonPath := filepath.Join(dir, "report.json")

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{
		"wargame",
		"--engine-url", srv.URL,
		"--seed", "2026",
		"--stress",
		"--stress-workers", "4",
		"--stress-batches", "5",
		"--stress-batch-size", "10",
		"--report-html", htmlPath,
		"--report-md", mdPath,
		"--report-json", jsonPath,
	}, &stdout, &stderr)

	if code != 0 {
		t.Fatalf("wargame exited %d; stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "OBSIDIAN-NEXUS") || !strings.Contains(stdout.String(), "VERIFIED") {
		t.Fatalf("unexpected ASCII stdout: %s", stdout.String())
	}

	for _, p := range []string{htmlPath, mdPath, jsonPath} {
		data, err := os.ReadFile(p)
		if err != nil || len(data) < 64 {
			t.Fatalf("exported report %s invalid: len=%d err=%v", p, len(data), err)
		}
	}

	// Verify --json stdout flag produces valid JSON.
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{"wargame", "--engine-url", srv.URL, "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("wargame --json exited %d: %s", code, stderr.String())
	}
	var parsed map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("wargame --json output invalid JSON: %v", err)
	}
}

func TestCLIVerifyCommandPassAndTamperFail(t *testing.T) {
	goodSrv := newMockEngineServer(t, true)
	defer goodSrv.Close()

	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"verify", "--engine-url", goodSrv.URL}, &stdout, &stderr); code != 0 {
		t.Fatalf("verify (valid) exited %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "VERIFIED") {
		t.Fatalf("expected VERIFIED in verify output: %s", stdout.String())
	}

	badSrv := newMockEngineServer(t, false)
	defer badSrv.Close()

	stdout.Reset()
	stderr.Reset()
	if code := run(context.Background(), []string{"verify", "--engine-url", badSrv.URL, "--json"}, &stdout, &stderr); code == 0 {
		t.Fatal("expected non-zero exit code when vault verification detects tampering")
	}
}

func TestCLIServeCommandGracefulShutdown(t *testing.T) {
	backend := newMockEngineServer(t, true)
	defer backend.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	stderrR, stderrW := io.Pipe()
	var stdout bytes.Buffer
	doneCh := make(chan int, 1)

	go func() {
		code := run(ctx, []string{"serve", "--bind", "127.0.0.1:0", "--engine-url", backend.URL}, &stdout, stderrW)
		_ = stderrW.Close()
		doneCh <- code
	}()

	var listenAddr string
	scanDone := make(chan struct{})
	go func() {
		defer close(scanDone)
		scanner := bufio.NewScanner(stderrR)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "OBSIDIAN_WEB_LISTEN=") {
				listenAddr = strings.TrimSpace(strings.TrimPrefix(line, "OBSIDIAN_WEB_LISTEN="))
				return
			}
		}
	}()

	select {
	case <-scanDone:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("timed out waiting for OBSIDIAN_WEB_LISTEN")
	}
	if listenAddr == "" {
		cancel()
		t.Fatal("OBSIDIAN_WEB_LISTEN was empty")
	}

	resp, err := http.Get("http://" + listenAddr + "/api/v1/control/status")
	if err != nil {
		cancel()
		t.Fatalf("GET /api/v1/control/status failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("expected HTTP 200 from live serve command, got %d", resp.StatusCode)
	}

	cancel()
	// Drain remainder of stderr pipe so writer cannot block.
	_, _ = io.Copy(io.Discard, stderrR)

	select {
	case code := <-doneCh:
		if code != 0 {
			t.Fatalf("serve command exited with %d on graceful shutdown", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("serve command did not shut down cleanly after context cancellation")
	}
}
