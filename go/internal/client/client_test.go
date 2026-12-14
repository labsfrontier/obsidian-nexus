package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestNewValidation(t *testing.T) {
	cases := []string{"", "   ", "ftp://127.0.0.1:8080", "http://", "not-a-url"}
	for _, raw := range cases {
		if _, err := New(raw); err == nil {
			t.Fatalf("expected New(%q) to fail, got nil", raw)
		}
	}

	c, err := New("http://127.0.0.1:9090/", WithTimeout(5*time.Second))
	if err != nil {
		t.Fatalf("New valid URL failed: %v", err)
	}
	if c.BaseURL() != "http://127.0.0.1:9090" {
		t.Fatalf("unexpected normalized base URL: %q", c.BaseURL())
	}
}

func TestClientAllJSONEndpoints(t *testing.T) {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(HealthResponse{
			Status:       "ok",
			Engine:       "obsidian-core",
			Version:      "0.1.0",
			Author:       Author,
			UptimeMs:     420,
			VaultEntries: 12,
			VaultRootHex: "abcdef0123456789",
			ActiveRules:  10,
			TotalRules:   12,
			DefenseScore: 98.5,
		})
	})

	mux.HandleFunc("GET /api/v1/topology", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(Topology{
			Nodes: []TopologyNode{
				{ID: "internet", Label: "Internet", Zone: "external", Criticality: 1, X: 60, Y: 220},
				{ID: "vault-db", Label: "Vault DB", Zone: "enclave", Criticality: 10, X: 880, Y: 160},
			},
			Edges: []TopologyEdge{
				{ID: "e1", From: "internet", To: "vault-db", Protocol: "HTTPS", Cost: 2.0, MITRE: "T1190"},
			},
			CrownJewels:          []string{"vault-db"},
			AttackPaths:          [][]string{{"internet", "vault-db"}},
			ReachableCrownJewels: 1,
			BlastRadius:          2,
		})
	})

	mux.HandleFunc("GET /api/v1/campaigns", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(CampaignsResponse{
			Campaigns: []CampaignSummary{
				{
					ID:               "apt-cloud-pivot",
					Name:             "APT Cloud Pivot",
					EntryNode:        "internet",
					TargetCrownJewel: "vault-db",
					Techniques:       []string{"T1190", "T1059", "T1048"},
					StepsCount:       5,
				},
			},
		})
	})

	mux.HandleFunc("GET /api/v1/rules", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(RulesResponse{
			Rules: []DetectionRule{
				{
					ID:        "R-001",
					Name:      "Public App Exploit",
					Tactic:    "Initial Access",
					Technique: "T1190",
					Severity:  "HIGH",
					Enabled:   true,
					Hits:      3,
				},
			},
			ActiveCount: 1,
			TotalCount:  1,
		})
	})

	mux.HandleFunc("POST /api/v1/rules/{id}/toggle", func(w http.ResponseWriter, r *http.Request) {
		var req ToggleRuleRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		enabled := false
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		_ = json.NewEncoder(w).Encode(DetectionRule{
			ID:        r.PathValue("id"),
			Name:      "Public App Exploit",
			Technique: "T1190",
			Severity:  "HIGH",
			Enabled:   enabled,
		})
	})

	mux.HandleFunc("POST /api/v1/red/emulate", func(w http.ResponseWriter, r *http.Request) {
		var req EmulateRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(CampaignRunReport{
			CampaignID:        req.CampaignID,
			CampaignName:      "APT Cloud Pivot",
			Seed:              req.Seed,
			AutonomousSOAR:    req.AutonomousSOAR,
			EventsGenerated:   5,
			StepsExecuted:     5,
			StepsBlocked:      2,
			AlertsTriggered:   4,
			SOARActionsTaken:  2,
			DetectionRatePct:  100.0,
			PreventionRatePct: 40.0,
			CrownJewelReached: false,
			BlastRadius:       2,
			MTTDMs:            18.5,
			MTTRMs:            42.0,
			DefenseScore:      92.0,
		})
	})

	mux.HandleFunc("POST /api/v1/blue/ingest", func(w http.ResponseWriter, r *http.Request) {
		var req IngestRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(IngestResponse{
			Ingested:         len(req.Events),
			AlertsTriggered:  1,
			SOARActionsTaken: 1,
			VaultEntries:     uint64(len(req.Events)),
			VaultRootHex:     "deadbeef",
		})
	})

	mux.HandleFunc("POST /api/v1/graph/harden", func(w http.ResponseWriter, r *http.Request) {
		var req HardenRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(HardeningReport{
			Applied:                    req.Apply,
			MaxCuts:                    req.MaxCuts,
			ChokePointEdges:            []string{"e1"},
			BeforeAttackPaths:          3,
			AfterAttackPaths:           0,
			BeforeReachableCrownJewels: 2,
			AfterReachableCrownJewels:  0,
			BeforeBlastRadius:          6,
			AfterBlastRadius:           1,
		})
	})

	mux.HandleFunc("POST /api/v1/purple/wargame", func(w http.ResponseWriter, r *http.Request) {
		var req WargameRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(WargameReport{
			Seed:         req.Seed,
			CampaignsRun: req.CampaignIDs,
			Baseline: PhaseMetrics{
				DefenseScore:           54.0,
				DetectionRatePct:       70.0,
				PreventionRatePct:      25.0,
				BlastRadius:            6,
				CrownJewelsCompromised: 2,
			},
			PostHardening: PhaseMetrics{
				DefenseScore:           98.0,
				DetectionRatePct:       100.0,
				PreventionRatePct:      100.0,
				BlastRadius:            1,
				CrownJewelsCompromised: 0,
			},
			ScoreDelta:           44.0,
			DetectionDeltaPct:    30.0,
			PreventionDeltaPct:   75.0,
			BlastRadiusReduction: 5,
			VaultRootHex:         "aabbccdd",
			VaultEntries:         64,
			VaultVerify: &VaultVerifyReport{
				Valid:          true,
				EntryCount:     64,
				RootHashHex:    "aabbccdd",
				SignatureValid: true,
			},
		})
	})

	mux.HandleFunc("POST /api/v1/reset", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(ResetResponse{
			Status:       "reset",
			ActiveRules:  10,
			VaultEntries: 1,
		})
	})

	mux.HandleFunc("GET /api/v1/vault/verify", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(VaultVerifyReport{
			Valid:                   true,
			EntryCount:              64,
			RootHashHex:             "0123456789abcdef",
			PublicKeyHex:            "fedcba9876543210",
			STHSignatureHex:         "9988776655443322",
			SignatureValid:          true,
			InclusionProofsChecked:  16,
			ConsistencyProofChecked: true,
			HashAlgorithm:           "BLAKE3-RFC6962",
			SignatureAlgorithm:      "Ed25519",
			TamperDetected:          false,
			Detail:                  "all proofs verified",
		})
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	c, err := New(srv.URL)
	if err != nil {
		t.Fatalf("New client failed: %v", err)
	}
	ctx := context.Background()

	h, err := c.Health(ctx)
	if err != nil || h.Status != "ok" || h.Author != Author {
		t.Fatalf("Health failed: %+v, err=%v", h, err)
	}

	topo, err := c.Topology(ctx)
	if err != nil || len(topo.Nodes) != 2 || topo.ReachableCrownJewels != 1 {
		t.Fatalf("Topology failed: %+v, err=%v", topo, err)
	}

	campaigns, err := c.Campaigns(ctx)
	if err != nil || len(campaigns) != 1 || campaigns[0].ID != "apt-cloud-pivot" {
		t.Fatalf("Campaigns failed: %+v, err=%v", campaigns, err)
	}

	rules, err := c.Rules(ctx)
	if err != nil || len(rules.Rules) != 1 || rules.Rules[0].ID != "R-001" {
		t.Fatalf("Rules failed: %+v, err=%v", rules, err)
	}

	disable := false
	toggled, err := c.ToggleRule(ctx, "R-001", &disable)
	if err != nil || toggled.ID != "R-001" || toggled.Enabled {
		t.Fatalf("ToggleRule failed: %+v, err=%v", toggled, err)
	}

	emul, err := c.EmulateRed(ctx, EmulateRequest{CampaignID: "apt-cloud-pivot", Seed: 2026, AutonomousSOAR: true})
	if err != nil || emul.EventsGenerated != 5 || emul.CrownJewelReached {
		t.Fatalf("EmulateRed failed: %+v, err=%v", emul, err)
	}

	ing, err := c.IngestBlue(ctx, IngestRequest{
		Events: []TelemetryEvent{{ID: "ev-1", SourceHost: "web-api", DestHost: "vault-db", Kind: "Dns"}},
	})
	if err != nil || ing.Ingested != 1 || ing.VaultEntries != 1 {
		t.Fatalf("IngestBlue failed: %+v, err=%v", ing, err)
	}

	hard, err := c.HardenGraph(ctx, HardenRequest{MaxCuts: 4, Apply: true})
	if err != nil || !hard.Applied || hard.AfterReachableCrownJewels != 0 || len(hard.ChokePointEdges) != 1 {
		t.Fatalf("HardenGraph failed: %+v, err=%v", hard, err)
	}

	wg, err := c.RunWargame(ctx, WargameRequest{CampaignIDs: []string{"apt-cloud-pivot"}, Seed: 2026})
	if err != nil || wg.ScoreDelta != 44.0 || wg.VaultVerify == nil || !wg.VaultVerify.Valid {
		t.Fatalf("RunWargame failed: %+v, err=%v", wg, err)
	}

	rst, err := c.Reset(ctx)
	if err != nil || rst.Status != "reset" || rst.ActiveRules != 10 {
		t.Fatalf("Reset failed: %+v, err=%v", rst, err)
	}

	vv, err := c.VerifyVault(ctx)
	if err != nil || !vv.Valid || vv.TamperDetected || vv.EntryCount != 64 || !vv.ConsistencyProofChecked {
		t.Fatalf("VerifyVault failed: %+v, err=%v", vv, err)
	}
}

func TestClientErrorsAndMalformedJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/health":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"engine booting"}`))
		case "/api/v1/topology":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{not-valid-json`))
		case "/api/v1/campaigns":
			// Bare JSON array fallback should decode cleanly.
			_, _ = w.Write([]byte(`[{"id":"c1","name":"Bare Campaign","steps_count":2}]`))
		case "/api/v1/rules":
			// Bare JSON array fallback should also decode cleanly.
			_, _ = w.Write([]byte(`[{"id":"R-9","name":"Bare Rule","enabled":true}]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c, err := New(srv.URL)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	_, err = c.Health(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected APIError 503, got %v", err)
	}
	if !strings.Contains(apiErr.Error(), "503") {
		t.Fatalf("unexpected APIError message: %q", apiErr.Error())
	}

	if _, err := c.Topology(context.Background()); err == nil {
		t.Fatal("expected malformed JSON error on Topology")
	}

	if _, err := c.ToggleRule(context.Background(), " ", nil); err == nil {
		t.Fatal("expected error for empty rule ID")
	}
	if _, err := c.EmulateRed(context.Background(), EmulateRequest{}); err == nil {
		t.Fatal("expected error for empty campaign_id")
	}

	camps, err := c.Campaigns(context.Background())
	if err != nil || len(camps) != 1 || camps[0].ID != "c1" {
		t.Fatalf("bare array fallback for campaigns failed: %+v, err=%v", camps, err)
	}

	rules, err := c.Rules(context.Background())
	if err != nil || rules.TotalCount != 1 || rules.ActiveCount != 1 {
		t.Fatalf("bare array fallback for rules failed: %+v, err=%v", rules, err)
	}
}

func TestClientStreamEventsAndCancellation(t *testing.T) {
	blockCh := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "no flusher", http.StatusInternalServerError)
			return
		}
		_, _ = fmt.Fprint(w, ": heartbeat keepalive\n\n")
		_, _ = fmt.Fprint(w, "id: 1\nevent: alert\ndata: {\"rule_id\":\"R-001\"}\n\n")
		_, _ = fmt.Fprint(w, "event: soar\ndata: {\"action\":\"ISOLATE_HOST\"}\n\n")
		flusher.Flush()

		select {
		case <-r.Context().Done():
		case <-blockCh:
		}
	}))
	defer func() {
		close(blockCh)
		srv.Close()
	}()

	c, err := New(srv.URL)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	evCh, errCh := c.StreamEvents(ctx)

	var got []StreamEvent
	deadline := time.After(5 * time.Second)
	for len(got) < 2 {
		select {
		case ev, ok := <-evCh:
			if !ok {
				t.Fatalf("SSE channel closed prematurely after %d events", len(got))
			}
			got = append(got, ev)
		case err := <-errCh:
			if err != nil {
				t.Fatalf("unexpected SSE error: %v", err)
			}
		case <-deadline:
			t.Fatalf("timed out waiting for SSE events; got %d", len(got))
		}
	}

	if got[0].Event != "alert" || got[0].ID != "1" || !strings.Contains(string(got[0].Data), "R-001") {
		t.Fatalf("unexpected first SSE event: %+v", got[0])
	}
	if got[1].Event != "soar" || !strings.Contains(string(got[1].Data), "ISOLATE_HOST") {
		t.Fatalf("unexpected second SSE event: %+v", got[1])
	}

	cancel()
	select {
	case _, ok := <-evCh:
		if ok {
			for range evCh {
			}
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SSE event channel did not close after context cancellation")
	}
	if err := <-errCh; err != nil {
		t.Fatalf("expected nil error on context cancellation, got %v", err)
	}
}

// TestMockEngineHelper acts as a zero-dependency mock obsidian-core binary when
// invoked by TestStartManagedEngineMockLifecycle.
func TestMockEngineHelper(t *testing.T) {
	if os.Getenv("OBSIDIAN_MOCK_ENGINE_HELPER") != "1" {
		return
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen error: %v\n", err)
		os.Exit(2)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(HealthResponse{
			Status: "ok",
			Engine: "obsidian-core-mock",
			Author: Author,
		})
	})

	srv := &http.Server{Handler: mux}
	go func() {
		_ = srv.Serve(ln)
	}()

	fmt.Fprintf(os.Stderr, "OBSIDIAN_CORE_LISTEN=%s\n", ln.Addr().String())

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	<-sigCh

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	os.Exit(0)
}

func TestStartManagedEngineMockLifecycle(t *testing.T) {
	dir := t.TempDir()
	wrapperPath := filepath.Join(dir, "mock-obsidian-core")
	testBin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable failed: %v", err)
	}
	script := fmt.Sprintf("#!/bin/sh\nOBSIDIAN_MOCK_ENGINE_HELPER=1 exec %q -test.run=^TestMockEngineHelper$\n", testBin)
	if err := os.WriteFile(wrapperPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write mock engine wrapper failed: %v", err)
	}

	t.Setenv("OBSIDIAN_CORE_BIN", wrapperPath)
	discovered, err := DiscoverEngineBinary("")
	if err != nil || discovered != wrapperPath {
		t.Fatalf("DiscoverEngineBinary via env failed: got %q, err=%v", discovered, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	proc, err := StartManagedEngine(ctx, "")
	if err != nil {
		t.Fatalf("StartManagedEngine failed: %v", err)
	}
	if proc.PID() <= 0 || proc.ListenAddr() == "" || proc.Client() == nil {
		t.Fatalf("invalid started EngineProcess state: pid=%d addr=%q", proc.PID(), proc.ListenAddr())
	}

	health, err := proc.Client().Health(ctx)
	if err != nil || health.Status != "ok" || health.Engine != "obsidian-core-mock" {
		t.Fatalf("managed engine health check failed: %+v, err=%v", health, err)
	}

	if err := proc.Close(); err != nil {
		t.Fatalf("first Close failed: %v", err)
	}
	if err := proc.Close(); err != nil {
		t.Fatalf("second Close failed: %v", err)
	}
}

func TestStartManagedEngineEarlyExitFailure(t *testing.T) {
	dir := t.TempDir()
	badBin := filepath.Join(dir, "bad-obsidian-core")
	if err := os.WriteFile(badBin, []byte("#!/bin/sh\necho 'boom failure' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatalf("write bad binary failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := StartManagedEngine(ctx, badBin)
	if err == nil || !strings.Contains(err.Error(), "boom failure") {
		t.Fatalf("expected early exit error containing stderr diagnostic, got %v", err)
	}
}

func TestExtractListenAddrAndLoopbackURL(t *testing.T) {
	if addr, ok := extractListenAddr("2026-12-13 INFO OBSIDIAN_CORE_LISTEN=127.0.0.1:41234 ready"); !ok || addr != "127.0.0.1:41234" {
		t.Fatalf("extractListenAddr failed: addr=%q ok=%v", addr, ok)
	}
	if _, ok := extractListenAddr("unrelated log line"); ok {
		t.Fatal("expected unrelated log line not to match")
	}

	u, err := formatLoopbackURL("0.0.0.0:9090")
	if err != nil || u != "http://127.0.0.1:9090" {
		t.Fatalf("formatLoopbackURL(0.0.0.0:9090) = %q, err=%v", u, err)
	}
	if _, err := formatLoopbackURL("not-host-port"); err == nil {
		t.Fatal("expected formatLoopbackURL to reject invalid address")
	}

	if _, err := DiscoverEngineBinary("/nonexistent/path/to/obsidian-core"); err == nil {
		t.Fatal("expected DiscoverEngineBinary to reject nonexistent explicit path")
	}
}
