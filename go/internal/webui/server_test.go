package webui

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/limitless-mario/obsidian-nexus/go/internal/client"
	"github.com/limitless-mario/obsidian-nexus/go/internal/orchestrator"
)

func newMockRustBackend(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(client.HealthResponse{
			Status:       "ok",
			Engine:       "obsidian-core",
			Version:      "0.1.0",
			Author:       client.Author,
			VaultEntries: 25,
			ActiveRules:  12,
		})
	})

	mux.HandleFunc("GET /api/v1/topology", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(client.Topology{
			Nodes:                []client.TopologyNode{{ID: "vault-db", Label: "Vault DB", Zone: "enclave"}},
			CrownJewels:          []string{"vault-db"},
			ReachableCrownJewels: 0,
		})
	})

	mux.HandleFunc("GET /api/v1/campaigns", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(client.CampaignsResponse{
			Campaigns: []client.CampaignSummary{{ID: "apt-cloud-pivot", Name: "APT Cloud Pivot"}},
		})
	})

	mux.HandleFunc("POST /api/v1/purple/wargame", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(client.WargameReport{
			Seed:         2026,
			CampaignsRun: []string{"apt-cloud-pivot"},
			Baseline: client.PhaseMetrics{
				DefenseScore:           55.0,
				DetectionRatePct:       72.0,
				PreventionRatePct:      25.0,
				BlastRadius:            5,
				CrownJewelsCompromised: 1,
			},
			Hardening: client.HardeningReport{
				Applied:                    true,
				ChokePointEdges:            []string{"e13"},
				BeforeAttackPaths:          4,
				AfterAttackPaths:           0,
				BeforeReachableCrownJewels: 1,
				AfterReachableCrownJewels:  0,
			},
			PostHardening: client.PhaseMetrics{
				DefenseScore:           99.0,
				DetectionRatePct:       100.0,
				PreventionRatePct:      100.0,
				BlastRadius:            1,
				CrownJewelsCompromised: 0,
			},
			ScoreDelta:   44.0,
			VaultRootHex: "abcdef0123456789",
			VaultEntries: 42,
		})
	})

	mux.HandleFunc("GET /api/v1/vault/verify", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(client.VaultVerifyReport{
			Valid:                   true,
			EntryCount:              42,
			RootHashHex:             "abcdef0123456789",
			PublicKeyHex:            "00112233",
			STHSignatureHex:         "44556677",
			InclusionProofsChecked:  8,
			ConsistencyProofChecked: true,
			TamperDetected:          false,
			Detail:                  "verified",
		})
	})

	mux.HandleFunc("GET /api/v1/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "flusher unavailable", http.StatusInternalServerError)
			return
		}
		_, _ = fmt.Fprint(w, "event: alert\ndata: {\"rule_id\":\"R-007\"}\n\n")
		flusher.Flush()
		<-r.Context().Done()
	})

	return httptest.NewServer(mux)
}

func TestWebUISecurityHeadersAndEmbeddedAssets(t *testing.T) {
	backend := newMockRustBackend(t)
	defer backend.Close()

	c, err := client.New(backend.URL)
	if err != nil {
		t.Fatalf("client.New failed: %v", err)
	}
	orch, err := orchestrator.New(c)
	if err != nil {
		t.Fatalf("orchestrator.New failed: %v", err)
	}
	srv, err := NewServer(orch)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	for _, asset := range []struct {
		path string
		want string
	}{
		{"/", "OBSIDIAN-NEXUS"},
		{"/app.css", ":root"},
		{"/app.js", "/api/v1/stream"},
	} {
		resp, err := http.Get(ts.URL + asset.path)
		if err != nil {
			t.Fatalf("GET %s failed: %v", asset.path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s returned HTTP %d", asset.path, resp.StatusCode)
		}
		if got := resp.Header.Get("Content-Security-Policy"); got != strictUICSP {
			t.Errorf("GET %s CSP = %q, want %q", asset.path, got, strictUICSP)
		}
		if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("GET %s X-Content-Type-Options = %q, want nosniff", asset.path, got)
		}
		if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
			t.Errorf("GET %s X-Frame-Options = %q, want DENY", asset.path, got)
		}
		if !strings.Contains(string(body), asset.want) {
			t.Errorf("GET %s body missing %q", asset.path, asset.want)
		}
	}

	// Unknown static asset must return 404.
	resp, err := http.Get(ts.URL + "/does-not-exist.js")
	if err != nil {
		t.Fatalf("GET unknown path failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown asset, got %d", resp.StatusCode)
	}
}

func TestWebUIControlPlaneAndReverseProxy(t *testing.T) {
	backend := newMockRustBackend(t)
	defer backend.Close()

	c, err := client.New(backend.URL)
	if err != nil {
		t.Fatalf("client.New failed: %v", err)
	}
	orch, err := orchestrator.New(c)
	if err != nil {
		t.Fatalf("orchestrator.New failed: %v", err)
	}
	srv, err := NewServer(orch)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Reverse-proxied Rust endpoint.
	topoResp, err := http.Get(ts.URL + "/api/v1/topology")
	if err != nil {
		t.Fatalf("GET /api/v1/topology failed: %v", err)
	}
	var topo client.Topology
	if err := json.NewDecoder(topoResp.Body).Decode(&topo); err != nil {
		t.Fatalf("decode proxied topology failed: %v", err)
	}
	_ = topoResp.Body.Close()
	if topoResp.StatusCode != http.StatusOK || len(topo.CrownJewels) != 1 {
		t.Fatalf("unexpected proxied topology: status=%d topo=%+v", topoResp.StatusCode, topo)
	}

	// Control plane status before wargame.
	stResp, err := http.Get(ts.URL + "/api/v1/control/status")
	if err != nil {
		t.Fatalf("GET /api/v1/control/status failed: %v", err)
	}
	var status ControlStatus
	if err := json.NewDecoder(stResp.Body).Decode(&status); err != nil {
		t.Fatalf("decode control status failed: %v", err)
	}
	_ = stResp.Body.Close()
	if !status.EngineHealthy || status.Author != client.Author || status.ControlPlane != "obsidian-ctl" {
		t.Fatalf("unexpected control status: %+v", status)
	}

	// Trigger wargame through proxy; control plane must capture it automatically.
	wgResp, err := http.Post(ts.URL+"/api/v1/purple/wargame", "application/json", strings.NewReader(`{"seed":2026}`))
	if err != nil {
		t.Fatalf("POST /api/v1/purple/wargame failed: %v", err)
	}
	_ = wgResp.Body.Close()
	if wgResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from proxied wargame, got %d", wgResp.StatusCode)
	}
	if orch.LatestSnapshot() == nil {
		t.Fatal("expected proxied wargame to populate orchestrator LatestSnapshot")
	}

	// Export HTML, Markdown, and JSON reports.
	for _, tc := range []struct {
		format string
		ct     string
		needle string
	}{
		{"html", "text/html", "OBSIDIAN-NEXUS"},
		{"md", "text/markdown", "# OBSIDIAN-NEXUS"},
		{"json", "application/json", `"generator": "obsidian-ctl"`},
	} {
		repResp, err := http.Get(ts.URL + "/api/v1/control/report?format=" + tc.format)
		if err != nil {
			t.Fatalf("GET report %s failed: %v", tc.format, err)
		}
		body, _ := io.ReadAll(repResp.Body)
		_ = repResp.Body.Close()
		if repResp.StatusCode != http.StatusOK {
			t.Fatalf("GET report %s returned %d", tc.format, repResp.StatusCode)
		}
		if !strings.Contains(repResp.Header.Get("Content-Type"), tc.ct) {
			t.Errorf("GET report %s Content-Type = %q, want %q", tc.format, repResp.Header.Get("Content-Type"), tc.ct)
		}
		if !strings.Contains(string(body), tc.needle) {
			t.Errorf("GET report %s body missing %q", tc.format, tc.needle)
		}
	}

	// Invalid report format must return HTTP 400.
	badResp, err := http.Get(ts.URL + "/api/v1/control/report?format=xml")
	if err != nil {
		t.Fatalf("GET invalid format failed: %v", err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid report format, got %d", badResp.StatusCode)
	}
}

func TestWebUISSEStreamProxyUnbuffered(t *testing.T) {
	backend := newMockRustBackend(t)
	defer backend.Close()

	c, err := client.New(backend.URL)
	if err != nil {
		t.Fatalf("client.New failed: %v", err)
	}
	orch, err := orchestrator.New(c)
	if err != nil {
		t.Fatalf("orchestrator.New failed: %v", err)
	}
	srv, err := NewServer(orch)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/stream", nil)
	if err != nil {
		t.Fatalf("build SSE request failed: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("connect proxied SSE failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on SSE stream, got %d", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("unexpected SSE Content-Type: %q", resp.Header.Get("Content-Type"))
	}

	reader := bufio.NewReader(resp.Body)
	line1, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read first SSE line failed: %v", err)
	}
	line2, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read second SSE line failed: %v", err)
	}
	if !strings.Contains(line1, "event: alert") || !strings.Contains(line2, "R-007") {
		t.Fatalf("unexpected proxied SSE lines: %q / %q", line1, line2)
	}
	cancel()
}

func TestWebUIOnDemandReportAndMethodGuards(t *testing.T) {
	if _, err := NewServer(nil); err == nil {
		t.Fatal("expected NewServer(nil) to fail")
	}

	backend := newMockRustBackend(t)
	defer backend.Close()

	c, err := client.New(backend.URL)
	if err != nil {
		t.Fatalf("client.New failed: %v", err)
	}
	orch, err := orchestrator.New(c)
	if err != nil {
		t.Fatalf("orchestrator.New failed: %v", err)
	}
	srv, err := NewServer(orch)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Calling report before any wargame ran triggers on-demand generation cleanly.
	resp, err := http.Get(ts.URL + "/api/v1/control/report?format=html")
	if err != nil {
		t.Fatalf("on-demand GET report failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "OBSIDIAN-NEXUS") {
		t.Fatalf("unexpected on-demand report: status=%d", resp.StatusCode)
	}
	if orch.LatestSnapshot() == nil {
		t.Fatal("expected on-demand report to cache snapshot")
	}

	// Non-GET/HEAD on static root must return 405.
	postResp, err := http.Post(ts.URL+"/", "text/plain", strings.NewReader("nope"))
	if err != nil {
		t.Fatalf("POST / failed: %v", err)
	}
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /, got %d", postResp.StatusCode)
	}
}
