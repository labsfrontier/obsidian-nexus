package main

import (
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
	"github.com/limitless-mario/obsidian-nexus/go/internal/orchestrator"
	"github.com/limitless-mario/obsidian-nexus/go/internal/report"
	"github.com/limitless-mario/obsidian-nexus/go/internal/webui"
)

func resolveLiveRustBinary(t *testing.T) string {
	t.Helper()
	bin, err := client.DiscoverEngineBinary("")
	if err != nil {
		if os.Getenv("OBSIDIAN_CORE_BIN") != "" {
			t.Fatalf("OBSIDIAN_CORE_BIN set but binary lookup failed: %v", err)
		}
		t.Skipf("live Rust obsidian-core binary not built yet (%v); skipping live E2E test", err)
	}
	return bin
}

func TestE2ELiveRustEngineFullWargameAndVaultVerify(t *testing.T) {
	bin := resolveLiveRustBinary(t)

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	proc, err := client.StartManagedEngine(ctx, bin)
	if err != nil {
		t.Fatalf("StartManagedEngine(%s) failed: %v", bin, err)
	}
	defer func() {
		if err := proc.Close(); err != nil {
			t.Errorf("EngineProcess.Close failed: %v", err)
		}
	}()

	c := proc.Client()

	health, err := c.Health(ctx)
	if err != nil {
		t.Fatalf("live Health failed: %v", err)
	}
	if health.Status != "ok" || health.Engine != "obsidian-core" || health.Author != client.Author {
		t.Fatalf("unexpected live health response: %+v", health)
	}

	topo, err := c.Topology(ctx)
	if err != nil {
		t.Fatalf("live Topology failed: %v", err)
	}
	if len(topo.Nodes) < 10 || len(topo.Edges) < 15 || len(topo.CrownJewels) < 2 {
		t.Fatalf("unexpected live topology dimensions: nodes=%d edges=%d crown_jewels=%d",
			len(topo.Nodes), len(topo.Edges), len(topo.CrownJewels))
	}

	campaigns, err := c.Campaigns(ctx)
	if err != nil || len(campaigns) < 4 {
		t.Fatalf("live Campaigns failed: len=%d err=%v", len(campaigns), err)
	}

	rules, err := c.Rules(ctx)
	if err != nil || len(rules.Rules) < 10 {
		t.Fatalf("live Rules failed: rules=%+v err=%v", rules, err)
	}

	// Verify toggling a rule round-trips cleanly.
	firstRule := rules.Rules[0]
	desired := !firstRule.Enabled
	toggled, err := c.ToggleRule(ctx, firstRule.ID, &desired)
	if err != nil || toggled.Enabled != desired {
		t.Fatalf("live ToggleRule(%s) failed: got %+v err=%v", firstRule.ID, toggled, err)
	}
	// Restore original rule state before wargame.
	if _, err := c.Reset(ctx); err != nil {
		t.Fatalf("live Reset failed: %v", err)
	}

	orch, err := orchestrator.New(c)
	if err != nil {
		t.Fatalf("orchestrator.New failed: %v", err)
	}

	snap, err := orch.RunFullWargame(ctx, orchestrator.WargameConfig{
		Seed:      2026,
		RunStress: true,
		StressConfig: orchestrator.StressConfig{
			Workers:          8,
			BatchesPerWorker: 20,
			BatchSize:        20,
			Seed:             2026,
		},
	})
	if err != nil {
		t.Fatalf("live RunFullWargame failed: %v", err)
	}

	if snap.Stress == nil || snap.Stress.TotalEvents != 3200 || snap.Stress.EventsPerSec <= 0 {
		t.Fatalf("unexpected live stress metrics: %+v", snap.Stress)
	}
	if snap.Rollup.ReachableCrownJewelsBefore == 0 {
		t.Fatalf("expected baseline topology to have exposed crown jewels before hardening: %+v", snap.Rollup)
	}
	if snap.Rollup.ReachableCrownJewelsAfter != 0 || snap.Rollup.AttackPathsAfter != 0 {
		t.Fatalf("expected 0 reachable crown jewels and 0 attack paths post-hardening, got %+v", snap.Rollup)
	}
	if snap.Rollup.PostCrownJewelsCompromised != 0 {
		t.Fatalf("expected 0 crown jewels compromised post-hardening, got %d", snap.Rollup.PostCrownJewelsCompromised)
	}
	if snap.Rollup.PostDetectionPct < 99.9 {
		t.Fatalf("expected 100%% post-hardening detection coverage, got %.2f%%", snap.Rollup.PostDetectionPct)
	}
	if snap.Rollup.ScoreDelta <= 0 {
		t.Fatalf("expected positive defense score delta, got %.2f", snap.Rollup.ScoreDelta)
	}
	if !snap.Rollup.VaultVerified || snap.Vault == nil || !snap.Vault.Valid || snap.Vault.TamperDetected {
		t.Fatalf("expected verified cryptographic vault, got %+v", snap.Vault)
	}

	// Render all 4 executive report formats from the live cross-language snapshot.
	if ascii, err := report.RenderASCII(snap); err != nil || !strings.Contains(ascii, "VERIFIED") {
		t.Fatalf("live RenderASCII failed: err=%v", err)
	}
	if md, err := report.RenderMarkdown(snap); err != nil || !strings.Contains(md, client.Author) {
		t.Fatalf("live RenderMarkdown failed: err=%v", err)
	}
	if rawJSON, err := report.RenderJSON(snap); err != nil || !json.Valid(rawJSON) {
		t.Fatalf("live RenderJSON failed: err=%v", err)
	}
	if htmlStr, err := report.RenderHTML(snap); err != nil || !strings.Contains(htmlStr, "ZERO CROWN-JEWEL RISK") {
		t.Fatalf("live RenderHTML failed: err=%v", err)
	}
}

func TestE2ELiveRustEngineSSEStream(t *testing.T) {
	bin := resolveLiveRustBinary(t)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	proc, err := client.StartManagedEngine(ctx, bin)
	if err != nil {
		t.Fatalf("StartManagedEngine failed: %v", err)
	}
	defer func() { _ = proc.Close() }()

	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()

	evCh, errCh := proc.Client().StreamEvents(streamCtx)

	// Give SSE subscriber a brief moment to register on the Rust broadcast channel.
	time.Sleep(150 * time.Millisecond)

	if _, err := proc.Client().EmulateRed(ctx, client.EmulateRequest{
		CampaignID:     "apt-cloud-pivot",
		Seed:           2026,
		AutonomousSOAR: true,
	}); err != nil {
		t.Fatalf("live EmulateRed failed: %v", err)
	}

	received := 0
	deadline := time.After(5 * time.Second)
	for received < 2 {
		select {
		case ev, ok := <-evCh:
			if !ok {
				t.Fatalf("live SSE stream closed unexpectedly after %d events", received)
			}
			if len(ev.Data) == 0 {
				t.Fatalf("received empty SSE payload for event %q", ev.Event)
			}
			received++
		case err := <-errCh:
			if err != nil {
				t.Fatalf("live SSE stream error: %v", err)
			}
		case <-deadline:
			t.Fatalf("timed out waiting for live Rust SSE events; received %d", received)
		}
	}

	cancelStream()
	for range evCh {
	}
	if err := <-errCh; err != nil {
		t.Fatalf("unexpected error after SSE cancellation: %v", err)
	}
}

func TestE2ELiveWebWarRoomServerWithRealRustEngine(t *testing.T) {
	bin := resolveLiveRustBinary(t)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	proc, err := client.StartManagedEngine(ctx, bin)
	if err != nil {
		t.Fatalf("StartManagedEngine failed: %v", err)
	}
	defer func() { _ = proc.Close() }()

	orch, err := orchestrator.New(proc.Client())
	if err != nil {
		t.Fatalf("orchestrator.New failed: %v", err)
	}
	webSrv, err := webui.NewServer(orch)
	if err != nil {
		t.Fatalf("webui.NewServer failed: %v", err)
	}

	ts := httptest.NewServer(webSrv.Handler())
	defer ts.Close()

	// 1. Embedded War-Room UI + strict security headers.
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET / failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "OBSIDIAN-NEXUS") {
		t.Fatalf("unexpected GET / response: status=%d", resp.StatusCode)
	}
	if resp.Header.Get("X-Frame-Options") != "DENY" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers on /: %+v", resp.Header)
	}

	// 2. Proxied Rust health + topology.
	for _, endpoint := range []string{"/api/v1/health", "/api/v1/topology", "/api/v1/campaigns", "/api/v1/rules"} {
		r, err := http.Get(ts.URL + endpoint)
		if err != nil {
			t.Fatalf("GET %s failed: %v", endpoint, err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("GET %s returned %d", endpoint, r.StatusCode)
		}
	}

	// 3. Proxied Purple-Team War-Game through Go War-Room server.
	wgResp, err := http.Post(ts.URL+"/api/v1/purple/wargame", "application/json", strings.NewReader(`{"seed":2026}`))
	if err != nil {
		t.Fatalf("POST /api/v1/purple/wargame failed: %v", err)
	}
	var wgReport client.WargameReport
	if err := json.NewDecoder(wgResp.Body).Decode(&wgReport); err != nil {
		t.Fatalf("decode live wargame response failed: %v", err)
	}
	_ = wgResp.Body.Close()
	if wgResp.StatusCode != http.StatusOK || wgReport.PostHardening.CrownJewelsCompromised != 0 {
		t.Fatalf("live proxied wargame unexpected: status=%d post=%+v", wgResp.StatusCode, wgReport.PostHardening)
	}

	// 4. Proxied Cryptographic Vault Verification.
	vvResp, err := http.Get(ts.URL + "/api/v1/vault/verify")
	if err != nil {
		t.Fatalf("GET /api/v1/vault/verify failed: %v", err)
	}
	var vv client.VaultVerifyReport
	if err := json.NewDecoder(vvResp.Body).Decode(&vv); err != nil {
		t.Fatalf("decode vault verify failed: %v", err)
	}
	_ = vvResp.Body.Close()
	if vvResp.StatusCode != http.StatusOK || !vv.Valid || vv.TamperDetected {
		t.Fatalf("live proxied vault verify failed: status=%d vv=%+v", vvResp.StatusCode, vv)
	}

	// 5. Go Control Plane status + all report formats.
	csResp, err := http.Get(ts.URL + "/api/v1/control/status")
	if err != nil {
		t.Fatalf("GET /api/v1/control/status failed: %v", err)
	}
	var cs webui.ControlStatus
	if err := json.NewDecoder(csResp.Body).Decode(&cs); err != nil {
		t.Fatalf("decode control status failed: %v", err)
	}
	_ = csResp.Body.Close()
	if !cs.EngineHealthy || cs.LastWargame == nil {
		t.Fatalf("unexpected live control status: %+v", cs)
	}

	for _, fmtName := range []string{"html", "md", "json"} {
		repResp, err := http.Get(ts.URL + "/api/v1/control/report?format=" + fmtName)
		if err != nil {
			t.Fatalf("GET control report (%s) failed: %v", fmtName, err)
		}
		repBytes, _ := io.ReadAll(repResp.Body)
		_ = repResp.Body.Close()
		if repResp.StatusCode != http.StatusOK || len(repBytes) < 100 {
			t.Fatalf("GET control report (%s) unexpected: status=%d len=%d", fmtName, repResp.StatusCode, len(repBytes))
		}
	}
}

func TestE2ELiveCLIWargameSubprocess(t *testing.T) {
	bin := resolveLiveRustBinary(t)

	dir := t.TempDir()
	htmlPath := filepath.Join(dir, "live-report.html")
	mdPath := filepath.Join(dir, "live-report.md")

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	var stdout, stderr bytes.Buffer
	code := run(ctx, []string{
		"wargame",
		"--engine-bin", bin,
		"--seed", "2026",
		"--stress",
		"--report-html", htmlPath,
		"--report-md", mdPath,
	}, &stdout, &stderr)

	if code != 0 {
		t.Fatalf("live CLI wargame exited %d; stderr: %s", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"OBSIDIAN-NEXUS", client.Author, "VERIFIED", "events/sec"} {
		if !strings.Contains(out, want) {
			t.Errorf("live CLI wargame output missing %q", want)
		}
	}
	if data, err := os.ReadFile(htmlPath); err != nil || !strings.Contains(string(data), "ZERO CROWN-JEWEL RISK") {
		t.Fatalf("live HTML report check failed: err=%v", err)
	}
	if data, err := os.ReadFile(mdPath); err != nil || !strings.Contains(string(data), "## MITRE ATT&CK Coverage Matrix") {
		t.Fatalf("live Markdown report check failed: err=%v", err)
	}
}
