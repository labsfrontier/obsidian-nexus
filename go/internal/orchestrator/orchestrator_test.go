package orchestrator

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/limitless-mario/obsidian-nexus/go/internal/client"
)

func TestOrchestratorNewValidation(t *testing.T) {
	if _, err := New(nil); err == nil {
		t.Fatal("expected New(nil) to fail")
	}
}

func TestOrchestratorRunFullWargameAndStress(t *testing.T) {
	var ingestedCount atomic.Int64
	var wargameCalled atomic.Int32
	var verifyCalled atomic.Int32

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/campaigns", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(client.CampaignsResponse{
			Campaigns: []client.CampaignSummary{
				{ID: "apt-cloud-pivot", Name: "APT Cloud Pivot"},
				{ID: "insider-vault-exfil", Name: "Insider Vault Exfil"},
			},
		})
	})

	mux.HandleFunc("POST /api/v1/blue/ingest", func(w http.ResponseWriter, r *http.Request) {
		var req client.IngestRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		total := ingestedCount.Add(int64(len(req.Events)))
		_ = json.NewEncoder(w).Encode(client.IngestResponse{
			Ingested:         len(req.Events),
			AlertsTriggered:  1,
			SOARActionsTaken: 0,
			VaultEntries:     uint64(total),
		})
	})

	mux.HandleFunc("POST /api/v1/purple/wargame", func(w http.ResponseWriter, r *http.Request) {
		wargameCalled.Add(1)
		var req client.WargameRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(client.WargameReport{
			Seed:         req.Seed,
			CampaignsRun: req.CampaignIDs,
			Baseline: client.PhaseMetrics{
				DefenseScore:           51.5,
				DetectionRatePct:       66.7,
				PreventionRatePct:      20.0,
				MTTDMs:                 35.0,
				MTTRMs:                 120.0,
				BlastRadius:            7,
				CrownJewelsCompromised: 2,
				TotalEvents:            20,
				TotalAlerts:            12,
				TotalSOARActions:       3,
				MITRECoverage: []client.MITRECoverageEntry{
					{Tactic: "Exfiltration", Technique: "T1048", Status: "MISSED", Hits: 0},
					{Tactic: "Initial Access", Technique: "T1190", Status: "DETECTED", RuleIDs: []string{"R-001"}, Hits: 2},
				},
			},
			Hardening: client.HardeningReport{
				Applied:                    true,
				MaxCuts:                    4,
				ChokePointEdges:            []string{"e-idp-vault", "e-jump-pki"},
				BeforeAttackPaths:          6,
				AfterAttackPaths:           0,
				BeforeReachableCrownJewels: 2,
				AfterReachableCrownJewels:  0,
				BeforeBlastRadius:          7,
				AfterBlastRadius:           1,
			},
			SynthesizedRules: []client.DetectionRule{
				{ID: "AUTO-T1048", Name: "Auto DNS Entropy", Technique: "T1048", Severity: "CRITICAL", Enabled: true, AutoSynthesized: true},
			},
			PostHardening: client.PhaseMetrics{
				DefenseScore:           98.5,
				DetectionRatePct:       100.0,
				PreventionRatePct:      100.0,
				MTTDMs:                 12.0,
				MTTRMs:                 22.0,
				BlastRadius:            1,
				CrownJewelsCompromised: 0,
				TotalEvents:            20,
				TotalAlerts:            20,
				TotalSOARActions:       8,
				MITRECoverage: []client.MITRECoverageEntry{
					{Tactic: "Exfiltration", Technique: "T1048", Status: "PREVENTED", RuleIDs: []string{"AUTO-T1048"}, Hits: 2},
					{Tactic: "Initial Access", Technique: "T1190", Status: "PREVENTED", RuleIDs: []string{"R-001"}, Hits: 2},
				},
			},
			ScoreDelta:           47.0,
			DetectionDeltaPct:    33.3,
			PreventionDeltaPct:   80.0,
			BlastRadiusReduction: 6,
			VaultRootHex:         "1122334455667788",
			VaultEntries:         120,
		})
	})

	mux.HandleFunc("GET /api/v1/vault/verify", func(w http.ResponseWriter, r *http.Request) {
		verifyCalled.Add(1)
		_ = json.NewEncoder(w).Encode(client.VaultVerifyReport{
			Valid:                   true,
			EntryCount:              120,
			RootHashHex:             "1122334455667788",
			PublicKeyHex:            "aabbccddeeff",
			STHSignatureHex:         "998877665544",
			InclusionProofsChecked:  12,
			ConsistencyProofChecked: true,
			SignatureValid:          true,
			HashAlgorithm:           "BLAKE3-RFC6962",
			SignatureAlgorithm:      "Ed25519",
			TamperDetected:          false,
			Detail:                  "verified",
		})
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	c, err := client.New(srv.URL)
	if err != nil {
		t.Fatalf("client.New failed: %v", err)
	}
	orch, err := New(c)
	if err != nil {
		t.Fatalf("orchestrator.New failed: %v", err)
	}

	snap, err := orch.RunFullWargame(context.Background(), WargameConfig{
		Seed:      2026,
		RunStress: true,
		StressConfig: StressConfig{
			Workers:          6,
			BatchesPerWorker: 10,
			BatchSize:        15,
			Seed:             2026,
		},
	})
	if err != nil {
		t.Fatalf("RunFullWargame failed: %v", err)
	}

	if snap.Author != client.Author {
		t.Fatalf("unexpected author: %q", snap.Author)
	}
	if wargameCalled.Load() != 1 || verifyCalled.Load() != 1 {
		t.Fatalf("expected 1 wargame and 1 verify call, got %d and %d", wargameCalled.Load(), verifyCalled.Load())
	}
	if ingestedCount.Load() != 6*10*15 {
		t.Fatalf("expected %d stressed events, got %d", 6*10*15, ingestedCount.Load())
	}
	if snap.Stress == nil || snap.Stress.TotalEvents != 900 || snap.Stress.EventsPerSec <= 0 {
		t.Fatalf("unexpected stress metrics: %+v", snap.Stress)
	}
	if !snap.Rollup.VaultVerified || snap.Rollup.PostCrownJewelsCompromised != 0 || snap.Rollup.ScoreDelta != 47.0 {
		t.Fatalf("unexpected rollup: %+v", snap.Rollup)
	}
	if len(snap.Rollup.MITREMatrix) != 2 {
		t.Fatalf("expected 2 sorted MITRE matrix rows, got %d", len(snap.Rollup.MITREMatrix))
	}
	if snap.Rollup.MITREMatrix[0].Technique != "T1048" || snap.Rollup.MITREMatrix[0].BaselineStatus != "MISSED" || snap.Rollup.MITREMatrix[0].PostStatus != "PREVENTED" {
		t.Fatalf("unexpected MITRE matrix ordering/merge: %+v", snap.Rollup.MITREMatrix)
	}

	latest := orch.LatestSnapshot()
	if latest == nil || latest.Rollup.VaultRootHex != "1122334455667788" {
		t.Fatalf("LatestSnapshot mismatch: %+v", latest)
	}
}

func TestOrchestratorStressCancellationAndErrorPropagation(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) >= 3 {
			http.Error(w, "simulated overload", http.StatusTooManyRequests)
			return
		}
		_ = json.NewEncoder(w).Encode(client.IngestResponse{Ingested: 5})
	}))
	defer srv.Close()

	c, err := client.New(srv.URL)
	if err != nil {
		t.Fatalf("client.New failed: %v", err)
	}
	orch, err := New(c)
	if err != nil {
		t.Fatalf("orchestrator.New failed: %v", err)
	}

	_, err = orch.RunTelemetryStress(context.Background(), StressConfig{
		Workers:          4,
		BatchesPerWorker: 10,
		BatchSize:        5,
	})
	if err == nil {
		t.Fatal("expected stress benchmark to return error on HTTP 429")
	}
}

func TestStressConfigNormalizationAndConcurrentSnapshotAccess(t *testing.T) {
	zero := (StressConfig{}).Normalized()
	if zero.Workers != defaultStressWorkers || zero.BatchesPerWorker != defaultStressBatches || zero.BatchSize != defaultStressBatchSize || zero.Seed != defaultSeed {
		t.Fatalf("unexpected default StressConfig: %+v", zero)
	}
	oversized := (StressConfig{Workers: 999, BatchesPerWorker: 99999, BatchSize: 99999, Seed: 7}).Normalized()
	if oversized.Workers != maxStressWorkers || oversized.BatchesPerWorker != maxStressBatches || oversized.BatchSize != maxStressBatchSize {
		t.Fatalf("expected StressConfig clamping, got %+v", oversized)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(client.VaultVerifyReport{Valid: true, EntryCount: 10, RootHashHex: "abcd"})
	}))
	defer srv.Close()

	c, err := client.New(srv.URL)
	if err != nil {
		t.Fatalf("client.New failed: %v", err)
	}
	orch, err := New(c)
	if err != nil {
		t.Fatalf("orchestrator.New failed: %v", err)
	}

	// Concurrent reads and writes to LatestSnapshot must be 100% race-free.
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 20; i++ {
			_, _ = orch.RecordExternalWargame(context.Background(), &client.WargameReport{
				Seed:         uint64(i + 1),
				VaultRootHex: "abcd",
				VaultEntries: 10,
			})
		}
	}()
	for i := 0; i < 40; i++ {
		_ = orch.LatestSnapshot()
	}
	<-done

	if snap := orch.LatestSnapshot(); snap == nil || !snap.Rollup.VaultVerified {
		t.Fatalf("expected verified latest snapshot after concurrent updates, got %+v", snap)
	}
}
