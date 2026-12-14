// Package orchestrator coordinates concurrent Purple-Team wargames,
// cross-language Go-to-Rust telemetry stress benchmarks, cryptographic vault
// verification, and deterministic executive rollup aggregation.
package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/limitless-mario/obsidian-nexus/go/internal/client"
)

const (
	defaultSeed            uint64 = 2026
	defaultStressWorkers          = 8
	defaultStressBatches          = 25
	defaultStressBatchSize        = 20
	maxStressWorkers              = 64
	maxStressBatches              = 1000
	maxStressBatchSize            = 500
)

// StressConfig tunes the concurrent Go->Rust telemetry burst benchmark.
type StressConfig struct {
	Workers          int
	BatchesPerWorker int
	BatchSize        int
	Seed             uint64
	AutonomousSOAR   bool
}

// Normalized returns a bounded, validated copy of StressConfig.
func (c StressConfig) Normalized() StressConfig {
	out := c
	if out.Workers <= 0 {
		out.Workers = defaultStressWorkers
	}
	if out.Workers > maxStressWorkers {
		out.Workers = maxStressWorkers
	}
	if out.BatchesPerWorker <= 0 {
		out.BatchesPerWorker = defaultStressBatches
	}
	if out.BatchesPerWorker > maxStressBatches {
		out.BatchesPerWorker = maxStressBatches
	}
	if out.BatchSize <= 0 {
		out.BatchSize = defaultStressBatchSize
	}
	if out.BatchSize > maxStressBatchSize {
		out.BatchSize = maxStressBatchSize
	}
	if out.Seed == 0 {
		out.Seed = defaultSeed
	}
	return out
}

// WargameConfig configures a closed-loop Purple-Team wargame run.
type WargameConfig struct {
	CampaignIDs  []string
	Seed         uint64
	RunStress    bool
	StressConfig StressConfig
}

// StressMetrics captures cross-language Go->Rust telemetry throughput and latency.
type StressMetrics struct {
	Workers          int     `json:"workers"`
	BatchesPerWorker int     `json:"batches_per_worker"`
	BatchSize        int     `json:"batch_size"`
	TotalBatches     int     `json:"total_batches"`
	TotalEvents      int     `json:"total_events"`
	TotalAlerts      int     `json:"total_alerts"`
	TotalSOARActions int     `json:"total_soar_actions"`
	DurationMs       float64 `json:"duration_ms"`
	EventsPerSec     float64 `json:"events_per_sec"`
	BatchesPerSec    float64 `json:"batches_per_sec"`
	P50LatencyMs     float64 `json:"p50_latency_ms"`
	P95LatencyMs     float64 `json:"p95_latency_ms"`
	P99LatencyMs     float64 `json:"p99_latency_ms"`
	MaxLatencyMs     float64 `json:"max_latency_ms"`
}

// MITRERollupRow pairs Baseline vs Post-Hardening posture for one ATT&CK technique.
type MITRERollupRow struct {
	Tactic         string   `json:"tactic"`
	Technique      string   `json:"technique"`
	Name           string   `json:"name,omitempty"`
	BaselineStatus string   `json:"baseline_status"`
	PostStatus     string   `json:"post_status"`
	BaselineHits   uint64   `json:"baseline_hits"`
	PostHits       uint64   `json:"post_hits"`
	RuleIDs        []string `json:"rule_ids"`
}

// ExecutiveRollup summarizes key executive delta metrics for reports and UIs.
type ExecutiveRollup struct {
	BaselineScore                  float64          `json:"baseline_score"`
	PostHardeningScore             float64          `json:"post_hardening_score"`
	ScoreDelta                     float64          `json:"score_delta"`
	BaselineDetectionPct           float64          `json:"baseline_detection_pct"`
	PostDetectionPct               float64          `json:"post_detection_pct"`
	DetectionDeltaPct              float64          `json:"detection_delta_pct"`
	BaselinePreventionPct          float64          `json:"baseline_prevention_pct"`
	PostPreventionPct              float64          `json:"post_prevention_pct"`
	PreventionDeltaPct             float64          `json:"prevention_delta_pct"`
	BaselineMTTDMs                 float64          `json:"baseline_mttd_ms"`
	PostMTTDMs                     float64          `json:"post_mttd_ms"`
	BaselineMTTRMs                 float64          `json:"baseline_mttr_ms"`
	PostMTTRMs                     float64          `json:"post_mttr_ms"`
	BaselineBlastRadius            int              `json:"baseline_blast_radius"`
	PostBlastRadius                int              `json:"post_blast_radius"`
	BlastRadiusReduction           int              `json:"blast_radius_reduction"`
	BaselineCrownJewelsCompromised int              `json:"baseline_crown_jewels_compromised"`
	PostCrownJewelsCompromised     int              `json:"post_crown_jewels_compromised"`
	ChokePointsCut                 []string         `json:"choke_points_cut"`
	AttackPathsBefore              int              `json:"attack_paths_before"`
	AttackPathsAfter               int              `json:"attack_paths_after"`
	ReachableCrownJewelsBefore     int              `json:"reachable_crown_jewels_before"`
	ReachableCrownJewelsAfter      int              `json:"reachable_crown_jewels_after"`
	SynthesizedRulesCount          int              `json:"synthesized_rules_count"`
	VaultVerified                  bool             `json:"vault_verified"`
	VaultEntries                   uint64           `json:"vault_entries"`
	VaultRootHex                   string           `json:"vault_root_hex"`
	MITREMatrix                    []MITRERollupRow `json:"mitre_matrix"`
}

// ExecutiveSnapshot bundles a complete Purple-Team wargame, cryptographic vault
// attestation, optional stress benchmark, and executive metric rollup.
type ExecutiveSnapshot struct {
	Author      string                    `json:"author"`
	GeneratedAt time.Time                 `json:"generated_at"`
	Wargame     *client.WargameReport     `json:"wargame"`
	Vault       *client.VaultVerifyReport `json:"vault"`
	Stress      *StressMetrics            `json:"stress,omitempty"`
	Rollup      ExecutiveRollup           `json:"rollup"`
}

// Orchestrator coordinates Purple-Team operations against a live obsidian-core client.
type Orchestrator struct {
	client *client.Client

	mu     sync.RWMutex
	latest *ExecutiveSnapshot
}

// New constructs an Orchestrator bound to a live obsidian-core IPC client.
func New(c *client.Client) (*Orchestrator, error) {
	if c == nil {
		return nil, errors.New("obsidian-core client must not be nil")
	}
	return &Orchestrator{client: c}, nil
}

// Client returns the underlying obsidian-core client.
func (o *Orchestrator) Client() *client.Client {
	return o.client
}

// LatestSnapshot returns the most recently completed ExecutiveSnapshot, or nil.
func (o *Orchestrator) LatestSnapshot() *ExecutiveSnapshot {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if o.latest == nil {
		return nil
	}
	cp := *o.latest
	return &cp
}

// RunFullWargame executes an optional concurrent telemetry stress benchmark,
// runs the 3-phase Purple-Team wargame on obsidian-core, independently verifies
// the BLAKE3/Ed25519 evidence vault, and caches the aggregated ExecutiveSnapshot.
func (o *Orchestrator) RunFullWargame(ctx context.Context, cfg WargameConfig) (*ExecutiveSnapshot, error) {
	seed := cfg.Seed
	if seed == 0 {
		seed = defaultSeed
	}

	var stress *StressMetrics
	if cfg.RunStress {
		stressCfg := cfg.StressConfig
		if stressCfg.Seed == 0 {
			stressCfg.Seed = seed
		}
		var err error
		stress, err = o.RunTelemetryStress(ctx, stressCfg)
		if err != nil {
			return nil, fmt.Errorf("telemetry stress benchmark: %w", err)
		}
	}

	campaignIDs := append([]string(nil), cfg.CampaignIDs...)
	if len(campaignIDs) == 0 {
		available, err := o.client.Campaigns(ctx)
		if err == nil && len(available) > 0 {
			campaignIDs = make([]string, 0, len(available))
			for _, camp := range available {
				if camp.ID != "" {
					campaignIDs = append(campaignIDs, camp.ID)
				}
			}
		}
	}

	wargame, err := o.client.RunWargame(ctx, client.WargameRequest{
		CampaignIDs: campaignIDs,
		Seed:        seed,
	})
	if err != nil {
		return nil, fmt.Errorf("execute purple-team wargame: %w", err)
	}

	vault, err := o.client.VerifyVault(ctx)
	if err != nil {
		if wargame.VaultVerify != nil {
			vaultCopy := *wargame.VaultVerify
			vault = &vaultCopy
		} else {
			return nil, fmt.Errorf("verify cryptographic evidence vault: %w", err)
		}
	}

	snap := BuildSnapshot(wargame, vault, stress, time.Now().UTC())
	o.storeLatest(snap)
	return snap, nil
}

// RecordExternalWargame updates the cached ExecutiveSnapshot after a wargame
// triggered directly through the War-Room proxy API.
func (o *Orchestrator) RecordExternalWargame(ctx context.Context, wargame *client.WargameReport) (*ExecutiveSnapshot, error) {
	if wargame == nil {
		return nil, errors.New("wargame report must not be nil")
	}
	var vault *client.VaultVerifyReport
	if v, err := o.client.VerifyVault(ctx); err == nil {
		vault = v
	} else if wargame.VaultVerify != nil {
		cp := *wargame.VaultVerify
		vault = &cp
	}

	var priorStress *StressMetrics
	if prev := o.LatestSnapshot(); prev != nil {
		priorStress = prev.Stress
	}

	snap := BuildSnapshot(wargame, vault, priorStress, time.Now().UTC())
	o.storeLatest(snap)
	return snap, nil
}

// RunTelemetryStress concurrently fans out synthetic telemetry batches from W
// bounded worker goroutines into Rust POST /api/v1/blue/ingest and computes
// deterministic throughput and tail-latency statistics.
func (o *Orchestrator) RunTelemetryStress(ctx context.Context, cfg StressConfig) (*StressMetrics, error) {
	norm := cfg.Normalized()

	type workerOutcome struct {
		events    int
		alerts    int
		soar      int
		latencies []float64
		err       error
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	outcomes := make([]workerOutcome, norm.Workers)
	startAll := time.Now()

	var wg sync.WaitGroup
	wg.Add(norm.Workers)

	for w := 0; w < norm.Workers; w++ {
		workerID := w
		go func() {
			defer wg.Done()
			rng := rand.New(rand.NewPCG(norm.Seed, uint64(workerID+1)*0x9e3779b97f4a7c15))
			latencies := make([]float64, 0, norm.BatchesPerWorker)

			var (
				totalEvents int
				totalAlerts int
				totalSOAR   int
			)

			for b := 0; b < norm.BatchesPerWorker; b++ {
				if err := runCtx.Err(); err != nil {
					outcomes[workerID] = workerOutcome{
						events:    totalEvents,
						alerts:    totalAlerts,
						soar:      totalSOAR,
						latencies: latencies,
						err:       err,
					}
					return
				}

				batch := generateSyntheticBatch(rng, workerID, b, norm.BatchSize)
				t0 := time.Now()
				resp, err := o.client.IngestBlue(runCtx, client.IngestRequest{
					Events:         batch,
					AutonomousSOAR: norm.AutonomousSOAR,
				})
				elapsedMs := float64(time.Since(t0).Microseconds()) / 1000.0

				if err != nil {
					cancel()
					outcomes[workerID] = workerOutcome{
						events:    totalEvents,
						alerts:    totalAlerts,
						soar:      totalSOAR,
						latencies: latencies,
						err:       fmt.Errorf("worker %d batch %d ingest failed: %w", workerID, b, err),
					}
					return
				}

				latencies = append(latencies, elapsedMs)
				ingested := resp.Ingested
				if ingested == 0 {
					ingested = len(batch)
				}
				totalEvents += ingested
				totalAlerts += resp.AlertsTriggered
				totalSOAR += resp.SOARActionsTaken
			}

			outcomes[workerID] = workerOutcome{
				events:    totalEvents,
				alerts:    totalAlerts,
				soar:      totalSOAR,
				latencies: latencies,
			}
		}()
	}

	wg.Wait()
	totalDur := time.Since(startAll)

	var (
		firstErr     error
		totalEvents  int
		totalAlerts  int
		totalSOAR    int
		allLatencies = make([]float64, 0, norm.Workers*norm.BatchesPerWorker)
	)

	for _, out := range outcomes {
		if out.err != nil && firstErr == nil {
			firstErr = out.err
		}
		totalEvents += out.events
		totalAlerts += out.alerts
		totalSOAR += out.soar
		allLatencies = append(allLatencies, out.latencies...)
	}
	if firstErr != nil {
		return nil, firstErr
	}

	slices.Sort(allLatencies)
	durSec := totalDur.Seconds()
	if durSec <= 0 {
		durSec = 1e-6
	}
	totalBatches := len(allLatencies)

	return &StressMetrics{
		Workers:          norm.Workers,
		BatchesPerWorker: norm.BatchesPerWorker,
		BatchSize:        norm.BatchSize,
		TotalBatches:     totalBatches,
		TotalEvents:      totalEvents,
		TotalAlerts:      totalAlerts,
		TotalSOARActions: totalSOAR,
		DurationMs:       round2(float64(totalDur.Microseconds()) / 1000.0),
		EventsPerSec:     round2(float64(totalEvents) / durSec),
		BatchesPerSec:    round2(float64(totalBatches) / durSec),
		P50LatencyMs:     round2(percentile(allLatencies, 0.50)),
		P95LatencyMs:     round2(percentile(allLatencies, 0.95)),
		P99LatencyMs:     round2(percentile(allLatencies, 0.99)),
		MaxLatencyMs:     round2(percentile(allLatencies, 1.00)),
	}, nil
}

// BuildSnapshot constructs a deterministic ExecutiveSnapshot and ExecutiveRollup.
func BuildSnapshot(
	wargame *client.WargameReport,
	vault *client.VaultVerifyReport,
	stress *StressMetrics,
	generatedAt time.Time,
) *ExecutiveSnapshot {
	rollup := computeRollup(wargame, vault)
	return &ExecutiveSnapshot{
		Author:      client.Author,
		GeneratedAt: generatedAt,
		Wargame:     wargame,
		Vault:       vault,
		Stress:      stress,
		Rollup:      rollup,
	}
}

func (o *Orchestrator) storeLatest(snap *ExecutiveSnapshot) {
	o.mu.Lock()
	o.latest = snap
	o.mu.Unlock()
}

func computeRollup(wg *client.WargameReport, vault *client.VaultVerifyReport) ExecutiveRollup {
	var r ExecutiveRollup
	if wg != nil {
		r.BaselineScore = wg.Baseline.DefenseScore
		r.PostHardeningScore = wg.PostHardening.DefenseScore
		r.ScoreDelta = wg.ScoreDelta
		if r.ScoreDelta == 0 && r.PostHardeningScore != r.BaselineScore {
			r.ScoreDelta = round2(r.PostHardeningScore - r.BaselineScore)
		}

		r.BaselineDetectionPct = wg.Baseline.DetectionRatePct
		r.PostDetectionPct = wg.PostHardening.DetectionRatePct
		r.DetectionDeltaPct = wg.DetectionDeltaPct
		if r.DetectionDeltaPct == 0 && r.PostDetectionPct != r.BaselineDetectionPct {
			r.DetectionDeltaPct = round2(r.PostDetectionPct - r.BaselineDetectionPct)
		}

		r.BaselinePreventionPct = wg.Baseline.PreventionRatePct
		r.PostPreventionPct = wg.PostHardening.PreventionRatePct
		r.PreventionDeltaPct = wg.PreventionDeltaPct
		if r.PreventionDeltaPct == 0 && r.PostPreventionPct != r.BaselinePreventionPct {
			r.PreventionDeltaPct = round2(r.PostPreventionPct - r.BaselinePreventionPct)
		}

		r.BaselineMTTDMs = wg.Baseline.MTTDMs
		r.PostMTTDMs = wg.PostHardening.MTTDMs
		r.BaselineMTTRMs = wg.Baseline.MTTRMs
		r.PostMTTRMs = wg.PostHardening.MTTRMs

		r.BaselineBlastRadius = wg.Baseline.BlastRadius
		r.PostBlastRadius = wg.PostHardening.BlastRadius
		r.BlastRadiusReduction = wg.BlastRadiusReduction
		if r.BlastRadiusReduction == 0 && r.BaselineBlastRadius > r.PostBlastRadius {
			r.BlastRadiusReduction = r.BaselineBlastRadius - r.PostBlastRadius
		}

		r.BaselineCrownJewelsCompromised = wg.Baseline.CrownJewelsCompromised
		r.PostCrownJewelsCompromised = wg.PostHardening.CrownJewelsCompromised

		r.ChokePointsCut = append([]string(nil), wg.Hardening.ChokePointEdges...)
		r.AttackPathsBefore = wg.Hardening.BeforeAttackPaths
		r.AttackPathsAfter = wg.Hardening.AfterAttackPaths
		r.ReachableCrownJewelsBefore = wg.Hardening.BeforeReachableCrownJewels
		r.ReachableCrownJewelsAfter = wg.Hardening.AfterReachableCrownJewels
		r.SynthesizedRulesCount = len(wg.SynthesizedRules)
		r.VaultEntries = wg.VaultEntries
		r.VaultRootHex = wg.VaultRootHex
		r.MITREMatrix = buildMITREMatrix(wg.Baseline.MITRECoverage, wg.PostHardening.MITRECoverage)
	}

	if vault != nil {
		r.VaultVerified = vault.Valid && !vault.TamperDetected
		if vault.EntryCount > 0 {
			r.VaultEntries = vault.EntryCount
		}
		if vault.RootHashHex != "" {
			r.VaultRootHex = vault.RootHashHex
		}
	} else if wg != nil && wg.VaultVerify != nil {
		r.VaultVerified = wg.VaultVerify.Valid && !wg.VaultVerify.TamperDetected
	}

	return r
}

func buildMITREMatrix(baseline, post []client.MITRECoverageEntry) []MITRERollupRow {
	rows := make(map[string]*MITRERollupRow)

	ensure := func(entry client.MITRECoverageEntry) *MITRERollupRow {
		key := entry.Technique
		if key == "" {
			key = entry.Tactic + ":" + entry.Name
		}
		row, ok := rows[key]
		if !ok {
			row = &MITRERollupRow{
				Tactic:         entry.Tactic,
				Technique:      entry.Technique,
				Name:           entry.Name,
				BaselineStatus: "N/A",
				PostStatus:     "N/A",
			}
			rows[key] = row
		}
		if row.Tactic == "" {
			row.Tactic = entry.Tactic
		}
		if row.Name == "" {
			row.Name = entry.Name
		}
		for _, rid := range entry.RuleIDs {
			if rid != "" && !slices.Contains(row.RuleIDs, rid) {
				row.RuleIDs = append(row.RuleIDs, rid)
			}
		}
		return row
	}

	for _, entry := range baseline {
		row := ensure(entry)
		row.BaselineStatus = normalizeStatus(entry.Status)
		row.BaselineHits += entry.Hits
	}
	for _, entry := range post {
		row := ensure(entry)
		row.PostStatus = normalizeStatus(entry.Status)
		row.PostHits += entry.Hits
	}

	out := make([]MITRERollupRow, 0, len(rows))
	for _, row := range rows {
		slices.Sort(row.RuleIDs)
		out = append(out, *row)
	}
	slices.SortFunc(out, func(a, b MITRERollupRow) int {
		if c := strings.Compare(a.Tactic, b.Tactic); c != 0 {
			return c
		}
		return strings.Compare(a.Technique, b.Technique)
	})
	return out
}

func normalizeStatus(s string) string {
	trimmed := strings.ToUpper(strings.TrimSpace(s))
	if trimmed == "" {
		return "UNKNOWN"
	}
	return trimmed
}

var (
	stressHosts = []string{"dmz-gw", "web-api", "ci-runner", "corp-ws", "idp-sso", "jump-bastion", "ot-plc"}
	stressDests = []string{"web-api", "idp-sso", "jump-bastion", "vault-db", "pki-root", "ot-plc"}
	stressKinds = []string{"Process", "Network", "Dns", "Tls", "Auth", "FileIntegrity"}
	stressUsers = []string{"svc-api", "ci-bot", "ops-admin", "analyst01", "sec-audit"}
)

func generateSyntheticBatch(rng *rand.Rand, workerID, batchIdx, batchSize int) []client.TelemetryEvent {
	events := make([]client.TelemetryEvent, batchSize)
	baseTS := uint64(1765640000000 + workerID*100000 + batchIdx*1000)

	for i := 0; i < batchSize; i++ {
		kind := stressKinds[(workerID+batchIdx+i)%len(stressKinds)]
		src := stressHosts[rng.IntN(len(stressHosts))]
		dst := stressDests[rng.IntN(len(stressDests))]
		user := stressUsers[rng.IntN(len(stressUsers))]

		ev := client.TelemetryEvent{
			ID:           fmt.Sprintf("stress-w%d-b%d-e%d", workerID, batchIdx, i),
			TimestampMs:  baseTS + uint64(i*5),
			SourceHost:   src,
			DestHost:     dst,
			Kind:         kind,
			User:         user,
			BytesOut:     uint64(256 + rng.IntN(4096)),
			IntervalMs:   uint64(150 + rng.IntN(850)),
			CampaignStep: uint32(i%5 + 1),
		}

		switch kind {
		case "Process":
			ev.ProcessName = "sh"
			ev.ParentProcess = "nginx"
			ev.CommandLine = fmt.Sprintf("healthcheck --worker %d --seq %d", workerID, i)
			ev.MITRETactic = "Execution"
			ev.MITRETechnique = "T1059"
		case "Dns":
			ev.DNSQuery = fmt.Sprintf("telemetry-%04x.internal.obsidian.local", rng.Uint32())
			ev.MITRETactic = "Exfiltration"
			ev.MITRETechnique = "T1048"
		case "Tls":
			ev.JA3Hash = "771,4865-4866-4867,0-23-65281,29-23-24,0"
			ev.MITRETactic = "Command and Control"
			ev.MITRETechnique = "T1071"
		case "Auth":
			ev.CommandLine = "oidc-token-refresh"
			ev.MITRETactic = "Credential Access"
			ev.MITRETechnique = "T1558"
		case "FileIntegrity":
			ev.CommandLine = "/etc/obsidian/policy.conf"
			ev.MITRETactic = "Defense Evasion"
			ev.MITRETechnique = "T1562"
		default:
			ev.CommandLine = "tcp-internal-rpc"
			ev.MITRETactic = "Lateral Movement"
			ev.MITRETechnique = "T1021"
		}

		events[i] = ev
	}
	return events
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if p <= 0 {
		return sorted[0]
	}
	if p >= 1 {
		return sorted[len(sorted)-1]
	}
	idx := int(math.Ceil(p*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
