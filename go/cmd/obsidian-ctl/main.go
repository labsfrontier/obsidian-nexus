// Command obsidian-ctl is the pure-Go Purple-Team orchestrator, Rust IPC
// controller, executive report generator, and embedded Web War-Room server for
// obsidian-nexus (Author: LIMITLESS (Barbu Mario-Mihael)).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/limitless-mario/obsidian-nexus/go/internal/client"
	"github.com/limitless-mario/obsidian-nexus/go/internal/orchestrator"
	"github.com/limitless-mario/obsidian-nexus/go/internal/report"
	"github.com/limitless-mario/obsidian-nexus/go/internal/webui"
)

const (
	appName    = "obsidian-ctl"
	appVersion = "0.1.0"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "wargame":
		if err := runWargameCmd(ctx, args[1:], stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	case "serve":
		if err := runServeCmd(ctx, args[1:], stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	case "verify":
		if err := runVerifyCmd(ctx, args[1:], stdout, stderr); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	case "version", "--version", "-v":
		fmt.Fprintf(stdout, "%s %s (%s) — Author: %s\n", appName, appVersion, runtime.Version(), client.Author)
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `%s %s — OBSIDIAN-NEXUS Purple-Team Orchestrator & War-Room Controller
Author: %s

Usage:
  %s <command> [flags]

Commands:
  wargame   Launch obsidian-core, run full Red/Blue/Purple closed-loop wargame + optional stress test, verify vault, and render reports
  serve     Launch obsidian-core and serve the interactive Dark-Ops Web War-Room Command Center
  verify    Verify BLAKE3 Merkle Tree & Ed25519 Signed Tree Head integrity on a live engine
  version   Print version and author attribution
  help      Show this help message

Run '%s <command> -h' for command-specific flags.
`, appName, appVersion, client.Author, appName, appName)
}

func connectOrStartEngine(ctx context.Context, engineURL, engineBin string) (*client.Client, func() error, error) {
	if strings.TrimSpace(engineURL) != "" {
		c, err := client.New(engineURL)
		if err != nil {
			return nil, nil, err
		}
		return c, func() error { return nil }, nil
	}

	proc, err := client.StartManagedEngine(ctx, engineBin)
	if err != nil {
		return nil, nil, err
	}
	return proc.Client(), proc.Close, nil
}

func runWargameCmd(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("wargame", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		engineBin       string
		engineURL       string
		seed            uint64
		runStress       bool
		stressWorkers   int
		stressBatches   int
		stressBatchSize int
		jsonOutput      bool
		reportHTMLPath  string
		reportMDPath    string
		reportJSONPath  string
	)

	fs.StringVar(&engineBin, "engine-bin", "", "Path to compiled Rust obsidian-core binary (auto-discovered if omitted)")
	fs.StringVar(&engineURL, "engine-url", "", "Connect to an already-running obsidian-core URL instead of spawning one")
	fs.Uint64Var(&seed, "seed", 2026, "Deterministic simulation seed")
	fs.BoolVar(&runStress, "stress", false, "Run concurrent Go->Rust telemetry burst stress benchmark")
	fs.IntVar(&stressWorkers, "stress-workers", 8, "Concurrent Go goroutines for telemetry stress benchmark")
	fs.IntVar(&stressBatches, "stress-batches", 25, "Batches per worker for telemetry stress benchmark")
	fs.IntVar(&stressBatchSize, "stress-batch-size", 20, "Events per batch for telemetry stress benchmark")
	fs.BoolVar(&jsonOutput, "json", false, "Print machine-readable JSON executive report to stdout")
	fs.StringVar(&reportHTMLPath, "report-html", "", "Write standalone dark-ops HTML executive report to file")
	fs.StringVar(&reportMDPath, "report-md", "", "Write Markdown executive report to file")
	fs.StringVar(&reportJSONPath, "report-json", "", "Write JSON executive report to file")

	if err := fs.Parse(args); err != nil {
		return err
	}

	engClient, cleanup, err := connectOrStartEngine(ctx, engineURL, engineBin)
	if err != nil {
		return err
	}
	defer func() {
		_ = cleanup()
	}()

	orch, err := orchestrator.New(engClient)
	if err != nil {
		return err
	}

	snap, err := orch.RunFullWargame(ctx, orchestrator.WargameConfig{
		Seed:      seed,
		RunStress: runStress,
		StressConfig: orchestrator.StressConfig{
			Workers:          stressWorkers,
			BatchesPerWorker: stressBatches,
			BatchSize:        stressBatchSize,
			Seed:             seed,
		},
	})
	if err != nil {
		return err
	}

	if reportHTMLPath != "" {
		htmlStr, err := report.RenderHTML(snap)
		if err != nil {
			return fmt.Errorf("render HTML report: %w", err)
		}
		if err := writeFileSafe(reportHTMLPath, []byte(htmlStr)); err != nil {
			return fmt.Errorf("write HTML report %q: %w", reportHTMLPath, err)
		}
	}

	if reportMDPath != "" {
		mdStr, err := report.RenderMarkdown(snap)
		if err != nil {
			return fmt.Errorf("render Markdown report: %w", err)
		}
		if err := writeFileSafe(reportMDPath, []byte(mdStr)); err != nil {
			return fmt.Errorf("write Markdown report %q: %w", reportMDPath, err)
		}
	}

	if reportJSONPath != "" {
		jsonBytes, err := report.RenderJSON(snap)
		if err != nil {
			return fmt.Errorf("render JSON report: %w", err)
		}
		if err := writeFileSafe(reportJSONPath, jsonBytes); err != nil {
			return fmt.Errorf("write JSON report %q: %w", reportJSONPath, err)
		}
	}

	if jsonOutput {
		jsonBytes, err := report.RenderJSON(snap)
		if err != nil {
			return err
		}
		if _, err := stdout.Write(jsonBytes); err != nil {
			return err
		}
	} else {
		ascii, err := report.RenderASCII(snap)
		if err != nil {
			return err
		}
		if _, err := io.WriteString(stdout, ascii); err != nil {
			return err
		}
	}

	if !snap.Rollup.VaultVerified {
		return errors.New("cryptographic evidence vault verification failed")
	}
	return nil
}

func runServeCmd(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		bindAddr  string
		engineBin string
		engineURL string
	)
	fs.StringVar(&bindAddr, "bind", "127.0.0.1:8443", "Listen address for the Web War-Room HTTP server")
	fs.StringVar(&engineBin, "engine-bin", "", "Path to compiled Rust obsidian-core binary (auto-discovered if omitted)")
	fs.StringVar(&engineURL, "engine-url", "", "Connect to an already-running obsidian-core URL instead of spawning one")

	if err := fs.Parse(args); err != nil {
		return err
	}

	engClient, cleanup, err := connectOrStartEngine(ctx, engineURL, engineBin)
	if err != nil {
		return err
	}
	defer func() {
		_ = cleanup()
	}()

	orch, err := orchestrator.New(engClient)
	if err != nil {
		return err
	}
	webSrv, err := webui.NewServer(orch)
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", bindAddr, err)
	}

	httpSrv := &http.Server{
		Handler:           webSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	actualAddr := ln.Addr().String()
	fmt.Fprintf(stderr, "OBSIDIAN_WEB_LISTEN=%s\n", actualAddr)
	fmt.Fprintf(stdout, "OBSIDIAN-NEXUS War-Room Command Center listening on http://%s (engine: %s) — Author: %s\n",
		actualAddr, engClient.BaseURL(), client.Author)

	serveErrCh := make(chan error, 1)
	go func() {
		err := httpSrv.Serve(ln)
		if errors.Is(err, http.ErrServerClosed) {
			serveErrCh <- nil
			return
		}
		serveErrCh <- err
	}()

	select {
	case err := <-serveErrCh:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		return <-serveErrCh
	}
}

func runVerifyCmd(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		engineURL  string
		engineBin  string
		jsonOutput bool
	)
	fs.StringVar(&engineURL, "engine-url", "", "URL of a running obsidian-core engine (spawns managed engine if omitted)")
	fs.StringVar(&engineBin, "engine-bin", "", "Path to compiled Rust obsidian-core binary")
	fs.BoolVar(&jsonOutput, "json", false, "Emit JSON verification report")

	if err := fs.Parse(args); err != nil {
		return err
	}

	engClient, cleanup, err := connectOrStartEngine(ctx, engineURL, engineBin)
	if err != nil {
		return err
	}
	defer func() {
		_ = cleanup()
	}()

	verifyReport, err := engClient.VerifyVault(ctx)
	if err != nil {
		return fmt.Errorf("verify vault: %w", err)
	}

	if jsonOutput {
		encoded, err := json.MarshalIndent(verifyReport, "", "  ")
		if err != nil {
			return fmt.Errorf("marshal verify report: %w", err)
		}
		_, _ = stdout.Write(append(encoded, '\n'))
	} else {
		verdict := "FAILED"
		if verifyReport.Valid && !verifyReport.TamperDetected {
			verdict = "VERIFIED"
		}
		fmt.Fprintf(stdout, "OBSIDIAN-NEXUS Cryptographic Evidence Vault: %s\n", verdict)
		fmt.Fprintf(stdout, "  Author:            %s\n", client.Author)
		fmt.Fprintf(stdout, "  Merkle Entries:    %d\n", verifyReport.EntryCount)
		fmt.Fprintf(stdout, "  BLAKE3 Root Hash:  %s\n", verifyReport.RootHashHex)
		fmt.Fprintf(stdout, "  Ed25519 Signature: %s\n", verifyReport.STHSignatureHex)
		fmt.Fprintf(stdout, "  Inclusion Proofs:  %d  | Consistency Verified: %t | Tamper: %t\n",
			verifyReport.InclusionProofsChecked, verifyReport.ConsistencyProofChecked, verifyReport.TamperDetected)
		fmt.Fprintf(stdout, "  Detail:            %s\n", verifyReport.Detail)
	}

	if !verifyReport.Valid || verifyReport.TamperDetected {
		return fmt.Errorf("vault integrity check failed: %s", verifyReport.Detail)
	}
	return nil
}

func writeFileSafe(path string, data []byte) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o644)
}
