package client

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	engineListenPrefix      = "OBSIDIAN_CORE_LISTEN="
	defaultStartupTimeout   = 15 * time.Second
	gracefulShutdownTimeout = 3 * time.Second
	maxRecentStderrLines    = 32
)

// DiscoverEngineBinary locates the compiled Rust obsidian-core binary using
// explicitPath, OBSIDIAN_CORE_BIN, well-known repository paths, or PATH.
func DiscoverEngineBinary(explicitPath string) (string, error) {
	var checked []string

	tryCandidate := func(path string) (string, bool) {
		trimmed := strings.TrimSpace(path)
		if trimmed == "" {
			return "", false
		}
		abs, err := filepath.Abs(trimmed)
		if err != nil {
			abs = trimmed
		}
		checked = append(checked, abs)
		info, err := os.Stat(abs)
		if err != nil || info.IsDir() {
			return "", false
		}
		if info.Mode()&0o111 == 0 {
			return "", false
		}
		return abs, true
	}

	if explicitPath != "" {
		if found, ok := tryCandidate(explicitPath); ok {
			return found, nil
		}
		return "", fmt.Errorf("specified obsidian-core binary not found or not executable: %q", explicitPath)
	}

	if envPath := os.Getenv("OBSIDIAN_CORE_BIN"); envPath != "" {
		if found, ok := tryCandidate(envPath); ok {
			return found, nil
		}
		return "", fmt.Errorf("OBSIDIAN_CORE_BIN=%q not found or not executable", envPath)
	}

	relCandidates := []string{
		filepath.Join(".", "rust", "target", "release", "obsidian-core"),
		filepath.Join("..", "rust", "target", "release", "obsidian-core"),
		filepath.Join("..", "..", "rust", "target", "release", "obsidian-core"),
		filepath.Join("..", "..", "..", "rust", "target", "release", "obsidian-core"),
		filepath.Join(".", "rust", "target", "debug", "obsidian-core"),
		filepath.Join("..", "rust", "target", "debug", "obsidian-core"),
		filepath.Join("..", "..", "rust", "target", "debug", "obsidian-core"),
		filepath.Join("..", "..", "..", "rust", "target", "debug", "obsidian-core"),
	}

	for _, rel := range relCandidates {
		if found, ok := tryCandidate(rel); ok {
			return found, nil
		}
	}

	if exePath, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exePath)
		exeRelCandidates := []string{
			filepath.Join(exeDir, "obsidian-core"),
			filepath.Join(exeDir, "..", "rust", "target", "release", "obsidian-core"),
			filepath.Join(exeDir, "..", "..", "rust", "target", "release", "obsidian-core"),
			filepath.Join(exeDir, "..", "rust", "target", "debug", "obsidian-core"),
			filepath.Join(exeDir, "..", "..", "rust", "target", "debug", "obsidian-core"),
		}
		for _, candidate := range exeRelCandidates {
			if found, ok := tryCandidate(candidate); ok {
				return found, nil
			}
		}
	}

	if pathBin, err := exec.LookPath("obsidian-core"); err == nil {
		return pathBin, nil
	}

	return "", fmt.Errorf("unable to locate obsidian-core binary (checked %d paths and PATH; set OBSIDIAN_CORE_BIN or --engine-bin)", len(checked))
}

// EngineProcess supervises a managed Rust obsidian-core child process.
type EngineProcess struct {
	binaryPath string
	listenAddr string
	baseURL    string
	cmd        *exec.Cmd
	client     *Client

	waitDone  chan error
	drainDone chan struct{}
	closeOnce sync.Once
	closeErr  error

	stderrMu    sync.Mutex
	stderrLines []string
}

// StartManagedEngine spawns obsidian-core serve --bind 127.0.0.1:0, waits for
// OBSIDIAN_CORE_LISTEN=<addr> on stderr, verifies GET /api/v1/health, and
// returns a live supervisor. Call Close() to terminate the engine cleanly.
func StartManagedEngine(ctx context.Context, binaryPath string) (*EngineProcess, error) {
	resolvedBin, err := DiscoverEngineBinary(binaryPath)
	if err != nil {
		return nil, err
	}

	startCtx := ctx
	var cancelStart context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		startCtx, cancelStart = context.WithTimeout(ctx, defaultStartupTimeout)
		defer cancelStart()
	}

	cmd := exec.Command(resolvedBin, "serve", "--bind", "127.0.0.1:0")
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("attach stderr pipe for obsidian-core: %w", err)
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("attach stdout pipe for obsidian-core: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start obsidian-core (%s): %w", resolvedBin, err)
	}

	proc := &EngineProcess{
		binaryPath: resolvedBin,
		cmd:        cmd,
		waitDone:   make(chan error, 1),
		drainDone:  make(chan struct{}),
	}

	addrCh := make(chan string, 1)
	var drainWG sync.WaitGroup
	drainWG.Add(2)

	// Continuously drain stdout so the child never blocks on a full pipe buffer.
	go func() {
		defer drainWG.Done()
		_, _ = io.Copy(io.Discard, stdoutPipe)
	}()

	// Scan stderr for OBSIDIAN_CORE_LISTEN=<addr>, then keep draining until EOF.
	go func() {
		defer drainWG.Done()
		scanner := bufio.NewScanner(stderrPipe)
		scanner.Buffer(make([]byte, 0, 16*1024), 256*1024)
		sentAddr := false
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			proc.recordStderrLine(line)
			if !sentAddr {
				if addr, ok := extractListenAddr(line); ok {
					addrCh <- addr
					sentAddr = true
				}
			}
		}
	}()

	// Single waiter goroutine guarantees cmd.Wait() is called exactly once.
	go func() {
		drainWG.Wait()
		close(proc.drainDone)
		proc.waitDone <- cmd.Wait()
	}()

	var listenAddr string
	select {
	case listenAddr = <-addrCh:
	case waitErr := <-proc.waitDone:
		// Put waitErr back so Close() doesn't deadlock if called later.
		proc.waitDone <- waitErr
		return nil, fmt.Errorf("obsidian-core exited before announcing listen address (%v); stderr: %s", waitErr, proc.recentStderr())
	case <-startCtx.Done():
		_ = proc.Close()
		return nil, fmt.Errorf("timed out waiting for obsidian-core listen address: %w; stderr: %s", startCtx.Err(), proc.recentStderr())
	}

	baseURL, err := formatLoopbackURL(listenAddr)
	if err != nil {
		_ = proc.Close()
		return nil, err
	}

	c, err := New(baseURL)
	if err != nil {
		_ = proc.Close()
		return nil, err
	}

	if err := waitForHealthy(startCtx, c, proc); err != nil {
		_ = proc.Close()
		return nil, err
	}

	proc.listenAddr = listenAddr
	proc.baseURL = baseURL
	proc.client = c
	return proc, nil
}

// Client returns the bound HTTP/SSE Client for the managed obsidian-core process.
func (p *EngineProcess) Client() *Client {
	return p.client
}

// BaseURL returns the HTTP base URL of the managed engine.
func (p *EngineProcess) BaseURL() string {
	return p.baseURL
}

// ListenAddr returns the host:port announced by obsidian-core.
func (p *EngineProcess) ListenAddr() string {
	return p.listenAddr
}

// BinaryPath returns the resolved path to the spawned obsidian-core binary.
func (p *EngineProcess) BinaryPath() string {
	return p.binaryPath
}

// PID returns the OS process ID of the managed engine, or 0 if not running.
func (p *EngineProcess) PID() int {
	if p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

// Close gracefully terminates the managed obsidian-core process and reaps it
// so no zombie processes or leaking goroutines remain. Safe to call repeatedly.
func (p *EngineProcess) Close() error {
	p.closeOnce.Do(func() {
		if p.cmd == nil || p.cmd.Process == nil {
			return
		}

		// Fast path: check if the child already exited.
		select {
		case err := <-p.waitDone:
			p.closeErr = normalizeShutdownErr(err)
			return
		default:
		}

		_ = p.cmd.Process.Signal(syscall.SIGTERM)

		timer := time.NewTimer(gracefulShutdownTimeout)
		defer timer.Stop()

		select {
		case err := <-p.waitDone:
			p.closeErr = normalizeShutdownErr(err)
		case <-timer.C:
			_ = p.cmd.Process.Kill()
			err := <-p.waitDone
			p.closeErr = normalizeShutdownErr(err)
		}
		<-p.drainDone
	})
	return p.closeErr
}

func (p *EngineProcess) recordStderrLine(line string) {
	if line == "" {
		return
	}
	p.stderrMu.Lock()
	defer p.stderrMu.Unlock()
	if len(p.stderrLines) >= maxRecentStderrLines {
		copy(p.stderrLines, p.stderrLines[1:])
		p.stderrLines[len(p.stderrLines)-1] = line
		return
	}
	p.stderrLines = append(p.stderrLines, line)
}

func (p *EngineProcess) recentStderr() string {
	p.stderrMu.Lock()
	defer p.stderrMu.Unlock()
	if len(p.stderrLines) == 0 {
		return "<empty>"
	}
	return strings.Join(p.stderrLines, " | ")
}

func extractListenAddr(line string) (string, bool) {
	idx := strings.Index(line, engineListenPrefix)
	if idx < 0 {
		return "", false
	}
	rest := strings.TrimSpace(line[idx+len(engineListenPrefix):])
	if fields := strings.Fields(rest); len(fields) > 0 {
		return fields[0], true
	}
	return "", false
}

func formatLoopbackURL(listenAddr string) (string, error) {
	addr := strings.TrimSpace(listenAddr)
	if strings.HasPrefix(addr, "http://") || strings.HasPrefix(addr, "https://") {
		return strings.TrimRight(addr, "/"), nil
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid OBSIDIAN_CORE_LISTEN address %q: %w", listenAddr, err)
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port), nil
}

func waitForHealthy(ctx context.Context, c *Client, proc *EngineProcess) error {
	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()

	var lastErr error
	for {
		healthCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		health, err := c.Health(healthCtx)
		cancel()
		if err == nil && health != nil && strings.EqualFold(health.Status, "ok") {
			return nil
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("unexpected health status: %+v", health)
		}

		select {
		case waitErr := <-proc.waitDone:
			proc.waitDone <- waitErr
			return fmt.Errorf("obsidian-core exited during health check (%v); stderr: %s", waitErr, proc.recentStderr())
		case <-ctx.Done():
			return fmt.Errorf("obsidian-core failed health check before deadline (%w; last error: %v)", ctx.Err(), lastErr)
		case <-ticker.C:
		}
	}
}

func normalizeShutdownErr(err error) error {
	if err == nil {
		return nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if status, ok := exitErr.Sys().(syscall.WaitStatus); ok {
			if status.Signaled() && (status.Signal() == syscall.SIGTERM || status.Signal() == syscall.SIGKILL) {
				return nil
			}
		}
	}
	return err
}
