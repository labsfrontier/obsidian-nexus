// Package webui serves the embedded dark-ops War-Room UI, Go control-plane
// endpoints, and unbuffered HTTP/SSE reverse proxy to the Rust obsidian-core engine.
package webui

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httputil"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/limitless-mario/obsidian-nexus/go/internal/client"
	"github.com/limitless-mario/obsidian-nexus/go/internal/orchestrator"
	"github.com/limitless-mario/obsidian-nexus/go/internal/report"
)

//go:embed static/*
var embeddedStaticFS embed.FS

const (
	strictUICSP        = "default-src 'self'; style-src 'self'; script-src 'self'"
	standaloneHTMLCSP  = "default-src 'none'; style-src 'unsafe-inline'"
	maxWargameTeeBytes = 16 << 20
)

// ControlStatus mirrors GET /api/v1/control/status.
type ControlStatus struct {
	Status        string                 `json:"status"`
	Author        string                 `json:"author"`
	ControlPlane  string                 `json:"control_plane"`
	GoVersion     string                 `json:"go_version"`
	EngineURL     string                 `json:"engine_url"`
	EngineHealthy bool                   `json:"engine_healthy"`
	Engine        *client.HealthResponse `json:"engine,omitempty"`
	LastWargame   *client.WargameReport  `json:"last_wargame"`
}

// Server serves the embedded War-Room static assets, Go control-plane API, and
// reverse proxy to the live Rust obsidian-core backend.
type Server struct {
	engineURL    *url.URL
	orch         *orchestrator.Orchestrator
	proxy        *httputil.ReverseProxy
	apiClient    *http.Client
	streamClient *http.Client
	staticSubFS  fs.FS
	mux          *http.ServeMux

	reportGenMu sync.Mutex
}

// NewServer creates a War-Room HTTP server backed by the given Orchestrator.
func NewServer(orch *orchestrator.Orchestrator) (*Server, error) {
	if orch == nil || orch.Client() == nil {
		return nil, errors.New("orchestrator with valid obsidian-core client is required")
	}
	parsedURL, err := url.Parse(orch.Client().BaseURL())
	if err != nil {
		return nil, fmt.Errorf("parse engine base URL: %w", err)
	}
	subFS, err := fs.Sub(embeddedStaticFS, "static")
	if err != nil {
		return nil, fmt.Errorf("mount embedded static assets: %w", err)
	}

	proxy := httputil.NewSingleHostReverseProxy(parsedURL)
	proxy.FlushInterval = -1
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, proxyErr error) {
		if errors.Is(proxyErr, context.Canceled) {
			return
		}
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("obsidian-core proxy error: %v", proxyErr))
	}

	transport := &http.Transport{
		MaxIdleConns:        32,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     60 * time.Second,
	}

	s := &Server{
		engineURL: parsedURL,
		orch:      orch,
		proxy:     proxy,
		apiClient: &http.Client{
			Timeout:   60 * time.Second,
			Transport: transport,
		},
		streamClient: &http.Client{
			Timeout:   0,
			Transport: transport.Clone(),
		},
		staticSubFS: subFS,
		mux:         http.NewServeMux(),
	}

	s.registerRoutes()
	return s, nil
}

// Handler returns the root http.Handler wrapped with strict security headers.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		applyBaseSecurityHeaders(w)
		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /api/v1/control/status", s.handleControlStatus)
	s.mux.HandleFunc("GET /api/v1/control/report", s.handleControlReport)
	s.mux.HandleFunc("GET /api/v1/stream", s.handleStreamProxy)
	s.mux.HandleFunc("POST /api/v1/purple/wargame", s.handleWargameProxy)
	s.mux.Handle("/api/v1/", s.proxy)

	fileServer := http.FileServerFS(s.staticSubFS)
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path == "/" {
			s.serveStaticFile(w, r, "index.html", "text/html; charset=utf-8")
			return
		}
		// Prevent directory listings while serving known static assets cleanly.
		clean := strings.TrimPrefix(r.URL.Path, "/")
		if clean == "" || strings.HasSuffix(clean, "/") || strings.Contains(clean, "..") {
			http.NotFound(w, r)
			return
		}
		if info, err := fs.Stat(s.staticSubFS, clean); err != nil || info.IsDir() {
			http.NotFound(w, r)
			return
		}
		fileServer.ServeHTTP(w, r)
	})
}

func (s *Server) serveStaticFile(w http.ResponseWriter, r *http.Request, name, contentType string) {
	data, err := fs.ReadFile(s.staticSubFS, name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

func (s *Server) handleControlStatus(w http.ResponseWriter, r *http.Request) {
	healthCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	health, err := s.orch.Client().Health(healthCtx)
	healthy := err == nil && health != nil && strings.EqualFold(health.Status, "ok")

	var lastWG *client.WargameReport
	if snap := s.orch.LatestSnapshot(); snap != nil {
		lastWG = snap.Wargame
	}

	status := ControlStatus{
		Status:        "ok",
		Author:        client.Author,
		ControlPlane:  "obsidian-ctl",
		GoVersion:     runtime.Version(),
		EngineURL:     s.orch.Client().BaseURL(),
		EngineHealthy: healthy,
		Engine:        health,
		LastWargame:   lastWG,
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(status)
}

func (s *Server) handleControlReport(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "html"
	}
	switch format {
	case "html", "md", "markdown", "json":
	default:
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("unsupported report format %q (use html, md, or json)", format))
		return
	}

	refresh := r.URL.Query().Get("refresh") == "1" || strings.EqualFold(r.URL.Query().Get("refresh"), "true")
	snap, err := s.ensureSnapshot(r.Context(), refresh)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("generate wargame report: %v", err))
		return
	}

	disposition := "inline"
	if r.URL.Query().Get("download") == "1" {
		disposition = "attachment"
	}

	switch format {
	case "html":
		out, err := report.RenderHTML(snap)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("render HTML report: %v", err))
			return
		}
		w.Header().Set("Content-Security-Policy", standaloneHTMLCSP)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", disposition+`; filename="obsidian-nexus-report.html"`)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, out)
	case "md", "markdown":
		out, err := report.RenderMarkdown(snap)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("render Markdown report: %v", err))
			return
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", disposition+`; filename="obsidian-nexus-report.md"`)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, out)
	case "json":
		out, err := report.RenderJSON(snap)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("render JSON report: %v", err))
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", disposition+`; filename="obsidian-nexus-report.json"`)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(out)
	}
}

func (s *Server) ensureSnapshot(ctx context.Context, refresh bool) (*orchestrator.ExecutiveSnapshot, error) {
	if !refresh {
		if snap := s.orch.LatestSnapshot(); snap != nil {
			return snap, nil
		}
	}
	s.reportGenMu.Lock()
	defer s.reportGenMu.Unlock()

	if !refresh {
		if snap := s.orch.LatestSnapshot(); snap != nil {
			return snap, nil
		}
	}
	return s.orch.RunFullWargame(ctx, orchestrator.WargameConfig{Seed: 2026})
}

// handleWargameProxy forwards POST /api/v1/purple/wargame to obsidian-core and
// caches the resulting WargameReport so /api/v1/control/* reflects it immediately.
func (s *Server) handleWargameProxy(w http.ResponseWriter, r *http.Request) {
	reqBody, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("read request body: %v", err))
		return
	}

	upstreamURL := s.engineURL.ResolveReference(&url.URL{Path: "/api/v1/purple/wargame"}).String()
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, upstreamURL, bytes.NewReader(reqBody))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("build upstream request: %v", err))
		return
	}
	upReq.Header.Set("Content-Type", "application/json")
	upReq.Header.Set("Accept", "application/json")

	upResp, err := s.apiClient.Do(upReq)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("obsidian-core wargame request failed: %v", err))
		return
	}
	defer upResp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(upResp.Body, maxWargameTeeBytes))
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("read obsidian-core wargame response: %v", err))
		return
	}

	if upResp.StatusCode >= 200 && upResp.StatusCode < 300 {
		var wg client.WargameReport
		if err := json.Unmarshal(respBytes, &wg); err == nil {
			recordCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
			_, _ = s.orch.RecordExternalWargame(recordCtx, &wg)
			cancel()
		}
	}

	if ct := upResp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	} else {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	}
	w.WriteHeader(upResp.StatusCode)
	_, _ = w.Write(respBytes)
}

// handleStreamProxy proxies GET /api/v1/stream with explicit chunk-by-chunk
// http.Flusher flushing so Server-Sent Events reach the browser with zero buffering.
func (s *Server) handleStreamProxy(w http.ResponseWriter, r *http.Request) {
	upstreamURL := s.engineURL.ResolveReference(&url.URL{Path: "/api/v1/stream"}).String()
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, upstreamURL, nil)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, fmt.Sprintf("build SSE upstream request: %v", err))
		return
	}
	upReq.Header.Set("Accept", "text/event-stream")
	upReq.Header.Set("Cache-Control", "no-cache")

	upResp, err := s.streamClient.Do(upReq)
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		writeJSONError(w, http.StatusBadGateway, fmt.Sprintf("connect obsidian-core SSE stream: %v", err))
		return
	}
	defer upResp.Body.Close()

	if upResp.StatusCode < 200 || upResp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(upResp.Body, 4096))
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(upResp.StatusCode)
		_, _ = w.Write(body)
		return
	}

	flusher, canFlush := w.(http.Flusher)

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if canFlush {
		flusher.Flush()
	}

	stopClose := context.AfterFunc(r.Context(), func() {
		_ = upResp.Body.Close()
	})
	defer stopClose()

	buf := make([]byte, 4096)
	for {
		n, readErr := upResp.Body.Read(buf)
		if n > 0 {
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				return
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if readErr != nil {
			return
		}
	}
}

func applyBaseSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", strictUICSP)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}
