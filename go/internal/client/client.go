package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultHTTPTimeout    = 30 * time.Second
	maxJSONResponseBytes  = 16 << 20 // 16 MiB defensive upper bound
	maxErrorBodyBytes     = 4096
	maxSSELineBytes       = 1 << 20 // 1 MiB per SSE line
	sseChannelBufferCount = 64
)

// APIError represents a non-2xx HTTP response returned by obsidian-core.
type APIError struct {
	Method     string
	Path       string
	StatusCode int
	Body       string
}

// Error implements the error interface.
func (e *APIError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("obsidian-core %s %s failed with HTTP %d", e.Method, e.Path, e.StatusCode)
	}
	return fmt.Sprintf("obsidian-core %s %s failed with HTTP %d: %s", e.Method, e.Path, e.StatusCode, e.Body)
}

// Option configures a Client instance.
type Option func(*Client)

// WithHTTPClient supplies a custom HTTP client for standard RPC requests.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// WithTimeout configures the request timeout on the default HTTP client.
func WithTimeout(timeout time.Duration) Option {
	return func(c *Client) {
		if timeout > 0 {
			c.httpClient.Timeout = timeout
		}
	}
}

// Client is a concurrency-safe HTTP/JSON and SSE IPC client for obsidian-core.
type Client struct {
	baseURL      string
	httpClient   *http.Client
	streamClient *http.Client
}

// New constructs a Client targeting baseURL (e.g., "http://127.0.0.1:9090").
func New(baseURL string, opts ...Option) (*Client, error) {
	trimmed := strings.TrimSpace(baseURL)
	if trimmed == "" {
		return nil, errors.New("obsidian-core base URL must not be empty")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("parse obsidian-core base URL: %w", err)
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("obsidian-core base URL %q must use http or https with host", trimmed)
	}

	transport := &http.Transport{
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     60 * time.Second,
	}
	streamTransport := transport.Clone()

	c := &Client{
		baseURL: strings.TrimRight(parsed.String(), "/"),
		httpClient: &http.Client{
			Timeout:   defaultHTTPTimeout,
			Transport: transport,
		},
		streamClient: &http.Client{
			Timeout:   0, // SSE connections stay open until context cancellation.
			Transport: streamTransport,
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c, nil
}

// BaseURL returns the normalized base URL of the target obsidian-core server.
func (c *Client) BaseURL() string {
	return c.baseURL
}

// Health calls GET /api/v1/health.
func (c *Client) Health(ctx context.Context) (*HealthResponse, error) {
	var out HealthResponse
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/health", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Topology calls GET /api/v1/topology.
func (c *Client) Topology(ctx context.Context) (*Topology, error) {
	var out Topology
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/topology", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Campaigns calls GET /api/v1/campaigns.
func (c *Client) Campaigns(ctx context.Context) ([]CampaignSummary, error) {
	raw, err := c.doRaw(ctx, http.MethodGet, "/api/v1/campaigns", nil)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var list []CampaignSummary
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, fmt.Errorf("decode campaigns array: %w", err)
		}
		return list, nil
	}
	var env CampaignsResponse
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return nil, fmt.Errorf("decode campaigns response: %w", err)
	}
	return env.Campaigns, nil
}

// Rules calls GET /api/v1/rules.
func (c *Client) Rules(ctx context.Context) (*RulesResponse, error) {
	raw, err := c.doRaw(ctx, http.MethodGet, "/api/v1/rules", nil)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var list []DetectionRule
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, fmt.Errorf("decode rules array: %w", err)
		}
		active := 0
		for _, r := range list {
			if r.Enabled {
				active++
			}
		}
		return &RulesResponse{
			Rules:       list,
			ActiveCount: active,
			TotalCount:  len(list),
		}, nil
	}
	var env RulesResponse
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return nil, fmt.Errorf("decode rules response: %w", err)
	}
	return &env, nil
}

// ToggleRule calls POST /api/v1/rules/{id}/toggle. Passing enabled == nil flips
// the rule's current state; passing a non-nil pointer sets it explicitly.
func (c *Client) ToggleRule(ctx context.Context, ruleID string, enabled *bool) (*DetectionRule, error) {
	id := strings.TrimSpace(ruleID)
	if id == "" {
		return nil, errors.New("rule ID must not be empty")
	}
	path := "/api/v1/rules/" + url.PathEscape(id) + "/toggle"
	var body any
	if enabled != nil {
		body = ToggleRuleRequest{Enabled: enabled}
	} else {
		body = struct{}{}
	}
	raw, err := c.doRaw(ctx, http.MethodPost, path, body)
	if err != nil {
		return nil, err
	}
	var env ToggleRuleResponse
	if err := json.Unmarshal(raw, &env); err == nil && env.Rule.ID != "" {
		return &env.Rule, nil
	}
	var direct DetectionRule
	if err := json.Unmarshal(raw, &direct); err != nil {
		return nil, fmt.Errorf("decode toggle rule response: %w", err)
	}
	return &direct, nil
}

// EmulateRed calls POST /api/v1/red/emulate.
func (c *Client) EmulateRed(ctx context.Context, req EmulateRequest) (*CampaignRunReport, error) {
	if strings.TrimSpace(req.CampaignID) == "" {
		return nil, errors.New("campaign_id must not be empty")
	}
	var out CampaignRunReport
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/red/emulate", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// IngestBlue calls POST /api/v1/blue/ingest with a batch of telemetry events.
func (c *Client) IngestBlue(ctx context.Context, req IngestRequest) (*IngestResponse, error) {
	if req.Events == nil {
		req.Events = []TelemetryEvent{}
	}
	var out IngestResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/blue/ingest", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// HardenGraph calls POST /api/v1/graph/harden.
func (c *Client) HardenGraph(ctx context.Context, req HardenRequest) (*HardeningReport, error) {
	var out HardeningReport
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/graph/harden", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RunWargame calls POST /api/v1/purple/wargame.
func (c *Client) RunWargame(ctx context.Context, req WargameRequest) (*WargameReport, error) {
	var out WargameReport
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/purple/wargame", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Reset calls POST /api/v1/reset.
func (c *Client) Reset(ctx context.Context) (*ResetResponse, error) {
	var out ResetResponse
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/reset", struct{}{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifyVault calls GET /api/v1/vault/verify.
func (c *Client) VerifyVault(ctx context.Context) (*VaultVerifyReport, error) {
	var out VaultVerifyReport
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/vault/verify", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// StreamEvents opens GET /api/v1/stream and emits framed SSE events until ctx
// is canceled or the stream closes. Both returned channels are closed cleanly on exit.
func (c *Client) StreamEvents(ctx context.Context) (<-chan StreamEvent, <-chan error) {
	events := make(chan StreamEvent, sseChannelBufferCount)
	errCh := make(chan error, 1)

	go func() {
		defer close(events)
		defer close(errCh)

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/v1/stream", nil)
		if err != nil {
			errCh <- fmt.Errorf("build SSE request: %w", err)
			return
		}
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set("Cache-Control", "no-cache")

		resp, err := c.streamClient.Do(req)
		if err != nil {
			if ctx.Err() == nil {
				errCh <- fmt.Errorf("connect SSE stream: %w", err)
			}
			return
		}
		defer resp.Body.Close()

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			snippet, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
			errCh <- &APIError{
				Method:     http.MethodGet,
				Path:       "/api/v1/stream",
				StatusCode: resp.StatusCode,
				Body:       strings.TrimSpace(string(snippet)),
			}
			return
		}

		// Close resp.Body immediately when ctx cancels so scanner.Scan unblocks
		// even if the server stays silent between events.
		stopClose := context.AfterFunc(ctx, func() {
			_ = resp.Body.Close()
		})
		defer stopClose()

		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 0, 64*1024), maxSSELineBytes)

		var (
			eventName string
			eventID   string
			dataLines []string
		)

		flush := func() bool {
			if len(dataLines) == 0 {
				eventName = ""
				eventID = ""
				return true
			}
			payload := strings.Join(dataLines, "\n")
			name := eventName
			if name == "" {
				name = "message"
			}
			ev := StreamEvent{
				Event: name,
				ID:    eventID,
				Data:  json.RawMessage(payload),
			}
			eventName = ""
			eventID = ""
			dataLines = dataLines[:0]

			select {
			case events <- ev:
				return true
			case <-ctx.Done():
				return false
			}
		}

		for scanner.Scan() {
			line := strings.TrimRight(scanner.Text(), "\r")
			if line == "" {
				if !flush() {
					return
				}
				continue
			}
			if strings.HasPrefix(line, ":") {
				continue // SSE comment / keepalive
			}
			field, value, hasColon := strings.Cut(line, ":")
			if hasColon && strings.HasPrefix(value, " ") {
				value = value[1:]
			}
			switch field {
			case "event":
				eventName = value
			case "id":
				eventID = value
			case "data":
				dataLines = append(dataLines, value)
			}
		}

		if ctx.Err() != nil {
			return
		}
		if err := scanner.Err(); err != nil {
			errCh <- fmt.Errorf("read SSE stream: %w", err)
			return
		}
		flush()
	}()

	return events, errCh
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody, out any) error {
	raw, err := c.doRaw(ctx, method, path, reqBody)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode %s %s response JSON: %w", method, path, err)
	}
	return nil
}

func (c *Client) doRaw(ctx context.Context, method, path string, reqBody any) ([]byte, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		payload, err := json.Marshal(reqBody)
		if err != nil {
			return nil, fmt.Errorf("encode %s %s request JSON: %w", method, path, err)
		}
		bodyReader = bytes.NewReader(payload)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("build %s %s request: %w", method, path, err)
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s request failed: %w", method, path, err)
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, maxJSONResponseBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("read %s %s response: %w", method, path, err)
	}
	if len(raw) > maxJSONResponseBytes {
		return nil, fmt.Errorf("%s %s response exceeded %d bytes", method, path, maxJSONResponseBytes)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet := string(raw)
		if len(snippet) > maxErrorBodyBytes {
			snippet = snippet[:maxErrorBodyBytes]
		}
		return nil, &APIError{
			Method:     method,
			Path:       path,
			StatusCode: resp.StatusCode,
			Body:       strings.TrimSpace(snippet),
		}
	}
	return raw, nil
}
