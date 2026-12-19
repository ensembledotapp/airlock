package observe

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ObservationSpec mirrors Airlock's declarative probe contract.
type ObservationSpec struct {
	ID              string                  `json:"id"`
	Runtime         string                  `json:"runtime"`
	Service         string                  `json:"service"`
	Environment     string                  `json:"environment"`
	Target          ObservationTarget       `json:"target"`
	At              string                  `json:"at"`
	When            []Predicate             `json:"when"`
	Capture         map[string]CaptureField `json:"capture"`
	Emit            EmitSpec                `json:"emit"`
	RedactPII       *bool                   `json:"redactPii"`
	MaxEventsPerSec int                     `json:"maxEventsPerSec"`
}

type ObservationTarget struct {
	Module string `json:"module"`
	Symbol string `json:"symbol"`
}

type Predicate struct {
	Path       string   `json:"path"`
	Exists     *bool    `json:"exists,omitempty"`
	Eq         any      `json:"eq,omitempty"`
	Neq        any      `json:"neq,omitempty"`
	Gt         *float64 `json:"gt,omitempty"`
	Gte        *float64 `json:"gte,omitempty"`
	Lt         *float64 `json:"lt,omitempty"`
	Lte        *float64 `json:"lte,omitempty"`
	Contains   *string  `json:"contains,omitempty"`
	StartsWith *string  `json:"startsWith,omitempty"`
}

type CaptureField struct {
	Path   string `json:"path"`
	Type   string `json:"type"`
	MaxLen int    `json:"maxLen"`
}

type MetricSpec struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	ValuePath string `json:"valuePath,omitempty"`
}

type EmitSpec struct {
	Event  string      `json:"event,omitempty"`
	Span   bool        `json:"span,omitempty"`
	Metric *MetricSpec `json:"metric,omitempty"`
}

type ActiveObservationRecord struct {
	ID        string          `json:"id"`
	Status    string          `json:"status"`
	Revision  int             `json:"revision"`
	ExpiresAt *string         `json:"expiresAt"`
	Spec      ObservationSpec `json:"spec"`
}

type pollResponse struct {
	Service      string                    `json:"service"`
	Environment  string                    `json:"environment"`
	Revision     int                       `json:"revision"`
	Observations []ActiveObservationRecord `json:"observations"`
}

// Config configures the Airlock Go Live Observations runtime.
type Config struct {
	Service             string
	Environment         string
	ControlURL          string
	OTLPEndpoint        string
	APIKey              string
	PollInterval        time.Duration
	FlushInterval       time.Duration
	MaxProbeCPUMsPerSec float64
	RedactAttributes    []string
	HTTPClient          *http.Client
}

// TraceContext carries W3C traceparent IDs inside context.Context.
type TraceContext struct {
	TraceID      string
	ParentSpanID string
}

type traceCtxKey struct{}

var traceparentRe = regexp.MustCompile(`(?i)^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$`)

// ParseTraceparent parses a W3C traceparent header.
func ParseTraceparent(header string) (TraceContext, bool) {
	m := traceparentRe.FindStringSubmatch(strings.TrimSpace(header))
	if m == nil {
		return TraceContext{}, false
	}
	tid := strings.ToLower(m[2])
	sid := strings.ToLower(m[3])
	if strings.Trim(tid, "0") == "" || strings.Trim(sid, "0") == "" {
		return TraceContext{}, false
	}
	return TraceContext{TraceID: tid, ParentSpanID: sid}, true
}

// WithTraceContext attaches a TraceContext to a Go context.
func WithTraceContext(ctx context.Context, tc TraceContext) context.Context {
	return context.WithValue(ctx, traceCtxKey{}, tc)
}

// TraceContextFrom retrieves an attached TraceContext if present.
func TraceContextFrom(ctx context.Context) (TraceContext, bool) {
	if ctx == nil {
		return TraceContext{}, false
	}
	tc, ok := ctx.Value(traceCtxKey{}).(TraceContext)
	return tc, ok
}

type guardState struct {
	windowStart time.Time
	events      int
	cpuMs       float64
	trippedTill time.Time
}

// Runtime polls Airlock for active Live Observations and emits OTLP spans/logs/metrics.
type Runtime struct {
	cfg     Config
	client  *http.Client
	otlpURL string

	mu       sync.RWMutex
	byTarget map[string][]ActiveObservationRecord
	guards   map[string]*guardState
	revision int

	expMu   sync.Mutex
	spans   []map[string]any
	logs    []map[string]any
	metrics []map[string]any

	stopCh   chan struct{}
	stopOnce sync.Once
}

// New creates and initializes a Go Live Observations runtime.
func New(cfg Config) *Runtime {
	if cfg.Service == "" {
		cfg.Service = "go-app"
	}
	if cfg.Environment == "" {
		cfg.Environment = "development"
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 2 * time.Second
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = 2 * time.Second
	}
	if cfg.MaxProbeCPUMsPerSec <= 0 {
		cfg.MaxProbeCPUMsPerSec = 25
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	otlp := strings.TrimRight(cfg.OTLPEndpoint, "/")
	if otlp == "" {
		otlp = strings.TrimRight(cfg.ControlURL, "/")
	}
	r := &Runtime{
		cfg:      cfg,
		client:   client,
		otlpURL:  otlp,
		byTarget: map[string][]ActiveObservationRecord{},
		guards:   map[string]*guardState{},
		revision: -1,
		stopCh:   make(chan struct{}),
	}
	if cfg.ControlURL != "" {
		r.PollOnce()
		go r.pollLoop()
	}
	if otlp != "" {
		go r.flushLoop()
	}
	return r
}

func normalizeMod(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.TrimPrefix(p, "./")
	p = strings.TrimSuffix(p, ".go")
	return p
}

// SetObservations replaces the active probe table in memory.
func (r *Runtime) SetObservations(records []ActiveObservationRecord) {
	next := map[string][]ActiveObservationRecord{}
	for _, rec := range records {
		if rec.Status != "active" {
			continue
		}
		key := normalizeMod(rec.Spec.Target.Module) + "#" + rec.Spec.Target.Symbol
		next[key] = append(next[key], rec)
	}
	r.mu.Lock()
	r.byTarget = next
	r.mu.Unlock()
}

// ActiveCount returns the total number of active observations loaded.
func (r *Runtime) ActiveCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	total := 0
	for _, v := range r.byTarget {
		total += len(v)
	}
	return total
}

// PollOnce performs a single synchronous poll against Airlock's control plane.
func (r *Runtime) PollOnce() {
	if r.cfg.ControlURL == "" {
		return
	}
	u := fmt.Sprintf("%s/api/observations/poll?service=%s&environment=%s",
		strings.TrimRight(r.cfg.ControlURL, "/"),
		url.QueryEscape(r.cfg.Service),
		url.QueryEscape(r.cfg.Environment),
	)
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return
	}
	if r.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+r.cfg.APIKey)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return
	}
	var pr pollResponse
	if err := json.NewDecoder(resp.Body).Decode(&pr); err != nil {
		return
	}
	r.mu.RLock()
	curRev := r.revision
	r.mu.RUnlock()
	if pr.Revision != curRev || r.ActiveCount() != len(pr.Observations) {
		r.mu.Lock()
		r.revision = pr.Revision
		r.mu.Unlock()
		r.SetObservations(pr.Observations)
	}
}

func (r *Runtime) pollLoop() {
	tk := time.NewTicker(r.cfg.PollInterval)
	defer tk.Stop()
	for {
		select {
		case <-r.stopCh:
			return
		case <-tk.C:
			r.PollOnce()
		}
	}
}

func (r *Runtime) flushLoop() {
	tk := time.NewTicker(r.cfg.FlushInterval)
	defer tk.Stop()
	for {
		select {
		case <-r.stopCh:
			return
		case <-tk.C:
			r.Flush()
		}
	}
}

// FinishFunc completes an active probe handle on function exit.
type FinishFunc func(result any, err error)

// Enter starts an O(1)-fast-path Live Observation check for a function call.
// If no probe targets (module, symbol), returns a zero-cost no-op FinishFunc.
func (r *Runtime) Enter(ctx context.Context, modulePath, symbol string, args ...any) FinishFunc {
	r.mu.RLock()
	if len(r.byTarget) == 0 {
		r.mu.RUnlock()
		return noopFinish
	}
	key := normalizeMod(modulePath) + "#" + symbol
	recs := r.byTarget[key]
	r.mu.RUnlock()
	if len(recs) == 0 {
		return noopFinish
	}

	now := time.Now()
	active := make([]ActiveObservationRecord, 0, len(recs))
	for _, rec := range recs {
		if rec.ExpiresAt != nil && *rec.ExpiresAt != "" {
			if t, err := time.Parse(time.RFC3339Nano, *rec.ExpiresAt); err == nil && !t.After(now) {
				continue
			}
		}
		active = append(active, rec)
	}
	if len(active) == 0 {
		return noopFinish
	}

	startNano := strconv.FormatInt(now.UnixNano(), 10)
	traceID := newHex(16)
	parentSpanID := ""
	if tc, ok := TraceContextFrom(ctx); ok {
		traceID = tc.TraceID
		parentSpanID = tc.ParentSpanID
	}
	spanID := newHex(8)

	for _, rec := range active {
		if rec.Spec.At == "enter" {
			r.evalAndEmit(rec.Spec, EvalContext{Args: args}, traceID, spanID, parentSpanID, startNano, startNano, 0, false)
		}
	}

	return func(result any, err error) {
		end := time.Now()
		endNano := strconv.FormatInt(end.UnixNano(), 10)
		durMs := float64(end.Sub(now).Microseconds()) / 1000.0
		isErr := err != nil
		for _, rec := range active {
			at := rec.Spec.At
			if (!isErr && (at == "return" || at == "span")) || (isErr && (at == "unwind" || at == "span")) {
				r.evalAndEmit(rec.Spec, EvalContext{Args: args, Result: result, Err: err}, traceID, spanID, parentSpanID, startNano, endNano, durMs, isErr)
			}
		}
	}
}

func noopFinish(_ any, _ error) {}

// Observe wraps any Go function `(T, error)` cleanly with zero allocations when idle.
func Observe[T any](r *Runtime, ctx context.Context, modulePath, symbol string, args []any, fn func() (T, error)) (T, error) {
	finish := r.Enter(ctx, modulePath, symbol, args...)
	res, err := fn()
	finish(res, err)
	return res, err
}

func (r *Runtime) checkGuard(spec ObservationSpec) *guardState {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	st, ok := r.guards[spec.ID]
	if !ok {
		st = &guardState{windowStart: now}
		r.guards[spec.ID] = st
	}
	if st.trippedTill.After(now) {
		return nil
	}
	if now.Sub(st.windowStart) >= time.Second {
		st.windowStart = now
		st.events = 0
		st.cpuMs = 0
	}
	maxEv := spec.MaxEventsPerSec
	if maxEv <= 0 {
		maxEv = 50
	}
	if st.events >= maxEv {
		return nil
	}
	st.events++
	return st
}

func (r *Runtime) evalAndEmit(spec ObservationSpec, ctx EvalContext, traceID, spanID, parentSpanID, startNano, endNano string, durMs float64, isErr bool) {
	guard := r.checkGuard(spec)
	if guard == nil {
		return
	}
	t0 := time.Now()
	defer func() {
		elapsed := float64(time.Since(t0).Microseconds()) / 1000.0
		r.mu.Lock()
		guard.cpuMs += elapsed
		if guard.cpuMs > r.cfg.MaxProbeCPUMsPerSec {
			guard.trippedTill = time.Now().Add(30 * time.Second)
		}
		r.mu.Unlock()
	}()

	if len(spec.When) > 0 && !EvaluatePredicates(ctx, spec.When) {
		return
	}
	redact := true
	if spec.RedactPII != nil {
		redact = *spec.RedactPII
	}
	attrs := CaptureAttributes(ctx, spec.Capture, redact, r.cfg.RedactAttributes)
	attrs["airlock.observation.id"] = spec.ID
	attrs["code.filepath"] = spec.Target.Module
	attrs["code.function"] = spec.Target.Symbol
	attrs["airlock.observation.at"] = spec.At
	if isErr && ctx.Err != nil {
		msg := ctx.Err.Error()
		if len(msg) > 512 {
			msg = msg[:512]
		}
		attrs["exception.message"] = msg
	}
	otlpAttrs := encodeOtlpAttrs(attrs)

	r.expMu.Lock()
	defer r.expMu.Unlock()
	if spec.Emit.Span {
		name := spec.Emit.Event
		if name == "" {
			name = spec.Target.Symbol
		}
		statusCode := 1
		if isErr {
			statusCode = 2
		}
		sp := map[string]any{
			"traceId":           traceID,
			"spanId":            spanID,
			"name":              name,
			"kind":              1,
			"startTimeUnixNano": startNano,
			"endTimeUnixNano":   endNano,
			"status":            map[string]any{"code": statusCode},
			"attributes":        otlpAttrs,
		}
		if parentSpanID != "" {
			sp["parentSpanId"] = parentSpanID
		}
		r.spans = append(r.spans, sp)
	}
	if spec.Emit.Event != "" {
		sev := "INFO"
		body := spec.Emit.Event
		if isErr && ctx.Err != nil {
			sev = "ERROR"
			body = body + ": " + ctx.Err.Error()
		}
		r.logs = append(r.logs, map[string]any{
			"timeUnixNano": endNano,
			"severityText": sev,
			"body":         map[string]any{"stringValue": body},
			"traceId":      traceID,
			"spanId":       spanID,
			"attributes":   otlpAttrs,
		})
	}
	if spec.Emit.Metric != nil {
		val := 1.0
		if spec.Emit.Metric.Kind == "histogram" {
			val = durMs
			if spec.Emit.Metric.ValuePath != "" {
				if raw, ok := ReadSafePath(ctx, spec.Emit.Metric.ValuePath); ok {
					if f, ok2 := toFloat64(raw); ok2 {
						val = f
					}
				}
			}
		}
		switch spec.Emit.Metric.Kind {
		case "histogram":
			r.metrics = append(r.metrics, map[string]any{
				"name": spec.Emit.Metric.Name,
				"histogram": map[string]any{
					"dataPoints": []map[string]any{{"timeUnixNano": endNano, "count": "1", "sum": val, "attributes": otlpAttrs}},
				},
			})
		case "gauge":
			r.metrics = append(r.metrics, map[string]any{
				"name":  spec.Emit.Metric.Name,
				"gauge": map[string]any{"dataPoints": []map[string]any{{"timeUnixNano": endNano, "asDouble": val, "attributes": otlpAttrs}}},
			})
		default:
			r.metrics = append(r.metrics, map[string]any{
				"name": spec.Emit.Metric.Name,
				"sum":  map[string]any{"isMonotonic": true, "dataPoints": []map[string]any{{"timeUnixNano": endNano, "asDouble": val, "attributes": otlpAttrs}}},
			})
		}
	}
}

func (r *Runtime) resource() map[string]any {
	return map[string]any{
		"attributes": encodeOtlpAttrs(map[string]any{
			"service.name":                r.cfg.Service,
			"deployment.environment.name": r.cfg.Environment,
			"telemetry.sdk.name":          "airlock-observe-go",
			"telemetry.sdk.language":      "go",
		}),
	}
}

func (r *Runtime) postOTLP(path string, body any) {
	if r.otlpURL == "" {
		return
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, r.otlpURL+path, bytes.NewReader(raw))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if r.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+r.cfg.APIKey)
	}
	resp, err := r.client.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}

// Flush immediately pushes queued spans, logs, and metrics over OTLP/HTTP JSON.
func (r *Runtime) Flush() {
	r.expMu.Lock()
	spans, logs, metrics := r.spans, r.logs, r.metrics
	r.spans, r.logs, r.metrics = nil, nil, nil
	r.expMu.Unlock()

	res := r.resource()
	if len(spans) > 0 {
		r.postOTLP("/v1/traces", map[string]any{"resourceSpans": []map[string]any{{"resource": res, "scopeSpans": []map[string]any{{"spans": spans}}}}})
	}
	if len(logs) > 0 {
		r.postOTLP("/v1/logs", map[string]any{"resourceLogs": []map[string]any{{"resource": res, "scopeLogs": []map[string]any{{"logRecords": logs}}}}})
	}
	if len(metrics) > 0 {
		r.postOTLP("/v1/metrics", map[string]any{"resourceMetrics": []map[string]any{{"resource": res, "scopeMetrics": []map[string]any{{"metrics": metrics}}}}})
	}
}

// Shutdown stops background polling/flushing and flushes remaining telemetry.
func (r *Runtime) Shutdown() {
	r.stopOnce.Do(func() { close(r.stopCh) })
	r.Flush()
}

func encodeOtlpAttrs(attrs map[string]any) []map[string]any {
	out := make([]map[string]any, 0, len(attrs))
	for k, v := range attrs {
		switch val := v.(type) {
		case bool:
			out = append(out, map[string]any{"key": k, "value": map[string]any{"boolValue": val}})
		case int:
			out = append(out, map[string]any{"key": k, "value": map[string]any{"intValue": strconv.Itoa(val)}})
		case int64:
			out = append(out, map[string]any{"key": k, "value": map[string]any{"intValue": strconv.FormatInt(val, 10)}})
		case float64:
			out = append(out, map[string]any{"key": k, "value": map[string]any{"doubleValue": val}})
		default:
			out = append(out, map[string]any{"key": k, "value": map[string]any{"stringValue": fmt.Sprint(val)}})
		}
	}
	return out
}

func newHex(numBytes int) string {
	b := make([]byte, numBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
