package observe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type demoOrder struct {
	ID            string `json:"id"`
	PostalCode    string `json:"postalCode"`
	CustomerEmail string `json:"customerEmail"`
	secretField   string // unexported: must never be read
}

type validationResult struct {
	OK   bool   `json:"ok"`
	Code string `json:"code"`
}

func TestSafePathAndRedaction(t *testing.T) {
	o := demoOrder{ID: "ord_1", PostalCode: "", CustomerEmail: "alice@example.com", secretField: "nope"}
	ctx := EvalContext{
		Args:   []any{o, map[string]any{"note": "key sk_live_1234567890abcdef"}},
		Result: validationResult{OK: false, Code: "INVALID_POSTAL"},
	}

	if v, ok := ReadSafePath(ctx, "args.0.id"); !ok || v != "ord_1" {
		t.Fatalf("expected ord_1, got %v (%v)", v, ok)
	}
	if _, ok := ReadSafePath(ctx, "args.0.secretField"); ok {
		t.Fatalf("unexported struct field must not be readable")
	}
	if _, ok := ReadSafePath(ctx, "args.0.__proto__"); ok {
		t.Fatalf("forbidden segment must be rejected")
	}

	if !EvaluatePredicates(ctx, []Predicate{{Path: "result.ok", Eq: false}}) {
		t.Fatalf("expected predicate result.ok == false to match")
	}

	attrs := CaptureAttributes(ctx, map[string]CaptureField{
		"postalCode":    {Path: "args.0.postalCode", Type: "string", MaxLen: 32},
		"customerEmail": {Path: "args.0.customerEmail", Type: "string", MaxLen: 64},
		"note":          {Path: "args.1.note", Type: "string", MaxLen: 64},
		"errorCode":     {Path: "result.code", Type: "string", MaxLen: 32},
	}, true, nil)

	if attrs["customerEmail"] != "[REDACTED]" {
		t.Fatalf("expected email redacted, got %v", attrs["customerEmail"])
	}
	if !strings.Contains(attrs["note"].(string), "[REDACTED_KEY]") {
		t.Fatalf("expected key redacted, got %v", attrs["note"])
	}
	if attrs["errorCode"] != "INVALID_POSTAL" {
		t.Fatalf("expected INVALID_POSTAL, got %v", attrs["errorCode"])
	}
}

func TestEndToEndPollAndOTLPExport(t *testing.T) {
	var mu sync.Mutex
	var gotLogs, gotSpans int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/observations/poll":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"service":     "checkout-go",
				"environment": "production",
				"revision":    1,
				"observations": []map[string]any{
					{
						"id":       "checkout.go.postal",
						"status":   "active",
						"revision": 1,
						"spec": map[string]any{
							"id":          "checkout.go.postal",
							"runtime":     "go",
							"service":     "checkout-go",
							"environment": "production",
							"target":      map[string]any{"module": "pkg/checkout/validate.go", "symbol": "ValidateOrder"},
							"at":          "return",
							"when":        []map[string]any{{"path": "result.ok", "eq": false}},
							"capture": map[string]any{
								"postalCode":    map[string]any{"path": "args.0.postalCode", "type": "string", "maxLen": 32},
								"customerEmail": map[string]any{"path": "args.0.customerEmail", "type": "string", "maxLen": 64},
								"errorCode":     map[string]any{"path": "result.code", "type": "string", "maxLen": 32},
							},
							"emit": map[string]any{"event": "checkout.validation_failed", "span": true},
						},
					},
				},
			})
		case "/v1/logs":
			mu.Lock()
			gotLogs++
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case "/v1/traces":
			mu.Lock()
			gotSpans++
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	rt := New(Config{
		Service:       "checkout-go",
		Environment:   "production",
		ControlURL:    srv.URL,
		PollInterval:  time.Minute,
		FlushInterval: time.Minute,
	})
	defer rt.Shutdown()

	if rt.ActiveCount() != 1 {
		t.Fatalf("expected 1 active observation, got %d", rt.ActiveCount())
	}

	tc, ok := ParseTraceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	if !ok {
		t.Fatalf("expected valid traceparent")
	}
	ctx := WithTraceContext(context.Background(), tc)

	// Passing order -> predicate filters it out
	_, _ = Observe(rt, ctx, "pkg/checkout/validate.go", "ValidateOrder", []any{demoOrder{ID: "ord_1", PostalCode: "94107", CustomerEmail: "a@b.com"}}, func() (validationResult, error) {
		return validationResult{OK: true}, nil
	})
	// Failing order -> captured & emitted
	_, _ = Observe(rt, ctx, "pkg/checkout/validate.go", "ValidateOrder", []any{demoOrder{ID: "ord_2", PostalCode: "", CustomerEmail: "vip@b.com"}}, func() (validationResult, error) {
		return validationResult{OK: false, Code: "INVALID_POSTAL"}, nil
	})

	rt.Flush()
	mu.Lock()
	defer mu.Unlock()
	if gotLogs != 1 || gotSpans != 1 {
		t.Fatalf("expected 1 log batch and 1 span batch, got logs=%d spans=%d", gotLogs, gotSpans)
	}
}
