package mcpauthz

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/loxilb-io/loxilb/internal/tk"
	"github.com/loxilb-io/loxilb/pkg/audit"
	"github.com/prometheus/client_golang/prometheus"
)

func TestDecisionObservability(t *testing.T) {
	f := setup(t)
	reg := prometheus.NewRegistry()
	var records []*audit.Record
	f.obs = NewTelemetry(reg, func(r *audit.Record) { records = append(records, r) })
	f.r.RequestID = "request"
	f.r.Rule = "rule"
	f.r.Listener = "listener"
	f.r.Bearer = "private-test-value"
	expect(t, f.Authorize(f.r), NeedAsync)
	expect(t, recv(t, f.Submit(context.Background(), f.r)), Allowed)
	f.r.Listener, f.r.Rule, f.r.RequestID = "second-listener", "second-rule", "second-id"
	expect(t, f.Authorize(f.r), Allowed)
	f.r.Method = "resources/list"
	expect(t, f.Authorize(f.r), MethodDenied)
	if len(records) != 3 {
		t.Fatalf("records %d", len(records))
	}
	for i, r := range records {
		if err := r.Validate(); err != nil {
			t.Fatal(err)
		}
		id, rule, listener := "request", "rule", "listener"
		if i > 0 {
			id, rule, listener = "second-id", "second-rule", "second-listener"
		}
		if r.RequestID != id || r.Data.Rule != rule || r.Data.Service != listener || r.Data.MCPGeneration == 0 {
			t.Fatal("incomplete audit context")
		}
		if i < 2 && (r.Actor.User != "subject" || r.Actor.Tenant != "tenant" || !r.Outcome.OK) {
			t.Fatal("missing identity")
		}
	}
	f.obs.Refresh("credential", true, time.Now().Add(time.Hour))
	families, err := reg.Gather()
	if err != nil || len(families) != 7 {
		t.Fatalf("families %d: %v", len(families), err)
	}
	for _, fam := range families {
		for _, m := range fam.Metric {
			for _, l := range m.Label {
				if strings.Contains(l.GetValue(), "private-test-value") || l.GetValue() == f.r.Tool {
					t.Fatal("client input leaked into metric label")
				}
			}
		}
	}
}

func TestProviderLogsOnlyHostAndDigest(t *testing.T) {
	f := setup(t)
	var buffer bytes.Buffer
	logger, err := tk.NewLogger(&buffer, tk.LogWarning, false)
	if err != nil {
		t.Fatal(err)
	}
	previous := tk.SwapDefaultLogger(logger)
	defer tk.SwapDefaultLogger(previous)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "/redirect-destination")
		w.WriteHeader(http.StatusTemporaryRedirect)
		w.Write([]byte("sensitive-body"))
	}))
	defer srv.Close()
	f.cfg.TokenEndpoint = srv.URL + "/private-path?private-query=1"
	f.cfg.CAPath = testCA(t, srv)
	p, err := NewKeycloak(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.Permissions(context.Background(), "fixture", []string{"docs"})
	if err != Unavailable {
		t.Fatal(err)
	}
	for _, field := range []string{"host=127.0.0.1 ", "status_class=3 ", "duration=", "token_hash=f16d05ec"} {
		if !strings.Contains(buffer.String(), field) {
			t.Errorf("missing log field %q", field)
		}
	}
	for _, excluded := range []string{"fixture", "private-path", "private-query", "sensitive-body", "redirect-destination", "Authorization"} {
		if strings.Contains(buffer.String(), excluded) {
			t.Fatal("sensitive value in log")
		}
	}
}
