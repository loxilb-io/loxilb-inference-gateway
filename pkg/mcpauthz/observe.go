package mcpauthz

import (
	"time"

	"github.com/loxilb-io/loxilb/pkg/audit"
	"github.com/prometheus/client_golang/prometheus"
)

// Observer receives bounded telemetry updates; implementations must not block or reenter the engine.
type Observer interface {
	Decision(*audit.Record)
	Lookup(string, Code, bool, time.Duration)
	State(string, int, int, int)
	Refresh(string, bool, time.Time)
}

func (c Code) HTTPStatus() int {
	switch c {
	case Allowed:
		return 200
	case Missing, Expired, Invalid:
		return 401
	case Unmapped, MethodDenied, ToolDenied:
		return 403
	default:
		return 503
	}
}
func (e *Engine) state(g *generation) {
	if e.obs != nil && e.providers[g.cfg.Name] == g {
		e.obs.State(g.cfg.Name, g.running, g.pending, g.lru.Len())
	}
}
func (e *Engine) record(req Request, g *generation, d Decision, path string) {
	if e.obs == nil {
		return
	}
	p := e.profiles[req.ProfileID]
	data := &audit.DataDetail{Service: req.Listener, Rule: req.Rule, MCPMethod: req.Method, MCPTool: req.Tool, MCPPath: path, MCPProfile: p.Name, MCPCredential: p.UpstreamCredential, MCPError: string(d.Code), Decision: "deny"}
	if g != nil {
		data.MCPProvider = g.cfg.Name
		data.MCPGeneration = int64(g.id)
	}
	reason := audit.ReasonAuthz
	if d.Code == Allowed {
		data.Decision = "allow"
		reason = audit.ReasonOK
	} else if d.Code.HTTPStatus() == 401 {
		reason = audit.ReasonAuth
	}
	e.obs.Decision(&audit.Record{TS: e.now(), RequestID: req.RequestID, Stream: audit.StreamData, Class: audit.ClassSecurity, EventType: "sec.mcp.admission", Actor: audit.Actor{User: d.Subject, Tenant: d.Tenant}, Outcome: audit.Outcome{Status: d.Code.HTTPStatus(), OK: d.Code == Allowed, Reason: reason}, Data: data})
}

// Telemetry registers meters in the supplied registry. Emit enqueues a security audit record.
type Telemetry struct {
	emit                            func(*audit.Record)
	decisions, refresh              *prometheus.CounterVec
	lookup                          *prometheus.HistogramVec
	running, pending, snaps, expiry *prometheus.GaugeVec
}

func NewTelemetry(reg prometheus.Registerer, emit func(*audit.Record)) *Telemetry {
	gauge := func(name, label string) *prometheus.GaugeVec {
		return prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "loxilb_mcp_" + name, Help: name}, []string{label})
	}
	t := &Telemetry{emit: emit, decisions: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "loxilb_mcp_authz_decisions_total", Help: "Completed managed MCP decisions."}, []string{"mcp_profile", "result", "reason", "path"}), refresh: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "loxilb_mcp_upstream_credential_refresh_total", Help: "Backend credential refresh attempts."}, []string{"credential", "outcome"}), lookup: prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "loxilb_mcp_authz_lookup_seconds", Help: "Provider lookup duration."}, []string{"provider", "outcome"}), running: gauge("authz_lookups_in_flight", "provider"), pending: gauge("authz_pending", "provider"), snaps: gauge("authz_snapshots", "provider"), expiry: gauge("upstream_credential_expiry_seconds", "credential")}
	reg.MustRegister(t.decisions, t.refresh, t.lookup, t.running, t.pending, t.snaps, t.expiry)
	return t
}
func (t *Telemetry) Decision(r *audit.Record) {
	t.decisions.WithLabelValues(r.Data.MCPProfile, r.Data.Decision, r.Data.MCPError, r.Data.MCPPath).Inc()
	t.emit(r)
}
func (t *Telemetry) Lookup(p string, c Code, timeout bool, d time.Duration) {
	s := "error"
	switch {
	case timeout:
		s = "timeout"
	case c == Allowed:
		s = "granted"
	case c == Invalid || c == ToolDenied:
		s = "denied"
	}
	t.lookup.WithLabelValues(p, s).Observe(d.Seconds())
}
func (t *Telemetry) State(p string, r, q, n int) {
	t.running.WithLabelValues(p).Set(float64(r))
	t.pending.WithLabelValues(p).Set(float64(q))
	t.snaps.WithLabelValues(p).Set(float64(n))
}
func (t *Telemetry) Refresh(n string, ok bool, exp time.Time) {
	out := "error"
	if ok {
		out = "success"
	}
	t.refresh.WithLabelValues(n, out).Inc()
	v := float64(0)
	if !exp.IsZero() {
		v = float64(exp.Unix())
	}
	t.expiry.WithLabelValues(n).Set(v)
}
