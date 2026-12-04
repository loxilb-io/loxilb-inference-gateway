package mcpauthz

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	cmn "github.com/loxilb-io/loxilb/common"
	"github.com/loxilb-io/loxilb/pkg/jwtauth"
)

type verifyFunc func([]byte, string, string) (*jwtauth.Claims, error)

func (v verifyFunc) VerifyMCP(b []byte, p, a string) (*jwtauth.Claims, error) { return v(b, p, a) }

type permFunc func(context.Context, string, []string) (Grant, error)

func (f permFunc) Permissions(c context.Context, b string, r []string) (Grant, error) {
	return f(c, b, r)
}
func grant() Grant { return bind([]string{"docs"}, []permission{{"docs", "id", []string{"read"}}}) }

type fixture struct {
	*Engine
	cfg     cmn.MCPAuthzProviderConfig
	p       cmn.MCPProfileConfig
	r       Request
	elapsed atomic.Int64
	calls   atomic.Int32
	exp     time.Duration
}

func setup(t *testing.T) *fixture {
	f := &fixture{exp: time.Hour, cfg: cmn.DefaultMCPAuthzProvider(), p: cmn.MCPProfileConfig{Name: "route", Resource: "docs", AuthzProvider: "kc", ToolScopes: map[string]string{"find": "read"}}, r: Request{ProfileID: 1, Bearer: "fixture", Method: "tools/call", Tool: "find"}}
	base := time.Unix(100, 0)
	f.Engine = New(verifyFunc(func(b []byte, _, _ string) (*jwtauth.Claims, error) {
		if string(b) == "invalid" {
			return nil, &jwtauth.VerdictError{Code: jwtauth.CodeInvalidToken}
		}
		return &jwtauth.Claims{Subject: "subject", Tenant: "tenant", ExpiresAt: base.Add(f.exp)}, nil
	}), func() time.Time { return base.Add(time.Duration(f.elapsed.Load())) }, nil)
	f.cfg.Name = "kc"
	f.cfg.JWTAuthProfile = "jwt"
	f.cfg.Audience = "gateway"
	f.cfg.ResourceServer = "server"
	f.cfg.TokenEndpoint = "https://fixture.invalid"
	f.cfg.MaxConcurrentLookups = 1
	f.SetProfile(1, f.p)
	f.install(t, nil)
	t.Cleanup(f.Close)
	return f
}
func (f *fixture) install(t *testing.T, fn permFunc) {
	t.Helper()
	err := f.SetProvider(f.cfg, permFunc(func(ctx context.Context, b string, r []string) (Grant, error) {
		f.calls.Add(1)
		if fn != nil {
			return fn(ctx, b, r)
		}
		return grant(), nil
	}))
	if err != nil {
		t.Fatal(err)
	}
}
func expect(t *testing.T, d Decision, code Code) {
	t.Helper()
	if d.Code != code {
		t.Fatalf("got %q want %q", d.Code, code)
	}
}
func recv(t *testing.T, ch <-chan Decision) Decision {
	t.Helper()
	select {
	case d := <-ch:
		return d
	case <-time.After(3 * time.Second):
		t.Fatal("no completion")
		return Decision{}
	}
}
func TestMethodMatrixAndCache(t *testing.T) {
	f := setup(t)
	expect(t, f.Authorize(f.r), NeedAsync)
	d := recv(t, f.Submit(context.Background(), f.r))
	expect(t, d, Allowed)
	if d.Subject != "subject" || d.Tenant != "tenant" {
		t.Fatal("missing identity")
	}
	for _, method := range []string{"initialize", "notifications/initialized", "ping", "tools/list", "tools/call"} {
		r := f.r
		r.Method = method
		expect(t, f.Authorize(r), Allowed)
	}
	r := f.r
	r.Tool = "missing"
	expect(t, f.Authorize(r), ToolDenied)
	r.Method = "notifications/cancelled"
	expect(t, f.Authorize(r), MethodDenied)
	r.ProfileID = 0
	expect(t, f.Authorize(r), Unmapped)
	r = f.r
	r.Bearer = ""
	expect(t, f.Authorize(r), Missing)
	r.Bearer = "invalid"
	expect(t, recv(t, f.Submit(context.Background(), r)), Invalid)
	if f.calls.Load() != 1 {
		t.Fatal("invalid bearer reached provider")
	}
	f.p.ToolScopes["find"] = "write"
	f.SetProfile(1, f.p)
	expect(t, f.Authorize(f.r), ToolDenied)
	f.elapsed.Store(int64(29 * time.Second))
	f.Authorize(f.r)
	f.elapsed.Store(int64(30 * time.Second))
	expect(t, f.Authorize(f.r), NeedAsync)
}
func TestLookupWaiters(t *testing.T) {
	f := setup(t)
	f.cfg.SnapshotTTL = 0
	f.cfg.MaxPending = 2
	started := make(chan struct{})
	finish := make(chan struct{})
	f.install(t, func(ctx context.Context, _ string, _ []string) (Grant, error) {
		close(started)
		select {
		case <-finish:
			return grant(), nil
		case <-ctx.Done():
			return Grant{}, Unavailable
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := f.Submit(ctx, f.r)
	<-started
	second := f.Submit(context.Background(), f.r)
	expect(t, recv(t, f.Submit(context.Background(), f.r)), Busy)
	cancel()
	expect(t, recv(t, first), Unavailable)
	close(finish)
	expect(t, recv(t, second), Allowed)
	if f.calls.Load() != 1 {
		t.Fatalf("lookups %d", f.calls.Load())
	}
	expect(t, f.Authorize(f.r), NeedAsync)
}
func TestFinalRecheck(t *testing.T) {
	for _, tc := range []struct {
		name   string
		update func(*fixture)
		code   Code
	}{
		{"expiry", func(f *fixture) { f.elapsed.Store(int64(time.Hour)) }, Expired},
		{"removed scope", func(f *fixture) { delete(f.p.ToolScopes, "find"); f.SetProfile(1, f.p) }, ToolDenied},
		{"scope", func(f *fixture) { f.p.ToolScopes["find"] = "other"; f.SetProfile(1, f.p) }, ToolDenied},
		{"resource", func(f *fixture) { p := f.p; p.Resource = "other"; f.SetProfile(2, p) }, Unavailable},
		{"route removed", func(f *fixture) { f.SetProfile(2, f.p); f.DeleteProfile(1) }, Unmapped},
		{"late grants once", func(f *fixture) { f.elapsed.Store(int64(31 * time.Second)) }, Allowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := setup(t)
			entered := make(chan struct{})
			resume := make(chan struct{})
			f.install(t, func(ctx context.Context, _ string, _ []string) (Grant, error) {
				close(entered)
				select {
				case <-resume:
					return grant(), nil
				case <-ctx.Done():
					return Grant{}, Unavailable
				}
			})
			ch := f.Submit(context.Background(), f.r)
			<-entered
			tc.update(f)
			close(resume)
			expect(t, recv(t, ch), tc.code)
			if tc.name == "late grants once" {
				expect(t, f.Authorize(f.r), NeedAsync)
			}
		})
	}
}
func TestLookupFailureAndEviction(t *testing.T) {
	f := setup(t)
	f.cfg.MaxSnapshots = 1
	f.install(t, nil)
	for _, bearer := range []string{"first", "second"} {
		r := f.r
		r.Bearer = bearer
		expect(t, recv(t, f.Submit(context.Background(), r)), Allowed)
	}
	r := f.r
	r.Bearer = "first"
	expect(t, f.Authorize(r), NeedAsync)
	for _, code := range []Code{ToolDenied, Invalid, Unavailable} {
		f.install(t, func(context.Context, string, []string) (Grant, error) { return Grant{}, code })
		expect(t, recv(t, f.Submit(context.Background(), f.r)), code)
		expect(t, f.Authorize(f.r), NeedAsync)
	}
	f.cfg.LookupTimeout = 100
	f.install(t, func(ctx context.Context, _ string, _ []string) (Grant, error) {
		<-ctx.Done()
		return Grant{}, Unavailable
	})
	expect(t, recv(t, f.Submit(context.Background(), f.r)), Unavailable)
}
func TestBindingOrder(t *testing.T) {
	rows := []permission{{"ok", "unique", []string{"read"}}, {"x", "id", []string{"read"}}, {"extra", "id", nil}, {"y", "y1", nil}, {"y", "y2", []string{"read"}}, {"z", "z1", nil}, {"empty", "", []string{"read"}}}
	for range 2 {
		g := bind([]string{"ok", "x", "y", "z", "empty", "missing"}, rows)
		if len(g.IDs) != 1 || !g.Scopes[g.IDs["ok"]]["read"] {
			t.Fatal(g)
		}
		slices.Reverse(rows)
	}
}
func TestUMAEndpoint(t *testing.T) {
	f := setup(t)
	status := 200
	payload := `[{"rsname":"docs","rsid":"id","scopes":["read"]}]`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fixture" || r.FormValue("permission") != "docs" || r.FormValue("response_include_resource_name") != "true" {
			t.Error("wrong permission request")
		}
		w.WriteHeader(status)
		w.Write([]byte(payload))
	}))
	defer srv.Close()
	f.cfg.TokenEndpoint = srv.URL
	f.cfg.CAPath = testCA(t, srv)
	k, err := NewKeycloak(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		s    int
		b    string
		code Code
	}{{200, payload, Allowed}, {200, "null", Unavailable}, {200, "{", Unavailable}, {401, "", Invalid}, {403, "", ToolDenied}, {500, "", Unavailable}, {400, "", Unavailable}} {
		status, payload = tc.s, tc.b
		g, err := k.Permissions(context.Background(), "fixture", []string{"docs"})
		if tc.code == Allowed {
			if err != nil || len(g.IDs) != 1 {
				t.Fatal(g, err)
			}
		} else if err != tc.code {
			t.Fatal(err, tc.code)
		}
	}
	status = 200
	payload = `["too long"]`
	k.config.MaxResponseBytes = 2
	if _, err := k.Permissions(context.Background(), "fixture", []string{"docs"}); err != Unavailable {
		t.Fatal(err)
	}
}
func TestCredentialRotationAndAsyncGeneration(t *testing.T) {
	f := setup(t)
	m := cmn.MCPCredentialMetadata{Name: "cred", Type: cmn.MCPCredentialBearer}
	if err := f.SetCredential(m, "first"); err != nil {
		t.Fatal(err)
	}
	f.p.UpstreamCredential = "cred"
	f.SetProfile(1, f.p)
	if d := recv(t, f.Submit(context.Background(), f.r)); d.Backend.Value != "first" {
		t.Fatal("static credential missing")
	}
	if err := f.SetCredential(m, "second"); err != nil {
		t.Fatal(err)
	}
	if d := f.Authorize(f.r); d.Backend.Value != "second" {
		t.Fatal("stale credential")
	}
	f.DeleteCredential("cred")
	expect(t, f.Authorize(f.r), CredentialUnavailable)
	entered := make(chan struct{})
	resume := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-resume
		json.NewEncoder(w).Encode(map[string]any{"access_token": "backend", "expires_in": 3600, "token_type": "Bearer"})
	}))
	defer srv.Close()
	m.Type = cmn.MCPCredentialOAuth
	m.TokenEndpoint = srv.URL
	m.ClientID = "app"
	if err := f.SetCredential(m, "fixture"); err != nil {
		t.Fatal(err)
	}
	f.credentials["cred"].client = srv.Client()
	ch := f.Submit(context.Background(), f.r)
	<-entered
	f.install(t, nil)
	close(resume)
	expect(t, recv(t, ch), Unavailable)
}

func testCA(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestOAuthCompletionAndFailedRefresh(t *testing.T) {
	f := setup(t)
	var reject atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("client_id") != "app" || r.FormValue("grant_type") != "client_credentials" {
			t.Error("credential form mismatch")
		}
		if reject.Load() {
			http.Error(w, "unavailable", 503)
			return
		}
		token := map[string]string{"initial": "first-token", "rotated": "second-token"}[r.FormValue("client_secret")]
		json.NewEncoder(w).Encode(map[string]any{"access_token": token, "expires_in": 3600, "token_type": "Bearer"})
	}))
	defer srv.Close()
	m := cmn.MCPCredentialMetadata{Name: "cred", Type: cmn.MCPCredentialOAuth, TokenEndpoint: srv.URL, ClientID: "app", CAPath: testCA(t, srv)}
	if err := f.SetCredential(m, "initial"); err != nil {
		t.Fatal(err)
	}
	c := f.credentials["cred"]
	f.p.UpstreamCredential = m.Name
	f.SetProfile(1, f.p)
	d := recv(t, f.Submit(context.Background(), f.r))
	expect(t, d, Allowed)
	if d.Backend.Value != "first-token" || d.Backend.ExpiresAt.IsZero() {
		t.Fatal("missing expiring backend token")
	}
	reject.Store(true)
	ref := c.start(time.Second)
	<-ref.done
	if ref.ok {
		t.Fatal("failed refresh succeeded")
	}
	if err := f.SetCredential(m, "rotated"); err != CredentialUnavailable {
		t.Fatal("failed rotation accepted", err)
	}
	if d := f.Authorize(f.r); d.Code != Allowed || d.Backend.Value != "first-token" {
		t.Fatal("previous token lost on failed rotation")
	}
	reject.Store(false)
	if err := f.SetCredential(m, "rotated"); err != nil {
		t.Fatal(err)
	}
	if d := f.Authorize(f.r); d.Code != Allowed || d.Backend.Value != "second-token" {
		t.Fatal("new token missing after rotation")
	}
}
func TestCancelLastWaiter(t *testing.T) {
	f := setup(t)
	started := make(chan struct{})
	stopped := make(chan struct{})
	f.install(t, func(ctx context.Context, _ string, _ []string) (Grant, error) {
		close(started)
		<-ctx.Done()
		close(stopped)
		return Grant{}, Unavailable
	})
	ctx, cancel := context.WithCancel(context.Background())
	ch := f.Submit(ctx, f.r)
	<-started
	cancel()
	expect(t, recv(t, ch), Unavailable)
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("orphaned lookup")
	}
}
func TestUnboundScopeAndMissingProvider(t *testing.T) {
	f := setup(t)
	f.install(t, func(context.Context, string, []string) (Grant, error) { return Grant{}, nil })
	expect(t, recv(t, f.Submit(context.Background(), f.r)), ToolDenied)
	expect(t, f.Authorize(f.r), NeedAsync)
	f.DeleteProvider("kc")
	expect(t, f.Authorize(f.r), Unavailable)
}

func TestParkedCredentialFinalDecision(t *testing.T) {
	for _, tt := range []struct {
		name   string
		ttl    int32
		change func(*fixture)
		want   Code
	}{
		{"unchanged", 30, func(*fixture) {}, Allowed},
		{"expired", 30, func(f *fixture) { f.elapsed.Store(int64(time.Hour)) }, Expired},
		{"expired without cache", 0, func(f *fixture) { f.elapsed.Store(int64(time.Hour)) }, Expired},
		{"scope removed", 30, func(f *fixture) { delete(f.p.ToolScopes, "find"); f.SetProfile(1, f.p) }, ToolDenied},
		{"scope replaced", 30, func(f *fixture) { f.p.ToolScopes["find"] = "write"; f.SetProfile(1, f.p) }, ToolDenied},
		{"provider identity changed", 30, func(f *fixture) { f.SetProfile(2, f.p); f.p.AuthzProvider = "other"; f.SetProfile(1, f.p) }, Unavailable},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := setup(t)
			f.cfg.SnapshotTTL = tt.ttl
			f.install(t, nil)
			// A prior allow makes the next submission a credential-only wait when TTL is positive.
			expect(t, recv(t, f.Submit(context.Background(), f.r)), Allowed)
			entered, release := make(chan struct{}), make(chan struct{})
			var requests atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if requests.Add(1) == 1 {
					close(entered)
				}
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
				json.NewEncoder(w).Encode(map[string]any{"access_token": "backend", "expires_in": 7200, "token_type": "Bearer"})
			}))
			defer srv.Close()
			m := cmn.MCPCredentialMetadata{Name: "cred", Type: cmn.MCPCredentialOAuth, TokenEndpoint: srv.URL, ClientID: "client", CAPath: testCA(t, srv)}
			if err := f.SetCredential(m, "fixture"); err != nil {
				t.Fatal(err)
			}
			f.p.UpstreamCredential = m.Name
			f.SetProfile(1, f.p)
			expect(t, f.Authorize(f.r), NeedAsync)
			first := f.Submit(context.Background(), f.r)
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				close(release)
				t.Fatal("no refresh")
			}
			var second <-chan Decision
			if tt.ttl > 0 {
				second = f.Submit(context.Background(), f.r)
			}
			tt.change(f)
			close(release)
			for _, ch := range []<-chan Decision{first, second} {
				if ch == nil {
					continue
				}
				d := recv(t, ch)
				expect(t, d, tt.want)
				if tt.want != Allowed && d.Backend.Value != "" {
					t.Fatal("denial carried a credential")
				}
				if tt.want == Unavailable && d.RetryAfter != 1 {
					t.Fatal("missing Retry-After")
				}
			}
			if requests.Load() != 1 {
				t.Fatalf("refreshes %d", requests.Load())
			}
		})
	}
}

func TestGoDecisionStatus(t *testing.T) {
	for code, status := range map[Code]int{Allowed: 200, Missing: 401, Invalid: 401, Expired: 401, Unmapped: 403, MethodDenied: 403, ToolDenied: 403, Busy: 503, Unavailable: 503, CredentialUnavailable: 503} {
		if code.HTTPStatus() != status {
			t.Errorf("%q status %d, want %d", code, code.HTTPStatus(), status)
		}
	}
}

func TestResourceSetReplacement(t *testing.T) {
	f := setup(t)
	f.install(t, func(_ context.Context, _ string, names []string) (Grant, error) {
		rows := make([]permission, 0, len(names))
		for _, name := range names {
			rows = append(rows, permission{name, "id-" + name, []string{"read"}})
		}
		return bind(names, rows), nil
	})
	expect(t, recv(t, f.Submit(context.Background(), f.r)), Allowed)
	p := f.p
	p.Resource = "new"
	f.SetProfile(2, p)
	r := f.r
	r.ProfileID = 2
	expect(t, f.Authorize(r), NeedAsync)
	expect(t, recv(t, f.Submit(context.Background(), r)), Allowed)
	f.p.Resource = "third"
	f.SetProfile(1, f.p)
	expect(t, f.Authorize(f.r), NeedAsync)
	expect(t, recv(t, f.Submit(context.Background(), f.r)), Allowed)
	if f.calls.Load() != 3 {
		t.Fatal("stale grant reused after resource edit")
	}
}

func TestAudienceRefusalNeverCallsProvider(t *testing.T) {
	f := setup(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "alg": "RS256", "kid": "test", "n": enc(key.N.Bytes()), "e": "AQAB"}}})
	}))
	defer jwks.Close()
	m := jwtauth.New()
	defer m.Close()
	f.verifier = m
	err = m.SetProfile(jwtauth.Profile{Name: "jwt", Issuer: jwks.URL, JWKSURL: jwks.URL, Audiences: []string{"gateway", "alternate"}, ModelAuthz: jwtauth.ModelAuthzAllowAll})
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(2 * time.Second); ; {
		if s, _ := m.Status("jwt"); s.Usable {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("test JWKS unavailable")
		}
		time.Sleep(time.Millisecond)
	}
	for _, aud := range []string{"", "alternate", "gateway"} {
		claims := map[string]any{"sub": "user", "tenant_id": "tenant", "iss": jwks.URL, "exp": time.Now().Add(time.Hour).Unix(), "azp": "gateway"}
		if aud != "" {
			claims["aud"] = aud
		}
		payload, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		input := enc([]byte(`{"alg":"RS256","kid":"test"}`)) + "." + enc(payload)
		digest := sha256.Sum256([]byte(input))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		r := f.r
		r.Bearer = input + "." + enc(sig)
		d := recv(t, f.Submit(context.Background(), r))
		if aud == "gateway" {
			expect(t, d, Allowed)
			if f.calls.Load() != 1 {
				t.Fatal("positive control did not reach provider")
			}
		} else {
			expect(t, d, Invalid)
			if f.calls.Load() != 0 {
				t.Fatal("provider contacted before audience check")
			}
		}
	}
}

func TestOversizedBackendTokenDenied(t *testing.T) {
	f := setup(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"access_token": strings.Repeat("x", 4097), "token_type": "Bearer", "expires_in": 3600})
	}))
	defer srv.Close()
	m := cmn.MCPCredentialMetadata{Name: "cred", Type: cmn.MCPCredentialOAuth, TokenEndpoint: srv.URL, ClientID: "app", CAPath: testCA(t, srv)}
	if err := f.SetCredential(m, "fixture"); err != nil {
		t.Fatal(err)
	}
	f.p.UpstreamCredential = m.Name
	f.SetProfile(1, f.p)
	d := recv(t, f.Submit(context.Background(), f.r))
	expect(t, d, CredentialUnavailable)
	if d.Backend.Value != "" {
		t.Fatal("oversized token escaped")
	}
}

type tokenTransport func(*http.Request) (*http.Response, error)

func (fn tokenTransport) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func TestUnattendedRefreshRetriesWhileCredentialIsValid(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := setup(t)
		defer f.Close()
		m := cmn.MCPCredentialMetadata{Name: "cred", Type: cmn.MCPCredentialOAuth, TokenEndpoint: "https://fixture.invalid/token", ClientID: "app"}
		if err := f.SetCredential(m, "fixture"); err != nil {
			t.Fatal(err)
		}
		c := f.credentials[m.Name]
		c.now = time.Now
		var requests atomic.Int32
		release := make(chan struct{})
		c.client.Transport = tokenTransport(func(req *http.Request) (*http.Response, error) {
			status, token := 200, "first"
			switch requests.Add(1) {
			case 2:
				status = 503
			case 3:
				select {
				case <-release:
				case <-req.Context().Done():
					return nil, req.Context().Err()
				}
				token = "second"
			}
			body := fmt.Sprintf(`{"access_token":%q,"token_type":"Bearer","expires_in":61}`, token)
			return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
		})
		f.p.UpstreamCredential = m.Name
		f.SetProfile(1, f.p)
		check := func(d Decision, token string) {
			t.Helper()
			expect(t, d, Allowed)
			if d.Backend.Value != token {
				t.Fatal("unexpected backend token")
			}
		}
		check(recv(t, f.Submit(context.Background(), f.r)), "first")
		time.Sleep(time.Second)
		synctest.Wait()
		if requests.Load() != 2 {
			t.Fatal("first scheduled refresh did not run")
		}
		check(f.Authorize(f.r), "first")
		time.Sleep(5 * time.Second)
		synctest.Wait()
		if requests.Load() != 3 {
			t.Fatal("background retry did not run at 5 seconds")
		}
		check(f.Authorize(f.r), "first")
		close(release)
		synctest.Wait()
		check(f.Authorize(f.r), "second")
		f.DeleteCredential(m.Name)
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if requests.Load() != 3 {
			t.Fatal("refresh ran after deletion")
		}
	})
}

func TestRefreshBackoffStopsAtExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		meta := cmn.MCPCredentialMetadata{Name: "cred", Type: cmn.MCPCredentialOAuth, TokenEndpoint: "https://fixture.invalid/token", ClientID: "app"}
		c, err := newCredential(meta, "fixture", time.Now, func(bool, time.Time) {})
		if err != nil {
			t.Fatal(err)
		}
		defer c.close()
		c.token = BackendToken{Value: "cached", ExpiresAt: time.Now().Add(150 * time.Second)}
		var calls atomic.Int32
		c.client.Transport = tokenTransport(func(*http.Request) (*http.Response, error) {
			calls.Add(1)
			return &http.Response{StatusCode: 503, Body: http.NoBody, Header: make(http.Header)}, nil
		})
		<-c.start(time.Second).done
		for i, delay := range []time.Duration{5, 10, 20, 40, 60} {
			time.Sleep(delay*time.Second - time.Nanosecond)
			synctest.Wait()
			if calls.Load() != int32(i+1) {
				t.Fatal("early refresh")
			}
			time.Sleep(time.Nanosecond)
			synctest.Wait()
			if calls.Load() != int32(i+2) {
				t.Fatal("missing retry")
			}
		}
		time.Sleep(15 * time.Second)
		synctest.Wait()
		if _, ok := c.peek(); ok || calls.Load() != 6 {
			t.Fatal("expired token served or retry continued at expiry")
		}
	})
}
