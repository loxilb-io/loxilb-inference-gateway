//go:build mcp_authz_test

package loxinet

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	cmn "github.com/loxilb-io/loxilb/common"
	"github.com/loxilb-io/loxilb/pkg/audit"
	"github.com/loxilb-io/loxilb/pkg/jwtauth"
	"github.com/loxilb-io/loxilb/pkg/mcpauthz"
)

type testMCPVerifier struct{}

func (testMCPVerifier) VerifyMCP([]byte, string, string) (*jwtauth.Claims, error) {
	return &jwtauth.Claims{Subject: "fixture-subject", ExpiresAt: time.Now().Add(time.Hour)}, nil
}

type testMCPProvider func(context.Context, string, []string) (mcpauthz.Grant, error)

func (provider testMCPProvider) Permissions(ctx context.Context, bearer string, resources []string) (mcpauthz.Grant, error) {
	return provider(ctx, bearer, resources)
}

type testCountingMCPEngine struct {
	*mcpauthz.Engine
	submits atomic.Int32
}

func (engine *testCountingMCPEngine) Submit(ctx context.Context, req mcpauthz.Request) <-chan mcpauthz.Decision {
	engine.submits.Add(1)
	return engine.Engine.Submit(ctx, req)
}

func testMCPGR(t *testing.T, provider testMCPProvider, pending int32, observers ...mcpauthz.Observer) *testCountingMCPEngine {
	t.Helper()
	var observer mcpauthz.Observer
	if len(observers) != 0 {
		observer = observers[0]
	}
	engine := mcpauthz.New(testMCPVerifier{}, time.Now, observer)
	t.Cleanup(engine.Close)
	cfg := cmn.DefaultMCPAuthzProvider()
	cfg.Name, cfg.JWTAuthProfile, cfg.Audience = "fixture", "jwt", "gateway"
	cfg.ResourceServer, cfg.TokenEndpoint = "rs", "https://fixture.invalid"
	cfg.MaxConcurrentLookups, cfg.MaxPending, cfg.LookupTimeout = 8, pending, 1500
	engine.SetProfile(7, cmn.MCPProfileConfig{Name: "route", Resource: "docs",
		AuthzProvider: cfg.Name, ToolScopes: map[string]string{"find": "read"}})
	if err := engine.SetProvider(cfg, provider); err != nil {
		t.Fatal(err)
	}
	return &testCountingMCPEngine{Engine: engine}
}

type testMCPObserver struct{ events chan *audit.Record }

func (obs testMCPObserver) Decision(record *audit.Record) {
	select {
	case obs.events <- record:
	default:
		panic("fixture observer exceeded bound")
	}
}
func (testMCPObserver) Lookup(string, mcpauthz.Code, bool, time.Duration) {}
func (testMCPObserver) State(string, int, int, int)                       {}
func (testMCPObserver) Refresh(string, bool, time.Time)                   {}

func TestMCPAuthzDPCapturedRule(t *testing.T) {
	obs := testMCPObserver{events: make(chan *audit.Record, 8)}
	started, release := make(chan struct{}), make(chan struct{})
	engine := testMCPGR(t, func(ctx context.Context, _ string, _ []string) (mcpauthz.Grant, error) {
		close(started)
		select {
		case <-release:
			return testMCPGrant(), nil
		case <-ctx.Done():
			return mcpauthz.Grant{}, ctx.Err()
		}
	}, 2, obs)
	engine.SetProfile(8, cmn.MCPProfileConfig{Name: "repointed", Resource: "docs",
		AuthzProvider: "fixture", ToolScopes: map[string]string{"find": "write"}})
	owner, bridge := setupMCPBridge(t, engine)
	listener := testMCPCreateListener()
	if listener == nil {
		t.Fatal("allocate listener")
	}
	defer testMCPFreeListener(listener)
	const host = "fixture.example"
	if !testMCPAddPool(listener, host+"|/one", 41, 7) || !testMCPAddPool(listener, host+"|/two", 47, 7) {
		t.Fatal("link sibling rules")
	}
	assertTuple := func(path string, wantRule, wantProfile uint32) (uint32, uint32) {
		t.Helper()
		rule, profile := testMCPSelect(listener, host, path)
		if rule != wantRule || profile != wantProfile {
			t.Fatalf("%s captured (%d,%d), want (%d,%d)", path, rule, profile, wantRule, wantProfile)
		}
		return rule, profile
	}
	rule, profile := assertTuple("/one", 41, 7)
	assertTuple("/two", 47, 7)
	assertTuple("/one/suffix", 0, 0)
	slot, credit := testMCPParkNew(t, owner)
	if _, job, _ := testMCPCall(owner, &slot, profile, rule, "fixture", "tools/call", "find"); job == 0 {
		t.Fatal("old request did not submit")
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("old lookup did not start")
	}
	if testMCPRepoint(listener, host+"|/one", 8, 0) {
		t.Fatal("invalid sidecar repointed the pool")
	}
	assertTuple("/one", 41, 7)
	if !testMCPRepoint(listener, host+"|/one", 8, 1) {
		t.Fatal("valid repoint failed")
	}
	assertTuple("/one", 41, 8)
	assertTuple("/two", 47, 7)
	testMCPPoisonLiveRule(listener, host+"|/one")
	close(release)
	if out := testMCPAwait(t, owner, &slot); out.kind != testMCPAllow {
		t.Fatalf("old request kind=%d error=%s", out.kind, testMCPError(&out))
	}
	testMCPRelease(owner, &credit)
	testMCPDrain(t, bridge, 0)
	assertAudit := func(rule, profile, decision string) {
		t.Helper()
		select {
		case record := <-obs.events:
			if record.Data.Rule != rule || record.Data.MCPProfile != profile || record.Data.Decision != decision || record.Data.MCPMethod != "tools/call" {
				t.Fatalf("audit rule=%s profile=%s decision=%s method=%q", record.Data.Rule, record.Data.MCPProfile, record.Data.Decision, record.Data.MCPMethod)
			}
			t.Logf("audit rule=%s profile=%s decision=%s", rule, profile, decision)
		default:
			t.Fatal("no audit record")
		}
	}
	assertAudit("41", "route", "allow")
	for _, tc := range []struct {
		path, profileName, decision string
		rule, profile               uint32
		kind                        int
	}{{"/one", "repointed", "deny", 41, 8, testMCPDeny}, {"/two", "route", "allow", 47, 7, testMCPAllow}} {
		rule, profile := assertTuple(tc.path, tc.rule, tc.profile)
		out, _, rc := testMCPCall(nil, nil, profile, rule, "fixture", "tools/call", "find")
		if rc != 0 || int(out.kind) != tc.kind {
			t.Fatalf("%s result rc=%d kind=%d error=%s", tc.path, rc, out.kind, testMCPError(&out))
		}
		assertAudit(fmt.Sprint(rule), tc.profileName, tc.decision)
	}
}

func testMCPGrant() mcpauthz.Grant {
	return mcpauthz.Grant{IDs: map[string]string{"docs": "id"},
		Scopes: map[string]map[string]bool{"id": {"read": true}}}
}

func setupMCPBridge(t *testing.T, engine mcpAuthzEngine) (*testMCPOwner, *mcpAuthzBridge) {
	t.Helper()
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)
	if rc := mcpRegisterOnce(); rc != 0 {
		t.Fatalf("register result %d", rc)
	}
	owner := testMCPCreateOwner()
	if owner == nil {
		t.Fatal("allocate owner")
	}
	bridge := &mcpAuthzBridge{engine: engine, jobs: make(map[uint64]context.CancelFunc), limit: 8}
	previous := activeMCPBridge.Swap(bridge)
	t.Cleanup(func() {
		if testMCPJobs(bridge) == 0 {
			testMCPFreeOwner(owner)
		} else {
			t.Error("owner still has outstanding Go jobs")
		}
		activeMCPBridge.Store(previous)
	})
	return owner, bridge
}

func testMCPJobs(bridge *mcpAuthzBridge) int {
	bridge.mu.Lock()
	defer bridge.mu.Unlock()
	return len(bridge.jobs)
}

func testMCPAwait(t *testing.T, owner *testMCPOwner, slot *testMCPSlot) testMCPResult {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var result testMCPResult
	for !testMCPTake(owner, slot, &result) {
		if time.Now().After(deadline) {
			t.Fatal("no mailbox completion")
		}
		time.Sleep(time.Millisecond)
	}
	return result
}

func testMCPParkNew(t *testing.T, owner *testMCPOwner) (testMCPSlot, testMCPCredit) {
	t.Helper()
	var slot testMCPSlot
	var credit testMCPCredit
	if !testMCPAcquire(owner, &credit) || !testMCPPark(owner, &credit, &slot) {
		t.Fatal("could not reserve waiting body and slot")
	}
	return slot, credit
}

func testMCPDrain(t *testing.T, bridge *mcpAuthzBridge, want int) {
	t.Helper()
	for deadline := time.Now().Add(4 * time.Second); testMCPJobs(bridge) != want; {
		if time.Now().After(deadline) {
			t.Fatalf("Go jobs = %d, want %d", testMCPJobs(bridge), want)
		}
		time.Sleep(time.Millisecond)
	}
}

type testMCPDecisions struct {
	decision mcpauthz.Decision
	deferred chan mcpauthz.Decision
}

type testMCPPanic struct{}

func (testMCPPanic) Authorize(mcpauthz.Request) mcpauthz.Decision { panic("authorize fixture") }
func (testMCPPanic) Submit(context.Context, mcpauthz.Request) <-chan mcpauthz.Decision {
	panic("submit fixture")
}

func TestMCPAuthzDPPanic(t *testing.T) {
	owner, bridge := setupMCPBridge(t, testMCPPanic{})
	out, _, rc := testMCPCall(nil, nil, 7, 41, "fixture", "ping", "")
	if rc != 0 || out.http_status != 503 || testMCPError(&out) != string(mcpauthz.Unavailable) {
		t.Fatal("synchronous panic did not deny")
	}
	slot, credit := testMCPParkNew(t, owner)
	if _, job, _ := testMCPCall(owner, &slot, 7, 41, "fixture", "ping", ""); job == 0 {
		t.Fatal("submit panic did not publish into the reserved slot")
	}
	out = testMCPAwait(t, owner, &slot)
	testMCPRelease(owner, &credit)
	if out.http_status != 503 || testMCPError(&out) != string(mcpauthz.Unavailable) ||
		testMCPJobs(bridge) != 0 || testMCPOccupied(owner) != 0 || owner.waiting != 0 {
		t.Fatal("submit panic did not deny or leaked credit")
	}
}

func (fake *testMCPDecisions) Authorize(mcpauthz.Request) mcpauthz.Decision {
	return fake.decision
}
func (fake *testMCPDecisions) Submit(context.Context, mcpauthz.Request) <-chan mcpauthz.Decision {
	if fake.deferred != nil {
		return fake.deferred
	}
	ready := make(chan mcpauthz.Decision, 1)
	ready <- fake.decision
	return ready
}

func TestMCPAuthzDPLayoutAndExpiry(t *testing.T) {
	c, goLayout := testMCPLayout()
	want := [6]uintptr{4424, 8, 4440, 8, 80, 88}
	t.Logf("C=%v cgo=%v (result size/align, slot size/align, expiry offsets)", c, goLayout)
	if c != want || goLayout != want {
		t.Fatal("layout differs from approved record")
	}
	fake := new(testMCPDecisions)
	owner, bridge := setupMCPBridge(t, fake)
	now := time.Unix(1760000000, 0)
	client := now.Add(time.Minute + time.Nanosecond)
	cases := []struct {
		name       string
		decision   mcpauthz.Decision
		kind       int
		upstream   int
		clientNS   int64
		upstreamNS int64
		status     uint16
	}{
		{"client-first", mcpauthz.Decision{TokenExpiry: client, Backend: mcpauthz.BackendToken{Value: "up", ExpiresAt: now.Add(2 * time.Minute)}}, testMCPAllow, 1, client.UnixNano(), now.Add(2 * time.Minute).UnixNano(), 200},
		{"upstream-first", mcpauthz.Decision{TokenExpiry: client, Backend: mcpauthz.BackendToken{Value: "up", ExpiresAt: now.Add(time.Second)}}, testMCPAllow, 1, client.UnixNano(), now.Add(time.Second).UnixNano(), 200},
		{"static", mcpauthz.Decision{TokenExpiry: client, Backend: mcpauthz.BackendToken{Value: "up"}}, testMCPAllow, 2, client.UnixNano(), 0, 200},
		{"static-max", mcpauthz.Decision{TokenExpiry: client, Backend: mcpauthz.BackendToken{Value: strings.Repeat("a", jwtauth.MaxTokenBytes)}}, testMCPAllow, 2, client.UnixNano(), 0, 200},
		{"absent", mcpauthz.Decision{TokenExpiry: client}, testMCPAllow, 0, client.UnixNano(), 0, 200},
		{"missing", mcpauthz.Decision{Code: mcpauthz.Missing}, testMCPDeny, 0, 0, 0, 401},
		{"invalid", mcpauthz.Decision{Code: mcpauthz.Invalid}, testMCPDeny, 0, 0, 0, 401},
		{"expired-client", mcpauthz.Decision{Code: mcpauthz.Expired, Backend: mcpauthz.BackendToken{Value: "up"}}, testMCPDeny, 0, 0, 0, 401},
		{"unmapped", mcpauthz.Decision{Code: mcpauthz.Unmapped}, testMCPDeny, 0, 0, 0, 403},
		{"method-denied", mcpauthz.Decision{Code: mcpauthz.MethodDenied}, testMCPDeny, 0, 0, 0, 403},
		{"tool-denied", mcpauthz.Decision{Code: mcpauthz.ToolDenied}, testMCPDeny, 0, 0, 0, 403},
		{"unavailable", mcpauthz.Decision{Code: mcpauthz.Unavailable, RetryAfter: 1}, testMCPDeny, 0, 0, 0, 503},
		{"busy", mcpauthz.Decision{Code: mcpauthz.Busy, RetryAfter: 1}, testMCPDeny, 0, 0, 0, 503},
		{"expired-upstream", mcpauthz.Decision{Code: mcpauthz.CredentialUnavailable, TokenExpiry: client}, testMCPDeny, 0, 0, 0, 503},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake.decision = tc.decision
			fake.deferred = nil
			immediate, _, rc := testMCPCall(nil, nil, 7, 41, "fixture", "ping", "")
			if rc != 0 {
				t.Fatalf("authorize result %d", rc)
			}
			for _, queued := range []bool{false, true} {
				if queued {
					fake.deferred = make(chan mcpauthz.Decision, 1)
				}
				slot, credit := testMCPParkNew(t, owner)
				if _, job, _ := testMCPCall(owner, &slot, 7, 41, "fixture", "ping", ""); job == 0 {
					t.Fatal("submit returned no job")
				}
				if queued {
					fake.deferred <- tc.decision
				}
				got := testMCPAwait(t, owner, &slot)
				testMCPDrain(t, bridge, 0)
				testMCPRelease(owner, &credit)
				if got != immediate || int(got.kind) != tc.kind || int(got.upstream_kind) != tc.upstream ||
					int(got.retry_after) != tc.decision.RetryAfter ||
					uint16(got.http_status) != tc.status || int64(got.token_exp_unix_ns) != tc.clientNS ||
					int64(got.upstream_exp_unix_ns) != tc.upstreamNS || testMCPError(&got) != string(tc.decision.Code) {
					t.Fatalf("queued=%v kind=%d upstream=%d status=%d expiry=%d/%d code=%s",
						queued, got.kind, got.upstream_kind, got.http_status,
						got.token_exp_unix_ns, got.upstream_exp_unix_ns, testMCPError(&got))
				}
			}
		})
	}
	fake.decision = mcpauthz.Decision{Code: mcpauthz.NeedAsync}
	async, _, rc := testMCPCall(nil, nil, 7, 41, "fixture", "ping", "")
	if rc != 0 || async.kind != testMCPAsync || async.http_status != 0 {
		t.Fatal("valid Go NEED_ASYNC record refused")
	}
}

func TestMCPAuthzDPWarmDuringLookupSaturation(t *testing.T) {
	var calls, finished atomic.Int32
	started := make(chan string, 16)
	engine := testMCPGR(t, func(ctx context.Context, token string, _ []string) (mcpauthz.Grant, error) {
		calls.Add(1)
		if strings.HasPrefix(token, "cold-") {
			started <- token
			<-ctx.Done()
			finished.Add(1)
			return mcpauthz.Grant{}, ctx.Err()
		}
		return testMCPGrant(), nil
	}, 8)
	owner, bridge := setupMCPBridge(t, engine)
	seed, seedCredit := testMCPParkNew(t, owner)
	if _, job, _ := testMCPCall(owner, &seed, 7, 41, "warm", "ping", ""); job == 0 {
		t.Fatal("could not warm authorization cache")
	}
	if result := testMCPAwait(t, owner, &seed); result.kind != testMCPAllow {
		t.Fatalf("warmup kind %d", result.kind)
	}
	testMCPDrain(t, bridge, 0)
	testMCPRelease(owner, &seedCredit)

	warmWave := func(wantWaiting uint8) {
		beforeSubmit, beforeLookup := engine.submits.Load(), calls.Load()
		for i := 0; i < 16; i++ {
			var credit testMCPCredit
			if !testMCPAcquire(owner, &credit) {
				t.Fatal("independent ingress unavailable")
			}
			out, _, rc := testMCPCall(nil, nil, 7, 41, "warm", "ping", "")
			if rc != 0 || out.kind != testMCPAllow || uint8(owner.waiting) != wantWaiting || owner.ingress != 1 {
				t.Fatalf("warm result rc=%d kind=%d ingress=%d waiting=%d", rc, out.kind, owner.ingress, owner.waiting)
			}
			testMCPRelease(owner, &credit)
		}
		if calls.Load() != beforeLookup || engine.submits.Load() != beforeSubmit ||
			testMCPJobs(bridge) != int(wantWaiting) || testMCPOccupied(owner) != int(wantWaiting) || finished.Load() != 0 {
			t.Fatal("warm traffic added lookup or pending work")
		}
		t.Logf("warm wave n=16 during each ingress=1; after ingress=%d waiting=%d mailbox_pending=%d Go jobs=%d submit=%d provider=%d cold_finished=%d",
			owner.ingress, owner.waiting, testMCPOccupied(owner), testMCPJobs(bridge), beforeSubmit, beforeLookup, finished.Load())
	}
	warmWave(0)
	var slots [8]testMCPSlot
	var credits [8]testMCPCredit
	for i := range slots {
		slots[i], credits[i] = testMCPParkNew(t, owner)
		if _, job, _ := testMCPCall(owner, &slots[i], 7, 41, fmt.Sprintf("cold-%d", i), "ping", ""); job == 0 {
			t.Fatal("cold request failed before submit")
		}
	}
	for range slots {
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("cold flight never started")
		}
	}
	warmWave(8)
	var ingress, blocked testMCPCredit
	if !testMCPAcquire(owner, &ingress) || testMCPAcquire(owner, &blocked) {
		t.Fatal("independent ingress exhaustion failed")
	}
	if result, _, rc := testMCPCall(nil, nil, 7, 41, "overflow", "ping", ""); rc != 0 || result.kind != testMCPAsync {
		t.Fatal("overflow control is not cold")
	}
	var slot testMCPSlot
	if testMCPPark(owner, &ingress, &slot) || engine.submits.Load() != 9 || calls.Load() != 9 {
		t.Fatal("cold overflow charged a credit or submitted")
	}
	testMCPRelease(owner, &ingress)
	testMCPDetach(owner, &slots[0])
	testMCPRelease(owner, &credits[0])
	testMCPDrain(t, bridge, 7)
	slot, credit := testMCPParkNew(t, owner)
	if _, job, _ := testMCPCall(owner, &slot, 7, 41, "cold-refill", "ping", ""); job == 0 {
		t.Fatal("could not submit after cancellation")
	}
	for i := 1; i < len(slots); i++ {
		result := testMCPAwait(t, owner, &slots[i])
		if result.kind != testMCPDeny || result.http_status != 503 {
			t.Fatalf("timeout did not deny: %d/%d", result.kind, result.http_status)
		}
		testMCPRelease(owner, &credits[i])
	}
	result := testMCPAwait(t, owner, &slot)
	if result.kind != testMCPDeny || result.http_status != 503 {
		t.Fatal("refill timeout failed")
	}
	testMCPRelease(owner, &credit)
	testMCPDrain(t, bridge, 0)
	if owner.waiting != 0 || owner.ingress != 0 || testMCPOccupied(owner) != 0 {
		t.Fatal("body credits did not recover")
	}
	t.Logf("after cancel, refill and timeout: ingress=%d waiting=%d mailbox=%d jobs=%d submit=%d provider=%d",
		owner.ingress, owner.waiting, testMCPOccupied(owner), testMCPJobs(bridge), engine.submits.Load(), calls.Load())
}

func TestMCPAuthzDPEngineBusy(t *testing.T) {
	var calls atomic.Int32
	started := make(chan struct{}, 1)
	engine := testMCPGR(t, func(ctx context.Context, _ string, _ []string) (mcpauthz.Grant, error) {
		calls.Add(1)
		started <- struct{}{}
		<-ctx.Done()
		return mcpauthz.Grant{}, ctx.Err()
	}, 1)
	owner, bridge := setupMCPBridge(t, engine)
	first, firstCredit := testMCPParkNew(t, owner)
	testMCPCall(owner, &first, 7, 41, "first", "ping", "")
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first provider call did not start")
	}
	second, secondCredit := testMCPParkNew(t, owner)
	if _, job, _ := testMCPCall(owner, &second, 7, 41, "second", "ping", ""); job == 0 {
		t.Fatal("Busy must publish into the reserved slot")
	}
	out := testMCPAwait(t, owner, &second)
	testMCPRelease(owner, &secondCredit)
	if out.http_status != 503 || out.retry_after != 1 || testMCPError(&out) != string(mcpauthz.Busy) ||
		testMCPJobs(bridge) != 1 || owner.waiting != 1 || testMCPOccupied(owner) != 1 || calls.Load() != 1 {
		t.Fatal("Busy lookup, status, retry header or credit mismatch")
	}
	testMCPDetach(owner, &first)
	testMCPRelease(owner, &firstCredit)
	testMCPDrain(t, bridge, 0)
	if owner.waiting != 0 || testMCPOccupied(owner) != 0 {
		t.Fatal("Busy/cancel leaked credit")
	}
}

func TestMCPAuthzDPBridgeBusyWhileCancelledJobDrains(t *testing.T) {
	fake := &testMCPDecisions{deferred: make(chan mcpauthz.Decision, 1)}
	owner, bridge := setupMCPBridge(t, fake)
	bridge.limit = 1
	old, oldCredit := testMCPParkNew(t, owner)
	if _, job, _ := testMCPCall(owner, &old, 7, 41, "first", "ping", ""); job == 0 {
		t.Fatal("first request failed to queue")
	}
	testMCPDetach(owner, &old)
	testMCPRelease(owner, &oldCredit)
	if testMCPJobs(bridge) != 1 || testMCPOccupied(owner) != 0 {
		t.Fatal("cancelled job should still own only its Go credit")
	}
	next, nextCredit := testMCPParkNew(t, owner)
	if next.slot != old.slot || next.generation == old.generation {
		t.Fatal("freed mailbox was not reused with a new token")
	}
	if _, job, _ := testMCPCall(owner, &next, 7, 41, "second", "ping", ""); job == 0 {
		t.Fatal("bridge Busy did not publish into the reserved slot")
	}
	out := testMCPAwait(t, owner, &next)
	testMCPRelease(owner, &nextCredit)
	if out.http_status != 503 || out.retry_after != 1 || testMCPError(&out) != string(mcpauthz.Busy) {
		t.Fatal("bridge saturation did not return Busy")
	}
	fake.deferred <- mcpauthz.Decision{TokenExpiry: time.Now().Add(time.Minute)}
	testMCPDrain(t, bridge, 0)
	if testMCPOccupied(owner) != 0 || owner.waiting != 0 || owner.ingress != 0 {
		t.Fatal("late result reacquired C credit")
	}
}

func TestMCPAuthzDPExactMethods(t *testing.T) {
	var lookups atomic.Int32
	engine := testMCPGR(t, func(context.Context, string, []string) (mcpauthz.Grant, error) {
		lookups.Add(1)
		return testMCPGrant(), nil
	}, 1)
	owner, bridge := setupMCPBridge(t, engine)
	for _, method := range []string{"tools/call\x00suffix", strings.Repeat("x", 768*1024)} {
		out, _, rc := testMCPCall(nil, nil, 7, 41, "fixture", method, "find")
		if rc != 0 || out.kind != testMCPDeny || testMCPError(&out) != string(mcpauthz.MethodDenied) {
			t.Fatal("unknown method was not rejected immediately")
		}
		slot, credit := testMCPParkNew(t, owner)
		testMCPCall(owner, &slot, 7, 41, "fixture", method, "find")
		out = testMCPAwait(t, owner, &slot)
		if testMCPError(&out) != string(mcpauthz.MethodDenied) || lookups.Load() != 0 {
			t.Fatal("unknown method reached provider")
		}
		testMCPRelease(owner, &credit)
		testMCPDrain(t, bridge, 0)
	}
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"find"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/c\u0061ll","params":{"name":"find"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","method":"notifications/initializ\u0065d"}`,
	} {
		method := testMCPDecode(body)
		if method == "" {
			t.Fatal("P4a failed to decode valid fixture")
		}
		out, _, rc := testMCPCall(nil, nil, 7, 41, "fixture", method, "find")
		if rc != 0 || out.kind == testMCPDeny {
			t.Fatal("recognized method denied")
		}
		slot, credit := testMCPParkNew(t, owner)
		testMCPCall(owner, &slot, 7, 41, "fixture", method, "find")
		out = testMCPAwait(t, owner, &slot)
		if out.kind != testMCPAllow {
			t.Fatal("decoded method denied on submit")
		}
		testMCPRelease(owner, &credit)
		testMCPDrain(t, bridge, 0)
	}
	if lookups.Load() != 1 {
		t.Fatalf("decoded method lookups = %d", lookups.Load())
	}
}

func TestMCPAuthzDPBridgeAllocations(t *testing.T) {
	var calls atomic.Int32
	engine := testMCPGR(t, func(context.Context, string, []string) (mcpauthz.Grant, error) {
		calls.Add(1)
		return testMCPGrant(), nil
	}, 1)
	owner, bridge := setupMCPBridge(t, engine)
	method := strings.Repeat("x", 768*1024)
	bearer := strings.Repeat("b", jwtauth.MaxTokenBytes)
	tool := strings.Repeat("t", 127)
	const samples = 8
	for _, input := range []string{"unknown", method} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		for range samples {
			out, _, rc := testMCPCall(nil, nil, 7, 41, bearer, input, tool)
			if rc != 0 || out.kind != testMCPDeny || testMCPError(&out) != string(mcpauthz.MethodDenied) {
				t.Fatal("length probe did not reject unknown method")
			}
		}
		runtime.ReadMemStats(&after)
		bytes := (after.TotalAlloc - before.TotalAlloc) / samples
		if bytes < uint64(len(input)) {
			t.Fatal("allocation sample did not account for the Go method copy")
		}
		t.Logf("method_bytes=%d Go_alloc_bytes_per_call=%d Go_allocs_per_call=%.1f (including cgo fixture)",
			len(input), bytes, float64(after.Mallocs-before.Mallocs)/samples)
	}
	if calls.Load() != 0 || testMCPJobs(bridge) != 0 || testMCPOccupied(owner) != 0 {
		t.Fatal("allocation sample did provider or pending work")
	}
}

func TestMCPAuthzDPPrivateModeStamp(t *testing.T) {
	for _, tc := range []struct {
		protocol string
		profile  uint32
		mode     uint8
		valid    bool
	}{
		{"", 0, 0, true},
		{"", 7, 0, false},
		{cmn.MCPStatelessProtocolVersion, 0, 1, true},
		{cmn.MCPStatelessProtocolVersion, 7, 1, false},
		{cmn.MCPManagedProtocolVersion, 0, 2, false},
		{cmn.MCPManagedProtocolVersion, 7, 2, true},
		{"unknown", 7, 0, false},
	} {
		mode, ok := mcpDPMode(tc.protocol, tc.profile)
		if ok != tc.valid || uint8(mode) != tc.mode {
			t.Fatalf("protocol %q profile %d: mode=%d valid=%t", tc.protocol, tc.profile, mode, ok)
		}
	}
}
