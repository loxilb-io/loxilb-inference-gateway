/*
 * Copyright (c) 2026 NetLOX Inc
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package loxinet

import (
	"errors"
	"strings"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
)

func sockMapServ(mode string) cmn.LbServiceArg {
	return cmn.LbServiceArg{
		ServIP:      "10.10.10.254",
		ServPort:    2020,
		Proto:       "tcp",
		Mode:        cmn.LBModeFullProxy,
		Security:    cmn.LBServPlain,
		SockMapMode: mode,
	}
}

func TestLbSockMapCodeModes(t *testing.T) {
	want := map[string]uint8{"": 0, "off": 0, "both": 1, "request": 2, "response": 3}
	for mode, code := range want {
		serv := sockMapServ(mode)
		got, err := lbSockMapCode(&serv, true)
		if err != nil || got != code {
			t.Fatalf("mode %q: want code %d, got %d err %v", mode, code, got, err)
		}
	}

	serv := sockMapServ("sideways")
	if _, err := lbSockMapCode(&serv, true); err == nil {
		t.Fatal("an unknown sockMapMode must be rejected")
	}
}

// Without --sockmapsupport no sockmap BPF assets are loaded, so a request for
// acceleration must be refused instead of being stored and silently ignored.
func TestLbSockMapCodeRequiresDaemonSupport(t *testing.T) {
	for _, mode := range []string{"both", "request", "response"} {
		serv := sockMapServ(mode)
		_, err := lbSockMapCode(&serv, false)
		if err == nil || !strings.Contains(err.Error(), "--sockmapsupport") {
			t.Fatalf("mode %q without daemon support: want a --sockmapsupport error, got %v", mode, err)
		}
	}

	// "off" asks for nothing, so it stays valid on any daemon.
	serv := sockMapServ("off")
	if code, err := lbSockMapCode(&serv, false); err != nil || code != 0 {
		t.Fatalf("mode off without daemon support: want code 0, got %d err %v", code, err)
	}
}

// A snapshot restore on a daemon restarted without the flag must not fail: an error
// there aborts the whole loadbalancer domain. The mode is kept, and the dataplane
// ignores it because the assets are absent.
func TestLbSockMapCodeRestoreReplayWithoutSupport(t *testing.T) {
	serv := sockMapServ("both")
	serv.RestoreReplay = true
	code, err := lbSockMapCode(&serv, false)
	if err != nil || code != 1 {
		t.Fatalf("restore replay without daemon support: want code 1, got %d err %v", code, err)
	}
}

// Eligibility is checked before daemon support, so an ineligible service reports
// what is wrong with the service itself.
func TestLbSockMapCodeEligibility(t *testing.T) {
	cases := map[string]func(*cmn.LbServiceArg){
		"not fullproxy": func(s *cmn.LbServiceArg) { s.Mode = cmn.LBModeFullNAT },
		"udp":           func(s *cmn.LbServiceArg) { s.Proto = "udp" },
		"tls":           func(s *cmn.LbServiceArg) { s.Security = cmn.LBServHTTPS },
		"ipv6 vip":      func(s *cmn.LbServiceArg) { s.ServIP = "2001:db8::1" },
	}
	for name, mutate := range cases {
		for _, support := range []bool{true, false} {
			serv := sockMapServ("both")
			mutate(&serv)
			_, err := lbSockMapCode(&serv, support)
			if err == nil || !strings.Contains(err.Error(), "plaintext tcp fullproxy ipv4") {
				t.Fatalf("%s (support=%v): want eligibility error, got %v", name, support, err)
			}
		}
	}
}

// Every declaration that puts per-request work on the relay path refuses the
// direction it owns — and ONLY that direction. sse_mode and pd_disagg_mode re-run
// admission at each keep-alive request AND record requests from their responses,
// so they own both; an attached L7 policy rewrites request headers AND can inject
// Set-Cookie into responses, so it owns both. Any non-empty api_key_auth makes the
// gateway validate the credential and strip X-Api-Key before dispatch — all of it
// on the way IN — so it owns the request direction alone.
func TestLbSockMapL7CodeRefused(t *testing.T) {
	// name -> (mutate serv, api_key_auth, l7Attached, whether response survives)
	perRequest := map[string]struct {
		mutate       func(*cmn.LbServiceArg)
		apiKeyAuth   string
		l7Attached   bool
		allowsRespCd bool
	}{
		"sse_mode":                   {mutate: func(s *cmn.LbServiceArg) { s.SSEMode = true }},
		"pd_disagg_mode":             {mutate: func(s *cmn.LbServiceArg) { s.PDDisaggMode = true }},
		"l7 policy attached":         {l7Attached: true},
		"api_key_auth=required":      {apiKeyAuth: cmn.ApiKeyAuthRequired, allowsRespCd: true},
		"api_key_auth=jwt":           {apiKeyAuth: cmn.ApiKeyAuthJWT, allowsRespCd: true},
		"api_key_auth=apikey-or-jwt": {apiKeyAuth: cmn.ApiKeyAuthApiKeyOrJWT, allowsRespCd: true},
		// The case the AI-gateway test could not express: an EXPLICIT "disabled"
		// enforces no credential, so aiGwModeFor reads it as "not an AI gateway",
		// but it still claims the X-Api-Key namespace and the data plane strips
		// the header on every request. An accelerated request direction would
		// carry the tenant's key upstream from the second keep-alive request on —
		// which is why it refuses request and both, and why response is unaffected.
		"api_key_auth=disabled (explicit)": {apiKeyAuth: cmn.ApiKeyAuthDisabled, allowsRespCd: true},
		// forwarded_for rewrites request heads and nothing in a response.
		"forwarded_for": {mutate: func(s *cmn.LbServiceArg) { s.ForwardedFor = true }, allowsRespCd: true},
	}
	for name, tc := range perRequest {
		for mode, code := range map[string]uint8{"both": 1, "request": 2, "response": 3} {
			serv := sockMapServ(mode)
			if tc.mutate != nil {
				tc.mutate(&serv)
			}
			got, err := lbSockMapL7Code(&serv, code, tc.apiKeyAuth, tc.l7Attached)
			if mode == "response" && tc.allowsRespCd {
				if err != nil || got != code {
					t.Fatalf("%s, mode response: the declaration owns request bytes only, want code %d, got %d err %v",
						name, code, got, err)
				}
				continue
			}
			if !errors.Is(err, errSockMapPerRequestL7) || got != 0 {
				t.Fatalf("%s, mode %s: want errSockMapPerRequestL7 and code 0, got %d err %v",
					name, mode, got, err)
			}
		}
	}
}

// The response-direction allowance belongs to api_key_auth ALONE. Pair the
// credential with a declaration that does own response bytes and the response
// direction must go back to being refused — otherwise the split would have turned
// "this one input is request-shaped" into "a credential excuses everything".
func TestLbSockMapL7CodeResponseAllowanceIsApiKeyAuthOnly(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate     func(*cmn.LbServiceArg)
		l7Attached bool
	}{
		"api_key_auth + sse_mode":       {mutate: func(s *cmn.LbServiceArg) { s.SSEMode = true }},
		"api_key_auth + pd_disagg_mode": {mutate: func(s *cmn.LbServiceArg) { s.PDDisaggMode = true }},
		"api_key_auth + l7 policy":      {l7Attached: true},
	} {
		serv := sockMapServ("response")
		if tc.mutate != nil {
			tc.mutate(&serv)
		}
		got, err := lbSockMapL7Code(&serv, 3, cmn.ApiKeyAuthRequired, tc.l7Attached)
		if !errors.Is(err, errSockMapPerRequestL7) || got != 0 {
			t.Fatalf("%s, mode response: want errSockMapPerRequestL7 and code 0, got %d err %v", name, got, err)
		}
	}
}

// The refusal names the direction it refused, so an operator reading a 400 on a
// "both" request learns that "response" would have been accepted instead of
// concluding the service can never be accelerated.
func TestLbSockMapL7CodeRefusalNamesDirection(t *testing.T) {
	serv := sockMapServ("both")
	_, err := lbSockMapL7Code(&serv, 1, cmn.ApiKeyAuthRequired, false)
	if err == nil || !strings.Contains(err.Error(), "request direction") {
		t.Fatalf("api_key_auth on mode both: want the request direction named, got %v", err)
	}

	serv = sockMapServ("both")
	serv.SSEMode = true
	_, err = lbSockMapL7Code(&serv, 1, "", false)
	if err == nil || !strings.Contains(err.Error(), "request and response direction") {
		t.Fatalf("sse_mode on mode both: want both directions named, got %v", err)
	}
}

// The directional split must not change what the two predicates disagree about.
// sockMapPerRequestL7 still answers "is ANY direction refused", which is the
// question the divergence test below asks.
func TestSockMapPerRequestL7DirsSplit(t *testing.T) {
	serv := sockMapServ("both")
	if req, resp := sockMapPerRequestL7Dirs(&serv, cmn.ApiKeyAuthRequired, false); !req || resp {
		t.Fatalf("api_key_auth owns the request direction only, got req=%v resp=%v", req, resp)
	}
	if req, resp := sockMapPerRequestL7Dirs(&serv, "", true); !req || !resp {
		t.Fatalf("an L7 policy owns both directions, got req=%v resp=%v", req, resp)
	}
	s := sockMapServ("both")
	s.SSEMode = true
	if req, resp := sockMapPerRequestL7Dirs(&s, "", false); !req || !resp {
		t.Fatalf("sse_mode owns both directions, got req=%v resp=%v", req, resp)
	}
	if req, resp := sockMapPerRequestL7Dirs(&serv, "", false); req || resp {
		t.Fatalf("a service that declares nothing owns neither direction, got req=%v resp=%v", req, resp)
	}
	f := sockMapServ("both")
	f.ForwardedFor = true
	if req, resp := sockMapPerRequestL7Dirs(&f, "", false); !req || resp {
		t.Fatalf("forwarded_for owns the request direction only, got req=%v resp=%v", req, resp)
	}
}

// The mirror image: a service that declares nothing keeps its mode. Without this
// the refusal could widen into a blanket ban and nothing would fail.
func TestLbSockMapL7CodeAllowed(t *testing.T) {
	// An OMITTED api_key_auth declares nothing: the data plane touches no header
	// and a backend-owned X-Api-Key passes through untouched, so the rule stays
	// accelerable. This is the one api_key_auth value that does.
	serv := sockMapServ("request")
	if got, err := lbSockMapL7Code(&serv, 2, "", false); err != nil || got != 2 {
		t.Fatalf("api_key_auth omitted: want code 2, got %d err %v", got, err)
	}

	// off asks for nothing, so it is valid on any service.
	serv = sockMapServ("off")
	serv.SSEMode = true
	if got, err := lbSockMapL7Code(&serv, 0, cmn.ApiKeyAuthRequired, true); err != nil || got != 0 {
		t.Fatalf("off on a per-request service: want code 0, got %d err %v", got, err)
	}
}

// sockMapPerRequestL7 must not be confused with aiGwModeFor: they answer
// different questions and disagree on exactly one input. aiGwModeFor arms
// accounting and streaming state; this one decides who owns the header bytes.
func TestSockMapPerRequestL7DivergesFromAiGwMode(t *testing.T) {
	serv := sockMapServ("both")
	if aiGwModeFor(serv.SSEMode, serv.PDDisaggMode, cmn.ApiKeyAuthDisabled) {
		t.Fatal("an explicit api_key_auth=disabled is not an AI gateway service")
	}
	if !sockMapPerRequestL7(&serv, cmn.ApiKeyAuthDisabled, false) {
		t.Fatal("an explicit api_key_auth=disabled still owns X-Api-Key, so it must refuse acceleration")
	}
	// And they agree on an omitted declaration.
	if aiGwModeFor(serv.SSEMode, serv.PDDisaggMode, "") ||
		sockMapPerRequestL7(&serv, "", false) {
		t.Fatal("an omitted api_key_auth declares nothing on either axis")
	}

	// The streaming/disaggregation arm is delegated to aiGwModeFor rather than
	// re-spelled, so it must still answer for those two inputs on their own.
	for name, mutate := range map[string]func(*cmn.LbServiceArg){
		"sse_mode":       func(s *cmn.LbServiceArg) { s.SSEMode = true },
		"pd_disagg_mode": func(s *cmn.LbServiceArg) { s.PDDisaggMode = true },
	} {
		s := sockMapServ("both")
		mutate(&s)
		if !sockMapPerRequestL7(&s, "", false) {
			t.Fatalf("%s alone must refuse acceleration", name)
		}
	}
}

// The check follows the api_key_auth the rule will carry, not the incoming field. A
// replace that omits api_key_auth keeps enforcement on (apiKeyAuthOnReplace), so an
// empty incoming value must not let acceleration through on a protected service.
func TestLbSockMapL7CodeUsesResolvedApiKeyAuth(t *testing.T) {
	serv := sockMapServ("both") // incoming api_key_auth omitted
	resolved := apiKeyAuthOnReplace(cmn.ApiKeyAuthRequired, serv.ApiKeyAuth)
	if _, err := lbSockMapL7Code(&serv, 1, resolved, false); !errors.Is(err, errSockMapPerRequestL7) {
		t.Fatalf("replace omitting api_key_auth on a protected service: want errSockMapPerRequestL7, got %v", err)
	}
}

// A snapshot restore must not fail, since an error aborts the whole loadbalancer
// domain. The rule is restored with acceleration off. This holds for an attached
// L7 policy as well, which is the one input the rule document does not carry.
func TestLbSockMapL7CodeRestoreReplay(t *testing.T) {
	for name, tc := range map[string]struct {
		apiKeyAuth string
		l7Attached bool
		sse        bool
	}{
		"sse_mode":           {sse: true},
		"explicit disabled":  {apiKeyAuth: cmn.ApiKeyAuthDisabled},
		"l7 policy attached": {l7Attached: true},
	} {
		serv := sockMapServ("request")
		serv.SSEMode = tc.sse
		serv.RestoreReplay = true
		if got, err := lbSockMapL7Code(&serv, 2, tc.apiKeyAuth, tc.l7Attached); err != nil || got != 0 {
			t.Fatalf("restore replay (%s): want code 0 and no error, got %d err %v", name, got, err)
		}
	}
}

// The attachment index is what the rule path reads, so its three maintenance
// points must agree: an attach marks, a detach clears, and a deleted rule clears.
func TestL7AttachmentIndex(t *testing.T) {
	vip, port, proto := "10.10.10.254", uint16(2062), "tcp"
	l7ClearAttached(vip, port, proto)
	if l7RuleHasPolicy(vip, port, proto) {
		t.Fatal("a listener with no policy must not be marked attached")
	}
	l7MarkAttached(vip, port, proto)
	if !l7RuleHasPolicy(vip, port, proto) {
		t.Fatal("an attached policy must be visible to the rule path")
	}
	// The key is the attach key: protocol case must not split an entry.
	if !l7RuleHasPolicy(vip, port, "TCP") {
		t.Fatal("the protocol is matched case-insensitively")
	}
	// A different listener is unaffected.
	if l7RuleHasPolicy(vip, port+1, proto) {
		t.Fatal("the index must be per listener")
	}
	l7ClearAttached(vip, port, proto)
	if l7RuleHasPolicy(vip, port, proto) {
		t.Fatal("a detached policy must clear the index")
	}
}

// Which mode changes drop the connections already being accelerated. Adding a
// direction must NOT: an existing connection is never accelerated retroactively,
// so dropping it would cost a client its connection for no gain.
func TestSockMapModeReduces(t *testing.T) {
	const (
		off  = uint8(0)
		both = uint8(1)
		req  = uint8(2)
		resp = uint8(3)
	)
	name := map[uint8]string{off: "off", both: "both", req: "request", resp: "response"}

	reduces := map[[2]uint8]bool{
		// taking a direction away
		{both, off}: true, {both, req}: true, {both, resp}: true,
		{req, off}: true, {req, resp}: true,
		{resp, off}: true, {resp, req}: true,
		// adding one, or no change
		{off, off}: false, {off, both}: false, {off, req}: false, {off, resp}: false,
		{both, both}: false,
		{req, req}:   false, {req, both}: false,
		{resp, resp}: false, {resp, both}: false,
	}
	for pair, want := range reduces {
		if got := sockMapModeReduces(pair[0], pair[1]); got != want {
			t.Fatalf("%s -> %s: want reduces=%v, got %v", name[pair[0]], name[pair[1]], want, got)
		}
	}

	// The direction decomposition the rule above is built from.
	for code, want := range map[uint8][2]bool{
		off: {false, false}, both: {true, true}, req: {true, false}, resp: {false, true},
	} {
		gotReq, gotResp := sockMapDirs(code)
		if gotReq != want[0] || gotResp != want[1] {
			t.Fatalf("%s: want req=%v resp=%v, got req=%v resp=%v",
				name[code], want[0], want[1], gotReq, gotResp)
		}
	}
}

func sockMapRoutingTestRule(port uint16, host, path, model string, mode uint8) *ruleEnt {
	r := listenerTestRule(listenerTestTuples("20.20.20.1", port, host, path, model),
		cmn.LBModeFullProxy, listenerTLS{})
	r.sockMapMode = mode
	return r
}

// A listener routes each request when the rule names a host, path or model,
// or when another full-proxy rule shares its address, protocol and port; the
// rule there that accelerates the request direction is named.
func TestLbListenerSockMapRouting(t *testing.T) {
	catchAll := sockMapRoutingTestRule(2061, "", "", "", 2)
	R := listenerTestTable(
		catchAll,
		// Other listeners, and a rule that is not a proxy, do not count.
		sockMapRoutingTestRule(2062, "", "", "", 1),
		listenerTestRule(listenerTestTuples("20.20.20.2", 2061, "", "", ""), cmn.LBModeFullProxy, listenerTLS{}),
		listenerTestRule(listenerTestTuples("20.20.20.1", 2061, "x.example", "", ""), cmn.LBModeDefault, listenerTLS{}),
	)
	incoming := func(port uint16, host, path, model string) *ruleTuples {
		rt := listenerTestTuples("20.20.20.1", port, host, path, model)
		return &rt
	}
	for _, c := range []struct {
		name       string
		self       *ruleEnt
		rt         *ruleTuples
		wantRoutes bool
		wantPeer   *ruleEnt
	}{
		{"the catch-all rule alone, replaced", catchAll, &catchAll.tuples, false, nil},
		{"a host beside it", nil, incoming(2061, "a.example", "", ""), true, catchAll},
		{"a path beside it", nil, incoming(2061, "", "/", ""), true, catchAll},
		{"a model beside it", nil, incoming(2061, "", "", "m"), true, catchAll},
		{"a host alone", nil, incoming(2063, "a.example", "", ""), true, nil},
		{"a path alone", nil, incoming(2063, "", "/v1", ""), true, nil},
		{"a catch-all alone", nil, incoming(2063, "", "", ""), false, nil},
	} {
		routes, peer := R.lbListenerSockMapRouting(c.self, c.rt)
		if routes != c.wantRoutes || peer != c.wantPeer {
			t.Errorf("%s: routes %v peer %v, want %v %v", c.name, routes, peer, c.wantRoutes, c.wantPeer)
		}
	}

	// A rule beside one that accelerates only responses has no peer.
	R = listenerTestTable(sockMapRoutingTestRule(2061, "", "", "", 3))
	if routes, peer := R.lbListenerSockMapRouting(nil, incoming(2061, "a.example", "", "")); !routes || peer != nil {
		t.Errorf("beside a response-only rule: routes %v peer %v, want true nil", routes, peer)
	}
}

// Both and request are refused on a listener whose rules route each request,
// response and off are not, and a new rule is refused beside one that
// accelerates the request direction. A replay keeps the rule.
func TestLbSockMapRoutingErr(t *testing.T) {
	peer := sockMapRoutingTestRule(2061, "", "", "", 1)
	for _, c := range []struct {
		mode    string
		routes  bool
		peer    *ruleEnt
		refused bool
	}{
		{"both", true, nil, true},
		{"request", true, nil, true},
		{"response", true, nil, false},
		{"off", true, nil, false},
		{"both", false, nil, false},
		{"request", false, nil, false},
		{"off", true, peer, true},
		{"response", true, peer, true},
	} {
		serv := sockMapServ(c.mode)
		code, _ := cmn.SockMapModeToCode(c.mode)
		err := lbSockMapRoutingErr(&serv, code, c.routes, c.peer)
		if c.refused != (err != nil) || (err != nil && !errors.Is(err, errSockMapRoutesByRequest)) {
			t.Errorf("mode %s routes %v peer %v: err %v, want refused %v", c.mode, c.routes, c.peer != nil, err, c.refused)
		}
		if err != nil && c.peer != nil && !strings.Contains(err.Error(), "sockMapMode both") {
			t.Errorf("the refusal %q does not name the other rule's mode", err)
		}
		serv.RestoreReplay = true
		if err := lbSockMapRoutingErr(&serv, code, c.routes, c.peer); err != nil {
			t.Errorf("mode %s routes %v peer %v on restore: %v, want kept", c.mode, c.routes, c.peer != nil, err)
		}
		serv.RestoreReplay, serv.BootReplay = false, true
		if err := lbSockMapRoutingErr(&serv, code, c.routes, c.peer); err != nil {
			t.Errorf("mode %s routes %v peer %v on boot replay: %v, want kept", c.mode, c.routes, c.peer != nil, err)
		}
	}
}
