/*
 * Copyright (c) 2026 NetLOX Inc
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 */

package common

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

func mcpTestService() LbServiceArg {
	return LbServiceArg{MCPProtocolVersion: MCPStatelessProtocolVersion, Mode: LBModeFullProxy, Proto: "tcp", Sel: LbSelRr}
}
func TestMCPServiceRefusesIncompatibleSettings(t *testing.T) {
	cases := []struct {
		name, word string
		set        func(*LbServiceArg)
	}{
		{"version", "mcp_protocol_version", func(s *LbServiceArg) { s.MCPProtocolVersion = "2025-06-18" }},
		{"nul-version", "mcp_protocol_version", func(s *LbServiceArg) { s.MCPProtocolVersion = MCPStatelessProtocolVersion + "\x00" }},
		{"nat", "fullproxy", func(s *LbServiceArg) { s.Mode = LBModeFullNAT }},
		{"udp", "tcp", func(s *LbServiceArg) { s.Proto = "udp" }},
		{"backend-h2", "backend_protocol", func(s *LbServiceArg) { s.BackendProtocol = "http2" }},
		{"backend-both", "backend_protocol", func(s *LbServiceArg) { s.BackendProtocol = "both" }},
		{"backend-unknown", "backend_protocol", func(s *LbServiceArg) { s.BackendProtocol = "future" }},
		{"egress", "egress", func(s *LbServiceArg) { s.Egress = true }},
		{"persist", "sel=0", func(s *LbServiceArg) { s.Sel = LbSelRrPersist }},
		{"hash", "sel=0", func(s *LbServiceArg) { s.Sel = LbSelHash }},
		{"session", "session_header_name", func(s *LbServiceArg) { s.SessionHeaderName = "mcp-session-id" }},
		{"model", "model", func(s *LbServiceArg) { s.ModelName = "model-a" }},
		{"pd", "P/D", func(s *LbServiceArg) { s.PDDisaggMode = true }},
		{"pd-cache", "P/D", func(s *LbServiceArg) { s.PDCacheAwareMode = true }},
		{"kv", "KV", func(s *LbServiceArg) { s.KvExactMode = 3 }},
		{"kv-profile", "KV", func(s *LbServiceArg) { s.KvModelProfile = "profile-a" }},
		{"kv-api", "KV", func(s *LbServiceArg) { s.KvExactApiMode = "both" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := mcpTestService()
			c.set(&s)
			if err := ValidateMCPService(&s); err == nil || !strings.Contains(err.Error(), c.word) {
				t.Fatalf("want %q rejection, got %v", c.word, err)
			}
		})
	}
	for _, mode := range []string{SockMapModeBoth, SockMapModeRequest, SockMapModeResponse} {
		s := mcpTestService()
		s.SockMapMode = mode
		if err := ValidateMCPService(&s); err == nil {
			t.Fatalf("sockmap %s bypass accepted", mode)
		}
	}
}
func TestMCPServiceAllowsLegacyAndStatelessSelectors(t *testing.T) {
	legacy := LbServiceArg{Mode: LBModeFullNAT, Proto: "udp", Sel: LbSelRrPersist, SessionHeaderName: "legacy-session"}
	legacy.BackendProtocol, legacy.Egress = "both", true
	if err := ValidateMCPService(&legacy); err != nil {
		t.Fatal(err)
	}
	for _, sel := range []EpSelect{LbSelRr, LbSelPrio} {
		s := mcpTestService()
		s.Sel = sel
		s.SockMapMode = SockMapModeOff
		s.BackendProtocol = "http1"
		if err := ValidateMCPService(&s); err != nil {
			t.Fatal(err)
		}
	}
}

func TestMCPL7PolicyProtectsValidatedHeadersAndStatelessSelection(t *testing.T) {
	for _, name := range []string{"MCP-Protocol-Version", "mcp-method", "mcp-name", "Mcp-Session-Id", "Accept", "Content-Type", "Content-Length", "Transfer-Encoding"} {
		for _, op := range []string{L7HdrOpSet, L7HdrOpAdd, L7HdrOpRemove} {
			routes := []L7RuleArg{{InsertHeaders: []L7HeaderFilterArg{{Name: name, Op: op}}}}
			if err := ValidateMCPL7Policy(routes); err == nil {
				t.Fatalf("validated header %s/%s may be rewritten", name, op)
			}
		}
	}
	for _, mode := range []string{"HTTP_COOKIE", "APP_COOKIE", "SOURCE_IP"} {
		if err := ValidateMCPL7Policy([]L7RuleArg{{SessionPersistence: mode}}); err == nil {
			t.Fatalf("affinity %s accepted", mode)
		}
	}
	if err := ValidateMCPL7Policy([]L7RuleArg{{InsertHeaders: []L7HeaderFilterArg{{Name: "X-Request-Id", Op: L7HdrOpSet, Value: "trace"}}}}); err != nil {
		t.Fatal(err)
	}
}

func TestMCPDomainJSONPreservesMissingEmptyAndRejectsNull(t *testing.T) {
	for _, c := range []struct {
		raw, version    string
		present, reject bool
	}{
		{`{}`, "", false, false},
		{`{"mcp_protocol_version":""}`, "", false, false},
		{`{"mcp_protocol_version":"2026-07-28"}`, MCPStatelessProtocolVersion, false, false},
		{`{"mcp_protocol_version":null}`, "", false, true},
	} {
		var serv LbServiceArg
		err := json.Unmarshal([]byte(c.raw), &serv)
		if (err != nil) != c.reject {
			t.Fatalf("%s: rejected=%v want %v", c.raw, err != nil, c.reject)
		}
		if !c.reject && (string(serv.MCPProtocolVersion) != c.version || serv.MCPProtocolVersionPresent != c.present) {
			t.Fatalf("%s: lost value/presence: %+v", c.raw, serv)
		}
	}
	kept := mcpTestService()
	if err := json.Unmarshal([]byte(`{"mcp_protocol_version":null}`), &kept); err == nil || kept.MCPProtocolVersion != MCPStatelessProtocolVersion {
		t.Fatal("null downgraded an existing domain declaration")
	}
}

func TestMCPFieldDecoderPreservesStrictServiceUnknownFieldChecks(t *testing.T) {
	decoder := json.NewDecoder(bytes.NewBufferString(`{"mcp_protocol_version":"2026-07-28","unexpected_mcp_option":true}`))
	decoder.DisallowUnknownFields()
	var serv LbServiceArg
	if err := decoder.Decode(&serv); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("MCP decoder bypassed strict service field validation: %v", err)
	}
}

func TestMCPL7PolicyRefusesConditionTruncation(t *testing.T) {
	for _, c := range []L7ConditionArg{{Key: strings.Repeat("k", 64)}, {Value: strings.Repeat("v", 256)}, {Key: "x\x00y"}, {Value: "a\x00b"}} {
		if ValidateMCPL7Policy([]L7RuleArg{{MatchSets: []L7MatchSetArg{{Conditions: []L7ConditionArg{c}}}}}) == nil {
			t.Fatalf("truncating condition accepted: %#v", c)
		}
	}
	if ValidateMCPL7Policy(make([]L7RuleArg, 257)) == nil {
		t.Fatal("route cursor bound exceeded")
	}
	if err := ValidateMCPL7Policy([]L7RuleArg{{MatchSets: []L7MatchSetArg{{Conditions: []L7ConditionArg{{Key: strings.Repeat("k", 63), Value: strings.Repeat("v", 255)}}}}}}); err != nil {
		t.Fatal(err)
	}
}

func TestMCPProtocolVersionDatapathLockstep(t *testing.T) {
	raw, err := os.ReadFile("../loxilb-ebpf/common/sockproxy_mcp.h")
	if err != nil {
		t.Fatal(err)
	}
	matches := regexp.MustCompile(`(?m)^#define SP_MCP_VERSION "([^"]+)"$`).FindSubmatch(raw)
	if len(matches) != 2 || string(matches[1]) != MCPStatelessProtocolVersion {
		t.Fatal("Go and C MCP version declarations differ")
	}
}

func TestMCPConfig1ProviderBounds(t *testing.T) {
	for _, tc := range []struct {
		name     string
		min, max int32
		field    func(*MCPAuthzProviderConfig) *int32
	}{
		{"snapshot_ttl_sec", 0, 45, func(p *MCPAuthzProviderConfig) *int32 { return &p.SnapshotTTL }},
		{"lookup_timeout_ms", 100, 5000, func(p *MCPAuthzProviderConfig) *int32 { return &p.LookupTimeout }},
		{"max_concurrent_lookups", 1, 256, func(p *MCPAuthzProviderConfig) *int32 { return &p.MaxConcurrentLookups }},
		{"max_pending", 1, 65536, func(p *MCPAuthzProviderConfig) *int32 { return &p.MaxPending }},
		{"max_snapshots", 1, 1000000, func(p *MCPAuthzProviderConfig) *int32 { return &p.MaxSnapshots }},
		{"max_resources", 1, 256, func(p *MCPAuthzProviderConfig) *int32 { return &p.MaxResources }},
		{"max_response_bytes", 4096, 4194304, func(p *MCPAuthzProviderConfig) *int32 { return &p.MaxResponseBytes }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := DefaultMCPAuthzProvider()
			p.Name, p.JWTAuthProfile, p.Audience, p.ResourceServer = "provider", "jwt", "test", "fixture"
			p.TokenEndpoint = "https://example.test:9443/token?local=fixture"
			for _, value := range []int32{tc.min - 1, tc.min, tc.max, tc.max + 1} {
				*tc.field(&p) = value
				err := p.Validate(false)
				if value < tc.min || value > tc.max {
					want := fmt.Sprintf("%s must be between %d and %d", tc.name, tc.min, tc.max)
					if err == nil || err.Error() != want {
						t.Fatalf("invalid bound %d: %v", value, err)
					}
				} else if err != nil {
					t.Fatalf("valid bound %d: %v", value, err)
				}
			}
		})
	}
}

func TestMCPConfig1ManagedRulePairing(t *testing.T) {
	for _, tc := range []struct {
		version MCPVersion
		profile MCPProfileName
		err     string
	}{
		{"", "", ""},
		{"", "profile", "mcp_profile requires mcp_protocol_version 2025-11-25"},
		{MCPStatelessProtocolVersion, "", ""},
		{MCPStatelessProtocolVersion, "profile", "managed MCP 2026-07-28 is not available in v1"},
		{MCPManagedProtocolVersion, "", "mcp_profile is required for mcp_protocol_version 2025-11-25"},
		{MCPManagedProtocolVersion, "profile", ""},
	} {
		s := mcpTestService()
		s.MCPProtocolVersion, s.MCPProfile = tc.version, tc.profile
		err := ValidateMCPPair(&s)
		if (err == nil) != (tc.err == "") || err != nil && err.Error() != tc.err {
			t.Fatalf("%q/%q: got %v want %q", tc.version, tc.profile, err, tc.err)
		}
	}
}

func TestMCPConfig1ProfileScopeLimit(t *testing.T) {
	p := MCPProfileConfig{Name: "fixture", AuthzProvider: "provider", Resource: "fixture", ToolScopes: map[string]string{}}
	for i := 0; i < 64; i++ {
		p.ToolScopes[fmt.Sprintf("fixture-tool-%d", i)] = "reader"
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	p.ToolScopes["too-many"] = "reader"
	if err := p.Validate(); err == nil || err.Error() != "tool_scopes must contain at most 64 entries" {
		t.Fatalf("tool limit: %v", err)
	}
	p.ToolScopes = map[string]string{strings.Repeat("ä", 64): "reader"}
	if err := p.Validate(); err == nil {
		t.Fatal("128-byte name accepted")
	}
	p.ToolScopes = map[string]string{"bad\x7f": "reader"}
	if err := p.Validate(); err == nil {
		t.Fatal("DEL accepted in a tool name")
	}
}

func TestMCPConfig1ProviderEndpointAndJWTChecks(t *testing.T) {
	p := DefaultMCPAuthzProvider()
	p.Name, p.JWTAuthProfile, p.Audience, p.ResourceServer = "fixture", "jwt", "aud", "fixture"
	for _, tc := range []struct {
		name, endpoint string
		valid          bool
	}{
		{"https-port-and-query", "https://id.example.test:9443/token?client=fixture", true},
		{"http", "http://id.example.test/token", false},
		{"missing-host", "https:///token", false},
		{"relative", "/token", false},
		{"userinfo", "https://fixture:synthetic@id.example.test/token", false},
		{"fragment", "https://id.example.test/token#fixture", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p.TokenEndpoint = tc.endpoint
			err := p.Validate(false)
			if tc.valid && err != nil {
				t.Fatal(err)
			}
			if !tc.valid {
				const want = "token_endpoint must be an absolute HTTPS URL with a host and without userinfo or fragment"
				if err == nil || err.Error() != want {
					t.Fatalf("endpoint refusal must be secret-free: got error=%t", err != nil)
				}
			}
		})
	}
	if err := p.ValidateJWT(JWTAuthProfileMod{Name: "jwt", Audiences: []string{"aud"}, AuthorizationPassthrough: true}); err == nil ||
		err.Error() != `jwt_auth_profile "jwt" must have authorization_passthrough=false` {
		t.Fatalf("JWT passthrough refusal: %v", err)
	}
}
