package loxinet

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
	"github.com/loxilb-io/loxilb/pkg/snapshot"
)

func TestMCPConfig1ListenerGuardCombinations(t *testing.T) {
	const vip = "192.0.2.6"
	const port = 8443
	const l7Error = "mcp_profile cannot share a listener with an attached L7 policy"
	for _, tc := range []struct {
		name, peerProfile, want string
		update                  func(*cmn.LbServiceArg)
	}{
		{"mixed-managed-incoming", "", "all FullProxy rules on a listener must set mcp_profile or none may set it", nil},
		{"mixed-plain-incoming", "same-provider", "all FullProxy rules on a listener must set mcp_profile or none may set it", func(s *cmn.LbServiceArg) { s.MCPProfile, s.MCPProtocolVersion = "", "" }},
		{"different-provider", "different-provider", "all mcp_profile rules on a listener must use one provider", nil},
		{"same-provider", "same-provider", "not yet available", nil},
		{"l7-first", "same-provider", l7Error, nil},
		{"l7-last", "same-provider", l7Error, nil},
		{"replay-tls-conflict", "same-provider", "rules that share a listener share its security mode and backend TLS policy", func(s *cmn.LbServiceArg) { s.RestoreReplay = true }},
		{"replay-credential-conflict", "same-provider", "rules that share a listener share its credential policy", func(s *cmn.LbServiceArg) { s.BootReplay = true }},
		{"replay-path-pool-conflict", "same-provider", "path_match_mode", func(s *cmn.LbServiceArg) { s.RestoreReplay = true; s.HostUrl = "peer.example.test" }},
		{"missing-profile", "", `mcp_profile "missing" does not exist`, func(s *cmn.LbServiceArg) { s.MCPProfile = "missing" }},
		{"wrong-bearer-mode", "", "mcp_profile requires api_key_auth=jwt", func(s *cmn.LbServiceArg) { s.ApiKeyAuth = "apikey-or-jwt" }},
		{"wrong-jwt", "", "jwt_auth_profile must match the jwt_auth_profile of the mcp_profile provider", func(s *cmn.LbServiceArg) { s.JwtAuthProfile = "other" }},
		{"wildcard-host", "", "mcp_profile requires a non-empty host without wildcards", func(s *cmn.LbServiceArg) { s.HostUrl = "*.example.test" }},
		{"empty-host", "", "mcp_profile requires a non-empty host without wildcards", func(s *cmn.LbServiceArg) { s.HostUrl = "" }},
		{"empty-path", "", "mcp_profile requires path_match_mode=exact and a non-empty path_prefix", func(s *cmn.LbServiceArg) { s.PathPrefix = "" }},
		{"prefix-path", "", "mcp_profile requires path_match_mode=exact and a non-empty path_prefix", func(s *cmn.LbServiceArg) { s.PathMatchMode = "prefix" }},
		{"queue-10000", "same-provider", "not yet available", func(s *cmn.LbServiceArg) { s.FcMaxQueueDepth, s.FcMaxQueueWaitMs = 1, 10000 }},
		{"queue-10001", "same-provider", "mcp_profile requires fc_max_queue_wait_ms to be at most 10000 when flow control is enabled", func(s *cmn.LbServiceArg) { s.FcMaxQueueDepth, s.FcMaxQueueWaitMs = 1, 10001 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := listenerTestRule(listenerTestTuples(vip, port, "peer.example.test", "/mcp", ""), cmn.LBModeFullProxy, listenerTLS{})
			// An empty FullProxy fixture has no datapath endpoint stats to fetch.
			peer.act.actType = RtActFullProxy
			peer.id, peer.jwtAuthProfile, peer.apiKeyAuth = "p2-synthetic-peer", "jwt", "jwt"
			switch tc.name {
			case "replay-tls-conflict":
				peer.secMode = 1
			case "replay-path-pool-conflict":
				peer.tuples.pathMatchMode = "prefix"
			}
			peer.mcpProfile = cmn.MCPProfileName(tc.peerProfile)
			if tc.peerProfile != "" {
				peer.mcpProtocolVersion = cmn.MCPManagedProtocolVersion
			}
			rules := listenerTestTable(peer)
			na := mcpTestConfig(t, rules)
			for _, name := range []string{"provider-a", "provider-b"} {
				if err := na.NetMCPAuthzProviderPut(mcpProviderFixture(name), false); err != nil {
					t.Fatal(err)
				}
			}
			for _, p := range []cmn.MCPProfileConfig{
				{Name: "profile", AuthzProvider: "provider-a", Resource: "resource"},
				{Name: "same-provider", AuthzProvider: "provider-a", Resource: "same"},
				{Name: "different-provider", AuthzProvider: "provider-b", Resource: "different"},
			} {
				if err := na.NetMCPProfilePut(p); err != nil {
					t.Fatal(err)
				}
			}
			if tc.name == "replay-credential-conflict" {
				// Stage the stale credential view after creating valid profile references.
				peer.jwtAuthProfile = "other"
			}
			if tc.name == "l7-last" {
				p := &cmn.L7PolicyArg{Id: "p2-synthetic-policy", LbId: peer.id, Rules: []cmn.L7RuleArg{{
					Position: 1, Action: cmn.L7ActionArg{Kind: cmn.L7ActReject, Reject: &cmn.L7RejectArg{StatusCode: 403}},
				}}}
				_, err := na.NetL7PolicyAdd(p)
				if err == nil || err.Error() != l7Error || l7PolReg[p.Id] != nil {
					t.Fatalf("attach after protected rule: %v", err)
				}
				return
			}
			if tc.name == "l7-first" {
				l7MarkAttached(vip, port, "tcp")
				t.Cleanup(func() { l7ClearAttached(vip, port, "tcp") })
			}
			s := cmn.LbServiceArg{ServIP: vip, ServPort: port, Proto: "tcp", Mode: cmn.LBModeFullProxy, HostUrl: "managed.example.test",
				PathPrefix: "/mcp", PathMatchMode: "exact", ApiKeyAuth: "jwt", JwtAuthProfile: "jwt",
				MCPProtocolVersion: cmn.MCPManagedProtocolVersion, MCPProfile: "profile"}
			if tc.update != nil {
				tc.update(&s)
			}
			_, err := na.NetLbRuleAdd(&cmn.LbRuleMod{Serv: s, Eps: []cmn.LbEndPointArg{{EpIP: "192.0.2.7", EpPort: 80, Weight: 1}}})
			var argument *cmn.RuleArgumentError
			if !errors.As(err, &argument) || !strings.Contains(err.Error(), tc.want) ||
				len(rules.tables[RtLB].eMap) != 1 || rules.tables[RtLB].eMap[peer.tuples.ruleKey()] != peer {
				t.Fatalf("wanted typed %q with unchanged table, got %v", tc.want, err)
			}
		})
	}
}

func TestMCPConfig1ProfileReplacePresenceAndPrerequisites(t *testing.T) {
	prior := &ruleEnt{mcpProtocolVersion: cmn.MCPManagedProtocolVersion, mcpProfile: "prior"}
	for _, tc := range []struct {
		name                            string
		protocol                        cmn.MCPVersion
		profile                         cmn.MCPProfileName
		protocolPresent, profilePresent bool
		want                            string
	}{
		{"omit", "", "", false, false, ""},
		{"name", "", "replacement", false, true, ""},
		{"empty", "", "", false, true, "mcp_profile is required for mcp_protocol_version 2025-11-25"},
		{"protocol-precedence", cmn.MCPStatelessProtocolVersion, "", true, true, "mcp_protocol_version is immutable; delete and recreate the rule to change transport mode"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := cmn.LbServiceArg{Mode: cmn.LBModeFullProxy, Proto: "tcp", MCPProtocolVersion: tc.protocol,
				MCPProtocolVersionPresent: tc.protocolPresent, MCPProfile: tc.profile, MCPProfilePresent: tc.profilePresent}
			err := resolveMCPService(&s, prior)
			if tc.want != "" {
				if err == nil || err.Error() != tc.want {
					t.Fatalf("want %q: %v", tc.want, err)
				}
				return
			}
			want := prior.mcpProfile
			if tc.profilePresent {
				want = tc.profile
			}
			if err != nil || s.MCPProfile != want || s.MCPProtocolVersion != cmn.MCPManagedProtocolVersion {
				t.Fatalf("resolved profile=%q protocol=%q: %v", s.MCPProfile, s.MCPProtocolVersion, err)
			}
		})
	}
}

func TestMCPConfig1ReferenceAndCredentialErrors(t *testing.T) {
	na := mcpTestConfig(t, listenerTestTable())
	t.Cleanup(snapshot.SetNodeSecretForTest(bytes.Repeat([]byte{64}, 32)))
	p := mcpProviderFixture("provider")
	if err := na.NetMCPAuthzProviderPut(p, false); err != nil {
		t.Fatal(err)
	}
	bearer := "synthetic-credential-fixture"
	c := cmn.MCPCredentialWrite{Name: "credential", Type: cmn.MCPCredentialBearer, Bearer: &bearer}
	if err := na.NetMCPCredentialPut(c); err != nil {
		t.Fatal(err)
	}
	profile := cmn.MCPProfileConfig{Name: "profile", AuthzProvider: p.Name, Resource: "resource", UpstreamCredential: c.Name}
	if err := na.NetMCPProfilePut(profile); err != nil {
		t.Fatal(err)
	}
	other := profile
	other.Name, other.Resource = "other", "other"
	if err := na.NetMCPProfilePut(other); err != nil {
		t.Fatal(err)
	}
	profilesBefore, _ := na.NetMCPProfileList()
	credBefore, _ := na.NetMCPCredentialList()
	for _, tc := range []struct {
		name, want string
		run        func() error
	}{
		{"audience", `jwt_auth_profile "jwt" audiences must include provider audience "other"`, func() error { v := p; v.Audience = "other"; return na.NetMCPAuthzProviderPut(v, false) }},
		{"missing-jwt", `jwt_auth_profile "other" does not exist`, func() error { v := p; v.JWTAuthProfile = "other"; return na.NetMCPAuthzProviderPut(v, false) }},
		{"jwt-replace", `jwt_auth_profile "jwt" would invalidate MCP authorization provider "provider"`, func() error {
			_, err := na.NetJWTAuthProfileAdd(&cmn.JWTAuthProfileMod{Name: "jwt", Audiences: []string{p.Audience}, AuthorizationPassthrough: true})
			return err
		}},
		{"lower-cap", `max_resources: provider "provider" already has 2 MCP profiles`, func() error { v := p; v.MaxResources = 1; return na.NetMCPAuthzProviderPut(v, false) }},
		{"provider-in-use", `mcpauthzprovider "provider" is referenced by one or more MCP profiles`, func() error { return na.NetMCPAuthzProviderDelete(p.Name) }},
		{"credential-in-use", `mcpupstreamcredential "credential" is referenced by one or more MCP profiles`, func() error { return na.NetMCPCredentialDelete(c.Name) }},
		{"missing-provider", `authz_provider "missing" does not exist`, func() error { v := profile; v.AuthzProvider = "missing"; return na.NetMCPProfilePut(v) }},
		{"missing-credential", `upstream_credential "missing" does not exist`, func() error { v := profile; v.UpstreamCredential = "missing"; return na.NetMCPProfilePut(v) }},
		{"duplicate-different", `resource "resource" on authz_provider "provider" already uses a different upstream_credential`, func() error {
			v := other
			v.Resource, v.UpstreamCredential = profile.Resource, ""
			return na.NetMCPProfilePut(v)
		}},
		{"explicit-empty-bearer", "bearer must not be empty", func() error { v := c; v.Bearer = new(string); return na.NetMCPCredentialPut(v) }},
		{"bearer-whitespace", "bearer must be at most 4096 bytes and must not contain whitespace or control characters", func() error { v := c; value := "invalid value"; v.Bearer = &value; return na.NetMCPCredentialPut(v) }},
		{"required-on-create", "bearer is required", func() error { v := c; v.Name = "new"; v.Bearer = nil; return na.NetMCPCredentialPut(v) }},
		{"forbidden-static-scope", `scope is not valid for credential type "static-bearer"`, func() error { v := c; v.Scope = new(string); return na.NetMCPCredentialPut(v) }},
		{"oauth-required-secret", "client_secret is required", func() error {
			v := c
			v.Type = cmn.MCPCredentialOAuth
			v.Bearer = nil
			endpoint, id := "https://example.test/token", "fixture"
			v.TokenEndpoint = &endpoint
			v.ClientID = &id
			return na.NetMCPCredentialPut(v)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.run(); err == nil || err.Error() != tc.want {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
			profiles, _ := na.NetMCPProfileList()
			credentials, _ := na.NetMCPCredentialList()
			if !reflect.DeepEqual(profilesBefore, profiles) || !reflect.DeepEqual(credBefore, credentials) {
				t.Fatal("rejected update changed readback")
			}
		})
	}
	c.Bearer = nil
	if err := na.NetMCPCredentialPut(c); err != nil {
		t.Fatal(err)
	}
	postOmit, _ := na.NetMCPCredentialList()
	if !reflect.DeepEqual(credBefore, postOmit) {
		t.Fatal("same-type omission changed credential state")
	}
	alias := profile
	alias.Name = "alias"
	if err := na.NetMCPProfilePut(alias); err != nil {
		t.Fatal(fmt.Errorf("same-resource and credential alias: %w", err))
	}
}

func TestMCPConfig1CredentialTypeFieldMatrix(t *testing.T) {
	na := mcpTestConfig(t, listenerTestTable())
	t.Cleanup(snapshot.SetNodeSecretForTest(bytes.Repeat([]byte{83}, 32)))
	empty := ""
	for _, row := range []struct {
		field string
		set   func(*cmn.MCPCredentialWrite)
	}{
		{"token_endpoint", func(c *cmn.MCPCredentialWrite) { c.TokenEndpoint = &empty }},
		{"client_id", func(c *cmn.MCPCredentialWrite) { c.ClientID = &empty }},
		{"client_secret", func(c *cmn.MCPCredentialWrite) { c.ClientSecret = &empty }},
		{"scope", func(c *cmn.MCPCredentialWrite) { c.Scope = &empty }},
		{"ca_path", func(c *cmn.MCPCredentialWrite) { c.CAPath = &empty }},
	} {
		t.Run("static-"+row.field, func(t *testing.T) {
			c := cmn.MCPCredentialWrite{Name: "fixture", Type: cmn.MCPCredentialBearer}
			row.set(&c)
			want := fmt.Sprintf("%s is not valid for credential type %q", row.field, c.Type)
			if err := na.NetMCPCredentialPut(c); err == nil || err.Error() != want {
				t.Fatalf("want %q: %v", want, err)
			}
		})
	}
	for _, row := range []struct {
		name, want string
		set        func(*cmn.MCPCredentialWrite)
	}{
		{"wrong-type", "type must be oauth2-client-credentials or static-bearer", func(c *cmn.MCPCredentialWrite) { c.Type = "other" }},
		{"bearer", `bearer is not valid for credential type "oauth2-client-credentials"`, func(c *cmn.MCPCredentialWrite) { c.Bearer = &empty }},
		{"endpoint", "token_endpoint is required", func(c *cmn.MCPCredentialWrite) { c.TokenEndpoint = nil }},
		{"client-id", "client_id is required", func(c *cmn.MCPCredentialWrite) { c.ClientID = nil }},
		{"empty-secret", "client_secret must not be empty", func(c *cmn.MCPCredentialWrite) { c.ClientSecret = &empty }},
	} {
		t.Run("oauth-"+row.name, func(t *testing.T) {
			endpoint, id := "https://example.test/token", "fixture"
			c := cmn.MCPCredentialWrite{Name: "fixture", Type: cmn.MCPCredentialOAuth, TokenEndpoint: &endpoint, ClientID: &id}
			row.set(&c)
			if err := na.NetMCPCredentialPut(c); err == nil || err.Error() != row.want {
				t.Fatalf("want %q: %v", row.want, err)
			}
		})
	}
	rows, err := na.NetMCPCredentialList()
	if err != nil || len(rows) != 0 {
		t.Fatalf("invalid requests published a credential: %v", err)
	}
}

func TestMCPConfig3CredentialRestoreSameKeyAndMetadata(t *testing.T) {
	na := mcpTestConfig(t, listenerTestTable())
	t.Cleanup(snapshot.SetNodeSecretForTest(bytes.Repeat([]byte{84}, 32)))
	sealed, err := snapshot.EncryptPlaintextSecretValue("synthetic-restore-fixture")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, ciphertext, state string
		digest                  bool
	}{
		{"same-key", sealed, cmn.MCPReady, true},
		{"metadata-only", "", cmn.MCPSecretRequired, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := cmn.MCPCredentialConfig{MCPCredentialMetadata: cmn.MCPCredentialMetadata{Name: "fixture", Type: cmn.MCPCredentialBearer}, SealedSecret: tc.ciphertext}
			if err := na.NetMCPCredentialRestore(c); err != nil {
				t.Fatal(err)
			}
			read, err := na.NetMCPCredentialList()
			if err != nil || len(read) != 1 || read[0].State != tc.state || (len(read[0].SecretDigest) == 16) != tc.digest {
				t.Fatalf("wrong state or digest: %v", err)
			}
			first, err := na.NetMCPCredentialCapture()
			if err != nil || len(first) != 1 || first[0] != c {
				t.Fatalf("capture differs from desired credential: %v", err)
			}
			second, err := na.NetMCPCredentialCapture()
			if err != nil || !reflect.DeepEqual(first, second) {
				t.Fatalf("nondeterministic capture: %v", err)
			}
		})
	}
}

func TestMCPConfig1InheritedManagedReplacement(t *testing.T) {
	const vip = "192.0.2.8"
	peer := listenerTestRule(listenerTestTuples(vip, 8443, "prior.example.test", "/mcp", ""), cmn.LBModeFullProxy, listenerTLS{})
	peer.tuples.pathMatchMode = "exact"
	peer.id, peer.apiKeyAuth, peer.jwtAuthProfile = "fixture-rule", "jwt", "jwt"
	peer.mcpProtocolVersion, peer.mcpProfile = cmn.MCPManagedProtocolVersion, "fixture"
	peer.fcMaxQueueDepth = 1
	rules := listenerTestTable(peer)
	na := mcpTestConfig(t, rules)
	provider := mcpProviderFixture("provider")
	if err := na.NetMCPAuthzProviderPut(provider, false); err != nil {
		t.Fatal(err)
	}
	if err := na.NetMCPProfilePut(cmn.MCPProfileConfig{Name: "fixture", AuthzProvider: provider.Name, Resource: "fixture"}); err != nil {
		t.Fatal(err)
	}
	s := cmn.LbServiceArg{ServIP: vip, ServPort: 8443, Proto: "tcp", Mode: cmn.LBModeFullProxy,
		HostUrl: "prior.example.test", PathPrefix: "/mcp", PathMatchMode: "exact"}
	if rules.GetLBRuleByServArgs(s) != peer {
		t.Fatal("fixture does not identify the stored rule")
	}
	for _, tc := range []struct {
		wait uint32
		want string
	}{
		{10000, "not yet available"},
		{10001, "mcp_profile requires fc_max_queue_wait_ms to be at most 10000 when flow control is enabled"},
	} {
		t.Run(fmt.Sprint(tc.wait), func(t *testing.T) {
			peer.fcMaxQueueWaitMs = tc.wait
			_, err := na.NetLbRuleAdd(&cmn.LbRuleMod{Serv: s, Eps: []cmn.LbEndPointArg{{EpIP: "192.0.2.9", EpPort: 80, Weight: 1}}})
			if err == nil || err.Error() != tc.want || rules.GetLBRuleByServArgs(s) != peer || peer.fcMaxQueueWaitMs != tc.wait ||
				peer.mcpProfile != "fixture" || peer.apiKeyAuth != "jwt" || peer.jwtAuthProfile != "jwt" {
				t.Fatalf("inherited managed replace did not preserve the prior rule: %v", err)
			}
		})
	}
}

func TestMCPConfig1ProfileCounterExhaustion(t *testing.T) {
	na := mcpTestConfig(t, listenerTestTable())
	p := mcpProviderFixture("provider")
	if err := na.NetMCPAuthzProviderPut(p, false); err != nil {
		t.Fatal(err)
	}
	profile := cmn.MCPProfileConfig{Name: "fixture", AuthzProvider: p.Name, Resource: "fixture"}
	if err := na.NetMCPProfilePut(profile); err != nil {
		t.Fatal(err)
	}
	row := mh.MCPConfig.profiles[profile.Name]
	row.Version = math.MaxInt64
	mh.MCPConfig.profiles[profile.Name] = row
	mh.MCPConfig.lastProfileID = math.MaxUint32
	updated := profile
	updated.Description = "rejected"
	if err := na.NetMCPProfilePut(updated); err == nil || err.Error() != `mcpprofile "fixture" version space exhausted` {
		t.Fatalf("version exhausted: %v", err)
	}
	updated.Name = "new"
	if err := na.NetMCPProfilePut(updated); err == nil || err.Error() != "mcpprofile id space exhausted" {
		t.Fatalf("ID exhausted: %v", err)
	}
	got, err := na.NetMCPProfileList()
	if err != nil || len(got) != 1 || got[0].Version != row.Version || got[0].ID != row.ID || got[0].Description != "" {
		t.Fatalf("failed allocation modified the previous profile: %v", err)
	}
}
