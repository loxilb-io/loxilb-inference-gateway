package snapshot

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
)

func followupMCPDomains() Domains {
	d := sampleDocument().Domains
	return Domains{JWTAuthProfile: d.JWTAuthProfile, MCPAuthzProvider: d.MCPAuthzProvider,
		MCPCredential: d.MCPCredential, MCPProfile: d.MCPProfile}
}

func TestMCPConfig3PartialRestoreDependencies(t *testing.T) {
	for _, tc := range []struct {
		name   string
		domain string
		remove bool
		want   string
	}{
		{"retained-provider-and-credential", DomainMCPProfile, false, ""},
		{"replace-referenced-provider", DomainMCPAuthzProvider, false, ""},
		{"replace-referenced-credential", DomainMCPCredential, false, ""},
		{"remove-referenced-provider", DomainMCPAuthzProvider, true, "authz_provider"},
		{"remove-referenced-credential", DomainMCPCredential, true, "upstream_credential"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newMockHooks()
			d := followupMCPDomains()
			h.jwtProfs = slices.Clone(d.JWTAuthProfile)
			provider, credential, profile := d.MCPAuthzProvider[0], d.MCPCredential[0], d.MCPProfile[0]
			h.mcpProviders = []cmn.MCPAuthzProviderRead{{MCPAuthzProviderConfig: provider}}
			h.mcpCredentials = []cmn.MCPCredentialConfig{credential}
			h.mcpProfiles = []cmn.MCPProfileRead{{MCPProfileConfig: profile}}
			doc := NewDocument("fixture", "fixture", TriggerManual)
			doc.IncludedDomains = []string{tc.domain}
			if !tc.remove {
				switch tc.domain {
				case DomainMCPProfile:
					profile.Description = "replacement"
					doc.Domains.MCPProfile = []cmn.MCPProfileConfig{profile}
				case DomainMCPAuthzProvider:
					provider.SnapshotTTL = 0
					doc.Domains.MCPAuthzProvider = []cmn.MCPAuthzProviderConfig{provider}
				case DomainMCPCredential:
					doc.Domains.MCPCredential = []cmn.MCPCredentialConfig{credential}
				}
			}
			result, err := newTestEngine(h, t.TempDir()).Restore(encodeDoc(t, doc), RestoreOptions{Mode: ModeCommit})
			if err != nil {
				t.Fatal(err)
			}
			if tc.want != "" {
				if len(result.Errors) != 1 || !strings.Contains(result.Errors[0], tc.want) || firstMutatingCall(h.Calls) != "" {
					t.Fatalf("wanted pre-mutation dependency refusal, got %+v", result)
				}
				return
			}
			if result.Result != ResultOK || len(h.mcpProviders) != 1 || len(h.mcpCredentials) != 1 || len(h.mcpProfiles) != 1 ||
				!reflect.DeepEqual(h.mcpProviders[0].MCPAuthzProviderConfig, provider) ||
				!reflect.DeepEqual(h.mcpCredentials[0], credential) || !reflect.DeepEqual(h.mcpProfiles[0].MCPProfileConfig, profile) {
				t.Fatalf("partial restore lost retained or replaced state: %+v", result)
			}
			for _, call := range h.Calls {
				if strings.HasPrefix(call, "NetMCPAuthzProviderDelete:") || strings.HasPrefix(call, "NetMCPCredentialDelete:") {
					t.Fatalf("dependent object was transiently detached: %s", call)
				}
			}
		})
	}
}

func TestMCPConfig3ListenerDiagnosticsBeforePublication(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		modify       func(*Document)
	}{
		{"later-missing-profile", `mcp_profile "missing" does not exist`, func(doc *Document) { doc.Domains.LoadBalancer[1].Serv.MCPProfile = "missing" }},
		{"different-provider", "mcp_profile: peer-rule shares this listener with a different authz_provider; all mcp_profile rules on a listener must use one provider", func(doc *Document) {
			p := doc.Domains.MCPAuthzProvider[0]
			p.Name = "different"
			doc.Domains.MCPAuthzProvider = append(doc.Domains.MCPAuthzProvider, p)
			v := doc.Domains.MCPProfile[0]
			v.Name, v.AuthzProvider = "different", "different"
			doc.Domains.MCPProfile = append(doc.Domains.MCPProfile, v)
			doc.Domains.LoadBalancer[1].Serv.MCPProfile = "different"
		}},
		{"retained-l7-policy", "mcp_profile cannot share a listener with an attached L7 policy", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, boot := range []bool{false, true} {
				h := newMockHooks()
				d := NewDocument("fixture", "fixture", TriggerManual)
				d.IncludedDomains = []string{DomainJWTAuthProfile, DomainMCPAuthzProvider, DomainMCPCredential, DomainMCPProfile, DomainLoadBalancer}
				d.Domains = followupMCPDomains()
				s := cmn.LbServiceArg{Id: "primary-rule", ServIP: "192.0.2.10", ServPort: 8443, Proto: "tcp", Mode: cmn.LBModeFullProxy,
					HostUrl: "first.example.test", PathPrefix: "/mcp", PathMatchMode: "exact", ApiKeyAuth: "jwt", JwtAuthProfile: "kc-main",
					MCPProtocolVersion: cmn.MCPManagedProtocolVersion, MCPProfile: "profile-fixture", RestoreReplay: true, BootReplay: boot}
				peer := s
				peer.Id, peer.HostUrl = "peer-rule", "second.example.test"
				d.Domains.LoadBalancer = []cmn.LbRuleMod{{Serv: s}, {Serv: peer}}
				if tc.modify != nil {
					tc.modify(d)
				} else {
					h.l7Pols = []cmn.L7PolicyArg{{Id: "policy", LbId: peer.Id}}
				}
				if !boot {
					h.lbRules = []cmn.LbRuleMod{{Serv: cmn.LbServiceArg{Id: "prior", ServIP: "192.0.2.20", ServPort: 443, Proto: "tcp"}}}
				}
				prior := slices.Clone(h.lbRules)
				result, err := newTestEngine(h, t.TempDir()).Restore(encodeDoc(t, d), RestoreOptions{Mode: ModeCommit, Boot: boot})
				want := []string{`loadbalancer listener "192.0.2.10|8443|tcp": ` + tc.reason}
				if err != nil || !slices.Equal(result.Errors, want) || firstMutatingCall(h.Calls) != "" || !reflect.DeepEqual(h.lbRules, prior) {
					t.Fatalf("boot=%t wanted %v and unchanged rule state, got %+v (%v)", boot, want, result, err)
				}
			}
		})
	}
}
