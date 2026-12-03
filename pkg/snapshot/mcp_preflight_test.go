package snapshot

import (
	"slices"
	"strings"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
)

func TestMCPConfig3ProtectedRestoreNeverPublishes(t *testing.T) {
	for _, boot := range []bool{false, true} {
		for _, reverse := range []bool{false, true} {
			for _, mixed := range []bool{false, true} {
				h := newMockHooks()
				doc := sampleDocument()
				doc.IncludedDomains = []string{DomainJWTAuthProfile, DomainMCPAuthzProvider, DomainMCPCredential, DomainMCPProfile, DomainLoadBalancer}
				d := doc.Domains
				doc.Domains = Domains{JWTAuthProfile: d.JWTAuthProfile, MCPAuthzProvider: d.MCPAuthzProvider,
					MCPCredential: d.MCPCredential, MCPProfile: d.MCPProfile}
				s := cmn.LbServiceArg{ServIP: "192.0.2.10", ServPort: 8443, Proto: "tcp", Mode: cmn.LBModeFullProxy,
					HostUrl: "first.example.test", PathPrefix: "/mcp", PathMatchMode: "exact", ApiKeyAuth: "jwt",
					JwtAuthProfile: "kc-main", MCPProtocolVersion: cmn.MCPManagedProtocolVersion, MCPProfile: "profile-fixture"}
				peer := s
				peer.HostUrl, peer.Id = "second.example.test", "second-rule"
				want := "not yet available"
				if mixed {
					peer.MCPProfile, peer.MCPProtocolVersion = "", ""
					want = "all FullProxy rules on a listener must set mcp_profile or none may set it"
				}
				doc.Domains.LoadBalancer = []cmn.LbRuleMod{{Serv: s}, {Serv: peer}}
				if reverse {
					slices.Reverse(doc.Domains.LoadBalancer)
				}
				if !boot {
					h.lbRules = []cmn.LbRuleMod{{Serv: cmn.LbServiceArg{ServIP: "192.0.2.20", ServPort: 443, Proto: "tcp"}}}
				}
				result, err := newTestEngine(h, t.TempDir()).Restore(encodeDoc(t, doc), RestoreOptions{Mode: ModeCommit, Boot: boot})
				if err != nil || len(result.Errors) != 1 ||
					!strings.HasPrefix(result.Errors[0], `loadbalancer listener "192.0.2.10|8443|tcp": `) ||
					!strings.Contains(result.Errors[0], want) {
					t.Fatalf("boot=%t reverse=%t mixed=%t: %+v %v", boot, reverse, mixed, result, err)
				}
				if call := firstMutatingCall(h.Calls); call != "" {
					t.Fatalf("preflight reached mutation: %s", call)
				}
				if boot && len(h.lbRules) != 0 || !boot && (len(h.lbRules) != 1 || h.lbRules[0].Serv.ServIP != "192.0.2.20") {
					t.Fatal("protected cohort published or prior live rule lost")
				}
			}
		}
	}
}

func TestMCPConfig3DomainOrderAndNullField(t *testing.T) {
	names := entryNames(ApplyOrder())
	want := []string{DomainJWTAuthProfile, DomainMCPAuthzProvider, DomainMCPCredential, DomainMCPProfile, DomainLoadBalancer}
	last := -1
	for _, name := range want {
		i := slices.Index(names, name)
		if i <= last {
			t.Fatalf("apply order %v", names)
		}
		last = i
	}
	deletion := entryNames(DeleteOrder())
	last = -1
	slices.Reverse(want)
	for _, name := range want {
		i := slices.Index(deletion, name)
		if i <= last {
			t.Fatalf("deletion order %v", deletion)
		}
		last = i
	}
	raw := encodeDoc(t, sampleDocument())
	raw = []byte(strings.Replace(string(raw), `"serviceArguments":{`, `"serviceArguments":{"mcp_profile":null,`, 1))
	if _, err := Decode(strings.NewReader(string(raw))); err == nil || !strings.Contains(err.Error(), "mcp_profile must not be null") {
		t.Fatalf("snapshot accepted null profile: %v", err)
	}
}
