package loxinet

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
	"github.com/loxilb-io/loxilb/pkg/snapshot"
)

func mcpTestConfig(t *testing.T, rules *RuleH) *NetAPIStruct {
	t.Helper()
	old, oldZone, oldJWT := mh.MCPConfig, mh.zr, mh.JWTAuthProfiles
	t.Cleanup(func() { mh.MCPConfig, mh.zr, mh.JWTAuthProfiles = old, oldZone, oldJWT })
	mh.MCPConfig = mcpConfig{
		providers:   make(map[string]cmn.MCPAuthzProviderConfig),
		profiles:    make(map[string]cmn.MCPProfileRead),
		credentials: make(map[string]cmn.MCPCredentialConfig),
	}
	mh.zr = &Zone{Rules: rules}
	mh.JWTAuthProfiles = &JWTAuthProfileH{profiles: map[string]cmn.JWTAuthProfileMod{
		"jwt": {Name: "jwt", Audiences: []string{"test-audience"}},
	}}
	return &NetAPIStruct{}
}

func mcpProviderFixture(name string) cmn.MCPAuthzProviderConfig {
	p := cmn.DefaultMCPAuthzProvider()
	p.Name, p.JWTAuthProfile, p.Audience = name, "jwt", "test-audience"
	p.ResourceServer, p.TokenEndpoint = "fixture-api", "https://idp.example.test:9443/token?template=fixture"
	return p
}

func TestMCPConfig1ResourceLifecycle(t *testing.T) {
	na := mcpTestConfig(t, listenerTestTable())
	p := mcpProviderFixture("provider")
	p.SnapshotTTL = 0
	p.MaxResources = 1
	if err := na.NetMCPAuthzProviderPut(p, false); err != nil {
		t.Fatal(err)
	}
	got, err := na.NetMCPAuthzProviderList()
	if err != nil || len(got) != 1 || got[0].SnapshotTTL != 0 || got[0].State != cmn.MCPReady {
		t.Fatalf("provider readback did not preserve explicit zero and state: %v", err)
	}
	profile := cmn.MCPProfileConfig{Name: "profile", AuthzProvider: p.Name, Resource: "fixture", ToolScopes: map[string]string{"lookup": "read"}}
	for i := 0; i < 2; i++ {
		if err := na.NetMCPProfilePut(profile); err != nil {
			t.Fatal(err)
		}
	}
	first, _ := na.NetMCPProfileList()
	other := profile
	other.Name, other.Resource = "other", "other"
	if err := na.NetMCPProfilePut(other); err == nil || err.Error() != `authz_provider "provider" exceeds max_resources (1)` {
		t.Fatalf("provider limit: %v", err)
	}
	if err := na.NetMCPAuthzProviderDelete(p.Name); err == nil {
		t.Fatal("deleted referenced provider")
	}
	if _, err := na.NetJWTAuthProfileDel(p.JWTAuthProfile); err == nil {
		t.Fatal("deleted referenced JWT profile")
	}
	if err := na.NetMCPProfileDelete(profile.Name); err != nil {
		t.Fatal(err)
	}
	if err := na.NetMCPProfilePut(profile); err != nil {
		t.Fatal(err)
	}
	second, _ := na.NetMCPProfileList()
	if first[0].Version != 2 || second[0].Version != 1 || first[0].ID == second[0].ID {
		t.Fatal("profile versions or ID reuse violated")
	}
}

func TestMCPConfig1ProtectedRuleRefusal(t *testing.T) {
	R := listenerTestTable()
	na := mcpTestConfig(t, R)
	p := mcpProviderFixture("provider")
	if err := na.NetMCPAuthzProviderPut(p, false); err != nil {
		t.Fatal(err)
	}
	if err := na.NetMCPProfilePut(cmn.MCPProfileConfig{Name: "profile", AuthzProvider: p.Name, Resource: "fixture"}); err != nil {
		t.Fatal(err)
	}
	serv := cmn.LbServiceArg{ServIP: "192.0.2.1", ServPort: 8443, Proto: "tcp", Mode: cmn.LBModeFullProxy,
		HostUrl: "mcp.example.test", PathPrefix: "/mcp", PathMatchMode: "exact", ApiKeyAuth: "jwt", JwtAuthProfile: "jwt",
		MCPProtocolVersion: cmn.MCPManagedProtocolVersion, MCPProfile: "profile"}
	eps := []cmn.LbEndPointArg{{EpIP: "192.0.2.2", EpPort: 80, Weight: 1}}
	for _, replay := range []bool{false, true} {
		serv.RestoreReplay, serv.BootReplay = replay, replay
		_, err := na.NetLbRuleAdd(&cmn.LbRuleMod{Serv: serv, Eps: eps})
		if err == nil || err.Error() != "not yet available" || len(R.tables[RtLB].eMap) != 0 {
			t.Fatalf("replay=%t: availability or atomicity mismatch: %v", replay, err)
		}
	}
}

func TestMCPConfig3CredentialCAAndSecretPrecedence(t *testing.T) {
	na := mcpTestConfig(t, listenerTestTable())
	reset := snapshot.SetNodeSecretForTest(bytes.Repeat([]byte{31}, 32))
	t.Cleanup(reset)
	const fixture = "enc:v1:synthetic-prefix-literal"
	foreign, err := snapshot.EncryptPlaintextSecretValue(fixture)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(snapshot.SetNodeSecretForTest(bytes.Repeat([]byte{47}, 32)))
	ca := filepath.Join(t.TempDir(), "ca.pem")
	p := mcpProviderFixture("provider")
	p.CAPath = ca
	if err := na.NetMCPAuthzProviderPut(p, false); err == nil {
		t.Fatal("write accepted missing CA")
	}
	if err := na.NetMCPAuthzProviderPut(p, true); err != nil {
		t.Fatal(err)
	}
	c := cmn.MCPCredentialConfig{MCPCredentialMetadata: cmn.MCPCredentialMetadata{
		Name: "credential", Type: cmn.MCPCredentialOAuth, TokenEndpoint: p.TokenEndpoint, ClientID: "fixture", CAPath: ca,
	}, SealedSecret: foreign}
	if err := na.NetMCPCredentialRestore(c); err != nil {
		t.Fatal(err)
	}
	if err := na.NetMCPProfilePut(cmn.MCPProfileConfig{Name: "profile", AuthzProvider: p.Name,
		Resource: "fixture", UpstreamCredential: c.Name}); err != nil {
		t.Fatal(err)
	}
	check := func(want, providerState string, digest bool) {
		t.Helper()
		rows, err := na.NetMCPCredentialList()
		if err != nil || len(rows) != 1 || rows[0].State != want || (len(rows[0].SecretDigest) == 16) != digest {
			t.Fatalf("expected %s with digest=%t: %v", want, digest, err)
		}
		raw, _ := json.Marshal(rows)
		for _, key := range []string{"sealed_secret", "client_secret", "bearer", fixture} {
			if bytes.Contains(raw, []byte(key)) {
				t.Fatal("GET exposed credential material")
			}
		}
		providers, _ := na.NetMCPAuthzProviderList()
		if len(providers) != 1 || providers[0].State != providerState {
			t.Fatal("provider CA state missing")
		}
		profiles, _ := na.NetMCPProfileList()
		if len(profiles) != 1 || profiles[0].UpstreamCredential != c.Name {
			t.Fatal("profile reference was lost")
		}
	}
	check(cmn.MCPCAUnavailable, cmn.MCPCAUnavailable, false)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	check(cmn.MCPSecretRequired, cmn.MCPReady, false)
	s := fixture
	w := cmn.MCPCredentialWrite{Name: c.Name, Type: c.Type, TokenEndpoint: &c.TokenEndpoint, ClientID: &c.ClientID, CAPath: &ca}
	if err := na.NetMCPCredentialPut(w); err != nil {
		t.Fatal(err)
	}
	check(cmn.MCPSecretRequired, cmn.MCPReady, false)
	w.ClientSecret = &s
	if err := na.NetMCPCredentialPut(w); err != nil {
		t.Fatal(err)
	}
	check(cmn.MCPReady, cmn.MCPReady, true)
	stored, _ := na.NetMCPCredentialCapture()
	plain, err := snapshot.DecryptSecretValue(stored[0].SealedSecret)
	if err != nil || plain != s || stored[0].SealedSecret == s {
		t.Fatal("prefix literal not sealed")
	}
	for _, invalid := range []string{"synthetic-plaintext", "enc:v1:invalid"} {
		c.SealedSecret = invalid
		if err := na.NetMCPCredentialRestore(c); err == nil {
			t.Fatal("accepted invalid snapshot secret")
		}
	}
}

func TestMCPConfig5ProjectedRuleReferences(t *testing.T) {
	const vip = "192.0.2.1"
	one := listenerTestRule(listenerTestTuples(vip, 8443, "one.example.test", "/mcp", ""), cmn.LBModeFullProxy, listenerTLS{})
	two := listenerTestRule(listenerTestTuples(vip, 8443, "two.example.test", "/mcp", ""), cmn.LBModeFullProxy, listenerTLS{})
	one.id, two.id = "rule-1", "rule-2"
	one.jwtAuthProfile, two.jwtAuthProfile = "jwt", "jwt"
	one.mcpProtocolVersion, two.mcpProtocolVersion = cmn.MCPManagedProtocolVersion, cmn.MCPManagedProtocolVersion
	rules := listenerTestTable(one, two)
	na := mcpTestConfig(t, rules)
	for _, name := range []string{"provider-a", "provider-b"} {
		if err := na.NetMCPAuthzProviderPut(mcpProviderFixture(name), false); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []cmn.MCPProfileConfig{
		{Name: "profile-a", AuthzProvider: "provider-a", Resource: "one"},
		{Name: "profile-b", AuthzProvider: "provider-a", Resource: "two"},
		{Name: "profile-c", AuthzProvider: "provider-b", Resource: "three"},
	} {
		if err := na.NetMCPProfilePut(p); err != nil {
			t.Fatal(err)
		}
	}
	one.mcpProfile, two.mcpProfile = "profile-a", "profile-a"
	profiles, err := na.NetMCPProfileList()
	if err != nil || len(profiles) != 3 || profiles[0].ID == 0 || profiles[1].ID == 0 {
		t.Fatalf("profile identities unavailable: %v", err)
	}
	idA, idB := profiles[0].ID, profiles[1].ID
	bindingIDs := map[string]uint32{one.id: idA, two.id: idA}
	assertProjection := func(wantOne, wantTwo uint32, wantA, wantB []string) {
		t.Helper()
		rows, err := na.NetMCPProfileList()
		if err != nil || len(rows) != 3 || rows[0].ID != idA || rows[1].ID != idB || idA == idB ||
			!slices.Equal(rows[0].ReferencedBy, wantA) || !slices.Equal(rows[1].ReferencedBy, wantB) ||
			len(rows[2].ReferencedBy) != 0 || bindingIDs[one.id] != wantOne || bindingIDs[two.id] != wantTwo {
			t.Fatalf("unexpected references or identity: %v", err)
		}
	}
	assertProjection(idA, idA, []string{"rule-1", "rule-2"}, nil)
	// Fake publication projects a future validated replace without bypassing the
	// production P2 availability gate, which is tested independently.
	replace := func(rule *ruleEnt, name cmn.MCPProfileName) error {
		input := cmn.LbServiceArg{
			ServIP: vip, ServPort: 8443, Mode: cmn.LBModeFullProxy, Proto: "tcp",
			HostUrl: rule.tuples.path, PathPrefix: "/mcp", PathMatchMode: "exact",
			ApiKeyAuth: "jwt", JwtAuthProfile: "jwt", MCPProfile: name, MCPProfilePresent: true,
		}
		if err := resolveMCPService(&input, rule); err != nil {
			return err
		}
		next := mh.MCPConfig.profiles[string(input.MCPProfile)]
		if err := cmn.ValidateMCPPrerequisites(input, mh.MCPConfig.providers[next.AuthzProvider], false); err != nil {
			return err
		}
		if err := rules.mcpListenerConsistency(rule, &rule.tuples, input.MCPProfile); err != nil {
			return err
		}
		rule.mcpProfile = input.MCPProfile
		bindingIDs[rule.id] = next.ID
		return nil
	}
	if err := replace(one, "profile-b"); err != nil {
		t.Fatal(err)
	}
	assertProjection(idB, idA, []string{"rule-2"}, []string{"rule-1"})
	if err := replace(one, "profile-c"); err == nil {
		t.Fatal("mixed provider replace accepted")
	}
	assertProjection(idB, idA, []string{"rule-2"}, []string{"rule-1"})
	for _, name := range []string{"profile-a", "profile-b"} {
		if err := na.NetMCPProfileDelete(name); err == nil {
			t.Fatal("deleted referenced profile")
		}
	}
	if err := na.NetMCPProfileDelete("profile-c"); err != nil {
		t.Fatal(err)
	}
}
