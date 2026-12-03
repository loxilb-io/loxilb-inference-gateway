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

// Byte-golden on-disk snapshot fixtures, one per schema version
// (testdata/snapshot-v*.json). Two guarantees:
//
//  1. The CURRENT schema's golden must byte-equal Encode() of the pinned
//     fixture document -- any canonical-encoding drift (field order,
//     checksum recipe, added field) turns the diff into a reviewed,
//     deliberate `go test -run TestGolden -update` regeneration instead
//     of a silent format change that strands existing snapshot.json files.
//  2. OLDER schemas' goldens are decoded, checksum-verified, migrated and
//     dry-run-restored on every run -- the files a gateway wrote last year
//     must keep restoring on today's build.

package snapshot

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	cmn "github.com/loxilb-io/loxilb/common"
)

var updateGolden = flag.Bool("update", false, "regenerate golden snapshot fixtures in testdata/")

// goldenNodeSecret pins the node secret the golden fixture's encrypted
// secret values are computed under: the ciphertext is deterministic per
// (secret, plaintext), so the golden bytes stay stable -- and any
// accidental change to the encryption scheme or its key derivation
// breaks the golden comparison loudly.
var goldenNodeSecret = bytes.Repeat([]byte{0x42}, nodeSecretLen)

func goldenEncrypt(plain string) string {
	restore := SetNodeSecretForTest(goldenNodeSecret)
	defer restore()
	enc, err := EncryptSecretValue(plain)
	if err != nil {
		panic(err)
	}
	return enc
}

// goldenDocument is the deterministic fixture: pinned timestamp, pinned
// identity, at least one item in every domain (kvexactbinding included).
func goldenDocument() *Document {
	doc := sampleDocument()
	doc.CreatedAt = time.Date(2026, 9, 3, 0, 0, 0, 0, time.UTC)
	doc.GatewayVersion = "golden-fixture"
	doc.Hostname = "golden-host"
	// Pinned lineage position (schema 1.5+): the current golden encodes
	// the generation field the way a persisted snapshot.json carries it.
	doc.Generation = 7
	// Secret-bearing IPsec entries, 1.5 fixture only (legacyGoldenDocument
	// strips them): a persisted document carries these values in the
	// deterministic enc:v1 encoding, never plaintext.
	doc.Domains.IPsec.Tunnels = append(doc.Domains.IPsec.Tunnels, &cmn.IPsecTunnel{
		IPsecTunnelMod: cmn.IPsecTunnelMod{
			Name: "tun-psk", LocalIP: "3.3.3.3", RemoteIP: "4.4.4.4",
			AuthMode: "psk", PSK: goldenEncrypt("golden-psk-fixture"),
		},
	})
	doc.Domains.IPsec.Certificates = []cmn.IPsecCertificateMod{{
		Name: "ipsec-cert-1", CertificatePEM: "GOLDEN-CERT-PEM",
		PrivateKeyPEM: goldenEncrypt("GOLDEN-KEY-PEM"), Description: "golden ipsec cert",
	}}
	// One full set of the rule's admission and priority-band knobs, so the
	// cross-version path (decode, checksum, migrate, restore) carries the
	// 1.10-1.12 rule fields. Set here rather than in sampleDocument, whose
	// other users pin their own expectations of the rule.
	setGoldenRuleKnobs(&doc.Domains.LoadBalancer[0].Serv)
	return doc
}

func setGoldenRuleKnobs(s *cmn.LbServiceArg) {
	s.FcWakePolicy = "weighted"
	s.FcBandWeights = "8:3:1"
	s.FcBandMinSharePct = "0:20:0"
	s.FcCriticalReservePct = 10
	s.FcBandWaitMs = "500:2000:1000"
	s.FcBandQueuePct = "30:50:20"
	s.FcShedQueue = "on"
	s.FcTenantWake = "rr"
	s.FcLlmdHeaders = "on"
	s.AIDefaultReservation = "on"
	s.AIDefaultMaxTokens = 2000
	s.AIObjectiveStrict = true
}

// stripRuleKnobs clears the rule knobs a golden of the given schema does
// not carry. The priority-band knobs are 1.12 fields and the strict
// objective flag a 1.11 one. The default reservation pair is a 1.10 field,
// but the 1.10 golden was written before the fixture declared it and stays
// byte-identical; 1.11 is the first golden that carries it.
func stripRuleKnobs(doc *Document, schemaVersion string) {
	for i := range doc.Domains.LoadBalancer {
		s := &doc.Domains.LoadBalancer[i].Serv
		s.FcWakePolicy, s.FcBandWeights, s.FcBandMinSharePct = "", "", ""
		s.FcCriticalReservePct = 0
		s.FcBandWaitMs, s.FcBandQueuePct, s.FcShedQueue, s.FcTenantWake, s.FcLlmdHeaders = "", "", "", "", ""
		if schemaVersion == "1.11" {
			continue
		}
		s.AIObjectiveStrict = false
		s.AIDefaultReservation, s.AIDefaultMaxTokens = "", 0
	}
}

// legacyGoldenDocument reshapes the fixture into what a gateway of the
// given older schema actually wrote: no fields the schema predates, and
// the excluded_domains honesty list of that era.
// withoutDomain filters one domain name out of a coverage list.
func withoutDomain(names []string, drop string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		if n != drop {
			out = append(out, n)
		}
	}
	return out
}

func legacyGoldenDocument(schemaVersion string) *Document {
	doc := goldenDocument()
	doc.SchemaVersion = schemaVersion
	stripRuleKnobs(doc, schemaVersion)
	doc.Domains.MCPAuthzProvider = nil
	doc.Domains.MCPCredential = nil
	doc.Domains.MCPProfile = nil
	for _, name := range []string{DomainMCPAuthzProvider, DomainMCPCredential, DomainMCPProfile} {
		doc.IncludedDomains = withoutDomain(doc.IncludedDomains, name)
	}
	// bgppolicyassignment is a 1.12 domain -- every legacy schema predates
	// it, in content and in declared coverage alike.
	doc.Domains.BGPPolicyAssignment = nil
	doc.IncludedDomains = withoutDomain(doc.IncludedDomains, DomainBGPPolicyAssignment)
	if schemaVersion == "1.11" {
		// 1.11 had everything else current: netidentity, the JWT
		// priority class and the strict objective flag included.
		return doc
	}
	// netidentity is a 1.11 domain -- every legacy schema predates it, in
	// content and in declared coverage alike.
	doc.Domains.NetIdentity = nil
	doc.IncludedDomains = withoutDomain(doc.IncludedDomains, DomainNetIdentity)
	if schemaVersion == "1.10" {
		// 1.10 had everything else current.
		return doc
	}
	if schemaVersion == "1.9" {
		// 1.9 had everything current but the default reservation pair on
		// a load-balancer rule, which the fixture's rules do not declare.
		return doc
	}
	// halfclose's defaultMode is a 1.9 field -- every older schema that
	// carries the domain predates it.
	if doc.Domains.HalfClose != nil {
		hc := *doc.Domains.HalfClose
		hc.DefaultMode = ""
		doc.Domains.HalfClose = &hc
	}
	if schemaVersion == "1.8" {
		// 1.8 had everything else current.
		return doc
	}
	// auditsink is a 1.8 domain -- every legacy schema predates it, in
	// content and in declared coverage alike.
	doc.Domains.AuditSink = nil
	doc.IncludedDomains = withoutDomain(doc.IncludedDomains, DomainAuditSink)
	deps := doc.RecoveryDependencies[:0:0]
	for _, d := range doc.RecoveryDependencies {
		if d.Type != cmn.RecoveryDepAuditSinkFile {
			deps = append(deps, d)
		}
	}
	doc.RecoveryDependencies = deps
	if schemaVersion == "1.7" {
		// 1.7 had everything else current.
		return doc
	}
	// halfclose is a 1.7 domain -- every older schema predates it, in
	// content and in declared coverage alike.
	doc.Domains.HalfClose = nil
	doc.IncludedDomains = withoutDomain(doc.IncludedDomains, DomainHalfClose)
	if schemaVersion == "1.6" {
		// 1.6 had everything else current.
		return doc
	}
	// jwtauthprofile is a 1.6 domain -- every older schema predates it,
	// in content and in declared coverage alike.
	doc.Domains.JWTAuthProfile = nil
	doc.IncludedDomains = withoutDomain(doc.IncludedDomains, DomainJWTAuthProfile)
	if schemaVersion == "1.5" {
		// 1.5 had everything else current: the generation lineage field
		// and the encrypted IPsec secret entries included.
		return doc
	}
	doc.Generation = 0 // predates 1.5
	// The secret-bearing IPsec entries are a 1.5-fixture-only addition
	// (they landed with encrypted secret values on the 1.5 train).
	// Stripping them keeps the pre-1.5 fixture files byte-stable; it is
	// NOT schema history -- older gateways really did persist plaintext
	// PSKs, which is exactly the posture 1.5 ends.
	doc.Domains.IPsec.Tunnels = doc.Domains.IPsec.Tunnels[:1]
	doc.Domains.IPsec.Certificates = nil
	if schemaVersion == "1.4" {
		// 1.4 already had the recovery_dependencies manifest and every
		// current domain; only the generation lineage field postdates it.
		return doc
	}
	doc.RecoveryDependencies = nil // predates 1.4
	if schemaVersion == "1.3" {
		// 1.3 already had every current domain and today's coverage
		// lists; only the recovery_dependencies manifest postdates it.
		return doc
	}
	doc.Domains.L7Policy = nil // predates 1.3
	doc.Domains.CORS = nil     // predates 1.3
	doc.Domains.Tracing = nil  // predates 1.3
	doc.Domains.Cert = nil     // predates 1.3
	if schemaVersion == "1.2" {
		// 1.2 declared coverage explicitly (the 13 pre-1.3 domains) and
		// derived its exclusion list at a time l7policy was unpersisted.
		doc.IncludedDomains = []string{
			DomainEndpoint, DomainLoadBalancer, DomainKvExactBinding,
			DomainFirewall, DomainPolicy, DomainMirror, DomainSession,
			DomainSessionUlCl, DomainIPFilter, DomainSecurityRate,
			DomainBFD, DomainBGP, DomainIPsec,
		}
		doc.ExcludedDomains = []string{
			"ai_keys", "ai_ratelimit", "auth_users", "cert", "cluster",
			"cors", "gpu_mode", "interface", "l7policy", "llamafirewall",
			"metrics", "opa", "params", "pii", "tracing",
		}
		return doc
	}
	doc.IncludedDomains = nil // predates 1.2
	doc.ExcludedDomains = []string{"cluster", "conntrack", "ai_keys", "interface"}
	if schemaVersion == "1.0" {
		doc.Domains.KvExactBinding = nil // predates 1.1
	}
	return doc
}

func goldenPath(version string) string {
	return filepath.Join("testdata", "snapshot-v"+version+".json")
}

func writeOrCompareGolden(t *testing.T, doc *Document, version string) {
	t.Helper()
	enc, err := Encode(doc)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	path := goldenPath(version)
	if *updateGolden {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatalf("mkdir testdata: %v", err)
		}
		if err := os.WriteFile(path, enc, 0o644); err != nil {
			t.Fatalf("write golden: %v", err)
		}
		t.Logf("regenerated %s", path)
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s (regenerate with -update after a DELIBERATE schema/encoding change): %v", path, err)
	}
	if !bytes.Equal(enc, want) {
		t.Fatalf("canonical encoding drifted from golden %s -- if the change is deliberate (schema bump, field addition), regenerate with -update and review the diff", path)
	}
}

// TestGoldenCurrentSchema pins the current schema's byte encoding.
func TestGoldenCurrentSchema(t *testing.T) {
	writeOrCompareGolden(t, goldenDocument(), SchemaVersion)
}

// TestGoldenCurrentSchemaReplaysRuleKnobs: restoring the current golden
// hands every admission and priority-band knob of its rule to the
// load-balancer hook unchanged.
func TestGoldenCurrentSchemaReplaysRuleKnobs(t *testing.T) {
	raw, err := os.ReadFile(goldenPath(SchemaVersion))
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	defer SetNodeSecretForTest(goldenNodeSecret)()
	hooks := newMockHooks()
	res, err := newTestEngine(hooks, t.TempDir()).Restore(raw, RestoreOptions{Mode: ModeCommit})
	if err != nil || len(res.Errors) > 0 || res.Result != ResultOK {
		t.Fatalf("golden %s no longer restores: %+v %v", SchemaVersion, res, err)
	}
	var want cmn.LbServiceArg
	setGoldenRuleKnobs(&want)
	var got *cmn.LbServiceArg
	for i := range hooks.lbRules {
		if hooks.lbRules[i].Serv.ServIP == goldenDocument().Domains.LoadBalancer[0].Serv.ServIP {
			got = &hooks.lbRules[i].Serv
		}
	}
	if got == nil {
		t.Fatalf("the golden rule was not replayed: %+v", hooks.lbRules)
	}
	g := *got
	if g.FcWakePolicy != want.FcWakePolicy || g.FcBandWeights != want.FcBandWeights ||
		g.FcBandMinSharePct != want.FcBandMinSharePct || g.FcCriticalReservePct != want.FcCriticalReservePct ||
		g.FcBandWaitMs != want.FcBandWaitMs || g.FcBandQueuePct != want.FcBandQueuePct ||
		g.FcShedQueue != want.FcShedQueue || g.FcTenantWake != want.FcTenantWake ||
		g.FcLlmdHeaders != want.FcLlmdHeaders || g.AIDefaultReservation != want.AIDefaultReservation ||
		g.AIDefaultMaxTokens != want.AIDefaultMaxTokens || g.AIObjectiveStrict != want.AIObjectiveStrict {
		t.Fatalf("replayed rule lost knobs:\n got %+v\nwant %+v", g, want)
	}
}

// TestGoldenLegacySchemas: every older-schema golden still decodes,
// verifies, migrates to the current schema, and passes a dry-run restore.
func TestGoldenLegacySchemas(t *testing.T) {
	legacy := []string{"1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "1.10", "1.11"}
	for _, version := range legacy {
		version := version
		t.Run("v"+version, func(t *testing.T) {
			writeOrCompareGolden(t, legacyGoldenDocument(version), version)
			if *updateGolden {
				return
			}
			raw, err := os.ReadFile(goldenPath(version))
			if err != nil {
				t.Fatalf("read golden: %v", err)
			}

			doc, err := Decode(bytes.NewReader(raw))
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if err := VerifyChecksum(doc); err != nil {
				t.Fatalf("checksum: %v", err)
			}
			if err := ApplyMigrations(doc); err != nil {
				t.Fatalf("migrate: %v", err)
			}
			if doc.SchemaVersion != SchemaVersion {
				t.Fatalf("migration chain stopped at %q, want %q", doc.SchemaVersion, SchemaVersion)
			}
			if doc.Domains.KvExactBinding == nil {
				t.Fatalf("migration left kvexactbinding nil")
			}
			if doc.Domains.L7Policy == nil {
				t.Fatalf("migration left l7policy nil (want normalized empty)")
			}
			if doc.Domains.JWTAuthProfile == nil {
				t.Fatalf("migration left jwtauthprofile nil (want normalized empty)")
			}
			if len(doc.Domains.NetIdentity) != 0 && version != "1.11" {
				t.Fatalf("migration invented network-identity bindings: %+v", doc.Domains.NetIdentity)
			}
			if doc.Domains.HalfClose != nil && version != "1.7" && version != "1.8" && version != "1.9" && version != "1.10" && version != "1.11" {
				t.Fatalf("migration invented halfclose settings: %+v", doc.Domains.HalfClose)
			}
			if hc := doc.Domains.HalfClose; hc != nil && hc.DefaultMode != "" && version != "1.9" && version != "1.10" && version != "1.11" {
				t.Fatalf("migration invented a half-close default mode: %+v", hc)
			}
			if len(doc.Domains.AuditSink) != 0 && version != "1.8" && version != "1.9" && version != "1.10" && version != "1.11" {
				t.Fatalf("migration invented audit sinks: %+v", doc.Domains.AuditSink)
			}
			if version == "1.5" || version == "1.6" || version == "1.7" || version == "1.8" || version == "1.9" || version == "1.10" || version == "1.11" {
				// 1.5+ documents carry a lineage generation; migration
				// must preserve it.
				if doc.Generation != 7 {
					t.Fatalf("migration lost the %s lineage generation (got %d, want 7)", version, doc.Generation)
				}
			} else if doc.Generation != 0 {
				t.Fatalf("migration invented a lineage generation (%d) for a pre-1.5 document", doc.Generation)
			}
			switch version {
			case "1.2":
				// 1.2 declared its coverage; migration must keep the 1.3
				// domains OUT of it (an old document must not wipe live
				// L7 policies or CORS config).
				for _, name := range doc.IncludedDomains {
					if name == DomainL7Policy || name == DomainCORS ||
						name == DomainTracing || name == DomainCert ||
						name == DomainJWTAuthProfile || name == DomainHalfClose ||
						name == DomainAuditSink || name == DomainNetIdentity {
						t.Fatalf("1.2 golden gained %q coverage through migration: %v", name, doc.IncludedDomains)
					}
				}
			case "1.3", "1.4", "1.5":
				// These declared today's pre-1.6 coverage explicitly;
				// migration must not sneak the jwtauthprofile, the halfclose,
				// the auditsink or the netidentity domain in (an old document
				// must not wipe live profiles, settings, sinks or bindings).
				for _, name := range doc.IncludedDomains {
					if name == DomainJWTAuthProfile || name == DomainHalfClose || name == DomainAuditSink ||
						name == DomainNetIdentity {
						t.Fatalf("%s golden gained %q coverage through migration: %v", version, name, doc.IncludedDomains)
					}
				}
				if len(doc.IncludedDomains) != len(Registry)-3-5 {
					t.Fatalf("unexpected coverage width for %s: %v", version, doc.IncludedDomains)
				}
			case "1.6":
				// 1.6 declared everything but halfclose, auditsink and
				// netidentity; migration must not sneak them in (an old
				// document must not reset live settings, stop live sinks or
				// wipe live bindings).
				for _, name := range doc.IncludedDomains {
					if name == DomainHalfClose || name == DomainAuditSink || name == DomainNetIdentity {
						t.Fatalf("1.6 golden gained %q coverage through migration: %v", name, doc.IncludedDomains)
					}
				}
				if len(doc.IncludedDomains) != len(Registry)-3-4 {
					t.Fatalf("unexpected coverage width for 1.6: %v", doc.IncludedDomains)
				}
			case "1.7":
				// 1.7 declared everything but auditsink and netidentity;
				// migration must not sneak them in (an old document must
				// not stop live sinks or wipe live bindings).
				for _, name := range doc.IncludedDomains {
					if name == DomainAuditSink || name == DomainNetIdentity {
						t.Fatalf("1.7 golden gained %q coverage through migration: %v", name, doc.IncludedDomains)
					}
				}
				if len(doc.IncludedDomains) != len(Registry)-3-3 {
					t.Fatalf("unexpected coverage width for 1.7: %v", doc.IncludedDomains)
				}
			case "1.8", "1.9", "1.10":
				// These declared every domain but netidentity; migration
				// must not sneak it in (an old document must not wipe live
				// bindings). 1.8's halfclose simply carries no default
				// mode, and none of these goldens carries admission knobs
				// on its rules.
				for _, name := range doc.IncludedDomains {
					if name == DomainNetIdentity {
						t.Fatalf("%s golden gained netidentity coverage through migration: %v", version, doc.IncludedDomains)
					}
				}
				if len(doc.IncludedDomains) != len(Registry)-3-2 {
					t.Fatalf("unexpected coverage width for %s: %v", version, doc.IncludedDomains)
				}
				for _, lb := range doc.Domains.LoadBalancer {
					if lb.Serv.AIDefaultReservation != "" || lb.Serv.AIDefaultMaxTokens != 0 || lb.Serv.AIObjectiveStrict {
						t.Fatalf("migration invented admission knobs on a %s rule: %+v", version, lb.Serv)
					}
				}
			case "1.11":
				// 1.11 declared every domain but bgppolicyassignment;
				// migration must not sneak it in (an old document must not
				// remove live assignments), and the rule keeps its
				// admission knobs without gaining band knobs.
				for _, name := range doc.IncludedDomains {
					if name == DomainBGPPolicyAssignment {
						t.Fatalf("1.11 golden gained bgppolicyassignment coverage through migration: %v", doc.IncludedDomains)
					}
				}
				if len(doc.IncludedDomains) != len(Registry)-3-1 {
					t.Fatalf("unexpected coverage width for 1.11: %v", doc.IncludedDomains)
				}
				if len(doc.Domains.NetIdentity) == 0 {
					t.Fatalf("migration lost the 1.11 network-identity bindings")
				}
				s := doc.Domains.LoadBalancer[0].Serv
				if s.AIDefaultReservation != "on" || s.AIDefaultMaxTokens != 2000 || !s.AIObjectiveStrict {
					t.Fatalf("migration lost the 1.11 admission knobs: %+v", s)
				}
				if s.FcWakePolicy != "" || s.FcBandWeights != "" || s.FcCriticalReservePct != 0 {
					t.Fatalf("migration invented band knobs on a 1.11 rule: %+v", s)
				}
			default:
				// Pre-1.2 documents never declared coverage; the 1.1->1.2
				// migration stamps DomainNames(), which now includes
				// jwtauthprofile, halfclose, auditsink and netidentity -- preserving their
				// historical "restore replaces everything" semantics.
				if len(doc.IncludedDomains) != len(Registry)-3 {
					t.Fatalf("migration did not stamp full coverage: %v", doc.IncludedDomains)
				}
			}

			hooks := newMockHooks()
			e := newTestEngine(hooks, t.TempDir())
			if version == "1.5" || version == "1.6" || version == "1.7" || version == "1.8" || version == "1.9" || version == "1.10" || version == "1.11" {
				// The 1.5+ fixtures carry enc:v1 IPsec secrets pinned to
				// the golden node secret; the dry run has to decrypt them.
				defer SetNodeSecretForTest(goldenNodeSecret)()
			}
			res, rerr := e.Restore(raw, RestoreOptions{Mode: ModeDryRun})
			if rerr != nil {
				t.Fatalf("Restore: %v", rerr)
			}
			if len(res.Errors) > 0 || res.Result != ResultOK || !res.Compatible {
				t.Fatalf("legacy golden no longer dry-run-restores: %+v", res)
			}
		})
	}
}

// TestSampleDocumentCoversEveryDomain guards the shared fixture itself: a
// new registry domain must appear in sampleDocument (and so in every
// golden), or capture/restore coverage quietly shrinks.
func TestSampleDocumentCoversEveryDomain(t *testing.T) {
	doc := sampleDocument()
	for _, name := range DomainNames() {
		if countDomain(name, &doc.Domains) == 0 {
			t.Errorf("sampleDocument carries no %s content -- goldens and round-trip fixtures skip the domain", name)
		}
	}
	var zero time.Time
	if doc.CreatedAt.Equal(zero) {
		t.Fatalf("sampleDocument must set CreatedAt")
	}
	_ = cmn.KvExactBindingMod{} // fixture type anchored here on purpose
}
