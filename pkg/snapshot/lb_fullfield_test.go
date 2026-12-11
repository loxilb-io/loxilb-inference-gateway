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

// Tag-driven full-field load-balancer round-trip: the fixture below sets
// EVERY persisted JSON field of LbRuleMod (recursively -- LbServiceArg,
// endpoint/secondary-IP/VIP/source args), and a reflection walk FAILS the
// test if a persisted field is zero-valued in the fixture. Adding a field
// to the LB wire model therefore forces this fixture (and so the
// round-trip proof) to grow with it -- coverage cannot silently rot to
// "the three fields someone thought of in 2026".

package snapshot

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
)

// lbFixtureSkipFields are persisted-tag fields deliberately zero/absent in
// the fixture: transient request flags and runtime state the digest
// normalizes away (they are not desired state, so a round-trip makes no
// promise about them).
var lbFixtureSkipFields = map[string]bool{
	"LbServiceArg.Oper":          true, // transient attach/detach opcode
	"LbServiceArg.EppState":      true, // runtime view of the EPP connection (GET only, ignored on create)
	"LbServiceArg.EppStateSince": true, // when that view last changed (GET only)
	"LbServiceArg.EppLastError":  true, // last EPP request error (GET only)
	"LbEndPointArg.State":        true, // runtime health
	"LbEndPointArg.Counters":     true, // runtime traffic counters
}

// fullFieldLbRule is the fixture: every persisted field non-zero.
func fullFieldLbRule() cmn.LbRuleMod {
	adminUp := true
	return cmn.LbRuleMod{
		Serv: cmn.LbServiceArg{
			ServIP:             "20.20.20.1",
			PrivateIP:          "10.10.10.1",
			ServPort:           8080,
			ServPortMax:        8090,
			Proto:              "tcp",
			BlockNum:           7,
			Sel:                cmn.LbSelHash,
			Bgp:                true,
			Monitor:            true,
			Security:           cmn.LBServHTTPS,
			Mode:               cmn.LBModeOneArm,
			InactiveTimeout:    240,
			Managed:            true,
			ProbeType:          "http",
			ProbePort:          9000,
			ProbeReq:           "/healthz",
			ProbeResp:          "ok",
			ProbeTimeout:       5,
			ProbeRetries:       3,
			Name:               "full-field-rule",
			PersistTimeout:     300,
			Snat:               true,
			HostUrl:            "svc.example.test",
			PathPrefix:         "/v1",
			PathMatchMode:      "prefix",
			NoEndpointStatus:   500,
			ForwardedFor:       true,
			ProxyProtocolV2:    true,
			SockMapMode:        cmn.SockMapModeBoth,
			Egress:             true,
			Id:                 "3c1f9df2-2f2e-4c3e-9d9b-2b6f6d1a0001",
			AdminStateUp:       &adminUp,
			ProjectId:          "proj-full-field",
			Annotations:        map[string]string{"octaviaProtocol": "TCP", "team": "gw"},
			ConnectionLimit:    512,
			TraceType:          "sse",
			BackendProtocol:    "https",
			MCPProtocolVersion: cmn.MCPStatelessProtocolVersion,
			SessionHeaderName:  "x-session-id",
			ModelName:          "qwen3-06b",
			SSEMode:            true,
			// A JWT-capable mode so the profile reference below is a
			// coherent pairing (the rule layer refuses a profile on any
			// other mode) while api_key_auth itself stays non-zero.
			ApiKeyAuth:                  "apikey-or-jwt",
			JwtAuthProfile:              "keycloak-realm-a",
			MaxStreamDurationSec:        600,
			BackendKeepaliveIntervalSec: 15,
			PDDisaggMode:                true,
			PDCacheAwareMode:            true,
			PDSessionTTLSec:             120,
			PDPrefillTimeoutSec:         45,
			PDCacheThreshold:            60,
			PDBalanceAbsThreshold:       4,
			// Prefix affinity: persisted as given (the combination check is
			// the rule layer's).
			PrefixAffinityMode:       "radix",
			PrefixAffinityMatchPct:   40,
			PrefixAffinityBalanceAbs: 5,
			CbEnable:                 true,
			KvExactMode:              1,
			// Endpoint Picker (EPP) fields (persisted as given; the rule
			// layer's fullproxy requirement is not exercised here).
			EppEndpoint:          "pd-disaggregation-epp.llm-d.svc:9002",
			EppFailureMode:       cmn.EppFailureModeFailOpen,
			EppTimeoutMs:         2500,
			EppPlaintext:         true,
			KvBlockSize:          16,
			KvHashAlgo:           "sha256",
			KvZmqPort:            5570,
			KvWarmupSec:          30,
			KvEngineType:         "vllm",
			PDBootstrapPort:      8998,
			KvDpRankCount:        2,
			KvExactApiMode:       "chat",
			KvModelProfile:       "prof-qwen",
			CHWBLPrefixHashLevel: 3,
			CHWBLPrefixHashFlags: 1,
			CHWBLMeanLoadFactor:  125,
			CHWBLReplication:     2,
			CHWBLEnableCacheSalt: true,
			// A depth needs a wait: the rule layer refuses one without it.
			FcMaxQueueDepth:      4,
			FcMaxQueueWaitMs:     4000,
			FcMode:               "enforce",
			FcMaxOutstanding:     8,
			FcEpMaxInflight:      4,
			FcPrefillMaxInflight: 2,
			FcDecodeMaxInflight:  6,
			FcTelemetryStaleMs:   60000,
			FcAdaptive:           "on",
			FcWarmupMs:           20000,
			FcTtftTargetMs:       800,
			FcTenantMaxSharePct:  30,
			FcExposeHeaders:      "on",
			FcWakePolicy:         "weighted",
			FcBandWeights:        "8:3:1",
			FcBandMinSharePct:    "0:20:0",
			FcCriticalReservePct: 10,
			FcBandWaitMs:         "500:2000:1000",
			FcBandQueuePct:       "30:50:20",
			FcShedQueue:          "on",
			FcTenantWake:         "rr",
			FcLlmdHeaders:        "on",
			HalfCloseMode:        "hold",
			AIDefaultReservation: "on",
			AIDefaultMaxTokens:   2000,
			AIObjectiveStrict:    true,
			MTLSFrontend: &cmn.MTLSFrontendConfig{
				ClientCertMode:   "require",
				ClientCAPath:     "/etc/loxilb/certs/frontend-ca.pem",
				ClientCACertData: "-----BEGIN CERTIFICATE-----fixture-----END CERTIFICATE-----",
				ClientCACertID:   "cert-frontend-ca",
				RequireClientCN:  true,
				ClientCNPattern:  "*.example.test",
				ClientCRLPath:    "/etc/loxilb/certs/frontend.crl",
			},
			MTLSBackend: &cmn.MTLSBackendConfig{
				VerifyServerCert: true,
			},
			TimeoutMemberConnect:  7,
			TimeoutMemberData:     50,
			TimeoutTcpInspect:     11,
			VipQosPolicyId:        "qos-policy-1",
			AlpnProtocols:         []string{"h2", "http/1.1"},
			TlsCiphers:            "TLS_AES_256_GCM_SHA384",
			TlsVersions:           []string{"1.2", "1.3"},
			HstsMaxAge:            31536000,
			HstsIncludeSubdomains: true,
			HstsPreload:           true,
			BackendCaCertId:       "cert-backend-ca",
			BackendClientCertId:   "cert-backend-client",
			BackendTLSServerName:  "backend.example.com",
		},
		SecIPs:  []cmn.LbSecIPArg{{SecIP: "20.20.20.2"}},
		SecVIPs: []cmn.LbSecVIPArg{{Address: "20.20.20.3", SubnetId: "subnet-1", PortId: "port-1", Proto: "tcp"}},
		SrcIPs:  []cmn.LbAllowedSrcIPArg{{Prefix: "10.0.0.0/8"}},
		Eps: []cmn.LbEndPointArg{{
			EpIP:           "10.10.10.2",
			EpPort:         9090,
			Weight:         50,
			EpRole:         1,
			NixlPort:       9191,
			Backup:         true,
			SubnetId:       "subnet-2",
			MonitorAddress: "10.10.10.3",
		}},
	}
}

// requireNoZeroPersistedFields walks v recursively and reports every
// persisted JSON field (tag not "-" and not skipped) that is zero-valued.
func requireNoZeroPersistedFields(t *testing.T, v reflect.Value, path string) {
	t.Helper()
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			t.Errorf("%s: nil pointer -- persisted field absent from the full-field fixture", path)
			return
		}
		requireNoZeroPersistedFields(t, v.Elem(), path)
	case reflect.Struct:
		typ := v.Type()
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			tag := strings.SplitN(f.Tag.Get("json"), ",", 2)[0]
			if tag == "-" || !f.IsExported() {
				continue
			}
			key := typ.Name() + "." + f.Name
			if lbFixtureSkipFields[key] {
				continue
			}
			fv := v.Field(i)
			switch fv.Kind() {
			case reflect.Struct, reflect.Pointer:
				requireNoZeroPersistedFields(t, fv, path+"."+f.Name)
			case reflect.Slice, reflect.Map:
				if fv.Len() == 0 {
					t.Errorf("%s.%s: empty -- persisted field absent from the full-field fixture", path, f.Name)
					continue
				}
				for j := 0; j < fv.Len(); j++ {
					var ev reflect.Value
					if fv.Kind() == reflect.Map {
						ev = fv.MapIndex(fv.MapKeys()[j])
					} else {
						ev = fv.Index(j)
					}
					if ev.Kind() == reflect.Struct || ev.Kind() == reflect.Pointer {
						requireNoZeroPersistedFields(t, ev, fmt.Sprintf("%s.%s[%d]", path, f.Name, j))
					}
				}
			default:
				if fv.IsZero() {
					t.Errorf("%s.%s: zero-valued -- set it in the full-field fixture (or add %s to the skip list with a rationale)", path, f.Name, key)
				}
			}
		}
	}
}

// TestLbRuleFixtureCoversEveryPersistedField is the self-maintenance gate:
// it fails when the LB wire model grows a persisted field the fixture does
// not set.
func TestLbRuleFixtureCoversEveryPersistedField(t *testing.T) {
	rule := fullFieldLbRule()
	requireNoZeroPersistedFields(t, reflect.ValueOf(rule), "LbRuleMod")
}

// TestLbRuleFullFieldRoundTrip proves the full-field rule survives (a) the
// document codec byte-identically and (b) an apply -> re-Get cycle with an
// identical content digest -- so no persisted LB field is dropped by
// either the encoding or the registry plumbing.
func TestLbRuleFullFieldRoundTrip(t *testing.T) {
	rule := fullFieldLbRule()

	doc := NewDocument("0.9.8.6-beta", "test-host", TriggerManual)
	doc.IncludedDomains = []string{DomainLoadBalancer}
	doc.Domains.LoadBalancer = []cmn.LbRuleMod{rule}

	// (a) codec: encode -> decode -> re-encode byte-identical.
	enc, err := Encode(doc)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	back, err := Decode(bytes.NewReader(enc))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	reEnc, err := Encode(back)
	if err != nil {
		t.Fatalf("re-Encode: %v", err)
	}
	if !bytes.Equal(enc, reEnc) {
		t.Fatalf("full-field LB document not byte-stable across decode/encode")
	}
	if !reflect.DeepEqual(back.Domains.LoadBalancer[0], rule) {
		t.Fatalf("full-field LB rule changed across codec round-trip:\n got %+v\nwant %+v", back.Domains.LoadBalancer[0], rule)
	}

	// (b) registry: apply -> re-Get -> digest-identical.
	hooks := newMockHooks()
	if _, _, err := applyLoadBalancer(hooks, doc, false); err != nil {
		t.Fatalf("applyLoadBalancer: %v", err)
	}
	after := &Document{}
	if err := getLoadBalancer(hooks, after); err != nil {
		t.Fatalf("getLoadBalancer: %v", err)
	}
	wantDigest, err := DomainDigest(DomainLoadBalancer, &doc.Domains)
	if err != nil {
		t.Fatalf("DomainDigest(doc): %v", err)
	}
	gotDigest, err := DomainDigest(DomainLoadBalancer, &after.Domains)
	if err != nil {
		t.Fatalf("DomainDigest(live): %v", err)
	}
	if wantDigest != gotDigest {
		t.Fatalf("full-field LB rule content drifted across apply/get:\n got %+v\nwant %+v", after.Domains.LoadBalancer, doc.Domains.LoadBalancer)
	}
}

func TestLbSnapshotMCPNullDoesNotBecomeLegacy(t *testing.T) {
	var rule cmn.LbRuleMod
	if err := json.Unmarshal([]byte(`{"serviceArguments":{"mcp_protocol_version":null}}`), &rule); err == nil {
		t.Fatal("snapshot MCP null decoded as legacy")
	}
}

// A 1.12 document written before the priority band knobs existed (the
// frozen testdata/snapshot-v1.12-noband.json; the current golden declares
// them) applies its load-balancer rule with every band field at its
// default: the switches inherit, the triples and the reserve are none. The
// rule layer's side, that such a rule resolves to the same declaration on
// every replay, is pinned in pkg/loxinet (TestFcRuleBandAbsentIsDefault).
func TestSchema112LbRuleWithoutBandKnobs(t *testing.T) {
	raw, err := os.ReadFile("testdata/snapshot-v1.12-noband.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyChecksum(doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Domains.LoadBalancer) == 0 {
		t.Fatal("the 1.12 document carries no load-balancer rule")
	}
	// What a restore hands the rule layer is the decoded rule as is: the
	// load-balancer apply forwards it to NetLbRuleAdd unchanged.
	h := newMockHooks()
	if _, _, err := applyLoadBalancer(h, doc, false); err != nil {
		t.Fatalf("applyLoadBalancer: %v", err)
	}
	if len(h.lbRules) == 0 {
		t.Fatal("the rule was not applied")
	}
	for _, r := range h.lbRules {
		s := r.Serv
		if s.FcWakePolicy != "" || s.FcBandWeights != "" || s.FcBandMinSharePct != "" ||
			s.FcCriticalReservePct != 0 || s.FcBandWaitMs != "" || s.FcBandQueuePct != "" ||
			s.FcShedQueue != "" || s.FcTenantWake != "" || s.FcLlmdHeaders != "" {
			t.Fatalf("a rule without band knobs restored with %+v", s)
		}
		if s.FcWakePolicyPresent || s.FcBandWeightsPresent || s.FcBandMinSharePctPresent ||
			s.FcCriticalReservePctPresent || s.FcBandWaitMsPresent || s.FcBandQueuePctPresent ||
			s.FcShedQueuePresent || s.FcTenantWakePresent || s.FcLlmdHeadersPresent {
			t.Fatalf("an absent band knob restored as present: %+v", s)
		}
	}
}
