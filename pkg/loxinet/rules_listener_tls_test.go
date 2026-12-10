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
	"encoding/base64"
	"net"
	"reflect"
	"strings"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
)

func listenerTestTuples(ip string, port uint16, host, path, model string) ruleTuples {
	return ruleTuples{
		l3Dst:      ruleIPTuple{net.IPNet{IP: net.ParseIP(ip), Mask: net.CIDRMask(32, 32)}},
		l4Prot:     rule8Tuple{6, 0xff},
		l4Dst:      rule16RTuple{port, port, true},
		path:       host,
		pathPrefix: path,
		modelName:  model,
	}
}

func listenerTestRule(t ruleTuples, mode cmn.LBMode, want listenerTLS) *ruleEnt {
	r := &ruleEnt{tuples: t}
	r.act.action = &ruleLBActs{mode: mode}
	r.secMode = want.security
	r.tlsVersions = tlsVersionTestNames(want.tls.minVersion, want.tls.maxVersion)
	r.tlsCiphers = want.tls.ciphers
	r.hstsMaxAge = want.tls.hstsMaxAge
	r.hstsIncludeSubdomains = want.tls.hstsIncludeSubdomains
	r.hstsPreload = want.tls.hstsPreload
	r.backendCaCertId = want.backend.CACertID
	r.backendClientCertId = want.backend.ClientCertID
	r.backendTLSServerName = want.backend.ServerName
	if want.backend.Verify {
		r.mtlsBackend = &cmn.MTLSBackendConfig{VerifyServerCert: true}
	}
	return r
}

// tlsVersionTestNames is a tls_versions list that tlsVersionsToRange reads as
// the bounds given, 0 being the default one.
func tlsVersionTestNames(minVersion, maxVersion uint8) []string {
	if minVersion == 0 && maxVersion == 0 {
		return nil
	}
	if minVersion == 0 {
		minVersion = tlsVersionDefaultMin
	}
	if maxVersion == 0 {
		maxVersion = tlsVersionDefaultMax
	}
	names := map[uint8]string{0x01: "TLSv1", 0x02: "TLSv1.1", 0x03: "TLSv1.2", 0x04: "TLSv1.3"}
	return []string{names[minVersion], names[maxVersion]}
}

func listenerTestTable(rules ...*ruleEnt) *RuleH {
	R := &RuleH{}
	R.tables[RtLB].eMap = make(map[string]*ruleEnt)
	for _, r := range rules {
		R.tables[RtLB].eMap[r.tuples.ruleKey()] = r
	}
	return R
}

// listenerTestFrontend gives a rule made by listenerTestRule the client
// certificate request f, as AddLbRule stores it.
func listenerTestFrontend(r *ruleEnt, f *cmn.MTLSFrontendConfig) *ruleEnt {
	r.mtlsFrontend = f
	return r
}

// listenerTestAsked is what a request with frontend request f asks of a
// listener terminating TLS.
func listenerTestAsked(f *cmn.MTLSFrontendConfig) listenerTLS {
	return listenerTLSOfServ(&cmn.LbServiceArg{Security: cmn.LBServHTTPS, MTLSFrontend: f})
}

// wrapBase64 breaks b64 into lines of 64, as PEM tools and kubectl do.
func wrapBase64(b64 string) string {
	var out strings.Builder
	for len(b64) > 64 {
		out.WriteString(b64[:64] + "\n")
		b64 = b64[64:]
	}
	out.WriteString(b64 + "\n")
	return out.String()
}

func TestListenerTLSDiffNamesEveryArgument(t *testing.T) {
	base := listenerTLS{
		security: cmn.LBServE2EHTTPS,
		tls: frontendTLS{minVersion: 0x04, ciphers: "TLS_AES_256_GCM_SHA384",
			hstsMaxAge: 31536000, hstsIncludeSubdomains: true, hstsPreload: true},
		frontend: frontendMTLS{mode: "required", ca: "path:/ca.pem", requireCN: true,
			cnPattern: "*.corp.example", crlPath: "/crl.pem"},
		backend: cmn.BackendTLSPolicy{
			Verify: true, CACertID: "ca", ClientCertID: "client", ServerName: "be.example"},
	}
	if diff := listenerTLSDiff(base, base); len(diff) != 0 {
		t.Fatalf("identical settings differ in %v", diff)
	}
	cases := []struct {
		arg    string
		change func(*listenerTLS)
	}{
		{"security", func(l *listenerTLS) { l.security = cmn.LBServHTTPS }},
		{"tls_versions", func(l *listenerTLS) { l.tls.minVersion = 0 }},
		{"tls_ciphers", func(l *listenerTLS) { l.tls.ciphers = "" }},
		{"mtls_frontend.client_cert_mode", func(l *listenerTLS) { l.frontend.mode = "optional" }},
		{"mtls_frontend client CA", func(l *listenerTLS) { l.frontend.ca = "path:/other-ca.pem" }},
		{"mtls_frontend.require_client_cn", func(l *listenerTLS) { l.frontend.requireCN = false }},
		{"mtls_frontend.client_cn_pattern", func(l *listenerTLS) { l.frontend.cnPattern = "*.other.example" }},
		{"mtls_frontend.client_crl_path", func(l *listenerTLS) { l.frontend.crlPath = "" }},
		{"hsts_max_age", func(l *listenerTLS) { l.tls.hstsMaxAge = 600 }},
		{"hsts_include_subdomains", func(l *listenerTLS) { l.tls.hstsIncludeSubdomains = false }},
		{"hsts_preload", func(l *listenerTLS) { l.tls.hstsPreload = false }},
		{"mtls_backend.verify_server_cert", func(l *listenerTLS) { l.backend.Verify = false }},
		{"backend_ca_cert_id", func(l *listenerTLS) { l.backend.CACertID = "other-ca" }},
		{"backend_client_cert_id", func(l *listenerTLS) { l.backend.ClientCertID = "" }},
		{"backend_tls_server_name", func(l *listenerTLS) { l.backend.ServerName = "" }},
	}
	var all listenerTLS = base
	var names []string
	for _, c := range cases {
		other := base
		c.change(&other)
		if diff := listenerTLSDiff(base, other); !reflect.DeepEqual(diff, []string{c.arg}) {
			t.Errorf("changing %s: diff = %v", c.arg, diff)
		}
		c.change(&all)
		names = append(names, c.arg)
	}
	if diff := listenerTLSDiff(base, all); !reflect.DeepEqual(diff, names) {
		t.Errorf("changing everything: diff = %v, want %v", diff, names)
	}
}

func TestLbListenerTLSConflict(t *testing.T) {
	verified := listenerTLS{security: cmn.LBServE2EHTTPS, backend: cmn.BackendTLSPolicy{Verify: true, CACertID: "ca"}}
	plain := listenerTLS{security: cmn.LBServE2EHTTPS}

	onListener := listenerTestRule(listenerTestTuples("20.20.20.1", 2041, "a.example", "", ""), cmn.LBModeFullProxy, verified)
	otherPort := listenerTestRule(listenerTestTuples("20.20.20.1", 2042, "a.example", "", ""), cmn.LBModeFullProxy, plain)
	otherAddr := listenerTestRule(listenerTestTuples("20.20.20.2", 2041, "a.example", "", ""), cmn.LBModeFullProxy, plain)
	notProxy := listenerTestRule(listenerTestTuples("20.20.20.1", 2041, "", "", ""), cmn.LBModeDefault, plain)
	R := listenerTestTable(onListener, otherPort, otherAddr, notProxy)

	incoming := listenerTestTuples("20.20.20.1", 2041, "b.example", "", "")

	// The same settings share the listener, whatever sits on other
	// listeners and whatever a rule that is not a proxy carries.
	if other, diff := R.lbListenerTLSConflict(nil, &incoming, verified); other != nil {
		t.Fatalf("identical settings refused against %s: %v", listenerRuleName(&other.tuples), diff)
	}

	// Different settings are refused, and the answer names the rule that is
	// already there and the argument, not a certificate ID.
	other, diff := R.lbListenerTLSConflict(nil, &incoming, plain)
	if other != onListener {
		t.Fatalf("a different backend policy was admitted (other=%v)", other)
	}
	if !reflect.DeepEqual(diff, []string{"mtls_backend.verify_server_cert", "backend_ca_cert_id"}) {
		t.Errorf("diff = %v", diff)
	}
	msg := listenerTLSConflictError(other, diff).Error()
	for _, want := range []string{`host "a.example"`, "mtls_backend.verify_server_cert", "backend_ca_cert_id"} {
		if !strings.Contains(msg, want) {
			t.Errorf("refusal %q does not name %s", msg, want)
		}
	}
	if strings.Contains(msg, `"ca"`) {
		t.Errorf("refusal %q carries a certificate ID", msg)
	}

	// A rule is never in conflict with itself: the only rule of a listener
	// can change its own policy.
	if other, _ := R.lbListenerTLSConflict(onListener, &onListener.tuples, plain); other != nil {
		t.Fatalf("a rule conflicts with itself")
	}

	// With a second rule on the listener, neither can move alone.
	second := listenerTestRule(incoming, cmn.LBModeFullProxy, verified)
	R.tables[RtLB].eMap[incoming.ruleKey()] = second
	if other, _ := R.lbListenerTLSConflict(onListener, &onListener.tuples, plain); other != second {
		t.Fatalf("a rule changed the policy of a listener it shares")
	}
}

// The listener verifies client certificates once for all of its rules, so the
// request of a rule is read as the listener would apply it.
func TestFrontendMTLSOfAsTheListenerApplies(t *testing.T) {
	inline := base64.StdEncoding.EncodeToString(makeFrontendTestCA(t, 1))
	otherInline := base64.StdEncoding.EncodeToString(makeFrontendTestCA(t, 2))
	required := func(f cmn.MTLSFrontendConfig) *cmn.MTLSFrontendConfig {
		f.ClientCertMode = "required"
		return &f
	}

	same := []struct {
		name string
		a, b *cmn.MTLSFrontendConfig
	}{
		{"no object, no mode", nil, &cmn.MTLSFrontendConfig{}},
		{"no object, disabled with members", nil, &cmn.MTLSFrontendConfig{ClientCertMode: "disabled",
			ClientCAPath: "/ca.pem", RequireClientCN: true, ClientCNPattern: "*.a.example", ClientCRLPath: "/crl.pem"}},
		{"a pattern without require_client_cn",
			required(cmn.MTLSFrontendConfig{ClientCAPath: "/ca.pem", ClientCNPattern: "*.a.example"}),
			required(cmn.MTLSFrontendConfig{ClientCAPath: "/ca.pem"})},
		{"one bundle in other line breaks",
			required(cmn.MTLSFrontendConfig{ClientCACertData: inline}),
			required(cmn.MTLSFrontendConfig{ClientCACertData: wrapBase64(inline)})},
		{"the file is used before the bundle",
			required(cmn.MTLSFrontendConfig{ClientCAPath: "/ca.pem", ClientCACertData: inline}),
			required(cmn.MTLSFrontendConfig{ClientCAPath: "/ca.pem"})},
		{"one certificate ID",
			required(cmn.MTLSFrontendConfig{ClientCACertID: "client-ca", ClientCNPattern: "*.a.example"}),
			required(cmn.MTLSFrontendConfig{ClientCACertID: "client-ca"})},
	}
	for _, c := range same {
		if diff := listenerTLSDiff(listenerTestAsked(c.a), listenerTestAsked(c.b)); len(diff) != 0 {
			t.Errorf("%s: differ in %v", c.name, diff)
		}
	}

	differ := []struct {
		name string
		a, b *cmn.MTLSFrontendConfig
		arg  string
	}{
		{"none and required", nil, required(cmn.MTLSFrontendConfig{ClientCAPath: "/ca.pem"}),
			"mtls_frontend.client_cert_mode"},
		{"optional and required",
			&cmn.MTLSFrontendConfig{ClientCertMode: "optional", ClientCAPath: "/ca.pem"},
			required(cmn.MTLSFrontendConfig{ClientCAPath: "/ca.pem"}),
			"mtls_frontend.client_cert_mode"},
		{"two bundles",
			required(cmn.MTLSFrontendConfig{ClientCACertData: inline}),
			required(cmn.MTLSFrontendConfig{ClientCACertData: otherInline}),
			"mtls_frontend client CA"},
		{"two files",
			required(cmn.MTLSFrontendConfig{ClientCAPath: "/ca.pem"}),
			required(cmn.MTLSFrontendConfig{ClientCAPath: "/other-ca.pem"}),
			"mtls_frontend client CA"},
		{"a file and a bundle",
			required(cmn.MTLSFrontendConfig{ClientCAPath: "/ca.pem"}),
			required(cmn.MTLSFrontendConfig{ClientCACertData: inline}),
			"mtls_frontend client CA"},
		{"two certificate IDs",
			required(cmn.MTLSFrontendConfig{ClientCACertID: "client-ca"}),
			required(cmn.MTLSFrontendConfig{ClientCACertID: "other-ca"}),
			"mtls_frontend client CA"},
		// Only a rule that names the ID follows a replacement of the
		// certificate, so the ID and the file under it are two sources.
		{"a certificate ID and the file under it",
			required(cmn.MTLSFrontendConfig{ClientCACertID: "client-ca"}),
			required(cmn.MTLSFrontendConfig{ClientCAPath: frontendClientCACertIDPath("client-ca")}),
			"mtls_frontend client CA"},
		{"a certificate ID and a bundle",
			required(cmn.MTLSFrontendConfig{ClientCACertID: "client-ca"}),
			required(cmn.MTLSFrontendConfig{ClientCACertData: inline}),
			"mtls_frontend client CA"},
		{"require_client_cn",
			required(cmn.MTLSFrontendConfig{ClientCAPath: "/ca.pem"}),
			required(cmn.MTLSFrontendConfig{ClientCAPath: "/ca.pem", RequireClientCN: true, ClientCNPattern: "*.a.example"}),
			"mtls_frontend.require_client_cn"},
		{"two patterns",
			required(cmn.MTLSFrontendConfig{ClientCAPath: "/ca.pem", RequireClientCN: true, ClientCNPattern: "*.a.example"}),
			required(cmn.MTLSFrontendConfig{ClientCAPath: "/ca.pem", RequireClientCN: true, ClientCNPattern: "*.b.example"}),
			"mtls_frontend.client_cn_pattern"},
		{"a CRL file",
			required(cmn.MTLSFrontendConfig{ClientCAPath: "/ca.pem"}),
			required(cmn.MTLSFrontendConfig{ClientCAPath: "/ca.pem", ClientCRLPath: "/crl.pem"}),
			"mtls_frontend.client_crl_path"},
	}
	for _, c := range differ {
		diff := listenerTLSDiff(listenerTestAsked(c.a), listenerTestAsked(c.b))
		if len(diff) == 0 || diff[0] != c.arg {
			t.Errorf("%s: diff = %v, want it to start with %s", c.name, diff, c.arg)
		}
	}
}

// TestFrontendMTLSCoversEveryMember fails when mtls_frontend gains a member.
// Decide whether the rules of one listener must agree on it, as they must on
// every member the data plane applies once per listener, and say so in
// frontendMTLS.
func TestFrontendMTLSCoversEveryMember(t *testing.T) {
	typ := reflect.TypeOf(cmn.MTLSFrontendConfig{})
	var got []string
	for i := 0; i < typ.NumField(); i++ {
		got = append(got, typ.Field(i).Name)
	}
	want := []string{"ClientCertMode", "ClientCAPath", "ClientCACertData", "ClientCACertID", "RequireClientCN", "ClientCNPattern", "ClientCRLPath"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("mtls_frontend members are %v, frontendMTLS was written for %v", got, want)
	}
}

func TestLbListenerTLSConflictFrontend(t *testing.T) {
	inline := base64.StdEncoding.EncodeToString(makeFrontendTestCA(t, 1))
	required := &cmn.MTLSFrontendConfig{ClientCertMode: "required", ClientCACertData: inline}
	https := listenerTLS{security: cmn.LBServHTTPS}

	// A listener whose rule does not ask for client certificates refuses a
	// rule that does, naming the rule there and the arguments, never a value.
	plain := listenerTestRule(listenerTestTuples("20.20.20.1", 2043, "", "/a", ""), cmn.LBModeFullProxy, https)
	R := listenerTestTable(plain)
	incoming := listenerTestTuples("20.20.20.1", 2043, "", "/b", "")
	other, diff := R.lbListenerTLSConflict(nil, &incoming, listenerTestAsked(required))
	if other != plain {
		t.Fatalf("a rule asking for client certificates was admitted (other=%v)", other)
	}
	if !reflect.DeepEqual(diff, []string{"mtls_frontend.client_cert_mode", "mtls_frontend client CA"}) {
		t.Errorf("diff = %v", diff)
	}
	msg := listenerTLSConflictError(other, diff).Error()
	for _, want := range []string{`path "/a"`, "mtls_frontend.client_cert_mode", "client certificate verification"} {
		if !strings.Contains(msg, want) {
			t.Errorf("refusal %q does not name %s", msg, want)
		}
	}
	for _, value := range []string{"required", inline[:16]} {
		if strings.Contains(msg, value) {
			t.Errorf("refusal %q carries the value %q", msg, value)
		}
	}

	// A listener whose rule asks for them refuses a rule that does not, sent
	// without the object or with it disabled.
	verifying := listenerTestFrontend(listenerTestRule(
		listenerTestTuples("20.20.20.1", 2044, "", "/a", ""), cmn.LBModeFullProxy, https), required)
	R = listenerTestTable(verifying)
	incoming = listenerTestTuples("20.20.20.1", 2044, "", "/b", "")
	for _, f := range []*cmn.MTLSFrontendConfig{nil, {ClientCertMode: "disabled"}} {
		if other, _ := R.lbListenerTLSConflict(nil, &incoming, listenerTestAsked(f)); other != verifying {
			t.Fatalf("a rule without client certificates was admitted beside one with them (%+v)", f)
		}
	}

	// The same request shares the listener, whatever the base64 line breaks.
	same := &cmn.MTLSFrontendConfig{ClientCertMode: "required", ClientCACertData: wrapBase64(inline)}
	if other, diff := R.lbListenerTLSConflict(nil, &incoming, listenerTestAsked(same)); other != nil {
		t.Fatalf("the same request was refused: %v", diff)
	}

	// The only rule of a listener changes its own request: its replace
	// removes the listener's last pool and the next one is built from it.
	if other, _ := R.lbListenerTLSConflict(verifying, &verifying.tuples, listenerTestAsked(nil)); other != nil {
		t.Fatalf("the only rule of a listener could not change its own request")
	}
}

func TestLbListenerTLSConflictIsStable(t *testing.T) {
	plain := listenerTLS{security: cmn.LBServE2EHTTPS}
	verified := listenerTLS{security: cmn.LBServE2EHTTPS, backend: cmn.BackendTLSPolicy{Verify: true, CACertID: "ca"}}
	var rules []*ruleEnt
	for _, host := range []string{"d.example", "b.example", "c.example", "a.example"} {
		rules = append(rules, listenerTestRule(listenerTestTuples("20.20.20.1", 2041, host, "", ""), cmn.LBModeFullProxy, plain))
	}
	R := listenerTestTable(rules...)
	incoming := listenerTestTuples("20.20.20.1", 2041, "e.example", "", "")
	for i := 0; i < 32; i++ {
		other, _ := R.lbListenerTLSConflict(nil, &incoming, verified)
		if other == nil || other.tuples.path != "a.example" {
			t.Fatalf("run %d named %v, want the rule with the smallest key", i, other)
		}
	}
}

func TestListenerRuleName(t *testing.T) {
	bare := listenerTestTuples("20.20.20.1", 2041, "", "", "")
	if got := listenerRuleName(&bare); got != "the rule without host, path or model" {
		t.Errorf("bare rule: %q", got)
	}
	full := listenerTestTuples("20.20.20.1", 2041, "a.example", "/v1", "m1")
	if got := listenerRuleName(&full); got != `the rule with host "a.example", path "/v1", model "m1"` {
		t.Errorf("full rule: %q", got)
	}
}

// The frontend TLS context and the HSTS header are built once per listener,
// so the request of a rule is read as the listener would apply it.
func TestFrontendTLSOfAsTheListenerApplies(t *testing.T) {
	https := func(f func(*cmn.LbServiceArg)) *cmn.LbServiceArg {
		s := &cmn.LbServiceArg{Security: cmn.LBServHTTPS}
		if f != nil {
			f(s)
		}
		return s
	}
	versions := func(v ...string) *cmn.LbServiceArg {
		return https(func(s *cmn.LbServiceArg) { s.TlsVersions = v })
	}
	hsts := func(maxAge uint32, sub, preload bool) *cmn.LbServiceArg {
		return https(func(s *cmn.LbServiceArg) {
			s.HstsMaxAge, s.HstsIncludeSubdomains, s.HstsPreload = maxAge, sub, preload
		})
	}
	plain := func(f func(*cmn.LbServiceArg)) *cmn.LbServiceArg {
		s := https(f)
		s.Security = cmn.LBServPlain
		return s
	}
	cases := []struct {
		name string
		a, b *cmn.LbServiceArg
		same bool
	}{
		{"no versions are the default ones", versions(), versions("TLSv1.2", "TLSv1.3"), true},
		{"the order and case of versions do not matter", versions("TLSv1.3", "TLSv1.2"), versions(" tlsv1.2", "TLS1.3"), true},
		{"a version named twice is named once", versions("TLSv1.3", "TLSv1.2", "TLSv1.3"), versions("TLSv1.2", "TLSv1.3"), true},
		{"TLS 1.3 only is not the default", versions(), versions("TLSv1.3"), false},
		{"TLS 1.2 only is not the default", versions(), versions("TLSv1.2"), false},
		{"a lower floor is not the default", versions(), versions("TLSv1.1", "TLSv1.3"), false},
		{"versions the data plane does not know are the default", versions(), versions("SSLv3"), true},
		{"no ciphers and named ciphers differ", https(nil),
			https(func(s *cmn.LbServiceArg) { s.TlsCiphers = "TLS_AES_256_GCM_SHA384" }), false},
		{"ciphers are compared as given", https(func(s *cmn.LbServiceArg) { s.TlsCiphers = "A:B" }),
			https(func(s *cmn.LbServiceArg) { s.TlsCiphers = "B:A" }), false},
		{"without max age the HSTS flags are not read", hsts(0, false, false), hsts(0, true, true), true},
		{"with max age the HSTS flags are read", hsts(600, false, false), hsts(600, true, false), false},
		{"HSTS max age", hsts(600, false, false), hsts(0, false, false), false},
		{"E2E HTTPS reads them too", https(func(s *cmn.LbServiceArg) { s.Security = cmn.LBServE2EHTTPS }),
			https(func(s *cmn.LbServiceArg) { s.Security, s.TlsVersions = cmn.LBServE2EHTTPS, []string{"TLSv1.3"} }), false},
		{"a listener without TLS reads none of them", plain(nil), plain(func(s *cmn.LbServiceArg) {
			s.TlsVersions, s.TlsCiphers, s.HstsMaxAge, s.HstsPreload = []string{"TLSv1.3"}, "A", 600, true
		}), true},
	}
	for _, c := range cases {
		diff := listenerTLSDiff(listenerTLSOfServ(c.a), listenerTLSOfServ(c.b))
		if c.same && len(diff) != 0 {
			t.Errorf("%s: refused for %v", c.name, diff)
		}
		if !c.same && len(diff) == 0 {
			t.Errorf("%s: admitted", c.name)
		}
	}
}

// listenerTestRule stores the settings it is given as AddLbRule would store
// the request, so that the rule reads them back unchanged.
func TestListenerTestRuleReadsBack(t *testing.T) {
	for _, want := range []listenerTLS{
		{security: cmn.LBServHTTPS},
		{security: cmn.LBServHTTPS, tls: frontendTLS{minVersion: 0x04}},
		{security: cmn.LBServHTTPS, tls: frontendTLS{maxVersion: 0x03}},
		{security: cmn.LBServE2EHTTPS, tls: frontendTLS{minVersion: 0x01, maxVersion: 0x02, ciphers: "A",
			hstsMaxAge: 1, hstsIncludeSubdomains: true, hstsPreload: true},
			backend: cmn.BackendTLSPolicy{Verify: true, CACertID: "ca", ClientCertID: "c", ServerName: "s"}},
	} {
		r := listenerTestRule(listenerTestTuples("20.20.20.1", 2041, "", "", ""), cmn.LBModeFullProxy, want)
		if got := listenerTLSOfRule(r); !reflect.DeepEqual(got, want) {
			t.Errorf("stored %+v, read back %+v", want, got)
		}
	}
}

func TestLbListenerTLSConflictVersionsAndHSTS(t *testing.T) {
	https := listenerTLS{security: cmn.LBServHTTPS}
	first := listenerTestRule(listenerTestTuples("20.20.20.1", 2045, "", "/a", ""), cmn.LBModeFullProxy, https)
	R := listenerTestTable(first)
	incoming := listenerTestTuples("20.20.20.1", 2045, "", "/b", "")

	ask := func(f func(*cmn.LbServiceArg)) listenerTLS {
		s := &cmn.LbServiceArg{Security: cmn.LBServHTTPS}
		f(s)
		return listenerTLSOfServ(s)
	}
	cases := []struct {
		args  []string
		ask   listenerTLS
		value string
	}{
		{[]string{"tls_versions"}, ask(func(s *cmn.LbServiceArg) { s.TlsVersions = []string{"TLSv1.3"} }), "TLSv1.3"},
		{[]string{"tls_ciphers"}, ask(func(s *cmn.LbServiceArg) { s.TlsCiphers = "TLS_AES_256_GCM_SHA384" }), "TLS_AES"},
		{[]string{"hsts_max_age", "hsts_include_subdomains"},
			ask(func(s *cmn.LbServiceArg) { s.HstsMaxAge, s.HstsIncludeSubdomains = 31536000, true }), "31536000"},
	}
	for _, c := range cases {
		other, diff := R.lbListenerTLSConflict(nil, &incoming, c.ask)
		if other != first {
			t.Fatalf("%v: admitted beside a rule with the defaults", c.args)
		}
		if !reflect.DeepEqual(diff, c.args) {
			t.Errorf("%v: diff = %v", c.args, diff)
		}
		msg := listenerTLSConflictError(other, diff).Error()
		for _, want := range append([]string{`path "/a"`, "TLS versions and ciphers", "HSTS header"}, c.args...) {
			if !strings.Contains(msg, want) {
				t.Errorf("refusal %q does not name %s", msg, want)
			}
		}
		if strings.Contains(msg, c.value) {
			t.Errorf("refusal %q carries the value %q", msg, c.value)
		}
	}

	// The defaults named share the listener.
	same := ask(func(s *cmn.LbServiceArg) { s.TlsVersions = []string{"TLSv1.2", "TLSv1.3"} })
	if other, diff := R.lbListenerTLSConflict(nil, &incoming, same); other != nil {
		t.Fatalf("the default versions named were refused: %v", diff)
	}

	// The only rule of a listener changes its own versions: its replace
	// recreates the listener from it.
	if other, _ := R.lbListenerTLSConflict(first, &first.tuples, cases[0].ask); other != nil {
		t.Fatalf("the only rule of a listener could not change its own versions")
	}
}
