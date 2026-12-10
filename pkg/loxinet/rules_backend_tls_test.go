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
	"sort"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
)

// A replaced certificate is pushed again to the full-proxy rules that name
// it, for the client CA of their listener or for their backend leg, and to
// no other rule.
func TestLbRulesOfCert(t *testing.T) {
	https := listenerTLS{security: cmn.LBServHTTPS}
	at := func(port uint16) ruleTuples { return listenerTestTuples("20.20.20.1", port, "a.example", "", "") }
	byID := func(mode, id string) *cmn.MTLSFrontendConfig {
		return &cmn.MTLSFrontendConfig{ClientCertMode: mode, ClientCACertID: id}
	}
	proxy := func(port uint16, want listenerTLS) *ruleEnt {
		return listenerTestRule(at(port), cmn.LBModeFullProxy, want)
	}

	clientCA := listenerTestFrontend(proxy(2041, https), byID("required", "shared"))
	optional := listenerTestFrontend(proxy(2042, https), byID("optional", "shared"))
	backendCA := proxy(2043, listenerTLS{security: cmn.LBServE2EHTTPS,
		backend: cmn.BackendTLSPolicy{Verify: true, CACertID: "shared"}})
	backendClient := proxy(2044, listenerTLS{security: cmn.LBServE2EHTTPS,
		backend: cmn.BackendTLSPolicy{ClientCertID: "shared"}})
	both := listenerTestFrontend(proxy(2045, listenerTLS{security: cmn.LBServE2EHTTPS,
		backend: cmn.BackendTLSPolicy{Verify: true, CACertID: "shared"}}), byID("required", "shared"))
	disabled := listenerTestFrontend(proxy(2046, https), byID("disabled", "shared"))
	other := listenerTestFrontend(proxy(2047, https), byID("required", "other"))
	byFile := listenerTestFrontend(proxy(2048, https),
		&cmn.MTLSFrontendConfig{ClientCertMode: "required", ClientCAPath: frontendClientCACertIDPath("shared")})
	notProxy := listenerTestRule(at(2049), cmn.LBModeDefault, listenerTLS{security: cmn.LBServE2EHTTPS,
		backend: cmn.BackendTLSPolicy{Verify: true, CACertID: "shared"}})
	R := listenerTestTable(clientCA, optional, backendCA, backendClient, both, disabled, other, byFile, notProxy)

	names := map[*ruleEnt]string{clientCA: "client CA", optional: "optional client CA", backendCA: "backend CA",
		backendClient: "backend client", both: "both legs", disabled: "disabled client CA", other: "another ID",
		byFile: "the file under the ID", notProxy: "not a proxy"}
	inKeyOrder := func(rules ...*ruleEnt) []*ruleEnt {
		sort.Slice(rules, func(i, j int) bool { return rules[i].tuples.ruleKey() < rules[j].tuples.ruleKey() })
		return rules
	}
	for _, c := range []struct {
		certID string
		want   []*ruleEnt
	}{
		{"shared", inKeyOrder(clientCA, optional, backendCA, backendClient, both)},
		{"other", []*ruleEnt{other}},
		{"absent", nil},
	} {
		got := R.lbRulesOfCert(c.certID)
		if len(got) != len(c.want) {
			t.Errorf("%q: %d rules, want %d", c.certID, len(got), len(c.want))
		}
		for i := range got {
			if i >= len(c.want) || got[i] != c.want[i] {
				t.Errorf("%q: rule %d is %s", c.certID, i, names[got[i]])
			}
		}
	}

	// A rule that names the ID for both legs keeps a status for each.
	if !both.refersToFrontendCert("shared") || !both.refersToBackendCert("shared") {
		t.Errorf("both legs: frontend %v, backend %v", both.refersToFrontendCert("shared"), both.refersToBackendCert("shared"))
	}
	if clientCA.refersToBackendCert("shared") || backendCA.refersToFrontendCert("shared") {
		t.Errorf("one leg reads as the other")
	}
}
