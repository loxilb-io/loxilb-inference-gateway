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

package handler

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
)

// A rule reads back the member timeouts, the TLS hardening values and the
// CRL path it stores.
func TestSerializeLBRuleReadsBackStoredValues(t *testing.T) {
	lb := cmn.LbRuleMod{Serv: cmn.LbServiceArg{
		TimeoutMemberConnect:  1500,
		TimeoutMemberData:     30000,
		TimeoutTcpInspect:     250,
		AlpnProtocols:         []string{"h2", "http/1.1"},
		TlsCiphers:            "ECDHE-RSA-AES256-GCM-SHA384",
		TlsVersions:           []string{"TLSv1.2", "TLSv1.3"},
		HstsMaxAge:            31536000,
		HstsIncludeSubdomains: true,
		HstsPreload:           true,
		MTLSFrontend: &cmn.MTLSFrontendConfig{
			ClientCertMode: "require",
			ClientCRLPath:  "/etc/loxilb/crl/clients.pem",
		},
	}}

	wire, err := json.Marshal(serializeLBRule(lb).ServiceArguments)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]interface{}
	if err := json.Unmarshal(wire, &got); err != nil {
		t.Fatal(err)
	}

	want := map[string]interface{}{
		"timeoutMemberConnect":    float64(1500),
		"timeoutMemberData":       float64(30000),
		"timeoutTcpInspect":       float64(250),
		"alpn_protocols":          []interface{}{"h2", "http/1.1"},
		"tls_ciphers":             "ECDHE-RSA-AES256-GCM-SHA384",
		"tls_versions":            []interface{}{"TLSv1.2", "TLSv1.3"},
		"hsts_max_age":            float64(31536000),
		"hsts_include_subdomains": true,
		"hsts_preload":            true,
	}
	for key, value := range want {
		if !reflect.DeepEqual(got[key], value) {
			t.Errorf("%s reads back %v, want %v", key, got[key], value)
		}
	}
	mtls, _ := got["mtls_frontend"].(map[string]interface{})
	if mtls["client_crl_path"] != "/etc/loxilb/crl/clients.pem" {
		t.Errorf("mtls_frontend.client_crl_path reads back %v", mtls["client_crl_path"])
	}

	// A rule that stores none of them reads back none of them.
	wire, _ = json.Marshal(serializeLBRule(cmn.LbRuleMod{}).ServiceArguments)
	got = nil
	_ = json.Unmarshal(wire, &got)
	for _, key := range []string{"timeoutMemberConnect", "timeoutMemberData", "timeoutTcpInspect",
		"tls_ciphers", "hsts_max_age", "hsts_include_subdomains", "hsts_preload"} {
		if value, present := got[key]; present {
			t.Errorf("%s reads back %v on a rule that does not store it", key, value)
		}
	}
}

// mtls_frontend reads back as it was sent: a client compares it with what it
// sends to tell whether the rule needs to be sent again. client_ca_cert_data
// is the string received, line breaks included, and require_client_cn is
// always there, false when it was not sent.
func TestSerializeLBRuleReadsBackFrontendMTLSAsSent(t *testing.T) {
	// The serializer does not decode it; any base64 with line breaks will do.
	raw := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("not a certificate, read back as sent. ", 4)))
	data := raw[:64] + "\n" + raw[64:] + "\n"
	lb := cmn.LbRuleMod{Serv: cmn.LbServiceArg{MTLSFrontend: &cmn.MTLSFrontendConfig{
		ClientCertMode:   "required",
		ClientCACertData: data,
	}}}

	wire, err := json.Marshal(serializeLBRule(lb).ServiceArguments)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		MTLSFrontend map[string]interface{} `json:"mtls_frontend"`
	}
	if err := json.Unmarshal(wire, &got); err != nil {
		t.Fatal(err)
	}
	if got.MTLSFrontend["client_ca_cert_data"] != data {
		t.Errorf("client_ca_cert_data reads back %q, want the string sent %q", got.MTLSFrontend["client_ca_cert_data"], data)
	}
	if value, present := got.MTLSFrontend["require_client_cn"]; !present || value != false {
		t.Errorf("require_client_cn reads back %v (present %v), want false", value, present)
	}
}

// A client CA named by certificate ID reads back by its ID, and what the
// listener runs reads back beside the request, its CA by name: never the file
// the registry keeps under the ID.
func TestSerializeLBRuleReadsBackFrontendCACertID(t *testing.T) {
	lb := cmn.LbRuleMod{Serv: cmn.LbServiceArg{
		MTLSFrontend: &cmn.MTLSFrontendConfig{ClientCertMode: "required", ClientCACertID: "client-ca"},
		FrontendTLSEffective: &cmn.FrontendTLSEffectiveArg{Status: cmn.BackendTLSApplied,
			ClientCertMode: cmn.FrontendTLSModeRequired, ClientCA: "client-ca", Generation: 2},
	}}
	wire, err := json.Marshal(serializeLBRule(lb).ServiceArguments)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		MTLSFrontend map[string]interface{} `json:"mtls_frontend"`
		Effective    map[string]interface{} `json:"frontend_tls_effective"`
	}
	if err := json.Unmarshal(wire, &got); err != nil {
		t.Fatal(err)
	}
	if got.MTLSFrontend["client_ca_cert_id"] != "client-ca" {
		t.Errorf("client_ca_cert_id reads back %v", got.MTLSFrontend["client_ca_cert_id"])
	}
	for _, key := range []string{"client_ca_path", "client_ca_cert_data"} {
		if value, present := got.MTLSFrontend[key]; present {
			t.Errorf("%s reads back %v, not sent", key, value)
		}
	}
	want := map[string]interface{}{"status": "applied", "client_cert_mode": "required", "client_ca": "client-ca",
		"require_client_cn": false, "generation": float64(2)}
	if !reflect.DeepEqual(got.Effective, want) {
		t.Errorf("frontend_tls_effective reads back %v, want %v", got.Effective, want)
	}
	if strings.Contains(string(wire), cmn.CertManagedDir) {
		t.Errorf("a read names the registry's files: %s", wire)
	}

	// A rule whose listener does not terminate TLS has nothing to report.
	wire, err = json.Marshal(serializeLBRule(cmn.LbRuleMod{}).ServiceArguments)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(wire), "frontend_tls_effective") {
		t.Errorf("a rule without TLS reports %s", wire)
	}
}
