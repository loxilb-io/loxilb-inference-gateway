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

package common

import (
	"strings"
	"testing"
)

func TestFrontendTLSBuildPrecondition(t *testing.T) {
	if perr := FrontendTLSBuildPrecondition(true); perr != nil {
		t.Fatalf("a build with support is not ready: %v", perr)
	}
	perr := FrontendTLSBuildPrecondition(false)
	if perr == nil || perr.Reason != ReasonFrontendTLSNotBuilt {
		t.Fatalf("a build without support: %+v", perr)
	}
}

func TestFrontendClientCACertIDOf(t *testing.T) {
	for _, c := range []struct {
		name string
		f    *MTLSFrontendConfig
		want string
	}{
		{"no object", nil, ""},
		{"no mode", &MTLSFrontendConfig{ClientCACertID: "client-ca"}, ""},
		{"disabled", &MTLSFrontendConfig{ClientCertMode: "disabled", ClientCACertID: "client-ca"}, ""},
		{"optional", &MTLSFrontendConfig{ClientCertMode: "optional", ClientCACertID: "client-ca"}, "client-ca"},
		{"required", &MTLSFrontendConfig{ClientCertMode: "required", ClientCACertID: "client-ca"}, "client-ca"},
		{"a file", &MTLSFrontendConfig{ClientCertMode: "required", ClientCAPath: "/ca.pem"}, ""},
	} {
		if got := FrontendClientCACertIDOf(c.f); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// A client CA named by certificate ID must be a CA bundle of the registry and
// the only CA the rule names. Each refusal names the argument at fault.
func TestMTLSFrontendValidateCertID(t *testing.T) {
	if !MTLSBuild {
		t.Skip("a build without client certificate support refuses every mtls_frontend")
	}
	certDir(t)
	required := func(f MTLSFrontendConfig) *MTLSFrontendConfig {
		f.ClientCertMode = "required"
		return &f
	}
	for _, c := range []struct {
		name string
		f    *MTLSFrontendConfig
		want string // a part of the refusal; empty when accepted
	}{
		{"a CA bundle", required(MTLSFrontendConfig{ClientCACertID: "be-ca"}), ""},
		{"optional", &MTLSFrontendConfig{ClientCertMode: "optional", ClientCACertID: "be-ca"}, ""},
		{"with a name check", required(MTLSFrontendConfig{ClientCACertID: "be-ca",
			RequireClientCN: true, ClientCNPattern: "*.corp.example"}), ""},
		{"disabled names anything", &MTLSFrontendConfig{ClientCertMode: "disabled", ClientCACertID: "absent"}, ""},
		{"with a file", required(MTLSFrontendConfig{ClientCACertID: "be-ca", ClientCAPath: "/ca.pem"}),
			"client_ca_cert_id cannot be given with client_ca_path or client_ca_cert_data"},
		{"with a bundle", required(MTLSFrontendConfig{ClientCACertID: "be-ca", ClientCACertData: "x"}),
			"client_ca_cert_id cannot be given with client_ca_path or client_ca_cert_data"},
		{"a client certificate", required(MTLSFrontendConfig{ClientCACertID: "be-client"}),
			`client_ca_cert_id: the certificate under this ID has usage "client"`},
		{"a listener certificate", required(MTLSFrontendConfig{ClientCACertID: "listener"}),
			`client_ca_cert_id: the certificate under this ID has usage "server"`},
		{"nothing registered", required(MTLSFrontendConfig{ClientCACertID: "absent"}),
			`client_ca_cert_id: no certificate with usage "ca"`},
		{"not an ID", required(MTLSFrontendConfig{ClientCACertID: "../be-ca"}), "client_ca_cert_id: "},
		{"no CA", required(MTLSFrontendConfig{}),
			"client_ca_path, client_ca_cert_data or client_ca_cert_id required"},
	} {
		err := c.f.Validate()
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: refused: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want a refusal with %q", c.name, err, c.want)
		}
	}
}
