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
	"path/filepath"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
	opts "github.com/loxilb-io/loxilb/options"
)

// frontendTestConfigPath points the configuration directory, where inline
// client CA bundles are installed, at a directory of the test.
func frontendTestConfigPath(t *testing.T) string {
	t.Helper()
	old := opts.Opts.ConfigPath
	t.Cleanup(func() { opts.Opts.ConfigPath = old })
	opts.Opts.ConfigPath = t.TempDir()
	return opts.Opts.ConfigPath
}

func TestFrontendClientCAName(t *testing.T) {
	configPath := t.TempDir()
	inline, err := cmn.FrontendClientCAFile(configPath, makeFrontendTestCA(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, path, want string
	}{
		{"nothing installed", "", cmn.FrontendTLSNoCA},
		{"the CA bundle under an ID", frontendClientCACertIDPath("client-ca"), "client-ca"},
		{"another file under an ID",
			filepath.Join(cmn.CertManagedDir, "client-ca", "server.crt"),
			filepath.Join(cmn.CertManagedDir, "client-ca", "server.crt")},
		{"a CA bundle deeper than an ID",
			filepath.Join(cmn.CertManagedDir, "a", "client-ca", "ca.crt"),
			filepath.Join(cmn.CertManagedDir, "a", "client-ca", "ca.crt")},
		{"a file of the operator", "/etc/ssl/client-ca.pem", "/etc/ssl/client-ca.pem"},
		{"an inline bundle", inline, cmn.FrontendTLSInlineCA},
		{"beside the inline bundles",
			filepath.Join(filepath.Dir(inline), "sub", "ca.pem"),
			filepath.Join(filepath.Dir(inline), "sub", "ca.pem")},
	} {
		if got := frontendClientCAName(c.path, configPath); got != c.want {
			t.Errorf("%s: %q reads %q, want %q", c.name, c.path, got, c.want)
		}
	}
}

func TestFrontendTLSEffective(t *testing.T) {
	configPath := frontendTestConfigPath(t)
	https := listenerTLS{security: cmn.LBServHTTPS}
	tuples := listenerTestTuples("20.20.20.1", 2041, "", "", "")
	rule := func(f *cmn.MTLSFrontendConfig) *ruleEnt {
		return listenerTestFrontend(listenerTestRule(tuples, cmn.LBModeFullProxy, https), f)
	}
	byID := &cmn.MTLSFrontendConfig{ClientCertMode: "required", ClientCACertID: "client-ca",
		RequireClientCN: true, ClientCNPattern: "*.corp.example"}
	installed := frontendTLSInstalled{tls: true, mode: 2, requireCN: true, cnPattern: "*.corp.example",
		caPath: frontendClientCACertIDPath("client-ca"), generation: 2}

	// Only a rule whose listener terminates TLS has clients to verify, and
	// the data plane is asked for no other.
	for name, r := range map[string]*ruleEnt{
		"not a proxy": listenerTestRule(tuples, cmn.LBModeDefault, https),
		"plain HTTP":  listenerTestRule(tuples, cmn.LBModeFullProxy, listenerTLS{}),
	} {
		if r.hasFrontendTLS() {
			t.Errorf("%s: asks the data plane", name)
		}
		if eff := r.frontendTLSEffective(installed, true, true); eff != nil {
			t.Errorf("%s: reports %+v", name, eff)
		}
	}
	for _, sec := range []cmn.LBSec{cmn.LBServHTTPS, cmn.LBServE2EHTTPS} {
		if !listenerTestRule(tuples, cmn.LBModeFullProxy, listenerTLS{security: sec}).hasFrontendTLS() {
			t.Errorf("security %d: does not ask the data plane", sec)
		}
	}

	// What the listener runs is what is reported, member for member, and the
	// CA bundle reads as the rule names it.
	bundle := makeFrontendTestCA(t, 1)
	inlinePath, err := cmn.FrontendClientCAFile(configPath, bundle)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		f    *cmn.MTLSFrontendConfig
		st   frontendTLSInstalled
		want cmn.FrontendTLSEffectiveArg
	}{
		{"a certificate ID", byID, installed,
			cmn.FrontendTLSEffectiveArg{Status: cmn.BackendTLSApplied, ClientCertMode: "required",
				ClientCA: "client-ca", RequireClientCN: true, ClientCNPattern: "*.corp.example", Generation: 2}},
		{"an inline bundle",
			&cmn.MTLSFrontendConfig{ClientCertMode: "optional", ClientCACertData: base64.StdEncoding.EncodeToString(bundle)},
			frontendTLSInstalled{tls: true, mode: 1, caPath: inlinePath},
			cmn.FrontendTLSEffectiveArg{Status: cmn.BackendTLSApplied, ClientCertMode: "optional",
				ClientCA: cmn.FrontendTLSInlineCA}},
		{"a file of the operator",
			&cmn.MTLSFrontendConfig{ClientCertMode: "required", ClientCAPath: "/etc/ssl/client-ca.pem"},
			frontendTLSInstalled{tls: true, mode: 2, caPath: "/etc/ssl/client-ca.pem", generation: 1},
			cmn.FrontendTLSEffectiveArg{Status: cmn.BackendTLSApplied, ClientCertMode: "required",
				ClientCA: "/etc/ssl/client-ca.pem", Generation: 1}},
		// No request and nothing installed is applied too, and never reads
		// as verifying, whatever members a disabled request carries.
		{"no request", nil, frontendTLSInstalled{tls: true},
			cmn.FrontendTLSEffectiveArg{Status: cmn.BackendTLSApplied, ClientCertMode: "disabled",
				ClientCA: cmn.FrontendTLSNoCA}},
		{"a disabled request",
			&cmn.MTLSFrontendConfig{ClientCertMode: "disabled", ClientCACertID: "client-ca", RequireClientCN: true, ClientCNPattern: "*.corp.example"},
			frontendTLSInstalled{tls: true},
			cmn.FrontendTLSEffectiveArg{Status: cmn.BackendTLSApplied, ClientCertMode: "disabled",
				ClientCA: cmn.FrontendTLSNoCA}},
	} {
		eff := rule(c.f).frontendTLSEffective(c.st, true, true)
		if eff == nil || *eff != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, eff, c.want)
		}
	}

	// No listener yet, or one that has not reported: nothing is installed,
	// whatever the rule asks for.
	nothing := cmn.FrontendTLSEffectiveArg{Status: cmn.BackendTLSPending, ClientCertMode: "disabled", ClientCA: cmn.FrontendTLSNoCA}
	for name, eff := range map[string]*cmn.FrontendTLSEffectiveArg{
		"no listener":      rule(byID).frontendTLSEffective(installed, false, true),
		"nothing reported": rule(byID).frontendTLSEffective(frontendTLSInstalled{}, true, true),
	} {
		if eff == nil || *eff != nothing {
			t.Errorf("%s: %+v, want %+v", name, eff, nothing)
		}
	}

	// A build that cannot verify says so, and reports no verification even
	// when the rule carries a request from somewhere.
	unsupported := cmn.FrontendTLSEffectiveArg{Status: cmn.BackendTLSUnsupported, ClientCertMode: "disabled", ClientCA: cmn.FrontendTLSNoCA}
	if eff := rule(byID).frontendTLSEffective(installed, true, false); eff == nil || *eff != unsupported {
		t.Errorf("a build without support: %+v, want %+v", eff, unsupported)
	}

	// The listener runs something else: the status says so and the members
	// stay those of what is installed, not of what was asked.
	for _, c := range []struct {
		name string
		f    *cmn.MTLSFrontendConfig
		st   frontendTLSInstalled
	}{
		{"no verification", byID, frontendTLSInstalled{tls: true, generation: 2}},
		{"optional", byID, frontendTLSInstalled{tls: true, mode: 1, requireCN: true, cnPattern: "*.corp.example",
			caPath: installed.caPath, generation: 2}},
		{"another certificate ID", byID, frontendTLSInstalled{tls: true, mode: 2, requireCN: true, cnPattern: "*.corp.example",
			caPath: frontendClientCACertIDPath("other-ca"), generation: 2}},
		{"an inline bundle", byID, frontendTLSInstalled{tls: true, mode: 2, requireCN: true, cnPattern: "*.corp.example",
			caPath: inlinePath, generation: 2}},
		{"no name check", byID, frontendTLSInstalled{tls: true, mode: 2, caPath: installed.caPath, generation: 2}},
		{"another name check", byID, frontendTLSInstalled{tls: true, mode: 2, requireCN: true, cnPattern: "*.other.example",
			caPath: installed.caPath, generation: 2}},
		// A rule that asks for nothing on a listener that verifies clients
		// does not read as applied either.
		{"verification not asked for", nil, installed},
	} {
		st := c.st
		eff := rule(c.f).frontendTLSEffective(st, true, true)
		if eff == nil || eff.Status != cmn.BackendTLSFailed {
			t.Errorf("%s: %+v, want failed", c.name, eff)
			continue
		}
		if eff.ClientCertMode != frontendTLSModeName(st.mode) || eff.ClientCA != frontendClientCAName(st.caPath, configPath) ||
			eff.RequireClientCN != st.requireCN || eff.ClientCNPattern != st.cnPattern || eff.Generation != st.generation {
			t.Errorf("%s: the report %+v is not what is installed %+v", c.name, eff, st)
		}
	}

	// The CA agrees but the listener kept a context older than the bundle
	// now under the ID.
	kept := rule(byID)
	kept.frontendTLSKept = true
	if eff := kept.frontendTLSEffective(installed, true, true); eff == nil || eff.Status != cmn.BackendTLSFailed ||
		eff.ClientCA != "client-ca" || eff.Generation != 2 {
		t.Errorf("a kept context: %+v, want failed with the installed policy", eff)
	}
}
