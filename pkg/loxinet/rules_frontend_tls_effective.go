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
	"path/filepath"

	cmn "github.com/loxilb-io/loxilb/common"
	opts "github.com/loxilb-io/loxilb/options"
)

// frontendTLSInstalled is the client certificate policy a listener reports.
type frontendTLSInstalled struct {
	tls        bool  // the listener terminates TLS
	mode       uint8 // 0 none, 1 optional, 2 required
	requireCN  bool
	cnPattern  string // empty unless requireCN
	caPath     string // the CA bundle file the context read; empty when none
	generation uint32
}

// hasFrontendTLS reports whether the rule's listener terminates TLS. Only
// such a rule has a client certificate policy to report, so only for such a
// rule is the data plane asked.
func (r *ruleEnt) hasFrontendTLS() bool {
	at, ok := r.act.action.(*ruleLBActs)
	return ok && at.mode == cmn.LBModeFullProxy &&
		(r.secMode == cmn.LBServHTTPS || r.secMode == cmn.LBServE2EHTTPS)
}

func frontendTLSModeName(mode uint8) string {
	switch mode {
	case 1:
		return cmn.FrontendTLSModeOptional
	case 2:
		return cmn.FrontendTLSModeRequired
	}
	return cmn.FrontendTLSModeDisabled
}

// frontendClientCAName names the CA bundle file a listener reads the way a
// rule names it: the certificate ID when it is the registry's CA bundle under
// one, "inline" when it was installed from client_ca_cert_data, else the
// path itself.
func frontendClientCAName(path, configPath string) string {
	if path == "" {
		return cmn.FrontendTLSNoCA
	}
	crt, _ := cmn.CertUsageFiles(cmn.CertUsageCA)
	dir := filepath.Dir(path)
	if filepath.Base(path) == crt && filepath.Dir(dir) == filepath.Clean(cmn.CertManagedDir) {
		return filepath.Base(dir)
	}
	if inlineDir, err := filepath.Abs(filepath.Join(configPath, cmn.FrontendClientCADir)); err == nil && dir == inlineDir {
		return cmn.FrontendTLSInlineCA
	}
	return path
}

// frontendTLSEffective sets what a listener has installed for its clients
// beside what the rule asks for. It returns nil for a rule whose listener
// does not terminate TLS, where there is nothing to report. listening says
// whether the data plane has a listener for the rule; build whether this
// build can verify client certificates at all.
//
// The status is applied only when the listener verifies clients as the rule
// asks. A rule that shares a listener it disagrees with, and a rule whose
// listener could not load a CA bundle that was replaced under the same ID,
// read failed, with the policy the listener does run.
func (r *ruleEnt) frontendTLSEffective(st frontendTLSInstalled, listening, build bool) *cmn.FrontendTLSEffectiveArg {
	if !r.hasFrontendTLS() {
		return nil
	}
	if !build {
		return &cmn.FrontendTLSEffectiveArg{Status: cmn.BackendTLSUnsupported,
			ClientCertMode: cmn.FrontendTLSModeDisabled, ClientCA: cmn.FrontendTLSNoCA}
	}
	if !listening || !st.tls {
		return &cmn.FrontendTLSEffectiveArg{Status: cmn.BackendTLSPending,
			ClientCertMode: cmn.FrontendTLSModeDisabled, ClientCA: cmn.FrontendTLSNoCA}
	}
	eff := &cmn.FrontendTLSEffectiveArg{
		Status:          cmn.BackendTLSApplied,
		ClientCertMode:  frontendTLSModeName(st.mode),
		ClientCA:        frontendClientCAName(st.caPath, opts.Opts.ConfigPath),
		RequireClientCN: st.requireCN,
		ClientCNPattern: st.cnPattern,
		Generation:      st.generation,
	}
	want := frontendMTLSOf(r.mtlsFrontend)
	wantPath := ""
	if want.mode != "" {
		// The file the data path is handed for this rule, without
		// installing anything.
		wantPath, _, _ = resolveFrontendClientCA(opts.Opts.ConfigPath, r.mtlsFrontend)
	}
	wantMode := want.mode
	if wantMode == "" {
		wantMode = cmn.FrontendTLSModeDisabled
	}
	if r.frontendTLSKept ||
		eff.ClientCertMode != wantMode ||
		st.requireCN != want.requireCN ||
		st.cnPattern != want.cnPattern ||
		st.caPath != wantPath {
		eff.Status = cmn.BackendTLSFailed
	}
	return eff
}
