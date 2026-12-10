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
	"crypto/sha256"
	"fmt"
	"strings"

	cmn "github.com/loxilb-io/loxilb/common"
)

// listenerTLS is the part of a full-proxy rule that the data plane keeps once
// per listener and not once per rule. Rules that differ only in host, path or
// model share one listener, so they share its security mode, the client
// certificate verification of its frontend TLS context and the TLS contexts
// of its backend leg: whichever rule created the listener decides for all of
// them.
type listenerTLS struct {
	security cmn.LBSec
	frontend frontendMTLS
	backend  cmn.BackendTLSPolicy
}

// frontendMTLS is the client certificate verification a rule asks for, in the
// form the data plane applies it: two requests the listener would serve alike
// compare equal.
type frontendMTLS struct {
	mode      string // "optional" or "required"; empty when no certificate is verified
	ca        string // where the CA bundle comes from; empty when disabled
	requireCN bool
	cnPattern string // empty unless requireCN: the pattern is not read without it
	crlPath   string // the explicit CRL file; the default one follows from ca
}

// frontendMTLSOf reads the verification of mtls_frontend. No object, no mode
// and "disabled" are the same request, the zero value, and with it the other
// members do not reach the listener.
func frontendMTLSOf(f *cmn.MTLSFrontendConfig) frontendMTLS {
	if f == nil || f.ClientCertMode == "" || f.ClientCertMode == "disabled" {
		return frontendMTLS{}
	}
	m := frontendMTLS{
		mode:      f.ClientCertMode,
		ca:        frontendCASource(f),
		requireCN: f.RequireClientCN,
		crlPath:   f.ClientCRLPath,
	}
	if m.requireCN {
		m.cnPattern = f.ClientCNPattern
	}
	return m
}

// frontendCASource names where the client CA bundle of a rule comes from: the
// certificate ID it names, the file it names, which the data path prefers
// over an inline bundle when both are given, or else the inline bundle, by
// the file the bundle is installed as. That file is named after the decoded
// certificates, so two inline bundles that differ only in their base64 line
// breaks are one source. A certificate ID and the file under it are two
// sources: only the ID is reloaded when the certificate is replaced.
func frontendCASource(f *cmn.MTLSFrontendConfig) string {
	if f.ClientCACertID != "" {
		return "cert:" + f.ClientCACertID
	}
	if f.ClientCAPath != "" {
		return "path:" + f.ClientCAPath
	}
	if f.ClientCACertData == "" {
		return ""
	}
	if bundle, err := cmn.DecodeFrontendClientCA(f.ClientCACertData); err == nil {
		return "inline:" + cmn.FrontendClientCAFilename(bundle)
	}
	// Not reached for a rule that was admitted; kept apart from any bundle.
	return fmt.Sprintf("inline-undecoded:%x", sha256.Sum256([]byte(f.ClientCACertData)))
}

func listenerTLSOfServ(serv *cmn.LbServiceArg) listenerTLS {
	return listenerTLS{
		security: serv.Security,
		frontend: frontendMTLSOf(serv.MTLSFrontend),
		backend:  cmn.BackendTLSPolicyOf(serv),
	}
}

func listenerTLSOfRule(r *ruleEnt) listenerTLS {
	return listenerTLS{
		security: r.secMode,
		frontend: frontendMTLSOf(r.mtlsFrontend),
		backend: cmn.BackendTLSPolicy{
			Verify:       backendVerifyOf(r.mtlsBackend),
			CACertID:     r.backendCaCertId,
			ClientCertID: r.backendClientCertId,
			ServerName:   r.backendTLSServerName,
		},
	}
}

// listenerTLSDiff names the arguments in which two rules of one listener
// disagree, in a fixed order. Empty: the two can share the listener.
func listenerTLSDiff(a, b listenerTLS) []string {
	var diff []string
	if a.security != b.security {
		diff = append(diff, "security")
	}
	if a.frontend.mode != b.frontend.mode {
		diff = append(diff, "mtls_frontend.client_cert_mode")
	}
	if a.frontend.ca != b.frontend.ca {
		diff = append(diff, "mtls_frontend client CA")
	}
	if a.frontend.requireCN != b.frontend.requireCN {
		diff = append(diff, "mtls_frontend.require_client_cn")
	}
	if a.frontend.cnPattern != b.frontend.cnPattern {
		diff = append(diff, "mtls_frontend.client_cn_pattern")
	}
	if a.frontend.crlPath != b.frontend.crlPath {
		diff = append(diff, "mtls_frontend.client_crl_path")
	}
	if a.backend.Verify != b.backend.Verify {
		diff = append(diff, "mtls_backend.verify_server_cert")
	}
	if a.backend.CACertID != b.backend.CACertID {
		diff = append(diff, "backend_ca_cert_id")
	}
	if a.backend.ClientCertID != b.backend.ClientCertID {
		diff = append(diff, "backend_client_cert_id")
	}
	if a.backend.ServerName != b.backend.ServerName {
		diff = append(diff, "backend_tls_server_name")
	}
	return diff
}

// listenerRuleName identifies a rule among the rules of one listener, by the
// arguments that tell them apart.
func listenerRuleName(t *ruleTuples) string {
	var parts []string
	if t.path != "" {
		parts = append(parts, fmt.Sprintf("host %q", t.path))
	}
	if t.pathPrefix != "" {
		parts = append(parts, fmt.Sprintf("path %q", t.pathPrefix))
	}
	if t.modelName != "" {
		parts = append(parts, fmt.Sprintf("model %q", t.modelName))
	}
	if len(parts) == 0 {
		return "the rule without host, path or model"
	}
	return "the rule with " + strings.Join(parts, ", ")
}

// lbListenerTLSConflict looks for a full-proxy rule on the listener of rt,
// other than self, whose listener-wide TLS settings differ from want. It
// returns that rule and the arguments that differ, or nil. Among several it
// returns the one with the smallest key, so the answer does not depend on
// map order.
func (R *RuleH) lbListenerTLSConflict(self *ruleEnt, rt *ruleTuples, want listenerTLS) (*ruleEnt, []string) {
	var found *ruleEnt
	var foundKey string
	var foundDiff []string
	for key, r := range R.tables[RtLB].eMap {
		if r == self {
			continue
		}
		at, ok := r.act.action.(*ruleLBActs)
		if !ok || at.mode != cmn.LBModeFullProxy {
			continue
		}
		if !r.tuples.l3Dst.addr.IP.Equal(rt.l3Dst.addr.IP) ||
			r.tuples.l4Prot.val != rt.l4Prot.val ||
			r.tuples.l4Dst.valMin != rt.l4Dst.valMin {
			continue
		}
		diff := listenerTLSDiff(want, listenerTLSOfRule(r))
		if len(diff) == 0 {
			continue
		}
		if found == nil || key < foundKey {
			found, foundKey, foundDiff = r, key, diff
		}
	}
	return found, foundDiff
}

// listenerTLSConflictError is the refusal of a rule that cannot share its
// listener. It names the rule already there and the arguments, never a value.
func listenerTLSConflictError(other *ruleEnt, diff []string) error {
	return fmt.Errorf("%s: %s is already on this address, port and protocol with a different value; "+
		"rules that share a listener share its security mode, client certificate verification and backend TLS policy",
		strings.Join(diff, ", "), listenerRuleName(&other.tuples))
}
