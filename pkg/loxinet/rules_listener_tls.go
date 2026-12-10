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
// model share one listener, so they share its security mode, the protocol
// versions, ciphers and client certificate verification of its frontend TLS
// context, its HSTS header and the TLS contexts of its backend leg: whichever
// rule created the listener decides for all of them.
type listenerTLS struct {
	security cmn.LBSec
	tls      frontendTLS
	frontend frontendMTLS
	backend  cmn.BackendTLSPolicy
}

// The protocol versions a TLS context accepts when a rule names none, as the
// 0x03xx ordinals of tlsVersionsToRange.
const (
	tlsVersionDefaultMin uint8 = 0x03 // TLS 1.2
	tlsVersionDefaultMax uint8 = 0x04 // TLS 1.3
)

// frontendTLS is what the frontend TLS context of a listener and the HTTP
// answers it sends take from tls_versions, tls_ciphers and the three HSTS
// arguments, in the form the data plane applies them: two requests the
// listener would serve alike compare equal.
type frontendTLS struct {
	minVersion            uint8  // the lowest version accepted, as an ordinal of tlsVersionsToRange; 0 for the default
	maxVersion            uint8  // the highest; 0 for the default
	ciphers               string // as given; empty for the built-in lists
	hstsMaxAge            uint32 // 0: no header is sent, and the two flags are not read
	hstsIncludeSubdomains bool
	hstsPreload           bool
}

// frontendTLSOf reads the arguments of a rule with the given security mode. A
// listener without TLS reads none of them, so they are the zero value there.
// A version bound that is the default one is 0, as is a bound not named, so
// no tls_versions and [TLSv1.2, TLSv1.3] are one request.
func frontendTLSOf(sec cmn.LBSec, versions []string, ciphers string, hstsMaxAge uint32, includeSubdomains, preload bool) frontendTLS {
	if sec != cmn.LBServHTTPS && sec != cmn.LBServE2EHTTPS {
		return frontendTLS{}
	}
	t := frontendTLS{ciphers: ciphers, hstsMaxAge: hstsMaxAge}
	t.minVersion, t.maxVersion = tlsVersionsToRange(versions)
	if t.minVersion == tlsVersionDefaultMin {
		t.minVersion = 0
	}
	if t.maxVersion == tlsVersionDefaultMax {
		t.maxVersion = 0
	}
	if hstsMaxAge != 0 {
		t.hstsIncludeSubdomains = includeSubdomains
		t.hstsPreload = preload
	}
	return t
}

// tlsVersionsToRange collapses the Octavia tls_versions list to a min..max range encoded as the
// low-byte 0x03xx OpenSSL ordinal (TLSv1.0⇒0x01, TLSv1.1⇒0x02, TLSv1.2⇒0x03, TLSv1.3⇒0x04);
// 0 ⇒ today's hardcoded floor/ceiling. Non-contiguous selections collapse to
// the [min..max] span (Octavia documents this approximation). An empty list ⇒ (0,0) ⇒ unchanged.
func tlsVersionsToRange(versions []string) (uint8, uint8) {
	ord := func(v string) uint8 {
		switch strings.ToUpper(strings.TrimSpace(v)) {
		case "TLSV1.0", "TLS1.0", "TLSV1":
			return 0x01
		case "TLSV1.1", "TLS1.1":
			return 0x02
		case "TLSV1.2", "TLS1.2":
			return 0x03
		case "TLSV1.3", "TLS1.3":
			return 0x04
		default:
			return 0
		}
	}
	var minV, maxV uint8
	for _, v := range versions {
		o := ord(v)
		if o == 0 {
			continue
		}
		if minV == 0 || o < minV {
			minV = o
		}
		if o > maxV {
			maxV = o
		}
	}
	return minV, maxV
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
		tls: frontendTLSOf(serv.Security, serv.TlsVersions, serv.TlsCiphers,
			serv.HstsMaxAge, serv.HstsIncludeSubdomains, serv.HstsPreload),
		frontend: frontendMTLSOf(serv.MTLSFrontend),
		backend:  cmn.BackendTLSPolicyOf(serv),
	}
}

func listenerTLSOfRule(r *ruleEnt) listenerTLS {
	return listenerTLS{
		security: r.secMode,
		tls: frontendTLSOf(r.secMode, r.tlsVersions, r.tlsCiphers,
			r.hstsMaxAge, r.hstsIncludeSubdomains, r.hstsPreload),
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
	if a.tls.minVersion != b.tls.minVersion || a.tls.maxVersion != b.tls.maxVersion {
		diff = append(diff, "tls_versions")
	}
	if a.tls.ciphers != b.tls.ciphers {
		diff = append(diff, "tls_ciphers")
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
	if a.tls.hstsMaxAge != b.tls.hstsMaxAge {
		diff = append(diff, "hsts_max_age")
	}
	if a.tls.hstsIncludeSubdomains != b.tls.hstsIncludeSubdomains {
		diff = append(diff, "hsts_include_subdomains")
	}
	if a.tls.hstsPreload != b.tls.hstsPreload {
		diff = append(diff, "hsts_preload")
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
		"rules that share a listener share its security mode, TLS versions and ciphers, client certificate verification, HSTS header and backend TLS policy",
		strings.Join(diff, ", "), listenerRuleName(&other.tuples))
}
