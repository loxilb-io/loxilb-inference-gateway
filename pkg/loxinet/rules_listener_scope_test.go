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
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
)

// listenerScope is what the gateway does about a rule argument the data
// plane keeps once per listener.
type listenerScope struct {
	check string // "tls" or "conn": the listener check that refuses a disagreement; "" when none does
	arg   string // the argument, as the refusal names it
	set   func(*cmn.LbServiceArg)
	why   string // check "": why a disagreement is not refused
}

// listenerNativeFields are the rule values the pinned data plane keeps once
// per listener, by their name in proxy_arg_t: those it reads through the
// listener's arguments (arg_ptr), those it copies into the listener when it
// creates or takes one over, and the versions and ciphers of the frontend
// TLS context. The client certificate verification is the subject of
// TestFrontendMTLSCoversEveryMember.
var listenerNativeFields = map[string]listenerScope{
	"tls_version_min": {check: "tls", arg: "tls_versions",
		set: func(s *cmn.LbServiceArg) { s.TlsVersions = []string{"TLSv1.3"} }},
	"tls_version_max": {check: "tls", arg: "tls_versions",
		set: func(s *cmn.LbServiceArg) { s.TlsVersions = []string{"TLSv1.2"} }},
	"tls_ciphers": {check: "tls", arg: "tls_ciphers",
		set: func(s *cmn.LbServiceArg) { s.TlsCiphers = "TLS_AES_256_GCM_SHA384" }},
	"hsts_max_age": {check: "tls", arg: "hsts_max_age",
		set: func(s *cmn.LbServiceArg) { s.HstsMaxAge = 600 }},
	"hsts_include_subdomains": {check: "tls", arg: "hsts_include_subdomains",
		set: func(s *cmn.LbServiceArg) { s.HstsIncludeSubdomains = true }},
	"hsts_preload": {check: "tls", arg: "hsts_preload",
		set: func(s *cmn.LbServiceArg) { s.HstsPreload = true }},
	"have_ssl": {check: "tls", arg: "security",
		set: func(s *cmn.LbServiceArg) { s.Security = cmn.LBServE2EHTTPS }},
	"fe_conn_limit": {check: "conn", arg: "connectionLimit",
		set: func(s *cmn.LbServiceArg) { s.ConnectionLimit = 100 }},
	"timeout_tcp_inspect_ms": {check: "conn", arg: "timeoutTcpInspect",
		set: func(s *cmn.LbServiceArg) { s.TimeoutTcpInspect = 2000 }},
	"timeout_member_connect_ms": {check: "conn", arg: "timeoutMemberConnect",
		set: func(s *cmn.LbServiceArg) { s.TimeoutMemberConnect = 300 }},
	"timeout_member_data_ms": {check: "conn", arg: "timeoutMemberData",
		set: func(s *cmn.LbServiceArg) { s.TimeoutMemberData = 45000 }},
	"backend_protocol_cap": {arg: "alpn_protocols, backend_protocol",
		set: func(s *cmn.LbServiceArg) { s.AlpnProtocols, s.BackendProtocol = []string{"h2"}, "http2" },
		why: "only the protocols offered to clients are the listener's; the backend leg uses the pool's, and HTTP and gRPC routes share a listener"},
	"mcp_stateless": {why: "mcp_protocol_version, refused by lbListenerMCPConflict"},
	"sockmap_en":    {why: "sockMapMode: the pool's value is used once the pool is chosen"},
	"proxy_mode":    {why: "follows the selector, and only the N2 selector reads it from the listener"},
}

// nativeListenerReads finds the fields of listenerNativeFields in the pinned
// native source.
func nativeListenerReads(t *testing.T) map[string][]string {
	t.Helper()
	files, err := filepath.Glob("../../loxilb-ebpf/common/*.[ch]")
	if err != nil || len(files) == 0 {
		t.Fatalf("the pinned native source is needed (checkout with submodules): %v", err)
	}
	argPtr := regexp.MustCompile(`\barg_ptr->(\w+)`)
	copied := regexp.MustCompile(`\b(?:node|ent)->(?:val\.)?\w+\s*=\s*arg->(\w+)`)
	stored := regexp.MustCompile(`atomic_store_explicit\(&(?:node|ent)->\w+,\s*arg->(\w+)`)
	argRead := regexp.MustCompile(`\barg->(\w+)`)
	found := map[string][]string{}
	add := func(field, where string) {
		for _, w := range found[field] {
			if w == where {
				return
			}
		}
		found[field] = append(found[field], where)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src, name := string(b), filepath.Base(f)
		for _, re := range []*regexp.Regexp{argPtr, copied, stored} {
			for _, m := range re.FindAllStringSubmatch(src, -1) {
				add(m[1], name)
			}
		}
		if name == "sockproxy_ssl.c" {
			i := strings.Index(src, "\nproxy_apply_tls_version_cipher(")
			if i < 0 {
				t.Fatal("native proxy_apply_tls_version_cipher not found")
			}
			body := src[i:]
			body = body[:strings.Index(body, "\n}\n")]
			for _, m := range argRead.FindAllStringSubmatch(body, -1) {
				add(m[1], name+" proxy_apply_tls_version_cipher")
			}
		}
	}
	return found
}

// TestListenerWideFieldsAreDecided fails when the data plane starts to keep
// another rule value once per listener. Decide whether the rules that share
// a listener must agree on it: if so, compare it in listenerTLS or
// listenerConn; if not, say why here.
func TestListenerWideFieldsAreDecided(t *testing.T) {
	found := nativeListenerReads(t)
	var unknown, stale []string
	for f, where := range found {
		if _, ok := listenerNativeFields[f]; !ok {
			unknown = append(unknown, f+" ("+strings.Join(where, ", ")+")")
		}
	}
	for f := range listenerNativeFields {
		if _, ok := found[f]; !ok {
			stale = append(stale, f)
		}
	}
	sort.Strings(unknown)
	sort.Strings(stale)
	if len(unknown) != 0 {
		t.Errorf("the data plane keeps these once per listener and listenerNativeFields does not say what to do: %v", unknown)
	}
	if len(stale) != 0 {
		t.Errorf("listenerNativeFields names fields the data plane no longer keeps per listener: %v", stale)
	}
}

// Every value the listener checks refuse is refused under its own name, and
// the protocols offered to clients are not refused.
func TestListenerWideFieldsAreChecked(t *testing.T) {
	base := cmn.LbServiceArg{Security: cmn.LBServHTTPS, HstsMaxAge: 31536000}
	for f, sc := range listenerNativeFields {
		if sc.set == nil {
			if sc.check != "" || sc.why == "" {
				t.Errorf("%s: a check without an argument to set, or no reason", f)
			}
			continue
		}
		asked := base
		sc.set(&asked)
		tlsDiff := listenerTLSDiff(listenerTLSOfServ(&base), listenerTLSOfServ(&asked))
		connDiff := listenerConnDiff(listenerConnOfServ(&base), listenerConnOfServ(&asked))
		switch sc.check {
		case "tls":
			if len(tlsDiff) != 1 || tlsDiff[0] != sc.arg || len(connDiff) != 0 {
				t.Errorf("%s: tls diff %v, conn diff %v; want tls diff [%s]", f, tlsDiff, connDiff, sc.arg)
			}
		case "conn":
			if len(connDiff) != 1 || connDiff[0] != sc.arg || len(tlsDiff) != 0 {
				t.Errorf("%s: conn diff %v, tls diff %v; want conn diff [%s]", f, connDiff, tlsDiff, sc.arg)
			}
		case "":
			if sc.why == "" {
				t.Errorf("%s: not refused and no reason given", f)
			}
			if len(tlsDiff) != 0 || len(connDiff) != 0 {
				t.Errorf("%s (%s) is refused: tls diff %v, conn diff %v", f, sc.arg, tlsDiff, connDiff)
			}
		default:
			t.Errorf("%s: unknown check %q", f, sc.check)
		}
	}
}
