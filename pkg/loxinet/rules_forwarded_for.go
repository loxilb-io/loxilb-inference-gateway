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
	"errors"

	cmn "github.com/loxilb-io/loxilb/common"
	tk "github.com/loxilb-io/loxilb/internal/tk"
)

// A rule with forwarded_for owns X-Forwarded-For, X-Forwarded-Proto and
// X-Forwarded-Host on every request it takes: the data plane removes what the
// client sent under those names and writes the client socket's peer, the
// scheme of the client connection and the request's own host (loxilb-ebpf
// common/sockproxy_fwd_for.h). It is the rule's own value, not the
// listener's: rules that share a listener may differ, and each request gets
// the value of the rule whose pool it rides. A replace that changes it is
// applied in place, from the next request of an open connection.
//
// The rewrite is HTTP/1.1 and HTTP/2 to the client and HTTP/1.1 to the
// backend: a rule that may speak HTTP/2 to its backend is refused, and so is
// any rule the proxy does not terminate as HTTP.

// lbForwardedForRefusal - why the rule serv describes may not set
// forwarded_for, or nil when it may (or does not set it). backendProtocol is
// the rule's backend_protocol after the change: a replace that omits it keeps
// the one in force (lbNextBackendProtocol).
func lbForwardedForRefusal(serv *cmn.LbServiceArg, backendProtocol string) error {
	if !serv.ForwardedFor {
		return nil
	}
	switch {
	case serv.Mode != cmn.LBModeFullProxy:
		return errors.New("forwarded_for: only a fullproxy rule terminates HTTP and can write X-Forwarded-*")
	case serv.Proto != "tcp" || !tk.IsNetIPv4(serv.ServIP):
		return errors.New("forwarded_for: only an IPv4 tcp rule may set it")
	case backendProtocol != "http1":
		return errors.New("forwarded_for: only a rule whose backend_protocol is http1 may set it")
	}
	return nil
}

// lbNextBackendProtocol - the backend_protocol a rule has once serv is
// applied: serv's when it names one, else the one in force on eRule (a
// replace), else http1 (a new rule).
func lbNextBackendProtocol(serv *cmn.LbServiceArg, eRule *ruleEnt) string {
	switch {
	case serv.BackendProtocol != "":
		return serv.BackendProtocol
	case eRule != nil && eRule.backendProtocol != "":
		return eRule.backendProtocol
	}
	return "http1"
}
