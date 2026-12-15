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
	"fmt"
	"net"

	cmn "github.com/loxilb-io/loxilb/common"
	tk "github.com/loxilb-io/loxilb/internal/tk"
)

// lbSockMapCode validates a service's sockMapMode and returns its dataplane code
// (0=off,1=both,2=request,3=response). sockMapSupport is whether the daemon was
// started with --sockmapsupport; without it no sockmap BPF assets are loaded, so a
// fresh request for acceleration is refused rather than accepted and silently
// ignored. A snapshot restore replay is let through with a warning instead: failing
// it would drop the whole service on a daemon restarted without the flag, and the
// dataplane already ignores the mode when the assets are absent.
func lbSockMapCode(serv *cmn.LbServiceArg, sockMapSupport bool) (uint8, error) {
	code, ok := cmn.SockMapModeToCode(serv.SockMapMode)
	if !ok {
		return 0, errors.New("invalid sockMapMode (off|both|request|response)")
	}
	if code == 0 {
		return 0, nil
	}
	if serv.Mode != cmn.LBModeFullProxy || serv.Proto != "tcp" ||
		serv.Security != cmn.LBServPlain || !tk.IsNetIPv4(serv.ServIP) {
		return 0, errors.New("sockmap-accel requires plaintext tcp fullproxy ipv4 service")
	}
	if !sockMapSupport {
		if !serv.RestoreReplay {
			return 0, errors.New("sockmap-accel requires loxilb started with --sockmapsupport")
		}
		tk.LogIt(tk.LogWarning, "lb-rule %s:%d: sockMapMode %s restored without --sockmapsupport, not accelerated\n",
			serv.ServIP, serv.ServPort, serv.SockMapMode)
	}
	return code, nil
}

// errSockMapPerRequestL7 refuses sockmap acceleration on a service whose data
// plane rewrites or inspects bytes on every request or response.
//
// It stays the sentinel for every such refusal, but the returned error wraps it
// with the direction that was refused and the declaration that refused it,
// because a service can now be refused in one direction and allowed in the
// other: a declared api_key_auth owns the REQUEST bytes only.
var errSockMapPerRequestL7 = errors.New("sockmap-accel is not allowed on a service whose data plane touches every request (sse_mode, pd_disagg_mode, a declared api_key_auth, forwarded_for, or an attached L7 policy)")

// errSockMapL7Policy is the same refusal seen from the L7 policy side.
var errSockMapL7Policy = errors.New("an L7 policy cannot be attached to a sockmap-accelerated service: acceleration is only allowed where the data plane rewrites nothing per request")

// sockMapPerRequestL7 reports whether this service's data plane does per-request
// or per-response work that acceleration would skip. Acceleration replaces the
// userspace relay with a kernel redirect, so from the moment a direction is
// accelerated userspace no longer sees those bytes and can neither inspect nor
// rewrite them. Five declarations put work on that path:
//
//   - sse_mode and pd_disagg_mode: the proxy records each request from its
//     response, and re-runs admission at every keep-alive request boundary.
//   - a declared api_key_auth, "disabled" INCLUDED: every non-empty declaration
//     gives the data plane a non-zero apikey_auth wire value, and it then strips
//     X-Api-Key before dispatch on EVERY request. An explicit "disabled" enforces
//     no credential but still claims the header's namespace for the gateway, so an
//     accelerated request direction would carry the tenant's key upstream from the
//     second keep-alive request on. This is why the test is the wire value and not
//     aiGwModeFor, which resolves "disabled" to "not an AI gateway" — a correct
//     answer to a different question (that one arms accounting, this one owns
//     header bytes).
//   - forwarded_for: the proxy rewrites X-Forwarded-For, -Proto and -Host
//     on every request head.
//   - an attached L7 policy: the proxy overwrites X-Forwarded-For, adds
//     X-Forwarded-Port and -Proto, applies the insertHeaders SET/ADD/REMOVE
//     operations on every request, and can inject a Set-Cookie on every response.
//
// aiGwModeFor is deliberately left alone as a predicate: it decides ai_gw_mode
// in the data plane, which is accounting and streaming state, not byte
// ownership. Its streaming/disaggregation arm is REUSED here rather than
// re-spelled, because that expression has exactly one definition in the tree
// (scripts/check-source-invariants.sh enforces it: independent copies once
// disagreed and a DPU deployment reaped long-lived inference connections). It is
// called with an empty credential so only the sse/pd axis comes from it; the
// credential and the L7 policy are this function's own inputs, and they are
// precisely where the two predicates answer differently.
func sockMapPerRequestL7(serv *cmn.LbServiceArg, apiKeyAuth string, l7Attached bool) bool {
	req, resp := sockMapPerRequestL7Dirs(serv, apiKeyAuth, l7Attached)
	return req || resp
}

// sockMapPerRequestL7Dirs splits that answer by direction, because the three
// declarations are not symmetric and the gate used to refuse as if they were.
//
//   - sse_mode / pd_disagg_mode own BOTH directions: admission re-runs at every
//     keep-alive request boundary, and the request is recorded FROM its response.
//   - an attached L7 policy owns BOTH: insertHeaders rewrites request headers,
//     and sessionPersistence=HTTP_COOKIE injects Set-Cookie into responses.
//   - a declared api_key_auth owns the REQUEST direction ONLY: the credential is
//     validated and X-Api-Key is stripped before dispatch, both on the way in.
//     Nothing in that declaration rewrites a response byte.
//   - forwarded_for owns the REQUEST direction only, for the same reason: it
//     rewrites request heads and nothing else.
//
// So a service whose ONLY disqualification is api_key_auth can accelerate the
// response direction while the request direction stays on the userspace relay —
// which is where the acceleration is worth having anyway, since an inference
// response dwarfs the request that asked for it.
//
// What it costs is stated at the call site rather than hidden here: api_key_auth
// arms ai_gw_mode (dpebpf_linux.go), and an accelerated response direction is not
// recorded, so response-derived accounting is lost for that connection. Admission,
// the header strip and the API-key store verdict are NOT lost — they all live on
// the request path, which is still relayed.
func sockMapPerRequestL7Dirs(serv *cmn.LbServiceArg, apiKeyAuth string, l7Attached bool) (req bool, resp bool) {
	bothWays := aiGwModeFor(serv.SSEMode, serv.PDDisaggMode, "") || l7Attached
	return bothWays || apiKeyAuthWireValue(apiKeyAuth) != 0 || serv.ForwardedFor, bothWays
}

// lbSockMapL7Code refuses a sockMapMode other than off on such a service and
// returns the code the rule keeps.
//
// apiKeyAuth must be the policy the rule will carry after a replace, not the
// incoming field: a replace that omits api_key_auth keeps enforcement on, so the
// incoming value alone would let acceleration through on a protected service.
// l7Attached likewise describes the listener as it is, since a policy can be
// attached long after the rule was created; NetL7PolicyAdd refuses the other
// order.
//
// A snapshot restore replay is not failed, since that would abort the whole
// loadbalancer domain. The rule is restored with acceleration off instead.
func lbSockMapL7Code(serv *cmn.LbServiceArg, code uint8, apiKeyAuth string, l7Attached bool) (uint8, error) {
	if code == 0 {
		return code, nil
	}
	wantReq, wantResp := sockMapDirs(code)
	blockReq, blockResp := sockMapPerRequestL7Dirs(serv, apiKeyAuth, l7Attached)
	refusedReq, refusedResp := wantReq && blockReq, wantResp && blockResp
	if !refusedReq && !refusedResp {
		// Allowed. The one shape that gets here with a declared credential is a
		// response-only mode on a service whose sole disqualification was that
		// declaration, and it silently stops recording responses. Say so once, at
		// the decision, so the accounting gap is in the log rather than inferred
		// later from a metric that stopped moving.
		if apiKeyAuthWireValue(apiKeyAuth) != 0 {
			tk.LogIt(tk.LogWarning, "lb-rule %s:%d: sockMapMode %s on an api_key_auth service: the request direction stays relayed (credential check and X-Api-Key strip intact), accelerated responses are NOT recorded\n",
				serv.ServIP, serv.ServPort, serv.SockMapMode)
		}
		return code, nil
	}
	if !serv.RestoreReplay {
		return 0, fmt.Errorf("%w: refused for the %s direction", errSockMapPerRequestL7,
			sockMapDirName(refusedReq, refusedResp))
	}
	tk.LogIt(tk.LogWarning, "lb-rule %s:%d: sockMapMode %s dropped on restore, the %s direction is not allowed where the data plane touches every request\n",
		serv.ServIP, serv.ServPort, serv.SockMapMode, sockMapDirName(refusedReq, refusedResp))
	return 0, nil
}

// errSockMapRoutesByRequest refuses the request direction of sockmap
// acceleration on a listener whose rules route each HTTP/1.1 request by its
// host, path or model. The data plane routes every request of a keep-alive
// connection to its own rule; once the kernel moves a client's bytes, the
// requests after the first would ride the backend of the first. The response
// direction stays allowed.
var errSockMapRoutesByRequest = errors.New("sockmap-accel is not allowed in the request direction on a listener whose rules route each request by its host, path or model (more than one rule, or a rule with a host, path or model)")

// lbListenerSockMapRouting describes the listener of rt for a rule being
// written (self is the rule it replaces, or nil). routes: the listener routes
// each request, because rt names a host, path or model, or another full-proxy
// rule shares its address, protocol and port. peer: another rule on it whose
// sockMapMode accelerates the request direction, the one with the smallest key
// among several so the answer does not depend on map order, or nil.
func (R *RuleH) lbListenerSockMapRouting(self *ruleEnt, rt *ruleTuples) (routes bool, peer *ruleEnt) {
	routes = rt.path != "" || rt.pathPrefix != "" || rt.modelName != ""
	var peerKey string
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
		routes = true
		if req, _ := sockMapDirs(r.sockMapMode); req && (peer == nil || key < peerKey) {
			peer, peerKey = r, key
		}
	}
	return routes, peer
}

// lbSockMapRoutingErr refuses a rule that would leave a listener whose rules
// route each request with the request direction accelerated: one asking for
// both or request there, or one that makes such a listener of one where
// another rule asks for it. A restore or boot replay keeps the rule as saved
// and logs: the data plane leaves the request direction of every connection
// on such a listener on the userspace relay.
func lbSockMapRoutingErr(serv *cmn.LbServiceArg, code uint8, routes bool, peer *ruleEnt) error {
	replay := serv.RestoreReplay || serv.BootReplay
	if req, _ := sockMapDirs(code); req && routes {
		if !replay {
			return fmt.Errorf("%w: sockMapMode %s asked; response or off is allowed",
				errSockMapRoutesByRequest, serv.SockMapMode)
		}
		tk.LogIt(tk.LogWarning, "lb-rule %s:%d: sockMapMode %s restored on a listener whose rules route each request: its request direction stays on the userspace relay\n",
			serv.ServIP, serv.ServPort, serv.SockMapMode)
	}
	if peer != nil {
		if !replay {
			return fmt.Errorf("%w: %s on this address and port has sockMapMode %s",
				errSockMapRoutesByRequest, listenerRuleName(&peer.tuples),
				cmn.SockMapCodeToMode(peer.sockMapMode))
		}
		tk.LogIt(tk.LogWarning, "lb-rule %s:%d: restored beside %s, which has sockMapMode %s: its request direction stays on the userspace relay\n",
			serv.ServIP, serv.ServPort, listenerRuleName(&peer.tuples), cmn.SockMapCodeToMode(peer.sockMapMode))
	}
	return nil
}

// sockMapDirName names the refused direction(s) for an operator reading a 400.
func sockMapDirName(req, resp bool) string {
	switch {
	case req && resp:
		return "request and response"
	case req:
		return "request"
	default:
		return "response"
	}
}

// sockMapDirs reports which directions a dataplane mode code accelerates
// (0=off, 1=both, 2=request, 3=response).
func sockMapDirs(code uint8) (req bool, resp bool) {
	return code == 1 || code == 2, code == 1 || code == 3
}

// sockMapModeReduces reports whether moving from one mode to another takes a
// direction AWAY. Adding one does not qualify: an existing connection is never
// accelerated retroactively, so there is nothing to act on.
func sockMapModeReduces(from, to uint8) bool {
	fromReq, fromResp := sockMapDirs(from)
	toReq, toResp := sockMapDirs(to)
	return (fromReq && !toReq) || (fromResp && !toResp)
}

// sockMapDropAccelForRule closes the connections a rule is having accelerated,
// logging rather than failing: the caller has already committed the
// configuration change, and a rule whose connections could not be dropped is
// still correctly configured — it is the live connections that lag. The reason
// it is done at all is that the verdict decides on its peer_map lookup alone, so
// without this an accelerated pair would keep redirecting under a mode that no
// longer asks for it, until it closed on its own.
func sockMapDropAccelForRule(vip string, port uint16, proto string, why string) {
	ip := net.ParseIP(vip)
	if ip == nil || mh.dpEbpf == nil {
		return
	}
	n, err := DpSockMapDropAccelConns(ip, port, l7ProtoToNum(proto))
	if err != nil {
		tk.LogIt(tk.LogDebug, "lb-rule %s:%d: %s, no accelerated connection dropped (%v)\n",
			vip, port, why, err)
		return
	}
	if n > 0 {
		tk.LogIt(tk.LogInfo, "lb-rule %s:%d: %s, dropped %d accelerated connection(s)\n",
			vip, port, why, n)
	}
}
