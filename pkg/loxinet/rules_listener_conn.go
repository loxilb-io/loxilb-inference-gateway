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
	"fmt"
	"strings"

	cmn "github.com/loxilb-io/loxilb/common"
)

// listenerHeaderDeadlineDefaultMs is the header deadline of a listener whose
// rule sets no timeoutTcpInspect (L7_TCP_INSPECT_DEFAULT_MS of the data plane).
const listenerHeaderDeadlineDefaultMs uint32 = 10000

// listenerConn is the part of a full-proxy rule that bounds the connections
// of its listener, as the data plane applies it: once per listener, not once
// per rule. The connection limit is checked when a client connection is
// accepted, and the header deadline before the request is matched to a rule
// by host, path or model; the member timeouts are read from the rule that
// created the listener. A rule that asked for other values than the rules
// already on its listener would run with theirs, so the disagreement is
// refused like the listener's TLS settings are (rules_listener_tls.go).
//
// Each value stays as given, 0 included ("no limit", or the data plane's own
// default), except the header deadline: 0 is its default, and a rule that
// names the default asks for the same deadline.
type listenerConn struct {
	connLimit        uint32
	headerDeadlineMs uint32
	memberConnectMs  uint32
	memberDataMs     uint32
}

func listenerConnOf(connLimit, tcpInspectMs, memberConnectMs, memberDataMs uint32) listenerConn {
	if tcpInspectMs == 0 {
		tcpInspectMs = listenerHeaderDeadlineDefaultMs
	}
	return listenerConn{
		connLimit:        connLimit,
		headerDeadlineMs: tcpInspectMs,
		memberConnectMs:  memberConnectMs,
		memberDataMs:     memberDataMs,
	}
}

func listenerConnOfServ(serv *cmn.LbServiceArg) listenerConn {
	return listenerConnOf(serv.ConnectionLimit, serv.TimeoutTcpInspect,
		serv.TimeoutMemberConnect, serv.TimeoutMemberData)
}

func listenerConnOfRule(r *ruleEnt) listenerConn {
	return listenerConnOf(r.connLimit, r.timeoutTcpInspectMs,
		r.timeoutMemberConnectMs, r.timeoutMemberDataMs)
}

// listenerConnDiff names the arguments in which two rules of one listener
// disagree, in a fixed order. Empty: the two can share the listener.
func listenerConnDiff(a, b listenerConn) []string {
	var diff []string
	if a.connLimit != b.connLimit {
		diff = append(diff, "connectionLimit")
	}
	if a.headerDeadlineMs != b.headerDeadlineMs {
		diff = append(diff, "timeoutTcpInspect")
	}
	if a.memberConnectMs != b.memberConnectMs {
		diff = append(diff, "timeoutMemberConnect")
	}
	if a.memberDataMs != b.memberDataMs {
		diff = append(diff, "timeoutMemberData")
	}
	return diff
}

// lbListenerConnConflict looks for a full-proxy rule on the listener of rt,
// other than self, whose connection bounds differ from want. It returns that
// rule and the arguments that differ, or nil. Among several it returns the one
// with the smallest key, so the answer does not depend on map order. The
// listener is the address, protocol and port of rt, as for lbListenerTLSConflict.
func (R *RuleH) lbListenerConnConflict(self *ruleEnt, rt *ruleTuples, want listenerConn) (*ruleEnt, []string) {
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
		diff := listenerConnDiff(want, listenerConnOfRule(r))
		if len(diff) == 0 {
			continue
		}
		if found == nil || key < foundKey {
			found, foundKey, foundDiff = r, key, diff
		}
	}
	return found, foundDiff
}

// listenerConnConflictError is the refusal of a rule that cannot share its
// listener. It names the rule already there and the arguments, never a value.
func listenerConnConflictError(other *ruleEnt, diff []string) error {
	return fmt.Errorf("%s: %s is already on this address, port and protocol with a different value; "+
		"rules that share a listener share its connection limit, header deadline and backend timeouts",
		strings.Join(diff, ", "), listenerRuleName(&other.tuples))
}
