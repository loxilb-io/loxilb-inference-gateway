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

	cmn "github.com/loxilb-io/loxilb/common"
)

// The PROXY protocol v2 setting is the rule's: the data plane keeps it on the
// rule's pool and applies it to that rule's backend connections. Rules sharing
// a listener may therefore differ, and each is applied. Before, the first rule
// created on a listener decided for all of them, so a rule that relied on a
// header it did not ask for loses it now. Such a listener is not refused; it
// is named in a warning, on a request and on a restored configuration alike.

// lbListenerPPv2Differs returns a full-proxy rule on the same address,
// protocol and port range whose setting differs from want; the same rule is
// returned for the same table, whatever the map order.
func (R *RuleH) lbListenerPPv2Differs(self *ruleEnt, rt *ruleTuples, want bool) *ruleEnt {
	var found *ruleEnt
	var foundKey string
	for key, r := range R.tables[RtLB].eMap {
		if r == self || !lbRuleIsFullProxy(r) {
			continue
		}
		if !r.tuples.l3Dst.addr.IP.Equal(rt.l3Dst.addr.IP) || r.tuples.l4Prot.val != rt.l4Prot.val {
			continue
		}
		if r.tuples.l4Dst.valMax < rt.l4Dst.valMin || rt.l4Dst.valMax < r.tuples.l4Dst.valMin {
			continue
		}
		if r.ppv2En != want && (found == nil || key < foundKey) {
			found, foundKey = r, key
		}
	}
	return found
}

// lbListenerPPv2Warning is the warning for a full-proxy rule whose setting
// differs from another rule on its listener, or "" when none does. It is
// given only for a new rule (self is nil) or a rule whose setting changes: an
// existing rule applied again with the same value has been named already.
func (R *RuleH) lbListenerPPv2Warning(self *ruleEnt, rt *ruleTuples, serv *cmn.LbServiceArg) string {
	if self != nil && self.ppv2En == serv.ProxyProtocolV2 {
		return ""
	}
	other := R.lbListenerPPv2Differs(self, rt, serv.ProxyProtocolV2)
	if other == nil {
		return ""
	}
	return fmt.Sprintf("lb-rule %s:%d proxyprotocolv2=%v differs from %s on the same listener; each rule's own setting applies to its backend connections",
		serv.ServIP, serv.ServPort, serv.ProxyProtocolV2, listenerRuleName(&other.tuples))
}
