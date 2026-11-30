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

// The rule key holds path_match_mode, so two full-proxy rules on one listener
// that differ only in it are two rules here and in GET. The data plane keeps
// one endpoint pool per host, path and model on a listener: its key has no
// mode. Two such rules would share that pool. The one added last would set
// its endpoints and its mode for both, so a prefix rule could lose its
// sub-paths to an exact one, and deleting either would remove the pool of
// both. A rule's three modes are told apart in their canonical spelling
// (lbPathMatchMode): none ("" or "disabled"), "prefix" and "exact". None and
// prefix match alike in the data plane, but they share the pool all the same.
//
// A create is refused (lbListenerPathModeConflict), so only a restored
// configuration still holds such rules. Deleting one of them hands the pool
// to one that stays (lbPoolToSharer).

// lbListenerPathModeConflict looks for a full-proxy rule on the listener of
// rt, other than self, with the host, path and model of rt and another path
// match mode. It returns that rule, the one with the smallest key among
// several so the answer does not depend on map order, or nil.
func (R *RuleH) lbListenerPathModeConflict(self *ruleEnt, rt *ruleTuples) *ruleEnt {
	var found *ruleEnt
	var foundKey string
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
		if r.tuples.path != rt.path || r.tuples.pathPrefix != rt.pathPrefix ||
			r.tuples.modelName != rt.modelName ||
			lbPathMatchMode(r.tuples.pathMatchMode) == lbPathMatchMode(rt.pathMatchMode) {
			continue
		}
		if found == nil || key < foundKey {
			found, foundKey = r, key
		}
	}
	return found
}

// lbPoolToSharer runs once a deleted full-proxy rule's pool is out of the
// data plane. Rules that differ from the deleted one only in their path match
// mode shared that pool: they would stay in the table and in GET with no pool,
// their path answering 503 and a repeated create answering that the rule
// exists. One of them, the one lbListenerPathModeConflict names, is sent to
// the data plane again, which builds the pool from that rule's own endpoints
// and mode. The work is queued behind the remove. It returns that rule, or
// nil when no rule shared the pool.
func (R *RuleH) lbPoolToSharer(gone *ruleEnt) *ruleEnt {
	if at, ok := gone.act.action.(*ruleLBActs); !ok || at.mode != cmn.LBModeFullProxy {
		return nil
	}
	heir := R.lbListenerPathModeConflict(gone, &gone.tuples)
	if heir == nil {
		return nil
	}
	heir.DP(DpCreate)
	return heir
}

// pathModeName is a rule's path match mode as the API spells it.
func pathModeName(mode string) string {
	if m := lbPathMatchMode(mode); m != "" {
		return m
	}
	return "disabled"
}

// listenerPathModeConflictError is the refusal of a rule that would share the
// pool of a rule already on its listener. It names that rule and its mode, and
// how to change a mode.
func listenerPathModeConflictError(other *ruleEnt) error {
	return fmt.Errorf("path_match_mode: %s is already on this address, port and protocol with "+
		"path_match_mode %q; rules with the same host, path_prefix and model_name share one "+
		"data-plane pool whatever their mode. To change the mode, delete that rule first",
		listenerRuleName(&other.tuples), pathModeName(other.tuples.pathMatchMode))
}
