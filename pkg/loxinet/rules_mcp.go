/*
 * Copyright (c) 2026 NetLOX Inc
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy at http://www.apache.org/licenses/LICENSE-2.0
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 */

package loxinet

import (
	"fmt"
	"slices"

	cmn "github.com/loxilb-io/loxilb/common"
)

// resolveMCPService preserves omission on replace, and validates the resulting shape.
// Changing transport semantics on an already-open connection is not guaranteed;
// force an operator-visible delete/recreate instead of silently retaining stale policy.
func resolveMCPService(serv *cmn.LbServiceArg, existing *ruleEnt) error {
	if existing != nil {
		if !serv.MCPProfilePresent && serv.MCPProfile == "" {
			serv.MCPProfile = existing.mcpProfile
		}
		if !serv.MCPProtocolVersionPresent && serv.MCPProtocolVersion == "" {
			serv.MCPProtocolVersion = cmn.MCPVersion(existing.mcpProtocolVersion)
		}
		if string(serv.MCPProtocolVersion) != existing.mcpProtocolVersion {
			return fmt.Errorf("mcp_protocol_version is immutable; delete and recreate the rule to change transport mode")
		}
	}
	if err := cmn.ValidateMCPPair(serv); err != nil {
		return err
	}
	return cmn.ValidateMCPService(serv)
}

// A listener validates before host/path selection, so every alias must declare
// the same transport. Check overlapping port ranges as well as single ports.
func (R *RuleH) lbListenerMCPConflict(self *ruleEnt, rt *ruleTuples, want string) *ruleEnt {
	var found *ruleEnt
	var foundKey string
	peers := R.tables[RtLB].eMap
	if want == "" && R.mcpRules != nil {
		peers = R.mcpRules
	}
	for key, r := range peers {
		if r == self {
			continue
		}
		if !r.tuples.l3Dst.addr.IP.Equal(rt.l3Dst.addr.IP) || r.tuples.l4Prot.val != rt.l4Prot.val {
			continue
		}
		if r.tuples.l4Dst.valMax < rt.l4Dst.valMin || rt.l4Dst.valMax < r.tuples.l4Dst.valMin {
			continue
		}
		if r.mcpProtocolVersion != want && (found == nil || key < foundKey) {
			found, foundKey = r, key
		}
	}
	return found
}

// Called with the same rule-table serialization as the primary map mutation.
func (R *RuleH) trackMCPLbRule(key string, rule *ruleEnt) {
	if R.mcpRules == nil {
		return
	} // test/partial contexts use the primary-map fallback
	if rule != nil && rule.mcpProtocolVersion != "" {
		R.mcpRules[key] = rule
	} else {
		delete(R.mcpRules, key)
	}
}

func (R *RuleH) mcpListenerConsistency(self *ruleEnt, rt *ruleTuples, profile cmn.MCPProfileName) error {
	var peer *ruleEnt
	var peerKey string
	var mixed bool
	provider := mh.MCPConfig.profiles[string(profile)].AuthzProvider
	peers := R.tables[RtLB].eMap
	if profile == "" && R.mcpRules != nil {
		peers = R.mcpRules
	}
	for key, rule := range peers {
		if rule == self || !mcpSameListener(rt, &rule.tuples) {
			continue
		}
		at, ok := rule.act.action.(*ruleLBActs)
		if !ok || at.mode != cmn.LBModeFullProxy {
			continue
		}
		protectionDiffers := (rule.mcpProfile == "") != (profile == "")
		if !protectionDiffers && (profile == "" || mh.MCPConfig.profiles[string(rule.mcpProfile)].AuthzProvider == provider) {
			continue
		}
		if peer == nil || key < peerKey {
			peer, peerKey, mixed = rule, key, protectionDiffers
		}
	}
	if peer == nil {
		return nil
	}
	if mixed {
		return fmt.Errorf("mcp_profile: %s shares this listener; all FullProxy rules on a listener must set mcp_profile or none may set it", listenerRuleName(&peer.tuples))
	}
	return fmt.Errorf("mcp_profile: %s shares this listener with a different authz_provider; all mcp_profile rules on a listener must use one provider", listenerRuleName(&peer.tuples))
}

func mcpSameListener(a, b *ruleTuples) bool {
	return a.l3Dst.addr.IP.Equal(b.l3Dst.addr.IP) && a.l4Prot.val == b.l4Prot.val &&
		a.l4Dst.valMin == b.l4Dst.valMin
}

func mcpRuleReferences(name string) []string {
	result := make([]string, 0)
	if mh.zr == nil || mh.zr.Rules == nil {
		return result
	}
	for _, r := range mh.zr.Rules.tables[RtLB].eMap {
		if string(r.mcpProfile) == name {
			result = append(result, r.id)
		}
	}
	slices.Sort(result)
	return slices.Compact(result)
}

// mcpInvalidDependentRule uses the prospective provider without publishing a replacement.
func mcpInvalidDependentRule(name string, provider cmn.MCPAuthzProviderConfig) string {
	if mh.zr == nil || mh.zr.Rules == nil {
		return ""
	}
	var invalid []string
	rules := mh.zr.Rules.tables[RtLB].eMap
	for _, rule := range rules {
		if string(rule.mcpProfile) != name {
			continue
		}
		if rule.jwtAuthProfile != provider.JWTAuthProfile {
			invalid = append(invalid, rule.id)
			continue
		}
		for _, peer := range rules {
			if peer == rule || !mcpSameListener(&rule.tuples, &peer.tuples) {
				continue
			}
			if at, ok := peer.act.action.(*ruleLBActs); !ok || at.mode != cmn.LBModeFullProxy {
				continue
			}
			peerProvider := mh.MCPConfig.profiles[string(peer.mcpProfile)].AuthzProvider
			if string(peer.mcpProfile) == name {
				peerProvider = provider.Name
			}
			if peerProvider != provider.Name {
				invalid = append(invalid, rule.id)
				break
			}
		}
	}
	if len(invalid) == 0 {
		return ""
	}
	slices.Sort(invalid)
	return invalid[0]
}
