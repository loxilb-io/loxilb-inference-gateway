/*
 * Copyright (c) 2026 NetLOX Inc
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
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

// Prefix affinity (non-P/D radix routing) of a rule. The rule state keeps the
// mode as 0 (off) or 1 (radix) and the two thresholds as declared (0 = the
// default); the data plane gets the thresholds resolved.
const (
	prefixAffinityRadix                   = "radix"
	prefixAffinityOff                     = "off"
	prefixAffinityMatchPctDefault   uint8 = 20
	prefixAffinityBalanceAbsDefault uint8 = 3
)

func prefixAffinityRefuse(text string) error {
	return &cmn.RuleArgumentError{Err: errors.New(text)}
}

// prefixAffinityDeclared checks the conditions of a declaration that names
// radix that need no stored rule. It runs before the P/D, KV-exact and EPP
// validators, so the operator sees radix's reason. fc_mode is merged with the
// stored rule on a replace and is left to prefixAffinityValidate.
func prefixAffinityDeclared(serv *cmn.LbServiceArg) error {
	if serv.PrefixAffinityMode != prefixAffinityRadix {
		return nil
	}
	switch {
	case serv.Mode != cmn.LBModeFullProxy:
		return prefixAffinityRefuse("prefix_affinity_mode radix requires fullproxy mode (mode=4)")
	case serv.PDDisaggMode:
		return prefixAffinityRefuse("prefix_affinity_mode radix is not supported with pd_disagg_mode")
	case serv.KvExactMode != 0:
		return prefixAffinityRefuse("prefix_affinity_mode radix requires kvExactMode 0")
	case !serv.SSEMode:
		return prefixAffinityRefuse("prefix_affinity_mode radix requires sse_mode")
	case serv.Sel == cmn.LbSelRrPersist:
		return prefixAffinityRefuse("prefix_affinity_mode radix cannot be combined with sel=3 (persistence)")
	case serv.EppEndpoint != "":
		return prefixAffinityRefuse("prefix_affinity_mode radix cannot be combined with eppEndpoint")
	case serv.MCPProtocolVersion != "":
		return prefixAffinityRefuse("prefix_affinity_mode radix is not supported with mcp_protocol_version")
	}
	return nil
}

// prefixAffinityValidate is the whole check on the merged declaration:
// fcMode is the rule's resolved gate mode (cmn.FcRuleMode*).
func prefixAffinityValidate(serv *cmn.LbServiceArg, fcMode uint8) error {
	if err := prefixAffinityDeclared(serv); err != nil || serv.PrefixAffinityMode != prefixAffinityRadix {
		return err
	}
	if fcMode != cmn.FcRuleModeObserve && fcMode != cmn.FcRuleModeEnforce {
		return prefixAffinityRefuse("prefix_affinity_mode radix requires a declared fc_mode of observe or enforce")
	}
	return nil
}

// prefixAffinityOnReplace merges a replace with the stored rule: an omitted
// mode keeps the stored one; an omitted threshold keeps the stored value and
// an explicit 0 resets it.
func prefixAffinityOnReplace(serv *cmn.LbServiceArg, cur *ruleEnt) {
	if serv.PrefixAffinityMode == "" && cur.prefixAffinityMode != 0 {
		serv.PrefixAffinityMode = prefixAffinityRadix
	}
	serv.PrefixAffinityMatchPct = pdThresholdOnReplace(cur.prefixAffinityMatchPct,
		serv.PrefixAffinityMatchPct, serv.PrefixAffinityMatchPctPresent)
	serv.PrefixAffinityBalanceAbs = pdThresholdOnReplace(cur.prefixAffinityBalanceAbs,
		serv.PrefixAffinityBalanceAbs, serv.PrefixAffinityBalanceAbsPresent)
}

// prefixAffinityAdmit tells whether radix is in force for the merged
// declaration. A restore or boot replay of a stored rule that fails the check
// loads with radix off: the declaration is rewritten to off, so it reads back
// with the field omitted and is saved without it, and the reason is logged.
// Outside a replay the declaration is refused. A mode that is neither off nor
// radix passes REST's enum only by another path; it is taken as off and
// logged.
func prefixAffinityAdmit(serv *cmn.LbServiceArg, fcMode uint8) (bool, error) {
	err := prefixAffinityValidate(serv, fcMode)
	if err == nil {
		switch serv.PrefixAffinityMode {
		case prefixAffinityRadix:
			return true, nil
		case "", prefixAffinityOff:
		default:
			tk.LogIt(tk.LogError, "lb-rule %s:%d-%s %q: unknown prefix_affinity_mode %q taken as off\n",
				serv.ServIP, serv.ServPort, serv.Proto, serv.Name, serv.PrefixAffinityMode)
		}
		return false, nil
	}
	if !lbConfigReplay(serv) {
		return false, err
	}
	tk.LogIt(tk.LogError, "lb-rule %s:%d-%s %q loaded with prefix_affinity_mode off: %v\n",
		serv.ServIP, serv.ServPort, serv.Proto, serv.Name, err)
	serv.PrefixAffinityMode = prefixAffinityOff
	return false, nil
}

// prefixAffinityEffective resolves a declared threshold for the data plane.
func prefixAffinityEffective(declared, def uint8) uint8 {
	if declared == 0 {
		return def
	}
	return declared
}
