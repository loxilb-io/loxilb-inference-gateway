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
	"strings"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
)

func listenerPPv2TestRule(t ruleTuples, on bool) *ruleEnt {
	r := &ruleEnt{tuples: t, ppv2En: on}
	r.act.action = &ruleLBActs{mode: cmn.LBModeFullProxy}
	return r
}

func listenerPPv2TestServ(on bool) cmn.LbServiceArg {
	return cmn.LbServiceArg{ServIP: "20.20.20.1", ServPort: 2051, Proto: "tcp",
		Mode: cmn.LBModeFullProxy, ProxyProtocolV2: on}
}

// TestLbListenerPPv2WarnsWhenRulesDiffer: a rule whose setting differs from
// another rule on its listener is named in a warning that says each rule's
// own setting applies; rules on other listeners do not count.
func TestLbListenerPPv2WarnsWhenRulesDiffer(t *testing.T) {
	onListener := listenerPPv2TestRule(listenerTestTuples("20.20.20.1", 2051, "a.example", "", ""), true)
	otherPort := listenerPPv2TestRule(listenerTestTuples("20.20.20.1", 2052, "b.example", "", ""), false)
	R := listenerTestTable(onListener, otherPort)
	serv := listenerPPv2TestServ(false)
	rt := listenerTestTuples("20.20.20.1", 2051, "c.example", "", "")
	w := R.lbListenerPPv2Warning(nil, &rt, &serv)
	if w == "" || !strings.Contains(w, "proxyprotocolv2=false") || !strings.Contains(w, "each rule's own setting applies") ||
		!strings.Contains(w, listenerRuleName(&onListener.tuples)) {
		t.Fatalf("a rule without the setting on a listener whose rule has it: warning %q, want one naming %s",
			w, listenerRuleName(&onListener.tuples))
	}
}

// TestLbListenerPPv2SilentWhenRulesAgree: rules that agree on the listener,
// and a replace of a rule alone on its listener, log nothing.
func TestLbListenerPPv2SilentWhenRulesAgree(t *testing.T) {
	a := listenerPPv2TestRule(listenerTestTuples("20.20.20.1", 2051, "a.example", "", ""), true)
	R := listenerTestTable(a)
	serv := listenerPPv2TestServ(true)
	rt := listenerTestTuples("20.20.20.1", 2051, "c.example", "", "")
	if w := R.lbListenerPPv2Warning(nil, &rt, &serv); w != "" {
		t.Errorf("rules that agree: warning %q, want none", w)
	}
	serv.ProxyProtocolV2 = false
	if w := R.lbListenerPPv2Warning(a, &a.tuples, &serv); w != "" {
		t.Errorf("a replace of the rule alone on its listener: warning %q, want none (a rule never differs from itself)", w)
	}
}

// TestLbListenerPPv2WarnsOnRestore: a restored configuration whose rules on
// one listener differ is loaded and named the same way; nothing is refused.
func TestLbListenerPPv2WarnsOnRestore(t *testing.T) {
	a := listenerPPv2TestRule(listenerTestTuples("20.20.20.1", 2051, "a.example", "", ""), false)
	R := listenerTestTable(a)
	for _, replay := range []string{"boot", "restore"} {
		serv := listenerPPv2TestServ(true)
		serv.BootReplay = replay == "boot"
		serv.RestoreReplay = replay == "restore"
		rt := listenerTestTuples("20.20.20.1", 2051, "c.example", "", "")
		if w := R.lbListenerPPv2Warning(nil, &rt, &serv); w == "" || !strings.Contains(w, "proxyprotocolv2=true") {
			t.Errorf("%s replay of a rule that differs: warning %q, want the same warning", replay, w)
		}
	}
}

// TestLbListenerPPv2SilentWhenUnchangedRuleAppliedAgain: an existing rule
// applied again with the same value logs nothing, also on a listener whose
// rules differ; the same rule applied with a changed value that differs from
// another rule is named.
func TestLbListenerPPv2SilentWhenUnchangedRuleAppliedAgain(t *testing.T) {
	a := listenerPPv2TestRule(listenerTestTuples("20.20.20.1", 2051, "a.example", "", ""), true)
	b := listenerPPv2TestRule(listenerTestTuples("20.20.20.1", 2051, "b.example", "", ""), false)
	c := listenerPPv2TestRule(listenerTestTuples("20.20.20.1", 2051, "c.example", "", ""), true)
	R := listenerTestTable(a, b, c)
	serv := listenerPPv2TestServ(false)
	if w := R.lbListenerPPv2Warning(b, &b.tuples, &serv); w != "" {
		t.Errorf("an unchanged rule applied again (b, false, beside a and c, true): warning %q, want none", w)
	}
	serv.ProxyProtocolV2 = true
	if w := R.lbListenerPPv2Warning(a, &a.tuples, &serv); w != "" {
		t.Errorf("an unchanged rule applied again (a, true, beside b, false): warning %q, want none", w)
	}
	serv.ProxyProtocolV2 = false
	if w := R.lbListenerPPv2Warning(a, &a.tuples, &serv); w == "" || !strings.Contains(w, listenerRuleName(&c.tuples)) {
		t.Errorf("a changed to false beside c, true: warning %q, want one naming %s", w, listenerRuleName(&c.tuples))
	}
}
