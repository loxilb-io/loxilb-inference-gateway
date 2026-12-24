/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 NetLOX Inc.
 */
package loxinet

import (
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
	tk "github.com/loxilb-io/loxilb/internal/tk"
	utils "github.com/loxilb-io/loxilb/pkg/utils"
)

// The answer to an add of a listed firewall rule with another mark.
const fwRuleOtherMarkRefusal = "fwrule-exist error: cant modify the mark of an existing rule (delete and re-create)"

// fwRuleTestState returns a rule handler with a firewall table of its own,
// and gives the datapath a work queue nobody reads, so that a test can see
// what an add stores and how much work it sends.
func fwRuleTestState(t *testing.T) *RuleH {
	t.Helper()
	savedDP := mh.dp
	mh.dp = &DpH{ToDpCh: make(chan interface{}, 16)}
	t.Cleanup(func() { mh.dp = savedDP })

	rules := new(RuleH)
	rules.zone = &Zone{}
	rules.vipMap = make(map[string]*vipElem)
	rules.lbSrcMap = make(map[string]*allowedSrcElem)
	rules.srcMark = tk.NewCounter(1, RtMaximumFw4s)
	rules.tables[RtFw].eMap = make(map[string]*ruleEnt)
	rules.tables[RtFw].Mark = utils.NewMarker(1, RtMaximumFw4s)
	rules.tables[RtLB].eMap = make(map[string]*ruleEnt)
	return rules
}

// storedFwMark returns the mark of the one rule the firewall table holds.
func storedFwMark(t *testing.T, rules *RuleH) uint32 {
	t.Helper()
	if n := len(rules.tables[RtFw].eMap); n != 1 {
		t.Fatalf("the firewall table holds %d rules, want 1", n)
	}
	var mark uint32
	for _, r := range rules.tables[RtFw].eMap {
		mark = r.act.action.(*ruleFwOpts).opt.fwMark
	}
	return mark
}

// An add of a listed rule with another mark is refused: the stored mark
// stays, nothing is sent to the datapath, and the answer says what to do.
func TestFwRuleAddWithAnotherMarkIsRefusedAndKeepsTheStoredMark(t *testing.T) {
	rules := fwRuleTestState(t)
	rule := cmn.FwRuleArg{SrcIP: "192.0.2.0/24", DstIP: "0.0.0.0/0"}
	if _, err := rules.AddFwRule(rule, cmn.FwOptArg{Allow: true, Mark: 5}); err != nil {
		t.Fatalf("first add: %v", err)
	}
	queued := len(mh.dp.ToDpCh)

	rc, err := rules.AddFwRule(rule, cmn.FwOptArg{Allow: true, Mark: 7})
	if err == nil || rc != RuleExistsErr {
		t.Fatalf("add of the listed rule with another mark: rc=%d err=%v, want a refusal with rc=%d", rc, err, RuleExistsErr)
	}
	if got := storedFwMark(t, rules); got != 5 {
		t.Errorf("stored mark after the refused add: %d, want 5", got)
	}
	if got := len(mh.dp.ToDpCh) - queued; got != 0 {
		t.Errorf("datapath work sent by the refused add: %d, want 0", got)
	}
	if err.Error() != fwRuleOtherMarkRefusal {
		t.Errorf("refusal text %q, want %q", err.Error(), fwRuleOtherMarkRefusal)
	}
}

// An add of a listed rule with the mark it has keeps the answer that a
// re-apply reads as "already there".
func TestFwRuleAddOfTheSameRuleStillReportsExists(t *testing.T) {
	rules := fwRuleTestState(t)
	rule := cmn.FwRuleArg{SrcIP: "192.0.2.0/24", DstIP: "0.0.0.0/0"}
	opts := cmn.FwOptArg{Allow: true, Mark: 5}
	if _, err := rules.AddFwRule(rule, opts); err != nil {
		t.Fatalf("first add: %v", err)
	}
	queued := len(mh.dp.ToDpCh)

	rc, err := rules.AddFwRule(rule, opts)
	if err == nil || rc != RuleExistsErr || err.Error() != "fwrule-exists error" {
		t.Fatalf("add of the listed rule as it is: rc=%d err=%v, want rc=%d and fwrule-exists error", rc, err, RuleExistsErr)
	}
	if got := storedFwMark(t, rules); got != 5 {
		t.Errorf("stored mark: %d, want 5", got)
	}
	if got := len(mh.dp.ToDpCh) - queued; got != 0 {
		t.Errorf("datapath work sent by the repeated add: %d, want 0", got)
	}
}

// A second load-balancer rule that allows a source prefix another rule
// already allows adds its bit to the mark of the one firewall rule of that
// prefix. This path is inside the rule code and is not the API's add.
func TestAllowedSourceOfASecondRuleStillUpdatesTheMark(t *testing.T) {
	rules := fwRuleTestState(t)
	if _, err := rules.addAllowedLbSrc("192.0.2.0/24", 1); err != nil {
		t.Fatalf("allowed source of the first rule: %v", err)
	}
	// Each rule owns one bit of the mark: rule 1 the bit 0x2, rule 2 the bit 0x4.
	want := uint32(0x2) | SrcChkFwMark
	if got := storedFwMark(t, rules); got != want {
		t.Fatalf("mark after the first rule: %#x, want %#x", got, want)
	}
	if _, err := rules.addAllowedLbSrc("192.0.2.0/24", 2); err != nil {
		t.Fatalf("allowed source of the second rule: %v", err)
	}
	want = uint32(0x6) | SrcChkFwMark
	if got := storedFwMark(t, rules); got != want {
		t.Errorf("mark after the second rule: %#x, want %#x", got, want)
	}
}

// A source-NAT rule on the default instance takes a reference on its
// address before it asks for a mark. With no mark left the add is refused
// and the reference is given back.
func TestSnatFwRuleThatGetsNoMarkGivesBackItsAddressReference(t *testing.T) {
	rules := fwRuleTestState(t)
	const snatIP = "198.51.100.9"
	rules.vipMap[snatIP] = &vipElem{ref: 1, egr: true}
	rules.tables[RtFw].Mark = utils.NewMarker(1, 1)
	if _, err := rules.tables[RtFw].Mark.GetMarker(); err != nil {
		t.Fatalf("take the only mark: %v", err)
	}

	rc, err := rules.AddFwRule(cmn.FwRuleArg{SrcIP: "192.0.2.0/24", DstIP: "0.0.0.0/0"},
		cmn.FwOptArg{DoSnat: true, ToIP: snatIP, OnDefault: true})
	if err == nil || err.Error() != "rule-mark error" {
		t.Fatalf("source-NAT add with no mark left: rc=%d err=%v, want rule-mark error", rc, err)
	}
	if vip := rules.vipMap[snatIP]; vip == nil || vip.ref != 1 {
		t.Errorf("address entry after the refused add: %+v, want one reference", vip)
	}
	if n := len(rules.tables[RtFw].eMap); n != 0 {
		t.Errorf("the firewall table holds %d rules after the refused add, want 0", n)
	}
}
