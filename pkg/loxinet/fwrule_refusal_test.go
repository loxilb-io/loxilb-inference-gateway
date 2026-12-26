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

// A source-NAT rule takes its mark, and on the default instance a reference
// on its address, before it creates the load-balancer rule that does the
// translation. When that rule is refused, here because no rule number is
// left for it, the add is refused and the mark and the reference are given
// back.
func TestSnatFwRuleWhoseSnatRuleIsRefusedGivesBackItsMarkAndItsAddressReference(t *testing.T) {
	rules := fwRuleTestState(t)
	const snatIP = "198.51.100.9"
	rules.vipMap[snatIP] = &vipElem{ref: 1, egr: true}
	rules.tables[RtLB].Mark = utils.NewMarker(1, 1)
	if _, err := rules.tables[RtLB].Mark.GetMarker(); err != nil {
		t.Fatalf("take the only load-balancer rule number: %v", err)
	}
	mark, err := rules.tables[RtFw].Mark.PeekMarker()
	if err != nil {
		t.Fatalf("the mark the add will take: %v", err)
	}

	rc, err := rules.AddFwRule(cmn.FwRuleArg{SrcIP: "192.0.2.0/24", DstIP: "0.0.0.0/0"},
		cmn.FwOptArg{DoSnat: true, ToIP: snatIP, OnDefault: true})
	if err == nil || err.Error() != "rule-snat error" {
		t.Fatalf("source-NAT add whose translation rule is refused: rc=%d err=%v, want rule-snat error", rc, err)
	}
	if vip := rules.vipMap[snatIP]; vip == nil || vip.ref != 1 {
		t.Errorf("address entry after the refused translation rule: %+v, want one reference", vip)
	}
	if next, err := rules.tables[RtFw].Mark.PeekMarker(); err != nil || next != mark {
		t.Errorf("next firewall mark after the refused translation rule: %d (%v), want %d again", next, err, mark)
	}
	if n := len(rules.tables[RtFw].eMap); n != 0 {
		t.Errorf("the firewall table holds %d rules after the refused add, want 0", n)
	}
	if n := len(rules.tables[RtLB].eMap); n != 0 {
		t.Errorf("the load-balancer table holds %d rules after the refused add, want 0", n)
	}
}

// A load-balancer rule with a port range adds a firewall rule of its own,
// marked with the rule's number. A saved configuration lists that firewall
// rule with the number the rule had when it was saved. A restore makes the
// load-balancer rule first, under whatever number is free, and then adds the
// saved firewall rule through the exported add. That add is not refused: the
// rule takes the saved copy's mark and the answer is the one a restore reads
// as a rule that is already there. The restore's verify compares the listed
// mark with the saved one, so a refusal, or an answer that left the mark,
// would fail the restore.
func TestFwRuleOfAPortRangeLbRuleTakesTheMarkOfItsSavedCopy(t *testing.T) {
	rules := fwRuleTestState(t)
	const liveNum, savedNum = 3, 7
	if err := rules.addLbRuleWithFW("203.0.113.10", 8000, 8100, 6, liveNum); err != nil {
		t.Fatalf("firewall rule of the load-balancer rule: %v", err)
	}
	if got, want := storedFwMark(t, rules), uint32(liveNum)<<16|NatFwMark; got != want {
		t.Fatalf("mark of the load-balancer rule's firewall rule: %#x, want %#x", got, want)
	}

	saved := cmn.FwRuleArg{SrcIP: "0.0.0.0/0", DstIP: "203.0.113.10/32", DstPortMin: 8000, DstPortMax: 8100, Proto: 6}
	savedMark := uint32(savedNum)<<16 | NatFwMark
	rc, err := rules.AddFwRule(saved, cmn.FwOptArg{Allow: true, Mark: savedMark})
	if err == nil || rc != RuleExistsErr || err.Error() != "fwrule-exists error" {
		t.Errorf("add of the saved copy: rc=%d err=%v, want rc=%d and fwrule-exists error", rc, err, RuleExistsErr)
	}
	if got := storedFwMark(t, rules); got != savedMark {
		t.Errorf("stored mark after the saved copy was added: %#x, want the saved copy's %#x", got, savedMark)
	}
}

// The exception above goes by the mark the listed rule has, not by the mark
// that comes in: a listed rule with a plain mark is refused a mark that
// carries one of the reserved bits like any other mark.
func TestFwRuleWithAPlainMarkIsRefusedAMarkWithAReservedBit(t *testing.T) {
	for _, bit := range []uint32{NatFwMark, SrcChkFwMark} {
		rules := fwRuleTestState(t)
		rule := cmn.FwRuleArg{SrcIP: "192.0.2.0/24", DstIP: "0.0.0.0/0"}
		if _, err := rules.AddFwRule(rule, cmn.FwOptArg{Allow: true, Mark: 5}); err != nil {
			t.Fatalf("first add: %v", err)
		}

		rc, err := rules.AddFwRule(rule, cmn.FwOptArg{Allow: true, Mark: 5 | bit})
		if err == nil || rc != RuleExistsErr || err.Error() != fwRuleOtherMarkRefusal {
			t.Errorf("add with the reserved bit %#x on a listed rule with a plain mark: rc=%d err=%v, want rc=%d and %q", bit, rc, err, RuleExistsErr, fwRuleOtherMarkRefusal)
		}
		if got := storedFwMark(t, rules); got != 5 {
			t.Errorf("stored mark after the add with the reserved bit %#x: %#x, want 5", bit, got)
		}
	}
}
