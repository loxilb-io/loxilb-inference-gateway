package loxinet

import (
	"testing"
	"time"

	cmn "github.com/loxilb-io/loxilb/common"
)

// prefixAffinityLiveRule - the stored rule for serv, read under the caller lock.
func prefixAffinityLiveRule(serv cmn.LbServiceArg) *ruleEnt {
	mh.mtx.Lock()
	defer mh.mtx.Unlock()
	return mh.zr.Rules.GetLBRuleByServArgs(serv)
}

// Replaces on the live data plane: radix turned on, retuned and turned off by
// replace POSTs is applied in place (the same rule entry and number), the
// stored declaration follows each replace, an unchanged replace answers as
// before, and the rule serves a request after every step.
func TestPrefixAffinityReplaceLive(t *testing.T) {
	if mh.zr == nil || mh.dpEbpf == nil {
		t.Skip("loxinet harness not initialized (run the whole package as root)")
	}
	_, ep, _ := eppTestBackendSeen(t, "a")
	eps := []cmn.LbEndPointArg{ep}
	base := cmn.LbServiceArg{
		ServIP: eppTestVIP, ServPort: 28191, Proto: "tcp", Mode: cmn.LBModeFullProxy,
		Sel: cmn.LbSelRr, SSEMode: true, FcMode: "observe",
	}
	if _, err := eppTestAddRule(base, eps); err != nil {
		t.Fatalf("add rule: %v", err)
	}
	t.Cleanup(func() { eppTestDeleteRule(base) })
	first := prefixAffinityLiveRule(base)
	if first == nil {
		t.Fatal("rule not stored")
	}
	num := first.ruleNum
	serve := func(step string) {
		t.Helper()
		if code, resp, err := eppTestRequest(28191, `{"model":"m","prompt":"hello"}`, 5*time.Second); err != nil || code != 200 {
			t.Fatalf("%s: request code=%d resp=%q err=%v", step, code, resp, err)
		}
	}
	serve("before")

	steps := []struct {
		name     string
		mod      func(*cmn.LbServiceArg)
		mode     uint8
		pct, abs uint8
	}{
		{"off to radix", func(s *cmn.LbServiceArg) { s.PrefixAffinityMode = "radix" }, 1, 0, 0},
		{"retune", func(s *cmn.LbServiceArg) {
			s.PrefixAffinityMode = "radix"
			s.PrefixAffinityMatchPct, s.PrefixAffinityMatchPctPresent = 60, true
			s.PrefixAffinityBalanceAbs, s.PrefixAffinityBalanceAbsPresent = 1, true
		}, 1, 60, 1},
		{"radix to off", func(s *cmn.LbServiceArg) { s.PrefixAffinityMode = "off" }, 0, 60, 1},
		{"off to radix again", func(s *cmn.LbServiceArg) { s.PrefixAffinityMode = "radix" }, 1, 60, 1},
	}
	for _, st := range steps {
		s := base
		st.mod(&s)
		if code, err := eppTestAddRule(s, eps); err != nil {
			t.Fatalf("%s: replace code=%d err=%v", st.name, code, err)
		}
		r := prefixAffinityLiveRule(base)
		if r != first || r.ruleNum != num {
			t.Fatalf("%s: the rule was re-created (entry %p -> %p, number %d -> %d); want in place",
				st.name, first, r, num, r.ruleNum)
		}
		if r.prefixAffinityMode != st.mode || r.prefixAffinityMatchPct != st.pct || r.prefixAffinityBalanceAbs != st.abs {
			t.Fatalf("%s: stored mode=%d pct=%d abs=%d; want %d %d %d", st.name,
				r.prefixAffinityMode, r.prefixAffinityMatchPct, r.prefixAffinityBalanceAbs, st.mode, st.pct, st.abs)
		}
		serve(st.name)
	}

	// The same declaration again changes nothing and is answered as an
	// unchanged replace is today.
	again := base
	again.PrefixAffinityMode = "radix"
	if code, err := eppTestAddRule(again, eps); err == nil || code != RuleExistsErr {
		t.Fatalf("unchanged replace: code=%d err=%v; want RuleExistsErr", code, err)
	}
	serve("after the unchanged replace")
}
