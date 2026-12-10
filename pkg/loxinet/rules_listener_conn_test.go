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
	"reflect"
	"strings"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
)

func listenerConnTestRule(t ruleTuples, mode cmn.LBMode, s *cmn.LbServiceArg) *ruleEnt {
	r := &ruleEnt{tuples: t}
	r.act.action = &ruleLBActs{mode: mode}
	r.connLimit = s.ConnectionLimit
	r.timeoutTcpInspectMs = s.TimeoutTcpInspect
	r.timeoutMemberConnectMs = s.TimeoutMemberConnect
	r.timeoutMemberDataMs = s.TimeoutMemberData
	return r
}

func TestListenerConnDiffNamesEveryArgument(t *testing.T) {
	base := listenerConn{connLimit: 100, headerDeadlineMs: 5000, memberConnectMs: 300, memberDataMs: 60000}
	if diff := listenerConnDiff(base, base); len(diff) != 0 {
		t.Fatalf("identical settings differ in %v", diff)
	}
	cases := []struct {
		arg    string
		change func(*listenerConn)
	}{
		{"connectionLimit", func(l *listenerConn) { l.connLimit = 0 }},
		{"timeoutTcpInspect", func(l *listenerConn) { l.headerDeadlineMs = listenerHeaderDeadlineDefaultMs }},
		{"timeoutMemberConnect", func(l *listenerConn) { l.memberConnectMs = 0 }},
		{"timeoutMemberData", func(l *listenerConn) { l.memberDataMs = 1 }},
	}
	all := base
	var names []string
	for _, c := range cases {
		other := base
		c.change(&other)
		if diff := listenerConnDiff(base, other); !reflect.DeepEqual(diff, []string{c.arg}) {
			t.Errorf("changing %s: diff = %v", c.arg, diff)
		}
		c.change(&all)
		names = append(names, c.arg)
	}
	if diff := listenerConnDiff(base, all); !reflect.DeepEqual(diff, names) {
		t.Errorf("changing everything: diff = %v, want %v", diff, names)
	}
}

func TestListenerConnOfAsTheListenerApplies(t *testing.T) {
	conn := func(limit, inspect, connect, data uint32) listenerConn {
		return listenerConnOfServ(&cmn.LbServiceArg{ConnectionLimit: limit, TimeoutTcpInspect: inspect,
			TimeoutMemberConnect: connect, TimeoutMemberData: data})
	}
	cases := []struct {
		name string
		a, b listenerConn
		same bool
	}{
		{"no header deadline is the default one", conn(0, 0, 0, 0), conn(0, listenerHeaderDeadlineDefaultMs, 0, 0), true},
		{"another header deadline", conn(0, 0, 0, 0), conn(0, 2000, 0, 0), false},
		{"no connection limit and a limit differ", conn(0, 0, 0, 0), conn(1000, 0, 0, 0), false},
		{"no member timeouts and the data plane's own defaults differ", conn(0, 0, 0, 0), conn(0, 0, 500, 0), false},
	}
	for _, c := range cases {
		diff := listenerConnDiff(c.a, c.b)
		if c.same && len(diff) != 0 {
			t.Errorf("%s: refused for %v", c.name, diff)
		}
		if !c.same && len(diff) == 0 {
			t.Errorf("%s: admitted", c.name)
		}
	}
}

func TestLbListenerConnConflict(t *testing.T) {
	limited := &cmn.LbServiceArg{ConnectionLimit: 100}
	open := &cmn.LbServiceArg{}

	onListener := listenerConnTestRule(listenerTestTuples("20.20.20.1", 2041, "", "/a", ""), cmn.LBModeFullProxy, limited)
	otherPort := listenerConnTestRule(listenerTestTuples("20.20.20.1", 2042, "", "/a", ""), cmn.LBModeFullProxy, open)
	otherAddr := listenerConnTestRule(listenerTestTuples("20.20.20.2", 2041, "", "/a", ""), cmn.LBModeFullProxy, open)
	notProxy := listenerConnTestRule(listenerTestTuples("20.20.20.1", 2041, "", "", ""), cmn.LBModeDefault, open)
	R := listenerTestTable(onListener, otherPort, otherAddr, notProxy)

	incoming := listenerTestTuples("20.20.20.1", 2041, "", "/b", "")

	// The same bounds share the listener, whatever sits on other listeners
	// and whatever a rule that is not a proxy carries.
	if other, diff := R.lbListenerConnConflict(nil, &incoming, listenerConnOfServ(limited)); other != nil {
		t.Fatalf("identical settings refused against %s: %v", listenerRuleName(&other.tuples), diff)
	}

	// Different bounds are refused, and the answer names the rule that is
	// already there and the arguments, never a value.
	ask := &cmn.LbServiceArg{TimeoutTcpInspect: 2000, TimeoutMemberData: 45000}
	other, diff := R.lbListenerConnConflict(nil, &incoming, listenerConnOfServ(ask))
	if other != onListener {
		t.Fatalf("different bounds were admitted (other=%v)", other)
	}
	if !reflect.DeepEqual(diff, []string{"connectionLimit", "timeoutTcpInspect", "timeoutMemberData"}) {
		t.Errorf("diff = %v", diff)
	}
	msg := listenerConnConflictError(other, diff).Error()
	for _, want := range []string{`path "/a"`, "connectionLimit", "timeoutTcpInspect", "timeoutMemberData", "connection limit"} {
		if !strings.Contains(msg, want) {
			t.Errorf("refusal %q does not name %s", msg, want)
		}
	}
	for _, value := range []string{"100", "2000", "45000"} {
		if strings.Contains(msg, value) {
			t.Errorf("refusal %q carries the value %s", msg, value)
		}
	}

	// A rule is never in conflict with itself: the only rule of a listener
	// can change its own bounds.
	if other, _ := R.lbListenerConnConflict(onListener, &onListener.tuples, listenerConnOfServ(open)); other != nil {
		t.Fatalf("a rule conflicts with itself")
	}

	// With a second rule on the listener, neither can move alone.
	second := listenerConnTestRule(incoming, cmn.LBModeFullProxy, limited)
	R.tables[RtLB].eMap[incoming.ruleKey()] = second
	if other, _ := R.lbListenerConnConflict(onListener, &onListener.tuples, listenerConnOfServ(open)); other != second {
		t.Fatalf("a rule changed the bounds of a listener it shares")
	}
}

func TestLbListenerConnConflictIsStable(t *testing.T) {
	var rules []*ruleEnt
	for _, path := range []string{"/d", "/b", "/c", "/a"} {
		rules = append(rules, listenerConnTestRule(listenerTestTuples("20.20.20.1", 2041, "", path, ""),
			cmn.LBModeFullProxy, &cmn.LbServiceArg{}))
	}
	R := listenerTestTable(rules...)
	incoming := listenerTestTuples("20.20.20.1", 2041, "", "/e", "")
	for i := 0; i < 32; i++ {
		other, _ := R.lbListenerConnConflict(nil, &incoming, listenerConnOfServ(&cmn.LbServiceArg{ConnectionLimit: 1}))
		if other == nil || other.tuples.pathPrefix != "/a" {
			t.Fatalf("run %d named %v, want the rule with the smallest key", i, other)
		}
	}
}
