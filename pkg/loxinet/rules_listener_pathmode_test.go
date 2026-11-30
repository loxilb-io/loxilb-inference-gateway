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
	"errors"
	"net"
	"strings"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
)

func pathModeTestRule(ip string, port uint16, host, path, mode, model string, lbMode cmn.LBMode) *ruleEnt {
	t := listenerTestTuples(ip, port, host, path, model)
	t.pathMatchMode = lbPathMatchMode(mode)
	return listenerTestRule(t, lbMode, listenerTLS{})
}

func TestLbListenerPathModeConflict(t *testing.T) {
	prefix := pathModeTestRule("20.20.20.1", 2051, "a.example", "/api", "prefix", "", cmn.LBModeFullProxy)
	R := listenerTestTable(
		prefix,
		// Same host, path and model on other listeners, on another model,
		// or on a rule that is not a proxy: none of these shares its pool.
		pathModeTestRule("20.20.20.1", 2052, "a.example", "/api", "exact", "", cmn.LBModeFullProxy),
		pathModeTestRule("20.20.20.2", 2051, "a.example", "/api", "exact", "", cmn.LBModeFullProxy),
		pathModeTestRule("20.20.20.1", 2051, "a.example", "/api", "exact", "m", cmn.LBModeFullProxy),
		pathModeTestRule("20.20.20.1", 2051, "a.example", "/api", "exact", "", cmn.LBModeDefault),
	)
	incoming := func(host, path, mode, model string) *ruleTuples {
		rt := listenerTestTuples("20.20.20.1", 2051, host, path, model)
		rt.pathMatchMode = lbPathMatchMode(mode)
		return &rt
	}

	for _, c := range []struct {
		name                    string
		host, path, mode, model string
		want                    *ruleEnt
	}{
		{"exact on the prefix rule's path", "a.example", "/api", "exact", "", prefix},
		{"no mode on the prefix rule's path", "a.example", "/api", "", "", prefix},
		{"disabled on the prefix rule's path", "a.example", "/api", "disabled", "", prefix},
		{"the same mode replaces", "a.example", "/api", "prefix", "", nil},
		{"another path", "a.example", "/api/v2", "exact", "", nil},
		{"another host", "b.example", "/api", "exact", "", nil},
		{"another model", "a.example", "/api", "exact", "n", nil},
	} {
		if got := R.lbListenerPathModeConflict(nil, incoming(c.host, c.path, c.mode, c.model)); got != c.want {
			t.Errorf("%s: conflict = %v, want %v", c.name, got, c.want)
		}
	}

	// A rule is never in conflict with itself.
	if got := R.lbListenerPathModeConflict(prefix, &prefix.tuples); got != nil {
		t.Errorf("a rule conflicts with itself")
	}

	// The refusal names the rule already there and its mode.
	msg := listenerPathModeConflictError(prefix).Error()
	for _, want := range []string{`host "a.example"`, `path "/api"`, `path_match_mode "prefix"`, "delete that rule first"} {
		if !strings.Contains(msg, want) {
			t.Errorf("refusal %q does not say %s", msg, want)
		}
	}
	none := pathModeTestRule("20.20.20.1", 2051, "a.example", "/x", "", "", cmn.LBModeFullProxy)
	if msg := listenerPathModeConflictError(none).Error(); !strings.Contains(msg, `path_match_mode "disabled"`) {
		t.Errorf("a rule without a mode is named %q, want it named disabled", msg)
	}
}

// Among several rules that conflict, the one with the smallest key is named,
// whatever the map order.
func TestLbListenerPathModeConflictIsStable(t *testing.T) {
	a := pathModeTestRule("20.20.20.1", 2053, "a.example", "/api", "", "", cmn.LBModeFullProxy)
	b := pathModeTestRule("20.20.20.1", 2053, "a.example", "/api", "prefix", "", cmn.LBModeFullProxy)
	want := a
	if b.tuples.ruleKey() < a.tuples.ruleKey() {
		want = b
	}
	rt := listenerTestTuples("20.20.20.1", 2053, "a.example", "/api", "")
	rt.pathMatchMode = "exact"
	for i := 0; i < 20; i++ {
		R := listenerTestTable(a, b)
		if got := R.lbListenerPathModeConflict(nil, &rt); got != want {
			t.Fatalf("run %d named %v, want %v", i, got, want)
		}
	}
}

// AddLbRule refuses the rule with an argument error (400) before any state
// changes: the rule already on the listener and the table stay as they were.
func TestAddLbRulePathModeConflictRefused(t *testing.T) {
	for _, c := range []struct{ have, add string }{
		{"prefix", "exact"},
		{"exact", "prefix"},
		{"prefix", "disabled"},
		{"disabled", "exact"},
	} {
		peer := pathModeTestRule("10.10.10.254", 8081, "a.example", "/api", c.have, "", cmn.LBModeFullProxy)
		R := listenerTestTable(peer)
		serv := cmn.LbServiceArg{ServIP: "10.10.10.254", ServPort: 8081, Proto: "tcp", Mode: cmn.LBModeFullProxy,
			HostUrl: "A.Example", PathPrefix: "/api", PathMatchMode: c.add}
		_, err := R.AddLbRule(serv, nil, nil, nil, []cmn.LbEndPointArg{{EpIP: "10.20.0.1", EpPort: 80, Weight: 1}})
		var argErr *cmn.RuleArgumentError
		if !errors.As(err, &argErr) || !strings.Contains(err.Error(), "path_match_mode") {
			t.Fatalf("%s then %s: want the path_match_mode refusal, got %v", c.have, c.add, err)
		}
		if len(R.tables[RtLB].eMap) != 1 || R.tables[RtLB].eMap[peer.tuples.ruleKey()] != peer {
			t.Fatalf("%s then %s: the refused create changed the table", c.have, c.add)
		}
	}
}

// Once one of the rules that share a pool is deleted, a rule that stays is
// sent to the data plane again with its own mode and endpoints. A rule that
// shared its pool with no rule, and a rule that is not a proxy, send nothing.
func TestLbPoolToSharer(t *testing.T) {
	saved := mh.dp
	queue := make(chan interface{}, 8)
	mh.dp = &DpH{ToDpCh: queue}
	t.Cleanup(func() { mh.dp = saved })

	rule := func(port uint16, path, mode string, lbMode cmn.LBMode, epPort uint16) *ruleEnt {
		r := pathModeTestRule("20.20.20.1", port, "a.example", path, mode, "", lbMode)
		r.zone = &Zone{}
		if lbMode == cmn.LBModeFullProxy {
			r.act.actType = RtActFullProxy
		} else {
			r.act.actType = RtActDnat
		}
		r.act.action.(*ruleLBActs).endPoints = []ruleLBEp{{xIP: net.ParseIP("10.20.0.1"), xPort: epPort, weight: 1}}
		return r
	}
	exact := rule(2061, "/api", "exact", cmn.LBModeFullProxy, 8001)
	prefix := rule(2061, "/api", "prefix", cmn.LBModeFullProxy, 8002)
	alone := rule(2061, "/alone", "prefix", cmn.LBModeFullProxy, 8003)
	l4 := rule(2062, "/api", "exact", cmn.LBModeDefault, 8004)
	l4Peer := rule(2062, "/api", "prefix", cmn.LBModeDefault, 8005)

	for _, c := range []struct {
		name       string
		gone, heir *ruleEnt
	}{
		{"the exact rule of a pair", exact, prefix},
		{"the prefix rule of a pair", prefix, exact},
		{"a rule that shares its pool with no rule", alone, nil},
		{"a rule that is not a proxy", l4, nil},
	} {
		// DeleteLbRule takes the rule out of the table first.
		var stay []*ruleEnt
		for _, r := range []*ruleEnt{exact, prefix, alone, l4, l4Peer} {
			if r != c.gone {
				stay = append(stay, r)
			}
		}
		R := listenerTestTable(stay...)
		if got := R.lbPoolToSharer(c.gone); got != c.heir {
			t.Fatalf("%s deleted: the pool went to %v, want %v", c.name, got, c.heir)
		}
		if c.heir == nil {
			if len(queue) != 0 {
				t.Fatalf("%s deleted: %d operations queued, want none", c.name, len(queue))
			}
			continue
		}
		if len(queue) != 1 {
			t.Fatalf("%s deleted: %d operations queued, want the create of the rule that stays", c.name, len(queue))
		}
		w, ok := (<-queue).(*LBDpWorkQ)
		if !ok || w.Work != DpCreate || w.NatType != DpFullProxy {
			t.Fatalf("%s deleted: queued %+v, want a full-proxy create", c.name, w)
		}
		heirEp := c.heir.act.action.(*ruleLBActs).endPoints[0].xPort
		if w.PathMatchMode != c.heir.tuples.pathMatchMode || w.PathPrefix != "/api" || w.HostURL != "a.example" ||
			len(w.endPoints) != 1 || w.endPoints[0].XPort != heirEp {
			t.Fatalf("%s deleted: created mode %q path %q host %q endpoints %+v, want the mode %q and the endpoint :%d of the rule that stays",
				c.name, w.PathMatchMode, w.PathPrefix, w.HostURL, w.endPoints, c.heir.tuples.pathMatchMode, heirEp)
		}
	}
}
