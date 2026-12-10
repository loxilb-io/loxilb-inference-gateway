/*
 * Copyright (c) 2026 NetLOX Inc
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */
package loxinet

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
	tk "github.com/loxilb-io/loxilb/internal/tk"
	"gopkg.in/yaml.v3"
)

// Prefix affinity (non-P/D radix routing) of a rule: the combinations it
// needs, how a replace merges it, how a restore replays it, where it is
// applied in place, and that the relation rules of api/swagger.yml state the
// same conditions as the server.

// radixServ - a declaration that may use radix: fullproxy, non-P/D,
// kvExactMode 0, sse_mode, a declared fc_mode, round robin.
func radixServ() cmn.LbServiceArg {
	return cmn.LbServiceArg{
		ServIP: "192.0.2.40", ServPort: 3001, Proto: "tcp", Mode: cmn.LBModeFullProxy,
		Sel: cmn.LbSelRr, SSEMode: true, FcMode: "observe",
		PrefixAffinityMode: "radix",
	}
}

func fcModeOf(t *testing.T, s *cmn.LbServiceArg) uint8 {
	t.Helper()
	m, err := cmn.FcModeToRule(s.FcMode)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// The refusal table: each row breaks exactly one condition. The texts are the
// ones the operator sees in the 400 answer's "result".
var radixRows = []struct {
	row  string
	mod  func(*cmn.LbServiceArg)
	text string
}{
	{"1 not fullproxy", func(s *cmn.LbServiceArg) { s.Mode = cmn.LBModeFullNAT },
		"prefix_affinity_mode radix requires fullproxy mode (mode=4)"},
	{"2 pd_disagg_mode", func(s *cmn.LbServiceArg) { s.PDDisaggMode = true },
		"prefix_affinity_mode radix is not supported with pd_disagg_mode"},
	{"3 kvExactMode", func(s *cmn.LbServiceArg) { s.KvExactMode = 3 },
		"prefix_affinity_mode radix requires kvExactMode 0"},
	{"4 fc_mode absent", func(s *cmn.LbServiceArg) { s.FcMode = "" },
		"prefix_affinity_mode radix requires a declared fc_mode of observe or enforce"},
	{"4 fc_mode inherit", func(s *cmn.LbServiceArg) { s.FcMode = "inherit" },
		"prefix_affinity_mode radix requires a declared fc_mode of observe or enforce"},
	{"4 fc_mode off", func(s *cmn.LbServiceArg) { s.FcMode = "off" },
		"prefix_affinity_mode radix requires a declared fc_mode of observe or enforce"},
	{"5 sse_mode off", func(s *cmn.LbServiceArg) { s.SSEMode = false },
		"prefix_affinity_mode radix requires sse_mode"},
	{"6 sticky", func(s *cmn.LbServiceArg) { s.Sel = cmn.LbSelRrPersist },
		"prefix_affinity_mode radix cannot be combined with sel=3 (persistence)"},
	{"7 epp", func(s *cmn.LbServiceArg) { s.EppEndpoint = "epp.example:9002" },
		"prefix_affinity_mode radix cannot be combined with eppEndpoint"},
	{"11 mcp", func(s *cmn.LbServiceArg) { s.MCPProtocolVersion = cmn.MCPStatelessProtocolVersion },
		"prefix_affinity_mode radix is not supported with mcp_protocol_version"},
}

func TestPrefixAffinityCombinationTable(t *testing.T) {
	ok := radixServ()
	if err := prefixAffinityValidate(&ok, fcModeOf(t, &ok)); err != nil {
		t.Fatalf("the allowed combination refused: %v", err)
	}
	for _, fc := range []string{"observe", "enforce"} {
		s := radixServ()
		s.FcMode = fc
		if err := prefixAffinityValidate(&s, fcModeOf(t, &s)); err != nil {
			t.Errorf("fc_mode %s refused: %v", fc, err)
		}
	}
	for _, sel := range []cmn.EpSelect{cmn.LbSelHash, cmn.LbSelPrio, cmn.LbSelCHWBL, cmn.LbSelWRRHash} {
		s := radixServ()
		s.Sel = sel
		if err := prefixAffinityValidate(&s, fcModeOf(t, &s)); err != nil {
			t.Errorf("sel %d refused: %v", sel, err)
		}
	}
	// A session header together with radix is accepted (a matched session pins).
	sess := radixServ()
	sess.SessionHeaderName = "x-session-id"
	if err := prefixAffinityValidate(&sess, fcModeOf(t, &sess)); err != nil {
		t.Errorf("session header refused: %v", err)
	}
	for _, r := range radixRows {
		t.Run(r.row, func(t *testing.T) {
			s := radixServ()
			r.mod(&s)
			err := prefixAffinityValidate(&s, fcModeOf(t, &s))
			if err == nil || err.Error() != r.text {
				t.Fatalf("got %v, want %q", err, r.text)
			}
			var argErr *cmn.RuleArgumentError
			if !errors.As(err, &argErr) {
				t.Fatalf("not a RuleArgumentError (HTTP 400): %T", err)
			}
			// The same declaration without radix is none of radix's business.
			for _, off := range []string{"", "off"} {
				s.PrefixAffinityMode = off
				if err := prefixAffinityValidate(&s, fcModeOf(t, &s)); err != nil {
					t.Fatalf("mode %q: refused for radix's reason: %v", off, err)
				}
			}
		})
	}
}

// The early phase: a declaration that names radix is checked before the
// P/D, KV-exact and EPP validators, so the operator sees radix's reason even
// when the declaration is also incomplete for those (a P/D rule without role
// endpoints, a KV-exact rule without its tokenizer). fc_mode is merged with
// the stored rule on a replace, so row 4 is left to the merged check.
func TestPrefixAffinityDeclaredCheckedFirst(t *testing.T) {
	for _, r := range radixRows {
		s := radixServ()
		r.mod(&s)
		err := prefixAffinityDeclared(&s)
		if strings.HasPrefix(r.row, "4 ") {
			if err != nil {
				t.Errorf("row %s: the early phase judged fc_mode: %v", r.row, err)
			}
			continue
		}
		if err == nil || err.Error() != r.text {
			t.Errorf("row %s: got %v, want %q", r.row, err, r.text)
		}
	}
	omitted := radixServ()
	omitted.PrefixAffinityMode = ""
	omitted.SSEMode = false
	if err := prefixAffinityDeclared(&omitted); err != nil {
		t.Fatalf("a declaration that does not name radix was judged early: %v", err)
	}
}

// A refused create leaves nothing stored and sends nothing to the data plane.
func TestPrefixAffinityCreateRefusedBeforeAnyState(t *testing.T) {
	saved := mh.dp
	queue := make(chan interface{}, 64)
	mh.dp = &DpH{ToDpCh: queue}
	t.Cleanup(func() { mh.dp = saved })
	eps := []cmn.LbEndPointArg{{EpIP: "10.20.0.1", EpPort: 8000, Weight: 1}}
	for _, r := range radixRows {
		t.Run(r.row, func(t *testing.T) {
			R := &RuleH{}
			R.tables[RtLB].eMap = map[string]*ruleEnt{}
			s := radixServ()
			r.mod(&s)
			code, err := R.AddLbRule(s, nil, nil, nil, eps)
			if code != RuleArgsErr || err == nil || err.Error() != r.text {
				t.Fatalf("got %d, %v; want RuleArgsErr, %q", code, err, r.text)
			}
			if len(R.tables[RtLB].eMap) != 0 {
				t.Fatalf("a refused rule left %d entries", len(R.tables[RtLB].eMap))
			}
			if n := len(queue); n != 0 {
				t.Fatalf("a refused rule sent %d data-plane messages", n)
			}
		})
	}
}

// Replace: an omitted mode keeps the stored one, so a replace that turns
// sse_mode or fc_mode off under a stored radix is judged as radix and
// refused. Omitted thresholds keep the stored values, explicit 0 resets.
func TestPrefixAffinityReplaceMergesTheStoredDeclaration(t *testing.T) {
	cur := &ruleEnt{prefixAffinityMode: 1, prefixAffinityMatchPct: 40, prefixAffinityBalanceAbs: 5}

	s := radixServ()
	s.PrefixAffinityMode = ""
	prefixAffinityOnReplace(&s, cur)
	if s.PrefixAffinityMode != "radix" || s.PrefixAffinityMatchPct != 40 || s.PrefixAffinityBalanceAbs != 5 {
		t.Fatalf("omission did not keep the stored declaration: %+v", s)
	}
	s.SSEMode = false
	if err := prefixAffinityValidate(&s, fcModeOf(t, &s)); err == nil ||
		err.Error() != "prefix_affinity_mode radix requires sse_mode" {
		t.Fatalf("sse_mode off under a stored radix: %v", err)
	}

	z := radixServ()
	z.PrefixAffinityMode = ""
	z.PrefixAffinityMatchPctPresent, z.PrefixAffinityBalanceAbsPresent = true, true
	prefixAffinityOnReplace(&z, cur)
	if z.PrefixAffinityMatchPct != 0 || z.PrefixAffinityBalanceAbs != 0 {
		t.Fatalf("explicit 0 did not reset: %+v", z)
	}

	off := radixServ()
	off.PrefixAffinityMode = "off"
	prefixAffinityOnReplace(&off, cur)
	if off.PrefixAffinityMode != "off" {
		t.Fatalf("explicit off lost: %q", off.PrefixAffinityMode)
	}
	off.SSEMode = false
	if err := prefixAffinityValidate(&off, fcModeOf(t, &off)); err != nil {
		t.Fatalf("off with sse_mode off refused: %v", err)
	}

	never := radixServ()
	never.PrefixAffinityMode = ""
	prefixAffinityOnReplace(&never, &ruleEnt{})
	if never.PrefixAffinityMode == "radix" {
		t.Fatal("omission on a rule without radix turned it on")
	}
}

// Restore and boot replay: a stored radix declaration that fails the check
// loads with radix off (and an error log) instead of being dropped. Outside a
// replay it is refused.
func TestPrefixAffinityReplayLoadsWithRadixOff(t *testing.T) {
	for _, replay := range []string{"restore", "boot"} {
		for _, r := range radixRows {
			s := radixServ()
			r.mod(&s)
			if replay == "restore" {
				s.RestoreReplay = true
			} else {
				s.BootReplay = true
			}
			on, err := prefixAffinityAdmit(&s, fcModeOf(t, &s))
			if err != nil || on {
				t.Errorf("%s replay, row %s: radix=%v err=%v; want loaded with radix off", replay, r.row, on, err)
			}
		}
	}
	s := radixServ()
	s.SSEMode = false
	if on, err := prefixAffinityAdmit(&s, fcModeOf(t, &s)); err == nil || on {
		t.Fatalf("outside a replay: radix=%v err=%v; want refused", on, err)
	}
	good := radixServ()
	good.RestoreReplay = true
	if on, err := prefixAffinityAdmit(&good, fcModeOf(t, &good)); err != nil || !on {
		t.Fatalf("a valid stored radix rule: radix=%v err=%v", on, err)
	}
}

// A mode that is neither off nor radix, reaching the rule layer by a path
// that REST's enum does not guard, is taken as off and says so in the log.
func TestPrefixAffinityUnknownModeIsLogged(t *testing.T) {
	for _, r := range []struct {
		mode   string
		on     bool
		logged bool
	}{{"", false, false}, {"off", false, false}, {"radix", true, false}, {"Radix", false, true}, {"prefix", false, true}} {
		logBuf := &syncBuffer{}
		capture, err := tk.NewLogger(logBuf, tk.LogError, false)
		if err != nil {
			t.Fatal(err)
		}
		prev := tk.SwapDefaultLogger(capture)
		s := radixServ()
		s.PrefixAffinityMode = r.mode
		s.RestoreReplay = true
		on, err := prefixAffinityAdmit(&s, fcModeOf(t, &s))
		tk.SwapDefaultLogger(prev)
		if err != nil || on != r.on {
			t.Errorf("mode %q: radix=%v err=%v; want radix=%v and no error", r.mode, on, err, r.on)
		}
		if got := strings.Contains(logBuf.String(), "unknown prefix_affinity_mode"); got != r.logged {
			t.Errorf("mode %q: logged=%v, want %v: %q", r.mode, got, r.logged, logBuf.String())
		}
	}
}

// funcBody - the source of a func in rules.go, by its name.
func funcBody(t *testing.T, path, decl string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	i := strings.Index(src, decl)
	if i < 0 {
		t.Fatalf("%s: %q not found", path, decl)
	}
	j := strings.Index(src[i:], "\n}\n")
	if j < 0 {
		t.Fatalf("%s: end of %q not found", path, decl)
	}
	return src[i : i+j]
}

// The three fields are applied in place: they are in the in-place-only class
// of a replace and not in the change chain that removes the fullproxy pool;
// they reach the data plane through the broker and the cgo hand-off.
func TestPrefixAffinityAppliedInPlace(t *testing.T) {
	add := funcBody(t, "rules.go", "func (R *RuleH) AddLbRule(")
	a := strings.Index(add, "epChg := ruleChg")
	b := strings.Index(add, "fieldChg := ruleChg")
	c := strings.Index(add, "inPlaceOnlyChg := false")
	if a < 0 || b < 0 || c < 0 || !(a < b && b < c) {
		t.Fatal("AddLbRule landmarks moved: epChg, fieldChg, inPlaceOnlyChg")
	}
	if strings.Contains(add[a:b], "prefixAffinity") {
		t.Fatal("a prefix-affinity field is in the change chain that re-creates the pool")
	}
	block := add[c:]
	block = block[:strings.Index(block, "inPlaceOnlyChg = true")]
	for _, f := range []string{
		"eRule.prefixAffinityMode != nextPrefixAffinityMode",
		"eRule.prefixAffinityMatchPct != nextPrefixAffinityMatchPct",
		"eRule.prefixAffinityBalanceAbs != nextPrefixAffinityBalanceAbs",
	} {
		if !strings.Contains(block, f) {
			t.Errorf("in-place class lacks %q", f)
		}
	}
	// The early phase runs before the P/D, KV-exact and EPP validators; the
	// merged check runs after fc_mode is resolved and before the replace
	// mutates anything.
	early := strings.Index(add, "prefixAffinityDeclared(&serv)")
	pd := strings.Index(add, `"pd-disagg requires mode=fullproxy"`)
	if early < 0 || pd < 0 || early > pd {
		t.Fatalf("early phase placement: prefixAffinityDeclared %d before the P/D checks %d", early, pd)
	}
	fc := strings.Index(add, "nextFcCfg, fcCfgErr := fcRuleResolve(eRule, &serv)")
	chk := strings.Index(add, "prefixAffinityAdmit(&serv")
	rm := strings.Index(add, "eRule.DP(DpRemove)")
	if fc < 0 || chk < 0 || rm < 0 || !(fc < chk && chk < rm) {
		t.Fatalf("check placement: fcRuleResolve %d < prefixAffinityAdmit %d < first DpRemove %d", fc, chk, rm)
	}
	for path, need := range map[string][]string{
		"rules.go": {"nWork.PrefixAffinityMode = r.prefixAffinityMode",
			"nWork.PrefixAffinityMatchPct = r.prefixAffinityMatchPct",
			"nWork.PrefixAffinityBalanceAbs = r.prefixAffinityBalanceAbs"},
		"dpebpf_linux.go": {"dat.prefix_affinity_mode = C.uint8_t(w.PrefixAffinityMode)",
			"dat.prefix_affinity_match_pct = C.uint8_t(", "dat.prefix_affinity_balance_abs = C.uint8_t("},
	} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range need {
			if !strings.Contains(string(b), n) {
				t.Errorf("%s lacks %q", path, n)
			}
		}
	}
}

// ---- relation rules ------------------------------------------------------

var radixRelationIDs = []string{
	"LB-RADIX-FULLPROXY", "LB-RADIX-NON-PD", "LB-RADIX-EXACT-OFF", "LB-RADIX-FC-DECLARED",
	"LB-RADIX-SSE", "LB-RADIX-NOT-STICKY", "LB-RADIX-NO-EPP", "LB-RADIX-NO-MCP",
}

type radixPred struct {
	Field    string `yaml:"field"`
	Operator string `yaml:"operator"`
	Values   []any  `yaml:"values"`
	Missing  any    `yaml:"missing"`
	HasMiss  bool   `yaml:"-"`
}

type radixRel struct {
	ID      string      `yaml:"id"`
	Kind    string      `yaml:"kind"`
	When    radixPred   `yaml:"when"`
	Require []yaml.Node `yaml:"require"`
	req     []radixPred
}

func loadRadixRelations(t *testing.T) map[string]radixRel {
	t.Helper()
	raw, err := os.ReadFile("../../api/swagger.yml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Relations struct {
			Rules []yaml.Node `yaml:"rules"`
		} `yaml:"x-loxilb-contract-relations"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]radixRel{}
	for i := range doc.Relations.Rules {
		var r radixRel
		if err := doc.Relations.Rules[i].Decode(&r); err != nil || !strings.HasPrefix(r.ID, "LB-RADIX-") {
			continue
		}
		for j := range r.Require {
			var p radixPred
			if err := r.Require[j].Decode(&p); err != nil {
				t.Fatalf("%s: %v", r.ID, err)
			}
			// "missing" present at all (its value may be false, 0 or "")
			for k := 0; k+1 < len(r.Require[j].Content); k += 2 {
				if r.Require[j].Content[k].Value == "missing" {
					p.HasMiss = true
				}
			}
			r.req = append(r.req, p)
		}
		out[r.ID] = r
	}
	return out
}

func radixLookup(body map[string]any, ptr string) (any, bool) {
	var cur any = body
	for _, part := range strings.Split(strings.TrimPrefix(ptr, "/"), "/") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = m[part]; !ok {
			return nil, false
		}
	}
	return cur, true
}

// radixEq - typed equality of version 1: numbers compare as numbers (JSON
// decodes them as float64, YAML as int), strings and booleans as themselves.
func radixEq(a, b any) bool {
	num := func(v any) (float64, bool) {
		switch x := v.(type) {
		case int:
			return float64(x), true
		case float64:
			return x, true
		}
		return 0, false
	}
	if x, ok := num(a); ok {
		y, ok2 := num(b)
		return ok2 && x == y
	}
	return fmt.Sprintf("%T:%v", a, a) == fmt.Sprintf("%T:%v", b, b)
}

func radixHolds(t *testing.T, body map[string]any, p radixPred) bool {
	t.Helper()
	v, ok := radixLookup(body, p.Field)
	if !ok {
		if !p.HasMiss {
			return false
		}
		v = p.Missing
	}
	if p.Operator != "in" {
		t.Fatalf("operator %q is not evaluated by this test", p.Operator)
	}
	for _, want := range p.Values {
		if radixEq(v, want) {
			return true
		}
	}
	return false
}

func radixRelationAllows(t *testing.T, r radixRel, body map[string]any) bool {
	if !radixHolds(t, body, r.When) {
		return true
	}
	for _, p := range r.req {
		if !radixHolds(t, body, p) {
			return false
		}
	}
	return true
}

func radixBody(t *testing.T, s cmn.LbServiceArg) map[string]any {
	t.Helper()
	raw, err := json.Marshal(struct {
		ServiceArguments cmn.LbServiceArg `json:"serviceArguments"`
	}{s})
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	return body
}

// The relations and the server check give the same verdict: the allowed
// declaration passes all eight; each refused row is refused by the server
// and by the relations together; without radix no relation applies.
func TestPrefixAffinityRelationsAgreeWithServer(t *testing.T) {
	rels := loadRadixRelations(t)
	for _, id := range radixRelationIDs {
		r, ok := rels[id]
		if !ok {
			t.Fatalf("%s is missing from api/swagger.yml", id)
		}
		if r.Kind != "requires" || r.When.Field != "/serviceArguments/prefix_affinity_mode" ||
			len(r.When.Values) != 1 || r.When.Values[0] != "radix" || len(r.req) != 1 {
			t.Fatalf("%s changed shape: %+v", id, r)
		}
	}
	if len(rels) != len(radixRelationIDs) {
		t.Fatalf("%d LB-RADIX-* rules, want %d", len(rels), len(radixRelationIDs))
	}
	allowed := radixServ()
	body := radixBody(t, allowed)
	for _, id := range radixRelationIDs {
		if !radixRelationAllows(t, rels[id], body) {
			t.Errorf("%s refuses the allowed declaration", id)
		}
	}
	for _, row := range radixRows {
		t.Run(row.row, func(t *testing.T) {
			s := radixServ()
			row.mod(&s)
			server := prefixAffinityValidate(&s, fcModeOf(t, &s)) == nil
			b := radixBody(t, s)
			relAll := true
			for _, id := range radixRelationIDs {
				relAll = relAll && radixRelationAllows(t, rels[id], b)
			}
			if server || relAll {
				t.Fatalf("server accepted=%v, relations accepted=%v; both must refuse", server, relAll)
			}
			s.PrefixAffinityMode = ""
			b = radixBody(t, s)
			for _, id := range radixRelationIDs {
				if !radixRelationAllows(t, rels[id], b) {
					t.Fatalf("%s applies to a rule without radix", id)
				}
			}
		})
	}
}

// LB-RADIX-NOT-STICKY lists the selectors radix allows. Every value of the
// sel enum must be decided: allowed by the list, or 3 (persistence). A new
// selector added to the enum without a decision fails here.
func TestPrefixAffinitySelAllowListDecidesEveryEnumValue(t *testing.T) {
	raw, err := os.ReadFile("../../api/swagger.yml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Definitions struct {
			LB struct {
				Properties struct {
					Svc struct {
						Properties struct {
							Sel struct {
								Enum []int `yaml:"enum"`
							} `yaml:"sel"`
						} `yaml:"properties"`
					} `yaml:"serviceArguments"`
				} `yaml:"properties"`
			} `yaml:"LoadbalanceEntry"`
		} `yaml:"definitions"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	enum := doc.Definitions.LB.Properties.Svc.Properties.Sel.Enum
	if len(enum) == 0 {
		t.Fatal("serviceArguments.sel enum not found")
	}
	rel, ok := loadRadixRelations(t)["LB-RADIX-NOT-STICKY"]
	if !ok {
		t.Fatal("LB-RADIX-NOT-STICKY is missing from api/swagger.yml")
	}
	allowed := map[int]bool{}
	for _, v := range rel.req[0].Values {
		n, isInt := v.(int)
		if !isInt {
			t.Fatalf("LB-RADIX-NOT-STICKY value %v is not an integer", v)
		}
		allowed[n] = true
	}
	if allowed[int(cmn.LbSelRrPersist)] {
		t.Fatal("LB-RADIX-NOT-STICKY allows sel=3")
	}
	var undecided []int
	for _, v := range enum {
		if !allowed[v] && v != int(cmn.LbSelRrPersist) {
			undecided = append(undecided, v)
		}
		delete(allowed, v)
	}
	sort.Ints(undecided)
	if len(undecided) > 0 {
		t.Fatalf("sel values %v are in the enum but neither allowed nor refused for radix", undecided)
	}
	if len(allowed) > 0 {
		t.Fatalf("LB-RADIX-NOT-STICKY allows values outside the sel enum: %v", allowed)
	}
}
