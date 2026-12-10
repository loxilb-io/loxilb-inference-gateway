/*
 * Copyright (c) 2026 NetLOX Inc
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */
package handler

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/loxilb-io/loxilb/api/models"
	"github.com/loxilb-io/loxilb/api/restapi/operations"
	cmn "github.com/loxilb-io/loxilb/common"
)

// Prefix affinity on the REST boundary: what a create or replace POST hands
// the rule layer (values and transaction-only presence), that an explicit
// null is refused before the rule hook (POST and PATCH), the PATCH overlay,
// and what GET reads back.

var prefixAffinityFields = []string{"prefix_affinity_mode", "prefix_affinity_match_pct", "prefix_affinity_balance_abs"}

func TestPrefixAffinityRequestPresenceMapsDeclarations(t *testing.T) {
	cases := []struct {
		name                   string
		raw                    string
		mode                   string
		pct, bal               int32
		wantMode               string
		wantPct, wantBal       uint8
		wantPctSet, wantBalSet bool
	}{
		{name: "omitted", raw: `{"serviceArguments":{}}`},
		{name: "mode only", raw: `{"serviceArguments":{"prefix_affinity_mode":"radix"}}`, mode: "radix", wantMode: "radix"},
		{name: "explicit off", raw: `{"serviceArguments":{"prefix_affinity_mode":"off"}}`, mode: "off", wantMode: "off"},
		{name: "explicit zero", raw: `{"serviceArguments":{"prefix_affinity_mode":"radix","prefix_affinity_match_pct":0,"prefix_affinity_balance_abs":0}}`,
			mode: "radix", wantMode: "radix", wantPctSet: true, wantBalSet: true},
		{name: "positive", raw: `{"serviceArguments":{"prefix_affinity_mode":"radix","prefix_affinity_match_pct":40,"prefix_affinity_balance_abs":5}}`,
			mode: "radix", pct: 40, bal: 5, wantMode: "radix", wantPct: 40, wantBal: 5, wantPctSet: true, wantBalSet: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			params := newCreateParams("")
			params.Attr.ServiceArguments.PrefixAffinityMode = tc.mode
			params.Attr.ServiceArguments.PrefixAffinityMatchPct = tc.pct
			params.Attr.ServiceArguments.PrefixAffinityBalanceAbs = tc.bal
			params.HTTPRequest = params.HTTPRequest.WithContext(
				WithRawLoadbalancerBody(params.HTTPRequest.Context(), []byte(tc.raw)))

			prev := ApiHooks
			stub := &stubLbAddHook{}
			ApiHooks = stub
			defer func() { ApiHooks = prev }()

			ConfigPostLoadbalancer(params, nil)
			if stub.captured == nil {
				t.Fatal("POST did not reach NetLbRuleAdd")
			}
			got := stub.captured.Serv
			if got.PrefixAffinityMode != tc.wantMode || got.PrefixAffinityMatchPct != tc.wantPct ||
				got.PrefixAffinityBalanceAbs != tc.wantBal {
				t.Fatalf("stored request=(%q,%d,%d), want (%q,%d,%d)", got.PrefixAffinityMode,
					got.PrefixAffinityMatchPct, got.PrefixAffinityBalanceAbs, tc.wantMode, tc.wantPct, tc.wantBal)
			}
			if got.PrefixAffinityMatchPctPresent != tc.wantPctSet || got.PrefixAffinityBalanceAbsPresent != tc.wantBalSet {
				t.Fatalf("presence=(%v,%v), want (%v,%v)", got.PrefixAffinityMatchPctPresent,
					got.PrefixAffinityBalanceAbsPresent, tc.wantPctSet, tc.wantBalSet)
			}
		})
	}
}

// Create and replace go through the same POST: a null is refused for each of
// the three fields, with the approved text, before the rule hook.
func TestPrefixAffinityNullRejectedBeforeRuleHook(t *testing.T) {
	for _, field := range prefixAffinityFields {
		t.Run(field, func(t *testing.T) {
			params := newCreateParams("")
			raw := []byte(`{"serviceArguments":{"` + field + `":null}}`)
			params.HTTPRequest = params.HTTPRequest.WithContext(
				WithRawLoadbalancerBody(params.HTTPRequest.Context(), raw))

			prev := ApiHooks
			stub := &stubLbAddHook{}
			ApiHooks = stub
			defer func() { ApiHooks = prev }()

			res := ConfigPostLoadbalancer(params, nil)
			errRes, ok := res.(*ErrorResponse)
			if !ok || errRes.Payload == nil || errRes.Payload.Code != http.StatusBadRequest {
				t.Fatalf("explicit null response=%T %#v, want HTTP 400", res, res)
			}
			if want := field + " must not be null"; !strings.Contains(errRes.Payload.Message+" "+errRes.Payload.Result, want) {
				t.Fatalf("null answer %q / %q lacks %q", errRes.Payload.Message, errRes.Payload.Result, want)
			}
			if stub.captured != nil {
				t.Fatal("rejected null reached NetLbRuleAdd")
			}
		})
	}
}

// PATCH reaches only an L4 rule (a fullproxy rule is refused whole); the
// three fields are null-checked like their siblings before the hook.
func TestPrefixAffinityPatchNullRejectedBeforeRuleHook(t *testing.T) {
	for _, field := range prefixAffinityFields {
		t.Run(field, func(t *testing.T) {
			params := newPDThresholdPatchParams(`{"serviceArguments":{"` + field + `":null}}`)
			current := cmn.LbRuleMod{}
			current.Serv.ServIP = params.IPAddress
			current.Serv.ServPort = uint16(params.Port)
			current.Serv.Proto = params.Proto

			prev := ApiHooks
			stub := &stubLbAddHook{rules: []cmn.LbRuleMod{current}}
			ApiHooks = stub
			defer func() { ApiHooks = prev }()

			res := ConfigPatchLoadbalancer(params, nil)
			if _, ok := res.(*operations.PatchConfigLoadbalancerExternalipaddressIPAddressPortPortProtocolProtoOK); ok {
				t.Fatal("explicit null accepted by PATCH")
			}
			if stub.captured != nil {
				t.Fatal("rejected null reached NetLbRuleAdd")
			}
		})
	}
}

// The PATCH overlay keeps what the body omits and takes what it names, with
// the presence of an explicit 0.
func TestPrefixAffinityPatchOverlay(t *testing.T) {
	cases := []struct {
		name             string
		raw              string
		mode             string
		pct, bal         int32
		wantMode         string
		wantPct, wantBal uint8
		wantPctSet       bool
	}{
		{name: "omitted retains", raw: `{"serviceArguments":{"name":"rename-only"}}`, wantMode: "radix", wantPct: 40, wantBal: 5},
		{name: "zero resets", raw: `{"serviceArguments":{"prefix_affinity_match_pct":0}}`, wantMode: "radix", wantBal: 5, wantPctSet: true},
		{name: "mode off", raw: `{"serviceArguments":{"prefix_affinity_mode":"off"}}`, mode: "off", wantMode: "off", wantPct: 40, wantBal: 5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pres, err := parseLoadbalancerRequestPresence([]byte(tc.raw))
			if err != nil {
				t.Fatal(err)
			}
			src := &models.LoadbalanceEntryServiceArguments{PrefixAffinityMode: tc.mode,
				PrefixAffinityMatchPct: tc.pct, PrefixAffinityBalanceAbs: tc.bal}
			dst := cmn.LbServiceArg{PrefixAffinityMode: "radix", PrefixAffinityMatchPct: 40, PrefixAffinityBalanceAbs: 5}
			pres.applyPrefixAffinity(&dst, src)
			if dst.PrefixAffinityMode != tc.wantMode || dst.PrefixAffinityMatchPct != tc.wantPct ||
				dst.PrefixAffinityBalanceAbs != tc.wantBal || dst.PrefixAffinityMatchPctPresent != tc.wantPctSet {
				t.Fatalf("overlay=(%q,%d,%d,%v), want (%q,%d,%d,%v)", dst.PrefixAffinityMode, dst.PrefixAffinityMatchPct,
					dst.PrefixAffinityBalanceAbs, dst.PrefixAffinityMatchPctPresent, tc.wantMode, tc.wantPct, tc.wantBal, tc.wantPctSet)
			}
		})
	}
}

// GET: a rule that never named the fields, and one set to off, read back
// without them; the mode is emitted only when radix, each threshold only when
// nonzero.
func TestPrefixAffinityGetReadBack(t *testing.T) {
	base := func() cmn.LbRuleMod {
		var lb cmn.LbRuleMod
		lb.Serv.ServIP, lb.Serv.ServPort, lb.Serv.Proto = "192.0.2.40", 3001, "tcp"
		lb.Serv.Mode = cmn.LBModeFullProxy
		lb.Serv.SSEMode = true
		lb.Serv.FcMode = "observe"
		return lb
	}
	keys := func(lb cmn.LbRuleMod) map[string]any {
		raw, err := json.Marshal(serializeLBRule(lb))
		if err != nil {
			t.Fatal(err)
		}
		var m struct {
			Svc map[string]any `json:"serviceArguments"`
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		out := map[string]any{}
		for k, v := range m.Svc {
			if strings.HasPrefix(k, "prefix_affinity") {
				out[k] = v
			}
		}
		return out
	}
	never := base()
	if k := keys(never); len(k) != 0 {
		t.Fatalf("a rule that never named the fields reads back %v", k)
	}
	off := base()
	off.Serv.PrefixAffinityMode = "off"
	if k := keys(off); len(k) != 0 {
		t.Fatalf("a rule set to off reads back %v", k)
	}
	neverJSON, _ := json.Marshal(serializeLBRule(never))
	offJSON, _ := json.Marshal(serializeLBRule(off))
	if string(neverJSON) != string(offJSON) {
		t.Fatalf("never named and off differ:\n%s\n%s", neverJSON, offJSON)
	}
	radix := base()
	radix.Serv.PrefixAffinityMode = "radix"
	if k := keys(radix); len(k) != 1 || k["prefix_affinity_mode"] != "radix" {
		t.Fatalf("radix with default values reads back %v", k)
	}
	radix.Serv.PrefixAffinityMatchPct, radix.Serv.PrefixAffinityBalanceAbs = 40, 5
	if k := keys(radix); len(k) != 3 || k["prefix_affinity_match_pct"] != float64(40) || k["prefix_affinity_balance_abs"] != float64(5) {
		t.Fatalf("radix 40/5 reads back %v", k)
	}
}
