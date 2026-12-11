/*
 * Copyright (c) 2026 NetLOX Inc
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */
package loxinet

import (
	"errors"
	"slices"
	"testing"

	cmn "github.com/loxilb-io/loxilb/common"
)

// fwdForServ - a plain fullproxy rule that sets forwarded_for.
func fwdForServ() cmn.LbServiceArg {
	return cmn.LbServiceArg{
		ServIP: "10.10.10.254", ServPort: 8080, Proto: "tcp", Mode: cmn.LBModeFullProxy,
		Sel: cmn.LbSelRr, ForwardedFor: true,
	}
}

func TestLbForwardedForRefusal(t *testing.T) {
	ok := func(mod func(*cmn.LbServiceArg)) cmn.LbServiceArg {
		s := fwdForServ()
		if mod != nil {
			mod(&s)
		}
		return s
	}
	for name, c := range map[string]struct {
		serv cmn.LbServiceArg
		bp   string
	}{
		"plain http1":   {ok(nil), "http1"},
		"https":         {ok(func(s *cmn.LbServiceArg) { s.Security = cmn.LBServHTTPS }), "http1"},
		"host and path": {ok(func(s *cmn.LbServiceArg) { s.HostUrl, s.PathPrefix = "a.example", "/v1" }), "http1"},
		"unset, l4":     {ok(func(s *cmn.LbServiceArg) { s.ForwardedFor, s.Mode = false, cmn.LBModeFullNAT }), "http1"},
		"unset, http2":  {ok(func(s *cmn.LbServiceArg) { s.ForwardedFor = false }), "http2"},
	} {
		if err := lbForwardedForRefusal(&c.serv, c.bp); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
	for name, c := range map[string]struct {
		serv cmn.LbServiceArg
		bp   string
	}{
		"l4":    {ok(func(s *cmn.LbServiceArg) { s.Mode = cmn.LBModeFullNAT }), "http1"},
		"udp":   {ok(func(s *cmn.LbServiceArg) { s.Proto = "udp" }), "http1"},
		"ipv6":  {ok(func(s *cmn.LbServiceArg) { s.ServIP = "2001:db8::1" }), "http1"},
		"http2": {ok(nil), "http2"},
		"both":  {ok(nil), "both"},
	} {
		if err := lbForwardedForRefusal(&c.serv, c.bp); err == nil {
			t.Errorf("%s: accepted, want refused", name)
		}
	}
}

// A replace that omits backend_protocol keeps the one in force, so the
// refusal reads that one, not the empty field.
func TestLbNextBackendProtocol(t *testing.T) {
	s := fwdForServ()
	if got := lbNextBackendProtocol(&s, nil); got != "http1" {
		t.Errorf("new rule, field absent: %q, want http1", got)
	}
	if got := lbNextBackendProtocol(&s, &ruleEnt{backendProtocol: "http2"}); got != "http2" {
		t.Errorf("replace, field absent, http2 in force: %q, want http2", got)
	}
	s.BackendProtocol = "http1"
	if got := lbNextBackendProtocol(&s, &ruleEnt{backendProtocol: "http2"}); got != "http1" {
		t.Errorf("replace naming http1: %q, want http1", got)
	}
}

// The refusal is a 400 (RuleArgumentError), before any rule state is touched.
func TestAddLbRuleForwardedForRefused(t *testing.T) {
	R := &RuleH{}
	eps := []cmn.LbEndPointArg{{EpIP: "127.0.0.1", EpPort: 1, Weight: 1}}
	for name, mod := range map[string]func(*cmn.LbServiceArg){
		"l4":    func(s *cmn.LbServiceArg) { s.Mode = cmn.LBModeFullNAT },
		"http2": func(s *cmn.LbServiceArg) { s.BackendProtocol = "http2" },
	} {
		s := fwdForServ()
		s.ServPort = 28497
		mod(&s)
		_, err := R.AddLbRule(s, nil, nil, nil, eps)
		var ruleArg *cmn.RuleArgumentError
		if err == nil || !errors.As(err, &ruleArg) {
			t.Errorf("%s: got %v, want a RuleArgumentError (HTTP 400)", name, err)
		}
	}
}

// The rule's value reaches the data plane's work item.
func TestLB2DPForwardedFor(t *testing.T) {
	saved := mh.dp
	queue := make(chan interface{}, 8)
	mh.dp = &DpH{ToDpCh: queue}
	t.Cleanup(func() { mh.dp = saved })
	for _, on := range []bool{false, true} {
		r := fenceRule(t, "10.10.10.254", 8080, cmn.LBModeFullProxy)
		r.act.actType = RtActFullProxy
		r.zone = &Zone{}
		r.forwardedFor = on
		if rc := r.LB2DP(DpCreate); rc != 0 {
			t.Fatalf("forwarded_for %v: LB2DP returned %d", on, rc)
		}
		w, ok := (<-queue).(*LBDpWorkQ)
		if !ok {
			t.Fatalf("forwarded_for %v: no load-balancer work queued", on)
		}
		if w.ForwardedFor != on {
			t.Fatalf("forwarded_for %v: work carries %v", on, w.ForwardedFor)
		}
	}
}

func TestForwardedForFeatureToken(t *testing.T) {
	if !slices.Contains(cmn.VersionFeatures(), cmn.FeatureForwardedFor) {
		t.Fatalf("VersionFeatures() = %v, want %q in it", cmn.VersionFeatures(), cmn.FeatureForwardedFor)
	}
}
