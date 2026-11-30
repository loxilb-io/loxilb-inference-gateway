/*
 * Copyright (c) 2026 NetLOX Inc
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */
package loxinet

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	cmn "github.com/loxilb-io/loxilb/common"
)

const pmTestHost = "pm.mode.test"

func pmServ(port uint16, mode string) cmn.LbServiceArg {
	return cmn.LbServiceArg{
		ServIP: eppTestVIP, ServPort: port, Proto: "tcp", Mode: cmn.LBModeFullProxy, Sel: cmn.LbSelRr,
		HostUrl: pmTestHost, PathPrefix: "/api", PathMatchMode: mode,
	}
}

// pmServed asks for path on the listener and returns which test backend
// answered ("" when none did) and the status.
func pmServed(t *testing.T, port uint16, path string) (string, int) {
	t.Helper()
	req, _ := http.NewRequest("GET", fmt.Sprintf("http://%s:%d%s", eppTestVIP, port, path), nil)
	req.Host = pmTestHost
	c := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := c.Do(req)
	if err != nil {
		return "", 0
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	for _, name := range []string{"a", "b", "c"} {
		if strings.Contains(string(body), fmt.Sprintf(`"served":"%s"`, name)) {
			return name, resp.StatusCode
		}
	}
	return "", resp.StatusCode
}

// TestLbPathModeConflictRouting: on one listener, a rule with the host, path
// and model of a rule already there and another path_match_mode is refused,
// and the rule already there keeps serving its paths: its data-plane pool is
// not touched. The same mode replaces it as before; deleting it first lets
// the other mode in. A restored configuration that holds such a pair is
// kept whole.
func TestLbPathModeConflictRouting(t *testing.T) {
	if mh.zr == nil || mh.dpEbpf == nil {
		t.Skip("loxinet harness not initialized (run the whole package as root)")
	}
	const port = 28492
	_, epA, _ := eppTestBackendSeen(t, "a")
	_, epB, _ := eppTestBackendSeen(t, "b")
	_, epC, _ := eppTestBackendSeen(t, "c")
	prefix, exact := pmServ(port, "prefix"), pmServ(port, "exact")
	t.Cleanup(func() { eppTestDeleteRule(prefix); eppTestDeleteRule(exact) })

	if _, err := eppTestAddRule(prefix, []cmn.LbEndPointArg{epA}); err != nil {
		t.Fatalf("add the prefix rule: %v", err)
	}
	if got, code := pmServed(t, port, "/api/users"); got != "a" {
		t.Fatalf("before: /api/users went to %q (%d), want the prefix rule's a", got, code)
	}

	// Exact on the same path: refused 400, and the prefix rule still takes
	// its sub-paths and its path with its own endpoint.
	_, err := eppTestAddRule(exact, []cmn.LbEndPointArg{epB})
	var argErr *cmn.RuleArgumentError
	if !errors.As(err, &argErr) || !strings.Contains(err.Error(), `path_match_mode "prefix"`) {
		t.Fatalf("an exact rule on the prefix rule's path: got %v, want the path_match_mode refusal", err)
	}
	for _, p := range []string{"/api/users", "/api"} {
		if got, code := pmServed(t, port, p); got != "a" {
			t.Fatalf("after the refusal: %s went to %q (%d), want the prefix rule's a", p, got, code)
		}
	}
	// A rule without a mode shares the pool as well.
	if _, err := eppTestAddRule(pmServ(port, "disabled"), []cmn.LbEndPointArg{epB}); !errors.As(err, &argErr) {
		t.Fatalf("a rule without a mode on the prefix rule's path: got %v, want the refusal", err)
	}

	// The same mode replaces the rule.
	if _, err := eppTestAddRule(prefix, []cmn.LbEndPointArg{epC}); err != nil {
		t.Fatalf("replace the prefix rule: %v", err)
	}
	if got, code := pmServed(t, port, "/api/users"); got != "c" {
		t.Fatalf("after the replace: /api/users went to %q (%d), want c", got, code)
	}

	// A mode change: delete, then add.
	if _, err := eppTestDeleteRule(prefix); err != nil {
		t.Fatalf("delete the prefix rule: %v", err)
	}
	if _, err := eppTestAddRule(exact, []cmn.LbEndPointArg{epB}); err != nil {
		t.Fatalf("add the exact rule once the prefix rule is gone: %v", err)
	}
	if got, code := pmServed(t, port, "/api"); got != "b" {
		t.Fatalf("the exact rule: /api went to %q (%d), want b", got, code)
	}
	if got, code := pmServed(t, port, "/api/users"); got != "" || code == http.StatusOK {
		t.Fatalf("the exact rule: /api/users went to %q (%d), want no backend", got, code)
	}

	// A restore keeps a saved pair whole.
	restored := prefix
	restored.RestoreReplay = true
	if _, err := eppTestAddRule(restored, []cmn.LbEndPointArg{epA}); err != nil {
		t.Fatalf("a restored prefix rule beside the exact rule was refused: %v", err)
	}
	mh.mtx.Lock()
	havePrefix, haveExact := mh.zr.Rules.GetLBRuleByServArgs(prefix) != nil, mh.zr.Rules.GetLBRuleByServArgs(exact) != nil
	mh.mtx.Unlock()
	if !havePrefix || !haveExact {
		t.Fatalf("after the restore: prefix rule stored %v, exact rule stored %v; want both", havePrefix, haveExact)
	}
}

// pmWaitServed asks for path until the backend named want answers ("" for no
// backend at all), for up to three seconds: a rule change reaches the data
// plane after the call returns. It returns the last answer.
func pmWaitServed(t *testing.T, port uint16, path, want string) (string, int) {
	t.Helper()
	var got string
	var code int
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		got, code = pmServed(t, port, path)
		if got == want && (want != "" || code != http.StatusOK) {
			return got, code
		}
		if time.Now().After(deadline) {
			return got, code
		}
	}
}

// TestLbPathModeRestoredPairDelete: a restored configuration may hold two
// rules that differ only in path_match_mode, and they share one data-plane
// pool. Deleting either of them leaves the pool to the one that stays: its
// path is served by its own endpoints with its own mode, and another rule on
// the listener is not disturbed. Deleting the last of them removes the pool.
func TestLbPathModeRestoredPairDelete(t *testing.T) {
	if mh.zr == nil || mh.dpEbpf == nil {
		t.Skip("loxinet harness not initialized (run the whole package as root)")
	}
	_, epA, _ := eppTestBackendSeen(t, "a")
	_, epB, _ := eppTestBackendSeen(t, "b")
	_, epC, _ := eppTestBackendSeen(t, "c")

	cases := []struct {
		name        string
		port        uint16
		first, last string // modes, in the order the pair is restored
		deleteFirst bool   // which of the two is deleted
		other       bool   // another path's rule shares the listener
	}{
		{"exact then prefix, delete exact", 28500, "exact", "prefix", true, false},
		{"exact then prefix, delete prefix", 28501, "exact", "prefix", false, false},
		{"prefix then exact, delete prefix", 28502, "prefix", "exact", true, false},
		{"prefix then exact, delete exact", 28503, "prefix", "exact", false, false},
		{"exact then prefix, delete exact, another rule on the listener", 28504, "exact", "prefix", true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			first, last := pmServ(tc.port, tc.first), pmServ(tc.port, tc.last)
			other := pmServ(tc.port, "prefix")
			other.PathPrefix = "/other"
			t.Cleanup(func() { eppTestDeleteRule(first); eppTestDeleteRule(last); eppTestDeleteRule(other) })

			if tc.other {
				if _, err := eppTestAddRule(other, []cmn.LbEndPointArg{epC}); err != nil {
					t.Fatalf("add the other path's rule: %v", err)
				}
			}
			// The first rule serves a, the last one b; the pair is restored.
			if _, err := eppTestAddRule(first, []cmn.LbEndPointArg{epA}); err != nil {
				t.Fatalf("add the %s rule: %v", tc.first, err)
			}
			restored := last
			restored.RestoreReplay = true
			if _, err := eppTestAddRule(restored, []cmn.LbEndPointArg{epB}); err != nil {
				t.Fatalf("restore the %s rule beside the %s rule: %v", tc.last, tc.first, err)
			}
			if got, code := pmWaitServed(t, tc.port, "/api", "b"); got != "b" {
				t.Fatalf("the pair: /api went to %q (%d), want b of the rule added last", got, code)
			}

			gone, stays, staysMode, want := first, last, tc.last, "b"
			if !tc.deleteFirst {
				gone, stays, staysMode, want = last, first, tc.first, "a"
			}
			if _, err := eppTestDeleteRule(gone); err != nil {
				t.Fatalf("delete one of the pair: %v", err)
			}
			if got, code := pmWaitServed(t, tc.port, "/api", want); got != want {
				t.Fatalf("after the delete: /api went to %q (%d), want %s of the %s rule that stays",
					got, code, want, staysMode)
			}
			wantSub := want
			if staysMode == "exact" {
				wantSub = ""
			}
			if got, code := pmWaitServed(t, tc.port, "/api/users", wantSub); got != wantSub || (wantSub == "" && code == http.StatusOK) {
				t.Fatalf("after the delete: /api/users went to %q (%d), want %q: the %s rule that stays sets the mode",
					got, code, wantSub, staysMode)
			}
			if tc.other {
				if got, code := pmWaitServed(t, tc.port, "/other", "c"); got != "c" {
					t.Fatalf("after the delete: /other went to %q (%d), want c of the other path's rule", got, code)
				}
			}

			// The rule that stays is an ordinary rule again.
			if _, err := eppTestDeleteRule(stays); err != nil {
				t.Fatalf("delete the rule that stayed: %v", err)
			}
			if got, code := pmWaitServed(t, tc.port, "/api", ""); got != "" || code == http.StatusOK {
				t.Fatalf("after both deletes: /api went to %q (%d), want no backend", got, code)
			}
		})
	}
}
