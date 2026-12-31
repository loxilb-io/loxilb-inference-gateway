/*
 * Copyright (c) 2026 NetLOX Inc
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */
package loxinet

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"time"

	cmn "github.com/loxilb-io/loxilb/common"
)

// A full-proxy listener is closed about 2 s after its last rule is deleted.
// Until then it answers 503 no_route and a rule that comes back takes it
// over; after that a new connection is refused, and a rule created on the
// address opens it again. These tests never ask what a client gets at the 2 s
// themselves: they ask at once, and wait for the refusal with a margin.

// lcCloseBound is the longest a listener stays open after its last rule is
// deleted: 2 s, the once-a-second sweep, and slack.
const lcCloseBound = 5 * time.Second

// lcRetryBound is the longest a stored rule waits for its listener once
// nothing is in its way: two rounds of the 10 s rule sync, and slack.
const lcRetryBound = 25 * time.Second

const lcBody = `{"model":"m","prompt":"hello"}`

// lcDialRefused makes one connection attempt and reports whether the address
// refused it.
func lcDialRefused(port uint16) bool {
	c, err := net.DialTimeout("tcp", net.JoinHostPort(eppTestVIP, fmt.Sprint(port)), 2*time.Second)
	if err == nil {
		c.Close()
	}
	return errors.Is(err, syscall.ECONNREFUSED)
}

// lcWaitRefused waits until the address refuses connections.
func lcWaitRefused(t *testing.T, port uint16) {
	t.Helper()
	for until := time.Now().Add(lcCloseBound); !lcDialRefused(port); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatalf("never refused: :%d still takes connections %v after its last rule was deleted", port, lcCloseBound)
		}
	}
}

// lcServes: a new connection's request is answered by backend want.
func lcServes(t *testing.T, when string, port uint16, want string) {
	t.Helper()
	code, body, err := eppTestRequest(port, lcBody, 5*time.Second)
	if err != nil || code != 200 || !strings.Contains(body, `"served":"`+want+`"`) {
		t.Fatalf("%s: code=%d body=%q err=%v, want 200 from %s", when, code, body, err, want)
	}
}

// lcStored reports whether a rule on port is stored.
func lcStored(t *testing.T, port uint16) bool {
	t.Helper()
	mh.mtx.Lock()
	rules, err := mh.zr.Rules.GetLBRule()
	mh.mtx.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if r.Serv.ServIP == eppTestVIP && r.Serv.ServPort == port {
			return true
		}
	}
	return false
}

// lcTakePort is another program that listens on the port.
func lcTakePort(t *testing.T, port uint16) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", net.JoinHostPort(eppTestVIP, fmt.Sprint(port)))
	if err != nil {
		t.Fatalf("the closed listener's port :%d cannot be taken: %v", port, err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// TestListenerClosedAfterLastRule: right after its last rule is deleted the
// listener answers 503 no_route; then a new connection is refused.
func TestListenerClosedAfterLastRule(t *testing.T) {
	heldHarness(t)
	_, epA, _ := eppTestBackendSeen(t, "a")
	serv := heldRule(28440, "")
	heldAdd(t, serv, epA)
	lcServes(t, "with the rule", 28440, "a")
	heldDelete(t, serv)
	code, body, err := eppTestRequest(28440, lcBody, 5*time.Second)
	if err != nil || code != 503 || !strings.Contains(body, `"error":"no_route"`) {
		t.Fatalf("right after the delete: code=%d body=%q err=%v, want 503 no_route", code, body, err)
	}
	lcWaitRefused(t, 28440)
}

// TestListenerReopensForNewRule: a rule created after the close opens the
// listener again and is served, and goes on being served past the time the
// listener was closed after. Deleting that rule closes it once more.
func TestListenerReopensForNewRule(t *testing.T) {
	heldHarness(t)
	_, epA, _ := eppTestBackendSeen(t, "a")
	_, epB, _ := eppTestBackendSeen(t, "b")
	serv := heldRule(28441, "")
	heldAdd(t, serv, epA)
	heldDelete(t, serv)
	lcWaitRefused(t, 28441)
	heldAdd(t, serv, epB)
	lcServes(t, "the rule created after the close", 28441, "b")
	time.Sleep(4 * time.Second)
	lcServes(t, "the same rule 4 s later", 28441, "b")
	heldDelete(t, serv)
	lcWaitRefused(t, 28441)
}

// TestListenerReopensWhileAnswerInFlight: an answer in flight at the delete
// outlives the close of its listener and a new rule on the address, and is
// delivered whole.
func TestListenerReopensWhileAnswerInFlight(t *testing.T) {
	heldHarness(t)
	_, epB, _ := eppTestBackendSeen(t, "b")
	serv := heldRule(28442, "")
	heldAdd(t, serv, eppTestSSEBackend(t, "s", 12, time.Second))
	h := heldDial(t, 28442)
	done, err := h.stream("m")
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	heldDelete(t, serv)
	lcWaitRefused(t, 28442)
	heldAdd(t, serv, epB)
	lcServes(t, "the new rule, the old answer still running", 28442, "b")
	select {
	case how := <-done:
		t.Fatalf("the answer in flight ended before the new rule was served: %s", how)
	default:
	}
	select {
	case how := <-done:
		if how != "complete" {
			t.Fatalf("answer in flight across the close and the new rule: %s, want it complete", how)
		}
	case <-time.After(20 * time.Second):
		t.Fatalf("answer in flight across the close and the new rule: not ended 20 s later")
	}
}

// TestListenerRecreatedAroundTheClose (control): a rule created at the moment
// its listener is closed is served, and stays served. From 1.9 s after the
// delete the address is tried every 2 ms, and the rule is created on the first
// refusal, so its socket is opened while the old one is being torn down; a
// listener that is not closed is taken over 3.5 s after the delete.
func TestListenerRecreatedAroundTheClose(t *testing.T) {
	heldHarness(t)
	_, epA, _ := eppTestBackendSeen(t, "a")
	_, epB, _ := eppTestBackendSeen(t, "b")
	serv := heldRule(28443, "")
	heldAdd(t, serv, epA)
	lcServes(t, "with the first rule", 28443, "a")
	for i := 0; i < 6; i++ {
		name, ep := "a", epA
		if i%2 == 0 {
			name, ep = "b", epB
		}
		if _, err := eppTestDeleteRule(serv); err != nil {
			t.Fatalf("round %d, delete: %v", i, err)
		}
		deleted := time.Now()
		time.Sleep(1900 * time.Millisecond)
		refused := false
		for !refused && time.Since(deleted) < 3500*time.Millisecond {
			if refused = lcDialRefused(28443); !refused {
				time.Sleep(2 * time.Millisecond)
			}
		}
		if _, err := eppTestAddRule(serv, []cmn.LbEndPointArg{ep}); err != nil {
			t.Fatalf("round %d, create %v after the delete (refused: %v): %v", i, time.Since(deleted), refused, err)
		}
		lcServes(t, fmt.Sprintf("round %d, right after the create (refused: %v)", i, refused), 28443, name)
		time.Sleep(300 * time.Millisecond)
		lcServes(t, fmt.Sprintf("round %d, 300 ms after the create (refused: %v)", i, refused), 28443, name)
	}
}

// TestListenerReopenPortTaken: when another program took the port after the
// close, the create is refused as for any new rule and nothing is stored;
// once the port is free the same create succeeds.
func TestListenerReopenPortTaken(t *testing.T) {
	heldHarness(t)
	_, epA, _ := eppTestBackendSeen(t, "a")
	serv := heldRule(28444, "")
	heldAdd(t, serv, epA)
	heldDelete(t, serv)
	lcWaitRefused(t, 28444)
	other := lcTakePort(t, 28444)
	_, err := eppTestAddRule(serv, []cmn.LbEndPointArg{epA})
	var precond *cmn.ServerPreconditionError
	if !errors.As(err, &precond) || precond.Reason != cmn.ReasonLbDataplaneInstallFailed {
		t.Fatalf("create while another program has the port: %T %v, want the refusal %s", err, err, cmn.ReasonLbDataplaneInstallFailed)
	}
	if lcStored(t, 28444) {
		t.Errorf("the refused rule is stored, want nothing stored")
	}
	other.Close()
	heldAdd(t, serv, epA)
	lcServes(t, "the same create with the port free", 28444, "a")
}

// lcGet makes one GET through the listener on a new connection.
func lcGet(port uint16, https bool) (int, error) {
	raw, err := net.DialTimeout("tcp", net.JoinHostPort(eppTestVIP, fmt.Sprint(port)), 2*time.Second)
	if err != nil {
		return 0, err
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(5 * time.Second))
	c := raw
	if https {
		c = tls.Client(raw, &tls.Config{ServerName: upTestHost, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	}
	if _, err := fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", upTestHost); err != nil {
		return 0, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// lcWaitGet waits up to bound until the listener answers a GET with 200.
func lcWaitGet(t *testing.T, when string, port uint16, https bool, bound time.Duration) {
	t.Helper()
	for until := time.Now().Add(bound); ; time.Sleep(200 * time.Millisecond) {
		code, err := lcGet(port, https)
		if err == nil && code == 200 {
			return
		}
		if time.Now().After(until) {
			t.Fatalf("%s: code=%d err=%v after %v, want 200", when, code, err, bound)
		}
	}
}

// TestListenerReopenPortTakenOnRestore: a rule a snapshot restore brings back
// while another program has the port is kept without an error, its reason is in
// the datapath's log with the address and the port, and a rule that terminates
// TLS reads pending. Once the port is free the rule is served without another
// call, and reads applied.
func TestListenerReopenPortTakenOnRestore(t *testing.T) {
	heldHarness(t)
	for _, c := range []struct {
		name  string
		port  uint16
		https bool
	}{{"HTTP", 28445, false}, {"HTTPS", 28446, true}} {
		t.Run(c.name, func(t *testing.T) {
			tlsStatus := func(when, want string) {
				t.Helper()
				if !c.https {
					return
				}
				eff := noEpRuleRead(t, upServ(c.port, "/", true)).Serv.FrontendTLSEffective
				if eff == nil || eff.Status != want {
					t.Fatalf("%s: frontend TLS effective %+v, want status %s", when, eff, want)
				}
			}
			if c.https {
				upTestCert(t)
			}
			_, ep, _ := eppTestBackendSeen(t, "a")
			serv := upServ(c.port, "/", c.https)
			heldAdd(t, serv, ep)
			lcWaitGet(t, "with the rule", c.port, c.https, 5*time.Second)
			tlsStatus("with the rule", cmn.BackendTLSApplied)
			heldDelete(t, serv)
			lcWaitRefused(t, c.port)
			other := lcTakePort(t, c.port)

			from := max(hsLogOffset(), 0)
			restored := serv
			restored.RestoreReplay = true
			if _, err := eppTestAddRule(restored, []cmn.LbEndPointArg{ep}); err != nil {
				t.Fatalf("restore while another program has the port: %v, want the rule kept without an error", err)
			}
			if !lcStored(t, c.port) {
				t.Fatalf("restore while another program has the port: the rule is not stored")
			}
			hsLogLine(t, from, fmt.Sprintf("%s:%d sock-init failed", eppTestVIP, c.port))
			tlsStatus("while another program has the port", cmn.BackendTLSPending)

			other.Close()
			lcWaitGet(t, "with the port free again", c.port, c.https, lcRetryBound)
			tlsStatus("with the port free again", cmn.BackendTLSApplied)
		})
	}
}
