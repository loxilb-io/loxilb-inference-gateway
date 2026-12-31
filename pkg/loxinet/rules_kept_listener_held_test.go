/*
 * Copyright (c) 2026 NetLOX Inc
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */
package loxinet

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	cmn "github.com/loxilb-io/loxilb/common"
)

// Client connections that hold a pool that is gone. A listener whose last
// rule is deleted is kept for about 2 s, and the client connections on it
// outlive it; a replace that re-creates a rule removes its pool as well.
// These tests pin what such a connection gets:
//   - its next request is routed like a first request: the kept listener's
//     503 when no rule is left, the new rule's endpoint after a take-over,
//     the new pool after a replace that re-creates the rule;
//   - an idle connection is ended within heldIdleBound only when its
//     listener has no rule left; with a rule on the listener it stays, and
//     its next request is routed afresh;
//   - an answer in flight, a request body still uploading, and a switched
//     connection behave as before, under the rule's own limits.

// heldIdleBound is the longest an idle client connection lives after the
// last rule of its listener is deleted: the once-a-second sweep, with slack.
const heldIdleBound = 5 * time.Second

type heldConn struct {
	c net.Conn
	r *bufio.Reader
}

func heldDial(t *testing.T, port uint16) *heldConn {
	t.Helper()
	c, err := net.DialTimeout("tcp", net.JoinHostPort(eppTestVIP, fmt.Sprint(port)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &heldConn{c: c, r: bufio.NewReader(c)}
}

// post sends one keep-alive request for `model` on the held connection and
// reads the whole answer.
func (h *heldConn) post(model string) (code int, body string, closing bool, err error) {
	b := fmt.Sprintf(`{"model":%q,"prompt":"hello"}`, model)
	h.c.SetDeadline(time.Now().Add(5 * time.Second))
	req := fmt.Sprintf("POST /v1/completions HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		eppTestVIP, len(b), b)
	if _, err = h.c.Write([]byte(req)); err != nil {
		return 0, "", false, err
	}
	resp, err := http.ReadResponse(h.r, nil)
	if err != nil {
		return 0, "", false, err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(rb), resp.Close, nil
}

// endedWithin reports whether the gateway ends the held connection within d
// (nothing else is expected on it meanwhile).
func (h *heldConn) endedWithin(d time.Duration) bool {
	h.c.SetReadDeadline(time.Now().Add(d))
	_, err := h.r.ReadByte()
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false
	}
	return err != nil
}

func heldRule(port uint16, model string) cmn.LbServiceArg {
	return cmn.LbServiceArg{ServIP: eppTestVIP, ServPort: port, Proto: "tcp",
		Mode: cmn.LBModeFullProxy, Sel: cmn.LbSelRr, ModelName: model}
}

func heldHarness(t *testing.T) {
	if mh.zr == nil || mh.dpEbpf == nil {
		t.Skip("loxinet harness not initialized (run the whole package as root)")
	}
}

func heldAdd(t *testing.T, serv cmn.LbServiceArg, eps ...cmn.LbEndPointArg) {
	t.Helper()
	if _, err := eppTestAddRule(serv, eps); err != nil {
		t.Fatalf("add rule :%d: %v", serv.ServPort, err)
	}
	t.Cleanup(func() { eppTestDeleteRule(serv) })
	time.Sleep(300 * time.Millisecond)
}

func heldDelete(t *testing.T, serv cmn.LbServiceArg) {
	t.Helper()
	if _, err := eppTestDeleteRule(serv); err != nil {
		t.Fatalf("delete rule :%d: %v", serv.ServPort, err)
	}
	time.Sleep(300 * time.Millisecond)
}

func heldFirst(t *testing.T, h *heldConn, model, want string) {
	t.Helper()
	code, body, _, err := h.post(model)
	if err != nil || code != 200 || !strings.Contains(body, `"served":"`+want+`"`) {
		t.Fatalf("held connection, before the change: code=%d body=%q err=%v, want 200 from %s", code, body, err, want)
	}
}

// TestHeldClientAfterDeleteGetsNoRoute: after the last rule is deleted, the
// next request on a held connection gets the kept listener's 503 and the
// connection is closed; it does not reach the deleted rule's endpoint.
func TestHeldClientAfterDeleteGetsNoRoute(t *testing.T) {
	heldHarness(t)
	_, epA, _ := eppTestBackendSeen(t, "a")
	serv := heldRule(28401, "")
	heldAdd(t, serv, epA)
	h := heldDial(t, 28401)
	heldFirst(t, h, "m", "a")
	heldDelete(t, serv)
	code, body, closing, err := h.post("m")
	if err != nil || code != 503 || !strings.Contains(body, "no_route") {
		t.Fatalf("held connection after the delete: code=%d body=%q err=%v, want 503 no_route", code, body, err)
	}
	if !closing && !h.endedWithin(heldIdleBound) {
		t.Errorf("held connection after the 503: still open, want it closed")
	}
}

// TestHeldClientAfterTakeOverReachesNewEndpoint: the rule is deleted and a
// rule with another endpoint takes the kept listener over; the held
// connection's next request reaches the new rule's endpoint.
func TestHeldClientAfterTakeOverReachesNewEndpoint(t *testing.T) {
	heldHarness(t)
	_, epA, _ := eppTestBackendSeen(t, "a")
	_, epB, _ := eppTestBackendSeen(t, "b")
	serv := heldRule(28402, "")
	heldAdd(t, serv, epA)
	h := heldDial(t, 28402)
	heldFirst(t, h, "m", "a")
	heldDelete(t, serv)
	heldAdd(t, serv, epB)
	code, body, _, err := h.post("m")
	if err != nil || code != 200 || !strings.Contains(body, `"served":"b"`) {
		t.Fatalf("held connection after the take-over: code=%d body=%q err=%v, want 200 from b (the new rule)", code, body, err)
	}
}

// TestHeldClientAcrossRecreateReachesNewPool: a replace that re-creates the
// rule (its idle timeout and its endpoint change) moves the held
// connection's next request to the new pool.
func TestHeldClientAcrossRecreateReachesNewPool(t *testing.T) {
	heldHarness(t)
	_, epA, _ := eppTestBackendSeen(t, "a")
	_, epB, _ := eppTestBackendSeen(t, "b")
	serv := heldRule(28403, "")
	serv.InactiveTimeout = 60
	heldAdd(t, serv, epA)
	h := heldDial(t, 28403)
	heldFirst(t, h, "m", "a")
	serv.InactiveTimeout = 61
	heldAdd(t, serv, epB)
	code, body, _, err := h.post("m")
	if err != nil || code != 200 || !strings.Contains(body, `"served":"b"`) {
		t.Fatalf("held connection after the re-create: code=%d body=%q err=%v, want 200 from b (the new pool)", code, body, err)
	}
}

// TestHeldIdleClientEndedAfterDelete: with inactiveTimeOut 0 nothing ends an
// idle connection by time; once the last rule of its listener is deleted it
// is ended within heldIdleBound.
func TestHeldIdleClientEndedAfterDelete(t *testing.T) {
	heldHarness(t)
	_, epA, _ := eppTestBackendSeen(t, "a")
	serv := heldRule(28404, "")
	heldAdd(t, serv, epA)
	h := heldDial(t, 28404)
	heldFirst(t, h, "m", "a")
	heldDelete(t, serv)
	if !h.endedWithin(heldIdleBound) {
		t.Fatalf("idle held connection, inactiveTimeOut 0: still open %v after the delete, want it ended", heldIdleBound)
	}
}

// heldStream sends one streamed request on the held connection and reads
// the answer in the background; done reports how it ended.
func (h *heldConn) stream(model string) (done <-chan string, err error) {
	b := fmt.Sprintf(`{"model":%q,"prompt":"hello","stream":true}`, model)
	h.c.SetDeadline(time.Now().Add(60 * time.Second))
	req := fmt.Sprintf("POST /v1/completions HTTP/1.1\r\nHost: %s\r\nAccept-Encoding: identity\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		eppTestVIP, len(b), b)
	if _, err := h.c.Write([]byte(req)); err != nil {
		return nil, err
	}
	resp, err := http.ReadResponse(h.r, nil)
	if err != nil {
		return nil, err
	}
	ch := make(chan string, 1)
	go func() {
		rb, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		switch {
		case err == nil && strings.Contains(string(rb), "[DONE]"):
			ch <- "complete"
		default:
			ch <- fmt.Sprintf("cut after %d bytes (%v)", len(rb), err)
		}
	}()
	return ch, nil
}

// TestHeldAnswerInFlightFinishesAcrossDelete (control): an answer in flight
// when its rule is deleted is delivered whole when it ends within the bound.
func TestHeldAnswerInFlightFinishesAcrossDelete(t *testing.T) {
	heldHarness(t)
	serv := heldRule(28406, "")
	heldAdd(t, serv, eppTestSSEBackend(t, "s", 6, time.Second))
	h := heldDial(t, 28406)
	done, err := h.stream("m")
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	time.Sleep(2 * time.Second)
	heldDelete(t, serv)
	select {
	case how := <-done:
		if how != "complete" {
			t.Fatalf("answer in flight across the delete: %s, want it complete", how)
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("answer in flight across the delete: not ended 15 s later")
	}
}

// TestHeldClientKeptWhenAnotherRuleIsDeleted (control): deleting another
// rule on the same listener leaves a held connection of a live rule alone.
func TestHeldClientKeptWhenAnotherRuleIsDeleted(t *testing.T) {
	heldHarness(t)
	_, epA, _ := eppTestBackendSeen(t, "a")
	_, epB, _ := eppTestBackendSeen(t, "b")
	a, b := heldRule(28408, "ma"), heldRule(28408, "mb")
	heldAdd(t, a, epA)
	heldAdd(t, b, epB)
	h := heldDial(t, 28408)
	heldFirst(t, h, "ma", "a")
	heldDelete(t, b)
	code, body, _, err := h.post("ma")
	if err != nil || code != 200 || !strings.Contains(body, `"served":"a"`) {
		t.Fatalf("held connection of a live rule after another rule's delete: code=%d body=%q err=%v, want 200 from a", code, body, err)
	}
}

// heldCounts is what a counting backend saw: requests and connections.
type heldCounts struct {
	mu          sync.Mutex
	hits, conns int
}

func (c *heldCounts) get() (hits, conns int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits, c.conns
}

// heldCountingBackend answers {"served":"<name>"} after delay, and counts
// the requests and the connections it gets.
func heldCountingBackend(t *testing.T, name string, delay time.Duration) (cmn.LbEndPointArg, *heldCounts) {
	t.Helper()
	cnt := &heldCounts{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		cnt.mu.Lock()
		cnt.hits++
		cnt.mu.Unlock()
		time.Sleep(delay)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"served":"%s","bytes":%d}`, name, len(body))
	}))
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			cnt.mu.Lock()
			cnt.conns++
			cnt.mu.Unlock()
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	var p int
	fmt.Sscanf(port, "%d", &p)
	return cmn.LbEndPointArg{EpIP: host, EpPort: uint16(p), Weight: 1}, cnt
}

// TestHeldUploadAcrossDeleteCompletes (control): on a held connection, a
// request whose body is still uploading when its rule is deleted is
// delivered and answered. (A connection's first request is routed once its
// body is complete, so one still uploading at the delete gets the kept
// listener's 503: that is not this case.)
func TestHeldUploadAcrossDeleteCompletes(t *testing.T) {
	heldHarness(t)
	_, epA, _ := eppTestBackendSeen(t, "a")
	serv := heldRule(28409, "")
	heldAdd(t, serv, epA)
	h := heldDial(t, 28409)
	heldFirst(t, h, "m", "a")
	body := fmt.Sprintf(`{"model":"m","prompt":"%s"}`, strings.Repeat("x", 4000))
	half := len(body) / 2
	h.c.SetDeadline(time.Now().Add(10 * time.Second))
	h.c.Write([]byte(fmt.Sprintf("POST /v1/completions HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		eppTestVIP, len(body), body[:half])))
	time.Sleep(500 * time.Millisecond)
	heldDelete(t, serv)
	h.c.Write([]byte(body[half:]))
	resp, err := http.ReadResponse(h.r, nil)
	if err != nil {
		t.Fatalf("upload across the delete: %v, want it answered", err)
	}
	rb, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(rb), fmt.Sprintf(`"bytes":%d`, len(body))) {
		t.Fatalf("upload across the delete: code=%d body=%q, want 200 with the whole body delivered", resp.StatusCode, rb)
	}
}

// TestHeldStreamAcrossRecreateCompletes (control): an answer in flight when
// its rule is re-created by a replace is delivered whole.
func TestHeldStreamAcrossRecreateCompletes(t *testing.T) {
	heldHarness(t)
	ep := eppTestSSEBackend(t, "s", 6, time.Second)
	serv := heldRule(28410, "")
	serv.InactiveTimeout = 60
	heldAdd(t, serv, ep)
	h := heldDial(t, 28410)
	done, err := h.stream("m")
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	time.Sleep(2 * time.Second)
	serv.InactiveTimeout = 61
	heldAdd(t, serv, ep)
	select {
	case how := <-done:
		if how != "complete" {
			t.Fatalf("answer in flight across the re-create: %s, want it complete", how)
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("answer in flight across the re-create: not ended 15 s later")
	}
}

// TestHeldIdleAcrossRecreateStaysAndMoves: an idle connection across a
// replace that re-creates the rule stays open, and its next request reaches
// the new pool.
func TestHeldIdleAcrossRecreateStaysAndMoves(t *testing.T) {
	heldHarness(t)
	_, epA, _ := eppTestBackendSeen(t, "a")
	_, epB, _ := eppTestBackendSeen(t, "b")
	serv := heldRule(28411, "")
	serv.InactiveTimeout = 60
	heldAdd(t, serv, epA)
	h := heldDial(t, 28411)
	heldFirst(t, h, "m", "a")
	serv.InactiveTimeout = 61
	heldAdd(t, serv, epB)
	if h.endedWithin(heldIdleBound + time.Second) {
		t.Fatalf("idle connection across the re-create: ended, want it kept (a rule is on the listener)")
	}
	code, body, _, err := h.post("m")
	if err != nil || code != 200 || !strings.Contains(body, `"served":"b"`) {
		t.Fatalf("idle connection after the re-create: code=%d body=%q err=%v, want 200 from b (the new pool)", code, body, err)
	}
}

// TestHeldPipelinedRequestNeverReachesDeletedEndpoint: a request sent behind
// an answer still owed, after the rule was deleted, is not relayed to the
// deleted rule's endpoint: the owed answer is delivered, then the connection
// is ended, and no second answer arrives.
func TestHeldPipelinedRequestNeverReachesDeletedEndpoint(t *testing.T) {
	heldHarness(t)
	epA, cntA := heldCountingBackend(t, "a", 2*time.Second)
	serv := heldRule(28412, "")
	heldAdd(t, serv, epA)
	h := heldDial(t, 28412)
	req := func() []byte {
		b := `{"model":"m","prompt":"hello"}`
		return []byte(fmt.Sprintf("POST /v1/completions HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
			eppTestVIP, len(b), b))
	}
	h.c.SetDeadline(time.Now().Add(10 * time.Second))
	h.c.Write(req())
	time.Sleep(500 * time.Millisecond)
	heldDelete(t, serv)
	h.c.Write(req())
	resp, err := http.ReadResponse(h.r, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("the answer owed at the delete: resp=%v err=%v, want 200", resp, err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	h.c.SetReadDeadline(time.Now().Add(heldIdleBound))
	if resp2, err := http.ReadResponse(h.r, nil); err == nil {
		io.Copy(io.Discard, resp2.Body)
		resp2.Body.Close()
		t.Errorf("a second answer arrived for the pipelined request (code=%d), want none", resp2.StatusCode)
	} else {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Errorf("after the owed answer the connection is still open %v later, want it ended", heldIdleBound)
		}
	}
	time.Sleep(3 * time.Second)
	if hits, _ := cntA.get(); hits != 1 {
		t.Errorf("the deleted rule's endpoint got %d requests, want 1 (the pipelined request must not reach it)", hits)
	}
}

// TestHeldClientAcrossInPlaceReplaceKeepsBackendConnection (control): a
// replace that changes only what the data plane takes in place (here the
// admission queue's wait) removes no pool, so a held connection keeps its
// backend connection.
func TestHeldClientAcrossInPlaceReplaceKeepsBackendConnection(t *testing.T) {
	heldHarness(t)
	epA, cntA := heldCountingBackend(t, "a", 0)
	serv := heldRule(28413, "")
	serv.FcMode, serv.FcMaxQueueDepth, serv.FcMaxQueueWaitMs = "observe", 4, 1000
	heldAdd(t, serv, epA)
	h := heldDial(t, 28413)
	heldFirst(t, h, "m", "a")
	serv.FcMaxQueueWaitMs = 2000
	heldAdd(t, serv, epA)
	code, body, _, err := h.post("m")
	if err != nil || code != 200 || !strings.Contains(body, `"served":"a"`) {
		t.Fatalf("held connection after an in-place replace: code=%d body=%q err=%v, want 200 from a", code, body, err)
	}
	if hits, conns := cntA.get(); hits != 2 || conns != 1 {
		t.Fatalf("held connection after an in-place replace: %d requests on %d backend connections, want 2 on 1", hits, conns)
	}
}

// heldPathBackend answers every request with {"served":"<name>"} and counts
// the requests it gets by path, as each one arrives (before its body).
func heldPathBackend(t *testing.T, name string) (cmn.LbEndPointArg, func(path string) int) {
	t.Helper()
	var mu sync.Mutex
	seen := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Path]++
		mu.Unlock()
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"served":"%s"}`, name)
	}))
	t.Cleanup(srv.Close)
	host, port, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	var p int
	fmt.Sscanf(port, "%d", &p)
	return cmn.LbEndPointArg{EpIP: host, EpPort: uint16(p), Weight: 1}, func(path string) int {
		mu.Lock()
		defer mu.Unlock()
		return seen[path]
	}
}

// TestHeldStraddlingReadNeverReachesDeletedEndpoint: after the delete, one
// write carries the rest of a request's body and a second request. The read
// begins inside the first request, so it is not a request boundary, but it
// begins the second one: nothing of it reaches the deleted rule's endpoint,
// and the connection is ended (the first request's answer cannot come).
func TestHeldStraddlingReadNeverReachesDeletedEndpoint(t *testing.T) {
	heldHarness(t)
	epA, seen := heldPathBackend(t, "a")
	serv := heldRule(28414, "")
	heldAdd(t, serv, epA)
	h := heldDial(t, 28414)
	heldFirst(t, h, "m", "a")
	body := fmt.Sprintf(`{"model":"m","prompt":"%s"}`, strings.Repeat("x", 4000))
	half := len(body) / 2
	second := `{"model":"m","prompt":"second"}`
	h.c.SetDeadline(time.Now().Add(10 * time.Second))
	h.c.Write([]byte(fmt.Sprintf("POST /v1/upload HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		eppTestVIP, len(body), body[:half])))
	time.Sleep(500 * time.Millisecond)
	heldDelete(t, serv)
	h.c.Write([]byte(body[half:] + fmt.Sprintf("POST /v1/second HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		eppTestVIP, len(second), second)))
	ended := h.endedWithin(heldIdleBound)
	time.Sleep(time.Second)
	if n := seen("/v1/second"); n != 0 {
		t.Errorf("the request begun in the read after the delete reached the deleted rule's endpoint (%d), want never", n)
	}
	if !ended {
		t.Errorf("the connection is still open %v after the read that began a request, want it ended", heldIdleBound)
	}
}

// TestHeldRawTCPSessionKeptAcrossDelete (control): a connection on a
// full-proxy rule that carries no HTTP (its bytes are relayed as they come,
// the request framer follows none of them) is not ended when the listener
// loses its last rule: data still flows over it 6 s after the delete, as
// before.
func TestHeldRawTCPSessionKeptAcrossDelete(t *testing.T) {
	heldHarness(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	ap := l.Addr().(*net.TCPAddr)
	serv := heldRule(28415, "")
	heldAdd(t, serv, cmn.LbEndPointArg{EpIP: ap.IP.String(), EpPort: uint16(ap.Port), Weight: 1})
	h := heldDial(t, 28415)
	echo := func(i int) error {
		msg := []byte(fmt.Sprintf("\x01\x02raw-%02d\n", i))
		h.c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := h.c.Write(msg); err != nil {
			return err
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(h.r, got); err != nil {
			return err
		}
		if string(got) != string(msg) {
			return fmt.Errorf("echo %q, want %q", got, msg)
		}
		return nil
	}
	if err := echo(0); err != nil {
		t.Fatalf("raw TCP session before the delete: %v (the session must be relayed for this control to say anything)", err)
	}
	heldDelete(t, serv)
	start := time.Now()
	for i := 1; time.Since(start) < 6*time.Second; i++ {
		if err := echo(i); err != nil {
			t.Fatalf("raw TCP session %v after the delete of the last rule: %v, want it still relayed", time.Since(start).Round(100*time.Millisecond), err)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// TestHeldSplitHeaderBlockOnGatedRuleNeverReachesDeletedEndpoint: on a rule
// whose every request is framed and gated again (an AI-gateway rule; here
// one with sse_mode, which checks no key), a request's header block that
// began before the delete is still being gathered when the rule goes. The
// read that finishes it does not begin between requests, so it is not
// checked where a held connection's reads are checked; the request is
// dispatched from the gathered bytes, and the dispatch gives up a leg whose
// pool is gone. The request gets the kept listener's answer or the
// connection ends; it never reaches the deleted rule's endpoint. (On a rule
// that does not frame every request, the first half is relayed when it
// arrives: that request was under way at the delete and is delivered, as in
// TestHeldUploadAcrossDeleteCompletes.)
func TestHeldSplitHeaderBlockOnGatedRuleNeverReachesDeletedEndpoint(t *testing.T) {
	heldHarness(t)
	epA, seen := heldPathBackend(t, "a")
	serv := heldRule(28416, "")
	serv.SSEMode = true
	heldAdd(t, serv, epA)
	h := heldDial(t, 28416)
	heldFirst(t, h, "m", "a")
	b := `{"model":"m","prompt":"split"}`
	h.c.SetDeadline(time.Now().Add(10 * time.Second))
	h.c.Write([]byte(fmt.Sprintf("POST /v1/split HTTP/1.1\r\nHost: %s\r\n", eppTestVIP)))
	time.Sleep(500 * time.Millisecond)
	heldDelete(t, serv)
	h.c.Write([]byte(fmt.Sprintf("Content-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(b), b)))
	h.c.SetReadDeadline(time.Now().Add(heldIdleBound))
	resp, err := http.ReadResponse(h.r, nil)
	if err == nil {
		rb, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Errorf("the request finished after the delete was answered 200 (%q), want the kept listener's answer", rb)
		}
	} else {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			t.Errorf("no answer and the connection still open %v after the request was finished, want an answer or the end", heldIdleBound)
		}
	}
	time.Sleep(time.Second)
	if n := seen("/v1/split"); n != 0 {
		t.Errorf("the request whose header block straddled the delete reached the deleted rule's endpoint (%d), want never", n)
	}
}

// heldChunkedUpload sends a chunked upload of n chunks of 1000 bytes on the
// held connection: the header block and the first half of the chunks, then
// del(), then the rest and the last chunk. It reads the answer.
func heldChunkedUpload(t *testing.T, h *heldConn, path string, n int, del func()) (*http.Response, string, int, error) {
	t.Helper()
	chunk := fmt.Sprintf("3e8\r\n%s\r\n", strings.Repeat("y", 1000))
	h.c.SetDeadline(time.Now().Add(10 * time.Second))
	h.c.Write([]byte(fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n%s",
		path, eppTestVIP, strings.Repeat(chunk, n/2))))
	time.Sleep(500 * time.Millisecond)
	del()
	h.c.Write([]byte(strings.Repeat(chunk, n-n/2) + "0\r\n\r\n"))
	resp, err := http.ReadResponse(h.r, nil)
	if err != nil {
		return nil, "", n * 1000, err
	}
	rb, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(rb), n * 1000, nil
}

// TestHeldChunkedUploadAcrossDeleteCompletes (control): on a held
// connection, a chunked upload still under way when its rule is deleted is
// relayed to its last chunk and answered, as a Content-Length upload is
// (TestHeldUploadAcrossDeleteCompletes). The next request is routed afresh
// and does not reach the deleted rule's endpoint.
func TestHeldChunkedUploadAcrossDeleteCompletes(t *testing.T) {
	heldHarness(t)
	epA, cnt := heldCountingBackend(t, "a", 0)
	serv := heldRule(28417, "")
	heldAdd(t, serv, epA)
	h := heldDial(t, 28417)
	heldFirst(t, h, "m", "a")
	resp, rb, total, err := heldChunkedUpload(t, h, "/v1/upload", 8, func() { heldDelete(t, serv) })
	if err != nil {
		t.Fatalf("chunked upload across the delete: %v, want it answered", err)
	}
	if resp.StatusCode != 200 || !strings.Contains(rb, fmt.Sprintf(`"bytes":%d`, total)) {
		t.Fatalf("chunked upload across the delete: code=%d body=%q, want 200 with the whole body delivered", resp.StatusCode, rb)
	}
	hits, _ := cnt.get()
	code, body, _, err := h.post("m")
	if err == nil && code == 200 {
		t.Errorf("the request after the upload was answered 200 (%q), want the kept listener's answer", body)
	}
	if h2, _ := cnt.get(); h2 != hits {
		t.Errorf("the request after the upload reached the deleted rule's endpoint (%d), want never", h2-hits)
	}
}

// TestHeldFirstChunkedUploadAcrossDeleteCompletes (control): a connection's
// first request with a chunked body that needs no inspection is routed at
// its header block and streamed. When its rule is deleted during the upload,
// the upload is relayed to its last chunk and answered.
func TestHeldFirstChunkedUploadAcrossDeleteCompletes(t *testing.T) {
	heldHarness(t)
	epA, _ := heldCountingBackend(t, "a", 0)
	serv := heldRule(28418, "")
	heldAdd(t, serv, epA)
	h := heldDial(t, 28418)
	resp, rb, total, err := heldChunkedUpload(t, h, "/v1/upload", 8, func() { heldDelete(t, serv) })
	if err != nil {
		t.Fatalf("first-request chunked upload across the delete: %v, want it answered", err)
	}
	if resp.StatusCode != 200 || !strings.Contains(rb, fmt.Sprintf(`"bytes":%d`, total)) {
		t.Fatalf("first-request chunked upload across the delete: code=%d body=%q, want 200 with the whole body delivered", resp.StatusCode, rb)
	}
}

// heldChunkedStraddle runs a chunked upload on a held connection across the
// delete of its rule, and ends it with one write that carries the last data
// chunk, the zero chunk and a second request. It reports how often the
// deleted rule's endpoint saw the upload and the second request, and whether
// the connection was ended.
func heldChunkedStraddle(t *testing.T, port uint16, sse bool) (upload, second int, ended bool) {
	t.Helper()
	epA, seen := heldPathBackend(t, "a")
	serv := heldRule(port, "")
	serv.SSEMode = sse
	heldAdd(t, serv, epA)
	h := heldDial(t, port)
	heldFirst(t, h, "m", "a")
	chunk := fmt.Sprintf("3e8\r\n%s\r\n", strings.Repeat("y", 1000))
	b := `{"model":"m","prompt":"second"}`
	h.c.SetDeadline(time.Now().Add(15 * time.Second))
	h.c.Write([]byte(fmt.Sprintf("POST /v1/upload HTTP/1.1\r\nHost: %s\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n%s",
		eppTestVIP, strings.Repeat(chunk, 4))))
	time.Sleep(500 * time.Millisecond)
	heldDelete(t, serv)
	h.c.Write([]byte(strings.Repeat(chunk, 3)))
	time.Sleep(200 * time.Millisecond)
	h.c.Write([]byte(chunk + "0\r\n\r\n" + fmt.Sprintf("POST /v1/second HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		eppTestVIP, len(b), b)))
	ended = h.endedWithin(heldIdleBound)
	time.Sleep(time.Second)
	return seen("/v1/upload"), seen("/v1/second"), ended
}

// TestHeldChunkedStraddleNeverReachesDeletedEndpoint: a chunked upload is
// under way on a held connection when the last rule is deleted. One write
// carries the upload's last chunk and a second request. The deleted rule's
// endpoint sees the upload once and never the second request, and the
// connection is ended, as for a Content-Length body
// (TestHeldStraddlingReadNeverReachesDeletedEndpoint).
func TestHeldChunkedStraddleNeverReachesDeletedEndpoint(t *testing.T) {
	heldHarness(t)
	upload, second, ended := heldChunkedStraddle(t, 28419, false)
	if upload != 1 || second != 0 {
		t.Errorf("the deleted rule's endpoint saw the upload %d times and the second request %d times, want 1 and 0", upload, second)
	}
	if !ended {
		t.Errorf("the connection is still open %v after the read that began a request, want it ended", heldIdleBound)
	}
}

// TestHeldChunkedStraddleOnGatedRuleNeverReachesDeletedEndpoint: the same on
// a rule whose every request is framed again (sse_mode). There the upload is
// streamed from its header block, and the read that ends it is split: its
// body part is relayed, and the rest, the second request, is not.
func TestHeldChunkedStraddleOnGatedRuleNeverReachesDeletedEndpoint(t *testing.T) {
	heldHarness(t)
	upload, second, ended := heldChunkedStraddle(t, 28420, true)
	if upload != 1 || second != 0 {
		t.Errorf("the deleted rule's endpoint saw the upload %d times and the second request %d times, want 1 and 0", upload, second)
	}
	if !ended {
		t.Errorf("the connection is still open %v after the read that began a request, want it ended", heldIdleBound)
	}
}
