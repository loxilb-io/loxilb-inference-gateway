/*
 * Copyright (c) 2026 NetLOX Inc
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */
package loxinet

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	cmn "github.com/loxilb-io/loxilb/common"
)

// ppv2Sig is the 12-byte signature a PROXY protocol v2 header starts with.
var ppv2Sig = []byte("\r\n\r\n\x00\r\nQUIT\n")

// ppv2Backend is an HTTP/1.1 backend on a raw TCP listener that records,
// per backend connection, whether the connection began with a PROXY protocol
// v2 header (and skips the header before reading the request).
type ppv2Backend struct {
	mu    sync.Mutex
	conns []bool
}

func (b *ppv2Backend) serve(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(c)
	head, err := r.Peek(len(ppv2Sig))
	withHeader := err == nil && bytes.Equal(head, ppv2Sig)
	b.mu.Lock()
	b.conns = append(b.conns, withHeader)
	b.mu.Unlock()
	if withHeader {
		fixed := make([]byte, 16)
		if _, err := io.ReadFull(r, fixed); err != nil {
			return
		}
		if _, err := r.Discard(int(binary.BigEndian.Uint16(fixed[14:16]))); err != nil {
			return
		}
	}
	for {
		req, err := http.ReadRequest(r)
		if err != nil {
			return
		}
		io.Copy(io.Discard, req.Body)
		req.Body.Close()
		body := `{"served":"ppv2"}`
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	}
}

func (b *ppv2Backend) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.conns)
}

// since reports whether every backend connection opened after mark began
// with the header (want true) or none did (want false); ok is false when no
// connection was opened after mark.
func (b *ppv2Backend) since(mark int) (all, none, ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.conns) <= mark {
		return false, false, false
	}
	all, none = true, true
	for _, h := range b.conns[mark:] {
		all = all && h
		none = none && !h
	}
	return all, none, true
}

func ppv2TestBackend(t *testing.T) (*ppv2Backend, cmn.LbEndPointArg) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ppv2TestBackendOn(t, l)
}

// ppv2TestBackendOn serves the recording backend on an existing listener (one
// in another network namespace, say).
func ppv2TestBackendOn(t *testing.T, l net.Listener) (*ppv2Backend, cmn.LbEndPointArg) {
	t.Helper()
	t.Cleanup(func() { l.Close() })
	b := &ppv2Backend{}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go b.serve(c)
		}
	}()
	a := l.Addr().(*net.TCPAddr)
	return b, cmn.LbEndPointArg{EpIP: a.IP.String(), EpPort: uint16(a.Port), Weight: 1}
}

// ppv2Expect sends one request through port and checks the backend
// connection(s) it opened against want (header present or not).
func ppv2Expect(t *testing.T, b *ppv2Backend, port uint16, model string, want bool, step string) {
	t.Helper()
	mark := b.count()
	code, resp, err := eppTestRequest(port, fmt.Sprintf(`{"model":%q,"prompt":"hello"}`, model), 5*time.Second)
	if err != nil || code != 200 {
		t.Errorf("%s: code=%d resp=%q err=%v", step, code, resp, err)
		return
	}
	all, none, ok := b.since(mark)
	switch {
	case !ok:
		t.Errorf("%s: the request opened no backend connection", step)
	case want && !all:
		t.Errorf("%s: proxyprotocolv2 is on, but the backend connection has no PROXY protocol v2 header", step)
	case !want && !none:
		t.Errorf("%s: proxyprotocolv2 is off, but the backend connection starts with a PROXY protocol v2 header", step)
	}
}

// ppv2HeldClient is one client connection kept open across rule changes:
// each request is sent with keep-alive on the same connection.
type ppv2HeldClient struct {
	c net.Conn
	r *bufio.Reader
}

func ppv2Hold(t *testing.T, port uint16) *ppv2HeldClient {
	t.Helper()
	c, err := net.DialTimeout("tcp", net.JoinHostPort(eppTestVIP, fmt.Sprint(port)), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &ppv2HeldClient{c: c, r: bufio.NewReader(c)}
}

func (h *ppv2HeldClient) send(model string) (int, error) {
	body := fmt.Sprintf(`{"model":%q,"prompt":"hello"}`, model)
	h.c.SetDeadline(time.Now().Add(5 * time.Second))
	req := fmt.Sprintf("POST /v1/completions HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		eppTestVIP, len(body), body)
	if _, err := h.c.Write([]byte(req)); err != nil {
		return 0, err
	}
	resp, err := http.ReadResponse(h.r, nil)
	if err != nil {
		return 0, err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode, nil
}

func ppv2Rule(port uint16, on bool) cmn.LbServiceArg {
	return cmn.LbServiceArg{ServIP: eppTestVIP, ServPort: port, Proto: "tcp",
		Mode: cmn.LBModeFullProxy, Sel: cmn.LbSelRr, ProxyProtocolV2: on}
}

// TestKeptListenerTakesProxyProtocolV2: the PROXY protocol v2 setting is the
// rule's: a backend connection carries the setting of the rule whose pool it
// is opened for. Rules sharing a listener may differ, and each one's setting
// is applied. After a rule alone on its listener is replaced, or the rules of
// a listener are deleted and created again, backend connections opened from
// then on carry the new setting. Every request here is sent on a new client
// connection (eppTestRequest dials one and closes it), except in the last
// case: a client connection held open keeps the backend connection it has,
// which carries its old rule's setting.
func TestKeptListenerTakesProxyProtocolV2(t *testing.T) {
	if mh.zr == nil || mh.dpEbpf == nil {
		t.Skip("loxinet harness not initialized (run the whole package as root)")
	}
	b, ep := ppv2TestBackend(t)
	eps := []cmn.LbEndPointArg{ep}
	add := func(serv cmn.LbServiceArg, step string) bool {
		t.Helper()
		if _, err := eppTestAddRule(serv, eps); err != nil {
			t.Errorf("%s: %v", step, err)
			return false
		}
		t.Cleanup(func() { eppTestDeleteRule(serv) })
		time.Sleep(300 * time.Millisecond)
		return true
	}

	t.Run("control: a new rule with proxyprotocolv2", func(t *testing.T) {
		if add(ppv2Rule(28301, true), "create") {
			ppv2Expect(t, b, 28301, "m", true, "new rule with proxyprotocolv2")
		}
	})

	t.Run("two rules on one listener that differ, each applied", func(t *testing.T) {
		for _, firstOn := range []bool{true, false} {
			port := uint16(28305)
			if !firstOn {
				port = 28306
			}
			first := ppv2Rule(port, firstOn)
			first.ModelName = "first"
			second := ppv2Rule(port, !firstOn)
			second.ModelName = "second"
			if !add(first, "create the first rule") || !add(second, "create the second rule") {
				return
			}
			ppv2Expect(t, b, port, "first", firstOn, fmt.Sprintf("the first rule (proxyprotocolv2 %v)", firstOn))
			ppv2Expect(t, b, port, "second", !firstOn, fmt.Sprintf("the second rule on the same listener (proxyprotocolv2 %v)", !firstOn))
		}
	})

	t.Run("replace a rule alone on its listener, on and off", func(t *testing.T) {
		if !add(ppv2Rule(28302, false), "create") {
			return
		}
		ppv2Expect(t, b, 28302, "m", false, "created without proxyprotocolv2")
		if add(ppv2Rule(28302, true), "replace to proxyprotocolv2") {
			ppv2Expect(t, b, 28302, "m", true, "replaced to proxyprotocolv2")
		}
		if add(ppv2Rule(28302, false), "replace back") {
			ppv2Expect(t, b, 28302, "m", false, "replaced back without proxyprotocolv2")
		}
	})

	t.Run("delete every rule and create them again", func(t *testing.T) {
		a := ppv2Rule(28303, false)
		a.ModelName = "a"
		bb := ppv2Rule(28303, false)
		bb.ModelName = "b"
		if !add(a, "create a") || !add(bb, "create b") {
			return
		}
		eppTestDeleteRule(a)
		eppTestDeleteRule(bb)
		time.Sleep(300 * time.Millisecond)
		a.ProxyProtocolV2, bb.ProxyProtocolV2 = true, true
		if add(a, "create a again with proxyprotocolv2") && add(bb, "create b again with proxyprotocolv2") {
			ppv2Expect(t, b, 28303, "a", true, "rules created again with proxyprotocolv2")
		}
	})

	// A client connection held open across the replace: the replace
	// re-creates the rule's pool, so the held connection's next request is
	// routed to the new pool over one new backend connection, which carries
	// the new setting. A new client connection gets the new setting too.
	t.Run("a held client connection follows the replaced rule's setting", func(t *testing.T) {
		if !add(ppv2Rule(28304, false), "create") {
			return
		}
		h := ppv2Hold(t, 28304)
		mark := b.count()
		if code, err := h.send("m"); err != nil || code != 200 {
			t.Fatalf("held client, first request: code=%d err=%v", code, err)
		}
		if _, none, ok := b.since(mark); !ok || !none {
			t.Fatalf("held client, first request: want one backend connection without the header (opened=%v)", ok)
		}
		legs := b.count()
		if !add(ppv2Rule(28304, true), "replace to proxyprotocolv2") {
			return
		}
		if code, err := h.send("m"); err != nil || code != 200 {
			t.Errorf("held client after the replace: code=%d err=%v", code, err)
		} else if n := b.count(); n != legs+1 {
			t.Errorf("held client after the replace: %d new backend connection(s), want 1 (its next request goes to the new pool)", n-legs)
		} else if all, _, _ := b.since(legs); !all {
			t.Errorf("held client after the replace: its new backend connection has no PROXY protocol v2 header, want the replaced rule's setting")
		}
		ppv2Expect(t, b, 28304, "m", true, "new client connection after the replace")
	})
}

// TestPPv2PendingConnectCarriesPoolSetting: a backend connection whose
// connect is left pending (the backend is behind a delayed link, so the
// handshake finishes after the request is set up) sends the header kept for
// it when the connect completes; that copy follows the rule's setting too.
func TestPPv2PendingConnectCarriesPoolSetting(t *testing.T) {
	if mh.zr == nil || mh.dpEbpf == nil {
		t.Skip("loxinet harness not initialized (run the whole package as root)")
	}
	b, ep := ppv2TestBackendOn(t, eppRemoteListener(t))
	for _, on := range []bool{false, true} {
		serv := ppv2Rule(28307, on)
		if _, err := eppTestAddRule(serv, []cmn.LbEndPointArg{ep}); err != nil {
			t.Fatalf("add rule (proxyprotocolv2 %v): %v", on, err)
		}
		time.Sleep(300 * time.Millisecond)
		ppv2Expect(t, b, 28307, "m", on, fmt.Sprintf("pending connect, proxyprotocolv2 %v", on))
		eppTestDeleteRule(serv)
		time.Sleep(300 * time.Millisecond)
	}
}
