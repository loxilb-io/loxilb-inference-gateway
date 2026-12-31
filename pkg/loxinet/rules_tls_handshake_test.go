/*
 * Copyright (c) 2026 NetLOX Inc
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */
package loxinet

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	prom "github.com/loxilb-io/loxilb/api/prometheus"
	cmn "github.com/loxilb-io/loxilb/common"
	"golang.org/x/net/http2"
)

// hsDpLog is where the datapath writes its log, the [TLS_HS] lines included.
const hsDpLog = "/var/log/loxilbdp.log"

// tlsRecordTypes returns the content types of the TLS records in b, which
// holds whole records: crypto/tls writes a flight in whole records.
func tlsRecordTypes(b []byte) []byte {
	var out []byte
	for len(b) >= 5 {
		out = append(out, b[0])
		n := 5 + (int(b[3])<<8 | int(b[4]))
		if n > len(b) {
			break
		}
		b = b[n:]
	}
	return out
}

// hsConn is a TLS client's connection that shapes the handshake it carries.
//   - split: the first write, the ClientHello, goes out in that many pieces
//     5 ms apart, each its own segment.
//   - hold: the first write that carries an application_data record (type
//     0x17) waits that long before it goes out. In TLS 1.3 that write is the
//     client's encrypted Finished, written once the server's whole flight has
//     arrived, so hold is how long the client takes to answer the server.
//
// hellos counts the handshake records (type 0x16) written before that write:
// 1 is a single ClientHello, 2 means the server asked for another key share
// (a HelloRetryRequest) and the client sent its ClientHello again.
type hsConn struct {
	net.Conn
	split  int
	hold   time.Duration
	writes int
	hellos int
	held   bool
}

func (c *hsConn) Write(b []byte) (int, error) {
	c.writes++
	types := tlsRecordTypes(b)
	if !c.held && bytes.IndexByte(types, 0x17) >= 0 {
		c.held = true
		time.Sleep(c.hold)
	} else if !c.held {
		c.hellos += bytes.Count(types, []byte{0x16})
	}
	if c.writes == 1 && c.split > 1 {
		step := (len(b) + c.split - 1) / c.split
		for off := 0; off < len(b); off += step {
			end := min(off+step, len(b))
			if _, err := c.Conn.Write(b[off:end]); err != nil {
				return off, err
			}
			time.Sleep(5 * time.Millisecond)
		}
		return len(b), nil
	}
	return c.Conn.Write(b)
}

// hsTry makes one HTTPS request through c and says how it went: "status
// <code>" when it was answered, or where it failed.
func hsTry(t *testing.T, port uint16, c *hsConn, curves []tls.CurveID) (res, local string) {
	t.Helper()
	raw, err := net.DialTimeout("tcp", net.JoinHostPort(eppTestVIP, fmt.Sprint(port)), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(10 * time.Second))
	local = raw.LocalAddr().String()
	c.Conn = raw
	tc := tls.Client(c, &tls.Config{
		ServerName: upTestHost, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS13, CurvePreferences: curves,
	})
	if err := tc.Handshake(); err != nil {
		return "handshake: " + err.Error(), local
	}
	if _, err := io.WriteString(tc, "GET /hs HTTP/1.1\r\nHost: "+upTestHost+"\r\nConnection: close\r\n\r\n"); err != nil {
		return "write: " + err.Error(), local
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		return "read: " + err.Error(), local
	}
	resp.Body.Close()
	return fmt.Sprintf("status %d", resp.StatusCode), local
}

// hsDropsMoved waits up to 3 s for the datapath's handshake drop counts to
// move by want from before (deadline, error, peer_closed). A connection the
// client closed is counted by the listener shard after the client is done.
func hsDropsMoved(t *testing.T, before, want [3]uint64) {
	t.Helper()
	until := time.Now().Add(3 * time.Second)
	for {
		now := prom.TLSHandshakeDrops()
		got := [3]uint64{now[0] - before[0], now[1] - before[1], now[2] - before[2]}
		if got == want {
			return
		}
		if time.Now().After(until) {
			t.Errorf("handshake drops (deadline, error, peer_closed) moved by %v, want %v", got, want)
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// hsLogLine waits up to 3 s for a datapath log line, written after offset
// from, that holds every one of want.
func hsLogLine(t *testing.T, from int64, want ...string) {
	t.Helper()
	until := time.Now().Add(3 * time.Second)
	for {
		if b, err := os.ReadFile(hsDpLog); err == nil && int64(len(b)) > from {
			for _, line := range strings.Split(string(b[from:]), "\n") {
				ok := true
				for _, w := range want {
					ok = ok && strings.Contains(line, w)
				}
				if ok {
					return
				}
			}
		}
		if time.Now().After(until) {
			t.Errorf("no line in %s holding %q", hsDpLog, want)
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// hsAddRule adds an HTTPS rule for upTestHost on port, changed by mod.
func hsAddRule(t *testing.T, port uint16, ep cmn.LbEndPointArg, mod func(*cmn.LbServiceArg)) cmn.LbServiceArg {
	t.Helper()
	s := upServ(port, "/", true)
	if mod != nil {
		mod(&s)
	}
	if _, err := eppTestAddRule(s, []cmn.LbEndPointArg{ep}); err != nil {
		t.Fatalf("add %d: %v", port, err)
	}
	t.Cleanup(func() { eppTestDeleteRule(s) })
	return s
}

// hsWarm waits until the listener answers a plain handshake. Until the
// listener is polled, a connection waits in its backlog and its first
// segments arrive before the accept; the cases need the accept first.
func hsWarm(t *testing.T, port uint16) {
	t.Helper()
	for until := time.Now().Add(5 * time.Second); ; {
		res, _ := hsTry(t, port, &hsConn{}, []tls.CurveID{tls.X25519})
		if res == "status 200" {
			return
		}
		if time.Now().After(until) {
			t.Fatalf("listener %d does not answer a plain handshake: %s", port, res)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func hsLogOffset() int64 {
	if fi, err := os.Stat(hsDpLog); err == nil {
		return fi.Size()
	}
	return -1
}

// hsPendingSettles waits up to d for the handshakes waiting in the datapath
// to come back to at most want.
func hsPendingSettles(t *testing.T, want uint64, d time.Duration) {
	t.Helper()
	var p uint64
	for until := time.Now().Add(d); time.Now().Before(until); time.Sleep(50 * time.Millisecond) {
		if p, _ = prom.TLSHandshakesPending(); p <= want {
			return
		}
	}
	t.Errorf("%d handshakes still pending after %v, want at most %d", p, d, want)
}

// hsSilent opens n connections to port that send nothing.
func hsSilent(t *testing.T, port uint16, n int) []net.Conn {
	t.Helper()
	var cs []net.Conn
	for i := 0; i < n; i++ {
		c, err := net.DialTimeout("tcp", net.JoinHostPort(eppTestVIP, fmt.Sprint(port)), 2*time.Second)
		if err != nil {
			t.Fatalf("silent %d: %v", i, err)
		}
		t.Cleanup(func() { c.Close() })
		cs = append(cs, c)
	}
	return cs
}

// TestTLSHandshakeBudget: a TLS listener's client has until the listener's
// header-completion deadline (timeoutTcpInspect, 10 s by default) to complete
// its TLS handshake, counted from the accept, however it sends it; when a
// handshake does not complete, the reason is counted
// (loxilb_proxy_tls_handshake_drops_total) and, for a deadline or an error,
// logged as a [TLS_HS] line with the client's address.
//
// The handshake runs on the worker that owns the connection, one step per
// event, so a slow client holds no thread and the budget can be as long as
// the header deadline. Run on the listener shard with a budget of ten
// tries, it cut the client that sent its ClientHello in pieces and a client
// that answered the server 0.6 s after the server's flight once the server
// had asked for another key share (a Go client in FIPS mode on 100m of CPU,
// offering only an ML-KEM hybrid share: the Run:ai cluster installer's
// pre-install hook); with 1 s of time, a client that answers after 1.5 s.
func TestTLSHandshakeBudget(t *testing.T) {
	if mh.zr == nil || mh.dpEbpf == nil {
		t.Skip("loxinet harness not initialized (run the whole package as root)")
	}
	const port, shortPort = 28510, 28514
	upTestCert(t)
	ep, _ := upTestBackend(t, false)
	hsAddRule(t, port, ep, nil)
	hsAddRule(t, shortPort, ep, func(s *cmn.LbServiceArg) { s.TimeoutTcpInspect = 2000 })
	hsWarm(t, port)
	hsWarm(t, shortPort)
	listener := fmt.Sprintf("listener=%s:%d", eppTestVIP, port)
	shortListener := fmt.Sprintf("listener=%s:%d", eppTestVIP, shortPort)
	x25519 := []tls.CurveID{tls.X25519}
	hybridOnly := []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}

	t.Run("ClientHello in pieces", func(t *testing.T) {
		before := prom.TLSHandshakeDrops()
		res, _ := hsTry(t, port, &hsConn{split: 24}, x25519)
		t.Logf("ClientHello in 24 pieces 5 ms apart: %s", res)
		if res != "status 200" {
			t.Fatalf("got %s, want status 200: a client's segments must not use up its budget", res)
		}
		hsDropsMoved(t, before, [3]uint64{})
	})

	t.Run("answer at 1.5 s", func(t *testing.T) {
		before := prom.TLSHandshakeDrops()
		c := &hsConn{hold: 1500 * time.Millisecond}
		res, _ := hsTry(t, port, c, x25519)
		t.Logf("Finished 1.5 s after the server's flight, %d ClientHello: %s", c.hellos, res)
		if res != "status 200" {
			t.Fatalf("got %s, want status 200", res)
		}
		hsDropsMoved(t, before, [3]uint64{})
	})

	t.Run("answer at 0.7 s after a retry", func(t *testing.T) {
		before := prom.TLSHandshakeDrops()
		c := &hsConn{hold: 700 * time.Millisecond}
		res, _ := hsTry(t, port, c, hybridOnly)
		t.Logf("Finished 0.7 s after the server's flight, %d ClientHello: %s", c.hellos, res)
		if c.hellos != 2 {
			t.Fatalf("the client sent %d ClientHello; the case needs the server to ask for another key share", c.hellos)
		}
		if res != "status 200" {
			t.Fatalf("got %s, want status 200", res)
		}
		hsDropsMoved(t, before, [3]uint64{})
	})

	t.Run("answer at 5 s, deadline 2 s", func(t *testing.T) {
		before := prom.TLSHandshakeDrops()
		from := hsLogOffset()
		res, local := hsTry(t, shortPort, &hsConn{hold: 5 * time.Second}, x25519)
		t.Logf("Finished 5 s after the server's flight on a 2 s listener: %s", res)
		if strings.HasPrefix(res, "status") {
			t.Fatalf("got %s; the handshake is past its deadline", res)
		}
		hsDropsMoved(t, before, [3]uint64{1, 0, 0})
		if from >= 0 {
			hsLogLine(t, from, "[TLS_HS] peer="+local+" ", shortListener, "(deadline)")
		}
	})

	t.Run("silent, deadline 2 s", func(t *testing.T) {
		before := prom.TLSHandshakeDrops()
		c := hsSilent(t, shortPort, 1)[0]
		start := time.Now()
		c.SetReadDeadline(start.Add(8 * time.Second))
		_, err := c.Read(make([]byte, 1))
		took := time.Since(start)
		t.Logf("a connection that sends nothing, 2 s listener: closed after %v (%v)", took.Round(time.Millisecond), err)
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatalf("still open after %v", took)
		}
		// The deadline is checked once a second on a clock of whole seconds:
		// a connection is cut after more than 2 s and before 4 s.
		if took < 2*time.Second || took > 4500*time.Millisecond {
			t.Fatalf("closed after %v, want between 2 and 4.5 s", took)
		}
		hsDropsMoved(t, before, [3]uint64{1, 0, 0})
	})

	t.Run("not TLS", func(t *testing.T) {
		before := prom.TLSHandshakeDrops()
		from := hsLogOffset()
		c, err := net.DialTimeout("tcp", net.JoinHostPort(eppTestVIP, fmt.Sprint(port)), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		local := c.LocalAddr().String()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(c, "GET / HTTP/1.1\r\nHost: "+upTestHost+"\r\n\r\n")
		io.ReadAll(c)
		hsDropsMoved(t, before, [3]uint64{0, 1, 0})
		if from >= 0 {
			hsLogLine(t, from, "[TLS_HS] peer="+local+" ", listener, "(error")
		}
	})

	t.Run("client leaves", func(t *testing.T) {
		before := prom.TLSHandshakeDrops()
		from := hsLogOffset()
		c, err := net.DialTimeout("tcp", net.JoinHostPort(eppTestVIP, fmt.Sprint(port)), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		local := c.LocalAddr().String()
		c.Close()
		hsDropsMoved(t, before, [3]uint64{0, 0, 1})
		// Logged at debug, which the harness runs at: the address is the one
		// the accept returned, still known after the client has reset.
		if from >= 0 {
			hsLogLine(t, from, "[TLS_HS] peer="+local+" ", listener, "(peer_closed)")
		}
	})

	hsPendingSettles(t, 0, 3*time.Second)
	if hsLogOffset() < 0 {
		t.Logf("no %s here: the [TLS_HS] lines were not checked", hsDpLog)
	}
}

// TestTLSHandshakeAcceptNotBlocked: clients that connect to a TLS listener
// and send nothing do not hold up anyone else's connection. Their handshakes
// wait on their workers; the listener shard goes on accepting, for the same
// TLS listener and for a plaintext one. With the handshake on the listener
// shard, each silent client held every listener's accepts for up to 1 s.
func TestTLSHandshakeAcceptNotBlocked(t *testing.T) {
	if mh.zr == nil || mh.dpEbpf == nil {
		t.Skip("loxinet harness not initialized (run the whole package as root)")
	}
	const tlsPort, plainPort = 28516, 28518
	upTestCert(t)
	ep, _ := upTestBackend(t, false)
	hsAddRule(t, tlsPort, ep, nil)
	plain := upServ(plainPort, "/", false)
	if _, err := eppTestAddRule(plain, []cmn.LbEndPointArg{ep}); err != nil {
		t.Fatalf("add plain: %v", err)
	}
	t.Cleanup(func() { eppTestDeleteRule(plain) })
	hsWarm(t, tlsPort)
	plainGet := func() string {
		c, br := upDial(t, plainPort, false)
		defer c.Close()
		io.WriteString(c, "GET /p HTTP/1.1\r\nHost: "+upTestHost+"\r\nConnection: close\r\n\r\n")
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			return "read: " + err.Error()
		}
		resp.Body.Close()
		return fmt.Sprintf("status %d", resp.StatusCode)
	}
	for until := time.Now().Add(5 * time.Second); plainGet() != "status 200"; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(until) {
			t.Fatal("the plaintext listener does not answer")
		}
	}
	p0, _ := prom.TLSHandshakesPending()

	// Each measured request is sent right after 10 new silent clients, so
	// that every one of them is still waiting when it arrives.
	silent := hsSilent(t, tlsPort, 10)
	time.Sleep(50 * time.Millisecond)
	if p, _ := prom.TLSHandshakesPending(); p < p0+10 {
		t.Errorf("%d handshakes pending with 10 silent clients, want at least %d", p, p0+10)
	}
	start := time.Now()
	res := plainGet()
	took := time.Since(start)
	t.Logf("a plaintext request behind 10 silent TLS clients: %s in %v", res, took.Round(time.Millisecond))
	if res != "status 200" || took > 500*time.Millisecond {
		t.Errorf("got %s in %v, want status 200 in under 500 ms", res, took)
	}

	silent = append(silent, hsSilent(t, tlsPort, 10)...)
	time.Sleep(50 * time.Millisecond)
	start = time.Now()
	res, _ = hsTry(t, tlsPort, &hsConn{}, []tls.CurveID{tls.X25519})
	took = time.Since(start)
	t.Logf("a handshake behind 10 more on the same TLS listener: %s in %v", res, took.Round(time.Millisecond))
	if res != "status 200" || took > 500*time.Millisecond {
		t.Errorf("got %s in %v, want status 200 in under 500 ms", res, took)
	}

	for _, c := range silent {
		c.Close()
	}
	hsPendingSettles(t, p0, 3*time.Second)
}

// TestTLSHandshakeCompletes: a connection whose handshake completed on its
// worker is the same connection as before: HTTP/2 by ALPN, TLS 1.2, a large
// body sent straight after the handshake. A rule deleted while handshakes
// wait on its listener leaves none behind.
func TestTLSHandshakeCompletes(t *testing.T) {
	if mh.zr == nil || mh.dpEbpf == nil {
		t.Skip("loxinet harness not initialized (run the whole package as root)")
	}
	const port = 28520
	upTestCert(t)
	ep := whBackend(t, "hs")
	s := hsAddRule(t, port, ep, func(s *cmn.LbServiceArg) {
		s.BackendProtocol = "both"
		s.TimeoutTcpInspect = 2000
	})
	hsWarm(t, port)
	tlsConf := func(max uint16, protos ...string) *tls.Config {
		return &tls.Config{ServerName: upTestHost, InsecureSkipVerify: true, MaxVersion: max, NextProtos: protos}
	}
	url := fmt.Sprintf("https://%s:%d/hs", eppTestVIP, port)

	t.Run("HTTP/2 by ALPN", func(t *testing.T) {
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http2.Transport{TLSClientConfig: tlsConf(0, "h2")}}
		req, _ := http.NewRequest(http.MethodGet, url, nil)
		req.Host = upTestHost
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("h2: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || resp.ProtoMajor != 2 || !strings.Contains(string(body), `"served":"hs"`) {
			t.Fatalf("h2: %d %s %s, want 200 over HTTP/2 from the backend", resp.StatusCode, resp.Proto, body)
		}
	})

	t.Run("TLS 1.2", func(t *testing.T) {
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsConf(tls.VersionTLS12, "http/1.1"), DisableKeepAlives: true}}
		req, _ := http.NewRequest(http.MethodGet, url, nil)
		req.Host = upTestHost
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("TLS 1.2: %v", err)
		}
		io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || resp.TLS == nil || resp.TLS.Version != tls.VersionTLS12 {
			t.Fatalf("TLS 1.2: %d, want 200 over TLS 1.2", resp.StatusCode)
		}
	})

	t.Run("a large body right after the handshake", func(t *testing.T) {
		raw, err := net.DialTimeout("tcp", net.JoinHostPort(eppTestVIP, fmt.Sprint(port)), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		raw.SetDeadline(time.Now().Add(10 * time.Second))
		tc := tls.Client(raw, tlsConf(0, "http/1.1"))
		body := bytes.Repeat([]byte("x"), 2<<20)
		go func() {
			fmt.Fprintf(tc, "POST /hs HTTP/1.1\r\nHost: %s\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", upTestHost, len(body))
			tc.Write(body)
		}()
		resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
		if err != nil {
			t.Fatalf("2 MiB POST: %v", err)
		}
		io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("2 MiB POST: %d, want 200", resp.StatusCode)
		}
	})

	t.Run("rule deleted while handshakes wait", func(t *testing.T) {
		p0, _ := prom.TLSHandshakesPending()
		before := prom.TLSHandshakeDrops()
		silent := hsSilent(t, port, 5)
		time.Sleep(50 * time.Millisecond)
		if _, err := eppTestDeleteRule(s); err != nil {
			t.Fatalf("delete: %v", err)
		}
		// The listener stays without a rule for about 2 s and answers
		// no_route: a client that completes its handshake now gets that
		// answer.
		var res string
		for until := time.Now().Add(5 * time.Second); ; time.Sleep(100 * time.Millisecond) {
			if res, _ = hsTry(t, port, &hsConn{}, []tls.CurveID{tls.X25519}); res == "status 503" || time.Now().After(until) {
				break
			}
		}
		if res != "status 503" {
			t.Fatalf("a handshake on the rule-less listener: %s, want status 503 (no_route)", res)
		}
		// The rule's 2 s deadline went with it: the waiting handshakes end at
		// the default 10 s, counted from their accept, checked once a second.
		for i, c := range silent {
			c.SetReadDeadline(time.Now().Add(14 * time.Second))
			if _, err := c.Read(make([]byte, 1)); err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					t.Fatalf("silent %d still open 14 s after the delete", i)
				}
			}
		}
		hsDropsMoved(t, before, [3]uint64{5, 0, 0})
		hsPendingSettles(t, p0, 3*time.Second)
	})
}
