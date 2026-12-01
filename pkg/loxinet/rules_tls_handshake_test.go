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

// TestTLSHandshakeBudget: a TLS listener gives a client's handshake a
// budget of time, 1 s from the accept, not a number of tries; when a
// handshake does not complete, the reason is counted
// (loxilb_proxy_tls_handshake_drops_total) and, for a deadline or an error,
// logged as a [TLS_HS] line with the client's address.
//
// The handshake runs on the listener shard, which accepts nothing else
// meanwhile, so the budget stays short; what it must not do is spend itself
// on the number of segments a client sends. A budget of ten tries cut the
// client that sent its ClientHello in pieces, and cut a client that answered
// the server 0.6 s after the server's flight once the server had asked for
// another key share (a Go client in FIPS mode on 100m of CPU, offering only
// an ML-KEM hybrid share: the Run:ai cluster installer's pre-install hook).
func TestTLSHandshakeBudget(t *testing.T) {
	if mh.zr == nil || mh.dpEbpf == nil {
		t.Skip("loxinet harness not initialized (run the whole package as root)")
	}
	const port = 28510
	upTestCert(t)
	ep, _ := upTestBackend(t, false)
	s := upServ(port, "/", true)
	if _, err := eppTestAddRule(s, []cmn.LbEndPointArg{ep}); err != nil {
		t.Fatalf("add: %v", err)
	}
	t.Cleanup(func() { eppTestDeleteRule(s) })
	listener := fmt.Sprintf("listener=%s:%d", eppTestVIP, port)
	logOffset := func() int64 {
		if fi, err := os.Stat(hsDpLog); err == nil {
			return fi.Size()
		}
		return -1
	}
	x25519 := []tls.CurveID{tls.X25519}
	hybridOnly := []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}

	// Until the listener is polled, a connection waits in its backlog and its
	// first segments arrive before the accept; every case below needs the
	// accept to come first.
	for until := time.Now().Add(5 * time.Second); ; {
		res, _ := hsTry(t, port, &hsConn{}, x25519)
		if res == "status 200" {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("the listener does not answer a plain handshake: %s", res)
		}
		time.Sleep(100 * time.Millisecond)
	}

	t.Run("ClientHello in pieces", func(t *testing.T) {
		before := prom.TLSHandshakeDrops()
		res, _ := hsTry(t, port, &hsConn{split: 24}, x25519)
		t.Logf("ClientHello in 24 pieces 5 ms apart: %s", res)
		if res != "status 200" {
			t.Fatalf("got %s, want status 200: a client's segments must not use up its budget", res)
		}
		hsDropsMoved(t, before, [3]uint64{})
	})

	t.Run("answer at 0.8 s", func(t *testing.T) {
		before := prom.TLSHandshakeDrops()
		c := &hsConn{hold: 800 * time.Millisecond}
		res, _ := hsTry(t, port, c, x25519)
		t.Logf("Finished 0.8 s after the server's flight, %d ClientHello: %s", c.hellos, res)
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

	t.Run("answer at 1.5 s", func(t *testing.T) {
		before := prom.TLSHandshakeDrops()
		from := logOffset()
		res, local := hsTry(t, port, &hsConn{hold: 1500 * time.Millisecond}, x25519)
		t.Logf("Finished 1.5 s after the server's flight: %s", res)
		if strings.HasPrefix(res, "status") {
			t.Fatalf("got %s; the handshake is past its budget", res)
		}
		hsDropsMoved(t, before, [3]uint64{1, 0, 0})
		if from >= 0 {
			hsLogLine(t, from, "[TLS_HS] peer="+local+" ", listener, "(deadline)")
		}
	})

	t.Run("silent", func(t *testing.T) {
		before := prom.TLSHandshakeDrops()
		c, err := net.DialTimeout("tcp", net.JoinHostPort(eppTestVIP, fmt.Sprint(port)), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		start := time.Now()
		c.SetReadDeadline(start.Add(5 * time.Second))
		_, err = c.Read(make([]byte, 1))
		took := time.Since(start)
		t.Logf("a connection that sends nothing: closed after %v (%v)", took.Round(time.Millisecond), err)
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatalf("still open after %v", took)
		}
		if took < 850*time.Millisecond || took > 1400*time.Millisecond {
			t.Fatalf("closed after %v, want about 1 s", took)
		}
		hsDropsMoved(t, before, [3]uint64{1, 0, 0})
	})

	t.Run("not TLS", func(t *testing.T) {
		before := prom.TLSHandshakeDrops()
		from := logOffset()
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
		from := logOffset()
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

	if logOffset() < 0 {
		t.Logf("no %s here: the [TLS_HS] lines were not checked", hsDpLog)
	}
}
