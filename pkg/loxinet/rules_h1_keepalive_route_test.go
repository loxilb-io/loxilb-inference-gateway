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
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	cmn "github.com/loxilb-io/loxilb/common"
)

const karHost = "kar.route.test"

// karBackend is a backend named `name` that answers {"served":"<name>"} over
// HTTP/1.1 and over HTTP/2 with prior knowledge, after `delay`. It counts the
// connections it accepts and the requests it answers, and records the
// connection each request came in on.
type karBackend struct {
	ep    cmn.LbEndPointArg
	conns atomic.Int32
	hits  atomic.Int32
	mu    sync.Mutex
	from  []string
}

// asked is the number of requests the backend has recorded.
func (b *karBackend) asked() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.from)
}

// connsSince is the number of distinct connections the requests recorded
// after the first n came in on.
func (b *karBackend) connsSince(n int) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	seen := map[string]bool{}
	for _, a := range b.from[n:] {
		seen[a] = true
	}
	return len(seen)
}

func newKarBackend(t *testing.T, name string, delay time.Duration) *karBackend {
	t.Helper()
	b := &karBackend{}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		b.hits.Add(1)
		b.mu.Lock()
		b.from = append(b.from, r.RemoteAddr)
		b.mu.Unlock()
		time.Sleep(delay)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"served":%q}`, name)
	})
	srv := httptest.NewUnstartedServer(h2c.NewHandler(h, &http2.Server{}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			b.conns.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	var p int
	fmt.Sscanf(port, "%d", &p)
	b.ep = cmn.LbEndPointArg{EpIP: host, EpPort: uint16(p), Weight: 1}
	return b
}

func karServ(port uint16, host, path string) cmn.LbServiceArg {
	s := cmn.LbServiceArg{
		ServIP: eppTestVIP, ServPort: port, Proto: "tcp", Mode: cmn.LBModeFullProxy, Sel: cmn.LbSelRr,
		HostUrl: host, PathPrefix: path,
	}
	if path != "" {
		s.PathMatchMode = "prefix"
	}
	return s
}

func karAdd(t *testing.T, serv cmn.LbServiceArg, b *karBackend) {
	t.Helper()
	if _, err := eppTestAddRule(serv, []cmn.LbEndPointArg{b.ep}); err != nil {
		t.Fatalf("add rule %s%s: %v", serv.HostUrl, serv.PathPrefix, err)
	}
	t.Cleanup(func() { eppTestDeleteRule(serv) })
}

// karAsk sends one request on the connection and reads its answer: the
// backend that served it ("" when none did), the status and the body.
func karAsk(c net.Conn, br *bufio.Reader, host, path string) (string, int, string, error) {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", path, host); err != nil {
		return "", 0, "", err
	}
	return karRead(br)
}

func karRead(br *bufio.Reader) (string, int, string, error) {
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return "", 0, "", err
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, n := range []string{"a", "b"} {
		if strings.Contains(string(body), fmt.Sprintf(`"served":"%s"`, n)) {
			return n, resp.StatusCode, string(body), nil
		}
	}
	return "", resp.StatusCode, string(body), nil
}

func karDial(t *testing.T, port uint16) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", eppTestVIP, port), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c, bufio.NewReader(c)
}

// karClosed reports whether the gateway closed the connection: a read ends
// with EOF or a reset and returns no byte.
func karClosed(c net.Conn, br *bufio.Reader) bool {
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := br.ReadByte()
	var ne net.Error
	return err != nil && !(errors.As(err, &ne) && ne.Timeout())
}

// karSeq sends each (host, path) on one keep-alive connection and checks that
// the named backend served it.
func karSeq(t *testing.T, label string, port uint16, reqs [][3]string, dial func() (net.Conn, *bufio.Reader)) {
	t.Helper()
	c, br := dial()
	for i, r := range reqs {
		got, code, body, err := karAsk(c, br, r[0], r[1])
		if err != nil {
			t.Fatalf("%s: request %d %s%s: %v", label, i+1, r[0], r[1], err)
		}
		if got != r[2] {
			t.Fatalf("%s: request %d %s%s served by %q (%d %q), want %q",
				label, i+1, r[0], r[1], got, code, body, r[2])
		}
	}
}

// TestH1KeepAliveRoutesEachRequest: on an HTTP/1.1 keep-alive connection each
// request is routed by its own host and path, as a request on a new
// connection is, on listeners whose rules differ by path, by host, on
// AI-gateway rules and on HTTPS. Requests that stay on one rule keep riding
// one backend connection. HTTP/2, which routes each stream, is unchanged.
func TestH1KeepAliveRoutesEachRequest(t *testing.T) {
	if mh.zr == nil || mh.dpEbpf == nil {
		t.Skip("loxinet harness not initialized (run the whole package as root)")
	}
	a, b := newKarBackend(t, "a", 0), newKarBackend(t, "b", 0)

	t.Run("path", func(t *testing.T) {
		const port = 28630
		karAdd(t, karServ(port, karHost, "/a"), a)
		karAdd(t, karServ(port, karHost, "/b"), b)
		dial := func() (net.Conn, *bufio.Reader) { return karDial(t, port) }
		karSeq(t, "a,b,a", port, [][3]string{{karHost, "/a", "a"}, {karHost, "/b", "b"}, {karHost, "/a/x", "a"}}, dial)
		karSeq(t, "b,a,b", port, [][3]string{{karHost, "/b", "b"}, {karHost, "/a", "a"}, {karHost, "/b/y", "b"}}, dial)

		// One rule's requests keep one backend connection: the three arrive
		// on one, and it is a new one or one the gateway had kept.
		before, asked := a.conns.Load(), a.asked()
		karSeq(t, "a,a,a", port, [][3]string{{karHost, "/a/1", "a"}, {karHost, "/a/2", "a"}, {karHost, "/a/3", "a"}}, dial)
		if on, n := a.connsSince(asked), a.conns.Load()-before; on != 1 || n > 1 {
			t.Fatalf("three requests to one rule on one connection arrived on %d backend connections and opened %d, want 1 and at most 1", on, n)
		}
	})

	t.Run("host", func(t *testing.T) {
		const port = 28631
		karAdd(t, karServ(port, "a."+karHost, ""), a)
		karAdd(t, karServ(port, "b."+karHost, ""), b)
		karSeq(t, "host a,b,a", port, [][3]string{
			{"a." + karHost, "/x", "a"}, {"b." + karHost, "/x", "b"}, {"a." + karHost, "/x", "a"}},
			func() (net.Conn, *bufio.Reader) { return karDial(t, port) })
	})

	t.Run("ai-gateway", func(t *testing.T) {
		const port = 28632
		ra, rb := karServ(port, karHost, "/a"), karServ(port, karHost, "/b")
		ra.SSEMode, rb.SSEMode = true, true
		karAdd(t, ra, a)
		karAdd(t, rb, b)
		karSeq(t, "sse_mode a,b,a", port, [][3]string{{karHost, "/a", "a"}, {karHost, "/b", "b"}, {karHost, "/a", "a"}},
			func() (net.Conn, *bufio.Reader) { return karDial(t, port) })
	})

	t.Run("https", func(t *testing.T) {
		const port = 28633
		upTestCert(t)
		karAdd(t, upServ(port, "/a", true), a)
		karAdd(t, upServ(port, "/b", true), b)
		karSeq(t, "https a,b,a", port, [][3]string{{upTestHost, "/a", "a"}, {upTestHost, "/b", "b"}, {upTestHost, "/a", "a"}},
			func() (net.Conn, *bufio.Reader) { return upDial(t, port, true) })
	})

	t.Run("http2", func(t *testing.T) {
		const port = 28634
		karAdd(t, karServ(port, karHost, "/a"), a)
		karAdd(t, karServ(port, karHost, "/b"), b)
		var dials atomic.Int32
		cl := &http.Client{Timeout: 5 * time.Second, Transport: &http2.Transport{
			AllowHTTP: true,
			DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				dials.Add(1)
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			},
		}}
		for _, want := range []string{"a", "b", "a"} {
			req, _ := http.NewRequest("GET", fmt.Sprintf("http://%s:%d/%s", eppTestVIP, port, want), nil)
			req.Host = karHost
			resp, err := cl.Do(req)
			if err != nil {
				t.Fatalf("h2 /%s: %v", want, err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if !strings.Contains(string(body), fmt.Sprintf(`"served":%q`, want)) {
				t.Fatalf("h2 /%s answered %d %q", want, resp.StatusCode, body)
			}
		}
		if n := dials.Load(); n != 1 {
			t.Fatalf("the HTTP/2 client dialed %d times, want one connection", n)
		}
	})
}

// TestH1KeepAliveNoRuleAnswered: a keep-alive request that no rule takes is
// answered 503 no_route and the connection ends, as on a new connection,
// also when the listener has one rule.
func TestH1KeepAliveNoRuleAnswered(t *testing.T) {
	if mh.zr == nil || mh.dpEbpf == nil {
		t.Skip("loxinet harness not initialized (run the whole package as root)")
	}
	const port = 28635
	a := newKarBackend(t, "a", 0)
	karAdd(t, karServ(port, karHost, "/a"), a)

	c, br := karDial(t, port)
	if got, code, body, err := karAsk(c, br, karHost, "/zzz"); err != nil || code != 503 || !strings.Contains(body, "no_route") {
		t.Fatalf("new connection /zzz: %q %d %q %v, want 503 no_route", got, code, body, err)
	}

	c, br = karDial(t, port)
	before := a.hits.Load()
	if got, _, _, err := karAsk(c, br, karHost, "/a/x"); err != nil || got != "a" {
		t.Fatalf("keep-alive /a/x: %q %v, want a", got, err)
	}
	got, code, body, err := karAsk(c, br, karHost, "/zzz")
	if err != nil || got != "" || code != 503 || !strings.Contains(body, "no_route") {
		t.Fatalf("keep-alive /zzz after /a/x: %q %d %q %v, want 503 no_route", got, code, body, err)
	}
	if !karClosed(c, br) {
		t.Fatal("the connection stayed open after the 503")
	}
	if n := a.hits.Load() - before; n != 1 {
		t.Fatalf("backend a answered %d requests of the connection, want 1", n)
	}

	// Another host on the same connection is not taken either.
	c, br = karDial(t, port)
	if got, _, _, err := karAsk(c, br, karHost, "/a"); err != nil || got != "a" {
		t.Fatalf("keep-alive /a: %q %v, want a", got, err)
	}
	if got, code, body, err := karAsk(c, br, "other."+karHost, "/a"); err != nil || got != "" || code != 503 {
		t.Fatalf("keep-alive other host: %q %d %q %v, want 503", got, code, body, err)
	}
}

// TestH1KeepAliveCatchAllRule: a listener whose one rule takes every request
// relays later keep-alive requests on the kept connection as before, and a
// client may pipeline on it.
func TestH1KeepAliveCatchAllRule(t *testing.T) {
	if mh.zr == nil || mh.dpEbpf == nil {
		t.Skip("loxinet harness not initialized (run the whole package as root)")
	}
	const port = 28636
	a := newKarBackend(t, "a", 0)
	karAdd(t, karServ(port, "", ""), a)

	before := a.conns.Load()
	karSeq(t, "catch-all", port, [][3]string{{karHost, "/x", "a"}, {"other.test", "/y", "a"}, {karHost, "/", "a"}},
		func() (net.Conn, *bufio.Reader) { return karDial(t, port) })
	if n := a.conns.Load() - before; n != 1 {
		t.Fatalf("three requests on one connection opened %d backend connections, want 1", n)
	}

	c, br := karDial(t, port)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "GET /p1 HTTP/1.1\r\nHost: %s\r\n\r\nGET /p2 HTTP/1.1\r\nHost: %s\r\n\r\n", karHost, karHost)
	for i := 1; i <= 2; i++ {
		if got, code, body, err := karRead(br); err != nil || got != "a" {
			t.Fatalf("pipelined request %d: %q %d %q %v, want a", i, got, code, body, err)
		}
	}

	// The end of a chunked body and the next request in one write, the body
	// begun in an earlier write: both are answered.
	fmt.Fprintf(c, "POST /up HTTP/1.1\r\nHost: %s\r\nContent-Type: text/plain\r\n"+
		"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n", karHost)
	time.Sleep(100 * time.Millisecond)
	fmt.Fprintf(c, "5\r\nworld\r\n0\r\n\r\nGET /p3 HTTP/1.1\r\nHost: %s\r\n\r\n", karHost)
	for _, what := range []string{"the upload", "the request in the write that ends it"} {
		if got, code, body, err := karRead(br); err != nil || got != "a" {
			t.Fatalf("%s: %q %d %q %v, want a", what, got, code, body, err)
		}
	}
}

// TestH1PipelinedReadOnRoutingListener: on a listener whose rules route each
// request, a read carrying two requests is refused 400 before either reaches
// a backend, as on a listener with an L7 policy, and so is one that ends a
// request body and begins the next request: the next one reaches no backend.
func TestH1PipelinedReadOnRoutingListener(t *testing.T) {
	if mh.zr == nil || mh.dpEbpf == nil {
		t.Skip("loxinet harness not initialized (run the whole package as root)")
	}
	const port = 28637
	a, b := newKarBackend(t, "a", 0), newKarBackend(t, "b", 0)
	karAdd(t, karServ(port, karHost, "/a"), a)
	karAdd(t, karServ(port, karHost, "/b"), b)

	before := a.hits.Load() + b.hits.Load()
	c, br := karDial(t, port)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "GET /a HTTP/1.1\r\nHost: %s\r\n\r\nGET /b HTTP/1.1\r\nHost: %s\r\n\r\n", karHost, karHost)
	if got, code, body, err := karRead(br); err != nil || code != 400 || got != "" {
		t.Fatalf("a read with two requests: %q %d %q %v, want 400", got, code, body, err)
	}
	if !karClosed(c, br) {
		t.Fatal("the connection stayed open after the 400")
	}
	if n := a.hits.Load() + b.hits.Load() - before; n != 0 {
		t.Fatalf("the backends answered %d requests of the refused read, want 0", n)
	}

	before = b.hits.Load()
	c, br = karDial(t, port)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "POST /a HTTP/1.1\r\nHost: %s\r\nContent-Type: text/plain\r\n"+
		"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n", karHost)
	time.Sleep(100 * time.Millisecond)
	fmt.Fprintf(c, "0\r\n\r\nGET /b HTTP/1.1\r\nHost: %s\r\n\r\n", karHost)
	if got, code, body, err := karRead(br); err != nil || code != 400 || got != "" {
		t.Fatalf("a read that ends a body and begins a request: %q %d %q %v, want 400",
			got, code, body, err)
	}
	if !karClosed(c, br) {
		t.Fatal("the connection stayed open after the 400")
	}
	if n := b.hits.Load() - before; n != 0 {
		t.Fatalf("the request in the refused read reached b %d times, want 0", n)
	}
}

// TestH1KeepAliveRouteMoveWhileOwed: a request for another rule that arrives
// while the answer to the request before it is still owed is not relayed;
// the owed answer is delivered and the connection ends.
func TestH1KeepAliveRouteMoveWhileOwed(t *testing.T) {
	if mh.zr == nil || mh.dpEbpf == nil {
		t.Skip("loxinet harness not initialized (run the whole package as root)")
	}
	const port = 28638
	a, b := newKarBackend(t, "a", 800*time.Millisecond), newKarBackend(t, "b", 0)
	karAdd(t, karServ(port, karHost, "/a"), a)
	karAdd(t, karServ(port, karHost, "/b"), b)

	before := b.hits.Load()
	c, br := karDial(t, port)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "GET /a HTTP/1.1\r\nHost: %s\r\n\r\n", karHost)
	time.Sleep(200 * time.Millisecond)
	fmt.Fprintf(c, "GET /b HTTP/1.1\r\nHost: %s\r\n\r\n", karHost)
	if got, code, body, err := karRead(br); err != nil || got != "a" {
		t.Fatalf("the owed answer: %q %d %q %v, want a", got, code, body, err)
	}
	if !karClosed(c, br) {
		t.Fatal("the connection went on after the owed answer")
	}
	if n := b.hits.Load() - before; n != 0 {
		t.Fatalf("backend b answered %d requests, want 0", n)
	}
}

// TestH1KeepAliveRouteToUpgrade: a keep-alive request may switch protocols on
// another rule than the request before it; after the 101 the bytes are
// relayed as they are, even ones that read as two requests.
func TestH1KeepAliveRouteToUpgrade(t *testing.T) {
	if mh.zr == nil || mh.dpEbpf == nil {
		t.Skip("loxinet harness not initialized (run the whole package as root)")
	}
	const port = 28639
	b := newKarBackend(t, "b", 0)
	ws, _ := upTestBackend(t, true)
	sb, sws := upServ(port, "/b", false), upServ(port, "/ws", false)
	if _, err := eppTestAddRule(sb, []cmn.LbEndPointArg{b.ep}); err != nil {
		t.Fatalf("add /b: %v", err)
	}
	t.Cleanup(func() { eppTestDeleteRule(sb) })
	if _, err := eppTestAddRule(sws, []cmn.LbEndPointArg{ws}); err != nil {
		t.Fatalf("add /ws: %v", err)
	}
	t.Cleanup(func() { eppTestDeleteRule(sws) })

	c, br := upDial(t, port, false)
	if got, code, body, err := karAsk(c, br, upTestHost, "/b"); err != nil || got != "b" {
		t.Fatalf("keep-alive /b: %q %d %q %v, want b", got, code, body, err)
	}
	io.WriteString(c, upHandshake("/ws", "Upgrade"))
	head, err := upHead(br)
	if err != nil || !strings.HasPrefix(head, "HTTP/1.1 101") {
		t.Fatalf("upgrade on /ws after /b: %q %v, want 101", head, err)
	}
	frames := fmt.Sprintf("GET /b HTTP/1.1\r\nHost: %s\r\n\r\nGET /b HTTP/1.1\r\nHost: %s\r\n\r\n", upTestHost, upTestHost)
	io.WriteString(c, frames)
	echo := make([]byte, len(frames))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(br, echo); err != nil || string(echo) != frames {
		t.Fatalf("after the 101: echoed %q %v, want the bytes as sent", echo, err)
	}
}
