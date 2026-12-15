/*
 * Copyright (c) 2026 NetLOX Inc
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */
package loxinet

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	cmn "github.com/loxilb-io/loxilb/common"
)

// ckGot is what the chunked-upload backend answers for a request.
type ckGot struct {
	Path    string `json:"path"`
	Bytes   int64  `json:"bytes"`
	Sum     string `json:"sha256"`
	Chunked bool   `json:"chunked"`
	Trailer string `json:"trailer"`
}

// ckBackend is a raw HTTP/1.1 backend that reads each request body as it
// arrives and answers 200 with ckGot. cur is how many body bytes of the
// request in progress it has read so far.
type ckBackend struct {
	ep  cmn.LbEndPointArg
	cur atomic.Int64
	mu  sync.Mutex
	got []ckGot
}

func ckTestBackend(t *testing.T) *ckBackend {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	b := &ckBackend{}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				buf := make([]byte, 32<<10)
				for {
					r, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					b.cur.Store(0)
					h := sha256.New()
					var n int64
					for {
						k, err := r.Body.Read(buf)
						if k > 0 {
							h.Write(buf[:k])
							n += int64(k)
							b.cur.Store(n)
						}
						if err == io.EOF {
							break
						}
						if err != nil {
							return
						}
					}
					g := ckGot{Path: r.URL.Path, Bytes: n, Sum: hex.EncodeToString(h.Sum(nil)),
						Chunked: len(r.TransferEncoding) > 0 && r.TransferEncoding[0] == "chunked",
						Trailer: r.Trailer.Get("X-Upload-Sum")}
					b.mu.Lock()
					b.got = append(b.got, g)
					b.mu.Unlock()
					out, _ := json.Marshal(g)
					fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"+
						"Content-Length: %d\r\n\r\n%s", len(out), out)
				}
			}(c)
		}
	}()
	host, port, _ := net.SplitHostPort(l.Addr().String())
	var p int
	fmt.Sscanf(port, "%d", &p)
	b.ep = cmn.LbEndPointArg{EpIP: host, EpPort: uint16(p), Weight: 1}
	return b
}

// ckWait waits until the backend has read at least n body bytes of the
// request in progress.
func (b *ckBackend) ckWait(n int64, d time.Duration) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if b.cur.Load() >= n {
			return true
		}
	}
	return false
}

// ckPayload is n bytes that are not all alike, and their SHA-256.
func ckPayload(n int) ([]byte, string) {
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(i*7 + i/251)
	}
	s := sha256.Sum256(p)
	return p, hex.EncodeToString(s[:])
}

// ckChunks frames p as chunks of at most size bytes (no last chunk).
func ckChunks(p []byte, size int) []byte {
	var b bytes.Buffer
	for len(p) > 0 {
		n := min(size, len(p))
		fmt.Fprintf(&b, "%x\r\n", n)
		b.Write(p[:n])
		b.WriteString("\r\n")
		p = p[n:]
	}
	return b.Bytes()
}

func ckHead(path, ctype string, extra string) string {
	return "POST " + path + " HTTP/1.1\r\nHost: " + upTestHost + "\r\n" +
		"Content-Type: " + ctype + "\r\nTransfer-Encoding: chunked\r\n" + extra + "\r\n"
}

func ckRead(t *testing.T, br *bufio.Reader, what string) ckGot {
	t.Helper()
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("%s: no answer: %v", what, err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("%s: got %d %s, want the backend's 200", what, resp.StatusCode, body)
	}
	var g ckGot
	if err := json.Unmarshal(body, &g); err != nil {
		t.Fatalf("%s: the answer %q is not the backend's: %v", what, body, err)
	}
	return g
}

// TestH1ChunkedUploadStream: an HTTP/1.1 upload with a chunked body that
// needs no inspection (not JSON, not a form) is relayed to its backend as it
// arrives, whatever its size, as a Content-Length upload is. It used to be
// held until its last chunk, and one larger than the 1 MiB request buffer
// was cut near 972 KB with no answer. After it the connection carries the
// next request. A chunked request whose last chunk comes in its first read,
// and a chunked JSON body, keep their own paths.
func TestH1ChunkedUploadStream(t *testing.T) {
	if mh.zr == nil || mh.dpEbpf == nil {
		t.Skip("loxinet harness not initialized (run the whole package as root)")
	}
	upTestCert(t)
	for _, tc := range []struct {
		name  string
		port  uint16
		https bool
	}{{"http", 28486, false}, {"https", 28488, true}} {
		t.Run(tc.name, func(t *testing.T) {
			_, rootEp, rootSeen := eppTestBackendSeen(t, "root")
			up := ckTestBackend(t)
			for _, r := range []struct {
				path string
				ep   cmn.LbEndPointArg
			}{{"/", rootEp}, {"/upload", up.ep}} {
				s := upServ(tc.port, r.path, tc.https)
				if _, err := eppTestAddRule(s, []cmn.LbEndPointArg{r.ep}); err != nil {
					t.Fatalf("add %s: %v", r.path, err)
				}
				t.Cleanup(func() { eppTestDeleteRule(s) })
			}
			c, br := upDial(t, tc.port, tc.https)
			c.SetDeadline(time.Now().Add(30 * time.Second))

			// 4 MiB in 64 KiB chunks. The backend reads the first 256 KiB
			// before the client sends any more: the body is relayed as it
			// comes, not held until its end.
			big, bigSum := ckPayload(4 << 20)
			first := 256 << 10
			if _, err := io.WriteString(c, ckHead("/upload/big", "application/octet-stream", "")); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Write(ckChunks(big[:first], 64<<10)); err != nil {
				t.Fatal(err)
			}
			if !up.ckWait(int64(first), 5*time.Second) {
				t.Fatalf("the backend read %d of the first %d body bytes; the gateway held the "+
					"chunked body instead of relaying it", up.cur.Load(), first)
			}
			if _, err := c.Write(append(ckChunks(big[first:], 64<<10), "0\r\n\r\n"...)); err != nil {
				t.Fatalf("sending the rest of the 4 MiB body: %v", err)
			}
			g := ckRead(t, br, "4 MiB chunked upload")
			if g.Path != "/upload/big" || g.Bytes != int64(len(big)) || g.Sum != bigSum || !g.Chunked {
				t.Fatalf("4 MiB chunked upload: the backend got %+v, want %d chunked bytes with sha256 %s",
					g, len(big), bigSum)
			}

			// On the same connection: 2 MiB of multipart with a trailer, then
			// the next request. Both are answered, in order, each by what it
			// is. The rules of this listener route each request, so a request
			// sent in the write that ends the upload would be refused
			// (TestH1PipelinedReadOnRoutingListener); on a listener with one
			// rule that takes every request it is answered
			// (TestH1KeepAliveCatchAllRule).
			mid, midSum := ckPayload(2 << 20)
			head := ckHead("/upload/mid", "multipart/form-data; boundary=x", "Trailer: X-Upload-Sum\r\n")
			tail := "0\r\nX-Upload-Sum: " + midSum + "\r\n\r\n"
			if _, err := c.Write(append(append([]byte(head), ckChunks(mid, 100<<10)...), tail...)); err != nil {
				t.Fatal(err)
			}
			g = ckRead(t, br, "2 MiB chunked upload with a trailer")
			if g.Path != "/upload/mid" || g.Bytes != int64(len(mid)) || g.Sum != midSum || g.Trailer != midSum {
				t.Fatalf("2 MiB chunked upload: the backend got %+v, want %d bytes, sha256 and trailer %s",
					g, len(mid), midSum)
			}
			io.WriteString(c, "GET /upload/next HTTP/1.1\r\nHost: "+upTestHost+"\r\n\r\n")
			if g = ckRead(t, br, "the request after the upload"); g.Path != "/upload/next" || g.Bytes != 0 {
				t.Fatalf("the request after the upload was answered %+v, want GET /upload/next", g)
			}

			// A chunked request whose last chunk is in the same write as its
			// headers, and a chunked JSON body: each reaches the backend whole.
			small := "hello, chunked"
			io.WriteString(c, ckHead("/upload/small", "text/plain", "")+
				string(ckChunks([]byte(small), 5))+"0\r\n\r\n")
			if g = ckRead(t, br, "small chunked request"); g.Path != "/upload/small" || g.Bytes != int64(len(small)) {
				t.Fatalf("small chunked request: the backend got %+v, want %d bytes", g, len(small))
			}
			js := []byte(`{"model":"m","prompt":"` + strings.Repeat("x", 1500<<10) + `"}`)
			jsSum := sha256.Sum256(js)
			io.WriteString(c, ckHead("/upload/json", "application/json", ""))
			if _, err := c.Write(append(ckChunks(js, 64<<10), "0\r\n\r\n"...)); err != nil {
				t.Fatal(err)
			}
			if g = ckRead(t, br, "1.5 MiB chunked JSON"); g.Bytes != int64(len(js)) || g.Sum != hex.EncodeToString(jsSum[:]) {
				t.Fatalf("1.5 MiB chunked JSON: the backend got %+v, want %d bytes", g, len(js))
			}

			rootSeen.mu.Lock()
			rootHits := rootSeen.hits
			rootSeen.mu.Unlock()
			if rootHits != 0 {
				t.Fatalf("the / backend got %d requests: body bytes were parsed as requests", rootHits)
			}
		})
	}
}
