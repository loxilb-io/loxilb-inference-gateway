#!/usr/bin/env python3
"""mock_backend.py - an HTTP/1.1 backend for the backend-pool scenario.

It numbers the connections it accepts and writes one receipt per request:
request id, endpoint name, connection number, status, "key": the first
12 hex digits of the SHA-256 of an X-Api-Key header that arrived, and
"bearer": the same of an Authorization header, "body": the same of the
request's body (of a chunked one without its chunk lines), and "objective" and "fairness": the x-llm-d-inference-objective and
x-llm-d-inference-fairness-id headers that arrived, "auth_tenant" and
"priority": the X-Auth-Tenant and X-Vllm-Priority ones. Bytes that are no HTTP
request leave a line with "event": "bad" and the request id "-" ("-cut" when the
connection was then closed with nothing written). A second line, with
"event": "head", is written when a request's head has been read, before its
body: a request that never completes still shows which connection it came in
on. It records no other request text. Every accepted connection is also
written, with its number and its peer's address, to <receipts-file>.conns: a
connection that never carries a request shows there (a control request
comes from 127.0.0.1). When a connection has ended, its number and the time
(seconds since the epoch) are written to <receipts-file>.ends.

Usage: mock_backend.py <name> <port> <receipts-file> [--ppv2] [--tls <crt> <key>]
  --ppv2   every connection opens with a PROXY protocol v2 header; its source
           address is written into the receipts of that connection ("pp2")
  --tls    serve TLS with that certificate

A GET of any other path than the control's is a request like a POST: it
leaves receipts and is answered, delayed or cut as one.

A request whose JSON body says "stream": true is answered as a stream
(text/event-stream, chunked): three events, each with the request id,
endpoint name and connection number, then a last event and "data: [DONE]".
Before the last event it waits as long as the X-Mock-Stream-Ms header says,
and it reports its token usage (11 prompt, 7 completion) in an event of its
own only when the body that arrived asks for it
(stream_options.include_usage). Its receipt carries "stream": true.

Request headers of the HOLD rows: X-Mock-Tick (the stream sends an event every
100 ms while it waits, so a backend connection that was closed is noticed),
X-Mock-Close (the answer says "Connection: close"), X-Mock-End-Ms (the answer
does not say so, and the connection is closed that long after it), X-Mock-Pad
(that many bytes more in the answer), X-Mock-Usage (the JSON answer reports
the token usage a stream reports).

Control (GET, answered on the same port):
  /health                  200
  /admin/close/<n>         the next <n> answers carry "Connection: close" and
                           the backend closes the connection after them
  /admin/delay/<ms>/<n>    the next <n> answers wait <ms> first
  /admin/idleclose/<ms>    close a connection that is idle for <ms> (0: never)
  /admin/cut/<n>           the next <n> requests are read whole and their
                           connection is closed with no answer; bytes that
                           are no HTTP request count as one
  /admin/rst/<n>           the next <n> requests are read whole and their
                           connection is reset (RST) with no answer
  /admin/reset             clear the five above
  /admin/unlisten/<ms>     close the listening socket for <ms>, then listen
                           again: a connect is refused meanwhile, and the
                           connections already accepted go on
"""
import hashlib
import json
import os
import socket
import ssl
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NAME = sys.argv[1]
PORT = int(sys.argv[2])
RECEIPTS = sys.argv[3]
PPV2 = "--ppv2" in sys.argv
TLS_CTX = None
if "--tls" in sys.argv:
    i = sys.argv.index("--tls")
    TLS_CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    TLS_CTX.load_cert_chain(sys.argv[i + 1], sys.argv[i + 2])
PP2_SIG = b"\r\n\r\n\x00\r\nQUIT\n"

lock = threading.Lock()
arms = {"close": 0, "delay": [], "idleclose": 0, "cut": 0, "rst": 0}
conns = [0]
unlisten = [0]


def record(rec):
    line = json.dumps(rec)
    with lock:
        with open(RECEIPTS, "a") as f:
            f.write(line + "\n")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        with lock:
            conns[0] += 1
            self.conn_no = conns[0]
            idle = arms["idleclose"]
            with open(RECEIPTS + ".conns", "a") as f:
                f.write(json.dumps({"conn": self.conn_no, "peer": self.client_address[0]}) + "\n")
        self.pp2 = None
        if PPV2:
            # the header comes before anything else, TLS included
            head = self.request.recv(16, socket.MSG_WAITALL)
            if len(head) == 16 and head[:12] == PP2_SIG:
                addr = self.request.recv(int.from_bytes(head[14:16], "big"), socket.MSG_WAITALL)
                self.pp2 = socket.inet_ntoa(addr[:4]) if len(addr) >= 12 else "?"
            else:
                self.pp2 = "missing"
        if TLS_CTX is not None:
            self.request = TLS_CTX.wrap_socket(self.request, server_side=True)
        super().setup()
        self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if idle:
            self.connection.settimeout(idle / 1000.0)

    def finish(self):
        with lock:
            with open(RECEIPTS + ".ends", "a") as f:
                f.write(json.dumps({"conn": self.conn_no, "end": time.time()}) + "\n")
        super().finish()

    def log_message(self, fmt, *args):
        pass

    def send_error(self, *args, **kwargs):
        # bytes that are no HTTP request: which connection they came in on
        with lock:
            cut = arms["cut"] > 0
            if cut:
                arms["cut"] -= 1
        record({"rid": "-cut" if cut else "-", "ep": NAME, "conn": self.conn_no, "event": "bad"})
        if cut:
            self.close_connection = True
            return
        super().send_error(*args, **kwargs)

    def _send(self, code, body, close=False, session=None, key=None):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if session:
            self.send_header("X-Session-Id", session)
        if key:
            self.send_header("X-Api-Key", key)
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(body)

    def _stream(self, rec, hold_ms, usage, close=False, tick=False):
        """the answer as a stream of events, each a chunk of its own"""
        def event(d):
            ev = b"data: " + (d if isinstance(d, bytes) else json.dumps(d).encode()) + b"\n\n"
            self.wfile.write(b"%x\r\n%s\r\n" % (len(ev), ev))
            self.wfile.flush()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Transfer-Encoding", "chunked")
        if close:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        for i in range(3):
            event(dict(rec, choices=[{"index": 0, "delta": {"content": "t%d" % i}}]))
        end = time.time() + hold_ms / 1000.0
        while tick and time.time() < end:
            event({"choices": [{"index": 0, "delta": {"content": "."}}]})
            time.sleep(0.1)
        if hold_ms and not tick:
            time.sleep(hold_ms / 1000.0)
        event({"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
        if usage:
            event({"choices": [], "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}})
        event(b"[DONE]")
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()

    def do_GET(self):
        parts = self.path.strip("/").split("/")
        if parts[0] not in ("health", "admin"):
            return self.do_POST()
        with lock:
            if parts == ["health"]:
                pass
            elif len(parts) == 3 and parts[:2] == ["admin", "close"]:
                arms["close"] = int(parts[2])
            elif len(parts) == 4 and parts[:2] == ["admin", "delay"]:
                arms["delay"] += [int(parts[2])] * int(parts[3])
            elif len(parts) == 3 and parts[:2] == ["admin", "idleclose"]:
                arms["idleclose"] = int(parts[2])
            elif len(parts) == 3 and parts[:2] == ["admin", "cut"]:
                arms["cut"] = int(parts[2])
            elif len(parts) == 3 and parts[:2] == ["admin", "rst"]:
                arms["rst"] = int(parts[2])
            elif len(parts) == 3 and parts[:2] == ["admin", "unlisten"]:
                unlisten[0] = int(parts[2])
            elif parts == ["admin", "reset"]:
                arms.update(close=0, delay=[], idleclose=0, cut=0, rst=0)
            else:
                return self._send(404, b"{}")
        return self._send(200, b"{}")

    def do_POST(self):
        rid = self.headers.get("X-Request-Id", "-")
        rec = {"rid": rid, "ep": NAME, "conn": self.conn_no}
        if self.pp2 is not None:
            rec["pp2"] = self.pp2
        if self.headers.get("X-Api-Key") is not None:
            rec["key"] = hashlib.sha256(self.headers["X-Api-Key"].encode()).hexdigest()[:12]
        for field, name in (("objective", "x-llm-d-inference-objective"), ("fairness", "x-llm-d-inference-fairness-id"),
                            ("auth_tenant", "X-Auth-Tenant"), ("priority", "X-Vllm-Priority")):
            if self.headers.get(name) is not None:
                rec[field] = self.headers[name]
        if self.headers.get("Authorization") is not None:
            rec["bearer"] = hashlib.sha256(self.headers["Authorization"].encode()).hexdigest()[:12]
        record(dict(rec, event="head"))
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n) if n else b""
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            n = 1              # not whole before its last chunk
            while True:
                try:
                    size = int(self.rfile.readline().split(b";")[0], 16)
                except ValueError:
                    break
                part = self.rfile.read(size)
                if len(part) < size or not self.rfile.readline():
                    break
                body += part
                if size == 0:
                    n = 0
                    break
            n += len(body)
        if len(body) < n:
            self.close_connection = True
            return
        rec["body"] = hashlib.sha256(body).hexdigest()[:12]
        with lock:
            cut = arms["cut"] > 0
            if cut:
                arms["cut"] -= 1
            rst = not cut and arms["rst"] > 0
            if rst:
                arms["rst"] -= 1
        if cut:
            record(dict(rec, status=-1))
            self.close_connection = True
            return
        if rst:
            record(dict(rec, status=-1, event="rst"))
            self.close_connection = True
            # closed here and not by the server, which would send a FIN first
            self.connection.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            os.close(self.connection.detach())
            return
        with lock:
            close = arms["close"] > 0
            if close:
                arms["close"] -= 1
            delay = arms["delay"].pop(0) if arms["delay"] else 0
        close = close or self.headers.get("X-Mock-Close") is not None
        # X-Mock-Delay-Ms: this request's answer waits that long first
        delay = delay or int(self.headers.get("X-Mock-Delay-Ms", "0") or 0)
        if delay:
            time.sleep(delay / 1000.0)
        try:
            asked = json.loads(body) if body else {}
        except ValueError:
            asked = {}
        if isinstance(asked, dict) and asked.get("stream") is True:
            opts = asked.get("stream_options")
            rec["stream"] = True
            try:
                self._stream(rec, int(self.headers.get("X-Mock-Stream-Ms", "0") or 0),
                             isinstance(opts, dict) and opts.get("include_usage") is True, close=close,
                             tick=self.headers.get("X-Mock-Tick") is not None)
                record(dict(rec, status=200))
            except OSError:
                record(dict(rec, status=0))
                self.close_connection = True
            return
        try:
            # X-Issue-Session: the answer names that session (X-Session-Id);
            # X-Mock-Answer-Key: the answer carries that value as X-Api-Key
            ans = dict(rec)
            if self.headers.get("X-Mock-Usage"):
                ans["usage"] = {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18}
            if self.headers.get("X-Mock-Pad"):
                ans["pad"] = "x" * int(self.headers["X-Mock-Pad"])
            self._send(200, json.dumps(ans).encode(), close=close,
                       session=self.headers.get("X-Issue-Session"),
                       key=self.headers.get("X-Mock-Answer-Key"))
            record(dict(rec, status=200))
            if self.headers.get("X-Mock-End-Ms"):
                time.sleep(int(self.headers["X-Mock-End-Ms"]) / 1000.0)
                self.close_connection = True
        except OSError:
            record(dict(rec, status=0))
            self.close_connection = True


class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 256

    def handle_error(self, request, client_address):
        pass  # a peer that leaves mid-request is part of the scenario


if __name__ == "__main__":
    srv = Server(("0.0.0.0", PORT), Handler)
    srv.timeout = 0.05
    while True:
        srv.handle_request()
        with lock:
            ms, unlisten[0] = unlisten[0], 0
        if ms:
            srv.socket.close()
            time.sleep(ms / 1000.0)
            srv.socket = socket.socket(srv.address_family, srv.socket_type)
            srv.server_bind()
            srv.server_activate()
