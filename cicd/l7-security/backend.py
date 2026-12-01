#!/usr/bin/env python3
"""backend.py <port> <mode>: a backend that records what reached it.

  full      an HTTP/1.1 backend that frames a request by Transfer-Encoding
            when it is present and by Content-Length otherwise, answers
            Expect: 100-continue with 100 first, answers GET /stream with a
            chunked body of 6 parts 0.5 s apart and every other request with
            200 and a small body. It closes a connection after an answer to a
            request that says Connection: close, and after 5 s idle.
  rawclose  reads the first bytes of a connection, whatever they are, and
            closes it without writing (a non-HTTP server).

Writes one JSON line per request to /tmp/l7sec-<port>.events:
  {"conn":n,"req":k,"line":"<method> <path>","x_smuggled":"...","xff":"..."}
and, in rawclose mode, {"conn":n,"raw":true,"bytes":N} per connection that
sent bytes. Never records a body."""
import json, socket, sys, threading, time
PORT = int(sys.argv[1]); MODE = sys.argv[2]; EV = "/tmp/l7sec-%d.events" % PORT
lock = threading.Lock(); n = [0]


def ev(d):
    with lock, open(EV, "a") as f:
        f.write(json.dumps(d) + "\n")


def serve(c, conn):
    buf = b""; k = 0
    c.settimeout(5)
    try:
        if MODE == "rawclose":
            d = c.recv(65536)
            if d:
                ev({"conn": conn, "raw": True, "bytes": len(d)})
            return
        while True:
            while b"\r\n\r\n" not in buf:
                d = c.recv(65536)
                if not d: return
                buf += d
            head, buf = buf.split(b"\r\n\r\n", 1)
            lines = head.split(b"\r\n"); cl = 0; xs = ""; te = False; rclose = False; xff = ""
            for l in lines[1:]:
                kk, _, v = l.partition(b":")
                kk = kk.strip().lower()
                if kk == b"content-length": cl = int(v.strip() or 0)
                if kk == b"transfer-encoding": te = True
                if kk == b"x-forwarded-for": xff = v.strip().decode(errors="replace")
                if kk == b"connection" and v.strip().lower() == b"close": rclose = True
                if kk == b"x-smuggled": xs = v.strip().decode(errors="replace")
            if any(l.lower().startswith(b"expect:") and b"100-continue" in l.lower() for l in lines[1:]):
                c.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
            if te:
                while True:
                    while b"\r\n" not in buf:
                        d = c.recv(65536)
                        if not d: return
                        buf += d
                    szl, buf = buf.split(b"\r\n", 1)
                    sz = int(szl.split(b";")[0], 16)
                    while len(buf) < sz + 2:
                        d = c.recv(65536)
                        if not d: return
                        buf += d
                    buf = buf[sz + 2:]
                    if sz == 0: break
            else:
                while len(buf) < cl:
                    d = c.recv(65536)
                    if not d: break
                    buf += d
                buf = buf[cl:]
            k += 1
            parts = lines[0].decode(errors="replace").split(" ")
            ev({"conn": conn, "req": k, "line": " ".join(parts[:2]), "x_smuggled": xs, "xff": xff})
            if parts[1:2] == ["/stream"]:
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
                for i in range(6):
                    chunk = b"data: part %d\n\n" % i
                    c.sendall(b"%x\r\n" % len(chunk) + chunk + b"\r\n")
                    time.sleep(0.5)
                c.sendall(b"0\r\n\r\n")
                continue
            body = b'{"ok":true}'
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n%s\r\n"
                      % (len(body), b"Connection: close\r\n" if rclose else b"") + body)
            if rclose:
                return
    except (OSError, socket.timeout, ValueError):
        return
    finally:
        c.close()


s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", PORT)); s.listen(64); open(EV, "w").close()
while True:
    c, _ = s.accept(); n[0] += 1
    threading.Thread(target=serve, args=(c, n[0]), daemon=True).start()
