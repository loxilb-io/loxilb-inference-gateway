#!/usr/bin/env python3
"""backend.py <port> <mode>: a backend that records what reached it.

  full      an HTTP/1.1 backend that frames a request by Transfer-Encoding
            when it is present and by Content-Length otherwise, answers
            Expect: 100-continue with 100 first, answers GET /stream with a
            chunked body of 6 parts 0.5 s apart, GET /big (or any request with X-Big) with 8 MiB, and every
            other request with 200 and a small body (after X-Hold seconds when the request
            carries X-Hold: <seconds>). It closes a connection after an answer to a
            request that says Connection: close, and after 5 s idle.
  rawclose  reads the first bytes of a connection, whatever they are, and
            closes it without writing (a non-HTTP server).
  h2        an HTTP/2 prior-knowledge (h2c) backend that answers every
            request with 200 and records it as full does.

Writes one JSON line per request to /tmp/l7sec-<port>.events:
  {"conn":n,"req":k,"line":"<method> <path>","x_smuggled":"...","xff":"...",
   "xfp":"...","xfh":"...","n_xff":N,"n_xfp":N,"n_xfh":N,"bsum":"..."}
(xff, xfp, xfh: the last line of the name; n_*: how many lines had it;
bsum: the first 16 hex digits of the body's SHA-256, chunk framing removed)
and, in rawclose mode, {"conn":n,"raw":true,"bytes":N} per connection that
sent bytes. Never records a body."""
import hashlib, json, socket, sys, threading, time
PORT = int(sys.argv[1]); MODE = sys.argv[2]; EV = "/tmp/l7sec-%d.events" % PORT
if MODE == "h2":  # fails here, before the port listens, when python h2 is missing
    import h2.config, h2.connection, h2.events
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
            host = ""; seq = ""; cookie = ""; xak = False; xau = False; hold = 0.0; xfh = ""; big = False
            xfp = ""; nf = {b"x-forwarded-for": 0, b"x-forwarded-proto": 0, b"x-forwarded-host": 0}
            for l in lines[1:]:
                kk, _, v = l.partition(b":")
                kk = kk.strip().lower()
                if kk in nf: nf[kk] += 1
                if kk == b"content-length": cl = int(v.strip() or 0)
                if kk == b"transfer-encoding": te = True
                if kk == b"x-forwarded-for": xff = v.strip().decode(errors="replace")
                if kk == b"x-forwarded-proto": xfp = v.strip().decode(errors="replace")
                if kk == b"x-forwarded-host": xfh = v.strip().decode(errors="replace")
                if kk == b"host" and not host: host = v.strip().decode(errors="replace")
                if kk == b"x-seq": seq = v.strip().decode(errors="replace")
                if kk == b"cookie": cookie = v.strip().decode(errors="replace")
                if kk == b"x-api-key": xak = True
                if kk.startswith(b"x-auth-"): xau = True
                if kk == b"connection" and v.strip().lower() == b"close": rclose = True
                if kk == b"x-smuggled": xs = v.strip().decode(errors="replace")
                if kk == b"x-hold": hold = float(v.strip() or 0)
                if kk == b"x-big": big = True
            if any(l.lower().startswith(b"expect:") and b"100-continue" in l.lower() for l in lines[1:]):
                c.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
            body = b""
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
                    body += buf[:sz]; buf = buf[sz + 2:]
                    if sz == 0: break
            else:
                while len(buf) < cl:
                    d = c.recv(65536)
                    if not d: break
                    buf += d
                body = buf[:cl]; buf = buf[cl:]
            k += 1
            parts = lines[0].decode(errors="replace").split(" ")
            ev({"conn": conn, "req": k, "line": " ".join(parts[:2]), "x_smuggled": xs, "xff": xff,
                "host": host, "seq": seq, "cookie": cookie, "x_api_key": xak, "x_auth": xau, "xfh": xfh,
                "xfp": xfp, "n_xff": nf[b"x-forwarded-for"], "n_xfp": nf[b"x-forwarded-proto"],
                "n_xfh": nf[b"x-forwarded-host"], "bsum": hashlib.sha256(body).hexdigest()[:16]})
            if parts[1:2] == ["/stream"]:
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
                for i in range(6):
                    chunk = b"data: part %d\n\n" % i
                    c.sendall(b"%x\r\n" % len(chunk) + chunk + b"\r\n")
                    time.sleep(0.5)
                c.sendall(b"0\r\n\r\n")
                continue
            if hold: time.sleep(hold)
            body = b'{"ok":true}' if parts[1:2] != ["/big"] and not big else b"x" * (8 << 20)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n%s\r\n"
                      % (len(body), b"Connection: close\r\n" if rclose else b"") + body)
            if rclose:
                return
    except (OSError, socket.timeout, ValueError):
        return
    finally:
        c.close()


def serve_h2(c, conn):
    h = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False, header_encoding=None))
    h.initiate_connection(); c.sendall(h.data_to_send()); c.settimeout(5)
    streams = {}; k = 0
    try:
        while True:
            d = c.recv(65536)
            if not d: return
            for e in h.receive_data(d):
                if isinstance(e, h2.events.RequestReceived):
                    streams[e.stream_id] = [e.headers, b""]
                    if not e.stream_ended: continue
                elif isinstance(e, h2.events.DataReceived):
                    if e.stream_id in streams: streams[e.stream_id][1] += e.data
                    h.acknowledge_received_data(len(e.data), e.stream_id); continue
                elif not isinstance(e, h2.events.StreamEnded):
                    continue
                st = streams.pop(e.stream_id, None)
                if st is None: continue
                k += 1; hd = {}; nf = {b"x-forwarded-for": 0, b"x-forwarded-proto": 0, b"x-forwarded-host": 0}
                for name, v in st[0]:
                    name = name.lower()
                    if name in nf: nf[name] += 1
                    hd[name] = v.decode(errors="replace")
                ev({"conn": conn, "req": k, "line": "%s %s" % (hd.get(b":method", ""), hd.get(b":path", "")),
                    "xff": hd.get(b"x-forwarded-for", ""), "xfp": hd.get(b"x-forwarded-proto", ""),
                    "xfh": hd.get(b"x-forwarded-host", ""), "host": hd.get(b":authority", hd.get(b"host", "")),
                    "seq": hd.get(b"x-seq", ""), "n_xff": nf[b"x-forwarded-for"], "n_xfp": nf[b"x-forwarded-proto"],
                    "n_xfh": nf[b"x-forwarded-host"], "bsum": hashlib.sha256(st[1]).hexdigest()[:16]})
                body = b'{"ok":true}'
                h.send_headers(e.stream_id, [(b":status", b"200"), (b"content-length", str(len(body)).encode())])
                h.send_data(e.stream_id, body, end_stream=True)
            out = h.data_to_send()
            if out: c.sendall(out)
    except Exception:  # noqa: BLE001 - a reset or a timeout ends the connection
        return
    finally:
        c.close()


s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", PORT)); s.listen(64); open(EV, "w").close()
while True:
    c, _ = s.accept(); n[0] += 1
    threading.Thread(target=serve_h2 if MODE == "h2" else serve, args=(c, n[0]), daemon=True).start()
