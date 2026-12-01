#!/usr/bin/env python3
"""client.py <vip> <port> <case> [plain|tls12|tls13]: one case on one
connection; prints one JSON line with the status of every HTTP answer read,
whether the gateway closed the connection, and the case's own fields. Never
records a body.

Cases:
  dup_cl, obs_fold, bad_chunk, te_cl, cl_te, clte_admin
                     one request the gateway cannot frame
  ka_admin           GET /allowed, its answer, then GET /admin on the same
                     connection
  nonhttp            bytes that are not HTTP from the first one
  stream_malformed   GET /stream, then an unframeable request 0.8 s later,
                     while the streamed answer is owed
  window:<bad|deny>:<same|nodelay|300ms>:<limit_s>
                     GET /stream; 0.8 s later a refused request (bad: one
                     the gateway cannot frame; deny: GET /admin, the policy's
                     REJECT) and a valid GET /window, in the same write, in a
                     second write at once, or 300 ms later; reads until the
                     close or <limit_s>
  xff_ka             two requests on one connection, each with a
                     client-written X-Forwarded-For
"""
import json, socket, ssl, sys, time
vip, port, case = sys.argv[1], int(sys.argv[2]), sys.argv[3]
mode = sys.argv[4] if len(sys.argv) > 4 else "plain"
H = "Host: app.example\r\n"


def conn():
    s = socket.create_connection((vip, port), timeout=10)
    if mode != "plain":
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        v = ssl.TLSVersion.TLSv1_2 if mode == "tls12" else ssl.TLSVersion.TLSv1_3
        ctx.minimum_version = v; ctx.maximum_version = v; ctx.set_alpn_protocols(["http/1.1"])
        s = ctx.wrap_socket(s, server_hostname="app.example")
    return s


def drain(s, wait):
    s.settimeout(0.3); got = b""; t = time.time() + wait; closed = False
    while time.time() < t:
        try:
            d = s.recv(65536)
            if not d: closed = True; break
            got += d
        except socket.timeout: pass
        except (ConnectionError, ssl.SSLError): closed = True; break
    return got, closed


def stat(got):
    return [int(x.split(b" ")[1]) for x in got.split(b"\r\n") if x.startswith(b"HTTP/1.") and len(x.split(b" ")) > 1]


def one(payload, wait=3):
    s = conn(); s.sendall(payload); got, closed = drain(s, wait)
    return {"statuses": stat(got), "closed": closed, "bytes": len(got)}


ONE = {
    "dup_cl": "POST /allowed HTTP/1.1\r\n" + H + "Content-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
    "obs_fold": "GET /allowed HTTP/1.1\r\n" + H + "X-A: a\r\n b\r\n\r\n",
    "bad_chunk": "POST /allowed HTTP/1.1\r\n" + H + "Transfer-Encoding: chunked\r\n\r\nZZ\r\nhello\r\n0\r\n\r\n",
    "te_cl": "POST /allowed HTTP/1.1\r\n" + H + "Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n51\r\nPOST /admin HTTP/1.1\r\n" + H + "X-Smuggled: te-cl\r\nContent-Length: 7\r\n\r\n\r\n0\r\n\r\n",
    "cl_te": "POST /allowed HTTP/1.1\r\n" + H + "Content-Length: 66\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /admin HTTP/1.1\r\n" + H + "X-Smuggled: cl-te\r\n\r\n",
    "clte_admin": "POST /admin HTTP/1.1\r\n" + H + "X-Smuggled: clte-admin\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
}

out = {"case": case, "mode": mode}
if case in ONE:
    out.update(one(ONE[case].encode()))
elif case == "nonhttp":
    out.update(one(b"HELLO-NOT-HTTP \x00\x01\x02\r\n\r\n", 3))
elif case == "stream_malformed":
    s = conn(); s.sendall(("GET /stream HTTP/1.1\r\n" + H + "\r\n").encode())
    first, _ = drain(s, 0.8)
    s.sendall(b"XYZ /admin HTTP/1.1\r\n\r\n")
    rest, closed = drain(s, 5)
    got = first + rest
    out.update({"statuses": stat(got), "parts": got.count(b"data: part"), "terminator": got.endswith(b"0\r\n\r\n"), "closed": closed})
elif case.startswith("window:"):
    _, kind, timing, lim = case.split(":"); lim = float(lim)
    s = conn(); s.sendall(("GET /stream HTTP/1.1\r\n" + H + "\r\n").encode())
    first, _ = drain(s, 0.8)
    bad = b"XYZ /admin HTTP/1.1\r\n\r\n" if kind == "bad" else ("GET /admin HTTP/1.1\r\n" + H + "\r\n").encode()
    win = ("GET /window HTTP/1.1\r\n" + H + "X-Smuggled: window\r\n\r\n").encode()
    tr = time.time()
    try:
        if timing == "same":
            s.sendall(bad + win)
        else:
            s.sendall(bad)
            if timing == "300ms": time.sleep(0.3)
            s.sendall(win)
    except (ConnectionError, ssl.SSLError):
        pass
    rest, closed = drain(s, lim)
    got = first + rest
    out.update({"parts": got.count(b"data: part"), "terminator": b"0\r\n\r\n" in got, "statuses": stat(got),
                "closed": closed, "closed_after_refusal_s": round(time.time() - tr, 1) if closed else None})
elif case == "ka_admin":
    s = conn(); s.sendall(("GET /allowed HTTP/1.1\r\n" + H + "\r\n").encode()); a, _ = drain(s, 1)
    try:
        s.sendall(("GET /admin HTTP/1.1\r\n" + H + "\r\n").encode()); b, closed = drain(s, 1.5)
    except (ConnectionError, ssl.SSLError):
        b, closed = b"", True
    out.update({"statuses": stat(a) + stat(b), "closed": closed})
elif case == "xff_ka":
    F = "X-Forwarded-For: 203.0.113.66\r\n"
    s = conn(); s.sendall(("GET /allowed HTTP/1.1\r\n" + H + F + "X-Smuggled: xff-first\r\n\r\n").encode())
    a, _ = drain(s, 1.5)
    s.sendall(("GET /allowed HTTP/1.1\r\n" + H + F + "X-Smuggled: xff-second\r\n\r\n").encode())
    b, closed = drain(s, 1.5)
    out.update({"statuses": stat(a) + stat(b), "closed": closed})
else:
    sys.exit("unknown case " + case)
print(json.dumps(out))
