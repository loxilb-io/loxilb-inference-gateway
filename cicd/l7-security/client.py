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
  a_then_bad         one write holding a complete GET /allowed and a request
                     the gateway cannot frame
  sweep:<row>:<events,...>
                     the row's request head sent whole once, then cut at every
                     byte offset of the head into two writes 30 ms apart; each
                     answer and what the backends recorded for it (by its X-Seq)
                     must equal the whole send's. Reports the offsets that differ.
  bypass:<get|chat>:<pad|line>:<events>
                     request 1 and the first bytes of request 2 (GET /admin,
                     which a PATH REJECT refuses) in one write; 0.5 s later
                     the rest, which alone reads as an allowed request (pad)
                     or completes request 2's request line (line). Reports
                     whether request 2 reached a backend.
  sseend:<events>    GET /stream; while it streams, the first bytes of GET
                     /admin; after its end, the rest (alone: GET /ok)
  ferr_body:<nonhttp|badhead>:<path>:<events>
                     a read the framer refuses, then a POST whose body comes
                     in a later read, then GET /ok
  kept429:<events>   a held request fills a ceiling of one; a second
                     connection's chat request, its body in two reads, is
                     refused 429 with the connection kept; then a chat
                     request on that connection after the hold ends
  legit:<cont100|bodyreads|chunked>:<get|chat>:<events>
                     a request whose later reads begin inside it (after
                     100-continue, a body in three reads, a chunked body in
                     three reads), then a second request on the connection
  parked:<events>    a held request fills a ceiling of one with a queue of
                     one; a second connection's chat request, its body in two
                     reads, waits, resumes, is answered; then a second request
  hrow:<row>:<events>
                     one request of the HROWS table on its own connection; a
                     '|' in the row marks where a second write begins (30 ms
                     later). {TOK} is the token in .l7tok next to this file.
                     Reports the answers and what each backend recorded.
  queued:<twohost|unframeable|reject>:<events>[:chat]
                     a client with a 4 KB receive buffer asks for an 8 MiB
                     answer and reads nothing for 5 s, then sends request 2
                     (two Host lines; a request the gateway cannot frame; GET
                     /admin under a REJECT); reports whether request 1's body
                     arrived whole and where a second status line landed
  keptseq:<sep|same|samepart|sametail|tail>:<events>
                     a holder fills a ceiling of one; request 1 is refused
                     429 and request 2 follows in the named form; request 3
                     at 6 s. Statuses with their times, the close, and which
                     requests reached a backend
  slowbody:<wait>    a POST whose 40-byte body comes one byte every 0.25 s
  capowed2:<later|same>:<events>
                     request 1 held 3 s at the backend under a ceiling of
                     one; request 2 on the same connection is sent while
                     request 1's answer is owed, then a request on another
  hdclk:a:<offset>:<events>
                     head A over 2.5 s; the read that ends it begins head B,
                     which ends 1 s later (deadline 3 s)
  fill97:<0|1>       a head that stops at 97% of the 1 MiB buffer; with 1,
                     one more byte a second; when the connection ends
  heldans:<twohost|unframeable|reject>[+split]:<events>
                     request 1's 8 MiB answer starts after 5 s; 0.5 s in,
                     request 2 is refused (with +split, its first 20 bytes
                     come 0.5 s before the rest); reports whether request 1's
                     body arrived whole and where a second status line landed
  heldpost:<reject|twohost>:<events>
                     request 1 held at the backend (X-Hold: 3); 0.5 s later the
                     head of a POST whose declared body is never sent (POST
                     /admin under a PATH REJECT, or two Host lines); reports
                     every status the client got, in order
  h2trickle:<interval_s>:<wait>
                     an HTTP/2 header block whose CONTINUATION frames come one
                     byte at a time, never ending; when the connection ends
  pairhost:<get|chat>:<events>
                     a valid request and one with two Host lines in one write
  stick:<row>:<n>:<events>
                     <n> connections, each GET /ok with the row's header
                     line; reports how many backends took them
  ff:<form>[:clean]  requests whose heads carry client-written
                     X-Forwarded-For (two lines), -Proto and -Host (none
                     with clean), in the named form (FF_FORMS below); reports
                     the answers and fb_sum, the digest the backend records
                     for FB, a body that itself looks like header lines
"""
import json, re, socket, ssl, sys, time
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


def drain(s, wait, mark=b"", at=None):
    """Reads until the close or for wait seconds. at, when given, gets the times at which mark had arrived and the close was seen."""
    s.settimeout(0.3); got = b""; t = time.time() + wait; closed = False
    while time.time() < t:
        try:
            d = s.recv(65536)
            if not d: closed = True; break
            got += d
            if at is not None and mark in got: at.setdefault("mark", time.time())
        except socket.timeout: pass
        except (ConnectionError, ssl.SSLError): closed = True; break
    if at is not None and closed: at["close"] = time.time()
    return got, closed


def stat(got):
    return [int(x.split(b" ")[1]) for x in got.split(b"\r\n") if x.startswith(b"HTTP/1.") and len(x.split(b" ")) > 1]


def stat_all(got):
    """Every status line in got, wherever it starts: an answer whose body has no line end is followed at once by the next status line."""
    return [int(x) for x in re.findall(rb"HTTP/1\.[01] (\d{3}) ", got)]


def one(payload, wait=3):
    s = conn(); s.sendall(payload); got, closed = drain(s, wait)
    return {"statuses": stat(got), "closed": closed, "bytes": len(got)}



def nlines(f):
    try: return sum(1 for _ in open(f))
    except FileNotFoundError: return 0


def records(evs, before):
    new = []
    for f in evs.split(","):
        try:
            for l in list(open(f))[before[f]:]:
                d = json.loads(l); new.append({"line": d.get("line"), "seq": d.get("seq")})
        except FileNotFoundError:
            pass
    return new


def steps(s, plan, wait):
    """Writes each (delay, bytes) of plan on s, then reads until close or wait."""
    for d, b in plan:
        if d: time.sleep(d)
        try: s.sendall(b)
        except (ConnectionError, ssl.SSLError): break
    return drain(s, wait)


def ntag(name):
    return "%s-%d" % (name, int(time.time() * 1000) % 100000000)


CHAT = b'{"model":"rs-model","messages":[{"role":"user","content":"hi"}]}'


def req1(kind, seq):
    if kind == "chat":
        return (b"POST /v1/chat/completions HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s\r\n"
                b"Content-Type: application/json\r\nContent-Length: %d\r\n\r\n" % (seq.encode(), len(CHAT)) + CHAT)
    return b"GET /ok HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s\r\n\r\n" % seq.encode()


# Client-written X-Forwarded-* lines, two of one name and the names in
# three cases; and a body that looks like header lines, which no rewrite
# of a head may touch.
FF_SPOOF = ("X-Forwarded-For: 203.0.113.66\r\nx-forwarded-for: 198.51.100.7\r\n"
            "X-Forwarded-Proto: https\r\nX-FORWARDED-HOST: evil.example\r\n")
FB = b"X-Forwarded-For: 192.0.2.9\r\nHost: body.example\r\n\r\n"


def ff_head(method, path, spoof, extra=""):
    return ("%s %s HTTP/1.1\r\nHost: app.example\r\n%s%s\r\n" % (method, path, spoof, extra)).encode()


def ff_chunked(body):
    return b"%x\r\n%s\r\n%x\r\n%s\r\n0\r\n\r\n" % (10, body[:10], len(body) - 10, body[10:])


ONE = {
    "dup_cl": "POST /allowed HTTP/1.1\r\n" + H + "Content-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
    "obs_fold": "GET /allowed HTTP/1.1\r\n" + H + "X-A: a\r\n b\r\n\r\n",
    "bad_chunk": "POST /allowed HTTP/1.1\r\n" + H + "Transfer-Encoding: chunked\r\n\r\nZZ\r\nhello\r\n0\r\n\r\n",
    "te_cl": "POST /allowed HTTP/1.1\r\n" + H + "Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n51\r\nPOST /admin HTTP/1.1\r\n" + H + "X-Smuggled: te-cl\r\nContent-Length: 7\r\n\r\n\r\n0\r\n\r\n",
    "cl_te": "POST /allowed HTTP/1.1\r\n" + H + "Content-Length: 66\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /admin HTTP/1.1\r\n" + H + "X-Smuggled: cl-te\r\n\r\n",
    "clte_admin": "POST /admin HTTP/1.1\r\n" + H + "X-Smuggled: clte-admin\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
}

out = {"case": case, "mode": mode}
# The rows sent as a pipelined request 2 (plsweep).
ROWS2 = {"hdr": ("/ok", "Host: app.example\r\nX-Smuggled: admin\r\n"),
         "ff": ("/ok", "Host: app.example\r\n" + FF_SPOOF)}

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
    at = {}; rest, closed = drain(s, lim, b"HTTP/1.1 400 ", at)
    got = first + rest
    out.update({"parts": got.count(b"data: part"), "terminator": b"0\r\n\r\n" in got, "statuses": stat(got),
                "closed": closed, "closed_after_refusal_s": round(time.time() - tr, 1) if closed else None,
                "closed_after_400_s": round(at["close"] - at["mark"], 2) if len(at) == 2 else None})
elif case == "ka_admin":
    s = conn(); s.sendall(("GET /allowed HTTP/1.1\r\n" + H + "\r\n").encode()); a, _ = drain(s, 1)
    try:
        s.sendall(("GET /admin HTTP/1.1\r\n" + H + "\r\n").encode()); b, closed = drain(s, 1.5)
    except (ConnectionError, ssl.SSLError):
        b, closed = b"", True
    out.update({"statuses": stat(a) + stat(b), "closed": closed})
elif case == "a_then_bad":
    s = conn(); s.sendall(("GET /allowed HTTP/1.1\r\n" + H + "X-Smuggled: a-first\r\n\r\n").encode() +
                          b"XYZ /admin HTTP/1.1\r\n\r\n")
    got, closed = drain(s, 3)
    out.update({"statuses": stat_all(got), "closed": closed, "bytes": len(got)})
elif case.startswith("sweep:"):
    _, row, evs = case.split(":", 2)
    ROWS = {  # path and headers of the row (Host first unless the row sets it)
        "hdr":       ("/ok", "Host: app.example\r\nX-Smuggled: admin\r\n"),
        "path":      ("/admin", "Host: app.example\r\n"),
        "cookie":    ("/ok", "Host: app.example\r\nCookie: role=admin\r\n"),
        "query":     ("/ok?role=admin", "Host: app.example\r\n"),
        "host":      ("/ok", "Host: admin.example\r\n"),
        "hostroute": ("/ok", "Host: app.example\r\n"),
        "pathroute": ("/admin/x", "Host: app.example\r\n"),
        "xapikey":   ("/ok", "Host: app.example\r\nX-Api-Key: k-should-not-pass\r\n"),
        "identity":  ("/ok", "Host: app.example\r\nX-Auth-User: someone\r\n"),
        "xff":       ("/ok", "Host: app.example\r\nX-Forwarded-For: 203.0.113.66\r\n"),
        "ff":        ("/ok", "Host: app.example\r\n" + FF_SPOOF),
    }
    path, hdrs = ROWS[row]
    FFK = ("xfp", "n_xff", "n_xfp", "n_xfh") if row == "ff" else ()
    def head(seq): return ("GET %s HTTP/1.1\r\n%sX-Seq: %s\r\nConnection: close\r\n\r\n" % (path, hdrs, seq)).encode()
    def send(seq, cut):
        h = head(seq)
        try:
            s = conn()
            if cut: s.sendall(h[:cut]); time.sleep(0.03); s.sendall(h[cut:])
            else: s.sendall(h)
            got, _ = drain(s, 2)
        except (ConnectionError, ssl.SSLError, OSError):
            got = b""
        return stat(got)
    def records(seq):
        out = []
        for f in evs.split(","):
            try:
                for l in open(f):
                    d = json.loads(l)
                    if d.get("seq") == seq:
                        out.append({k: d.get(k) for k in ("line", "host", "x_smuggled", "cookie", "x_api_key", "x_auth", "xff", "xfh") + FFK} | {"be": f})
            except FileNotFoundError:
                pass
        return out
    tag = "%s-%s-%d" % (row, mode, int(time.time() * 1000) % 100000000)  # unique per run of a row
    w = send(tag + "-w", 0); time.sleep(0.3); wr = records(tag + "-w")
    n = len(head(tag + "-o000")); bad_status, bad_backend = [], []
    for k in range(1, n):
        seq = tag + "-o%03d" % k
        st = send(seq, k)
        if st != w: bad_status.append([k, st])
    time.sleep(0.5)
    for k in range(1, n):
        r = records(tag + "-o%03d" % k)
        if r != wr:
            bad_backend.append([k, r[:1]])
    out.update({"row": row, "whole": w, "whole_backend": wr[:1], "offsets": n - 1,
                "status_differs": bad_status[:8], "status_differs_n": len(bad_status),
                "backend_differs": bad_backend[:4], "backend_differs_n": len(bad_backend)})
elif case.startswith("plsweep:"):
    # Request 1 (allowed, kept) and the row's request as a pipelined request 2,
    # first in one write, then with request 2 cut at every byte (the second
    # write 30 ms later). Both answers and both backend records must equal
    # the single write's.
    _, row, evs = case.split(":", 2)
    path, hdrs = ROWS2[row]
    FFK = ("xff", "xfp", "xfh", "n_xff", "n_xfp", "n_xfh") if row == "ff" else ()
    tag = "pl-%s-%s-%d" % (row, mode, int(time.time() * 1000) % 100000000)
    r1 = lambda t: ("GET /ok HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s-1\r\n\r\n" % t).encode()
    r2 = lambda t: ("GET %s HTTP/1.1\r\n%sX-Seq: %s-2\r\nConnection: close\r\n\r\n" % (path, hdrs, t)).encode()
    def send(t, cut):
        a, b = r1(t), r2(t)
        try:
            s = conn()
            if cut: s.sendall(a + b[:cut]); time.sleep(0.03); s.sendall(b[cut:])
            else: s.sendall(a + b)
            got, _ = drain(s, 2)
        except (ConnectionError, ssl.SSLError, OSError):
            got = b""
        return stat_all(got)
    def records(t):
        out_ = []
        for f in evs.split(","):
            try:
                for l in open(f):
                    d = json.loads(l)
                    if d.get("seq") in (t + "-1", t + "-2"):
                        out_.append({k: d.get(k) for k in ("line", "host", "x_smuggled", "cookie") + FFK} | {"n": d["seq"][-1], "be": f})
            except FileNotFoundError:
                pass
        return out_
    w = send(tag + "-w", 0); time.sleep(0.3); wr = records(tag + "-w")
    n = len(r2(tag + "-o000")); bad_status, bad_backend = [], []
    for k in range(1, n):
        st = send(tag + "-o%03d" % k, k)
        if st != w: bad_status.append([k, st])
    time.sleep(0.5)
    for k in range(1, n):
        r = records(tag + "-o%03d" % k)
        if r != wr: bad_backend.append([k, r[:2]])
    out.update({"row": row, "whole": w, "whole_backend": wr, "offsets": n - 1,
                "status_differs": bad_status[:8], "status_differs_n": len(bad_status),
                "backend_differs": bad_backend[:3], "backend_differs_n": len(bad_backend)})
elif case == "h2preface":
    # The HTTP/2 prior-knowledge preface, whole and cut at every byte, then
    # an empty SETTINGS frame: does the gateway answer with an HTTP/2 frame
    # (a SETTINGS frame, type 4), the same for every cut as for the whole?
    pre = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"; settings = b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"
    def h2(cut):
        try:
            s = conn()
            if cut: s.sendall(pre[:cut]); time.sleep(0.03); s.sendall(pre[cut:] + settings)
            else: s.sendall(pre + settings)
            got, _ = drain(s, 1)
        except (ConnectionError, ssl.SSLError, OSError):
            got = b""
        return "h2" if len(got) >= 9 and got[3] == 4 else ("http1" if got.startswith(b"HTTP/1.") else ("closed" if not got else "other"))
    w = h2(0); differ = [[k, r] for k in range(1, len(pre)) for r in [h2(k)] if r != w]
    out.update({"whole": w, "differs": differ, "differs_n": len(differ)})
elif case.startswith("refused_then:"):
    # A read the request framer refuses, then 300 ms later a valid request on
    # the same connection: every answer, the close, and what the backend
    # recorded (request lines, Host, X-Smuggled, key and auth presence).
    _, first, evs = case.split(":", 2)
    tag = "rf-%s-%d" % (first, int(time.time() * 1000) % 100000000)
    firsts = {"nonhttp": b"\x16\x03\x01\x00\x05hello",
              "badhead": b"GET /admin HTTP/1.1\r\nHost: admin.example\r\nX-Smuggled: admin\r\nX-Api-Key: k-refused\r\nNoColon\r\n\r\n"}
    def nlines(f):
        try: return sum(1 for _ in open(f))
        except FileNotFoundError: return 0
    before = {f: nlines(f) for f in evs.split(",")}
    s = conn(); s.sendall(firsts[first]); g1, c1 = drain(s, 0.3)
    if not c1:
        try: s.sendall(("GET /ok HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s\r\nConnection: close\r\n\r\n" % tag).encode())
        except OSError: c1 = True
    g2, c2 = drain(s, 2) if not c1 else (b"", True)
    time.sleep(0.5); new = []
    for f in evs.split(","):
        try:
            for l in list(open(f))[before[f]:]:
                d = json.loads(l)
                new.append({k: d.get(k) for k in ("line", "host", "x_smuggled", "x_api_key", "x_auth", "seq")})
        except FileNotFoundError:
            pass
    out.update({"first": first, "after_first": stat(g1), "closed_after_first": c1,
                "after_second": stat(g2), "closed": c2, "backend": new})
elif case.startswith("slowhead:"):
    # A head sent one byte per second: when the connection ends, and what the
    # client got.
    # slowhead:<wait>[:<send_secs>]: with send_secs, one byte a second for
    # that long, then silence until the close or <wait>.
    parts = case.split(":"); wait = float(parts[1])
    send_secs = float(parts[2]) if len(parts) > 2 else wait
    head = b"GET /ok HTTP/1.1\r\nHost: app.example\r\nX-Slow: " + b"a" * 64
    s = conn(); t0 = time.time(); closed = None; got = b""; i = 0
    s.settimeout(0.05)
    while time.time() - t0 < wait:
        if i < len(head) and time.time() - t0 >= i and i < send_secs:
            try: s.sendall(head[i:i + 1]); i += 1
            except OSError: closed = round(time.time() - t0, 2); break
        try:
            d = s.recv(65536)
            if not d: closed = round(time.time() - t0, 2); break
            got += d
        except socket.timeout: pass
        except (ConnectionError, ssl.SSLError): closed = round(time.time() - t0, 2); break
    out.update({"statuses": stat(got), "closed_secs": closed, "bytes_sent": i})
elif case == "bighead":
    # A head larger than the gateway's 1 MiB receive buffer: what the client
    # gets and when.
    head = b"GET /ok HTTP/1.1\r\nHost: app.example\r\nX-Big: " + b"a" * (1100 * 1024) + b"\r\n\r\n"
    s = conn(); t0 = time.time(); err = None
    try: s.sendall(head)
    except OSError as e: err = type(e).__name__
    got, closed = drain(s, 3)
    out.update({"statuses": stat(got), "closed": closed, "secs": round(time.time() - t0, 2), "send_error": err,
                "body": got.split(b"\r\n\r\n", 1)[-1][:80].decode("latin-1")})
elif case == "pl_crlf":
    # A request and a trailing CRLF in one write: answered at once.
    s = conn(); t0 = time.time()
    s.sendall(b"GET /ok HTTP/1.1\r\nHost: app.example\r\n\r\n\r\n")
    s.settimeout(5); got = b""
    while b"\r\n\r\n" not in got:
        d = s.recv(65536)
        if not d: break
        got += d
    out.update({"statuses": stat(got), "secs": round(time.time() - t0, 2)})
elif case.startswith("pl_incomplete:"):
    # Request 1 and the first bytes of request 2, never completed: what the
    # client gets for request 1, and when the connection ends.
    wait = float(case.split(":")[1])
    s = conn(); t0 = time.time()
    s.sendall(b"GET /ok HTTP/1.1\r\nHost: app.example\r\n\r\nGET /ok HTTP/1.1\r\nHo")
    s.settimeout(0.2); got = b""; first = None; closed = None
    while time.time() - t0 < wait:
        try:
            d = s.recv(65536)
            if not d: closed = round(time.time() - t0, 2); break
            if first is None: first = round(time.time() - t0, 2)
            got += d
        except socket.timeout: pass
        except (ConnectionError, ssl.SSLError): closed = round(time.time() - t0, 2); break
    out.update({"statuses": stat(got), "first_answer_secs": first, "closed_secs": closed})
elif case.startswith("deadline2:"):
    # Request 1 answered; 2 s later the first bytes of request 2 and nothing
    # more: when the connection ends, counted from request 2's first byte.
    wait = float(case.split(":")[1])
    s = conn(); s.sendall(b"GET /ok HTTP/1.1\r\nHost: app.example\r\n\r\n")
    got1, _ = drain(s, 1); time.sleep(1)
    t0 = time.time(); s.sendall(b"GET /ok HTTP/1.1\r\nHo")
    s.settimeout(0.2); closed = None; got = b""
    while time.time() - t0 < wait:
        try:
            d = s.recv(65536)
            if not d: closed = round(time.time() - t0, 2); break
            got += d
        except socket.timeout: pass
        except (ConnectionError, ssl.SSLError): closed = round(time.time() - t0, 2); break
    out.update({"first": stat(got1), "after": stat(got), "closed_after_req2_first_byte": closed})
elif case.startswith("rshape:"):
    # Bytes shaped like a response, sent by a client: what the client gets and
    # what reaches the backend (every new backend record, in order).
    _, v, evs = case.split(":", 2)
    tag = "rs-%s-%d" % (v, int(time.time() * 1000) % 100000000)
    req = ("GET /ok HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s\r\nConnection: close\r\n\r\n" % tag).encode()
    payload = {"cl0": b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
               "cl0_then_req": b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n" + req,
               "nocl_then_req": b"HTTP/1.1 200 OK\r\nX-A: b\r\n\r\n" + req}[v]
    def nlines(f):
        try: return sum(1 for _ in open(f))
        except FileNotFoundError: return 0
    before = {f: nlines(f) for f in evs.split(",")}
    r = one(payload, 3); time.sleep(0.5)
    new = []
    for f in evs.split(","):
        try:
            for l in list(open(f))[before[f]:]:
                d = json.loads(l); new.append({"line": d.get("line"), "seq": d.get("seq"), "be": f})
        except FileNotFoundError:
            pass
    out.update(r); out.update({"variant": v, "backend": new, "request_reached": any(x["seq"] == tag for x in new)})
elif case.startswith("rsfollow:"):
    # Bytes shaped like a response, then a request the listener's policy must
    # refuse (or, with "none", no prefix: the control), in one write or two
    # (30 ms apart). Records what the client gets and whether the refused
    # request reached a backend.
    _, v, path, split, evs = case.split(":", 4)
    tag = "rf-%s-%s-%s-%d" % (v, path.strip("/"), split, int(time.time() * 1000) % 100000000)
    req = ("GET %s HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s\r\nConnection: close\r\n\r\n" % (path, tag)).encode()
    pre = {"none": b"", "cl0": b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
           "nocl": b"HTTP/1.1 200 OK\r\nX-A: b\r\n\r\n"}[v]
    def nlines(f):
        try: return sum(1 for _ in open(f))
        except FileNotFoundError: return 0
    before = {f: nlines(f) for f in evs.split(",")}
    s = conn()
    if split == "two" and pre:
        s.sendall(pre); time.sleep(0.03); s.sendall(req)
    else:
        s.sendall(pre + req)
    got, closed = drain(s, 3); time.sleep(0.5)
    new = []
    for f in evs.split(","):
        try:
            for l in list(open(f))[before[f]:]:
                d = json.loads(l); new.append({"line": d.get("line"), "seq": d.get("seq")})
        except FileNotFoundError:
            pass
    out.update({"statuses": stat(got), "closed": closed, "backend": new,
                "refused_reached": any(x["seq"] == tag for x in new)})
elif case.startswith("bypass:"):
    _, kind, form, evs = case.split(":", 3)
    t = ntag("bp-%s-%s" % (kind, form)); before = {f: nlines(f) for f in evs.split(",")}
    r2 = b"GET /admin HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s\r\n" % t.encode()
    if form == "pad":
        a = req1(kind, t + "-r1") + r2 + b"X-Pad: "
        b = b"GET /ok HTTP/1.1\r\nHost: app.example\r\n\r\n"
    else:
        full = r2 + b"\r\n"; a = req1(kind, t + "-r1") + full[:8]; b = full[8:]
    s = conn(); got, closed = steps(s, [(0, a), (0.5, b)], 3); time.sleep(0.5)
    new = records(evs, before)
    out.update({"statuses": stat(got), "closed": closed, "backend": new,
                "r1_reached": any(x["seq"] == t + "-r1" for x in new),
                "refused_reached": any(x["seq"] == t for x in new)})
elif case.startswith("sseend:"):
    evs = case.split(":", 1)[1]
    t = ntag("sse"); before = {f: nlines(f) for f in evs.split(",")}
    a = b"GET /stream HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s-r1\r\n\r\n" % t.encode()
    p1 = b"GET /admin HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s\r\nX-Pad: " % t.encode()
    p2 = b"GET /ok HTTP/1.1\r\nHost: app.example\r\n\r\n"
    s = conn(); got, closed = steps(s, [(0, a), (1.0, p1), (3.0, p2)], 3); time.sleep(0.5)
    new = records(evs, before)
    out.update({"statuses": stat(got), "closed": closed, "backend": new,
                "refused_reached": any(x["seq"] == t for x in new)})
elif case.startswith("ferr_body:"):
    _, bad, path, evs = case.split(":", 3)
    t = ntag("fe-%s" % bad); before = {f: nlines(f) for f in evs.split(",")}
    pre = {"nonhttp": b"\x16\x03\x01\x00\x05hello", "badhead": b"GET /ok HTTP/1.1\r\nHost: app.example\r\nX-A: a\r\n b\r\n\r\n"}[bad]
    head = b"POST %s HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s\r\nContent-Length: 10\r\n\r\n" % (path.encode(), t.encode())
    tail = b"GET /ok HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s-r3\r\n\r\n" % t.encode()
    s = conn(); got, closed = steps(s, [(0, pre), (0.3, head), (0.3, b"0123456789"), (0.3, tail)], 3); time.sleep(0.5)
    new = records(evs, before)
    out.update({"statuses": stat(got), "closed": closed, "backend": new,
                "post_reached": any(x["seq"] == t for x in new), "r3_reached": any(x["seq"] == t + "-r3" for x in new)})
elif case.startswith("kept429:") or case.startswith("parked:"):
    evs = case.split(":", 1)[1]; nm = case.split(":", 1)[0]
    t = ntag(nm); before = {f: nlines(f) for f in evs.split(",")}
    import threading
    hold = {}
    def holder():
        h = conn()
        hb = (b"POST /v1/chat/completions HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s-hold\r\nX-Hold: 3\r\n"
              b"Content-Type: application/json\r\nContent-Length: %d\r\n\r\n" % (t.encode(), len(CHAT)) + CHAT)
        g, _ = steps(h, [(0, hb)], 5); hold["statuses"] = stat(g)
    th = threading.Thread(target=holder); th.start(); time.sleep(0.5)
    head = (b"POST /v1/chat/completions HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s\r\n"
            b"Content-Type: application/json\r\nContent-Length: %d\r\n\r\n" % (t.encode(), len(CHAT)))
    s = conn(); g1, c1 = steps(s, [(0, head + CHAT[:20]), (0.3, CHAT[20:])], 1.5 if nm == "kept429" else 5)
    g2, c2 = (b"", c1)
    if not c1:
        g2, c2 = steps(s, [(2.0 if nm == "kept429" else 0, req1("chat", t + "-r2"))], 3)
    th.join(); time.sleep(0.5)
    new = records(evs, before)
    out.update({"holder": hold.get("statuses"), "statuses": stat(g1) + stat(g2), "closed": c2, "backend": new,
                "second_reached": any(x["seq"] == t for x in new), "r2_reached": any(x["seq"] == t + "-r2" for x in new)})
elif case.startswith("legit:"):
    _, form, kind, evs = case.split(":", 3)
    t = ntag("lg-%s-%s" % (form, kind)); before = {f: nlines(f) for f in evs.split(",")}
    path = b"/v1/chat/completions" if kind == "chat" else b"/ok"
    body = CHAT if kind == "chat" else b"x" * 3000
    base = b"POST %s HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s\r\nContent-Type: application/json\r\n" % (path, t.encode())
    if form == "cont100":
        plan = [(0, base + b"Expect: 100-continue\r\nContent-Length: %d\r\n\r\n" % len(body)), (0.5, body)]
    elif form == "bodyreads":
        k = len(body) // 3
        plan = [(0, base + b"Content-Length: %d\r\n\r\n" % len(body) + body[:k]), (0.2, body[k:2 * k]), (0.2, body[2 * k:])]
    else:
        k = len(body) // 3; ch = lambda b: b"%x\r\n" % len(b) + b + b"\r\n"
        plan = [(0, base + b"Transfer-Encoding: chunked\r\n\r\n" + ch(body[:k])), (0.2, ch(body[k:2 * k])), (0.2, ch(body[2 * k:]) + b"0\r\n\r\n")]
    s = conn(); g1, c1 = steps(s, plan, 1.5)
    g2, c2 = (b"", c1)
    if not c1:
        g2, c2 = steps(s, [(0, req1(kind, t + "-r2"))], 2)
    time.sleep(0.5); new = records(evs, before)
    out.update({"statuses": stat(g1) + stat(g2), "closed": c2, "backend": new,
                "r1_reached": any(x["seq"] == t for x in new), "r2_reached": any(x["seq"] == t + "-r2" for x in new)})
elif case.startswith("hrow:") or case.startswith("stick:"):
    import os
    try: TOK = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".l7tok")).read().strip()
    except FileNotFoundError: TOK = ""
    LONG = "X-" + "a" * 140
    BEARER = "Authorization: Bearer " + TOK + "\r\n"
    HROWS = {  # method, path, header lines ('|' = the second write), body
        # prefix names, whole heads
        "hostovr_pol":   ("GET", "/ok", "Host: admin.example\r\nHost-Override: app.example\r\n", ""),
        "hostname_pol":  ("GET", "/ok", "Host: admin.example\r\nHostname: app.example\r\n", ""),
        "hostovr_route": ("GET", "/ok", "Host: app.example\r\nHost-Override: other.example\r\n", ""),
        "hostovr_ok":    ("GET", "/ok", "Host: app.example\r\nHost-Override: admin.example\r\n", ""),
        "longname":      ("GET", "/ok", "Host: admin.example\r\n" + LONG + ": app.example\r\n", ""),
        "twohost":       ("GET", "/ok", "Host: admin.example\r\nHost: app.example\r\n", ""),
        "emptyhost":     ("GET", "/ok", "Host: \r\n", ""),
        "authx":         ("POST", "/v1/chat/completions", "Host: app.example\r\nAuthorization-X: Bearer " + TOK + "\r\n", CHAT),
        "xmodelver":     ("POST", "/v1/chat/completions", "Host: app.example\r\n" + BEARER + "X-Model-Version: other-model\r\n", CHAT),
        "xapikeyid":     ("POST", "/v1/chat/completions", "Host: app.example\r\n" + BEARER + "X-Api-Key-Id: k-not-a-key\r\n", CHAT),
        # controls
        "bearer_ok":     ("POST", "/v1/chat/completions", "Host: app.example\r\n" + BEARER, CHAT),
        "bearer_none":   ("POST", "/v1/chat/completions", "Host: app.example\r\n", CHAT),
        "xapikey_ctl":   ("POST", "/v1/chat/completions", "Host: app.example\r\n" + BEARER + "X-Api-Key: k-not-a-key\r\n", CHAT),
        "host_ok":       ("GET", "/ok", "Host: app.example\r\n", ""),
        # the audit's split rows
        "bearer_splitname": ("POST", "/v1/chat/completions", "Host: app.example\r\nX-|Authorization: Bearer " + TOK + "\r\n", CHAT),
        "bearer_splitval_bad": ("POST", "/v1/chat/completions", "Host: app.example\r\nAuthorization: Bearer junk|" + TOK + "\r\n", CHAT),
        "bearer_splitval_ok": ("POST", "/v1/chat/completions", "Host: app.example\r\nAuthorization: Bearer " + TOK[:40] + "|" + TOK[40:] + "\r\n", CHAT),
        "xapikey_splitname": ("POST", "/v1/chat/completions", "Host: app.example\r\n" + BEARER + "Foo-|X-Api-Key: k-not-a-key\r\n", CHAT),
    }
    def rec(evs, seq):
        r = []
        for f in evs.split(","):
            try:
                for l in open(f):
                    d = json.loads(l)
                    if d.get("seq") == seq:
                        r.append({"be": f.rsplit("-", 1)[-1].split(".")[0], "host": d.get("host"), "xfh": d.get("xfh"),
                                  "x_api_key": d.get("x_api_key")})
            except FileNotFoundError:
                pass
        return r
    if case.startswith("hrow:"):
        _, row, evs = case.split(":", 2)
        m, path, hdrs, body = HROWS[row]
        seq = ntag("hr-" + row)
        extra = ("Content-Type: application/json\r\nContent-Length: %d\r\n" % len(body)) if body else ""
        text = "%s %s HTTP/1.1\r\n%sX-Seq: %s\r\n%sConnection: close\r\n\r\n" % (m, path, hdrs, seq, extra)
        parts = [p.encode() for p in text.split("|")]
        parts[-1] += body.encode() if isinstance(body, str) else body
        plan = [(0 if i == 0 else 0.03, p) for i, p in enumerate(parts)]
        try:
            s = conn(); got, closed = steps(s, plan, 3)
        except (ConnectionError, ssl.SSLError, OSError):
            got, closed = b"", True
        time.sleep(0.5)
        stage = [l.split(b":", 1)[1].strip().decode() for l in got.split(b"\r\n") if l.lower().startswith(b"x-loxilb-refusal-stage:")]
        out.update({"row": row, "statuses": stat(got), "stage": stage, "closed": closed, "backend": rec(evs, seq)})
    else:
        _, row, n, evs = case.split(":", 3)
        line = {"cookie2": "Cookie2: sid=l7sticky\r\n", "cookie": "Cookie: sid=l7sticky\r\n"}[row]
        seqs = []
        for i in range(int(n)):
            seq = ntag("st-%s-%d" % (row, i)); seqs.append(seq)
            try:
                s = conn(); s.sendall(("GET /ok HTTP/1.1\r\nHost: app.example\r\n%sX-Seq: %s\r\nConnection: close\r\n\r\n" % (line, seq)).encode())
                drain(s, 1)
            except (ConnectionError, ssl.SSLError, OSError):
                pass
        time.sleep(0.5)
        bes = [x["be"] for q in seqs for x in rec(evs, q)]
        out.update({"row": row, "reached": len(bes), "backends": sorted(set(bes))})
elif case.startswith("queued:"):
    _, form, evs = case.split(":", 2)
    kind = "get"
    if evs.endswith(":chat"): evs, kind = evs[:-5], "chat"
    t = ntag("q-" + form); before = {f: nlines(f) for f in evs.split(",")}
    R2 = {"twohost": "GET /ok HTTP/1.1\r\nHost: app.example\r\nHost: app.example\r\nX-Seq: %s-r2\r\n\r\n",
          "unframeable": "POST /ok HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s-r2\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!",
          "reject": "GET /admin HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s-r2\r\n\r\n"}[form] % t
    raw = socket.socket(); raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    raw.connect((vip, port)); s = raw
    if kind == "chat":
        s.sendall(("POST /v1/chat/completions HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s\r\nX-Big: 1\r\n"
                   "Content-Type: application/json\r\nContent-Length: %d\r\n\r\n" % (t, len(CHAT))).encode() + CHAT)
    else:
        s.sendall(("GET /big HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s\r\n\r\n" % t).encode())
    time.sleep(5)
    try: s.sendall(R2.encode())
    except OSError: pass
    got, closed = drain(s, 20)
    he = got.find(b"\r\n\r\n"); cl = 0
    for l in got[:he].split(b"\r\n"):
        if l.lower().startswith(b"content-length:"): cl = int(l.split(b":")[1])
    body_start = he + 4 if he >= 0 else 0
    second = got.find(b"HTTP/1.", body_start)
    body_got = (second if second >= 0 else len(got)) - body_start
    time.sleep(0.5); new = records(evs, before)
    out.update({"form": form, "statuses": stat(got), "closed": closed, "body1_len": cl, "body1_received": body_got,
                "second_status_at": (second - body_start) if second >= 0 else None,
                "second_status_after_whole_body": second >= 0 and second - body_start == cl,
                "r1_reached": any(x["seq"] == t for x in new), "r2_reached": any(x["seq"] == t + "-r2" for x in new)})
elif case.startswith("trickle:"):
    # trickle:<interval_s>:<wait>: a request head one byte every interval,
    # never ending, until the close or <wait>; when the connection ends.
    _, iv, wait = case.split(":"); iv = float(iv); wait = float(wait)
    head = b"GET /ok HTTP/1.1\r\nHost: app.example\r\nX-Slow: " + b"a" * 4000
    s = conn(); t0 = time.time(); closed = None; i = 0; s.settimeout(0.01)
    while time.time() - t0 < wait and i < len(head):
        try: s.sendall(head[i:i + 1]); i += 1
        except OSError: closed = round(time.time() - t0, 2); break
        try:
            d = s.recv(65536)
            if not d: closed = round(time.time() - t0, 2); break
        except socket.timeout: pass
        except (ConnectionError, ssl.SSLError): closed = round(time.time() - t0, 2); break
        time.sleep(iv)
    out.update({"closed_secs": closed, "bytes_sent": i})
elif case.startswith("heldpost:"):
    _, form, evs = case.split(":", 2)
    t = ntag("hp-" + form); before = {f: nlines(f) for f in evs.split(",")}
    r2 = {"reject": "POST /admin HTTP/1.1\r\nHost: app.example\r\n",
          "twohost": "POST /ok HTTP/1.1\r\nHost: app.example\r\nHost: app.example\r\n"}[form]
    s = conn()
    s.sendall(("GET /ok HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s\r\nX-Hold: 3\r\n\r\n" % t).encode())
    time.sleep(0.5)
    try:
        s.sendall((r2 + "X-Seq: %s-r2\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n" % t).encode())
    except OSError:
        pass
    got, closed = drain(s, 6)
    time.sleep(0.5); new = records(evs, before)
    st = stat(got)
    out.update({"form": form, "statuses": st, "closed": closed,
                "refusal_first": bool(st) and st[0] in (400, 403),
                "r1_reached": any(x["seq"] == t for x in new), "r2_reached": any(x["seq"] == t + "-r2" for x in new)})
elif case.startswith("pairhost:"):
    # A valid request and one with two Host lines, in one write.
    _, kind, evs = case.split(":", 2)
    t = ntag("ph-" + kind); before = {f: nlines(f) for f in evs.split(",")}
    r1 = req1(kind, t)
    r2 = ("GET /ok HTTP/1.1\r\nHost: app.example\r\nHost: app.example\r\nX-Seq: %s-r2\r\n\r\n" % t).encode()
    s = conn(); got, closed = steps(s, [(0, r1 + r2)], 4)
    time.sleep(0.5); new = records(evs, before)
    out.update({"kind": kind, "statuses": stat(got), "closed": closed, "bytes": len(got),
                "r1_reached": any(x["seq"] == t for x in new), "r2_reached": any(x["seq"] == t + "-r2" for x in new)})
elif case.startswith("h2trickle:"):
    # h2trickle:<interval_s>:<wait>: HTTP/2 with prior knowledge; a HEADERS
    # frame without END_HEADERS, then the rest of its header block in
    # CONTINUATION frames of one byte each, one every interval, never
    # ending; when the connection ends.
    import struct
    _, iv, wait = case.split(":"); iv = float(iv); wait = float(wait)
    def frame(ftype, flags, sid, payload):
        return struct.pack(">I", len(payload))[1:] + bytes([ftype, flags]) + struct.pack(">I", sid) + payload
    def hint(v, prefix_bits, first):
        lim = (1 << prefix_bits) - 1
        if v < lim: return bytes([first | v])
        out = [first | lim]; v -= lim
        while v >= 128: out.append((v & 127) | 128); v >>= 7
        return bytes(out + [v])
    def lit(name, value):   # literal header field without indexing, new name
        return b"\x00" + hint(len(name), 7, 0) + name + hint(len(value), 7, 0) + value
    first = b"\x82\x86\x84" + b"\x41" + hint(len(b"app.example"), 7, 0) + b"app.example"
    rest = lit(b"x-slow", b"a" * 2000)
    s = conn(); t0 = time.time(); closed = None; i = 0; s.settimeout(0.01)
    try:
        s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, b"") + frame(1, 0, 1, first))
    except OSError:
        closed = 0.0
    while closed is None and time.time() - t0 < wait and i < len(rest):
        try: s.sendall(frame(9, 0, 1, rest[i:i + 1])); i += 1
        except OSError: closed = round(time.time() - t0, 2); break
        try:
            d = s.recv(65536)
            if not d: closed = round(time.time() - t0, 2); break
        except socket.timeout: pass
        except (ConnectionError, ssl.SSLError): closed = round(time.time() - t0, 2); break
        time.sleep(iv)
    out.update({"closed_secs": closed, "fragments_sent": i})
elif case.startswith("heldans:"):
    # heldans:<twohost|unframeable|reject>:<events>: request 1 whose 8 MiB answer
    # starts after 5 s (longer than the header deadline); 0.5 s in, request 2,
    # refused; the client reads everything. How much of answer 1 arrives?
    _, form, evs = case.split(":", 2)
    split = form.endswith("+split"); form = form.replace("+split", "")
    t = ntag("ha-" + form); before = {f: nlines(f) for f in evs.split(",")}
    R2 = {"twohost": "GET /ok HTTP/1.1\r\nHost: app.example\r\nHost: app.example\r\nX-Seq: %s-r2\r\n\r\n",
          "unframeable": "POST /ok HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s-r2\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!",
          "reject": "GET /admin HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s-r2\r\n\r\n"}[form] % t
    s = conn(); t0 = time.time()
    s.sendall(("GET /big HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s\r\nX-Hold: 5\r\n\r\n" % t).encode())
    time.sleep(0.5)
    try:
        if split: s.sendall(R2.encode()[:20]); time.sleep(0.5); s.sendall(R2.encode()[20:])
        else: s.sendall(R2.encode())
    except OSError: pass
    got, closed = drain(s, 25)
    he = got.find(b"\r\n\r\n"); cl = 0
    for l in got[:he].split(b"\r\n"):
        if l.lower().startswith(b"content-length:"): cl = int(l.split(b":")[1])
    second = got.find(b"HTTP/1.", he + 4) if he >= 0 else -1
    body_got = ((second if second >= 0 else len(got)) - (he + 4)) if he >= 0 else 0
    time.sleep(0.5); new = records(evs, before)
    out.update({"form": form, "statuses": stat(got), "closed": closed, "secs": round(time.time() - t0, 1),
                "body1_len": cl, "body1_received": body_got, "second_status_at": (second - he - 4) if second >= 0 else None,
                "r2_reached": any(x["seq"] == t + "-r2" for x in new)})
elif case.startswith("keptseq:"):
    # keptseq:<sep|same|samepart|sametail|tail>:<events>: a holder fills a
    # ceiling of one, so request 1 (chat) gets a kept refusal. sep: request 1
    # whole, then request 2 in two pieces 1 s apart. tail: request 1's head and
    # half its body, then 0.3 s later the rest of the body with the first bytes
    # of request 2's head, 1 s later the rest of request 2's head. same,
    # samepart, sametail: request 2 in request 1's read, as the plans below say.
    # Then at 6 s (past the header deadline, the holder gone) request 3.
    _, kmode, evs = case.split(":", 2)
    t = ntag("ks" + kmode); before = {f: nlines(f) for f in evs.split(",")}
    import threading
    hold = {}
    def holder():
        h = conn()
        hb = (b"POST /v1/chat/completions HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s-hold\r\nX-Hold: 4\r\n"
              b"Content-Type: application/json\r\nContent-Length: %d\r\n\r\n" % (t.encode(), len(CHAT)) + CHAT)
        g, _ = steps(h, [(0, hb)], 5); hold["statuses"] = stat(g)
    th = threading.Thread(target=holder); th.start(); time.sleep(0.5)
    head = (b"POST /v1/chat/completions HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s\r\n"
            b"Content-Type: application/json\r\nContent-Length: %d\r\n\r\n" % (t.encode(), len(CHAT)))
    r2 = req1("chat", t + "-r2"); r3 = req1("chat", t + "-r3"); cut = 20; k = len(CHAT) // 2
    if kmode == "sep":
        plan = [(0.0, head + CHAT), (0.5, r2[:cut]), (1.5, r2[cut:]), (6.0, r3)]
    elif kmode == "tail":
        plan = [(0.0, head + CHAT[:k]), (0.3, CHAT[k:] + r2[:cut]), (1.3, r2[cut:]), (6.0, r3)]
    elif kmode == "same":       # request 2 whole in request 1's read
        plan = [(0.0, head + CHAT + r2), (6.0, r3)]
    elif kmode == "samepart":   # request 2 begun in request 1's read, completed later
        plan = [(0.0, head + CHAT + r2[:cut]), (1.0, r2[cut:]), (6.0, r3)]
    elif kmode == "sametail":   # request 1's body ends in the read that carries request 2 whole
        plan = [(0.0, head + CHAT[:k]), (0.3, CHAT[k:] + r2), (6.0, r3)]
    s = conn(); t0 = time.time(); got = b""; closed = None; st_times = []; s.settimeout(0.1); i = 0
    while time.time() - t0 < 10.0:
        if i < len(plan) and time.time() - t0 >= plan[i][0]:
            try: s.sendall(plan[i][1])
            except OSError: pass
            i += 1
        try:
            d = s.recv(65536)
            if not d: closed = round(time.time() - t0, 2); break
            got += d
            for st_ in stat_all(got)[len(st_times):]: st_times.append([st_, round(time.time() - t0, 2)])
        except socket.timeout: pass
        except (ConnectionError, ssl.SSLError): closed = round(time.time() - t0, 2); break
    th.join(); time.sleep(0.5); new = records(evs, before)
    out.update({"holder": hold.get("statuses"), "status_at": st_times, "closed_at": closed,
                "reached": [x["seq"].replace(t, "") or "r1" for x in new if x["seq"].startswith(t) and not x["seq"].endswith("-hold")]})
elif case.startswith("slowbody:"):
    # slowbody:<wait>: a POST whose 40-byte body comes one byte every 0.25 s
    # (10 s, longer than the header deadline), no request 2.
    wait = float(case.split(":")[1])
    s = conn(); t0 = time.time()
    s.sendall(b"POST /ok HTTP/1.1\r\nHost: app.example\r\nContent-Type: application/json\r\nContent-Length: 40\r\n\r\n")
    closed = None; s.settimeout(0.05); got = b""
    for i in range(40):
        time.sleep(0.25)
        try: s.sendall(b"x")
        except OSError: closed = round(time.time() - t0, 2); break
        try:
            d = s.recv(65536)
            if not d: closed = round(time.time() - t0, 2); break
            got += d
        except socket.timeout: pass
        except (ConnectionError, ssl.SSLError): closed = round(time.time() - t0, 2); break
    if closed is None:
        g2, c2 = drain(s, 3); got += g2
        if c2: closed = round(time.time() - t0, 2)
    out.update({"statuses": stat(got), "closed_secs": closed, "body_secs": 10})
elif case.startswith("capowed2:"):
    # capowed2:<later|same>:<events>: request 1 (chat, held 3 s) takes the
    # ceiling of one. Request 2's head and half its body (later: at 0.5 s;
    # same: in request 1's write) wait for request 1's answer, so request 1
    # keeps its unit: at 0.8 s another connection's request is refused at the
    # ceiling. At 1.2 s the rest of request 2's body.
    _, kmode, evs = case.split(":", 2)
    t = ntag("cq" + kmode); before = {f: nlines(f) for f in evs.split(",")}
    import threading
    r1 = (b"POST /v1/chat/completions HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s-r1\r\nX-Hold: 3\r\n"
          b"Content-Type: application/json\r\nContent-Length: %d\r\n\r\n" % (t.encode(), len(CHAT)) + CHAT)
    r2 = req1("chat", t + "-r2"); cut = len(r2) - 10
    hold = {}
    def holder():
        time.sleep(0.8)
        h = conn()
        hb = (b"POST /v1/chat/completions HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s-hold\r\nX-Hold: 1\r\n"
              b"Content-Type: application/json\r\nContent-Length: %d\r\n\r\n" % (t.encode(), len(CHAT)) + CHAT)
        g, _ = steps(h, [(0, hb)], 3); hold["statuses"] = stat(g)
    plan = [(0.0, r1), (0.5, r2[:cut]), (1.2, r2[cut:])] if kmode == "later" else [(0.0, r1 + r2[:cut]), (1.2, r2[cut:])]
    th = threading.Thread(target=holder); th.start()
    s = conn(); t0 = time.time(); got = b""; closed = None; st_times = []; s.settimeout(0.1); i = 0
    while time.time() - t0 < 8.0:
        if i < len(plan) and time.time() - t0 >= plan[i][0]:
            try: s.sendall(plan[i][1])
            except OSError: pass
            i += 1
        try:
            d = s.recv(65536)
            if not d: closed = round(time.time() - t0, 2); break
            got += d
            for st_ in stat_all(got)[len(st_times):]: st_times.append([st_, round(time.time() - t0, 2)])
        except socket.timeout: pass
        except (ConnectionError, ssl.SSLError): closed = round(time.time() - t0, 2); break
    th.join(); time.sleep(0.5); new = records(evs, before)
    out.update({"holder": hold.get("statuses"), "status_at": st_times, "first": st_times[0][0] if st_times else None,
                "closed_at": closed, "r1_answer_200": any(x[0] == 200 for x in st_times),
                "reached": [x["seq"].replace(t + "-", "") for x in new if (x["seq"] or "").startswith(t)]})
elif case.startswith("hdclk:"):
    # hdclk:a:<offset>:<events>, deadline 3 s, the clock in whole seconds.
    # The first write goes at <offset> past a whole second: head A's first
    # half; at 2.5 s the rest of A with the first bytes of head B; at 3.5 s
    # the rest of B.
    _, kmode, off, evs = case.split(":", 3); off = float(off)
    t = ntag("hc" + kmode); before = {f: nlines(f) for f in evs.split(",")}
    ra = b"GET /ok HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s-a\r\n\r\n" % t.encode()
    rb = b"GET /ok HTTP/1.1\r\nHost: app.example\r\nX-Seq: %s-b\r\n\r\n" % t.encode()
    s = conn()
    now = time.time(); time.sleep((1.0 - (now % 1.0)) + off)
    t0 = time.time(); got = b""; closed = None; st_times = []; s.settimeout(0.05); i = 0; sent_at = []
    plan = [(0.0, ra[:20]), (2.5, ra[20:] + rb[:20]), (3.5, rb[20:])]
    while time.time() - t0 < 9.0:
        if i < len(plan):
            if time.time() - t0 >= plan[i][0]:
                try: s.sendall(plan[i][1])
                except OSError: pass
                sent_at.append(time.time()); i += 1
        try:
            d = s.recv(65536)
            if not d: closed = round(time.time() - t0, 2); break
            got += d
            for st_ in stat_all(got)[len(st_times):]: st_times.append([st_, round(time.time() - t0, 2)])
        except socket.timeout: pass
        except (ConnectionError, ssl.SSLError): closed = round(time.time() - t0, 2); break
    time.sleep(0.5); new = records(evs, before)
    out.update({"status_at": st_times, "closed_at": closed, "sent_at": [round(x - t0, 2) for x in sent_at],
                "reached": [x["seq"].replace(t + "-", "") for x in new if (x["seq"] or "").startswith(t)]})
elif case.startswith("fill97:"):
    # fill97:<0|1>: a head (X-Big growing) that stops at 97% of the 1 MiB
    # buffer within its first second; with 1, one more byte every second
    # after it. Reads up to 15 s: when the connection ends and how.
    trickle = case.split(":")[1] == "1"
    target = int(1048576 * 0.97)
    s = conn(); t0 = time.time(); closed = None; how = None; sent = 0; got = b""
    first = b"GET /ok HTTP/1.1\r\nHost: app.example\r\nX-Big: "
    try: s.sendall(first); sent = len(first)
    except OSError as e: how = "send: " + str(e)
    while how is None and sent < target:
        n = min(16384, target - sent)
        try: s.sendall(b"a" * n); sent += n
        except OSError as e: how = "send: " + str(e); break
    fill_secs = round(time.time() - t0, 2)
    s.settimeout(0.2); nxt = time.time() + 1.0
    while how is None and time.time() - t0 < 15.0:
        if trickle and time.time() >= nxt:
            nxt += 1.0
            try: s.sendall(b"a"); sent += 1
            except OSError as e: how = "send-err " + type(e).__name__; closed = round(time.time() - t0, 2); break
        try:
            d = s.recv(65536)
            if not d: how = "fin"; closed = round(time.time() - t0, 2); break
            got += d
        except socket.timeout: pass
        except ConnectionResetError: how = "rst"; closed = round(time.time() - t0, 2); break
        except (ConnectionError, ssl.SSLError) as e: how = type(e).__name__; closed = round(time.time() - t0, 2); break
    out.update({"sent": sent, "fill_secs": fill_secs, "closed_at": closed, "how": how, "statuses": stat(got)})
elif case == "xff_ka":
    F = "X-Forwarded-For: 203.0.113.66\r\n"
    s = conn(); s.sendall(("GET /allowed HTTP/1.1\r\n" + H + F + "X-Smuggled: xff-first\r\n\r\n").encode())
    a, _ = drain(s, 1.5)
    s.sendall(("GET /allowed HTTP/1.1\r\n" + H + F + "X-Smuggled: xff-second\r\n\r\n").encode())
    b, closed = drain(s, 1.5)
    out.update({"statuses": stat(a) + stat(b), "closed": closed})
elif case.startswith("ff:"):
    # FF_FORMS: each a list of (delay before the write, bytes); a delay of
    # None reads the answers so far first (a kept connection's next request).
    form = case.split(":")[1]
    sp = "" if case.endswith(":clean") else FF_SPOOF
    G = lambda p, x="": ff_head("GET", p, sp, x)
    P = lambda p: ff_head("POST", p, sp, "Content-Length: %d\r\n" % len(FB)) + FB
    C = lambda p: ff_head("POST", p, sp, "Transfer-Encoding: chunked\r\n") + ff_chunked(FB)
    g1 = G("/ff1")
    cut = g1.index(b"X-Forwar") + 8 if sp else g1.index(b"Host:") + 3
    pp = ff_head("POST", "/ff2", sp, "Content-Length: %d\r\n" % len(FB))
    FF_FORMS = {
        "first":      [(0, g1)],
        "post":       [(0, P("/ff1"))],
        "kapost":     [(0, g1), (None, P("/ff2"))],
        "chunked":    [(0, C("/ff1"))],
        "opts":       [(0, ff_head("OPTIONS", "/ff1", sp))],
        "split_name": [(0, g1[:cut]), (0.3, g1[cut:])],
        "split_end":  [(0, g1[:-1]), (0.3, g1[-1:])],
        "split_body": [(0, P("/ff1")[:-len(FB) + 5]), (0.3, P("/ff1")[-len(FB) + 5:])],
        "pipe":       [(0, g1 + G("/ff2"))],
        "pipebody":   [(0, P("/ff1") + C("/ff2") + G("/ff3"))],
        "pipepart":   [(0, g1 + pp + FB[:10]), (0.3, FB[10:])],
        "pipepart2":  [(0, g1 + pp + FB[:10]), (0.3, FB[10:] + G("/ff3"))],
        "pipepart3":  [(0, g1 + pp + FB[:10]), (0.3, FB[10:] + G("/ff3")[:20]), (0.3, G("/ff3")[20:])],
        "chunkwrites": [(0, C("/ff1")[:-25]), (0.2, C("/ff1")[-25:-5]), (0.2, C("/ff1")[-5:])],
        "kachunk":    [(0, g1), (None, C("/ff2")[:-25]), (0.2, C("/ff2")[-25:])],
        "admin":      [(0, G("/admin"))],
        "toggle":     [(0, g1), (3, G("/ff2")), (3, G("/ff3"))],
    }
    s = conn(); got = b""; closed = False
    for d, b in FF_FORMS[form]:
        if d is None:
            a, closed = drain(s, 1.0); got += a
        elif d:
            time.sleep(d)
        try: s.sendall(b)
        except (ConnectionError, ssl.SSLError): closed = True; break
    a, c2 = drain(s, 1.5); got += a
    import hashlib
    out.update({"statuses": stat_all(got), "closed": closed or c2,
                "fb_sum": hashlib.sha256(FB).hexdigest()[:16]})
else:
    sys.exit("unknown case " + case)
print(json.dumps(out))
