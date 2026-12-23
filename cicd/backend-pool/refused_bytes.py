#!/usr/bin/env python3
"""refused_bytes.py - a request the gateway refuses must not reach a backend,
and neither may the bytes the client sends after it.

  refused_bytes.py drive <host> <port> <arm> <n>      (in the client host)
  refused_bytes.py verdict <run dir> <arm> <file>     (where the run dir is)

drive: n iterations. Each: a served request (on the same connection for an
arm ending in -k, on a connection of its own otherwise: the control that the
backends keep what they receive); the request to be refused, N; a gap of 0
or 0.2 ms in turn; further bytes, C; then everything the gateway sends is
read to the close or a 0.5 s silence. One JSON line an iteration.

  noroute-k  N: a path no rule takes                 C: a request the rule serves
  tls-k      the same on a TLS listener
  model-k    N: a model no rule names                C: a request the rule serves
  unframed-k N: Content-Length and chunked together  C: a request the rule serves
  multi-k    N: two requests in one write            C: a request the rule serves
  ffparse-f  N: bytes that are no HTTP, on a rule that writes X-Forwarded-*
                                                     C: a request the rule serves
  ffheads-f  N: 64 GETs and a POST head in one write, on such a rule
                                                     C: the POST's body

verdict: reads every stream the backends kept (<run dir>/ep*/streams/*.bin).
It prints one line and ends 0 only if
  - every served request's marker is in a stream (the streams are kept),
  - in at least one iteration the client read the arm's own refusal first
    (a row that never met the refusal shows nothing), and
  - no marker of N or of C is in any stream.
"""
import glob, json, os, re, socket, ssl, sys, time

OWN = {"noroute": 503, "tls": 503, "model": 503, "unframed": 400, "multi": 400, "ffparse": 400, "ffheads": None}
GAPS = [0.0, 0.0002]


def drive(host, port, arm, n):
    kind, _, shape = arm.rpartition("-")
    hh = "Host: %s:%d\r\n" % (host, port)
    ai = kind == "model"

    def chat(model, mark):
        return json.dumps({"model": model, "messages": [{"role": "user", "content": "tok-" + mark}]}).encode()

    def req(path, mark, body, extra=""):
        return ("POST %s HTTP/1.1\r\nX-Request-Id: %s\r\n%sContent-Type: application/json\r\n%s"
                "Content-Length: %d\r\n\r\n" % (path, mark, hh, extra, len(body))).encode() + body

    def good(mark):
        if ai:
            return req("/v1/chat/completions", mark, chat("bepool-m1", mark))
        return req("/a/" + mark, mark, chat("bepool-model", mark))

    def build(tag):
        n_, c = tag + "N", tag + "C"
        if kind in ("noroute", "tls"):
            return req("/none/" + n_, n_, chat("bepool-model", n_)), good(c), [n_]
        if kind == "model":
            return req("/v1/chat/completions", n_, chat("bepool-nope", n_)), good(c), [n_]
        if kind == "unframed":
            return req("/a/" + n_, n_, chat("bepool-model", n_), "Transfer-Encoding: chunked\r\n"), good(c), [n_]
        if kind == "multi":
            return (req("/a/" + n_ + "1", n_ + "1", chat("bepool-model", n_ + "1")) +
                    req("/a/" + n_ + "2", n_ + "2", chat("bepool-model", n_ + "2"))), good(c), [n_ + "1", n_ + "2"]
        if kind == "ffparse":
            return b"\x01\x02\x03 not-http " + n_.encode() + b" \x04\x05\r\n\r\n", good(c), [n_]
        if kind == "ffheads":
            gets = b"".join(("GET /g/%s%d HTTP/1.1\r\n%s\r\n" % (n_, j, hh)).encode() for j in range(64))
            post = ("POST /p/%s64 HTTP/1.1\r\n%sContent-Length: 300\r\n\r\n" % (n_, hh)).encode()
            return gets + post, ("tok-%s " % c).encode().ljust(300, b"y"), [n_ + "0", n_ + "64"]
        raise SystemExit("unknown arm " + arm)

    def connect():
        s = socket.create_connection((host, port), timeout=5)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if kind == "tls":
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            s = ctx.wrap_socket(s)
        return s

    def statuses(buf):
        return [int(m.group(1)) for m in re.finditer(rb"HTTP/1\.1 (\d{3})[^\r]*\r\n", buf)]

    def read_one(s):
        buf = b""
        while True:
            d = s.recv(65536)
            if not d:
                return buf
            buf += d
            h, sep, b = buf.partition(b"\r\n\r\n")
            if sep:
                m = re.search(rb"(?i)content-length: *(\d+)", h)
                if m is None or len(b) >= int(m.group(1)):
                    return buf

    for i in range(n):
        tag = "rb-%s-%04d-" % (arm.replace("-", ""), i)
        nb, cb, marks = build(tag)
        out = {"i": i, "tag": tag, "mN": marks, "served": None, "after": [], "end": None}
        s = None
        try:
            if shape != "k":
                with connect() as c0:
                    c0.sendall(good(tag + "A"))
                    out["served"] = (statuses(read_one(c0)) or [None])[0]
            s = connect()
            if shape == "k":
                s.sendall(good(tag + "A"))
                out["served"] = (statuses(read_one(s)) or [None])[0]
            s.settimeout(0.5)
            for part in (nb, cb):
                try:
                    s.sendall(part)
                except OSError as e:
                    out["send_error"] = type(e).__name__
                    break
                if part is nb:
                    time.sleep(GAPS[i % 2])
            buf, out["end"] = b"", "timeout"
            try:
                while True:
                    d = s.recv(65536)
                    if not d:
                        out["end"] = "closed"
                        break
                    buf += d
            except socket.timeout:
                pass
            except OSError as e:
                out["end"] = type(e).__name__
            out["after"] = statuses(buf)
        except OSError as e:
            out["error"] = type(e).__name__
        finally:
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
        print(json.dumps(out), flush=True)
        time.sleep(0.02)


def verdict(run, arm, path):
    own = OWN[arm.rpartition("-")[0]]
    blob = b"\x00".join(open(f, "rb").read() for f in sorted(glob.glob(os.path.join(run, "ep*", "streams", "*.bin"))))
    rows = [json.loads(l) for l in open(path)] if os.path.exists(path) else []
    served = could = refused = further = 0
    for r in rows:
        served += (r["tag"] + "A").encode() in blob and r["served"] == 200
        final = [x for x in r["after"] if x >= 200]
        could += (not r["after"] and r["end"] == "closed") if own is None else (bool(final) and final[0] == own)
        refused += any(m.encode() in blob for m in r["mN"])
        further += (r["tag"] + "C").encode() in blob
    ok = bool(rows) and served == len(rows) and could > 0 and refused == 0 and further == 0
    print("%d iterations: served request in a kept stream %d; the client read the refusal (%s) first %d; "
          "the refused request's bytes at a backend %d, the bytes sent after it %d (0 and 0)"
          % (len(rows), served, "a close with nothing written" if own is None else own, could, refused, further))
    return 0 if ok else 1


if __name__ == "__main__":
    if sys.argv[1] == "drive":
        drive(sys.argv[2], int(sys.argv[3]), sys.argv[4], int(sys.argv[5]))
    else:
        sys.exit(verdict(sys.argv[2], sys.argv[3], sys.argv[4]))
