#!/usr/bin/env python3
"""gates_client.py <vip> <plan.json> - the client of arm gates: one kept
connection, the plan's requests in order.

Plan: {"port": n, "steps": [...], "tail_ms": 600, "idle_s": 0, "repeat": 0}
A step: "rid", "host", "path", "method" (POST), "model" (absent: a JSON body with no model),
"headers": {}, "gap_ms": 0, "with_next": false (written in one send with the
next step), "body" (text sent as it is, instead of that JSON body), "ctype"
(the Content-Type with it; null: none is sent), "split_ms": 0 (the head in one write and the body in another,
that much later), "ahead": false (written now; its answer is read after the
next step is written, so that step arrives while this answer is owed), "raw":
"<text>" (instead of a request: bytes written with the step before them and
never answered, such as a head that is begun and not ended), "stream": true
(the body asks for a streamed answer), "usage": true (and for the usage in
it: stream_options.include_usage).
After the last answer the connection is watched for idle_s seconds (tail_ms
when idle_s is 0).

Prints one JSON line: per request its status (0: no answer), the endpoint,
connection number and request id of the backend's answer, the answer's error
code, whether it carried Connection: close and whether it carried an
X-Api-Key ("akey"); "end": kept or closed; and
"closed_ms": the time from the last write to the close, when it closed. A
streamed answer (text/event-stream) is read to its end and has "stream" too:
the number of its events, whether "data: [DONE]" and the end of the body
arrived ("whole"), and the times its head and its end were read ("t0", "t1",
seconds since the epoch). No body is printed. With "-" for the plan file,
plans are read from stdin, one a line, and each is run once."""
import json
import socket
import sys
import time

VIP = sys.argv[1]
PLAN = {} if sys.argv[2] == "-" else json.load(open(sys.argv[2]))


def req(st):
    d = {"messages": [{"role": "user", "content": "hello"}]}
    if "model" in st:
        d["model"] = st["model"]
    if st.get("stream"):
        d["stream"] = True
    if st.get("usage"):
        d["stream_options"] = {"include_usage": True}
    body = st["body"].encode() if "body" in st else json.dumps(d).encode()
    h = ["%s %s HTTP/1.1" % (st.get("method", "POST"), st.get("path", "/v1/chat/completions"))]
    if st.get("host") is not None:
        h.append("Host: %s" % st["host"])
    if st.get("ctype", "application/json"):
        h.append("Content-Type: %s" % st.get("ctype", "application/json"))
    h.append("X-Request-Id: %s" % st["rid"])
    for k, v in st.get("headers", {}).items():
        h.append("%s: %s" % (k, v))
    h.append("Content-Length: %d" % len(body))
    return ("\r\n".join(h) + "\r\n\r\n").encode() + body


def dechunk(b):
    """the body of a chunked answer read so far, and whether its last chunk is in"""
    out, pos = b"", 0
    while True:
        e = b.find(b"\r\n", pos)
        if e < 0:
            return out, False
        try:
            n = int(b[pos:e].split(b";")[0], 16)
        except ValueError:
            return out, False
        if n == 0:
            return out, b.find(b"\r\n\r\n", e) >= 0
        out += b[e + 2:e + 2 + n]
        pos = e + 2 + n + 2
        if pos > len(b):
            return out, False


class Reader:
    def __init__(self, s):
        self.s = s
        self.buf = b""
        self.closed = False

    def fill(self, t):
        self.s.settimeout(t)
        try:
            d = self.s.recv(65536)
        except socket.timeout:
            return False
        except OSError:
            self.closed = True
            return False
        if not d:
            self.closed = True
            return False
        self.buf += d
        return True

    def answer(self, t=8.0):
        end = time.time() + t
        while b"\r\n\r\n" not in self.buf:
            if self.closed or time.time() > end:
                return None
            self.fill(max(0.05, end - time.time()))
        head, self.buf = self.buf.split(b"\r\n\r\n", 1)
        lines = head.decode("latin-1").split("\r\n")
        n = 0
        close = False
        akey = False
        sse = False
        t0 = time.time()
        for l in lines[1:]:
            k, _, v = l.partition(":")
            k = k.strip().lower()
            v = v.strip()
            akey = akey or k == "x-api-key"
            if k == "content-length":
                n = int(v or 0)
            if k == "connection" and v.lower() == "close":
                close = True
            if k == "transfer-encoding":
                n = -1
            if k == "content-type" and v.lower().startswith("text/event-stream"):
                sse = True
        if n < 0 and sse:
            # a stream pauses: it is read until its last chunk, not until it is quiet
            while not dechunk(self.buf)[1] and not self.closed and time.time() < end:
                self.fill(max(0.05, min(1.0, end - time.time())))
            body, whole = dechunk(self.buf)
            self.buf = b""
            ev = [l[5:].strip() for l in body.split(b"\n") if l.startswith(b"data:")]
            try:
                j = json.loads(ev[0]) if ev else {}
            except ValueError:
                j = {}
            if not isinstance(j, dict):
                j = {}
            return {"status": int(lines[0].split()[1]), "ep": j.get("ep"), "conn": j.get("conn"),
                    "echo": j.get("rid"), "key": j.get("key"), "code": None, "close": close, "akey": akey,
                    "stream": {"events": sum(1 for e in ev if e[:1] == b"{"), "whole": whole and b"[DONE]" in ev,
                               "t0": t0, "t1": time.time()}}
        if n < 0:
            while b"0\r\n\r\n" not in self.buf and self.fill(1.0):
                pass
            body, self.buf = self.buf, b""
        else:
            while len(self.buf) < n and not self.closed and time.time() < end:
                self.fill(1.0)
            body, self.buf = self.buf[:n], self.buf[n:]
        try:
            j = json.loads(body)
        except ValueError:
            j = {}
        if not isinstance(j, dict):
            j = {}
        err = j.get("error")
        if isinstance(err, dict):
            err = err.get("code") or err.get("type")
        return {"status": int(lines[0].split()[1]), "ep": j.get("ep"), "conn": j.get("conn"),
                "echo": j.get("rid"), "key": j.get("key"), "code": err, "close": close, "akey": akey}


def once(steps):
    out = {"answers": [], "end": None, "closed_ms": None}
    asked = sum(1 for st in steps if "raw" not in st)
    try:
        s = socket.create_connection((VIP, PLAN["port"]), timeout=10)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        rd = Reader(s)
        pend = 0
        hold = b""
        dead = False
        last = time.time()
        for st in steps:
            if st.get("gap_ms"):
                time.sleep(st["gap_ms"] / 1000.0)
            if "raw" in st:
                hold += st["raw"].encode()
            else:
                hold += req(st)
                pend += 1
            if st.get("with_next"):
                continue
            try:
                if st.get("split_ms"):
                    cut = hold.rindex(b"\r\n\r\n") + 4
                    s.sendall(hold[:cut])
                    time.sleep(st["split_ms"] / 1000.0)
                    hold = hold[cut:]
                s.sendall(hold)
                last = time.time()
            except OSError:
                pass      # an answer sent ahead of the close is still read
            hold = b""
            if st.get("ahead"):
                continue
            while pend:
                a = None if dead and not rd.buf else rd.answer(st.get("wait_s", 8.0))
                out["answers"].append(a or {"status": 0})
                pend -= 1
                if a is None:
                    dead = True
        watch = PLAN.get("idle_s") or PLAN.get("tail_ms", 600) / 1000.0
        end = time.time() + watch
        while not rd.closed and time.time() < end:
            rd.fill(max(0.05, end - time.time()))
        out["end"] = "closed" if rd.closed else "kept"
        if rd.closed:
            out["closed_ms"] = int((time.time() - last) * 1000)
        s.close()
    except OSError as e:
        out["error"] = type(e).__name__
        out["end"] = out["end"] or "error"
    while len(out["answers"]) < asked:
        out["answers"].append({"status": 0})
    print(json.dumps(out), flush=True)


# "repeat": n runs the steps n times, each on a connection of its own, the
# request ids ending in -<iteration>; one line an iteration.
if sys.argv[2] == "-":
    for line in sys.stdin:
        PLAN = json.loads(line)
        once(PLAN["steps"])
elif PLAN.get("repeat"):
    for i in range(PLAN["repeat"]):
        once([dict(st, rid="%s-%d" % (st["rid"], i)) if "rid" in st else st for st in PLAN["steps"]])
else:
    once(PLAN["steps"])
