#!/usr/bin/env python3
"""client.py - HTTP/1.1 request driver for the backend-pool scenario.

Usage: client.py <host> <port> <plan.json>

Plan: {"tls": false, "conc": 1, "steps": [ ... ]}; a step is
  {"rid": "...", "model": "m1", "conn": "k1", "headers": {...},
   "abort": "body" | "answer", "gap_ms": 0, "path": "/a/x", "host": "name",
   "method": "GET", "linger_ms": 0, "conv": [7, 2],
   "then": {"rid": "...", "after_ms": 150, ...}}
A step without "conn" opens a connection of its own and closes it after the
answer; steps that name one share that kept connection, in order. With
"conc" above 1 the steps (each on its own connection) run that many at once.
"abort": "body" sends the head and part of the body, then closes; "answer"
sends the whole request and closes without reading; on a kept connection
either one closes that connection. "gap_ms" waits first. "raw": true sends
bytes that are not an HTTP request (no method) in place of one. "path" and
"host" replace the request's target and its Host header. "method": "GET"
sends a GET with no body in place of the POST. "linger_ms": after the
answer the client sends nothing and reads for that long; the step's line
then says how many bytes came ("after_bytes"), their first 12
("after_head") and whether the connection was closed ("after_closed").
"conv": [c, t] sends turn t of conversation c: a system prompt of
1,500 bytes that names the conversation, then t user messages with the
answers between them, so that two turns of one conversation share a long
prefix and two conversations share none.
"then" is a second
request sent on the same connection "after_ms" after the first and before
the first one's answer is read; its result is the "then" of the step's line.

Prints one JSON line per step: request id, status (0: no answer), the
endpoint, connection number and request id the backend put in its answer.
It never prints a request body.
"""
import json
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor

HOST, PORT = sys.argv[1], int(sys.argv[2])
PLAN = json.load(open(sys.argv[3]))
TLS = PLAN.get("tls", False)


def connect():
    s = socket.create_connection((HOST, PORT), timeout=15)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if TLS:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(s)
    return s


def filler(seed, n):
    words = ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf",
             "hotel", "india", "juliet", "kilo", "lima"]
    out, i, length = [], seed, 0
    while length < n:
        w = words[i % len(words)]
        out.append(w)
        length += len(w) + 1
        i = (i * 7 + 3) % len(words)
    return " ".join(out)[:n]


def messages(step):
    if "conv" not in step:
        return [{"role": "user", "content": "hello"}]
    c, turns = step["conv"]
    msgs = [{"role": "system",
             "content": "System prompt of conversation %d. %s" % (c, filler(c, 1500))}]
    for t in range(turns):
        msgs.append({"role": "user", "content": "Question %d of %d. %s" % (t, c, filler(c * 31 + t, 600))})
        if t < turns - 1:
            msgs.append({"role": "assistant", "content": "Answer %d of %d. %s" % (t, c, filler(c * 17 + t, 600))})
    return msgs


def request_bytes(step):
    if step.get("raw"):
        return b"\x01\x02 bepool not http " + step["rid"].encode() + b"\r\n\r\n"
    body = json.dumps({"model": step.get("model", "bepool-model"),
                       "messages": messages(step)}).encode()
    if step.get("method") == "GET":
        return ("GET %s HTTP/1.1\r\nHost: %s\r\nX-Request-Id: %s\r\n\r\n" % (
            step.get("path", "/v1/chat/completions"), step.get("host", "%s:%d" % (HOST, PORT)),
            step["rid"])).encode()
    head = ["POST %s HTTP/1.1" % step.get("path", "/v1/chat/completions"),
            "Host: %s" % step.get("host", "%s:%d" % (HOST, PORT)),
            "Content-Type: application/json", "X-Request-Id: %s" % step["rid"]]
    for k, v in step.get("headers", {}).items():
        head.append("%s: %s" % (k, v))
    if step.get("abort") == "body":
        head.append("Content-Length: %d" % (len(body) + 4096))
    else:
        head.append("Content-Length: %d" % len(body))
    return ("\r\n".join(head) + "\r\n\r\n").encode() + body


def read_answer(s):
    buf = b""
    while b"\r\n\r\n" not in buf:
        d = s.recv(65536)
        if not d:
            return 0, {}
        buf += d
    head, _, body = buf.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1])
    n = 0
    for line in lines[1:]:
        k, _, v = line.partition(":")
        if k.strip().lower() == "content-length":
            n = int(v)
    while len(body) < n:
        d = s.recv(65536)
        if not d:
            break
        body += d
    try:
        return status, json.loads(body[:n])
    except ValueError:
        return status, {}


def one(step, s=None):
    own = s is None
    out = {"rid": step["rid"], "status": 0, "ep": None, "conn": None, "echo": None}
    if step.get("gap_ms"):
        time.sleep(step["gap_ms"] / 1000.0)
    try:
        if own:
            s = connect()
        s.sendall(request_bytes(step))
        nxt = step.get("then")
        if nxt:
            time.sleep(nxt.get("after_ms", 0) / 1000.0)
            s.sendall(request_bytes(nxt))
        if step.get("abort"):
            time.sleep(0.15)
        else:
            status, ans = read_answer(s)
            out.update(status=status, ep=ans.get("ep"), conn=ans.get("conn"), echo=ans.get("rid"))
            if step.get("linger_ms"):
                out.update(after_bytes=0, after_closed=False)
                s.settimeout(step["linger_ms"] / 1000.0)
                try:
                    d = s.recv(65536)
                    out.update(after_bytes=len(d), after_closed=not d,
                               after_head=d[:12].decode("latin-1"))
                except socket.timeout:
                    pass
            if nxt:
                out["then"] = {"rid": nxt["rid"], "status": 0}
                status, ans = read_answer(s)
                out["then"].update(status=status, ep=ans.get("ep"), echo=ans.get("rid"))
    except (OSError, ValueError, IndexError) as e:
        out["error"] = type(e).__name__
    finally:
        if (own or step.get("abort")) and s is not None:
            s.close()
    return out


def main():
    steps = PLAN["steps"]
    conc = PLAN.get("conc", 1)
    if conc > 1:
        with ThreadPoolExecutor(conc) as ex:
            results = list(ex.map(one, steps))
    else:
        kept, results = {}, []
        for step in steps:
            name = step.get("conn")
            if name is None:
                results.append(one(step))
                continue
            if name not in kept:
                kept[name] = connect()
            results.append(one(step, kept[name]))
            if step.get("abort"):
                del kept[name]
        for s in kept.values():
            s.close()
    for r in results:
        print(json.dumps(r))


if __name__ == "__main__":
    main()
