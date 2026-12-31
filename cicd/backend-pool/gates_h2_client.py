#!/usr/bin/env python3
"""gates_h2_client.py <vip> - - the HTTP/2 client of arm gates. Plans are read
from stdin, one a line; a plan is one connection, its streams in order.

Plan: {"port": n, "tls": false, "steps": [...], "idle_s": 0}
A step: "rid", "host", "path", "body" (text), "ctype" (absent: none sent),
"headers": {}, "split_ms": 0 (HEADERS in one write and DATA in another, that
much later; 0: both in one), "hold": false (only the HEADERS now; the DATA
goes out after the next step's HEADERS, so both streams are open at once),
"later": false (its answer is waited for at the last step only), "pause": false
(before this step the line {"paused": <step>} is printed and a line read).
A stream is answered before the next step is written, but for a held one and
a later one.
With idle_s the connection is then watched that long.

Prints one JSON line a plan: per stream its status (0: none), "reset" (the error code
of a RST_STREAM), the endpoint and request id of the backend's answer and the
answer's error code; "end": kept or closed; "closed_ms": the time from the
last answer to the close. No body is printed."""
import json
import socket
import ssl
import sys
import time

import h2.config
import h2.connection
import h2.events
import h2.exceptions

VIP = sys.argv[1]
PLAN = {}
WAIT = 12.0


class Conn:
    def __init__(self):
        self.sock = socket.create_connection((VIP, PLAN["port"]), timeout=10)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if PLAN.get("tls"):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.set_alpn_protocols(["h2"])
            self.sock = ctx.wrap_socket(self.sock)
            if self.sock.selected_alpn_protocol() != "h2":
                raise OSError("no h2")
        self.c = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=True, header_encoding="utf-8"))
        self.c.initiate_connection()
        self.flush()
        self.res = {}
        self.closed = False

    def flush(self):
        data = self.c.data_to_send()
        if data:
            self.sock.sendall(data)

    def pump(self, t):
        """one read; a close or a GOAWAY ends the connection"""
        self.sock.settimeout(max(0.02, t))
        try:
            data = self.sock.recv(65536)
        except (socket.timeout, ssl.SSLWantReadError):
            return
        except OSError:
            data = b""
        if not data:
            self.closed = True
            return
        for ev in self.c.receive_data(data):
            r = self.res.get(getattr(ev, "stream_id", None))
            if isinstance(ev, h2.events.ConnectionTerminated):
                self.closed = True
            elif isinstance(ev, h2.events.DataReceived):
                self.c.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                if r:
                    r["body"] += ev.data
            elif r and isinstance(ev, h2.events.ResponseReceived):
                r["status"] = int(dict(ev.headers).get(":status", "0"))
            elif r and isinstance(ev, h2.events.StreamEnded):
                r["done"] = True
            elif r and isinstance(ev, h2.events.StreamReset):
                r["done"] = True
                r["reset"] = int(ev.error_code)
        if not self.closed:
            self.flush()

    def head(self, st):
        sid = self.c.get_next_available_stream_id()
        h = [(":method", "POST"), (":path", st["path"]), (":scheme", "https" if PLAN.get("tls") else "http"),
             (":authority", st["host"]), ("x-request-id", st["rid"])]
        if st.get("ctype"):
            h.append(("content-type", st["ctype"]))
        h += [(k.lower(), v) for k, v in st.get("headers", {}).items()]
        self.res[sid] = {"status": 0, "reset": None, "body": b"", "done": False}
        self.c.send_headers(sid, h, end_stream=False)
        return sid

    def data(self, sid, st):
        """the whole body; the rows' bodies are below one frame and one window"""
        if not self.res[sid]["done"]:
            self.c.send_data(sid, st["body"].encode(), end_stream=True)

    def wait(self, sids):
        end = time.time() + WAIT
        while not self.closed and time.time() < end and not all(self.res[s]["done"] for s in sids):
            self.pump(end - time.time())


def answer(r):
    try:
        j = json.loads(r["body"])
    except ValueError:
        j = {}
    if not isinstance(j, dict):
        j = {}
    err = j.get("error")
    if isinstance(err, dict):
        err = err.get("code") or err.get("type")
    return {"status": r["status"], "reset": r["reset"], "ep": j.get("ep"), "echo": j.get("rid"), "code": err}


def once(steps):
    out = {"answers": [], "end": None, "closed_ms": None}
    c, sids = None, []
    try:
        c = Conn()
        held = None
        for n, st in enumerate(steps):
            if st.get("pause"):
                print(json.dumps({"paused": n}), flush=True)
                sys.stdin.readline()
            sid = c.head(st)
            sids.append(sid)
            if st.get("hold"):
                c.flush()
                held = (sid, st)
                continue
            if held or st.get("split_ms"):
                c.flush()
                time.sleep((st.get("split_ms") or 20) / 1000.0)
                c.pump(0.02)     # a stream refused on its HEADERS gets no DATA
            if held:
                c.data(*held)
                held = None
            c.data(sid, st)
            c.flush()
            c.wait([s for s, x in zip(sids, steps) if n == len(steps) - 1 or not x.get("later")])
        last = time.time()
        while PLAN.get("idle_s") and not c.closed and time.time() < last + PLAN["idle_s"]:
            c.pump(last + PLAN["idle_s"] - time.time())
        out["end"] = "closed" if c.closed else "kept"
        if c.closed:
            out["closed_ms"] = int((time.time() - last) * 1000)
        c.sock.close()
    except (OSError, h2.exceptions.ProtocolError) as e:
        out["error"] = type(e).__name__
        out["end"] = "error"
    out["answers"] = [answer(c.res[s]) for s in sids] if c else []
    while len(out["answers"]) < len(steps):
        out["answers"].append({"status": 0, "reset": None})
    print(json.dumps(out), flush=True)


for line in sys.stdin:
    PLAN = json.loads(line)
    once(PLAN["steps"])
