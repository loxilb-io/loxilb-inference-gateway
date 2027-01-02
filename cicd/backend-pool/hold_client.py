#!/usr/bin/env python3
"""hold_client.py <vip> <plan.json> - the client of the HOLD rows: it plays
timed writes on one or more connections and says what came back, and when.

Plan: {"port": n, "conns": {<name>: {"n": answers waited for, "cap": seconds at
most, "tls": false, "rcvbuf": 0, "read_after": 0, "pace_ms": 0, "ev": [[t, x],
...]}}}. x is base64 text, written t seconds after the start, or "fin" (what
has arrived is read, then the connection is closed), "rst" (it is reset) or
"shut" (its write side is shut, reading goes on).
With rcvbuf the receive buffer is that small, nothing is read before
read_after, and each read of 64 KiB is followed by a pause of pace_ms.
A connection is watched for 0.7 s after its last answer.

Prints one JSON line: {<name>: {"answers": [...], "end": kept, closed or left,
"left_at": seconds since the epoch}}. An answer with neither a length nor
chunks runs to the end of the connection. An answer: status, rid (the request id
the backend echoed), whole, begin and end (seconds after the start), says (its
Connection header), got and of (the body bytes that arrived, and its
Content-Length)."""
import base64
import json
import socket
import ssl
import struct
import sys
import threading
import time

VIP, PLAN = sys.argv[1], json.load(open(sys.argv[2]))


def chunks(b, pos):
    """the end of the chunked body that begins at pos, and the body; -1 when it is not all there"""
    out = b""
    while True:
        e = b.find(b"\r\n", pos)
        if e < 0:
            return -1, out
        n = int(b[pos:e].split(b";")[0], 16)
        if len(b) < e + 2 + n + 2:
            return -1, out
        out += b[e + 2:e + 2 + n]
        pos = e + 2 + n + 2
        if n == 0:
            return pos, out


def parse(b, marks, full, closed=False):
    """the answers in b; marks: (bytes received, time) after each read; closed: the gateway ended the connection"""
    def when(off):
        return next((round(t, 3) for n, t in marks if n > off), None)
    out, pos = [], 0
    while True:
        h = b.find(b"\r\n\r\n", pos)
        if h < 0:
            if pos < len(b):
                out.append({"status": 0, "whole": False, "rid": None, "begin": when(pos), "end": None, "says": None, "got": None, "of": None})
            return out
        lines = b[pos:h].decode("latin-1").split("\r\n")
        f = {k.strip().lower(): v.strip() for k, _, v in (l.partition(":") for l in lines[1:])}
        try:
            st = int(lines[0].split()[1])
        except (IndexError, ValueError):
            st = -1            # bytes that are no answer where one should begin
        if "chunked" in f.get("transfer-encoding", ""):
            end, body = chunks(bytes(b), h + 4)
        elif "content-length" not in f and st >= 200 and st not in (204, 304):
            end, body = len(b) if closed else -1, bytes(b[h + 4:])
        else:
            end = h + 4 + int(f.get("content-length", 0))
            body = bytes(b[h + 4:end]) if full else b""
            end = end if end <= len(b) else -1
        rid = None
        if full:
            text = body.split(b"\n")[0]
            try:
                rid = json.loads(text[6:] if text.startswith(b"data: ") else body).get("rid")
            except (ValueError, AttributeError):
                pass
        out.append({"status": st, "whole": end > 0, "rid": rid, "begin": when(pos), "end": when(end - 1) if end > 0 else None,
                    "says": f.get("connection"), "got": len(body) if full else None,
                    "of": int(f["content-length"]) if "content-length" in f else None})
        if end < 0 or st < 0:
            return out
        pos = end


def run(c, t0, res):
    b, marks, ev = bytearray(), [], list(c["ev"])
    end, left, last = "kept", None, None
    s = socket.socket()
    if c.get("rcvbuf"):
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, c["rcvbuf"])
    s.settimeout(5)
    try:
        s.connect((VIP, PLAN["port"]))
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if c.get("tls"):
            x = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            x.check_hostname, x.verify_mode = False, ssl.CERT_NONE
            s = x.wrap_socket(s)
        while time.time() - t0 < c["cap"]:
            now = time.time() - t0
            if ev and now >= ev[0][0]:
                what = ev.pop(0)[1]
                if what == "shut":
                    s.shutdown(socket.SHUT_WR)
                    last = time.time()
                    continue
                if what in ("fin", "rst"):
                    if what == "rst":
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    else:      # unread bytes would turn the close into a reset
                        s.setblocking(False)
                        try:
                            while s.recv(65536):
                                pass
                        except OSError:
                            pass
                    left = time.time()
                    s.close()
                    end = "left"
                    break
                s.settimeout(5)
                try:
                    s.sendall(base64.b64decode(what))
                except OSError:
                    pass       # an answer sent ahead of the close is still read
                last = time.time()
                continue
            if now < c.get("read_after", 0):
                time.sleep(0.01)
                continue
            s.settimeout(0.01)
            try:
                d = s.recv(65536)
            except (socket.timeout, ssl.SSLWantReadError):
                got = parse(b, marks, False)
                if not ev and len(got) >= c["n"] and got[-1]["whole"] and time.time() > max(last, t0 + marks[-1][1]) + 0.7:
                    break
                continue
            except OSError:
                d = b""
            if not d:
                end = "closed"
                break
            b += d
            marks.append((len(b), time.time() - t0))
            if c.get("pace_ms"):
                time.sleep(c["pace_ms"] / 1000.0)
    except OSError as e:
        end = type(e).__name__
    finally:
        s.close()
    res.update({"answers": parse(b, marks, True, end == "closed"), "end": end, "left_at": left})


out = {k: {} for k in PLAN["conns"]}
start = time.time()
ts = [threading.Thread(target=run, args=(c, start, out[k])) for k, c in PLAN["conns"].items()]
for t in ts:
    t.start()
for t in ts:
    t.join()
print(json.dumps(out), flush=True)
