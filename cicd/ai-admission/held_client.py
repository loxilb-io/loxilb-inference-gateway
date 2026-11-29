#!/usr/bin/env python3
"""held_client.py - one client connection held across a rule's delete.

The connection sends a first request and reads its answer, prints "READY",
then waits for the file --go to exist (the caller deletes the rule in
between) and sends a second request on the same connection. What the second
request got is printed as one JSON line:

  {"first": "200", "second": "503", "second_body": "...", "closed": true}

"second" is the status of the answer, or "CLOSED" when the connection ended
before one, or "RST" for an HTTP/2 stream reset. "closed" says whether the
connection ended within --close-wait-s after that answer (HTTP/1.1 only).

  --proto h1   HTTP/1.1, the first request with --key as X-Api-Key, the
               second without it (--second-key to give it one)
  --proto h2   HTTP/2 (h2c), the two requests as two streams

Usage: held_client.py <host> <port> --go FILE [--proto h1|h2] [--key K]
                      [--second-key K] [--model M] [--nonce-prefix P]
"""
import argparse
import json
import os
import socket
import sys
import time


def body_of(model, nonce):
    return json.dumps({"model": model, "messages": [{"role": "user", "content": nonce}]}).encode()


def wait_go(path, secs=60):
    end = time.monotonic() + secs
    while time.monotonic() < end:
        if os.path.exists(path):
            return True
        time.sleep(0.1)
    return False


# ---- HTTP/1.1 ---------------------------------------------------------------

def h1_request(sock, host, port, nonce, key, body):
    lines = ["POST /v1/chat/completions HTTP/1.1", "Host: %s:%d" % (host, port),
             "Content-Type: application/json", "Content-Length: %d" % len(body),
             "X-Request-Id: %s" % nonce, "X-Test-Nonce: %s" % nonce]
    if key:
        lines.append("X-Api-Key: %s" % key)
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode() + body)


def h1_response(sock, buf):
    """(status, body, rest of buf) of the next answer, or (None, b"", buf)
    when the connection ended first."""
    while b"\r\n\r\n" not in buf:
        data = sock.recv(65536)
        if not data:
            return None, b"", buf
        buf += data
    head, _, buf = buf.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = lines[0].split(" ")[1] if len(lines[0].split(" ")) > 1 else "?"
    hdrs = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        hdrs[k.strip().lower()] = v.strip()
    if "content-length" in hdrs:
        n = int(hdrs["content-length"])
        while len(buf) < n:
            data = sock.recv(65536)
            if not data:
                break
            buf += data
        return status, buf[:n], buf[n:]
    if "chunked" in hdrs.get("transfer-encoding", "").lower():
        out = b""
        while True:
            while b"\r\n" not in buf:
                data = sock.recv(65536)
                if not data:
                    return status, out, b""
                buf += data
            size_line, _, buf = buf.partition(b"\r\n")
            size = int(size_line.split(b";")[0], 16)
            while len(buf) < size + 2:
                data = sock.recv(65536)
                if not data:
                    return status, out + buf, b""
                buf += data
            out += buf[:size]
            buf = buf[size + 2:]
            if size == 0:
                return status, out, buf
    # Delimited by the close.
    while True:
        data = sock.recv(65536)
        if not data:
            return status, buf, b""
        buf += data


def run_h1(a):
    sock = socket.create_connection((a.host, a.port), timeout=20)
    h1_request(sock, a.host, a.port, a.nonce_prefix + "-1", a.key, body_of(a.model, "first"))
    first, _, buf = h1_response(sock, b"")
    print("READY", flush=True)
    res = {"first": first or "CLOSED"}
    if not wait_go(a.go):
        res["second"] = "NO-GO"
        print(json.dumps(res), flush=True)
        return 1
    try:
        h1_request(sock, a.host, a.port, a.nonce_prefix + "-2", a.second_key, body_of(a.model, "second"))
        second, body, buf = h1_response(sock, buf)
    except OSError as e:
        second, body = None, str(e).encode()
    res["second"] = second or "CLOSED"
    res["second_body"] = body.decode("utf8", "replace")[:200]
    closed = second is None
    if not closed:
        sock.settimeout(a.close_wait_s)
        try:
            closed = sock.recv(1) == b""
        except socket.timeout:
            closed = False
        except OSError:
            closed = True
    res["closed"] = closed
    sock.close()
    print(json.dumps(res), flush=True)
    return 0


# ---- HTTP/2 -----------------------------------------------------------------

def run_h2(a):
    import h2.config
    import h2.connection
    import h2.events

    sock = socket.create_connection((a.host, a.port), timeout=20)
    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True, header_encoding=None))
    conn.initiate_connection()
    sock.sendall(conn.data_to_send())

    def stream(nonce, key):
        sid = conn.get_next_available_stream_id()
        body = body_of(a.model, nonce)
        hdrs = [(":method", "POST"), (":path", "/v1/chat/completions"), (":scheme", "http"),
                (":authority", "%s:%d" % (a.host, a.port)), ("content-type", "application/json"),
                ("content-length", str(len(body))), ("x-request-id", nonce), ("x-test-nonce", nonce)]
        if key:
            hdrs.append(("x-api-key", key))
        conn.send_headers(sid, hdrs)
        conn.send_data(sid, body, end_stream=True)
        sock.sendall(conn.data_to_send())
        status, out = None, bytearray()
        end = time.monotonic() + 20
        while time.monotonic() < end:
            try:
                data = sock.recv(65536)
            except socket.timeout:
                break
            if not data:
                return status or "CLOSED", bytes(out)
            for ev in conn.receive_data(data):
                if getattr(ev, "stream_id", None) != sid:
                    continue
                if isinstance(ev, h2.events.ResponseReceived):
                    for n, v in ev.headers:
                        if (n.decode() if isinstance(n, bytes) else n) == ":status":
                            status = v.decode() if isinstance(v, bytes) else v
                elif isinstance(ev, h2.events.DataReceived):
                    out += ev.data
                    conn.acknowledge_received_data(len(ev.data), sid)
                elif isinstance(ev, h2.events.StreamEnded):
                    sock.sendall(conn.data_to_send())
                    return status or "NONE", bytes(out)
                elif isinstance(ev, h2.events.StreamReset):
                    return "RST", bytes(out)
            pending = conn.data_to_send()
            if pending:
                sock.sendall(pending)
        return status or "TIMEOUT", bytes(out)

    first, _ = stream(a.nonce_prefix + "-1", a.key)
    print("READY", flush=True)
    res = {"first": first}
    if not wait_go(a.go):
        res["second"] = "NO-GO"
        print(json.dumps(res), flush=True)
        return 1
    second, body = stream(a.nonce_prefix + "-2", a.second_key or a.key)
    res["second"] = second
    res["second_body"] = body.decode("utf8", "replace")[:200]
    try:
        sock.close()
    except OSError:
        pass
    print(json.dumps(res), flush=True)
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("host")
    ap.add_argument("port", type=int)
    ap.add_argument("--go", required=True)
    ap.add_argument("--proto", choices=("h1", "h2"), default="h1")
    ap.add_argument("--key", default="")
    ap.add_argument("--second-key", default="")
    ap.add_argument("--model", default="cap-model")
    ap.add_argument("--nonce-prefix", default="held")
    ap.add_argument("--close-wait-s", type=float, default=3.0)
    a = ap.parse_args()
    return run_h1(a) if a.proto == "h1" else run_h2(a)


if __name__ == "__main__":
    sys.exit(main())
