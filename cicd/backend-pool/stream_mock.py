#!/usr/bin/env python3
"""stream_mock.py - a backend that keeps every byte it received.

The refused-request legs of validation.sh start it beside the scenario's mock:
  stream_mock.py <name> <port> <receipts-file> [--tls <crt> <key>]

For every accepted connection, numbered from 1:
  <dir>/streams/<name>-<no>.bin   every byte received, in order (after TLS)
  <dir>/streams/<name>-<no>.idx   one line a read: seconds, bytes
  <receipts>.conns                {"conn", "peer"} when accepted
  <receipts>.ends                 {"conn", "end", "len", "sha256"} when ended
and receipts: {"rid","ep","conn","event":"head"} when a request's head is
read, {"rid","ep","conn","status":200} when it is answered,
{"rid":"-","event":"bad"} for bytes that are no request.

A whole request (Content-Length or chunked body) is answered 200 with
{"rid","ep","conn"}. Bytes that are no HTTP request are answered 400 once; the
connection is read on to its end and nothing more is answered.
"""
import hashlib, json, os, re, socket, ssl, sys, threading, time

NAME, PORT, RECEIPTS = sys.argv[1], int(sys.argv[2]), sys.argv[3]
SD = os.path.join(os.path.dirname(RECEIPTS), "streams")
os.makedirs(SD, exist_ok=True)
TLS_CTX = None
if "--tls" in sys.argv:
    i = sys.argv.index("--tls")
    TLS_CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    TLS_CTX.load_cert_chain(sys.argv[i + 1], sys.argv[i + 2])
lock = threading.Lock()
REQ_LINE = re.compile(rb"^[A-Z]{3,10} \S+ HTTP/1\.[01]$")


def note(path, rec):
    with lock:
        with open(path, "a") as f:
            f.write(json.dumps(rec) + "\n")


def split_request(buf):
    """(state, head, total): state 'more', 'bad' or 'ok'; total = bytes of one whole request."""
    while buf[:2] == b"\r\n":
        return "skip", None, 2
    end = buf.find(b"\r\n\r\n")
    line = buf.split(b"\r\n", 1)[0]
    if end < 0:
        if b"\r\n" in buf and not REQ_LINE.match(line):
            return "bad", None, 0
        return ("more", None, 0) if len(buf) < 65536 else ("bad", None, 0)
    if not REQ_LINE.match(line):
        return "bad", None, 0
    head = buf[:end + 4]
    hl = head.lower()
    if re.search(rb"\r\ntransfer-encoding:[^\r]*chunked", hl):
        pos = end + 4
        while True:
            e = buf.find(b"\r\n", pos)
            if e < 0:
                return "head", head, 0
            try:
                n = int(buf[pos:e].split(b";")[0].strip() or b"x", 16)
            except ValueError:
                return "bad", None, 0
            if n == 0:
                t = buf.find(b"\r\n\r\n", e)
                if t < 0:
                    return "head", head, 0
                return "ok", head, t + 4
            pos = e + 2 + n + 2
            if pos > len(buf):
                return "head", head, 0
    m = re.search(rb"\r\ncontent-length: *(\d+)", hl)
    n = int(m.group(1)) if m else 0
    if len(buf) < end + 4 + n:
        return "head", head, 0
    return "ok", head, end + 4 + n


def hdr(head, name):
    m = re.search(rb"(?i)\r\n" + name + rb": *([^\r]*)", head)
    return m.group(1).decode("latin-1") if m else None


def serve(sock, peer, no):
    base = os.path.join(SD, "%s-%06d" % (NAME, no))
    sha, total, buf, dead, seen_head = hashlib.sha256(), 0, b"", False, False
    try:
        if TLS_CTX is not None:
            sock = TLS_CTX.wrap_socket(sock, server_side=True)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with open(base + ".bin", "ab", buffering=0) as fb, open(base + ".idx", "a") as fi:
            while True:
                d = sock.recv(65536)
                if not d:
                    break
                fb.write(d)
                fi.write("%.6f %d\n" % (time.time(), len(d)))
                fi.flush()
                sha.update(d)
                total += len(d)
                if dead:
                    continue
                buf += d
                while buf:
                    st, head, n = split_request(buf)
                    if st == "skip":
                        buf = buf[n:]
                        continue
                    if st == "more":
                        break
                    if st == "bad":
                        note(RECEIPTS, {"rid": "-", "ep": NAME, "conn": no, "event": "bad"})
                        try:
                            sock.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        except OSError:
                            pass
                        dead, buf = True, b""
                        break
                    rid = hdr(head, b"x-request-id") or "-"
                    path = head.split(b" ", 2)[1]
                    ctl = path == b"/health"
                    if not seen_head and not ctl:
                        note(RECEIPTS, {"rid": rid, "ep": NAME, "conn": no, "event": "head"})
                        seen_head = True
                    if st == "head":
                        break
                    buf, seen_head = buf[n:], False
                    delay = hdr(head, b"x-mock-delay-ms")
                    if delay and delay.isdigit():
                        time.sleep(int(delay) / 1000.0)
                    body = b"{}" if ctl else json.dumps({"rid": rid, "ep": NAME, "conn": no}).encode()
                    try:
                        sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
                        st2 = 200
                    except OSError:
                        st2 = 0
                    if not ctl:
                        note(RECEIPTS, {"rid": rid, "ep": NAME, "conn": no, "status": st2})
    except (OSError, ssl.SSLError):
        pass
    finally:
        note(RECEIPTS + ".ends", {"conn": no, "end": time.time(), "len": total, "sha256": sha.hexdigest()})
        try:
            sock.close()
        except OSError:
            pass


if __name__ == "__main__":
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("0.0.0.0", PORT))
    ls.listen(256)
    no = 0
    while True:
        c, addr = ls.accept()
        no += 1
        note(RECEIPTS + ".conns", {"conn": no, "peer": addr[0]})
        threading.Thread(target=serve, args=(c, addr[0], no), daemon=True).start()
