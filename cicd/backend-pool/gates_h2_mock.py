#!/usr/bin/env python3
"""gates_h2_mock.py <name> <port> <receipts-file> - an h2c (HTTP/2, prior
knowledge) backend for the HTTP/2 rows of arm gates.

One receipt per request, written when its stream has ended: request id,
endpoint name, "key" and "bearer" (the first 12 hex digits of the SHA-256 of
an X-Api-Key and of an Authorization header that arrived) and "body" (the same
of the request body). It records no other request text. The answer is 200
{"ep": <name>, "rid": <request id>}; X-Mock-Delay-Ms makes it wait first."""
import hashlib
import json
import socket
import sys
import threading
import time

import h2.config
import h2.connection
import h2.events
import h2.exceptions

NAME, PORT, RECEIPTS = sys.argv[1], int(sys.argv[2]), sys.argv[3]
lock = threading.Lock()


def digest(b):
    return hashlib.sha256(b).hexdigest()[:12]


class Conn:
    def __init__(self, sock):
        self.sock = sock
        self.c = h2.connection.H2Connection(
            config=h2.config.H2Configuration(client_side=False, header_encoding="utf-8"))
        self.wl = threading.Lock()
        self.open = {}

    def flush(self):
        data = self.c.data_to_send()
        if data:
            self.sock.sendall(data)

    def answer(self, sid, hdrs, body):
        rec = {"rid": hdrs.get("x-request-id", "-"), "ep": NAME, "body": digest(body)}
        for field, name in (("key", "x-api-key"), ("bearer", "authorization")):
            if name in hdrs:
                rec[field] = digest(hdrs[name].encode())
        with lock:
            with open(RECEIPTS, "a") as f:
                f.write(json.dumps(rec) + "\n")
        time.sleep(int(hdrs.get("x-mock-delay-ms", "0")) / 1000.0)
        doc = json.dumps({"ep": NAME, "rid": rec["rid"]}).encode()
        with self.wl:
            try:
                self.c.send_headers(sid, [(":status", "200"), ("content-type", "application/json"),
                                          ("content-length", str(len(doc)))])
                self.c.send_data(sid, doc, end_stream=True)
                self.flush()
            except (h2.exceptions.ProtocolError, OSError):
                pass

    def run(self):
        try:
            with self.wl:
                self.c.initiate_connection()
                self.flush()
            while True:
                data = self.sock.recv(65536)
                if not data:
                    break
                with self.wl:
                    for ev in self.c.receive_data(data):
                        if isinstance(ev, h2.events.RequestReceived):
                            self.open[ev.stream_id] = [dict(ev.headers), b""]
                        elif isinstance(ev, h2.events.DataReceived):
                            self.c.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                            if ev.stream_id in self.open:
                                self.open[ev.stream_id][1] += ev.data
                        elif isinstance(ev, h2.events.StreamReset):
                            self.open.pop(ev.stream_id, None)
                        elif isinstance(ev, h2.events.StreamEnded) and ev.stream_id in self.open:
                            hdrs, body = self.open.pop(ev.stream_id)
                            threading.Thread(target=self.answer, args=(ev.stream_id, hdrs, body), daemon=True).start()
                    self.flush()
        except (h2.exceptions.ProtocolError, OSError):
            pass
        self.sock.close()


s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", PORT))
s.listen(256)
while True:
    k, _ = s.accept()
    k.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    threading.Thread(target=Conn(k).run, daemon=True).start()
