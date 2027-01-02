#!/usr/bin/env python3
"""gates_hold.py <container prefix> <run dir> <legs file> - the HOLD rows of
backend-pool: a request (r2) that a client sends on an HTTP/1.1 connection
before the answer to the one before it (r1) has arrived waits for that answer,
and is then checked, routed and answered as a first request would be.

The shapes a row is sent in (r1's answer waits 1.5 s unless the row says so):
  w1  both requests in one write
  s1  r1 and r2's head in one write, r2's body 0.3 s later
  w2  r2 whole, 0.3 s after r1
  s2  r2's head 0.3 s after r1, its body 0.3 s after that
A row states the answers in their order (200:r1 is the backend's answer that
names r1, "-cut" one that did not end), whether the connection was kept or
closed, and which backend each request arrived at (the mocks' receipts, by
request id). One line per row in <run dir>/evidence/hold-rows.txt, one LEG
line per group in the legs file."""
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time

P, RUN, LEGS = sys.argv[1:4]
VIP, HOST = "10.10.10.254", "app.example"
API = "http://127.0.0.1:11111/netlox/v1"
ISSUER = "http://31.31.31.1:8120"
EPS = ("ep1", "ep2", "ep3", "ep4")
ROWS = os.path.join(RUN, "evidence", "hold-rows.txt")
CHAT = "/v1/chat/completions"
results = {}
serial = [0]


def sh(cmd, timeout=120):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout


def api(method, path, body=None):
    cmd = ["docker", "exec", P + "llb1", "curl", "-s", "-m", "15", "-w", "\n%{http_code}", "-X", method, API + path]
    if body is not None:
        cmd += ["-H", "Content-Type: application/json", "-d", json.dumps(body)]
    text, _, code = sh(cmd).rpartition("\n")
    return int(code or 0), text


def note(leg, name, got, want):
    """want: the row's whole text, or a tuple of the texts it may be"""
    want = want if isinstance(want, tuple) else (want,)
    results.setdefault(leg, []).append((name, got in want))
    with open(ROWS, "a") as f:
        f.write("ROW %s %s %s observed: %s || wanted: %s\n" % (leg, name, "PASS" if got in want else "FAIL", got, " or ".join(want)))


def tell(leg, name, text):
    with open(ROWS, "a") as f:
        f.write("INFO %s %s %s\n" % (leg, name, text))


def leg_lines():
    with open(LEGS, "a") as f:
        for leg, rows in results.items():
            bad = [r for r, ok in rows if not ok]
            line = "LEG %s %s %d of %d rows%s\n" % (
                leg, "FAIL" if bad else "PASS", len(rows) - len(bad), len(rows),
                ("; not: " + " ".join(bad[:6]) + (" ..." if len(bad) > 6 else "")) if bad else "")
            f.write(line)
            print(line, end="")


def must(what, answer):
    code, text = answer
    if code // 100 != 2:
        note("HOLD-SETUP", what.replace(" ", "-"), "%d %s" % (code, " ".join(text.split())[:200]), "done")
        leg_lines()
        sys.exit(0)
    return text


# ------------------------------------------------------------------ requests
def rq(rid, path=CHAT, model=None, key=None, bearer=None, hosts=(HOST,), ctype="application/json", stream=False, **mock):
    """head and body of a request; mock: X-Mock-* headers, or any other with its underscores as dashes"""
    d = {"messages": [{"role": "user", "content": "hello"}]}
    if model:
        d["model"] = model
    if stream:
        d["stream"] = True
    body = json.dumps(d).encode()
    h = ["POST %s HTTP/1.1" % path] + ["Host: %s" % x for x in hosts] + ["Content-Type: %s" % ctype, "X-Request-Id: %s" % rid]
    if key:
        h.append("X-Api-Key: %s" % key)
    if bearer:
        h.append("Authorization: Bearer %s" % bearer)
    for k, v in mock.items():
        h.append("%s: %s" % ({"delay": "X-Mock-Delay-Ms", "stream_ms": "X-Mock-Stream-Ms", "tick": "X-Mock-Tick", "close": "X-Mock-Close",
                              "end_ms": "X-Mock-End-Ms", "pad": "X-Mock-Pad", "usage": "X-Mock-Usage"}.get(k, k.replace("_", "-")), v))
    h.append("Content-Length: %d" % len(body))
    return ("\r\n".join(h) + "\r\n\r\n").encode(), body


def ev(t, *parts):
    return [t, base64.b64encode(b"".join(parts)).decode()]


SHAPES = {
    "w1": lambda a, b: [ev(0, *a, *b)],
    "s1": lambda a, b: [ev(0, *a, b[0]), ev(0.3, b[1])],
    "w2": lambda a, b: [ev(0, *a), ev(0.3, *b)],
    "s2": lambda a, b: [ev(0, *a), ev(0.3, b[0]), ev(0.6, b[1])],
}
ALL = ("w1", "s1", "w2", "s2")


def play(port, conns, during=None):
    """runs the client; during(started) runs beside it"""
    serial[0] += 1
    name = "hold-%d.json" % serial[0]
    json.dump({"port": port, "conns": conns}, open(os.path.join(RUN, "h1", name), "w"))
    t = threading.Thread(target=during) if during else None
    if t:
        t.start()
    o = sh(["docker", "exec", P + "h1", "python3", "/opt/bepool/hold_client.py", VIP, "/opt/out/" + name])
    if t:
        t.join()
    time.sleep(0.3)
    try:
        return json.loads(o.strip().split("\n")[-1])
    except ValueError:
        return {k: {"answers": [], "end": "client-error", "left_at": None} for k in conns}


def receipts(rid):
    """what a backend received of that request: its name, its connection and the headers it saw"""
    out = {"eps": set()}
    for ep in EPS:
        try:
            for l in open(os.path.join(RUN, ep, "receipts.jsonl")):
                if '"%s"' % rid in l:
                    j = json.loads(l)
                    out["eps"].add(ep)
                    out.update({k: v for k, v in j.items() if k != "status"})
        except (OSError, ValueError):
            pass
    return out


def says(o, rids):
    """the row's text: answers, the connection, where each request arrived"""
    short = {rid: "r%d" % (i + 1) for i, rid in enumerate(rids)}
    a = ["%d%s%s" % (x["status"], ":" + short.get(x["rid"], "other") if x["rid"] else "", "" if x["whole"] else "-cut") for x in o["answers"]]
    at = ["%s=%s" % (short[r], "+".join(sorted(receipts(r)["eps"])) or "none") for r in rids]
    return "[%s] %s; %s" % (" ".join(a), o["end"], " ".join(at))


def row(leg, name, port, make, want, shapes=ALL, extra=None, offset=0.0, others=None, cap=6.0, then=(), info=None, **conn):
    """make(rid1, rid2): the two requests. want: the text of every shape.
    extra(o, rids): text added to the row's. others(prefix): further connections.
    then: events after the two requests. info(o): an INFO line beside the row."""
    for shape in shapes:
        pre = "h%s-%d-%s" % (name, port, shape)
        rids = [pre + "-1", pre + "-2"]
        events = [[t + offset, x] for t, x in SHAPES[shape](*make(*rids))] + list(then)
        conns = dict(others(pre) if others else {}, main=dict(conn, n=2, cap=cap, ev=events))
        o = play(port, conns)
        got = says(o["main"], rids)
        for k in sorted(set(conns) - {"main"}):
            got += " %s=%s" % (k, ",".join(str(a["status"]) for a in o[k]["answers"]) or "none")
        if extra:
            got += " " + extra(o["main"], rids)
        note(leg, "%s:%s" % (name, shape), got, want)
        if info:
            tell(leg, "%s:%s" % (name, shape), info(o["main"]))


def saw(field):
    """the header r2 arrived with"""
    return lambda o, rids: "r2 %s=%s" % (field, receipts(rids[1]).get(field) or "none")


def soon(o, rids):
    """how long after the end of r1's answer r2's begins"""
    a = o["answers"]
    if len(a) < 2 or a[0]["end"] is None:
        return "no second answer"
    ms = (a[1]["begin"] - a[0]["end"]) * 1000
    with open(ROWS, "a") as f:
        f.write("INFO HOLD-SOON %s %d ms\n" % (rids[0], ms))
    return "the second within 200 ms" if ms <= 200 else "the second after %d ms" % ms


# --------------------------------------------------------------------- rules
def rule(port, ep, **kw):
    sa = {"externalIP": VIP, "port": port, "protocol": "tcp", "sel": 0, "mode": 4, "inactiveTimeOut": 60, "name": "hold-%d-%d" % (port, ep)}
    sa.update(kw)
    must("rule %d" % port, api("POST", "/config/loadbalancer", {"serviceArguments": sa, "endpoints": [
        {"endpointIP": "31.31.3%d.1" % ep, "targetPort": 8000, "weight": 1}]}))


def path(x, **kw):
    return dict(host=HOST, path_prefix="/" + x, path_match_mode="prefix", **kw)


def ai(**kw):
    return dict(dict(sse_mode=True, fc_mode="observe"), **kw)


PP, PT, PD = 4401, 4402, 4403            # path rules: plain, over HTTPS, one whose rule is deleted under a waiting request
MM, MF = 4404, 4405                      # two AI-gateway rules by model; the second takes one request at a time
KEY, QUEUE, SHED = 4406, 4407, 4408      # one AI-gateway rule: with a key; one at a time and a queue; the same with a key, evicting
NET, NETP = 4409, 4410                   # forwarded network identity: an AI-gateway rule, a plain rule; neither declares api_key_auth
LLMD, SSE, SSET = 4411, 4412, 4413       # one AI-gateway rule, no api_key_auth: fc_llmd_headers on; nothing more; over HTTPS
JWT, BOTH, KNET, KLLMD = 4414, 4415, 4416, 4417   # api_key_auth jwt; apikey-or-jwt; required with identity; required with llm-d
PH = 4418                                # path rules that answer a client which half-closed (half_close_mode hold)
PB = 4419                                # path rules a and b, and /v1: an AI-gateway rule, one request at a time and a queue
ONE = dict(fc_mode="enforce", fc_max_outstanding=1)

open(ROWS, "a").close()
for _ in range(60):
    if api("GET", "/config/ai/apikey?tenant_id=hold-probe")[0] == 200:
        break
    time.sleep(1)


def key(tenant, **kw):
    return json.loads(must("key " + tenant, api("POST", "/config/ai/apikey", dict(kw, tenant_id=tenant, name=tenant + "-k"))))["raw_key"]


KA, KB = key("hold-a"), key("hold-b")
KM = key("hold-m", allowed_models=["hold-yes"])
BAD = "lxb_" + "0" * 40
must("JWT profile", api("POST", "/config/ai/jwtauthprofile", {"name": "hold-jwt", "issuer": ISSUER, "jwks_url": ISSUER + "/certs",
                                                              "audiences": ["gates"], "leeway_sec": 2, "refresh_sec": 300}))
for port, kw in ((PP, {}), (PT, {"security": 1}), (PD, {}), (PH, {"half_close_mode": "hold"}), (PB, {})):
    rule(port, 1, **path("a", **kw))
    rule(port, 2, **path("b", **kw))
rule(PP, 3, **path("c", proxyprotocolv2=True))
for port, kw in ((MM, {}), (MF, dict(ONE))):
    rule(port, 1, **ai(host=HOST, model_name="m%da" % port))
    rule(port, 2, **ai(host=HOST, model_name="m%db" % port, **kw))
rule(KEY, 2, **ai(api_key_auth="required"))
rule(QUEUE, 2, **ai(fc_max_queue_depth=4, fc_max_queue_wait_ms=8000, **ONE))
rule(SHED, 2, **ai(api_key_auth="required", fc_max_queue_depth=1, fc_max_queue_wait_ms=8000, fc_shed_queue="on", **ONE))
rule(NET, 2, **ai())
rule(NETP, 2)
rule(LLMD, 2, **ai(fc_llmd_headers="on"))
rule(SSE, 2, **ai())
rule(SSET, 2, **ai(security=1))
rule(JWT, 2, **ai(api_key_auth="jwt", jwt_auth_profile="hold-jwt"))
rule(BOTH, 2, **ai(api_key_auth="apikey-or-jwt", jwt_auth_profile="hold-jwt"))
rule(KNET, 2, **ai(api_key_auth="required"))
rule(KLLMD, 2, **ai(api_key_auth="required", fc_llmd_headers="on"))
must("identity binding", api("POST", "/config/ai/netidentity", {
    "name": "hold-net", "tenant": "hold-net", "match": {"cidr": ["10.10.10.1/32"]}, "forward_identity": True,
    "services": ["%s:%d" % (VIP, p) for p in (NET, NETP, KNET)]}))
time.sleep(3)
TOKEN = sh(["docker", "exec", P + "ep1", "python3", "/tmp/jwt_local.py", "mint", "/tmp", ISSUER, "gates", "hold-yes"]).strip()

SLOW = {"delay": 1500}
BOTH1, BOTH2 = "[200:r1 200:r2] kept; r1=ep1 r2=ep1", "[200:r1 200:r2] kept; r1=ep2 r2=ep2"
MOVED = "[200:r1 200:r2] kept; r1=ep1 r2=ep2"

# ------------------------------------------- served in order, by its own rule
row("HOLD-SERVED", "same-rule", PP, lambda a, b: (rq(a, "/a/x", **SLOW), rq(b, "/a/x")), BOTH1)
row("HOLD-SERVED", "other-rule", PP, lambda a, b: (rq(a, "/a/x", **SLOW), rq(b, "/b/x")), MOVED)
row("HOLD-SERVED", "other-model", MM, lambda a, b: (rq(a, model="m%da" % MM, **SLOW), rq(b, model="m%db" % MM)), MOVED)
row("HOLD-SERVED", "other-rule-tls", PT, lambda a, b: (rq(a, "/a/x", **SLOW), rq(b, "/b/x")), MOVED, tls=True)
row("HOLD-SERVED", "large-answer", PP, lambda a, b: (rq(a, "/a/x", pad=4 << 20), rq(b, "/b/x")), MOVED,
    cap=20.0, rcvbuf=65536, read_after=0.9, pace_ms=5)
# The wait is taken twice on what one read brought.
rids = ["hthree-%d" % j for j in (1, 2, 3)]
a, b, c = rq(rids[0], "/a/x", **SLOW), rq(rids[1], "/b/x", delay=300), rq(rids[2], "/c/x")
o = play(PP, {"main": {"n": 3, "cap": 7.0, "ev": [ev(0, *a, *b, *c)]}})
note("HOLD-SERVED", "three-rules:w1", says(o["main"], rids), "[200:r1 200:r2 200:r3] kept; r1=ep1 r2=ep2 r3=ep3")
for name, to in (("same-rule", "/a/x"), ("other-rule", "/b/x")):
    row("HOLD-SOON", name, PP, lambda a, b: (rq(a, "/a/x", **SLOW), rq(b, to)),
        (BOTH1 if to == "/a/x" else MOVED) + " the second within 200 ms", shapes=("w2", "s2"), extra=soon)

# --------------------------------- refused after the answer that was owed
row("HOLD-REFUSED", "bad-key", KEY, lambda a, b: (rq(a, key=KA, **SLOW), rq(b, key=BAD)), "[200:r1 401] closed; r1=ep2 r2=none")
row("HOLD-REFUSED", "no-capacity", MF, lambda a, b: (rq(a, model="m%da" % MF, **SLOW), rq(b, model="m%db" % MF)),
    "[200:r1 429] kept; r1=ep1 r2=none other=200", offset=0.3,
    others=lambda pre: {"other": {"n": 1, "cap": 7.0, "ev": [ev(0, *rq(pre + "-o", model="m%db" % MF, delay=4000))]}})
row("HOLD-REFUSED", "no-rule", MM, lambda a, b: (rq(a, model="m%da" % MM, **SLOW), rq(b, model="hold-none")), "[200:r1 503] closed; r1=ep1 r2=none")
row("HOLD-REFUSED", "two-hosts", PP, lambda a, b: (rq(a, "/a/x", **SLOW), rq(b, "/a/x", hosts=(HOST, "b.example"))), "[200:r1 400] closed; r1=ep1 r2=none")
# r2 names, in a body that is not sent as JSON, a model its key may not use
text = dict(key=KM, model="hold-no", ctype="text/plain")
o = play(KEY, {"main": {"n": 1, "cap": 4.0, "ev": [ev(0, *rq("halone", **text))]}})
note("HOLD-REFUSED", "model-alone:w1", says(o["main"], ["halone"]), "[403] closed; r1=none")
row("HOLD-REFUSED", "model", KEY, lambda a, b: (rq(a, key=KM, model="hold-yes", **SLOW), rq(b, **text)), "[200:r1 403] closed; r1=ep2 r2=none")

# ------------------------------------ r2's body has not all arrived
# r1 and r2's head with the first byte of its body in one write, r1 answered
# at once. Nothing of r2 is at a backend (the mocks note a head before its
# body) before its key is checked and, for JSON, its body is whole; that is
# looked at after 1.5 s. rest: whether the body's end is sent, at 2.5 s.
# large: a text body of 100000 bytes, which is checked at its head.
def unfinished(name, k, rest, want, large=False):
    pre, early = "hunfinished-" + name, []
    a, b = rq(pre + "-1", key=KA), rq(pre + "-2", key=k, ctype="text/plain" if large else "application/json")
    if large:
        b = b[0].replace(b"Content-Length: %d\r\n" % len(b[1]), b"Content-Length: 100000\r\n"), b[1]

    def look():
        time.sleep(1.5)
        early.append("+".join(sorted(receipts(pre + "-2")["eps"])) or "none")
    o = play(KEY, {"main": {"n": 2, "cap": 5.0, "ev": [ev(0, *a, b[0], b[1][:1])] + ([ev(2.5, b[1][1:])] if rest else [])}}, during=look)
    note("HOLD-UNFINISHED", name + ":w1", "%s; at 1.5 s r2=%s" % (says(o["main"], [pre + "-1", pre + "-2"]), early[0]), want)


WAITS = "[200:r1] kept; r1=ep2 r2=none; at 1.5 s r2=none"
REFUSED = "[200:r1 401] closed; r1=ep2 r2=none; at 1.5 s r2=none"
unfinished("valid-key", KA, False, WAITS)
unfinished("valid-key-then-whole", KA, True, BOTH2 + "; at 1.5 s r2=none")
unfinished("bad-key", BAD, False, WAITS)
unfinished("bad-key-then-whole", BAD, True, REFUSED)
unfinished("no-key-large-text", None, False, REFUSED, large=True)
unfinished("bad-key-large-text", BAD, False, REFUSED, large=True)


# ---------------------------------------------------------- one at a time
# r2's head is there, then another connection asks: r1 keeps its unit until
# it is answered, so r1's answer is not lost to the request that waits.
def timed(name, port, k1, others, want):
    pre = "h" + name
    a, b = rq(pre + "-1", key=k1, delay=3000), rq(pre + "-2", key=k1)
    o = play(port, dict(others(pre), main={"n": 2, "cap": 10.0, "ev": [ev(0, *a), ev(0.5, b[0]), ev(1.2, b[1])]}))
    note("HOLD-CAPACITY", name + ":s2", says(o["main"], [pre + "-1", pre + "-2"]), want)


timed("queued", QUEUE, None, lambda pre: {"other": {"n": 1, "cap": 10.0, "ev": [ev(0.8, *rq(pre + "-o", delay=1000))]}}, BOTH2)

# ----------------------------------------- its own headers, its own verdict
row("HOLD-HEADERS", "identity", NET, lambda a, b: (rq(a, **SLOW), rq(b, X_Auth_Tenant="from-the-client")),
    BOTH2 + " r2 auth_tenant=hold-net", extra=saw("auth_tenant"))
row("HOLD-HEADERS", "identity-plain", NETP, lambda a, b: (rq(a, **SLOW), rq(b, X_Auth_Tenant="from-the-client")),
    BOTH2 + " r2 auth_tenant=none", extra=saw("auth_tenant"))
row("HOLD-HEADERS", "llmd", LLMD, lambda a, b: (rq(a, **SLOW), rq(b, x_llm_d_inference_objective="from-the-client")),
    BOTH2 + " r2 objective=standard", extra=saw("objective"))
row("HOLD-TERMS", "jwt", JWT, lambda a, b: (rq(a, bearer=TOKEN, model="hold-yes", **SLOW), rq(b, bearer=TOKEN, model="hold-yes")),
    BOTH2 + " r2 bearer=none", extra=saw("bearer"))
row("HOLD-TERMS", "apikey-or-jwt", BOTH, lambda a, b: (rq(a, key=KA, model="hold-yes", **SLOW), rq(b, bearer=TOKEN, model="hold-yes")),
    BOTH2 + " r2 bearer=none", extra=saw("bearer"))
row("HOLD-TERMS", "identity", KNET, lambda a, b: (rq(a, key=KA, **SLOW), rq(b, key=KB, X_Auth_Tenant="from-the-client")),
    BOTH2 + " r2 auth_tenant=hold-b", extra=saw("auth_tenant"))
row("HOLD-TERMS", "llmd", KLLMD, lambda a, b: (rq(a, key=KA, **SLOW), rq(b, key=KB, x_llm_d_inference_fairness_id="from-the-client")),
    BOTH2 + " r2 fairness=hold-b", extra=saw("fairness"))


# ------------------------------------------------- the tokens of each answer
def tokens():
    m = {}
    for l in api("GET", "/metrics")[1].split("\n"):
        if l.startswith("loxilb_ai_tokens_consumed_total{"):
            for t in ("hold-a", "hold-b"):
                if 'tenant="%s"' % t in l:
                    m[t] = m.get(t, 0) + float(l.rpartition(" ")[2])
    return m


for shape in ALL:
    m0 = tokens()
    pre = "htokens-" + shape
    play(KEY, {"main": {"n": 2, "cap": 6.0, "ev": SHAPES[shape](rq(pre + "-1", key=KA, usage=1, **SLOW), rq(pre + "-2", key=KB, usage=1))}})
    time.sleep(1)
    m1 = tokens()
    note("HOLD-TOKENS", "two-tenants:%s" % shape, "r1's tenant %+d, r2's %+d" % tuple(m1.get(t, 0) - m0.get(t, 0) for t in ("hold-a", "hold-b")),
         "r1's tenant +18, r2's +18")

# -------------------------------------------------- while an answer streams
row("HOLD-STREAM", "next-request", SSE, lambda a, b: (rq(a, stream=True, stream_ms=1500), rq(b)), BOTH2, shapes=("w2", "s2"))


def unread(port):
    """the most bytes the gateway had not read of a client of that port, sampled for 2.5 s"""
    most = 0
    end = time.time() + 2.5
    while time.time() < end:
        for l in sh(["docker", "exec", P + "llb1", "cat", "/proc/net/tcp"]).split("\n")[1:]:
            f = l.split()
            if len(f) > 4 and f[1].endswith(":%04X" % port) and f[3] == "01":
                most = max(most, int(f[4].split(":")[1], 16))
        time.sleep(0.05)
    return most


def tls_state(port):
    """what ss says of kernel TLS on the gateway's side of a client of that port"""
    m = re.search(r"tcp-ulp-tls[^\n]*", sh(["docker", "exec", P + "llb1", "ss", "-tinH", "state", "established", "sport = :%d" % port]))
    return " ".join(m[0].split()[:12]) if m else "none"


def tls_reads_after(log, rid):
    """how many TLS reads the gateway's log has on that request's connection after the one that brought it; None: not in the log"""
    fd, n, seen = None, 0, set()
    for l in log:
        m = re.search(r"\[SOCK_READ\] fd=(\d+): Using SSL_read", l)
        if m:
            seen.add(m[1])
            n += m[1] == fd
        elif fd is None and "X-Request-Id: %s" % rid in l:
            m = re.search(r"fd=(\d+)", l)
            fd = m[1] if m and m[1] in seen else None
    return None if fd is None else n


# The client leaves while r2 waits unread: the backend's connection ends, so
# a stream nobody reads does not run on (it would for 8 s here). Over HTTPS r2
# is two TLS records: kernel TLS takes one whole record out of the socket's
# queue before it is read, so only the second shows there. Where none shows,
# the gateway's log must have no TLS read after r1's.
for name, port, how in (("close", SSE, "fin"), ("reset", SSE, "rst"), ("close-tls", SSET, "fin")):
    pre, most, tls = "hleave-" + name, [], port == SSET
    a, b = rq(pre + "-1", stream=True, stream_ms=8000, tick=1), rq(pre + "-2")
    state = []
    look = threading.Timer(1.3, lambda: state.append(tls_state(port)))
    if tls:
        look.start()
    o = play(port, {"main": {"n": 2, "cap": 6.0, "tls": tls, "ev": [
        ev(0, *a)] + ([ev(0.4, b[0]), ev(0.7, b[1])] if tls else [ev(0.4, *b)]) + [[2.0, how]]}},
        during=lambda: most.append(unread(port)))
    reads = None
    if tls:
        look.join()
        with open(os.path.join(RUN, "llb1", "loxilb-gates-hold.out"), errors="replace") as f:
            reads = tls_reads_after(f, pre + "-1")
    time.sleep(2.2)
    r, gone, left = receipts(pre + "-1"), None, o["main"]["left_at"]
    for ep in r["eps"]:
        for l in open(os.path.join(RUN, ep, "receipts.jsonl.ends")):
            e = json.loads(l)
            gone = e["end"] if e["conn"] == r.get("conn") else gone
    with open(ROWS, "a") as f:
        f.write("INFO HOLD-LEAVE %s the client left at %s, the backend's connection ended at %s; unread at most %d bytes%s\n" % (
            pre, left, gone, most[0], "; the socket's TLS state: %s; TLS reads in the log after r1's: %s" % ("".join(state), reads) if tls else ""))
    end = "r2=none; the backend's connection ended within 2 s"
    note("HOLD-LEAVE", name + (":s2" if tls else ":w2"), "r2 %s, r2=%s; the backend's connection ended %s" % (
        "unread" if most[0] > 0 else "not read by the gateway's log" if reads == 0 else "read", "+".join(sorted(receipts(pre + "-2")["eps"])) or "none",
        "not within 2 s" if gone is None else "before the client left" if left is None or gone < left else
        "within 2 s" if gone - left <= 2 else "not within 2 s"),
        ("r2 unread, " + end, "r2 not read by the gateway's log, " + end) if tls else "r2 unread, " + end)

# ------------------------------------------- what changes while a request waits
for shape in ("w2", "s2"):
    pre, code = "hdeleted-" + shape, []

    def delete():
        time.sleep(1.5)
        code.append(api("DELETE", "/config/loadbalancer/name/hold-%d-2" % PD)[0])
    o = play(PD, {"main": {"n": 2, "cap": 8.0, "ev": SHAPES[shape](rq(pre + "-1", "/a/x", delay=5000), rq(pre + "-2", "/b/x"))}}, during=delete)
    note("HOLD-CHANGE", "rule-deleted:" + shape, "%s; the rule %s" % (says(o["main"], [pre + "-1", pre + "-2"]), "deleted" if code[0] // 100 == 2 else "not deleted"),
         "[200:r1 503] closed; r1=ep1 r2=none; the rule deleted")
    rule(PD, 2, **path("b"))
    time.sleep(1)
# r1's answer says that the connection ends (Connection: close): the client gets
# it whole and the connection closes; r2 is at no backend, whether the backend's
# own close comes with the answer or 200 ms later. large: the answer is 4 MiB
# to a slow reader, and the backend's close comes 3 s later.
ENDS = "[200:r1] closed; r1=ep1 r2=none"


def ends(o):
    a = o["answers"][0] if o["answers"] else {}
    return "answer 1 says Connection: %s, body %s of %s bytes" % (a.get("says") or "nothing", a.get("got"), a.get("of"))


row("HOLD-CHANGE", "backend-says-close", PP, lambda a, b: (rq(a, "/a/x", close=1, **SLOW), rq(b, "/b/x")), ENDS, info=ends)
row("HOLD-CHANGE", "backend-says-close-fin-later", PP, lambda a, b: (rq(a, "/a/x", close=1, end_ms=200, **SLOW), rq(b, "/b/x")), ENDS, info=ends)
row("HOLD-CHANGE", "backend-says-close-large", PP, lambda a, b: (rq(a, "/a/x", close=1, end_ms=3000, pad=4 << 20), rq(b, "/b/x")), ENDS,
    shapes=("w1", "w2"), info=ends, cap=20.0, rcvbuf=65536, read_after=0.9, pace_ms=5)
row("HOLD-CHANGE", "backend-ends-later", PP, lambda a, b: (rq(a, "/a/x", end_ms=200, **SLOW), rq(b, "/b/x")), MOVED)


# ------------------------------------------- r3's body goes on in a kept read
# r2 and r3 come in one write while r1's answer is owed, so one read brings
# both and r3 is kept whole. r3 is an upload that is forwarded before its end
# (100000 bytes with a Content-Length, or 40000 in chunks), to a backend no
# connection is open to (the pool's idle time is over; the mock numbers its
# connections). far: the same with 20 ms of delay on ep2's link, so that the
# backend's connection is not made by the time the connect call returns.
# parked: r3's rule takes one request at a time and another connection's
# request has it, so r3 waits in the queue first.
def upload(rid, to, size, chunked):
    data = (b"%07d\n" % 0) * (size // 8)
    wire = b"".join(b"%x\r\n%s\r\n" % (len(data[i:i + 5000]), data[i:i + 5000]) for i in range(0, size, 5000)) + b"0\r\n\r\n" if chunked else data
    head = "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: text/plain\r\nX-Request-Id: %s\r\n%s\r\n\r\n" % (
        to, HOST, rid, "Transfer-Encoding: chunked" if chunked else "Content-Length: %d" % size)
    return (head.encode(), wire), hashlib.sha256(data).hexdigest()[:12]


def lines(path, word=""):
    try:
        with open(path, errors="replace") as f:
            return sum(word in l for l in f)
    except OSError:
        return 0


def kept_read(name, to, size, chunked, want, others=None, cap=6.0):
    time.sleep(2.5)
    pre = "hbody-" + name
    rids = [pre + "-1", pre + "-2", pre + "-3"]
    r3, digest = upload(rids[2], to, size, chunked)
    log, conns = os.path.join(RUN, "llb1", "loxilb-gates-hold.out"), os.path.join(RUN, "ep2", "receipts.jsonl.conns")
    c0, p0 = lines(conns), lines(log, " parked: role=")
    o = play(PB, dict(others(pre) if others else {}, main={"n": 3, "cap": cap, "ev": [
        ev(0, *rq(rids[0], "/a/x", **SLOW)), ev(0.3, *rq(rids[1], "/a/x"), *r3)]}))
    r = receipts(rids[2])
    got = "%s; r3's body %s at ep2" % (says(o["main"], rids), "whole" if r.get("body") == digest else "not whole")
    if others:
        got += "; r3 %s in the queue; other=%s" % ("waited" if lines(log, " parked: role=") > p0 else "did not wait",
                                                  ",".join(str(a["status"]) for a in o["other"]["answers"]) or "none")
    else:
        got += "; %s" % ("a new backend connection" if r.get("conn", 0) > c0 else "no new backend connection")
    note("HOLD-BODY", name + ":w2", got, want)
    tell("HOLD-BODY", name + ":w2", "connections ep2 had accepted before the row %d, r3 came on number %s" % (c0, r.get("conn")))


THREE = "[200:r1 200:r2 200:r3] kept; r1=ep1 r2=ep1 r3=ep2; r3's body whole at ep2"
kept_read("rest-new-backend", "/b/x", 100000, False, THREE + "; a new backend connection")
kept_read("rest-new-backend-chunked", "/b/x", 40000, True, THREE + "; a new backend connection")


def far(*args):
    """tc qdisc <args> on ep2's link, in ep2's own network namespace; its output, or None where it cannot run"""
    try:
        pid = sh(["docker", "inspect", "-f", "{{.State.Pid}}", P + "ep2"]).strip()
        t = subprocess.run(["nsenter", "-t", pid, "-n", "tc", "qdisc"] + list(args), capture_output=True, text=True, timeout=20)
        return t.stdout if t.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


if far("add", "dev", "bp0", "root", "netem", "delay", "20ms") is None:
    tell("HOLD-BODY", "rest-new-backend-far:w2", "no delay available: not run")
else:
    try:
        trip = re.search(r"= ([0-9.]+)/", sh(["nsenter", "-t", sh(["docker", "inspect", "-f", "{{.State.Pid}}", P + "llb1"]).strip(), "-n",
                                              "ping", "-c", "3", "-q", "31.31.32.1"]))
        kept_read("rest-new-backend-far", "/b/x", 40000, True, THREE + "; a new backend connection", cap=8.0)
    finally:
        far("del", "dev", "bp0", "root")
    tell("HOLD-BODY", "rest-new-backend-far:w2", "20 ms of delay on ep2's link: the shortest round trip from the gateway to ep2 was %s ms; the link's qdiscs after the row: %s" % (
        trip.group(1) if trip else "not measured", " ".join((far("show", "dev", "bp0") or "not read").split())))
code, text = api("POST", "/config/loadbalancer", {"serviceArguments": dict(
    {"externalIP": VIP, "port": PB, "protocol": "tcp", "sel": 0, "mode": 4, "inactiveTimeOut": 60, "name": "hold-%d-q" % PB},
    **ai(fc_max_queue_depth=4, fc_max_queue_wait_ms=8000, **path("v1", **ONE))), "endpoints": [{"endpointIP": "31.31.32.1", "targetPort": 8000, "weight": 1}]})
if code // 100 != 2:
    note("HOLD-BODY", "rest-parked:w2", "the rule was not made: %d %s" % (code, " ".join(text.split())[:200]), THREE + "; r3 waited in the queue; other=200")
else:
    time.sleep(3)
    kept_read("rest-parked", CHAT, 40000, True, THREE + "; r3 waited in the queue; other=200", cap=9.0,
              others=lambda pre: {"other": {"n": 1, "cap": 9.0, "ev": [ev(1.0, *rq(pre + "-o", delay=2500))]}})
# The client shuts its write side behind r2 while r1's answer is owed: where
# the rule answers a client that half-closed, both are answered.
for name, to, at in (("same-rule", "/a/x", "ep1"), ("other-rule", "/b/x", "ep2")):
    row("HOLD-HALFCLOSE", name, PH, lambda a, b: (rq(a, "/a/x", **SLOW), rq(b, to)),
        "[200:r1 200:r2] closed; r1=ep1 r2=" + at, shapes=("w1", "w2"), then=[[0.6, "shut"]])

# ------------------------------------------------------- the class stage on
# From here a tenant has a priority class, which turns the stage on for every
# AI-gateway rule: these rows are the last.
KS = key("hold-s")
must("tenant class", api("POST", "/config/ai/tenant/ratelimit", {"tenant_id": "hold-s", "priority_class": "sheddable"}))
time.sleep(3)
row("HOLD-HEADERS", "priority", SSE, lambda a, b: (rq(a, **SLOW), rq(b, X_Vllm_Priority="-7")), BOTH2 + " r2 priority=none", extra=saw("priority"))
row("HOLD-TERMS", "priority", KEY, lambda a, b: (rq(a, key=KA, **SLOW), rq(b, key=KA, X_Vllm_Priority="-7")),
    BOTH2 + " r2 priority=none", extra=saw("priority"))
timed("evicted", SHED, KS, lambda pre: {
    "o1": {"n": 1, "cap": 10.0, "ev": [ev(0.8, *rq(pre + "-o1", key=KA, delay=2500))]},
    "o2": {"n": 1, "cap": 10.0, "ev": [ev(1.6, *rq(pre + "-o2", key=KA))]}}, BOTH2)

leg_lines()
