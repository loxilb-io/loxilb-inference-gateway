#!/usr/bin/env python3
"""gates_h2.py <container prefix> <run dir> <legs file> - the HTTP/2 rows of
arm gates, and its rows for the model a request names: on a listener with more
than one rule a stream, as a request, is checked by its own rule.

A row names what a listener that holds only the request's rule answers (its
control, a row too) and passes when the listener answers the same. What a
backend received is read from the receipts by request id: "200@ep2" is an
answer 200 with the request at ep2 and its body unchanged; "[key ...]" and
"[bearer ...]" say whether the credential the client sent arrived.

One gateway start (gates.sh). First on rules made by the API, then on
listeners whose rules differ in their credential: the API refuses those, a
restored snapshot installs them. The snapshot is the gateway's own, with its
rules copied to more listeners and its checksum made again.

The shapes of an HTTP/2 row: 1w (HEADERS and DATA in one write), 2w (in two),
after (behind an answered stream to the other rule), open (a stream to the
other rule is open meanwhile). HTTP/1.1 rows: 1w, 2w, after, after-2w.
One line per row in <run dir>/evidence/gates-h2-rows.txt."""
import functools
import hashlib
import json
import os
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

P, RUN, LEGS = sys.argv[1:4]
VIP = "10.10.10.254"
API = "http://127.0.0.1:11111/netlox/v1"
EVID = os.path.join(RUN, "evidence")
ROWS = os.path.join(EVID, "gates-h2-rows.txt")
COUNT_N = int(os.environ.get("BP_GATES_N", "200"))
HOST = "app.example"
ISSUER = "http://31.31.31.1:8120"
JSONT, FORM = "application/json", "application/x-www-form-urlencoded"
lock = threading.Lock()
results = {}   # leg -> [(row, ok)]
made = {}      # port -> its rules, in order, as they were asked for
serial = [0]
local = threading.local()   # a client process of each kind for each thread
pending = []   # judged requests whose receipts are read by settle()


def sh(cmd, timeout=120, stdin=None):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=stdin).stdout


def api(method, path, body=None):
    cmd = ["docker", "exec", "-i", P + "llb1", "curl", "-s", "-m", "60", "-w", "\n%{http_code}", "-X", method, API + path]
    if body is not None:
        cmd += ["-H", "Content-Type: application/json", "--data-binary", "@-"]
    text, _, code = sh(cmd, stdin=None if body is None else body if isinstance(body, str) else json.dumps(body)).rpartition("\n")
    return int(code or 0), text


def note(leg, row, ok, got, want):
    results.setdefault(leg, []).append((row, ok))
    with open(ROWS, "a") as f:
        f.write("ROW %s %s %s observed: %s || as its control: %s\n" % (leg, row, "PASS" if ok else "FAIL", got, want))


def leg_lines():
    settle()
    with open(LEGS, "a") as f:
        for leg, rows in results.items():
            bad = [r for r, ok in rows if not ok]
            line = "LEG %s %s %d of %d rows as their control%s\n" % (
                leg, "FAIL" if bad else "PASS", len(rows) - len(bad), len(rows),
                ("; not: " + " ".join(bad[:6]) + (" ..." if len(bad) > 6 else "")) if bad else "")
            f.write(line)
            print(line, end="")


def fail_setup(what):
    note("GATES-H2-SETUP", what.split(":")[0].replace(" ", "-"), False, " ".join(what.split())[:300], "done")
    leg_lines()
    sys.exit(0)


# ---------------------------------------------------------------- rules
# A rule: kind (plain; off: plain, and it declares that it asks for no key;
# ai: AI-gateway, no credential; key; jwt), path, model
# ("" for none), endpoint number; "h2": its backend speaks HTTP/2.
def R(kind, path, model, ep, h2=True, idle=60, host=HOST, tls=False):
    return dict(kind=kind, path=path, model=model, ep=ep, h2=h2, idle=idle, host=host, tls=tls)


def body_of(port, i, r):
    sa = {"externalIP": VIP, "port": port, "protocol": "tcp", "sel": 0, "mode": 4, "inactiveTimeOut": r["idle"],
          "host": r["host"], "path_prefix": r["path"], "path_match_mode": "prefix", "name": "gh2-%d-%d" % (port, i)}
    if r["kind"] == "off":
        sa["api_key_auth"] = "disabled"
    elif r["kind"] != "plain":
        sa.update(sse_mode=True, fc_mode="observe")
    if r["model"]:
        sa["model_name"] = r["model"]
    if r["kind"] == "key":
        sa["api_key_auth"] = "required"
    if r["kind"] == "jwt":
        sa.update(api_key_auth="jwt", jwt_auth_profile="gates-jwt")
    if r["tls"]:
        sa.update(security=1, backend_protocol="http2")
    return {"serviceArguments": sa, "endpoints": [
        {"endpointIP": "31.31.3%d.1" % r["ep"], "targetPort": 8003 if r["h2"] else 8000, "weight": 1}]}


def gone(port, h2=True):
    """the rule that is deleted before any request"""
    return R("ai", "/d", "d%d" % port, 2, h2=h2, host="del.example")


def listen(port, *rules):
    """by the API"""
    made[port] = rules
    for i, r in enumerate(rules):
        code, text = api("POST", "/config/loadbalancer", body_of(port, i, r))
        if code != 200:
            fail_setup("rule refused by the API: %d#%d %d %s" % (port, i, code, text))


def restore(listeners):
    """The listeners (port -> rules) by a restored snapshot. Every kind of rule
    is on a listener of its own first, made by the API; the snapshot's entries
    of those are the templates."""
    kinds = {}
    for rules in listeners.values():
        for r in rules:
            kinds.setdefault((r["kind"], r["tls"]), 4490 + len(kinds))
    for (kind, tls), port in kinds.items():
        listen(port, R(kind, "/t", "" if kind in ("plain", "off") else "t", 1, tls=tls))
    code, text = api("GET", "/config/snapshot")
    if code != 200:
        fail_setup("snapshot: %d %s" % (code, text))
    doc = json.loads(text)

    def seal(d):
        c = json.dumps(dict(d, checksum=""), separators=(",", ":"), ensure_ascii=False)
        return "sha256:" + hashlib.sha256(c.encode()).hexdigest()
    if seal(doc) != doc["checksum"]:
        fail_setup("snapshot checksum: made again it differs from the gateway's own")
    tmpl = {r["serviceArguments"]["port"]: r for r in doc["domains"]["loadbalancer"]}
    out = []
    for port, rules in listeners.items():
        made[port] = rules
        for i, r in enumerate(rules):
            c = json.loads(json.dumps(tmpl[kinds[(r["kind"], r["tls"])]]))
            s = c["serviceArguments"]      # the stored names: path is the host, inactiveTimeout
            s["id"] = str(uuid.uuid4())   # the restore compares it with what it installed
            s.update(port=port, name="gh2-%d-%d" % (port, i), path=r["host"], path_prefix=r["path"], inactiveTimeout=r["idle"])
            if r["model"]:
                s["model_name"] = r["model"]
            else:
                s.pop("model_name", None)
            c["endpoints"][0].update(endpointIP="31.31.3%d.1" % r["ep"], targetPort=8003 if r["h2"] else 8000)
            out.append(c)
    doc["domains"]["loadbalancer"] = out
    doc["checksum"] = seal(doc)
    code, text = api("POST", "/config/restore?mode=commit&components=loadbalancer", json.dumps(doc, separators=(",", ":"), ensure_ascii=False))
    if code != 200:
        fail_setup("restore: %d %s" % (code, text))
    allr = json.loads(api("GET", "/config/loadbalancer/all")[1]).get("lbAttr") or []
    for port, rules in listeners.items():
        got = sorted(str(r["serviceArguments"].get("api_key_auth")) for r in allr if r["serviceArguments"]["port"] == port)
        want = sorted({"key": "required", "jwt": "jwt", "off": "disabled"}.get(r["kind"], "None") for r in rules)
        if got != want:
            fail_setup("listener after the restore: %d api_key_auth %s, not %s" % (port, got, want))


def drop(port, i):
    code, text = api("DELETE", "/config/loadbalancer/name/gh2-%d-%d" % (port, i))
    if code // 100 != 2:
        fail_setup("rule not deleted: %d#%d %d %s" % (port, i, code, text))


# ---------------------------------------------------------------- requests
def text_of(model, **kw):
    d = {"messages": [{"role": "user", "content": "hello"}]}
    if model:
        d["model"] = model
    return json.dumps(dict(d, **kw))


def Q(path, model, key=None, bearer=None, ctype=JSONT, body=None, xm=None, delay=0):
    h = {}
    if key:
        h["X-Api-Key"] = key
    if bearer:
        h["Authorization"] = "Bearer " + bearer
    if xm:
        h["X-Model"] = xm
    if delay:
        h["X-Mock-Delay-Ms"] = str(delay)
    return dict(host=HOST, path=path, ctype=ctype, headers=h, body=text_of(model) if body is None else body)


def client(port, steps, h2=True, paused=None, **plan):
    """one connection; the credentials are in no file and on no command line.
    paused(n) is called while the client waits before step n (its "pause")"""
    k = "h2" if h2 else "h1"
    if not hasattr(local, k):
        setattr(local, k, subprocess.Popen(
            ["docker", "exec", "-i", P + "h1", "python3", "/opt/bepool/" + ("gates_h2_client.py" if h2 else "gates_client.py"), VIP, "-"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
    c = getattr(local, k)
    c.stdin.write(json.dumps(dict(plan, port=port, steps=steps, tls=made[port][0]["tls"])) + "\n")
    c.stdin.flush()
    while True:
        out = json.loads(c.stdout.readline())
        if "paused" not in out:
            return out
        paused(out["paused"])
        c.stdin.write("\n")
        c.stdin.flush()


def rid(tag, port):
    with lock:
        serial[0] += 1
        return "%s-%d-%d" % (tag, port, serial[0])


def at_once(fn, jobs):
    """fn(*job) for each job, together: jobs that share no listener and no tenant"""
    with ThreadPoolExecutor(len(jobs)) as ex:
        return list(ex.map(lambda j: fn(*j), jobs))


def receipts():
    d = {}
    for ep in ("ep1", "ep2"):
        for f in ("receipts.jsonl", "receipts-h2.jsonl"):
            try:
                for l in open(os.path.join(RUN, ep, f)):
                    j = json.loads(l)
                    e = d.setdefault(j.get("rid"), {"eps": set()})
                    e["eps"].add(j["ep"])
                    e.update({k: j[k] for k in ("key", "bearer", "body") if j.get(k)})
            except (OSError, ValueError):
                pass
    return d


def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()[:12]


def seen(st, a, rc):
    r = rc.get(st["rid"])
    s = "reset" if a.get("reset") is not None and not a.get("status") else str(a.get("status", 0))
    if not r:
        return s
    s += "@" + "+".join(sorted(r["eps"]))
    for what, header, field in (("key", "X-Api-Key", "key"), ("bearer", "Authorization", "bearer")):
        sent = st["headers"].get(header)
        if sent:
            s += "[%s %s]" % (what, "relayed" if r.get(field) == digest(sent) else "stripped" if field not in r else "changed")
    return s + ("" if r.get("body") == digest(st["body"]) else "[body changed]")


SHAPES = {True: ("1w", "2w", "after", "open"), False: ("1w", "2w", "after", "after-2w")}
DELETED = ("1w", "after")   # on a listener whose middle rule was deleted


def judge(leg, name, port, st, want, other=None, h2=True, shapes=None):
    """the request in each shape; other: a request to the other rule, which is served"""
    for shape in shapes or SHAPES[h2]:
        steps = [dict(st)]
        if shape in ("2w", "after-2w"):
            steps[0]["split_ms"] = 50
        if shape in ("after", "after-2w", "open"):
            if other is None:
                continue
            steps.insert(0, dict(other, **({"hold": True} if shape == "open" else {})))
        r = rid("gh", port)
        steps = [dict(s, rid="%s-%d" % (r, j)) for j, s in enumerate(steps)]
        pending.append((leg, "%s:%d:%s" % (name, port, shape), steps, client(port, steps, h2, **({} if h2 else {"tail_ms": 20})), want))


def settle():
    """the judged requests since the last call, against what the backends received"""
    time.sleep(0.5)
    rc = receipts()
    for leg, name, steps, res, want in pending:
        a = res["answers"] + [{}, {}]
        got = seen(steps[-1], a[len(steps) - 1], rc)
        ok = got == want
        if len(steps) == 2 and a[0].get("status") != 200:
            ok, got = False, got + " (the other request: %s)" % seen(steps[0], a[0], rc)
        note(leg, name, ok, got, want)
    pending.clear()


def statuses(port, st, n, h2=True):
    """n requests on one connection"""
    r = rid("gn", port)
    res = client(port, [dict(st, rid="%s-%d" % (r, j)) for j in range(n)], h2, **({} if h2 else {"tail_ms": 20}))
    return [a.get("status", 0) for a in res["answers"]]


def metrics():
    m = {}
    for l in api("GET", "/metrics")[1].split("\n"):
        if l.startswith("loxilb_ai_") and " " in l:
            k, _, v = l.rpartition(" ")
            try:
                m[k] = float(v)
            except ValueError:
                pass
    return m


def moved(a, b, port):
    return sorted({k.split("{")[0] for k in b if str(port) in k and b[k] != a.get(k, 0)})


def counters(*rounds):
    """A round: [(leg, name, [(port, request)], control port, h2)], no port twice.
    The AI metric families that move for each listener are the control's, and
    so is the count of requests with no credential (loxilb_ai_unmetered_
    requests_total has no port, so it is read around each listener's own). A
    read is taken 12 s after the last request: the capacity gate's counts are
    copied to /metrics every 10 s."""
    unmetered = lambda: metrics().get('loxilb_ai_unmetered_requests_total{vip="%s"}' % VIP, 0)
    time.sleep(12)
    m0 = metrics()
    for groups in rounds:
        no_key = {}
        for _, _, sends, _, h2 in groups:
            for port, st in sends:
                n = unmetered()
                for _ in range(3):
                    statuses(port, st, 1, h2)
                time.sleep(0.3)
                no_key[port] = ["unmetered %+g" % (unmetered() - n)]
        time.sleep(12)
        m1 = metrics()
        for leg, name, sends, control, _ in groups:
            want = no_key[control] + moved(m0, m1, control)
            for port, _ in sends:
                got = no_key[port] + moved(m0, m1, port)
                note(leg, "%s:%d" % (name, port), got == want, ",".join(got), ",".join(want))
        m0 = m1


def end_read():
    """no pool holds a capacity unit, and none was given back twice"""
    settle()
    time.sleep(12)
    m = metrics()
    held = ["%s %g" % (k, v) for k, v in m.items() if k.startswith("loxilb_ai_admission_inflight{") and v]
    note("GATES-H2-INFLIGHT", "inflight", not held, "; ".join(held)[:300] or "0 in every series", "0 in every series")
    u = m.get('loxilb_ai_admission_anomalies_total{kind="underflow"}')
    note("GATES-H2-INFLIGHT", "underflow", u == 0, str(u), "0.0")


open(ROWS, "w").close()
keys = json.load(open(os.path.join(RUN, "gates-keys.json")))
ok, bad, rate = keys["ok"], keys["bad"], keys["rate"]
for i in range(60):
    if api("GET", "/config/ai/apikey?tenant_id=gates-t")[0] == 200:
        break
    time.sleep(1)
else:
    fail_setup("key store: no answer through the gateway")
code, text = api("POST", "/config/ai/jwtauthprofile", {"name": "gates-jwt", "issuer": ISSUER, "jwks_url": ISSUER + "/certs",
                                                       "audiences": ["gates"], "leeway_sec": 2, "refresh_sec": 300})
if code // 100 != 2:
    fail_setup("JWT profile: %d %s" % (code, text))


@functools.lru_cache(None)
def token(model):
    t = sh(["docker", "exec", P + "ep1", "python3", "/tmp/jwt_local.py", "mint", "/tmp", ISSUER, "gates", model]).strip()
    if t.count(".") != 2:
        fail_setup("token: none was made")
    return t


V, F = "/v1/chat/completions", "/p/x"

# ================================================================ by the API
# A plain rule (/p) and an AI-gateway rule (/v1), no credential.
IPA, IAP, ICP, ICA, IPDA, IADP = 4301, 4302, 4303, 4304, 4309, 4310     # D: a rule that is deleted again
for port, order in ((IPA, "pa"), (IAP, "ap"), (ICP, "p"), (ICA, "a"), (IPDA, "pda"), (IADP, "adp")):
    listen(port, *[{"p": R("plain", "/p", "", 1), "a": R("ai", "/v1", "m%d" % port, 2), "d": gone(port)}[o] for o in order])
# Idle timeouts of 60 s and 3 s.
I63, I36, IC3, IC6 = 4305, 4306, 4307, 4308
for port, order in ((I63, "63"), (I36, "36"), (IC3, "3"), (IC6, "6")):
    listen(port, *[R("plain", "/p", "", 1, idle=60) if o == "6" else R("plain", "/q", "", 2, idle=3) for o in order])
# HTTP/1.1: a rule that names no model beside one that does; D is a third rule, deleted.
JPA, JAP, JCP, JPDA, JSH, JSR = 4311, 4312, 4313, 4314, 4315, 4316
for port, order in ((JPA, "pa"), (JAP, "ap"), (JCP, "p"), (JPDA, "pda"), (JSH, "na"), (JSR, "an")):
    listen(port, *[{"p": R("plain", "/p", "", 1, h2=False), "n": R("plain", "/v1", "", 1, h2=False),
                    "a": R("ai", "/v1", "m%d" % port, 2, h2=False), "d": gone(port, False)}[o] for o in order])
# One host and path: a plain rule that names no model beside an AI-gateway rule that does.
XH = {False: (4321, 4322, 4323), True: (4324, 4325, 4326)}
XHD = {False: (4331, 4332), True: (4333, 4334)}
for h2 in XH:
    for port, order in zip(XH[h2] + XHD[h2], ("na", "an", "a", "nda", "adn")):
        listen(port, *[{"n": R("plain", "/v1", "", 1, h2=h2), "a": R("ai", "/v1", "m%d" % port, 2, h2=h2), "d": gone(port, h2)}[o] for o in order])
for port in (IPDA, IADP, JPDA) + XHD[False] + XHD[True]:
    drop(port, 1)
time.sleep(3)

for port in (IPA, IAP, ICP, IPDA, IADP):
    judge("GATES-H2-API", "plain", port, Q(F, "p"), "200@ep1", Q(V, "m%d" % port) if port != ICP else None)
for port in (IPA, IAP, ICA, IPDA, IADP):
    judge("GATES-H2-API", "ai", port, Q(V, "m%d" % port), "200@ep2", Q(F, "p") if port != ICA else None)


def idle(port, st, want, idle_s):
    st = dict(st, rid=rid("gi", port))
    o = client(port, [st], idle_s=idle_s)
    got = seen(st, o["answers"][0], receipts())
    if idle_s:
        got += " closed" if o["end"] == "closed" and (o["closed_ms"] or 0) <= 6500 else " kept"
    note("GATES-H2-LIMIT", "idle-%s%s:%d" % (st["path"][1], "" if idle_s else "-slow-answer", port), got == want, got, want)


at_once(idle, [(port, Q("/q/x", "p"), "200@ep2 closed", 9) for port in (IC3, I63, I36)] +
        [(port, Q(F, "p", delay=6000), "200@ep1", 0) for port in (IC6, I63, I36)])

# HTTP/1.1: the model check is the rule's. A rule that names no model passes a
# body it does not read, whatever the listener's other rule names.
BIG = text_of("", pad="x" * (1 << 20))
for port in (JPA, JAP, JCP, JPDA):
    other = Q(V, "m%d" % port) if port != JCP else None
    for name, body in (("malformed", '{"messages": ['), ("two-models", '{"model": "a", "model": "b"}'), ("big-no-model", BIG),
                       ("other-rules-model", text_of("m%d" % port))):
        judge("GATES-BODY", name, port, Q(F, "", body=body), "200@ep1", other, h2=False)
for port in (JSH, JSR):    # a rule with a model shares host and path: read, and refused, as before
    for name, body in (("malformed", '{"messages": ['), ("two-models", '{"model": "a", "model": "b"}'), ("big-no-model", BIG)):
        judge("GATES-BODY-SHARED", name, port, Q(V, "", body=body), "400", None, h2=False)

# The model a body names is the same for the check and for the routing,
# whatever Content-Type it is sent with: JSON sent as JSON is the control.
CTYPES = (("json", JSONT), ("form", FORM), ("text", "text/plain"), ("none", None))
for h2, ports in XH.items():
    leg = "GATES-CTYPE-API-" + ("H2" if h2 else "H1")
    for port in ports:
        for name, ct in CTYPES:
            judge(leg, name, port, Q(V, "m%d" % port, ctype=ct), "200@ep2", Q(V, "none") if port != ports[2] else None, h2=h2)
    for port in XHD[h2]:
        for name, ct in CTYPES[:2]:
            judge(leg, name, port, Q(V, "m%d" % port, ctype=ct), "200@ep2", Q(V, "none"), h2=h2, shapes=DELETED)
counters(*[[("GATES-H2-API-COUNT", kind, [(p, Q(F, "p") if kind == "plain" else Q(V, "m%d" % p)) for p in ports], ports[2], True)] +
           [("GATES-CTYPE-API-%s-COUNT" % ("H2" if h2 else "H1"), name, [(p, Q(V, "m%d" % p, ctype=ct)) for p in XH[h2]], XH[h2][2], h2)
            for h2 in XH]
           for (kind, ports), (name, ct) in zip((("ai", (IPA, IAP, ICA, IPDA, IADP)), ("plain", (IPA, IAP, ICP, IPDA, IADP))), CTYPES[:2])])


def limited(h2, port):
    """the per-listener limit of requests with no credential, one a second: six requests of each type"""
    out = []
    for name, ct in CTYPES:
        time.sleep(1.5)
        out.append((h2, port, name, statuses(port, Q(V, "m%d" % port, ctype=ct), 6, h2)))
    return out


for h2, ports in XH.items():
    for port in ports:
        code, text = api("POST", "/config/ai/ratelimit/defaults", {"scope": "rule", "rule_ident": "%s:%d" % (VIP, port), "vip_shared_rps": 1})
        if code // 100 != 2:
            fail_setup("per-listener limit: %d %s" % (code, text))
for h2, ports in XH.items():
    for i in range(40):     # the control shows it once it is in force
        if 429 in statuses(ports[2], Q(V, "m%d" % ports[2]), 6, h2):
            break
        time.sleep(1)
for h2, port, name, got in sum(at_once(limited, [(h2, port) for h2, ports in XH.items() for port in ports]), []):
    note("GATES-CTYPE-API-%s-RATE" % ("H2" if h2 else "H1"), "%s:%d" % (name, port), 429 in got, " ".join(map(str, got)), "429 among six")
end_read()

# One client connection reaches more backend connections than it has slots
# (32): 40 versions of a rule, then two rules of 20 endpoints. The first answer
# has begun before the others and ends after them.
SLOT_V, SLOT_P = 4317, 4318


def slots(port, name, steps, rounds, paused=lambda n: None):
    """rounds: [(name, first step, last step + 1)]; a step's "want" is its backend"""
    r = rid("gs", port)
    steps = [dict(s, rid="%s-%d" % (r, n)) for n, s in enumerate(steps)]
    steps[0].update(later=True, headers={"X-Mock-Hold": r})
    steps[-1]["pause"] = True

    def pause(n):
        paused(n)
        if n == len(steps) - 1:
            open(os.path.join(RUN, steps[0]["want"], r), "w").close()
    a = client(port, steps, paused=pause)["answers"]
    good = [x["status"] == 200 and x["reset"] is None and x["ep"] == s["want"] and x["echo"] == s["rid"] for x, s in zip(a, steps)]
    for what, i, j in rounds:
        note("GATES-H2-SLOTS", "%s:%d" % (what, port), all(good[i:j]), "%d of %d served, %d reset" % (
            sum(good[i:j]), j - i, sum(x["reset"] is not None for x in a[i:j])), "%d of %d served, 0 reset" % (j - i, j - i))
    note("GATES-H2-SLOTS", "%s-slow-answer:%d" % (name, port), good[0], "whole" if good[0] else str(a[0]), "whole")


def version(n):
    """the rule's entry is made again: another weight and idle timeout"""
    b = body_of(SLOT_V, 0, R("plain", "/p", "", 1, idle=60 + n % 2))
    b["endpoints"][0]["weight"] = 1 + n % 2
    code, text = api("POST", "/config/loadbalancer", b)
    if code != 200:
        fail_setup("rule not replaced: %d %d %s" % (SLOT_V, code, text))


listen(SLOT_V, R("plain", "/p", "", 1), R("plain", "/q", "", 2))
made[SLOT_P] = (R("plain", "/p", "", 1), R("plain", "/q", "", 2))
for i, r in enumerate(made[SLOT_P]):
    b = body_of(SLOT_P, i, r)
    b["endpoints"] = [dict(b["endpoints"][0], targetPort=p) for p in range(8021, 8041)]
    code, text = api("POST", "/config/loadbalancer", b)
    if code != 200:
        fail_setup("rule refused by the API: %d#%d %d %s" % (SLOT_P, i, code, text))
time.sleep(3)
P1, Q2 = dict(Q(F, "p"), want="ep1"), dict(Q("/q/x", "p"), want="ep2")
slots(SLOT_V, "versions", [P1] + [dict(P1, pause=True)] * 39, [("versions", 1, 40)], version)
slots(SLOT_P, "pairs", ([P1] * 20 + [Q2] * 20) * 2, [("pairs-first-round", 1, 40), ("pairs-second-round", 40, 80)])

# ================================================================ restored
HPA, HAP, HCP, HCA, HPDA, HADP = 4341, 4342, 4343, 4344, 4345, 4346
MAB, MBA, MCA, MCB, MADB, MBDA = 4351, 4352, 4353, 4354, 4355, 4356
KJ, JK, KC, JC, KDJ, JDK = 4361, 4362, 4363, 4364, 4365, 4366
TPA, TAP, TCP, TCA = 4371, 4372, 4373, 4374
NPO, NOP = 4377, 4378
XK = {False: (4381, 4382, 4383), True: (4384, 4385, 4386)}
XKD = {False: (4401, 4402), True: (4403, 4404)}
XJ = {False: (4391, 4392, 4393, 4394), True: (4395, 4396, 4397, 4398)}
XJD = {False: (4411, 4412), True: (4413, 4414)}


def mix(port, order, tls=False):
    return [{"p": R("plain", "/p", "", 1, tls=tls), "a": R("key", "/v1", "m%d" % port, 2, tls=tls),
             "d": gone(port)}[o] for o in order]


def pair(port, order, one, two, h2=True):
    """one: rule a -> ep1, two: rule b -> ep2, one host and path, by model"""
    return [{"a": R(one, "/v1", "m%da" % port, 1, h2=h2), "b": R(two, "/v1", "m%db" % port, 2, h2=h2), "d": gone(port, h2)}[o] for o in order]


L = {}
for port, order in ((HPA, "pa"), (HAP, "ap"), (HCP, "p"), (HCA, "a"), (HPDA, "pda"), (HADP, "adp")):
    L[port] = mix(port, order)
for port, order in ((TPA, "pa"), (TAP, "ap"), (TCP, "p"), (TCA, "a")):
    L[port] = mix(port, order, tls=True)
for port, order in ((NPO, "po"), (NOP, "op")):     # no AI-gateway rule on these two
    L[port] = [{"p": R("plain", "/p", "", 1), "o": R("off", "/o", "", 2)}[o] for o in order]
for port, order in ((MAB, "ab"), (MBA, "ba"), (MCA, "a"), (MCB, "b"), (MADB, "adb"), (MBDA, "bda")):
    L[port] = pair(port, order, "key", "ai")
for port, order in ((KJ, "kj"), (JK, "jk"), (KC, "k"), (JC, "j"), (KDJ, "kdj"), (JDK, "jdk")):
    L[port] = [{"k": R("key", "/k", "k%d" % port, 1), "j": R("jwt", "/j", "j%d" % port, 2), "d": gone(port)}[o] for o in order]
for h2 in (False, True):
    for port, order in zip(XK[h2] + XKD[h2], ("na", "an", "a", "nda", "adn")):
        L[port] = [{"n": R("plain", "/v1", "", 1, h2=h2), "a": R("key", "/v1", "m%d" % port, 2, h2=h2), "d": gone(port, h2)}[o] for o in order]
    for port, order in zip(XJ[h2] + XJD[h2], ("ab", "ba", "a", "b", "adb", "bda")):
        L[port] = pair(port, order, "key", "jwt", h2=h2)
restore(L)
for port in (HPDA, HADP, MADB, MBDA, KDJ, JDK) + sum((XKD[h2] + XJD[h2] for h2 in XKD), ()):
    drop(port, 1)
time.sleep(4)

# The AI-gateway rule asks for a key; the plain rule asks for nothing.
for port in (HCP, HCA, HPA, HAP, HPDA, HADP):
    m = "m%d" % port
    a, p = port != HCP, port != HCA
    if a:
        other = Q(F, "p", ok) if p else None
        judge("GATES-H2-KEY-AI", "ai-no-key", port, Q(V, m), "401", other)
        judge("GATES-H2-KEY-AI", "ai-bad-key", port, Q(V, m, bad), "401", other)
        judge("GATES-H2-KEY-AI", "ai-valid-key", port, Q(V, m, ok), "200@ep2[key stripped]", other)
        judge("GATES-H2-KEY-AI", "no-rule-no-key", port, Q("/zzz/x", m), "401", None)
        judge("GATES-H2-KEY-AI", "no-rule-valid-key", port, Q("/zzz/x", m, ok), "503", None)
    if p:
        other = Q(V, m, ok) if a else None
        judge("GATES-H2-KEY-PLAIN", "plain-no-key", port, Q(F, "p"), "200@ep1", other)
        judge("GATES-H2-KEY-PLAIN", "plain-bad-key", port, Q(F, "p", bad), "200@ep1[key relayed]", other)
        judge("GATES-H2-KEY-PLAIN", "plain-valid-key", port, Q(F, "p", ok), "200@ep1[key relayed]", other)
for port in (HCA, HPA, HAP):
    time.sleep(1.5)
    got = statuses(port, Q(V, "m%d" % port, rate), 6)
    note("GATES-H2-KEY-AI", "ai-over-the-rate:%d" % port, 429 in got, " ".join(map(str, got)), "429 among six")
for port in (HCP, HPA, HAP):
    time.sleep(1.5)
    got = statuses(port, Q(F, "p", rate), 6)
    note("GATES-H2-KEY-PLAIN", "plain-over-the-rate:%d" % port, got == [200] * 6, " ".join(map(str, got)), "200 200 200 200 200 200")

# Two plain rules, one of which declares that it asks for no key: the header is
# the gateway's on that one only, whichever is first.
judge("GATES-H2-KEY-DECLARED", "declared-second", NPO, Q("/o/x", "p", ok), "200@ep2[key stripped]", Q(F, "p", ok))
judge("GATES-H2-KEY-DECLARED", "undeclared-second", NOP, Q(F, "p", ok), "200@ep1[key relayed]", Q("/o/x", "p", ok))

# Two AI-gateway rules by model; only rule a asks for a key.
for port in (MCA, MAB, MBA, MADB, MBDA):
    cut = DELETED if port in (MADB, MBDA) else None
    a, b = "m%da" % port, "m%db" % port
    other = Q(V, b, ok) if port != MCA else None
    judge("GATES-H2-2M", "a-no-key", port, Q(V, a), "401", other, shapes=cut)
    judge("GATES-H2-2M", "a-valid-key", port, Q(V, a, ok), "200@ep1[key stripped]", other, shapes=cut)
    judge("GATES-H2-2M", "xb-body-a-no-key", port, Q(V, a, xm=b), "401", other, shapes=cut)
    judge("GATES-H2-2M", "xb-body-a-valid-key", port, Q(V, a, ok, xm=b), "400", other, shapes=cut)
for port in (MCB, MAB, MBA, MADB, MBDA):
    cut = DELETED if port in (MADB, MBDA) else None
    a, b = "m%da" % port, "m%db" % port
    other = Q(V, a, ok) if port != MCB else None
    judge("GATES-H2-2M", "b-no-key", port, Q(V, b), "200@ep2", other, shapes=cut)
    judge("GATES-H2-2M", "b-valid-key", port, Q(V, b, ok), "200@ep2[key relayed]", other, shapes=cut)

# One rule asks for a key, the other for a token.
for port in (KC, JC, KJ, JK, KDJ, JDK):
    k, j = "k%d" % port, "j%d" % port
    cut = DELETED if port in (KDJ, JDK) else None
    if port != JC:
        other = Q("/j/x", j, bearer=token(j)) if port != KC else None
        judge("GATES-H2-JWT", "key-rule-none", port, Q("/k/x", k), "401", other, shapes=cut)
        judge("GATES-H2-JWT", "key-rule-token", port, Q("/k/x", k, bearer=token(k)), "401", other, shapes=cut)
        judge("GATES-H2-JWT", "key-rule-key", port, Q("/k/x", k, ok), "200@ep1[key stripped]", other, shapes=cut)
    if port != KC:
        other = Q("/k/x", k, ok) if port != JC else None
        judge("GATES-H2-JWT", "jwt-rule-none", port, Q("/j/x", j), "401", other, shapes=cut)
        judge("GATES-H2-JWT", "jwt-rule-key", port, Q("/j/x", j, ok), "401", other, shapes=cut)
        judge("GATES-H2-JWT", "jwt-rule-token", port, Q("/j/x", j, bearer=token(j)), "200@ep2[bearer stripped]", other, shapes=cut)

# The mix again, over TLS with ALPN h2.
for port in (TCP, TCA, TPA, TAP):
    m = "m%d" % port
    if port != TCP:
        judge("GATES-H2-TLS", "ai-no-key", port, Q(V, m), "401")
        judge("GATES-H2-TLS", "ai-valid-key", port, Q(V, m, ok), "200@ep2[key stripped]")
    if port != TCA:
        judge("GATES-H2-TLS", "plain-no-key", port, Q(F, "p"), "200@ep1")
        judge("GATES-H2-TLS", "plain-valid-key", port, Q(F, "p", ok), "200@ep1[key relayed]")

# The Content-Type rows where rules differ in their credential.
for h2 in (False, True):
    leg = "GATES-CTYPE-KEY-" + ("H2" if h2 else "H1")
    for port in XK[h2] + XKD[h2]:
        cut = DELETED if port in XKD[h2] else None
        other = Q(V, "none", ok) if port != XK[h2][2] else None
        for name, ct in CTYPES[:2] if cut else CTYPES:
            judge(leg, name + "-no-key", port, Q(V, "m%d" % port, ctype=ct), "401", other, h2=h2, shapes=cut)
            judge(leg, name + "-valid-key", port, Q(V, "m%d" % port, ok, ctype=ct), "200@ep2[key stripped]", other, h2=h2, shapes=cut)
    leg = "GATES-CTYPE-JWT-" + ("H2" if h2 else "H1")
    for port, order in zip(XJ[h2] + XJD[h2], ("ab", "ba", "a", "b", "ab", "ba")):
        a, b = "m%da" % port, "m%db" % port
        cut = DELETED if port in XJD[h2] else None
        for name, ct in CTYPES[:2] if cut else CTYPES:
            if "a" in order:
                other = Q(V, b, bearer=token(b)) if "b" in order else None
                judge(leg, name + "-key-rule-key", port, Q(V, a, ok, ctype=ct), "200@ep1[key stripped]", other, h2=h2, shapes=cut)
                judge(leg, name + "-key-rule-token", port, Q(V, a, bearer=token(a), ctype=ct), "401", other, h2=h2, shapes=cut)
            if "b" in order:
                other = Q(V, a, ok) if "a" in order else None
                judge(leg, name + "-jwt-rule-token", port, Q(V, b, bearer=token(b), ctype=ct), "200@ep2[bearer stripped]", other, h2=h2, shapes=cut)
                judge(leg, name + "-jwt-rule-key", port, Q(V, b, ok, ctype=ct), "401", other, h2=h2, shapes=cut)

# Weights hold on HTTP/2, a stream at a time: two endpoints at 90 and 10.
HW = 4421
made[HW] = (R("plain", "/", "", 1),)
weighted = body_of(HW, 0, made[HW][0])
weighted["serviceArguments"]["sel"] = 2
weighted["endpoints"] = [{"endpointIP": "31.31.3%d.1" % ep, "targetPort": 8003, "weight": w} for ep, w in ((1, 90), (2, 10))]
code, text = api("POST", "/config/loadbalancer", weighted)
if code != 200:
    fail_setup("rule refused by the API: %d#0 %d %s" % (HW, code, text))
time.sleep(3)
for conns, each in ((1, 300), (6, 50)):
    at = [a.get("ep") for c in range(conns) for a in
          client(HW, [dict(Q("/w", "p"), rid="ghw-%d-%d-%d" % (conns, c, i)) for i in range(each)])["answers"]]
    n1, n2 = at.count("ep1"), at.count("ep2")
    note("GATES-H2-WEIGHTS", "connections-%d:%d" % (conns, HW), n1 + n2 == 300 and abs(n1 - 270) <= 1,
         "ep1 %d, ep2 %d of 300" % (n1, n2), "ep1 270, ep2 30 of 300, within 1")

# Counted, each stream on a connection of its own.
for name, port, st, want in (("ai-no-key", HPA, Q(V, "m%d" % HPA), (0, 401)), ("plain-no-key", HAP, Q(F, "p"), (COUNT_N, 200))):
    res = [client(port, [dict(st, rid="gc-%s-%d" % (name, i))]) for i in range(COUNT_N)]
    time.sleep(0.5)
    rc = receipts()
    got = (sum("gc-%s-%d" % (name, i) in rc for i in range(COUNT_N)), sum(o["answers"][0].get("status") == want[1] for o in res))
    note("GATES-H2-SERVED", "%s:%d" % (name, port), got == (want[0], COUNT_N),
         "%d of %d at a backend, %d answered %d" % (got[0], COUNT_N, got[1], want[1]),
         "%d of %d at a backend, %d answered %d" % (want[0], COUNT_N, COUNT_N, want[1]))
end_read()
leg_lines()
