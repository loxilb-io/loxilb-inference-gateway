#!/usr/bin/env python3
"""gates.py <api|restored|keyed> <container prefix> <run dir> <legs file> - the rows
of arm gates: on a listener with more than one rule a request is checked by
its own rule.

Every row names what a listener that holds only the request's rule answers
(its control, which is a row too) and passes when the listener answers the
same. What a backend received is read from the mocks' receipts by request id:
"200@ep2" is an answer 200 with the request at ep2, "401" one that no backend
saw, "[key relayed]" and "[key stripped]" say whether the X-Api-Key the client
sent arrived. A counter row compares the AI metric families that moved for a
listener with those that moved for the control.

  api       rules made by the API (no credential can differ on a listener):
            a plain rule and an AI-gateway rule in both orders, their
            controls, two rules with different idle timeouts, a header
            deadline, two AI-gateway rules that differ in their model.
            Writes the saved rule file of the next phase.
  restored  the gateway started from that file: the same mix with
            api_key_auth "required" on the AI-gateway rule only, and the
            two AI-gateway rules with it on one of them. The GATES-2W legs
            of both phases send head and body in two writes. The GATES-LLMD
            legs of both: an AI-gateway rule with fc_llmd_headers on.
  keyed     after gates.sh's KEYED legs: one read (see held).

The GATES-SSE legs of api and restored send requests whose answer is a
stream: whether the gateway has it open as one (srow) and whose tokens it
counts at its end (trow) are the request's own rule's too.

At every read of a counter row and at each phase's end no pool holds a
capacity unit and none was given back twice (held). One line per row in <run dir>/evidence/gates-rows.txt, one LEG line per group
in the legs file."""
import hashlib
import json
import os
import subprocess
import sys
import threading
import time

PHASE, P, RUN, LEGS = sys.argv[1:5]
VIP = "10.10.10.254"
API = "http://127.0.0.1:11111/netlox/v1"
EPS = ("ep1", "ep2", "ep3", "ep4")
EVID = os.path.join(RUN, "evidence")
ROWS = os.path.join(EVID, "gates-rows.txt")
KEYS = os.path.join(RUN, "gates-keys.json")
SAVED = os.path.join(RUN, "gates-lbconfig.txt")
COUNT_N = int(os.environ.get("BP_GATES_N", "200"))
HOST = "app.example"
NPLAN = [0]
results = {}   # leg -> [(row, ok, text)]


def sh(cmd, timeout=120):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout


def api(method, path, body=None):
    cmd = ["docker", "exec", P + "llb1", "curl", "-s", "-m", "15", "-w", "\n%{http_code}", "-X", method, API + path]
    if body is not None:
        cmd += ["-H", "Content-Type: application/json", "-d", json.dumps(body)]
    text, _, code = sh(cmd).rpartition("\n")
    return int(code or 0), text


def rule(port, ep, **kw):
    sa = {"externalIP": VIP, "port": port, "protocol": "tcp", "sel": 0, "mode": 4, "inactiveTimeOut": 60}
    sa.update(kw)
    return api("POST", "/config/loadbalancer", {"serviceArguments": sa, "endpoints": [
        {"endpointIP": "31.31.3%d.1" % ep, "targetPort": 8000, "weight": 1}]})


def rules_on(port):
    try:
        allr = json.loads(api("GET", "/config/loadbalancer/all")[1]).get("lbAttr") or []
    except ValueError:
        allr = []
    return [r for r in allr if r.get("serviceArguments", {}).get("port") == port]


def client(port, steps, **plan):
    NPLAN[0] += 1
    name = "gates-%s-%d.json" % (PHASE, NPLAN[0])
    # The AI counters carry the model, not the listener: every listener's
    # AI-gateway rule has a model of its own (m<port>), and a request to a
    # plain rule names one no rule holds (p<port>).
    # A listener with two AI-gateway rules names them m<port>a and m<port>b;
    # z<port> is a model neither names.
    names = {"@m": "m%d" % port, "@p": "p%d" % port, "@a": "m%da" % port, "@b": "m%db" % port, "@z": "z%d" % port}
    steps = [dict(s, model=names.get(s["model"], s["model"])) if "model" in s else s for s in steps]
    steps = [dict(s, headers=dict(s["headers"], **{"X-Model": names[s["headers"]["X-Model"]]}))
             if s.get("headers", {}).get("X-Model") in names else s for s in steps]
    json.dump(dict(plan, port=port, steps=steps), open(os.path.join(RUN, "h1", name), "w"))
    o = sh(["docker", "exec", P + "h1", "python3", "/opt/bepool/gates_client.py", VIP, "/opt/out/" + name], timeout=3600)
    try:
        return [json.loads(l) for l in o.strip().split("\n") if l.startswith("{")]
    except ValueError:
        return []


def receipts():
    d = {}
    for ep in EPS:
        try:
            for l in open(os.path.join(RUN, ep, "receipts.jsonl")):
                j = json.loads(l)
                e = d.setdefault(j.get("rid"), {"eps": set(), "key": None, "objective": None, "fairness": None})
                e["eps"].add(j["ep"])
                for f in ("key", "objective", "fairness"):
                    e[f] = j.get(f) or e[f]
        except (OSError, ValueError):
            pass
    return d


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
    """the AI metric families with a series of that listener whose value changed"""
    return sorted({k.split("{")[0] for k in b if str(port) in k and b[k] != a.get(k, 0)})


def seen(st, a, rc):
    """one request as the row states it"""
    r = rc.get(st["rid"])
    s = str(a.get("status", 0)) + ("@" + "+".join(sorted(r["eps"])) if r else "")
    sent = st.get("headers", {}).get("X-Api-Key")
    if sent and r:
        mine = hashlib.sha256(sent.encode()).hexdigest()[:12]
        s += "[key relayed]" if r["key"] == mine else "[key stripped]" if r["key"] is None else "[key changed]"
    return s


def note(leg, row, ok, got, want):
    results.setdefault(leg, []).append((row, ok))
    with open(ROWS, "a") as f:
        f.write("ROW %s %s %s observed: %s || as its control: %s\n" % (leg, row, "PASS" if ok else "FAIL", got, want))


def row(leg, name, port, steps, want, show=None, n=2, **plan):
    """n runs; the row passes when every run is what the control answers"""
    w = "2w" if any("split_ms" in s for s in steps) else ""   # receipts are read by request id: a two-write row has ids of its own
    for i in range(1, n + 1):
        st = [dict(s, rid="g%s%s-%s-%d-%d-%d" % (PHASE[0], w, name, port, i, j)) if "raw" not in s else s for j, s in enumerate(steps)]
        res = client(port, st, **plan)
        time.sleep(0.3)
        rc = receipts()
        o = res[0] if res else {"answers": [], "end": "client-error"}
        asked = [s for s in st if "raw" not in s]
        got = show(o, asked, rc) if show else " ".join(seen(s, a, rc) for s, a in zip(asked, o["answers"]))
        note(leg, "%s:%d#%d" % (name, port, i), got == want, got, want)


def leg_lines():
    with open(LEGS, "a") as f:
        for leg, rows in results.items():
            bad = [r for r, ok in rows if not ok]
            line = "LEG %s %s %d of %d rows as their control%s\n" % (
                leg, "FAIL" if bad else "PASS", len(rows) - len(bad), len(rows),
                ("; not: " + " ".join(bad[:6]) + (" ..." if len(bad) > 6 else "")) if bad else "")
            f.write(line)
            print(line, end="")


def fail_setup(what):
    note("GATES-SETUP-%s" % PHASE.upper(), what, False, "failed", "done")
    leg_lines()
    sys.exit(0)


def P_(key=None, **kw):
    return dict(host=HOST, path="/p/x", model="@p", **({"headers": {"X-Api-Key": key}} if key else {}), **kw)


def V_(key=None, **kw):
    return dict(host=HOST, path="/v1/chat/completions", model="@m", **({"headers": {"X-Api-Key": key}} if key else {}), **kw)


def Z_(key=None):
    return dict(host=HOST, path="/zzz/x", model="@m", **({"headers": {"X-Api-Key": key}} if key else {}))


def M_(model, key=None, xm=None):
    """a request to a listener of two AI-gateway rules: the body's model, and X-Model when given"""
    h = dict(({"X-Api-Key": key} if key else {}), **({"X-Model": xm} if xm else {}))
    return dict(host=HOST, path="/v1/chat/completions", model=model, **({"headers": h} if h else {}))


def two(st):
    """the same request in two writes, the body 50 ms after the head"""
    return dict(st, split_ms=50)


SLOW = {"X-Mock-Delay-Ms": "1500", "X-Mock-Answer-Key": "lxb_from_the_backend"}


def owed_first(st):
    """the request whose answer is owed: it waits 1.5 s and carries an X-Api-Key of the backend's"""
    return dict(st, ahead=True, headers=dict(st.get("headers", {}), **SLOW))


def owed_seen(o, asked, rc):
    """the owed answer; what the request behind it gets is written to the rows file, not judged"""
    a = o["answers"] + [{}, {}]
    with open(ROWS, "a") as f:
        f.write("INFO GATES-OWED %s the request behind the owed answer: %s; the connection %s\n"
                % (asked[0]["rid"], seen(asked[1], a[1], rc), o["end"]))
    return "%s %s, the backend's key %s" % (seen(asked[0], a[0], rc), "whole" if a[0].get("echo") == asked[0]["rid"] else "not whole",
                                            "kept" if a[0].get("akey") else "removed")


def owed_model(leg, name, port, a, b, want):
    """Two requests that name different models, or the first none, the second
    written 0.3 s after the first, whole and in two writes: it takes nothing
    from the owed answer, whichever rule it goes to."""
    for st in (b, two(b)):
        row(leg, ("2w-" if "split_ms" in st else "") + name, port, [owed_first(a), dict(st, gap_ms=300)], want, show=owed_seen)


def no_model(st):
    return {k: v for k, v in st.items() if k != "model"}


def llmd(o, asked, rc):
    """each request as its status, its backend and the two llm-d headers that arrived there"""
    out = []
    for s, a in zip(asked, o["answers"]):
        r = rc.get(s["rid"])
        out.append(str(a.get("status", 0)) + ("@%s[objective %s, fairness %s]" % (
            "+".join(sorted(r["eps"])), r["objective"] or "none", r["fairness"] or "none") if r else ""))
    return " ".join(out)


def llmd_rows(leg, mixed, plain_only, ai_only, tenant, key=None):
    """An AI-gateway rule with fc_llmd_headers on: its backend gets the class
    and the tenant the gateway resolved. The plain rule's backend gets the
    client's own header as sent and no tenant, also behind such a request."""
    pl = dict(P_(), headers={"x-llm-d-inference-objective": "from-the-client"})
    ai_want = "200@ep2[objective standard, fairness %s]" % tenant
    pl_want = "200@ep1[objective from-the-client, fairness none]"
    for port in mixed + (ai_only,):
        row(leg, "ai", port, [V_(key)], ai_want, show=llmd)
    for st in (pl, two(pl)):
        name = "2w-" if "split_ms" in st else ""
        row(leg, name + "plain", plain_only, [st], pl_want, show=llmd)
        for port in mixed:
            row(leg, name + "plain-after-ai", port, [V_(key), st], ai_want + " " + pl_want, show=llmd)


def dur(m, model):
    return sum(v for k, v in m.items() if k.startswith("loxilb_ai_request_duration_seconds_count{") and 'model="%s"' % model in k)


UNDER = 'loxilb_ai_admission_anomalies_total{kind="underflow"}'
HELD = {"api": "GATES-API-INFLIGHT", "restored": "GATES-KEY-INFLIGHT", "keyed": "GATES-KEYED-INFLIGHT"}


def held(tag, m, ports):
    """m: a read taken 12 s after the last request, every client connection
    closed. No pool of a listener holds a capacity unit (the gauge has four
    series for each AI-gateway pool and none for a plain rule), and no unit
    was given back that was not taken (the gauge stops at 0; that counter
    says so, for the gateway since its start). The read is saved whole."""
    with open(os.path.join(EVID, "gates-metrics-%s-%s.txt" % (PHASE, tag)), "w") as f:
        for k in sorted(m):
            f.write("%s %.12g\n" % (k, m[k]))
    for port in ports:
        ser = {k: v for k, v in m.items()
               if k.startswith("loxilb_ai_admission_inflight{") and 'service="%s:%d"' % (VIP, port) in k}
        bad = sorted("%s %g" % (k[len("loxilb_ai_admission_inflight"):], v) for k, v in ser.items() if v != 0)
        note(HELD[PHASE], "%s:inflight:%d" % (tag, port), not bad and len(ser) == 4 * AIPOOLS[port],
             "; ".join(bad) or "0 in each of %d series" % len(ser), "0 in each of %d series" % (4 * AIPOOLS[port]))
    u = m.get(UNDER)
    note(HELD[PHASE], "%s:underflow" % tag, u == 0, "not on /metrics" if u is None else "%g" % u, "0")


def end_read(ports):
    time.sleep(12)
    held("end", metrics(), ports)


def counters(leg, name, sends, control, flat=False):
    """sends: [(port, steps)]. The families that moved for each listener are
    those that moved for the control listener. The request counts are on
    /metrics at once; the capacity gate's counts and its gauge are copied
    every 10 s. So both reads are taken 12 s after the last request: the
    first holds everything of the rows before this one, the second
    everything of this one."""
    time.sleep(12)
    m0 = metrics()
    held(name + "-read1", m0, [port for port, _ in sends])
    for port, steps in sends:
        for i in range(3):
            client(port, [dict(s, rid="gc%s-%s-%d-%d-%d" % (PHASE[0], name, port, i, j)) for j, s in enumerate(steps)], tail_ms=200)
    time.sleep(12)
    m1 = metrics()
    held(name + "-read2", m1, [port for port, _ in sends])
    want = moved(m0, m1, control)
    with open(os.path.join(EVID, "gates-metrics-%s-%s.txt" % (PHASE, name)), "w") as f:
        for k in sorted(m1):
            if m1[k] != m0.get(k, 0):
                f.write("%s %+g\n" % (k, m1[k] - m0.get(k, 0)))
    if bool(want) == flat:   # the control itself shows nothing to compare with
        note(leg, "%s:control-%d" % (name, control), False, ",".join(want) or "none", "none" if flat else "some AI family moves")
    for port, _ in sends:
        got = moved(m0, m1, port)
        note(leg, "%s:%d" % (name, port), got == want, ",".join(got) or "none", ",".join(want) or "none")


def S_(st, **kw):
    """the same request asking for a streamed answer; the backend waits 2.5 s before the stream's end"""
    return dict(st, stream=True, headers=dict(st.get("headers", {}), **{"X-Mock-Stream-Ms": "2500"}), **kw)


def open_streams(m, port):
    """the models a stream is open under (loxilb_ai_active_streams), the listener's own named as such"""
    out = []
    for k, v in sorted(m.items()):
        if k.startswith("loxilb_ai_active_streams{") and v != 0:
            model = k.split('model="')[1].split('"')[0] if 'model="' in k else k
            out.append("%s %g" % ("its model" if model == "m%d" % port else "model '%s'" % model, v))
    return ", ".join(out) or "none"


def srow(leg, name, port, steps, want, n=2):
    """A row with streamed answers. While its client runs, the streams the
    gateway has open are read (the gauge is on /metrics at once). A read
    counts for a stream when it began and ended between 0.3 s after the
    client read the stream's head and 0.3 s before it read the stream's end.
    After the client one more read: no stream is open."""
    for i in range(1, n + 1):
        st = [dict(s, rid="g%ss-%s-%d-%d-%d" % (PHASE[0], name, port, i, j)) for j, s in enumerate(steps)]
        res, reads = [], []
        t = threading.Thread(target=lambda: res.extend(client(port, st, tail_ms=200)))
        t.start()
        while t.is_alive():
            a = time.time()
            m = metrics()
            reads.append((a, time.time(), open_streams(m, port)))
            time.sleep(0.1)
        t.join()
        time.sleep(0.3)
        rc = receipts()
        o = res[0] if res else {"answers": [], "end": "client-error"}
        got, counted = [], []
        for q, a in zip(st, o["answers"]):
            g = seen(q, a, rc)
            if q.get("stream"):
                x = a.get("stream")
                if x:
                    mean = [r for b, e, r in reads if b >= x["t0"] + 0.3 and e <= x["t1"] - 0.3]
                    counted.append("%d in %.1f s" % (len(mean), x["t1"] - x["t0"]))
                    g += "[%s stream, meanwhile open: %s]" % ("whole" if x["whole"] else "cut", " | ".join(sorted(set(mean))) or "not read")
                else:
                    g += "[no stream]"
            got.append(g)
        got = " ".join(got) + "; open after: " + open_streams(metrics(), port)
        with open(ROWS, "a") as f:
            f.write("INFO %s %s:%d#%d reads that count for each stream: %s\n" % (leg, name, port, i, ", ".join(counted) or "none"))
        note(leg, "%s:%d#%d" % (name, port, i), got == want, got, want)


TOKENS = ("loxilb_ai_tokens_consumed_total", "loxilb_ai_tokens_estimated_total", "loxilb_ai_tokens_missing_total")


def tokens(m0, m1, port):
    """the token series that moved between two reads, the listener's model named as such"""
    out = []
    for k in sorted(m1):
        if k.split("{")[0] in TOKENS and m1[k] != m0.get(k, 0):
            out.append("%s %+g" % (k[len("loxilb_ai_tokens_"):].replace("_total{", "{").replace('"m%d"' % port, '"its model"'),
                                   m1[k] - m0.get(k, 0)))
    return "; ".join(out) or "none"


def trow(leg, name, port, steps, want, tok, n=2):
    """srow, and the token series that moved by its n clients"""
    m0 = metrics()
    srow(leg, name, port, steps, want, n=n)
    time.sleep(1)
    got = tokens(m0, metrics(), port)
    note(leg, "%s-tokens:%d" % (name, port), got == tok, got, tok)


# What a streamed answer is on a listener that holds only the request's rule:
# the AI-gateway rule (sse_mode on) has a stream open under its model while it
# runs, the plain rule relays it and has none.
S_AI = "[whole stream, meanwhile open: its model 1]"
S_PL = "[whole stream, meanwhile open: none]"
S_END = "; open after: none"

PL = dict(host=HOST, path_prefix="/p", path_match_mode="prefix")
def AIR(port):
    return dict(host=HOST, path_prefix="/v1", path_match_mode="prefix", sse_mode=True, fc_mode="observe", model_name="m%d" % port)



PA, AP, CP, CA = 4201, 4202, 4203, 4204          # api: plain first, AI first, plain only, AI only
RPA, RAP, RCP, RCA = 4211, 4212, 4213, 4214      # restored: the same, the AI rule with a credential
LQ, LCQ, LP, LCP = 4221, 4222, 4223, 4224        # idle timeout 60 s on /p, 3 s on /q
DL = 4231                                        # header deadline 3 s, one rule with no host
KP = 4241                                        # gates.sh's rule of the KEYED legs (GT_PORT)
MA, MCA, MCB = 4251, 4252, 4253                  # api: two AI-gateway rules by model (a -> ep1, b -> ep2), a only, b only
RMA, RMB, RMCA, RMCB = 4261, 4262, 4263, 4264    # restored: a with a credential first, b first, a only, b only
NPA, NAP, NCA = 4271, 4272, 4273                 # restored: as RPA, RAP and RCA, the AI rule naming no model
LA, LB, LC = 4281, 4282, 4283                    # api: as PA, AP and CA, the AI rule with fc_llmd_headers on
UN = 4286                                        # api: one AI-gateway rule with no host and no model: it takes several requests a read
RLA, RLB, RLC = 4291, 4292, 4293                 # restored: the same, the AI rule with a credential
AIPOOLS = {UN: 1, LA: 1, LB: 1, LC: 1, RLA: 1, RLB: 1, RLC: 1, PA: 1, AP: 1, CP: 0, CA: 1, RPA: 1, RAP: 1, RCP: 0, RCA: 1, LQ: 0, LCQ: 0, LP: 0, LCP: 0, DL: 0, KP: 1,
           MA: 2, MCA: 1, MCB: 1, RMA: 2, RMB: 2, RMCA: 1, RMCB: 1, NPA: 1, NAP: 1, NCA: 1}


def AIM(port, x):
    return dict(AIR(port), model_name="m%d%s" % (port, x))


open(ROWS, "a").close()
if PHASE == "keyed":
    end_read((RPA, RAP, RCP, RCA, KP, RMA, RMB, RMCA, RMCB, NPA, NAP, NCA, RLA, RLB, RLC))
if PHASE == "api":
    for i in range(60):
        if api("GET", "/config/ai/apikey?tenant_id=gates-probe")[0] == 200:
            break
        time.sleep(1)
    else:
        fail_setup("the key store never answered through the gateway")
    keys = {}
    for k, tenant in (("ok", "gates-t"), ("rate", "gates-rl")):
        try:
            keys[k] = json.loads(api("POST", "/config/ai/apikey", {"tenant_id": tenant, "name": "gates-" + k})[1])["raw_key"]
        except (ValueError, KeyError):
            fail_setup("no key for tenant %s" % tenant)
    keys["bad"] = "lxb_" + "0" * 40
    if api("POST", "/config/ai/tenant/ratelimit", {"tenant_id": "gates-rl", "rps": 1, "tokens_per_min": 100000})[0] // 100 != 2:
        fail_setup("the rate limit of tenant gates-rl was refused")
    json.dump(keys, open(KEYS, "w"))
    made = [rule(PA, 1, **PL), rule(PA, 2, **AIR(PA)), rule(AP, 2, **AIR(AP)), rule(AP, 1, **PL), rule(CP, 1, **PL), rule(CA, 2, **AIR(CA)),
            rule(LQ, 1, **dict(PL, inactiveTimeOut=60)), rule(LQ, 2, **dict(PL, path_prefix="/q", inactiveTimeOut=3)),
            rule(LCQ, 2, **dict(PL, path_prefix="/q", inactiveTimeOut=3)),
            rule(LP, 2, **dict(PL, path_prefix="/q", inactiveTimeOut=3)), rule(LP, 1, **dict(PL, inactiveTimeOut=60)),
            rule(LCP, 1, **dict(PL, inactiveTimeOut=60)), rule(DL, 1, timeoutTcpInspect=3000),
            rule(MA, 1, **AIM(MA, "a")), rule(MA, 2, **AIM(MA, "b")), rule(MCA, 1, **AIM(MCA, "a")), rule(MCB, 2, **AIM(MCB, "b")),
            rule(LA, 1, **PL), rule(LA, 2, fc_llmd_headers="on", **AIR(LA)), rule(LB, 2, fc_llmd_headers="on", **AIR(LB)), rule(LB, 1, **PL),
            rule(LC, 2, fc_llmd_headers="on", **AIR(LC)), rule(UN, 2, sse_mode=True, fc_mode="observe"),
            # the tenant of a request with no credential there: the client's network
            api("POST", "/config/ai/netidentity", {"name": "gates-net", "tenant": "gates-net", "match": {"cidr": ["10.10.10.1/32"]},
                                                   "services": ["%s:%d" % (VIP, port) for port in (LA, LB, LC)]})]
    if [c for c, _ in made if c != 200]:
        fail_setup("rules refused by the API: %s" % " ".join("%d:%s" % (c, " ".join(t.split())[:80]) for c, t in made if c != 200))
    time.sleep(3)

    # No credential on any rule. A request to the plain rule is relayed; one
    # to the AI-gateway rule is relayed and accounted.
    for port in (PA, AP, CP):
        row("GATES-API", "plain-first", port, [P_()], "200@ep1")
    for port in (PA, AP, CA):
        row("GATES-API", "ai-first", port, [V_()], "200@ep2")
    for port in (PA, AP):
        row("GATES-API", "plain-after-ai", port, [V_(), P_()], "200@ep2 200@ep1")
        row("GATES-API", "ai-after-plain", port, [P_(), V_()], "200@ep1 200@ep2")
        row("GATES-API", "no-rule", port, [Z_()], "503")
    row("GATES-API", "no-rule", CP, [Z_()], "503")
    row("GATES-API", "no-rule", CA, [Z_()], "503")
    counters("GATES-API-COUNT", "plain", [(PA, [P_()]), (AP, [P_()]), (CP, [P_()])], CP, flat=True)
    counters("GATES-API-COUNT", "ai", [(PA, [V_()]), (AP, [V_()]), (CA, [V_()])], CA)

    # The idle timeout is the rule's whose request the connection carried last.
    Q_ = dict(P_(), path="/q/x")
    idle = lambda o, asked, rc: " ".join(seen(s, a, rc) for s, a in zip(asked, o["answers"])) + (
        " closed" if o["end"] == "closed" and (o["closed_ms"] or 0) <= 6500 else " kept")
    for port, steps, want in ((LCQ, [Q_], "200@ep2 closed"), (LCP, [P_()], "200@ep1 kept"),
                              (LQ, [Q_], "200@ep2 closed"), (LQ, [P_()], "200@ep1 kept"), (LQ, [P_(), Q_], "200@ep1 200@ep2 closed"),
                              (LP, [P_()], "200@ep1 kept"), (LP, [Q_], "200@ep2 closed"), (LP, [Q_, P_()], "200@ep2 200@ep1 kept")):
        row("GATES-LIMIT", "idle-" + "-".join(s["path"][1] for s in steps), port, steps, want, show=idle, n=1, idle_s=8)

    # A head begun behind a completed request and never ended is closed at
    # the header deadline (3 s; the gateway checks once a second).
    def late(o, asked, rc):
        ms = o["closed_ms"]
        with open(ROWS, "a") as f:
            f.write("INFO GATES-DEADLINE the completed request before that head: %s; the connection %s after %s ms\n"
                    % (seen(asked[0], o["answers"][0], rc), o["end"], ms))
        return "closed at the deadline" if o["end"] == "closed" and ms is not None and 2500 <= ms <= 5500 else \
            "%s after %s ms" % (o["end"], ms)
    row("GATES-DEADLINE", "head-behind-a-request", DL,
        [dict(P_(), with_next=True), {"raw": "POST /p/late HTTP/1.1\r\nHost: %s\r\nX-Pad: " % HOST, "wait_s": 9}],
        "closed at the deadline", show=late, n=1, idle_s=9)

    # The saved rule file of phase restored: the mix again, with a credential
    # on the AI-gateway rule only. The API refuses that; a restore installs it.
    src = rules_on(PA)
    pl = [r for r in src if not r["serviceArguments"].get("model_name")]
    ai = [r for r in src if r["serviceArguments"].get("model_name")]
    if len(pl) != 1 or len(ai) != 1:
        fail_setup("the mixed listener reads back as %d rules" % len(src))

    def cp(r, port, name, cred, model=True):
        c = json.loads(json.dumps(r))
        s = c["serviceArguments"]
        s.pop("id", None)
        s["port"] = port
        s["name"] = name
        if cred:
            s["api_key_auth"] = "required"
            s["model_name"] = "m%d" % port
        if not model:
            s.pop("model_name", None)
        return c
    # Two AI-gateway rules of one host and path, by model, no credential:
    # each request goes to the rule its model names and is counted under it.
    # On a rule with no credential X-Model routes before the body's model.
    for port in (MA, MCA):
        row("GATES-2M-API", "a", port, [M_("@a")], "200@ep1")
        row("GATES-2M-API", "xa-body-b", port, [M_("@b", xm="@a")], "200@ep1")
    for port in (MA, MCB):
        row("GATES-2M-API", "b", port, [M_("@b")], "200@ep2")
    row("GATES-2M-API", "a-then-b", MA, [M_("@a"), M_("@b")], "200@ep1 200@ep2")
    row("GATES-2M-API", "b-then-a", MA, [M_("@b"), M_("@a")], "200@ep2 200@ep1")
    for port in (MA, MCA, MCB):
        row("GATES-2M-API", "neither", port, [M_("@z")], "503")
    time.sleep(12)
    m0 = metrics()
    held("2m-read0", m0, [MA])
    for name, st, a, b in (("a", M_("@a"), 3, 0), ("b", M_("@b"), 0, 3), ("xa-body-b", M_("@b", xm="@a"), 3, 0)):
        for i in range(3):
            client(MA, [dict(st, rid="g2c-%s-%d-%d" % (name, MA, i))], tail_ms=200)
        time.sleep(12)
        m1 = metrics()
        held("2m-" + name, m1, [MA])
        note("GATES-2M-API-COUNT", "%s:%d" % (name, MA), (dur(m1, "m%da" % MA) - dur(m0, "m%da" % MA), dur(m1, "m%db" % MA) - dur(m0, "m%db" % MA)) == (a, b),
             "AI duration count a %+g, b %+g" % (dur(m1, "m%da" % MA) - dur(m0, "m%da" % MA), dur(m1, "m%db" % MA) - dur(m0, "m%db" % MA)),
             "AI duration count a %+g, b %+g" % (a, b))
        m0 = m1

    # The same listeners with the body in a write of its own, as a client that
    # sends head and body apart does: first, and as the second request.
    for port in (PA, AP, CP):
        row("GATES-2W-API", "plain", port, [two(P_())], "200@ep1")
    for port in (PA, AP, CA):
        row("GATES-2W-API", "ai", port, [two(V_())], "200@ep2")
    for port in (PA, AP):
        row("GATES-2W-API", "plain-after-ai", port, [V_(), two(P_())], "200@ep2 200@ep1")
        row("GATES-2W-API", "ai-after-plain", port, [P_(), two(V_())], "200@ep1 200@ep2")
    for port in (MA, MCA):
        row("GATES-2W-API", "a", port, [two(M_("@a"))], "200@ep1")
    for port in (MA, MCB):
        row("GATES-2W-API", "b", port, [two(M_("@b"))], "200@ep2")
    row("GATES-2W-API", "b-after-a", MA, [M_("@a"), two(M_("@b"))], "200@ep1 200@ep2")
    row("GATES-2W-API", "a-after-b", MA, [M_("@b"), two(M_("@a"))], "200@ep2 200@ep1")
    # A request to the plain rule is no AI request: it is not counted as one
    # served without a credential.
    unmetered = lambda m: m.get('loxilb_ai_unmetered_requests_total{vip="%s"}' % VIP, 0)
    for port in (PA, AP, CP):
        m0 = metrics()
        for i in range(3):
            client(port, [dict(two(P_()), rid="g2wc-%d-%d" % (port, i))], tail_ms=200)
        time.sleep(1)
        n = unmetered(metrics()) - unmetered(m0)
        note("GATES-2W-API-COUNT", "plain-unmetered:%d" % port, n == 0, "unmetered AI requests %+g" % n, "unmetered AI requests +0")

    kept1, kept2 = "200@ep1 whole, the backend's key kept", "200@ep2 whole, the backend's key kept"
    for port in (PA, AP):
        owed_model("GATES-API-OWED", "ai-during-plain", port, P_(), V_(), kept1)
        owed_model("GATES-API-OWED", "ai-during-plain-no-model", port, no_model(P_()), V_(), kept1)
        owed_model("GATES-API-OWED", "plain-during-plain", port, P_(), dict(P_(), model="@z"), kept1)
    owed_model("GATES-API-OWED", "b-during-a", MA, M_("@a"), M_("@b"), kept1)
    owed_model("GATES-API-OWED", "a-during-b", MA, M_("@b"), M_("@a"), kept2)

    # Two requests in one read behind an answered one: neither was sent, so
    # no answer is owed to the first, whatever the last asks for. Behind an
    # answer that is owed neither is relayed, and the connection ends after it.
    a, b = M_("@a"), M_("@b")
    pair = lambda last: [a, dict(a, with_next=True), last]
    for name, last, want in (("same-model", a, "200@ep2 200@ep2 200@ep2"), ("other-model", b, "200@ep2 200@ep2 200@ep2"),
                             ("get", dict(host=HOST, path="/v1/models", method="GET", body="", ctype=None), "200@ep2 200@ep2 200@ep2"),
                             ("second-host", dict(a, headers={"Host": "b.example"}), "200@ep2 400 0")):
        row("GATES-API-UNSENT", name, UN, pair(last), want)
    row("GATES-API-UNSENT", "behind-an-owed-answer", UN, [a, owed_first(a), dict(a, gap_ms=300, with_next=True), b], "200@ep2 200@ep2 0 0 closed",
        show=lambda o, asked, rc: " ".join(seen(s, x, rc) for s, x in zip(asked, o["answers"])) + " " + o["end"])

    llmd_rows("GATES-LLMD-API", (LA, LB), CP, LC, "gates-net")
    lai = rules_on(LC)
    if len(lai) != 1 or lai[0]["serviceArguments"].get("fc_llmd_headers") != "on":
        fail_setup("the rule with fc_llmd_headers does not read back with it on")

    by_model = {r["serviceArguments"].get("model_name", "")[-1:]: r for r in rules_on(MA)}
    if sorted(by_model) != ["a", "b"]:
        fail_setup("the two-model listener reads back as %s" % sorted(by_model))

    def cp2(x, port, cred):
        c = json.loads(json.dumps(by_model[x]))
        s = c["serviceArguments"]
        s.pop("id", None)
        s["port"] = port
        s["name"] = "gates-2m-%d-%s" % (port, x)
        s["model_name"] = "m%d%s" % (port, x)
        if cred:
            s["api_key_auth"] = "required"
        return c
    json.dump({"lbAttr": [cp(pl[0], RPA, "gates-pa-plain", False), cp(ai[0], RPA, "gates-pa-ai", True),
                          cp(ai[0], RAP, "gates-ap-ai", True), cp(pl[0], RAP, "gates-ap-plain", False),
                          cp(pl[0], RCP, "gates-cp-plain", False), cp(ai[0], RCA, "gates-ca-ai", True),
                          cp2("a", RMA, True), cp2("b", RMA, False), cp2("b", RMB, False), cp2("a", RMB, True),
                          cp2("a", RMCA, True), cp2("b", RMCB, False),
                          cp(pl[0], NPA, "gates-npa-plain", False), cp(ai[0], NPA, "gates-npa-ai", True, model=False),
                          cp(ai[0], NAP, "gates-nap-ai", True, model=False), cp(pl[0], NAP, "gates-nap-plain", False),
                          cp(ai[0], NCA, "gates-nca-ai", True, model=False),
                          cp(pl[0], RLA, "gates-rla-plain", False), cp(lai[0], RLA, "gates-rla-ai", True),
                          cp(lai[0], RLB, "gates-rlb-ai", True), cp(pl[0], RLB, "gates-rlb-plain", False),
                          cp(lai[0], RLC, "gates-rlc-ai", True)]},
              open(SAVED, "w"), indent=1)

    # A streamed answer is handled as the request's own rule says (sse_mode):
    # a stream is open under the AI-gateway rule's model while it runs, and
    # none for the plain rule's, whichever rule the listener got first and
    # whatever the connection carried before.
    for port in (PA, AP, CA):
        srow("GATES-SSE-API", "ai-stream", port, [S_(V_())], "200@ep2" + S_AI + S_END)
    for port in (PA, AP, CP):
        srow("GATES-SSE-API", "plain-stream", port, [S_(P_())], "200@ep1" + S_PL + S_END)
    for port in (PA, AP):
        srow("GATES-SSE-API", "ai-stream-after-plain", port, [P_(), S_(V_())], "200@ep1 200@ep2" + S_AI + S_END, n=1)
        srow("GATES-SSE-API", "plain-after-ai-stream", port, [S_(V_()), P_()], "200@ep2" + S_AI + " 200@ep1" + S_END, n=1)
        srow("GATES-SSE-API", "plain-stream-after-ai", port, [V_(), S_(P_())], "200@ep2 200@ep1" + S_PL + S_END, n=1)
        srow("GATES-SSE-API", "ai-stream-after-plain-stream", port, [S_(P_()), S_(V_())],
             "200@ep1" + S_PL + " 200@ep2" + S_AI + S_END, n=1)
        srow("GATES-SSE-API", "plain-stream-after-ai-stream", port, [S_(V_()), S_(P_())],
             "200@ep2" + S_AI + " 200@ep1" + S_PL + S_END, n=1)
    end_read((PA, AP, CP, CA, LQ, LCQ, LP, LCP, DL, MA, MCA, MCB, LA, LB, LC))

if PHASE == "restored":
    keys = json.load(open(KEYS))
    ok, bad, rate = keys["ok"], keys["bad"], keys["rate"]
    for port, n, req in ((RPA, 2, 1), (RAP, 2, 1), (RCP, 1, 0), (RCA, 1, 1), (RMA, 2, 1), (RMB, 2, 1), (RMCA, 1, 1), (RMCB, 1, 0),
                         (NPA, 2, 1), (NAP, 2, 1), (NCA, 1, 1), (RLA, 2, 1), (RLB, 2, 1), (RLC, 1, 1)):
        got = sorted(str(r["serviceArguments"].get("api_key_auth")) for r in rules_on(port))
        if len(got) != n or got.count("required") != req:
            fail_setup("listener %d after the restore: api_key_auth of its rules %s" % (port, got))
    for i in range(60):
        if api("GET", "/config/ai/apikey?tenant_id=gates-t")[0] == 200:
            break
        time.sleep(1)
    time.sleep(3)

    # The AI-gateway rule asks for a key; the plain rule asks for nothing.
    for port in (RPA, RAP, RCA):
        row("GATES-KEY-AI", "ai-no-key", port, [V_()], "401")
        row("GATES-KEY-AI", "ai-bad-key", port, [V_(bad)], "401")
        row("GATES-KEY-AI", "ai-valid-key", port, [V_(ok)], "200@ep2[key stripped]")
        row("GATES-KEY-AI", "no-rule-no-key", port, [Z_()], "401")
        row("GATES-KEY-AI", "no-rule-valid-key", port, [Z_(ok)], "503")
    for port in (RPA, RAP, RCP):
        row("GATES-KEY-PLAIN", "plain-no-key", port, [P_()], "200@ep1")
        row("GATES-KEY-PLAIN", "plain-bad-key", port, [P_(bad)], "200@ep1[key relayed]")
        row("GATES-KEY-PLAIN", "plain-valid-key", port, [P_(ok)], "200@ep1[key relayed]")
    row("GATES-KEY-PLAIN", "no-rule-no-key", RCP, [Z_()], "503")
    for port in (RPA, RAP):
        row("GATES-KEY-AI", "ai-no-key-after-plain", port, [P_(), V_()], "200@ep1 401")
        row("GATES-KEY-AI", "ai-valid-key-after-plain", port, [P_(), V_(ok)], "200@ep1 200@ep2[key stripped]")
        row("GATES-KEY-PLAIN", "plain-no-key-after-ai", port, [V_(ok), P_()], "200@ep2[key stripped] 200@ep1")
        row("GATES-KEY-PLAIN", "plain-valid-key-after-ai", port, [V_(ok), P_(ok)], "200@ep2[key stripped] 200@ep1[key relayed]")

    # Over the tenant's rate (1 a second): six requests on one connection.
    def over(o, asked, rc):
        st = [a.get("status", 0) for a in o["answers"]]
        return "429 among the answers" if 429 in st else "no 429: " + " ".join(map(str, st))
    for port in (RPA, RAP, RCA):
        time.sleep(1.5)
        row("GATES-KEY-AI", "ai-over-the-rate", port, [V_(rate)] * 6, "429 among the answers", show=over, n=1)
    for port in (RPA, RAP, RCP):
        time.sleep(1.5)
        row("GATES-KEY-PLAIN", "plain-over-the-rate", port, [P_(rate)] * 6, "no 429: 200 200 200 200 200 200", show=over, n=1)

    # What is counted: a refusal by the AI-gateway rule (its deny and its
    # 401), a tenant's request to it, and nothing for the plain rule.
    counters("GATES-KEY-COUNT", "ai-no-key", [(RPA, [V_()]), (RAP, [V_()]), (RCA, [V_()])], RCA)
    counters("GATES-KEY-COUNT", "ai-valid-key", [(RPA, [V_(ok)]), (RAP, [V_(ok)]), (RCA, [V_(ok)])], RCA)
    counters("GATES-KEY-COUNT", "plain-valid-key", [(RPA, [P_(ok)]), (RAP, [P_(ok)]), (RCP, [P_(ok)])], RCP, flat=True)
    m0 = metrics()
    for i in range(3):
        client(RCA, [dict(V_(), rid="gcr-second-%d-%d" % (RCA, i))], tail_ms=200)
        client(RPA, [dict(P_(), rid="gcr-second-%d-%d-0" % (RPA, i)), dict(V_(), rid="gcr-second-%d-%d-1" % (RPA, i))], tail_ms=200)
    time.sleep(12)
    m1 = metrics()
    note("GATES-KEY-COUNT", "ai-no-key-after-plain:%d" % RPA, moved(m0, m1, RPA) == moved(m0, m1, RCA) != [],
         ",".join(moved(m0, m1, RPA)) or "none", ",".join(moved(m0, m1, RCA)) or "none")

    # A request to the other rule that arrives while an answer is owed changes
    # nothing of that answer: it arrives whole, with the backend's X-Api-Key
    # as its own rule has it (kept by the plain rule, removed by the
    # AI-gateway rule), and it is counted as a request of its own rule (the
    # AI duration count moves by the AI-gateway rule's 200 answers and by
    # nothing else). The answer waits 1.5 s; the next request is written 0.3 s
    # after the first; both name one model. What the second request gets is
    # printed, not judged: a request behind an owed answer is not served yet.
    slow = {"X-Mock-Delay-Ms": "1500", "X-Mock-Answer-Key": "lxb_from_the_backend"}

    def first(st, **kw):
        return dict(st, model="@m", ahead=True, headers=dict(st.get("headers", {}), **slow), **kw)
    owed = {"ai-during-plain": ([first(P_()), dict(V_(ok), gap_ms=300)], "200@ep1 whole, the backend's key kept"),
            "plain-during-ai": ([first(V_(ok)), dict(P_(), model="@m", gap_ms=300)],
                                "200@ep2[key stripped] whole, the backend's key removed")}
    for name, (steps, want) in owed.items():
        ai200 = {RPA: 0, RAP: 0}

        def one(o, asked, rc):
            a = o["answers"] + [{}, {}]
            for s, x in zip(asked, a):
                if s["path"].startswith("/v1") and x.get("status") == 200:
                    ai200[int(s["rid"].split("-")[-3])] += 1
            with open(ROWS, "a") as f:
                f.write("INFO GATES-OWED %s the request behind the owed answer: %s; the connection %s\n"
                        % (asked[0]["rid"], seen(asked[1], a[1], rc), o["end"]))
            return "%s %s, the backend's key %s" % (seen(asked[0], a[0], rc), "whole" if a[0].get("echo") == asked[0]["rid"] else "not whole",
                                                    "kept" if a[0].get("akey") else "removed")
        m0 = metrics()
        for port in (RPA, RAP):
            row("GATES-OWED", name, port, steps, want, show=one, n=3)
        time.sleep(12)
        m1 = metrics()
        for port in (RPA, RAP):
            got = sum(m1[k] - m0.get(k, 0) for k in m1 if k.startswith("loxilb_ai_request_duration_seconds_count{") and 'model="m%d"' % port in k)
            note("GATES-OWED", "%s-counted:%d" % (name, port), got == ai200[port],
                 "AI duration count %+g" % got, "AI duration count %+g" % ai200[port])

    # The same where the two name different models, or the first none: to
    # another rule, and to one rule (NPA, NAP, NCA: an AI-gateway rule that
    # names no model; NCA is its listener's only rule).
    kept, gone = "200@ep1 whole, the backend's key kept", "whole, the backend's key removed"
    for port in (RPA, RAP):
        owed_model("GATES-OWED-MODEL", "ai-during-plain", port, P_(), V_(ok), kept)
        owed_model("GATES-OWED-MODEL", "ai-during-plain-no-model", port, no_model(P_()), V_(ok), kept)
    for port in (RMA, RMB):
        owed_model("GATES-OWED-MODEL", "b-during-a", port, M_("@a", ok), M_("@b"), "200@ep1[key stripped] " + gone)
        owed_model("GATES-OWED-MODEL", "a-during-b", port, M_("@b"), M_("@a", ok), "200@ep2 whole, the backend's key kept")
    for port in (NPA, NAP, NCA):
        owed_model("GATES-OWED-MODEL", "ai-during-ai", port, V_(ok), dict(V_(ok), model="@z"), "200@ep2[key stripped] " + gone)
        owed_model("GATES-OWED-MODEL", "ai-during-ai-no-model", port, no_model(V_(ok)), V_(ok), "200@ep2[key stripped] " + gone)

    # Counted: requests to the AI-gateway rule with no key, each on a
    # connection of its own, first and after a request to the plain rule.
    for name, port, steps, at in (("first", RPA, [V_()], 0), ("after-plain", RPA, [P_(), V_()], 1),
                                  ("first", RAP, [V_()], 0), ("after-plain", RAP, [P_(), V_()], 1)):
        st = [dict(s, rid="gn-%s-%d-%d" % (name, port, j)) for j, s in enumerate(steps)]
        res = client(port, st, repeat=COUNT_N, tail_ms=0)
        time.sleep(0.5)
        rc = receipts()
        served = sum(1 for i in range(COUNT_N) if "%s-%d" % (st[at]["rid"], i) in rc)
        refused = sum(1 for o in res if len(o["answers"]) > at and o["answers"][at].get("status") == 401)
        note("GATES-KEY-SERVED", "%s:%d" % (name, port), served == 0 and refused == COUNT_N,
             "%d of %d at a backend, %d answered 401" % (served, COUNT_N, refused), "0 of %d at a backend, %d answered 401" % (COUNT_N, COUNT_N))

    # Two AI-gateway rules by model, only rule a asks for a key, in both
    # orders. A request is gated by the rule it is routed to; where X-Model
    # and the body name different rules the one that asks for a key gates:
    # 401 without a valid key, 400 (the two disagree) with one.
    for port in (RMA, RMB, RMCA):
        row("GATES-2M-KEY", "a-no-key", port, [M_("@a")], "401")
        row("GATES-2M-KEY", "a-bad-key", port, [M_("@a", bad)], "401")
        row("GATES-2M-KEY", "a-valid-key", port, [M_("@a", ok)], "200@ep1[key stripped]")
        row("GATES-2M-KEY", "xb-body-a-no-key", port, [M_("@a", xm="@b")], "401")
        row("GATES-2M-KEY", "xb-body-a-valid-key", port, [M_("@a", ok, xm="@b")], "400")
        row("GATES-2M-KEY", "xa-body-b-no-key", port, [M_("@b", xm="@a")], "401")
        row("GATES-2M-KEY", "xa-body-b-valid-key", port, [M_("@b", ok, xm="@a")], "400")
        row("GATES-2M-KEY", "neither-no-key", port, [M_("@z")], "401")
        row("GATES-2M-KEY", "neither-valid-key", port, [M_("@z", ok)], "503")
    for port in (RMA, RMB, RMCB):
        row("GATES-2M-KEY", "b-no-key", port, [M_("@b")], "200@ep2")
        row("GATES-2M-KEY", "b-valid-key", port, [M_("@b", ok)], "200@ep2[key relayed]")
    for port in (RMA, RMB):
        row("GATES-2M-KEY", "b-after-a", port, [M_("@a", ok), M_("@b")], "200@ep1[key stripped] 200@ep2")
        row("GATES-2M-KEY", "a-no-key-after-b", port, [M_("@b"), M_("@a")], "200@ep2 401")

    # Counted: no key, each request on a connection of its own; which backend
    # a request arrived at is read from the receipts.
    for port in (RMA, RMB):
        for name, st in (("a-no-key", M_("@a")), ("xb-body-a-no-key", M_("@a", xm="@b")), ("xa-body-b-no-key", M_("@b", xm="@a"))):
            st = dict(st, rid="g2n-%s-%d" % (name, port))
            res = client(port, [st], repeat=COUNT_N, tail_ms=0)
            time.sleep(0.5)
            rc = receipts()
            at = [rc.get("%s-%d" % (st["rid"], i), {"eps": ()})["eps"] for i in range(COUNT_N)]
            refused = sum(1 for o in res if o["answers"] and o["answers"][0].get("status") == 401)
            got = "%d of %d at ep1, %d at ep2, %d answered 401" % (sum("ep1" in e for e in at), COUNT_N, sum("ep2" in e for e in at), refused)
            note("GATES-2M-KEY-SERVED", "%s:%d" % (name, port), got == "0 of %d at ep1, 0 at ep2, %d answered 401" % (COUNT_N, COUNT_N),
                 got, "0 of %d at ep1, 0 at ep2, %d answered 401" % (COUNT_N, COUNT_N))

    # Head and body in two writes. On NPA, NAP and NCA no rule names a model,
    # so only the Host and the path tell the rules apart; their "1w" rows are
    # the same requests in one write.
    for port in (RPA, RAP, RCA, NPA, NAP, NCA):
        row("GATES-2W-KEY", "ai-no-key", port, [two(V_())], "401")
        row("GATES-2W-KEY", "ai-valid-key", port, [two(V_(ok))], "200@ep2[key stripped]")
    for port in (RPA, RAP, RCP, NPA, NAP):
        row("GATES-2W-KEY", "plain-no-key", port, [two(P_())], "200@ep1")
        row("GATES-2W-KEY", "plain-valid-key", port, [two(P_(ok))], "200@ep1[key relayed]")
    for port in (RPA, RAP, NPA, NAP):
        row("GATES-2W-KEY", "ai-no-key-after-plain", port, [P_(), two(V_())], "200@ep1 401")
        row("GATES-2W-KEY", "ai-valid-key-after-plain", port, [P_(), two(V_(ok))], "200@ep1 200@ep2[key stripped]")
        row("GATES-2W-KEY", "plain-no-key-after-ai", port, [V_(ok), two(P_())], "200@ep2[key stripped] 200@ep1")
    for port in (NPA, NAP, NCA):
        row("GATES-2W-KEY", "1w-ai-no-key", port, [V_()], "401")
        row("GATES-2W-KEY", "1w-ai-valid-key", port, [V_(ok)], "200@ep2[key stripped]")
    for port in (NPA, NAP):
        row("GATES-2W-KEY", "1w-plain-no-key", port, [P_()], "200@ep1")
    for port in (RMA, RMB, RMCA):
        row("GATES-2W-KEY", "a-no-key", port, [two(M_("@a"))], "401")
    for port in (RMA, RMB, RMCB):
        row("GATES-2W-KEY", "b-no-key", port, [two(M_("@b"))], "200@ep2")
    for port in (RMA, RMB):
        row("GATES-2W-KEY", "b-after-a", port, [M_("@a", ok), two(M_("@b"))], "200@ep1[key stripped] 200@ep2")
        row("GATES-2W-KEY", "a-no-key-after-b", port, [M_("@b"), two(M_("@a"))], "200@ep2 401")

    # A request to rule b, which asks for no key, behind one that rule a
    # served for a tenant on the same connection: it is no tenant's.
    def served(m, port, tenant):
        return sum(v for k, v in m.items() if k.startswith("loxilb_ai_requests_total{") and 'model="m%db"' % port in k
                   and 'outcome="completed"' in k and 'tenant="%s"' % tenant in k)
    for port in (RMA, RMB):
        m0 = metrics()
        res = [client(port, [dict(M_("@a", ok), rid="gt-%d-%d-0" % (port, i)), dict(M_("@b"), rid="gt-%d-%d-1" % (port, i))], tail_ms=200)
               for i in range(3)]
        time.sleep(2)
        m1 = metrics()
        got = "b answered 200 %d times, counted %+g under no tenant, %+g under a's" % (
            sum(1 for o in res if o and o[0]["answers"][1].get("status") == 200),
            served(m1, port, "") - served(m0, port, ""), served(m1, port, "gates-t") - served(m0, port, "gates-t"))
        want = "b answered 200 3 times, counted +3 under no tenant, +0 under a's"
        note("GATES-KEY-TENANT", "b-after-a:%d" % port, got == want, got, want)
    llmd_rows("GATES-LLMD-KEY", (RLA, RLB), RCP, RLC, "gates-t", ok)

    # The tokens of a streamed answer are counted for the tenant of the key
    # under the AI-gateway rule's model, as the backend reports them at the
    # stream's end (it reports them because the gateway asks: the client does
    # not). Nothing is counted for a stream of the plain rule, which reports
    # its usage because the client asks.
    used = lambda k: 'consumed{kind="completion",model="its model",tenant="gates-t"} %+d; ' \
        'consumed{kind="prompt",model="its model",tenant="gates-t"} %+d' % (7 * k, 11 * k)
    for port in (RPA, RAP, RCA):
        trow("GATES-SSE-KEY", "ai-stream", port, [S_(V_(ok))], "200@ep2[key stripped]" + S_AI + S_END, used(2))
    for port in (RPA, RAP, RCP):
        trow("GATES-SSE-KEY", "plain-stream", port, [S_(P_(ok), usage=True)], "200@ep1[key relayed]" + S_PL + S_END, "none")
    for port in (RPA, RAP):
        trow("GATES-SSE-KEY", "ai-stream-after-plain", port, [P_(), S_(V_(ok))],
             "200@ep1 200@ep2[key stripped]" + S_AI + S_END, used(1), n=1)
        trow("GATES-SSE-KEY", "ai-stream-after-plain-stream", port, [S_(P_(ok), usage=True), S_(V_(ok))],
             "200@ep1[key relayed]" + S_PL + " 200@ep2[key stripped]" + S_AI + S_END, used(1), n=1)
        trow("GATES-SSE-KEY", "plain-stream-after-ai-stream", port, [S_(V_(ok)), S_(P_(ok), usage=True)],
             "200@ep2[key stripped]" + S_AI + " 200@ep1[key relayed]" + S_PL + S_END, used(1), n=1)
    end_read((RPA, RAP, RCP, RCA, RMA, RMB, RMCA, RMCB, NPA, NAP, NCA, RLA, RLB, RLC))

leg_lines()
