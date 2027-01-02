#!/bin/bash
# validation.sh - the legs of backend-pool (the shared backend connection pool).
#
# Six gateway arms on the same client and mocks:
#   on   LLB_BACKEND_POOL=1, LLB_PROXY_WORKERS=2: the legs that count backend
#        connections, and the legs whose connections must not be shared
#   id5  LLB_BACKEND_POOL=1, LLB_BACKEND_POOL_IDLE_MS=5000 and one relay
#        worker: the two rows that bound the connections of clients in turn,
#        the four whose kept client connection moves between rules, and the
#        two whose backend closes under a request on a connection from the
#        pool
#   cb   LLB_BACKEND_POOL=1, LLB_BACKEND_POOL_IDLE_MS=60000 and one relay
#        worker: a stream that is not HTTP, a rule whose endpoint is replaced
#        under load, a circuit breaker that reopens to an endpoint with a
#        parked connection (its 30 s open time needs the long idle time), and
#        the three rows whose parked connection must end before its idle time:
#        its endpoint's breaker opens, its endpoint is marked down, its
#        endpoint is replaced in place; and a rule with radix prefix routing
#   sm   as on, with --sockmapsupport: a sockmap rule is never pooled, in the
#        response direction and in the request direction
#   def  one relay worker and no LLB_BACKEND_POOL: the pool is on by default
#   off  LLB_BACKEND_POOL=0, LLB_PROXY_WORKERS=2: one backend connection per
#        request, as before the pool
# A backend connection is counted from the mock's receipts: each carries the
# number of the accepted connection it came in on. One line per leg in
# evidence/legs.txt:   LEG <id> PASS|FAIL|INFO <detail>
#
# The three METRIC legs read the pool's families in the gateway's /metrics
# around legs of the arms id5, cb and off, and are judged after arm off. The
# gateway's exporter copies its counts every 10 s: a read waits up to 30 s for
# the value it expects, a count is judged as its difference from a read taken
# after 30 s with no request, and a difference of 0 is read 30 s after the
# last request.
source "$(dirname "$0")/lib.sh"
LEGS=$EVID/legs.txt
: > "$LEGS"
leg() { echo "LEG $1 $2 $3" | tee -a "$LEGS"; }
GAP_MS=50     # between two clients of REUSE-SERIAL and TLS
IDLE5_MS=5000 # the idle time of the arm those two rows run in
IDLECB_MS=60000 # the idle time of arm cb
ID5_WORKERS=1 # and its relay workers
POOL_LOG=(-e '[BE_POOL] parked entry freed off its worker' -e '[BE_POOL] stale node dropped at take' -e '[BE_POOL] stale node dropped at the sweep')
verdict() { if [ "$2" = 1 ]; then leg "$1" PASS "$3"; else leg "$1" FAIL "$3"; fi; }
M_REUSE=loxilb_proxy_backend_pool_reuse_total
M_IDLE=loxilb_proxy_backend_pool_idle_connections
M_UNANS=loxilb_proxy_backend_pool_unanswered_total
M_WAIT=30     # seconds: three periods of the exporter
# metric <family>: the value of a family that has no labels, or "absent"
metric() {
  docker exec "${P}llb1" curl -s -m 8 "$API/metrics" 2>/dev/null |
    awk -v f="$1" '$1 == f { printf "%d", $2; n = 1; exit } END { if (!n) printf "absent" }'
}
# plus <value> <n>: their sum, or "absent"
plus() { [ "$1" = absent ] && echo absent || echo $(($1 + $2)); }
# metric_wait <family> <value>: read once a second until the family has that
# value, $M_WAIT s at most. Prints "<last value read> <seconds waited>".
metric_wait() {
  local v i
  for i in $(seq 0 $M_WAIT); do
    v=$(metric "$1")
    [ "$v" = "$2" ] && break
    [ "$i" = $M_WAIT ] || sleep 1
  done
  echo "$v $i"
}

host_check() { # host_check <tag>: mandatory before traffic; a STOP ends the run
  "$HOSTCHECK" "$1" "$EVID/host" $NAMES | tee "$EVID/hostcheck-$1.txt"
  [ "${PIPESTATUS[0]}" = 0 ] || { say "host check $1 failed: stopping"; exit 3; }
}

# steps <prefix> <n> [<conc> [<tls> [<gap ms>]]]: n requests, each on a connection
# of its own; the gap is the wait between one client's close and the next connect
steps() {
  python3 -c '
import json, sys
p, n, conc, tls, gap = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4] == "1", int(sys.argv[5])
step = {"gap_ms": gap} if gap else {}
print(json.dumps({"tls": tls, "conc": conc, "steps": [dict(step, rid="%s%d" % (p, i)) for i in range(1, n + 1)]}))' \
    "$1" "$2" "${3:-1}" "${4:-0}" "${5:-0}"
}
# run <name> <port> <plan json>: results in evidence/<name>.jsonl
run() { client "$2" "$(plan "$1" "$3")" | grep '^{' > "$EVID/$1.jsonl"; }
# good <name>: "<answers with status 200 and their own request id>/<steps that asked for one>"
good() {
  python3 -c '
import json, sys
plan = json.load(open(sys.argv[2]))["steps"]
want = {s["rid"] for s in plan if not s.get("abort")}
rs = [json.loads(l) for l in open(sys.argv[1])]
ok = sum(1 for r in rs if r["rid"] in want and r["status"] == 200 and r["echo"] == r["rid"])
print("%d/%d" % (ok, len(want)))' "$EVID/$1.jsonl" "$RUN/h1/$1.json"
}
# conns <ep> <rid prefix>: backend connections that carried a request of that prefix
conns() {
  python3 -c '
import json, sys
print(len({r["conn"] for r in map(json.loads, open(sys.argv[1])) if r["rid"].startswith(sys.argv[2])}))' \
    "$RUN/$1/receipts.jsonl" "$2"
}
# conn_of <ep> <rid>: the backend connection that request came in on, or none
conn_of() {
  python3 -c '
import json, sys
c = {r["conn"] for r in map(json.loads, open(sys.argv[1])) if r["rid"] == sys.argv[2]}
print(",".join(map(str, sorted(c))) or "none")' "$RUN/$1/receipts.jsonl" "$2"
}
# control <name> <port> <ep> <rid prefix> [<step fields>]: the positive control
# of a leg that asserts "not shared". Four more one-request clients in turn on
# the same port: with two relay workers at least two of them find a parked
# connection. Prints "<answers>/4 <backend connections that carried them>".
control() {
  run "$1" "$2" "$(python3 -c '
import json, sys
extra = json.loads("{%s}" % sys.argv[2])
print(json.dumps({"steps": [dict(extra, rid="%s%d" % (sys.argv[1], i)) for i in range(1, 5)]}))' "$4" "${5:-}")"
  echo "$(good "$1") $(conns "$3" "$4")"
}
# shared <control output>: 1 when all four were answered over fewer than four connections
shared() { [ "$1" = 4/4 ] && [ "$2" -ge 1 ] && [ "$2" -lt 4 ] && echo 1 || echo 0; }
# mock_ctl <ep> <path>: a mock's control; ep4 serves it over TLS
mock_ctl() {
  if [ "$1" = ep4 ]; then
    docker exec "$P$1" python3 -c "import ssl, urllib.request; urllib.request.urlopen('https://127.0.0.1:8000$2', context=ssl._create_unverified_context()).read()"
  else
    mock_admin "$1" "$2"
  fi
}
# status_of <name> <rid>: the status the client got (0: its connection closed with no answer)
status_of() {
  python3 -c '
import json, sys
print(",".join(str(r["status"]) for r in map(json.loads, open(sys.argv[1])) if r["rid"] == sys.argv[2]) or "none")' "$EVID/$1.jsonl" "$2"
}
# cut_leg <leg> <name> <port> <ep> <rid prefix> <tls 0|1> <status on a new
# connection> <status on one from the pool> [<step fields>]: the backend reads
# a request and closes with no answer. Once on a connection opened for that
# request (after the arm's idle time and 0.3 s every parked one has gone, and
# the receipts must show that it carried no earlier request), once on one that
# answered an earlier client: 8 clients in turn first, so the arm's one relay
# worker holds a parked one. The client is told 502 both times, on every rule;
# the request reaches the backend once and is not sent again.
cut_leg() {
  local t n w o r f k x
  t=$([ "$6" = 1 ] && echo true || echo false)
  x=${9:+, $9}
  sleep "$(python3 -c "print(($IDLE5_MS + 300) / 1000)")"
  mock_ctl "$4" /admin/cut/1
  run "$2-n" "$3" "{\"tls\": $t, \"steps\": [{\"rid\": \"$5n\"$x}]}"
  n=$(status_of "$2-n" "$5n")
  run "$2-w" "$3" "$(steps "$5w" 8 1 "$6")"
  w=$(good "$2-w")
  mock_ctl "$4" /admin/cut/1
  run "$2-o" "$3" "{\"tls\": $t, \"steps\": [{\"rid\": \"$5o\"$x}]}"
  o=$(status_of "$2-o" "$5o")
  mock_ctl "$4" /admin/reset
  read -r r f k <<< "$(python3 -c '
import json, sys
rs = [json.loads(l) for l in open(sys.argv[1])]
warm = {r["conn"] for r in rs if r["rid"].startswith(sys.argv[2] + "w")}
i = next((k for k, r in enumerate(rs) if r["rid"] == sys.argv[2] + "n"), None)
new = i is not None and all(r["conn"] != rs[i]["conn"] for r in rs[:i])
print(1 if any(r["conn"] in warm for r in rs if r["rid"] == sys.argv[2] + "o") else 0, int(new),
      sum(1 for r in rs if r["rid"] == sys.argv[2] + "o" and r.get("event") == "head"))' "$RUN/$4/receipts.jsonl" "$5")"
  verdict "$1" "$([ "$w" = 8/8 ] && [ "$r" = 1 ] && [ "$f" = 1 ] && [ "$n" = "$7" ] && [ "$o" = "$8" ] && [ "$k" = 1 ] && echo 1 || echo 0)" \
    "backend closed with no answer: on a new connection (no earlier request on it: $f) the client got status $n ($7); 8 clients then answered $w; on a connection that had answered one of them (seen: $r) the client got status $o ($8); that request reached the backend $k time(s) (1: not sent again)"
}
# accepts <ep>: the connections that backend accepted from another host (its
# control requests come from 127.0.0.1)
accepts() {
  python3 -c '
import json, sys
print(sum(1 for l in open(sys.argv[1]) if json.loads(l)["peer"] != "127.0.0.1"))' "$RUN/$1/receipts.jsonl.conns"
}
# wait_log <seconds> <fixed string>: 1 when the gateway's log has that line within the time
wait_log() {
  local i
  for i in $(seq 1 "$1"); do gw_log | grep -qF "$2" && { echo 1; return; }; sleep 1; done
  echo 0
}
# ended <ep> <conn> <t0>: ms from <t0> (date +%s.%N) to the end of that backend
# connection as the backend saw it, or "open"
ended() {
  python3 -c '
import json, sys
e = [r["end"] for r in map(json.loads, open(sys.argv[1])) if str(r["conn"]) == sys.argv[2]]
print(int((e[0] - float(sys.argv[3])) * 1000) if e else "open")' "$RUN/$1/receipts.jsonl.ends" "$2" "$3" 2>/dev/null || echo open
}
# soon <ms or open>: 1 when the connection ended within a second after <t0>
soon() { [ "$1" != open ] && [ "$1" -ge 0 ] && [ "$1" -le 1000 ] && echo 1 || echo 0; }
# hoststate <endpoint number> <red|green>: mark that backend down or up through the API
hoststate() {
  docker exec "${P}llb1" curl -s -m 8 -X POST "$API/config/endpointhoststate" -H 'Content-Type: application/json' \
    -d "{\"hostName\": \"31.31.3$1.1\", \"epPort\": 8000, \"epProto\": \"tcp\", \"state\": \"$2\"}"
}
keep_logs() { docker exec "${P}llb1" sh -c "cp /var/log/loxilbdp.log /opt/bepool-out/loxilbdp-$1.log 2>/dev/null; true"; }
start_arm() { # start_arm <arm> <environment> [<extra arguments>]
  say "=== arm $1"
  remove_containers "${P}llb1"   # the gateway container of the arm before, by its recorded id
  start_gw_container || { say "FATAL: gateway container"; exit 2; }
  start_gateway "$@" || exit 2
}

# ------------------------------------------------------------------- arm on
start_arm on "LLB_BACKEND_POOL=1 LLB_PROXY_WORKERS=$WORKERS"
add_rules || say "rules refused: $? (their legs fail below)"
sleep 2
host_check poststart-on
n=$(gw_environ | grep -c '^LLB_BACKEND_POOL=1$')
verdict ENV "$([ "$n" = 1 ] && echo 1 || echo 0)" "LLB_BACKEND_POOL=1 in the gateway process's environment: $n"

# REUSE-B2B: 200 clients, one request each on a connection of its own, each at
# once after the other. A backend connection is parked one event after its
# client's end of stream (in the client's teardown): a client that follows at
# once can come before it, and its worker then opens a second connection. So
# the line carries its count and has no bound but "fewer than requests".
# REUSE-SERIAL, in arm id5 below, is the bounded row. Eight at once: fewer
# than requests.
run reuse-b $PORT_PLAIN "$(steps bepool-rb- 200)"
g=$(good reuse-b); c=$(conns ep1 bepool-rb-)
if [ "$g" = 200/200 ] && [ "$c" -ge 1 ] && [ "$c" -lt 200 ]; then r=INFO; else r=FAIL; fi
leg REUSE-B2B $r "200 one-request clients in turn, each at once after the other: answers with their own id $g, backend connections $c (fewer than 200; no bound per worker)"
run reuse-c $PORT_PLAIN "$(steps bepool-rc- 200 8)"
g=$(good reuse-c); c=$(conns ep1 bepool-rc-)
verdict REUSE-CONC "$([ "$g" = 200/200 ] && [ "$c" -ge 1 ] && [ "$c" -lt 200 ] && echo 1 || echo 0)" \
  "200 one-request clients, 8 at once: answers with their own id $g, backend connections $c (fewer than 200)"

# MODEL: one kept client connection, 40 requests, the model changing at every
# request. Two models, one endpoint each, and a kept connection stays on one
# relay worker: 2 backend connections, one per endpoint, serve all 40.
MP=$(python3 -c '
import json
print(json.dumps({"steps": [{"rid": "bepool-md-%d" % i, "conn": "k1", "model": "bepool-m%d" % (2 - i % 2)} for i in range(1, 41)]}))')
run model $PORT_MODEL "$MP"
g=$(good model); c1=$(conns ep1 bepool-md-); c2=$(conns ep2 bepool-md-)
eps=$(python3 -c '
import json, sys
rs = [json.loads(l) for l in open(sys.argv[1])]
print(sum(1 for i, r in enumerate(rs, 1) if r["ep"] == "ep%d" % (2 - i % 2)))' "$EVID/model.jsonl")
verdict MODEL "$([ "$g" = 40/40 ] && [ "$eps" = 40 ] && [ "$c1" = 1 ] && [ "$c2" = 1 ] && echo 1 || echo 0)" \
  "one kept connection, 40 requests, 39 model changes: answers with their own id $g, from their model's endpoint $eps, backend connections ep1 $c1 ep2 $c2 (bound 1 each: 2 models x 1 endpoint x 1 worker)"


# ABORT: a client that leaves in the middle of a request body, and one that
# leaves after its request and before the answer. The backend connection of
# such a request carries no later request. Mid body is the second request of
# a kept connection, so that a backend connection is there to be parked
# wrongly: the one its first request was answered on. Each guard leg below
# ends with a control: connections are shared on that port in that run.
run abort-b $PORT_PLAIN '{"steps": [{"rid": "bepool-ab-w1", "conn": "k1"}, {"rid": "bepool-ab-b", "conn": "k1", "abort": "body"}, {"rid": "bepool-ab-b2"}]}'
g=$(good abort-b); w=$(conn_of ep1 bepool-ab-w1); a=$(conn_of ep1 bepool-ab-b); b=$(conn_of ep1 bepool-ab-b2)
set -- $(control abort-bc $PORT_PLAIN ep1 bepool-abc-)
verdict ABORT-BODY "$([ "$g" = 2/2 ] && [ "$w" != none ] && [ "$w" != "$b" ] && [ "$a" != "$b" ] && [ "$(shared "$@")" = 1 ] && echo 1 || echo 0)" \
  "client left mid body of its second request: the requests around it answered with their own id $g; backend connection of its first request $w, of the cut one $a, of the next client's $b; control: 4 more clients answered $1 over $2 connections (fewer than 4)"
mock_admin ep1 /admin/delay/600/1
run abort-a $PORT_PLAIN '{"steps": [{"rid": "bepool-ab-a", "abort": "answer"}, {"rid": "bepool-ab-a2", "gap_ms": 100}]}'
g=$(good abort-a); a=$(conn_of ep1 bepool-ab-a); b=$(conn_of ep1 bepool-ab-a2)
mock_admin ep1 /admin/reset
set -- $(control abort-ac $PORT_PLAIN ep1 bepool-aac-)
verdict ABORT-ANSWER "$([ "$g" = 1/1 ] && [ "$a" != none ] && [ "$a" != "$b" ] && [ "$(shared "$@")" = 1 ] && echo 1 || echo 0)" \
  "client left before the answer: the next request answered with its own id $g; its backend connection $a, the next request's $b; control: 4 more clients answered $1 over $2 connections (fewer than 4)"

# CLOSE: an answer with "Connection: close" ends its backend connection
mock_admin ep1 /admin/close/1
run close $PORT_PLAIN '{"steps": [{"rid": "bepool-cl-1"}, {"rid": "bepool-cl-2"}]}'
g=$(good close); a=$(conn_of ep1 bepool-cl-1); b=$(conn_of ep1 bepool-cl-2)
mock_admin ep1 /admin/reset
set -- $(control close-c $PORT_PLAIN ep1 bepool-clc-)
verdict CLOSE "$([ "$g" = 2/2 ] && [ "$a" != "$b" ] && [ "$(shared "$@")" = 1 ] && echo 1 || echo 0)" \
  "answer with Connection: close: answers with their own id $g; its backend connection $a, the next request's $b; control: 4 more clients answered $1 over $2 connections (fewer than 4)"

# STALE: the backend closes a connection that has been idle for 300 ms; a
# request 700 ms later is answered over a new one. The 1.3 s first lets every
# parked connection go, so the first request's connection is opened under
# the backend's idle limit.
sleep 1.3
mock_admin ep1 /admin/idleclose/300
run stale $PORT_PLAIN '{"steps": [{"rid": "bepool-st-1"}, {"rid": "bepool-st-2", "gap_ms": 700}]}'
g=$(good stale); a=$(conn_of ep1 bepool-st-1); b=$(conn_of ep1 bepool-st-2)
mock_admin ep1 /admin/reset
set -- $(control stale-c $PORT_PLAIN ep1 bepool-stc-)
verdict STALE "$([ "$g" = 2/2 ] && [ "$a" != "$b" ] && [ "$(shared "$@")" = 1 ] && echo 1 || echo 0)" \
  "backend closed an idle connection: answers with their own id $g; first connection $a, the request after the close $b; control: 4 more clients answered $1 over $2 connections (fewer than 4)"

# SESSION: on a rule with a session header, the backend connection of the
# request that bound the session carries no later request
SH='"headers": {"x-session-id": "bepool-sess-a"}'
run session $PORT_SESS "{\"steps\": [{\"rid\": \"bepool-se-1\", $SH}, {\"rid\": \"bepool-se-2\", $SH}, {\"rid\": \"bepool-se-3\", $SH}]}"
g=$(good session); a=$(conn_of ep1 bepool-se-1); b=$(conn_of ep1 bepool-se-2); c=$(conn_of ep1 bepool-se-3)
set -- $(control session-c $PORT_SESS ep1 bepool-sec- "$SH")
verdict SESSION "$([ "$g" = 3/3 ] && [ "$a" != "$b" ] && [ "$a" != "$c" ] && [ "$(shared "$@")" = 1 ] && echo 1 || echo 0)" \
  "session-header rule: answers with their own id $g; backend connection of the binding request $a, of the next two $b and $c; control: 4 more clients of that session answered $1 over $2 connections (fewer than 4)"

# LEARN: two rules alike but for their port: a session header (x-session-id),
# ep1 and ep2, sel 0. A request without the header is placed by round robin;
# one whose session id is not bound, by a hash of the id. Eight times on each:
# a request without the header, then, on a connection of its own, a request
# with session id i. On the first rule the first answer names session i
# (X-Session-Id): the second request reaches the backend that named it, 8 of
# 8. On the second rule the answers name none; the same ids in the same order
# give the hash's placement (control: fewer than 8 of 8 on the first
# request's backend).
lplan() { python3 -c '
import json, sys
s = []
for i in range(1, 9):
    a = {"rid": "bepool-%s-%da" % (sys.argv[1], i)}
    if sys.argv[2] == "1":
        a["headers"] = {"x-issue-session": "bepool-lf-%d" % i}
    s += [a, {"rid": "bepool-%s-%db" % (sys.argv[1], i), "headers": {"x-session-id": "bepool-lf-%d" % i}}]
print(json.dumps({"steps": s}))' "$1" "$2"; }
lsame() { python3 -c '
import json, sys
ep = {r["rid"]: r["ep"] for r in map(json.loads, open(sys.argv[1]))}
print(sum(1 for i in range(1, 9) if ep.get("bepool-%s-%da" % (sys.argv[2], i)) is not None
          and ep.get("bepool-%s-%da" % (sys.argv[2], i)) == ep.get("bepool-%s-%db" % (sys.argv[2], i))))' "$EVID/$1.jsonl" "$2"; }
LR=', "session_header_name": "x-session-id"'
if add_rule_eps $PORT_LEARN "$LR" "$HOSTED" 1 2 && add_rule_eps $PORT_LEARN_C "$LR" "$HOSTED" 1 2; then
  run learn $PORT_LEARN "$(lplan lf 1)"
  run learn-c $PORT_LEARN_C "$(lplan lc 0)"
  g=$(good learn); gc=$(good learn-c); f=$(lsame learn lf); c=$(lsame learn-c lc)
  verdict LEARN "$([ "$g" = 16/16 ] && [ "$gc" = 16/16 ] && [ "$f" = 8 ] && [ "$c" -lt 8 ] && echo 1 || echo 0)" \
    "answers with their own id $g and $gc; session named in the answer: second request on the naming backend $f/8; control, none named: $c/8 (fewer than 8)"
else
  verdict LEARN 0 "a session-header rule over ep1 and ep2 was refused"
fi

# PPV2: a backend connection that opened with a PROXY protocol header belongs
# to one client: one connection per request, each with its header
run ppv2 $PORT_PPV2 "$(steps bepool-pp- 20)"
g=$(good ppv2); c=$(conns ep3 bepool-pp-)
pp=$(python3 -c '
import json, sys
print(",".join(sorted({str(r.get("pp2")) for r in map(json.loads, open(sys.argv[1])) if r["rid"].startswith("bepool-pp-")})))' "$RUN/ep3/receipts.jsonl")
verdict PPV2 "$([ "$g" = 20/20 ] && [ "$c" = 20 ] && [ "$pp" = "$CLIENT_IP" ] && echo 1 || echo 0)" \
  "PROXY protocol rule, 20 one-request clients: answers with their own id $g, backend connections $c (20), source addresses in the headers: $pp"

# IDLE: a parked connection is closed after the idle time (1 s by default)
run idle $PORT_PLAIN '{"steps": [{"rid": "bepool-id-1"}, {"rid": "bepool-id-2", "gap_ms": 1500}, {"rid": "bepool-id-3", "gap_ms": 1500}]}'
g=$(good idle); c=$(conns ep1 bepool-id-)
verdict IDLE "$([ "$g" = 3/3 ] && [ "$c" = 3 ] && echo 1 || echo 0)" \
  "3 requests 1.5 s apart: answers with their own id $g, backend connections $c (3)"

log_on=$(gw_log | grep -cF "${POOL_LOG[@]}")
keep_logs on

# ------------------------------------------------------------------ arm id5
# REUSE-SERIAL and TLS: clients in turn, one backend connection. The pool's
# table is per relay worker, and the listener does not alternate the workers:
# which worker gets a client is not these rows' subject, so the arm runs one
# worker (WORKERS-SET shows it) and the rows count exactly. The clients come
# 50 ms apart, because a connection is parked one event after its client's
# end of stream. The idle time is 5 s (IDLE-SET shows it), so that no parked
# connection goes in the middle of a row.
start_arm id5 "LLB_BACKEND_POOL=1 LLB_BACKEND_POOL_IDLE_MS=$IDLE5_MS LLB_PROXY_WORKERS=$ID5_WORKERS"
bad=0
add_rule $PORT_PLAIN 1 || bad=1
add_rule $PORT_TLS 4 ', "security": 2' || bad=1
add_rule $PORT_RPATH 1 '' 0 "$VIP" /a || bad=1
add_rule $PORT_RPATH 2 '' 0 "$VIP" /b || bad=1
add_rule $PORT_RHOST 1 '' 0 $HOST_A || bad=1
add_rule $PORT_RHOST 2 '' 0 $HOST_B || bad=1
[ $bad = 0 ] || say "rules refused (their legs fail below)"
sleep 2
host_check poststart-id5
n=$(gw_log | grep -cF "[BE_POOL] backend connection pool on, idle time $IDLE5_MS ms")
verdict IDLE-SET "$([ "$n" -ge 1 ] && echo 1 || echo 0)" "LLB_BACKEND_POOL_IDLE_MS=$IDLE5_MS: start-up lines that state an idle time of $IDLE5_MS ms: $n"
n=$(gw_log | grep -cF "sockproxy: $ID5_WORKERS relay workers")
verdict WORKERS-SET "$([ "$n" -ge 1 ] && echo 1 || echo 0)" "LLB_PROXY_WORKERS=$ID5_WORKERS: start-up lines that state $ID5_WORKERS relay workers: $n"
sleep $M_WAIT
mr0=$(metric $M_REUSE)
run reuse-s $PORT_PLAIN "$(steps bepool-rs- 200 1 0 $GAP_MS)"
g=$(good reuse-s); c=$(conns ep1 bepool-rs-)
mrc=$c
read -r mr1 mrw <<< "$(metric_wait $M_REUSE "$(plus "$mr0" $((200 - c)))")"
verdict REUSE-SERIAL "$([ "$g" = 200/200 ] && [ "$c" = $ID5_WORKERS ] && echo 1 || echo 0)" \
  "200 one-request clients in turn, $GAP_MS ms apart: answers with their own id $g, backend connections $c (exactly $ID5_WORKERS = the arm's relay workers, one endpoint)"

# TLS: the same as REUSE-SERIAL with TLS on both sides
run tls $PORT_TLS "$(steps bepool-tl- 50 1 1 $GAP_MS)"
g=$(good tls); c=$(conns ep4 bepool-tl-)
verdict TLS "$([ "$g" = 50/50 ] && [ "$c" = $ID5_WORKERS ] && echo 1 || echo 0)" \
  "50 one-request TLS clients in turn, $GAP_MS ms apart, TLS backend: answers with their own id $g, backend connections $c (exactly $ID5_WORKERS)"

# ROUTE-PATH, ROUTE-HOST: one kept client connection, 20 requests, each for
# the other rule of its listener than the one before it (by path, by host).
# The backend connection of the rule left is parked and the rule entered
# takes its own: 2 backend connections, one per rule, serve all 20.
route_leg() { # route_leg <leg> <name> <port> <rid prefix> <step fields of rule 1> <of rule 2> <what>
  local g c1 c2 eps
  run "$2" "$3" "$(python3 -c '
import json, sys
f = [json.loads("{%s}" % a) for a in sys.argv[2:4]]
print(json.dumps({"steps": [dict(f[1 - i % 2], rid="%s%d" % (sys.argv[1], i), conn="k1") for i in range(1, 21)]}))' "$4" "$5" "$6")"
  g=$(good "$2"); c1=$(conns ep1 "$4"); c2=$(conns ep2 "$4")
  eps=$(python3 -c '
import json, sys
rs = [json.loads(l) for l in open(sys.argv[1])]
print(sum(1 for i, r in enumerate(rs, 1) if r["ep"] == "ep%d" % (2 - i % 2)))' "$EVID/$2.jsonl")
  verdict "$1" "$([ "$g" = 20/20 ] && [ "$eps" = 20 ] && [ "$c1" = 1 ] && [ "$c2" = 1 ] && echo 1 || echo 0)" \
    "one kept connection, 20 requests, 19 moves to the other rule ($7): answers with their own id $g, from their rule's endpoint $eps, backend connections ep1 $c1 ep2 $c2 (1 each)"
}
route_leg ROUTE-PATH route-path $PORT_RPATH bepool-rtp- '"path": "/a/r"' '"path": "/b/r"' 'by path'
route_leg ROUTE-HOST route-host $PORT_RHOST bepool-rth- "\"host\": \"$HOST_A\"" "\"host\": \"$HOST_B\"" 'by host'

# ROUTE-NONE: a served request, then one that no rule of the listener takes:
# it is answered 503 and its connection ends. The backend connection of the
# first request is parked: the next client of that rule is served on it.
run route-none $PORT_RPATH '{"steps": [{"rid": "bepool-rtn-1", "conn": "k1", "path": "/a/r"}, {"rid": "bepool-rtn-2", "conn": "k1", "path": "/none"}, {"rid": "bepool-rtn-3", "conn": "k1", "path": "/a/r"}, {"rid": "bepool-rtn-4", "path": "/a/r", "gap_ms": 50}]}'
g=$(status_of route-none bepool-rtn-1),$(status_of route-none bepool-rtn-2),$(status_of route-none bepool-rtn-3),$(status_of route-none bepool-rtn-4)
a=$(conn_of ep1 bepool-rtn-1); b=$(conn_of ep1 bepool-rtn-4); c=$(conn_of ep1 bepool-rtn-3)
verdict ROUTE-NONE "$([ "$g" = 200,503,0,200 ] && [ "$a" != none ] && [ "$a" = "$b" ] && [ "$c" = none ] && echo 1 || echo 0)" \
  "a served request, a request no rule takes, one more on that connection, then a new client: statuses $g (200,503,0,200); backend connection of the first $a, of the new client's $b (the same); the request after the 503 reached a backend on: $c (none)"

# ROUTE-OWED: a request for the other rule sent while the answer to the one
# before it is still owed (the backend holds that answer for 600 ms). It
# waits: the owed answer comes, then its own, from the other rule's backend.
mock_admin ep1 /admin/delay/600/1
run route-owed $PORT_RPATH '{"steps": [{"rid": "bepool-rto-1", "conn": "k1", "path": "/a/r", "then": {"rid": "bepool-rto-2", "path": "/b/r", "after_ms": 150}}]}'
mock_admin ep1 /admin/reset
g=$(good route-owed); b=$(conn_of ep2 bepool-rto-2)
t=$(python3 -c '
import json, sys
print(",".join(str(json.loads(l).get("then", {}).get("status")) for l in open(sys.argv[1])))' "$EVID/route-owed.jsonl")
verdict ROUTE-OWED "$([ "$g" = 1/1 ] && [ "$t" = 200 ] && [ "$b" != none ] && echo 1 || echo 0)" \
  "a request for the other rule sent while an answer is owed: the owed answer with its own id $g; the second request's status $t (200); it reached the other rule's backend on: $b (a connection)"

# CUT: a backend that closes under a request, on a new connection and on one
# from the pool
sleep $M_WAIT
mu0=$(metric $M_UNANS)
cut_leg CUT cut $PORT_PLAIN ep1 bepool-ctp- 0 502 502
read -r mu1 muw1 <<< "$(metric_wait $M_UNANS "$(plus "$mu0" 1)")"
cut_leg CUT-GET cut-get $PORT_PLAIN ep1 bepool-ctg- 0 502 502 '"method": "GET"'
read -r mu2 muw2 <<< "$(metric_wait $M_UNANS "$(plus "$mu0" 2)")"
cut_leg CUT-TLS cut-tls $PORT_TLS ep4 bepool-ctt- 1 502 502
read -r mu3 muw3 <<< "$(metric_wait $M_UNANS "$(plus "$mu0" 3)")"

# IDLE-CUT: a client whose request was served on a connection from the pool
# keeps its own connection and sends nothing; the backend then closes that
# connection (idle for 800 ms). No request is owed, so the client is sent no
# status line: it reads a close or nothing. A request on a new connection is
# served. The first client's connection is opened under the backend's idle
# limit and parked; the second takes it 100 ms later.
sleep "$(python3 -c "print(($IDLE5_MS + 300) / 1000)")"
mock_admin ep1 /admin/idleclose/800
t0=$(date +%s.%N)
run idle-cut $PORT_PLAIN '{"steps": [{"rid": "bepool-ic-1"}, {"rid": "bepool-ic-2", "conn": "k", "gap_ms": 100, "linger_ms": 2500}]}'
mock_admin ep1 /admin/reset
g=$(good idle-cut); a=$(conn_of ep1 bepool-ic-1); b=$(conn_of ep1 bepool-ic-2); e=$(ended ep1 "$b" "$t0")
read -r n c h <<< "$(python3 -c '
import json, sys
r = [x for x in map(json.loads, open(sys.argv[1])) if x["rid"] == sys.argv[2]][0]
print(r.get("after_bytes", "none"), int(bool(r.get("after_closed"))), json.dumps(r.get("after_head", "")))' "$EVID/idle-cut.jsonl" bepool-ic-2)"
run idle-cut-n $PORT_PLAIN '{"steps": [{"rid": "bepool-ic-3"}]}'
g2=$(good idle-cut-n)
sleep $M_WAIT
mu4=$(metric $M_UNANS)
verdict IDLE-CUT "$([ "$g" = 2/2 ] && [ "$a" != none ] && [ "$a" = "$b" ] && [ "$e" != open ] && [ "$n" = 0 ] && [ "$g2" = 1/1 ] && echo 1 || echo 0)" \
  "two clients answered $g on backend connection $a and $b (the same: taken from the pool); the second kept its connection and sent nothing; the backend closed that connection $e ms after the leg began (not open); the client then read $n bytes (0: no status line; first bytes $h; its connection closed: $c); a request on a new connection answered $g2"

# CUT-RST: a backend that resets a new connection after it read the request
# (it was stopped or crashed): the client is told 502, as for a close.
sleep "$(python3 -c "print(($IDLE5_MS + 300) / 1000)")"
a0=$(accepts ep1)
mock_admin ep1 /admin/rst/1
run cut-rst $PORT_PLAIN '{"steps": [{"rid": "bepool-cr-1"}]}'
mock_admin ep1 /admin/reset
a1=$(accepts ep1); n=$(status_of cut-rst bepool-cr-1)
read -r k r <<< "$(python3 -c '
import json, sys
e = [r.get("event") for r in map(json.loads, open(sys.argv[1])) if r["rid"] == sys.argv[2]]
print(e.count("head"), e.count("rst"))' "$RUN/ep1/receipts.jsonl" bepool-cr-1)"
verdict CUT-RST "$([ "$n" = 502 ] && [ $((a1 - a0)) = 1 ] && [ "$k" = 1 ] && [ "$r" = 1 ] && echo 1 || echo 0)" \
  "backend reset a new connection (accepted for it: $((a1 - a0))) after it read the request: the client got status $n (502); the request reached the backend $k time(s) and was reset $r time(s) (1 and 1: not sent again)"

# NOT-HTTP-CUT: a client whose first bytes are no HTTP request, and a backend
# that closes with nothing written: the client is sent no HTTP answer.
a0=$(accepts ep1)
mock_admin ep1 /admin/cut/1
run nothttp-cut $PORT_PLAIN '{"steps": [{"rid": "bepool-nc-r", "raw": true}]}'
sleep 0.5
mock_admin ep1 /admin/reset
a1=$(accepts ep1); n=$(status_of nothttp-cut bepool-nc-r); c=$(conn_of ep1 -cut)
verdict NOT-HTTP-CUT "$([ "$n" = 0 ] && [ $((a1 - a0)) = 1 ] && [ "$c" != none ] && echo 1 || echo 0)" \
  "a client whose first bytes are no HTTP request: backend connections accepted for it $((a1 - a0)) (1), its bytes came in on connection $c, which the backend closed with nothing written; the client got status $n (0: no HTTP answer in its stream)"

log_id5=$(gw_log | grep -cF "${POOL_LOG[@]}")
keep_logs id5

# ------------------------------------------------------------------- arm cb
start_arm cb "LLB_BACKEND_POOL=1 LLB_BACKEND_POOL_IDLE_MS=$IDLECB_MS LLB_PROXY_WORKERS=$ID5_WORKERS"
bad=0
add_rule $PORT_PLAIN 1 || bad=1
add_rule $PORT_CB 2 ', "cb_enable": true' || bad=1
add_rule $PORT_REPL 1 '' 8 || bad=1
[ $bad = 0 ] || say "rules refused (their legs fail below)"
sleep 2
host_check poststart-cb

# The gauge of parked connections, for METRIC-IDLE: 0 in a gateway that has
# served nothing; two clients in turn leave one connection parked (the arm's
# idle time is 60 s, so it stays): 1; the backend closes it after 25 s idle
# and the worker takes it out of the pool: 0.
read -r mi0 miw0 <<< "$(metric_wait $M_IDLE 0)"
mock_admin ep1 /admin/idleclose/25000
t0=$(date +%s.%N)
run metric-idle $PORT_PLAIN "$(steps bepool-mi- 2 1 0 $GAP_MS)"
mig=$(good metric-idle); mia=$(conn_of ep1 bepool-mi-1); mib=$(conn_of ep1 bepool-mi-2)
read -r mi1 miw1 <<< "$(metric_wait $M_IDLE 1)"
for i in $(seq 1 40); do mie=$(ended ep1 "$mib" "$t0"); [ "$mie" != open ] && break; sleep 1; done
read -r mi2 miw2 <<< "$(metric_wait $M_IDLE 0)"
mock_admin ep1 /admin/reset

# NOT-HTTP: a client whose first bytes are no HTTP request is relayed as a
# byte stream, on a backend connection of its own. Two clients in turn first:
# the second is answered on the first one's connection, so one is parked when
# the stream comes.
run nothttp-w $PORT_PLAIN "$(steps bepool-nh-w 2 1 0 $GAP_MS)"
g=$(good nothttp-w); a=$(conn_of ep1 bepool-nh-w1); b=$(conn_of ep1 bepool-nh-w2)
a0=$(accepts ep1)
run nothttp $PORT_PLAIN '{"steps": [{"rid": "bepool-nh-r", "raw": true, "gap_ms": 50}]}'
sleep 0.5
a1=$(accepts ep1); c=$(conn_of ep1 -)
verdict NOT-HTTP "$([ "$g" = 2/2 ] && [ "$a" != none ] && [ "$a" = "$b" ] && [ $((a1 - a0)) = 1 ] && [ "$c" != none ] && [ "$c" != "$a" ] && echo 1 || echo 0)" \
  "two clients in turn answered $g on backend connection $a and $b (the same: parked, then taken); then a client whose first bytes are no HTTP request: backend connections accepted for it $((a1 - a0)) (1), its bytes came in on connection $c (not $a)"

# REPLACE: the rule's one endpoint is replaced 41 times, ep2 and ep1 in turn,
# while 400 clients come one after the other; then 20 more. The rule starts on
# ep1 and ends on ep2, so a run in which no replace took effect fails: both
# endpoints must have answered during the replaces, and the last 20 must be
# answered by ep2. Every request is answered once, with its own id. The arm's
# idle time is 60 s, so a connection to ep1 is still parked when the last 20
# come: they must not be sent on it. The rule selects by consistent hash: the
# gateway refreshes such a rule's endpoints in place, where a rule of another
# selector is removed and created again (the log shows which).
k0=$(gw_log | grep -F ":$PORT_REPL rule" | grep -cF 'takes over the kept listener')
: > "$EVID/replace-refused.txt"
( for i in $(seq 1 41); do add_rule $PORT_REPL $((1 + i % 2)) '' 8 > /dev/null || echo "$i" >> "$EVID/replace-refused.txt"; sleep 0.25; done ) &
rp=$!
run replace $PORT_REPL "$(steps bepool-rp- 400 1 0 30)"
wait $rp
sleep 1
run replace-l $PORT_REPL "$(steps bepool-rl- 20 1 0 $GAP_MS)"
g=$(good replace); l=$(good replace-l); n=$(wc -l < "$EVID/replace-refused.txt")
k=$(($(gw_log | grep -F ":$PORT_REPL rule" | grep -cF 'takes over the kept listener') - k0))
c=$(($(conns ep1 bepool-rp-) + $(conns ep2 bepool-rp-)))
read -r miss twice last by1 by2 <<< "$(python3 -c '
import json, sys
seen = {}
by = []
for f in sys.argv[1:3]:
    by.append(0)
    for r in map(json.loads, open(f)):
        if r.get("status") == 200 and r["rid"].startswith(("bepool-rp-", "bepool-rl-")):
            seen[r["rid"]] = seen.get(r["rid"], 0) + 1
            by[-1] += r["rid"].startswith("bepool-rp-")
want = ["bepool-rp-%d" % i for i in range(1, 401)] + ["bepool-rl-%d" % i for i in range(1, 21)]
print(sum(1 for w in want if w not in seen), sum(1 for v in seen.values() if v > 1),
      sum(1 for r in map(json.loads, open(sys.argv[3])) if r["ep"] == "ep2"), by[0], by[1])' "$RUN/ep1/receipts.jsonl" "$RUN/ep2/receipts.jsonl" "$EVID/replace-l.jsonl")"
verdict REPLACE "$([ "$n" = 0 ] && [ "$k" = 0 ] && [ "$g" = 400/400 ] && [ "$l" = 20/20 ] && [ "$miss" = 0 ] && [ "$twice" = 0 ] && [ "$by1" -ge 1 ] && [ "$by2" -ge 1 ] && [ "$last" = 20 ] && echo 1 || echo 0)" \
  "endpoint replaced 41 times, ending on ep2 (refused: $n; log lines of the rule created again: $k) under 400 one-request clients, then 20 more: answers with their own id $g and $l over $c backend connections; of the 400, answered by ep1 $by1 and by ep2 $by2 (each 1 or more); of the 420 ids the backends answered, missing $miss, answered twice $twice; the last 20 answered by ep2: $last (20)"

# HALF-OPEN: a rule with the circuit breaker on and a parked connection to
# its endpoint. The backend stops listening for 8 s; eight clients at once:
# one is answered on the parked connection, the connects of the others are
# refused and the breaker opens. When it lets requests through again, the
# first is a probe on a new connection, whose success closes the breaker:
# six clients in turn are all answered. The connection that was parked is
# ended by the sweep while the breaker is not closed (EMPTY-OPEN below), so
# this row does not show that a probe takes no parked connection: the unit
# row of the take holds that.
run halfopen-w $PORT_CB "$(steps bepool-ho-w 2 1 0 $GAP_MS)"
g=$(good halfopen-w); a=$(conn_of ep2 bepool-ho-w1); b=$(conn_of ep2 bepool-ho-w2)
mock_admin ep2 /admin/delay/500/1
mock_admin ep2 /admin/unlisten/8000
sleep 0.3
t0=$(date +%s.%N)
run halfopen-t $PORT_CB "$(steps bepool-ho-t 8 8)"
t=$(good halfopen-t)
op=$(wait_log 10 'Circuit breaker CLOSED → OPEN')
sleep 1.5
e=$(ended ep2 "$a" "$t0")
ho=$(wait_log 35 '[CB heal] ep[0] OPEN->HALF_OPEN')
run halfopen-p $PORT_CB "$(steps bepool-ho-p 6 1 0 $GAP_MS)"
p=$(good halfopen-p); n=$(conn_of ep2 bepool-ho-p1)
cl=$(gw_log | grep -cF '[CB heal] ep[0] HALF_OPEN->CLOSED')
mock_admin ep2 /admin/reset
verdict HALF-OPEN "$([ "$g" = 2/2 ] && [ "$a" != none ] && [ "$a" = "$b" ] && [ "$op" = 1 ] && [ "$p" = 6/6 ] && [ "$n" != none ] && [ "$n" != "$a" ] && [ "$cl" -ge 1 ] && echo 1 || echo 0)" \
  "breaker rule: a connection parked (two clients answered $g on backend connection $a and $b); backend not listening, 8 clients at once answered $t, log line of the breaker opening seen: $op; log line of the health pass letting requests through seen: $ho; then 6 clients in turn answered $p, the first on backend connection $n (not $a, which was ended while the breaker was not closed); log lines of the breaker closing: $cl (1 or more)"

# EMPTY-OPEN: the connection that was parked when the breaker opened (above)
# is not kept for its idle time: no request may take it while the breaker is
# not closed. The backend saw it end before the breaker let a request through.
verdict EMPTY-OPEN "$([ "$a" != none ] && [ "$a" = "$b" ] && [ "$op" = 1 ] && [ "$e" != open ] && echo 1 || echo 0)" \
  "breaker rule, backend connection $a parked, the breaker opened (log line seen: $op): the backend saw that connection end $e ms after the eight clients started (not open: the arm's idle time is $IDLECB_MS ms)"

# EMPTY-DOWN: a parked connection to an endpoint that is then marked down
# through the API. The backend sees it end within a second. A request while
# the endpoint is down reaches no backend; after it is marked up again a
# request is answered on a new connection.
run empty-dn-w $PORT_PLAIN "$(steps bepool-ed-w 2 1 0 $GAP_MS)"
g=$(good empty-dn-w); a=$(conn_of ep1 bepool-ed-w1); b=$(conn_of ep1 bepool-ed-w2)
t0=$(date +%s.%N)
r1=$(hoststate 1 red | grep -c Success)
sleep 1.5
e=$(ended ep1 "$a" "$t0")
run empty-dn-d $PORT_PLAIN '{"steps": [{"rid": "bepool-ed-d"}]}'
d=$(status_of empty-dn-d bepool-ed-d); dc=$(conn_of ep1 bepool-ed-d)
r2=$(hoststate 1 green | grep -c Success)
sleep 1
run empty-dn-u $PORT_PLAIN '{"steps": [{"rid": "bepool-ed-u"}]}'
u=$(good empty-dn-u); n=$(conn_of ep1 bepool-ed-u)
verdict EMPTY-DOWN "$([ "$g" = 2/2 ] && [ "$a" != none ] && [ "$a" = "$b" ] && [ "$r1" = 1 ] && [ "$(soon "$e")" = 1 ] && [ "$dc" = none ] && [ "$r2" = 1 ] && [ "$u" = 1/1 ] && [ "$n" != none ] && [ "$n" != "$a" ] && echo 1 || echo 0)" \
  "two clients answered $g on backend connection $a and $b (the same: parked); endpoint marked down (accepted: $r1): the backend saw that connection end after $e ms (within 1000; the arm's idle time is $IDLECB_MS ms); a request while it is down got status $d and reached the backend on: $dc (none); marked up (accepted: $r2): a request answered $u on backend connection $n (not $a)"

# EMPTY-REMOVE: a parked connection to the one endpoint of the consistent-hash
# rule, which is then replaced in place by the other endpoint. The backend
# sees the connection end within a second.
run empty-rm-w $PORT_REPL "$(steps bepool-er-w 2 1 0 $GAP_MS)"
g=$(good empty-rm-w); a=$(conn_of ep2 bepool-er-w1); b=$(conn_of ep2 bepool-er-w2)
k0=$(gw_log | grep -F ":$PORT_REPL rule" | grep -cF 'takes over the kept listener')
t0=$(date +%s.%N)
add_rule $PORT_REPL 1 '' 8 > /dev/null; r1=$?
sleep 1.5
e=$(ended ep2 "$a" "$t0")
k=$(($(gw_log | grep -F ":$PORT_REPL rule" | grep -cF 'takes over the kept listener') - k0))
run empty-rm-n $PORT_REPL '{"steps": [{"rid": "bepool-er-n"}]}'
u=$(good empty-rm-n); n=$(conn_of ep1 bepool-er-n)
verdict EMPTY-REMOVE "$([ "$g" = 2/2 ] && [ "$a" != none ] && [ "$a" = "$b" ] && [ "$r1" = 0 ] && [ "$k" = 0 ] && [ "$(soon "$e")" = 1 ] && [ "$u" = 1/1 ] && [ "$n" != none ] && echo 1 || echo 0)" \
  "two clients answered $g by ep2 on backend connection $a and $b (the same: parked); the rule's endpoint replaced by ep1 (refused: $r1; log lines of the rule created again: $k): ep2 saw that connection end after $e ms (within 1000; the arm's idle time is $IDLECB_MS ms); a request then answered $u by ep1 on its connection $n"

# LOG: the three arms that park and take, one sum, judged after the last of them
n=$((log_on + log_id5 + $(gw_log | grep -cF "${POOL_LOG[@]}")))
verdict LOG "$([ "$n" = 0 ] && echo 1 || echo 0)" "parked connections freed by a thread that is not their worker, and stale entries dropped at take or at the sweep, arms on, id5 and cb: $n"

# RADIX-POOL: an AI-gateway rule with radix prefix routing over ep1 and ep2,
# round robin, in this arm (one relay worker, idle time 60 s). Turn 1 of a
# conversation is answered by one of them, X. Ten clients in turn then send
# turn 2: the prefix names X, so all ten are answered by X (round robin alone
# would alternate), and all eleven requests ride one backend connection. Then
# the rule's endpoints become the other one, Y, alone, while that connection
# to X is parked: ten clients send turn 3, all are answered by Y and none of
# them reaches X. Judged after LOG, so that what the pool logs for this rule's
# change is not in that leg's count.
RX_RULE="$AI\"bepool-rx\", \"prefix_affinity_mode\": \"radix\""
rx_plan() { # rx_plan <rid prefix> <n> <turns>: n one-request clients in turn, one conversation
  python3 -c '
import json, sys
p, n, t = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
print(json.dumps({"steps": [{"rid": "%s%d" % (p, i), "model": "bepool-rx", "conv": [77, t], "gap_ms": 50} for i in range(1, n + 1)]}))' "$@"
}
rx_by() { # rx_by <name> <ep>: answers with status 200 that <ep> gave
  python3 -c '
import json, sys
print(sum(1 for r in map(json.loads, open(sys.argv[1])) if r["status"] == 200 and r["ep"] == sys.argv[2]))' "$EVID/$1.jsonl" "$2"
}
if add_rule_eps $PORT_RADIX "$RX_RULE" "$HOSTED" 1 2; then
  sleep 2
  run radix-1 $PORT_RADIX "$(rx_plan bepool-rx-a 1 1)"
  case "$(rx_by radix-1 ep1)$(rx_by radix-1 ep2)" in 10) x=1; y=2 ;; 01) x=2; y=1 ;; *) x=0; y=0 ;; esac
  if [ $x != 0 ]; then
    run radix-h $PORT_RADIX "$(rx_plan bepool-rx-h 10 2)"
    g=$(good radix-h); hx=$(rx_by radix-h ep$x); c=$(conns ep$x bepool-rx-)
    add_rule_eps $PORT_RADIX "$RX_RULE" "$HOSTED" $y > /dev/null; r1=$?
    sleep 1.5
    run radix-n $PORT_RADIX "$(rx_plan bepool-rx-n 10 3)"
    u=$(good radix-n); ny=$(rx_by radix-n ep$y); ox=$(conns ep$x bepool-rx-n)
    verdict RADIX-POOL "$([ "$g" = 10/10 ] && [ "$hx" = 10 ] && [ "$c" = 1 ] && [ "$r1" = 0 ] && [ "$u" = 10/10 ] && [ "$ny" = 10 ] && [ "$ox" = 0 ] && echo 1 || echo 0)" \
      "radix rule over ep1 and ep2: turn 1 of a conversation answered by ep$x; ten clients in turn with turn 2 answered $g, by ep$x $hx (10: the endpoint the prefix names); backend connections of the eleven at ep$x: $c (exactly 1); the rule's endpoints then ep$y alone (refused: $r1): ten clients with turn 3 answered $u, by ep$y $ny (10); connections at ep$x that carried one of them: $ox (0)"
  else
    leg RADIX-POOL FAIL "turn 1 of the conversation was not answered by ep1 or ep2"
  fi
else
  leg RADIX-POOL FAIL "the rule with radix prefix routing was refused"
fi
keep_logs cb

# ------------------------------------------------------------------- arm sm
start_arm sm "LLB_BACKEND_POOL=1 LLB_PROXY_WORKERS=$WORKERS" --sockmapsupport
# response: the rule has a host and a path, so the gateway routes each request
# and refuses the request direction (both, request). A leg paired in either
# direction is never pooled.
if add_rule $PORT_SOCKMAP 1 ', "sockMapMode": "response"'; then
  sleep 2
  host_check poststart-sm
  run sockmap $PORT_SOCKMAP "$(steps bepool-sm- 20)"
  g=$(good sockmap); c=$(conns ep1 bepool-sm-)
  verdict SOCKMAP "$([ "$g" = 20/20 ] && [ "$c" = 20 ] && echo 1 || echo 0)" \
    "sockmap rule, 20 one-request clients: answers with their own id $g, backend connections $c (20)"
else
  leg SOCKMAP FAIL "the sockmap rule was refused"
fi
# SOCKMAP-REQ: a rule with no host, which the gateway accelerates in the
# request direction. Its backend connection is paired with its client's and is
# never pooled: one backend connection a client.
if add_rule_eps $PORT_SMREQ ', "sockMapMode": "request"' '' 1; then
  sleep 2
  run sockmap-rq $PORT_SMREQ "$(steps bepool-sq- 20)"
  g=$(good sockmap-rq); c=$(conns ep1 bepool-sq-)
  verdict SOCKMAP-REQ "$([ "$g" = 20/20 ] && [ "$c" = 20 ] && echo 1 || echo 0)" \
    "rule with no host and request-direction sockmap, 20 one-request clients: answers with their own id $g, backend connections $c (20: one a client)"
else
  leg SOCKMAP-REQ FAIL "the rule with request-direction sockmap was refused"
fi
keep_logs sm

# ------------------------------------------------------------------ arm def
# DEFAULT: no LLB_BACKEND_POOL in the gateway's environment. The start-up line
# says the pool is on, and 50 clients in turn, 50 ms apart, ride at most 3
# backend connections (one relay worker, the default idle time of 1 s). With
# the pool off they would open 50. The bound is not 1: a backend connection is
# parked only when the gateway has read its client's close, and a close read
# after the next client's request makes that request open one more, with the
# pool working. That was seen once in about 5,000 such closes and was not
# reproduced with a packet capture; its cause is not shown.
start_arm def "LLB_PROXY_WORKERS=$ID5_WORKERS"
add_rule $PORT_PLAIN 1 || say "rule refused (its leg fails below)"
sleep 2
host_check poststart-def
n=$(gw_environ | grep -c '^LLB_BACKEND_POOL=')
s=$(docker exec "${P}llb1" sh -c 'cat /var/log/loxilbdp.log /opt/bepool-out/loxilb-def.out 2>/dev/null' | grep -cF '[BE_POOL] backend connection pool on, idle time 1000 ms')
run default $PORT_PLAIN "$(steps bepool-df- 50 1 0 $GAP_MS)"
g=$(good default); c=$(conns ep1 bepool-df-)
verdict DEFAULT "$([ "$n" = 0 ] && [ "$s" -ge 1 ] && [ "$g" = 50/50 ] && [ "$c" -ge 1 ] && [ "$c" -le 3 ] && echo 1 || echo 0)" \
  "switch not set (LLB_BACKEND_POOL in the environment: $n): start-up lines that say the pool is on with an idle time of 1000 ms: $s; 50 one-request clients in turn, 50 ms apart: answers with their own id $g, backend connections $c (1 to 3)"
keep_logs def

# ------------------------------------------------------------------ arm off
start_arm off "LLB_BACKEND_POOL=0 LLB_PROXY_WORKERS=$WORKERS"
add_rule $PORT_PLAIN 1 || say "rule refused (its leg fails below)"
sleep 2
host_check poststart-off
n=$(gw_environ | grep -c '^LLB_BACKEND_POOL=0$')
run off $PORT_PLAIN "$(steps bepool-of- 50)"
g=$(good off); c=$(conns ep1 bepool-of-)
verdict OFF "$([ "$n" = 1 ] && [ "$g" = 50/50 ] && [ "$c" = 50 ] && echo 1 || echo 0)" \
  "switch off (LLB_BACKEND_POOL=0 in the gateway process's environment: $n), 50 one-request clients: answers with their own id $g, backend connections $c (50)"
# The three families with the switch off, 30 s after the arm's last request,
# and the METRIC legs' verdicts.
sleep $M_WAIT
mor=$(metric $M_REUSE); moi=$(metric $M_IDLE); mou=$(metric $M_UNANS); moa=$(metric loxilb_proxy_active_connections)
verdict METRIC-REUSE "$([ "$mr0" != absent ] && [ "$mrc" = $ID5_WORKERS ] && [ "$mr1" = "$(plus "$mr0" $((200 - mrc)))" ] && [ "$mor" = 0 ] && echo 1 || echo 0)" \
  "$M_REUSE: $mr0 before REUSE-SERIAL and $mr1 after it, read after $mrw s (exactly $((200 - mrc)) more: 200 requests on $mrc backend connection(s), each of the others on one taken from the pool); with the switch off: $mor (0; loxilb_proxy_active_connections in that read: $moa)"
verdict METRIC-IDLE "$([ "$mi0" = 0 ] && [ "$mig" = 2/2 ] && [ "$mia" != none ] && [ "$mia" = "$mib" ] && [ "$mi1" = 1 ] && [ "$mie" != open ] && [ "$mi2" = 0 ] && [ "$moi" = 0 ] && echo 1 || echo 0)" \
  "$M_IDLE: $mi0 in a gateway that has served nothing (0); two clients in turn answered $mig on backend connection $mia and $mib (the same: one parked, idle time $IDLECB_MS ms): $mi1 after $miw1 s (exactly 1); the backend closed that connection $mie ms after the clients began (not open): $mi2 after $miw2 s more (exactly 0); with the switch off: $moi (0)"
verdict METRIC-UNANSWERED "$([ "$mu0" != absent ] && [ "$mu1" = "$(plus "$mu0" 1)" ] && [ "$mu2" = "$(plus "$mu0" 2)" ] && [ "$mu3" = "$(plus "$mu0" 3)" ] && [ "$mu4" = "$mu3" ] && [ "$mou" = 0 ] && echo 1 || echo 0)" \
  "$M_UNANS: $mu0 before CUT; $mu1 after CUT ($muw1 s), $mu2 after CUT-GET ($muw2 s), $mu3 after CUT-TLS ($muw3 s): exactly 1 more each, CUT-TLS too, whose client was answered 502 twice, once on a connection that was not taken from the pool; $mu4 30 s after IDLE-CUT (exactly 0 more: no request was owed); with the switch off: $mou (0)"
keep_logs off

# -------------------------------------------------------------- arm refused
# A request the gateway refuses, and the bytes the client sends after it, must
# not reach a backend. Each leg: 200 clients; a served request, the request to
# be refused, then further bytes 0 or 0.2 ms later. The backends of these
# rules keep every byte they receive (stream_mock.py, port 8002) and the leg
# reads those streams: the served request of every client is in one, the
# refused request's bytes and the bytes after it are in none. A leg in which
# no client read the refusal first fails: it met nothing. One relay worker,
# so the refusal and the next read are handled in turn by one thread.
RB_PORT=4131
start_arm refused "LLB_PROXY_WORKERS=1"
for e in ep1 ep4; do
  t=""; [ $e = ep4 ] && t="--tls /tmp/crt.pem /tmp/key.pem"
  docker exec -d "$P$e" python3 /opt/bepool/stream_mock.py $e 8002 /opt/out/refused.jsonl $t
done
rb_rule() { # rb_rule <port> <ep> <fields after the timeout>
  local resp
  resp=$(docker exec "${P}llb1" curl -s -m 10 -X POST "$API/config/loadbalancer" -H 'Content-Type: application/json' -d "{
      \"serviceArguments\": {\"externalIP\": \"$VIP\", \"port\": $1, \"protocol\": \"tcp\", \"sel\": 0, \"mode\": 4,
        \"inactiveTimeOut\": 60$3},
      \"endpoints\": [{\"endpointIP\": \"31.31.3$2.1\", \"targetPort\": 8002, \"weight\": 1}]}")
  say "rule :$1 -> ep$2:8002 -> $(printf '%s' "$resp" | cut -c1-100)"
}
RB_PATH=", \"host\": \"$VIP\", \"path_prefix\": \"/a\", \"path_match_mode\": \"prefix\""
rb_rule $RB_PORT 1 "$RB_PATH"
rb_rule $((RB_PORT + 1)) 4 "$RB_PATH, \"security\": 2"
rb_rule $((RB_PORT + 2)) 1 "$HOSTED$AI\"bepool-m1\""
rb_rule $((RB_PORT + 3)) 1 ', "forwarded_for": true'
sleep 2
host_check poststart-refused
rb_leg() { # rb_leg <leg> <port> <arm> <what is refused>
  docker exec "${P}h1" python3 /opt/bepool/refused_bytes.py drive "$VIP" "$2" "$3" 200 > "$EVID/refused-$3.jsonl" 2> "$EVID/refused-$3.err"
  sleep 1
  local out rc
  out=$(python3 "$SCN_DIR/refused_bytes.py" verdict "$RUN" "$3" "$EVID/refused-$3.jsonl" 2>&1); rc=$?
  verdict "$1" "$([ $rc = 0 ] && echo 1 || echo 0)" "$4: $out"
}
rb_leg REFUSED-NOROUTE  $RB_PORT          noroute-k  "a request no rule takes (503), after a served one on the connection"
rb_leg REFUSED-TLS      $((RB_PORT + 1))  tls-k      "the same on a TLS listener"
rb_leg REFUSED-MODEL    $((RB_PORT + 2))  model-k    "a request for a model no rule names (503)"
rb_leg REFUSED-UNFRAMED $RB_PORT          unframed-k "a request with Content-Length and chunked (400)"
rb_leg REFUSED-MULTI    $RB_PORT          multi-k    "two requests in one write on a routed listener: no refusal"
rb_leg REFUSED-FWD-PARSE $((RB_PORT + 3)) ffparse-f  "bytes that are no HTTP on a rule that writes X-Forwarded-* (400)"
rb_leg REFUSED-FWD-HEADS $((RB_PORT + 3)) ffheads-f  "65 request heads in one read on such a rule (closed)"
keep_logs refused

# ---------------------------------------------------------------- arm gates
source "$SCN_DIR/gates.sh"

# ----------------------------------------------------------------- arm hold
source "$SCN_DIR/gates_hold.sh"

say "legs: $(grep -c ' PASS ' "$LEGS") PASS, $(grep -c ' FAIL ' "$LEGS") FAIL, $(grep -c ' INFO ' "$LEGS") INFO"
# A failed leg fails the run (CI); the legs file keeps every result.
! grep -q ' FAIL ' "$LEGS"
