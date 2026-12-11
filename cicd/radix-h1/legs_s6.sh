#!/bin/bash
# legs_s6.sh - legs of a rule's prefix affinity declared through the rule API,
# shared by radix-h1 and radix-h2 (sourced by validation.sh after its helpers:
# leg, client, plan, bgreq, results, jget, snap, mock_admin, gw_log).
#
#   ITEMA-*   a rule that runs without sse_mode gets sse_mode, a declared
#             fc_mode and radix by replace (one request, or sse_mode first
#             and radix in a second); a learned prefix then gives a hit.
#             On a CHWBL pool and a round-robin pool. A replace that adds
#             sse_mode re-creates a CHWBL pool (Recreate class, #620); a
#             replace that changes only the radix fields is applied in place.
#   XITION-*  off -> radix, threshold, balance, radix -> off, each applied by
#             a replace while an SSE answer is held open; the held answer
#             completes and the new value is in force for the next request.
#             On a round-robin and a CHWBL pool.
#             While the rule is off, later turns of the conversation learned
#             before are placed by the rule's own selection and nothing is
#             learned (XITION-<kind>-off-route).
#   E13       a radix rule emptied answers the no-endpoint status; refilled,
#             nothing learned before routes a request.
#   D1-SSE    a CHWBL rule without sse_mode, an SSE answer held open, then a
#             replace that adds sse_mode (the pool is re-created): what the
#             held stream's client sees, and the next request (INFO).
#   TOGGLE-rr radix on and off by 10 replaces while 4 clients send requests;
#             every request answered 200, the gateway process kept, the
#             transitions logged in order, no sanitizer report.
# Every leg declares radix through the API; the counters are read per pool.

RADIX_ON=', "prefix_affinity_mode": "radix"'
AIGW=', "sse_mode": true, "fc_mode": "observe"'
EPS3='[{"endpointIP":"31.31.31.1","targetPort":8000,"weight":1},{"endpointIP":"31.31.32.1","targetPort":8000,"weight":1},{"endpointIP":"31.31.33.1","targetPort":8000,"weight":1}]'

# api <method> <path> [json]: prints the HTTP status; the body is kept in the
# gateway container at /tmp/api.body (api_body prints it).
api() {
  if [ $# -ge 3 ]; then
    printf '%s' "$3" | docker exec -i "${P}llb1" curl -s -m 10 -o /tmp/api.body -w '%{http_code}' \
      -X "$1" "$API$2" -H 'Content-Type: application/json' --data-binary @-
  else
    docker exec "${P}llb1" curl -s -m 10 -o /tmp/api.body -w '%{http_code}' -X "$1" "$API$2"
  fi
}
api_body() { docker exec "${P}llb1" cat /tmp/api.body 2>/dev/null; }

# api_ok <what> <want> <got>: a helper's own call answered as it must, or a
# leg named API-<what> fails (the scenario then fails), with the answer.
api_ok() {
  [ "$3" = "$2" ] && return 0
  leg "API-$1" FAIL "answered $3, want $2: $(api_body | tr '\n' ' ' | cut -c1-200)"
  return 1
}

# rule_json <port> <sel> [<fragment>] [<endpoints-json>]: a fullproxy rule on
# the VIP, host and a prefix path; RJ_MODE (default 4), RJ_MODEL (default the
# scenario's model; empty: none) and RJ_PATH (default "/") change the base.
# The data plane names the rule's pool by host|path|model (pkey).
rule_json() {
  local port=$1 sel=$2 frag=${3:-} eps=${4:-$EPS3} model=${RJ_MODEL-$MODEL} m=""
  [ -n "$model" ] && m=", \"model_name\": \"$model\""
  printf '{"serviceArguments":{"externalIP":"%s","port":%s,"protocol":"tcp","sel":%s,"mode":%s,"host":"%s","path_prefix":"%s","path_match_mode":"prefix","inactiveTimeOut":60%s%s},"endpoints":%s}' \
    "$VIP" "$port" "$sel" "${RJ_MODE:-4}" "$VIP" "${RJ_PATH:-/}" "$m" "$frag" "$eps"
}
pkey() { local model=${RJ_MODEL-$MODEL}; printf "'%s|%s%s'" "$VIP" "${RJ_PATH:-/}" "${model:+|$model}"; }
rule_post() { api POST /config/loadbalancer "$(rule_json "$@")"; }   # create or replace: prints the status
# rule_get <port>: the rule's read-back; 404 is an answer (no rule: a leg
# that expects one sees it in the body), anything else fails a leg.
rule_get() {
  local c; c=$(api GET "/config/loadbalancer/externalipaddress/$VIP/port/$1/protocol/tcp")
  [ "$c" = 404 ] || api_ok "GET-:$1" 200 "$c"; api_body
}
# gnorm: a GET or snapshot entry with run-dependent values removed (health
# and counters), keys sorted
gnorm() {
  python3 -c '
import json, re, sys
d = json.load(sys.stdin)
def clean(v):
    if isinstance(v, dict):
        return {k: clean(x) for k, x in sorted(v.items())
                if not re.search(r"(?i)state|since|lasterror|counter|stats|inactive_?(count|since)|fc_effective|epoch|inflight|queued", k)}
    if isinstance(v, list):
        return [clean(x) for x in v]
    return v
print(json.dumps(clean(d), sort_keys=True))' 2>/dev/null || echo '{"unparsed":true}'
}
# rule_del <port>: deletes the rule rule_json made (host, path, match mode and
# model are its key); anything but 200 fails a leg.
rule_del() {
  local model=${RJ_MODEL-$MODEL} q c
  q="?path_prefix=$(printf '%s' "${RJ_PATH:-/}" | sed 's#/#%2F#g')&path_match_mode=prefix${model:+&model_name=$model}"
  c=$(api DELETE "/config/loadbalancer/hosturl/$VIP/externalipaddress/$VIP/port/$1/protocol/tcp$q")
  api_ok "DELETE-:$1" 200 "$c"
}

# statp <port> <name>: the last [RADIX_STATS] value of <name> for the pool on
# <port> (0 when the pool has a line without it, -1 when it has no line)
statp() {
  python3 -c '
import sys, re
port, name = sys.argv[1], sys.argv[2]; last = None
for line in sys.stdin:
    m = re.search(r"pool=\S+?:(\d+)/", line)
    if m and m.group(1) == port:
        last = dict(kv.split("=", 1) for kv in line.split() if "=" in kv)
print(-1 if last is None else int(last.get(name, 0)))' "$1" "$2" < "$EVID/stats.snap"
}
z0() { [ "$1" -lt 0 ] 2>/dev/null && echo 0 || echo "$1"; }   # a pool with no counters line yet: 0
# radix_lines <text>: the gateway's radix lines of this rule's pool (pkey) that
# end with exactly <text>
radix_lines() {
  gw_log | python3 -c 'import sys; k = sys.argv[1]; print(sum(1 for l in sys.stdin if l.rstrip("\n").endswith(k)))' \
    "[RADIX] pool $(pkey): $1"
}

# turn <tag> <port> <conv> <turn> [stream]: one request on a fresh connection;
# prints "<status> <endpoint> <sse>"
turn() {
  local s=""
  [ "${5:-}" = stream ] && s=',"stream":true'
  client "$2" run "$(plan "$1" "[{\"rid\":\"$1\",\"body\":{\"kind\":\"conv\",\"conv\":$3,\"turns\":$4$s}}]")" | results |
    jget '"%s %s %s" % (rs[0].get("status"), rs[0].get("ep"), rs[0].get("sse")) if rs else "none none none"'
}

# learned_hit <tag> <port> <conv>: turn 1 then turn 2 of a conversation; the
# pool's hit count before and after; prints "<ep1> <ep2> <hit0> <hit1> <ai_gw_off delta>"
learned_hit() {
  local h0 h1 a0 a1 r1 r2
  snap; h0=$(z0 "$(statp "$2" hit)"); a0=$(z0 "$(statp "$2" ai_gw_off)")
  r1=$(turn "$1-t1" "$2" "$3" 1); r2=$(turn "$1-t2" "$2" "$3" 2)
  snap; h1=$(z0 "$(statp "$2" hit)"); a1=$(z0 "$(statp "$2" ai_gw_off)")
  echo "$(echo "$r1" | cut -d' ' -f2) $(echo "$r2" | cut -d' ' -f2) $h0 $h1 $(( a1 - a0 ))"
}

# ---------------------------------------------------------------- item A
# itema <id> <port> <sel> <one|two>
itema() {
  local id=$1 port=$2 sel=$3 how=$4 c1 c2 c3 r
  c1=$(rule_post "$port" "$sel")
  turn "ia-$id-w" "$port" 9$port 1 >/dev/null
  if [ "$how" = one ]; then
    c2=$(rule_post "$port" "$sel" "$AIGW$RADIX_ON"); c3=-
  else
    c2=$(rule_post "$port" "$sel" "$AIGW"); sleep 1
    c3=$(rule_post "$port" "$sel" "$AIGW$RADIX_ON")
  fi
  sleep 2
  r=$(learned_hit "ia-$id" "$port" 8$port)
  set -- $r
  local detail="create $c1, replace $c2${c3:+ then $c3}; turn 1 on $1, turn 2 on $2; hit $3 -> $4; ai_gw_off +$5"
  if [ "$c1" = 200 ] && [ "$c2" = 200 ] && { [ "$c3" = - ] || [ "$c3" = 200 ]; } && [ "$1" = "$2" ] && [ "$4" = $(( $3 + 1 )) ] 2>/dev/null; then
    leg "ITEMA-$id" PASS "$detail"
  else
    leg "ITEMA-$id" FAIL "$detail (want a hit after the replace)"
  fi
  rule_del "$port"
}

# ---------------------------------------------------------------- XITION
# held_begin <tag> <port> <conv>: an SSE answer held 5 s at every endpoint
held_begin() {
  local n
  for n in $EPS; do mock_admin "$n" /admin/delay/5000/1; done
  bgreq "$1" "$2" "[{\"rid\":\"$1\",\"body\":{\"kind\":\"conv\",\"conv\":$3,\"turns\":1,\"stream\":true}}]"
  sleep 1.5
}
# held_end <tag>: waits for the held answer; prints "<status> <sse>"
held_end() {
  local n
  sleep 6
  for n in $EPS; do mock_admin "$n" /admin/reset; done
  results < "$RUN/h1/$1.jsonl" 2>/dev/null | jget '"%s %s" % (rs[0].get("status"), rs[0].get("sse")) if rs else "none none"'
}
updated() { gw_log | grep -c "sockproxy : $VIP:$1 .* updated"; }

# xition <kind> <port> <sel>
xition() {
  local k=$1 port=$2 sel=$3 c h u0 u1 r v ok detail X
  # this rule's own pool name (host|path|model), so the radix lines counted are
  # its own: a distinct prefix of the request path per kind
  local RJ_PATH=/v1; [ "$k" = chwbl ] && RJ_PATH=/v1/chat
  api_ok "POST-:$port" 200 "$(rule_post "$port" "$sel" "$AIGW")"; sleep 2

  # off -> radix
  u0=$(updated "$port"); held_begin "xo-$k" "$port" 7${port}1
  c=$(rule_post "$port" "$sel" "$AIGW$RADIX_ON"); h=$(held_end "xo-$k"); u1=$(updated "$port")
  r=$(learned_hit "xo-$k" "$port" 7${port}2); set -- $r
  detail="replace $c; held SSE: $h; pool refreshed in place: $u0 -> $u1; on-line $(radix_lines "on (match_pct=20 balance_abs=3)"); turns on $1,$2; hit $3 -> $4"
  [ "$c" = 200 ] && [ "$h" = "200 True" ] && [ "$u1" -gt "$u0" ] && [ "$1" = "$2" ] && [ "$4" = $(( $3 + 1 )) ] 2>/dev/null \
    && leg "XITION-$k-on" PASS "$detail" || leg "XITION-$k-on" FAIL "$detail"

  # threshold 100: a learned conversation's next turn matches less than all of
  # its stream, so it is below the threshold
  X=$(turn "xt-$k-t1" "$port" 7${port}3 1 | cut -d' ' -f2)
  held_begin "xt-$k" "$port" 7${port}4
  c=$(rule_post "$port" "$sel" "$AIGW$RADIX_ON"', "prefix_affinity_match_pct": 100'); h=$(held_end "xt-$k")
  snap; v=$(z0 "$(statp "$port" below_threshold)")
  turn "xt-$k-t2" "$port" 7${port}3 2 >/dev/null
  snap; r=$(z0 "$(statp "$port" below_threshold)")
  detail="replace $c; held SSE: $h; line $(radix_lines "match_pct=100 balance_abs=3"); below_threshold $v -> $r"
  [ "$c" = 200 ] && [ "$h" = "200 True" ] && [ "$r" = $(( v + 1 )) ] 2>/dev/null \
    && leg "XITION-$k-threshold" PASS "$detail" || leg "XITION-$k-threshold" FAIL "$detail"

  # balance 1: two answers held at the learned endpoint, the third request of
  # the prefix sees pick - min = 2 > 1
  held_begin "xb-$k" "$port" 7${port}5
  # the threshold is named: an omitted one keeps the stored 100 (owner, 2026-12-02)
  c=$(rule_post "$port" "$sel" "$AIGW$RADIX_ON"', "prefix_affinity_match_pct": 20, "prefix_affinity_balance_abs": 1'); h=$(held_end "xb-$k")
  X=$(turn "xb-$k-t1" "$port" 7${port}6 1 | cut -d' ' -f2)
  snap; v=$(z0 "$(statp "$port" balance)")
  if [ -n "$X" ] && [ "$X" != None ]; then
    mock_admin "$X" /admin/delay/8000/2
    bgreq "xb-$k-h1" "$port" "[{\"rid\":\"xb-$k-h1\",\"body\":{\"kind\":\"conv\",\"conv\":7${port}6,\"turns\":2}}]"; sleep 1
    bgreq "xb-$k-h2" "$port" "[{\"rid\":\"xb-$k-h2\",\"body\":{\"kind\":\"conv\",\"conv\":7${port}6,\"turns\":2}}]"; sleep 1
    turn "xb-$k-t3" "$port" 7${port}6 3 >/dev/null
    sleep 8; mock_admin "$X" /admin/reset
  fi
  snap; r=$(z0 "$(statp "$port" balance)")
  detail="replace $c; held SSE: $h; line $(radix_lines "match_pct=20 balance_abs=1"); learned on ${X:-?}; balance $v -> $r"
  [ "$c" = 200 ] && [ "$h" = "200 True" ] && [ "$r" = $(( v + 1 )) ] 2>/dev/null \
    && leg "XITION-$k-balance" PASS "$detail" || leg "XITION-$k-balance" FAIL "$detail"

  # radix -> off: no decision counted from the next request
  held_begin "xf-$k" "$port" 7${port}7
  c=$(rule_post "$port" "$sel" "$AIGW"', "prefix_affinity_mode": "off"'); h=$(held_end "xf-$k")
  snap; v=$(statp "$port" scans)
  turn "xf-$k-t1" "$port" 7${port}2 3 >/dev/null; turn "xf-$k-t2" "$port" 7${port}2 4 >/dev/null
  snap; r=$(statp "$port" scans)
  detail="replace $c; held SSE: $h; off-line $(radix_lines "off"); scans $v -> $r"
  [ "$c" = 200 ] && [ "$h" = "200 True" ] && [ "$(radix_lines "off")" -ge 1 ] && [ "$r" = "$v" ] \
    && leg "XITION-$k-off" PASS "$detail" || leg "XITION-$k-off" FAIL "$detail"
  xition_off_route "$k" "$port" "$sel"
  rule_del "$port"
}

# learn_at <port> <before-off|last>: the learn counters of the port's pool in
# its last [RADIX_STATS] line before this rule's last off-line, or in its last
# line when that one is after the off-line; "none" when there is no such line
learn_at() {
  gw_log | python3 -c '
import sys, re
port, off, which = sys.argv[1], sys.argv[2], sys.argv[3]
before = last = None; seen_off = fresh = False
for line in sys.stdin:
    line = line.rstrip("\n")
    if line.endswith(off):
        seen_off, before, fresh = True, last, False
        continue
    m = re.search(r"\[RADIX_STATS\] pool=\S+?:(\d+)/", line)
    if m and m.group(1) == port:
        last, fresh = line, seen_off
pick = before if which == "before-off" else (last if fresh else None)
if not seen_off or pick is None:
    print("none")
else:
    print(",".join(sorted(kv for kv in pick.split() if kv.startswith("learn."))) or "learn.-")' \
    "$1" "[RADIX] pool $(pkey): off" "$2"
}

# xition_off_route <kind> <port> <sel>: called by xition while its rule is off.
# Later turns of the conversation learned while radix was on are placed by the
# rule's own selection: round robin walks the three endpoints; CHWBL sends each
# to the endpoint a first request with the same system prompt gets. The off
# empties what was learned, so the placement shows that the turns are served
# and that no learned entry is left to route by (on the CHWBL pool not even
# that: what radix learned is CHWBL's pick); the counters alone show that
# radix took no part while the rule is off. Radix is then declared again,
# so the pool's counters are printed again: its learn counters are those of
# the last line before the off.
xition_off_route() {
  local k=$1 port=$2 sel=$3 c l0 l1 eps st place detail
  local conv=7${port}2
  l0=$(learn_at "$port" before-off)
  client "$port" run "$(plan "xr-$k" "[{\"rid\":\"xr-$k-v\",\"body\":{\"kind\":\"conv\",\"conv\":$conv,\"variant\":9,\"turns\":1}},
    {\"rid\":\"xr-$k-t5\",\"body\":{\"kind\":\"conv\",\"conv\":$conv,\"turns\":5}},
    {\"rid\":\"xr-$k-t6\",\"body\":{\"kind\":\"conv\",\"conv\":$conv,\"turns\":6}},
    {\"rid\":\"xr-$k-t7\",\"body\":{\"kind\":\"conv\",\"conv\":$conv,\"turns\":7}}]")" | results > "$EVID/xr-$k.jsonl"
  eps=$(jget '" ".join(str(r.get("ep")) for r in rs)' < "$EVID/xr-$k.jsonl")
  st=$(jget 'len(rs) == 4 and all(r.get("status") == 200 for r in rs)' < "$EVID/xr-$k.jsonl")
  if [ "$k" = chwbl ]; then
    place=$(jget 'len(set(r.get("ep") for r in rs)) == 1' < "$EVID/xr-$k.jsonl")
  else
    place=$(jget 'len(set(r.get("ep") for r in rs[1:])) == 3' < "$EVID/xr-$k.jsonl")
  fi
  c=$(rule_post "$port" "$sel" "$AIGW$RADIX_ON"); snap
  l1=$(learn_at "$port" last)
  detail="first request of the system prompt, then turns 5,6,7 of the learned conversation on: $eps; radix declared again: $c; learn counters before the off: $l0; in the line after it: $l1"
  [ "$st" = True ] && [ "$place" = True ] && [ "$c" = 200 ] && [ "$l0" != none ] && [ "$l1" = "$l0" ] \
    && leg "XITION-$k-off-route" PASS "$detail" || leg "XITION-$k-off-route" FAIL "$detail"
}

# ---------------------------------------------------------------- E13
e13() {
  local port=$1 c0 c1 c2 r s e X h0 h1 m0 m1
  c0=$(RJ_MODEL= rule_post "$port" 0 "$AIGW$RADIX_ON")
  X=$(turn e13-t1 "$port" 1301 1 | cut -d' ' -f2); turn e13-t2 "$port" 1301 2 >/dev/null
  c1=$(RJ_MODEL= rule_post "$port" 0 "$AIGW" '[]')
  s=$(turn e13-empty "$port" 1301 3 | cut -d' ' -f1)
  c2=$(RJ_MODEL= rule_post "$port" 0 "$AIGW" "$EPS3")
  sleep 2; snap; h0=$(z0 "$(statp "$port" hit)"); m0=$(z0 "$(statp "$port" miss)")
  turn e13-t4 "$port" 1301 4 >/dev/null
  snap; h1=$(z0 "$(statp "$port" hit)"); m1=$(z0 "$(statp "$port" miss)")
  local detail="create $c0, learned on ${X:-?}; emptied $c1: answer $s; refilled $c2: hit $h0 -> $h1, miss $m0 -> $m1"
  [ "$c0" = 200 ] && [ "$c1" = 200 ] && [ "$s" = 503 ] && [ "$c2" = 200 ] && [ "$h1" = "$h0" ] && [ "$m1" = $(( m0 + 1 )) ] 2>/dev/null \
    && leg E13 PASS "$detail" || leg E13 FAIL "$detail"
  RJ_MODEL= rule_del "$port"
}

# ---------------------------------------------------------------- TOGGLE
gw_pid() { docker exec "${P}llb1" sh -c 'pidof loxilb 2>/dev/null || ps -C loxilb -o pid= 2>/dev/null' | tr -s ' \n' ' ' | sed 's/ *$//'; }
san_lines() { gw_log | grep -cE 'AddressSanitizer|ThreadSanitizer|runtime error:'; }
# radix_seq <file>: the on/off transitions of this rule's pool (pkey), in log
# order, from one gateway log file
radix_seq() {
  docker exec "${P}llb1" sh -c "cat $1 2>/dev/null" | python3 -c '
import re, sys
k = sys.argv[1]; out = []
for l in sys.stdin:
    i = l.find(k)
    if i >= 0:
        m = re.fullmatch(r"(on) \(.*\)|(off)", l[i + len(k):].rstrip("\n"))
        if m: out.append(m.group(1) or m.group(2))
print(" ".join(out))' "[RADIX] pool $(pkey): "
}

# toggle <port> <sel> <name>: 4 clients, 40 non-streamed requests each (10
# conversations of 4 turns), answers delayed 150 ms so they overlap the 10
# replaces that turn radix on and off 0.5 s apart
toggle() {
  local port=$1 sel=$2 i c t pl codes="" pid0 pid1 san0 san1 want sq f got="" tot ok n w detail
  local RJ_PATH=/v1/chat/completions   # this rule's own pool name (host|path|model)
  api_ok "POST-:$port" 200 "$(rule_post "$port" "$sel" "$AIGW")"; sleep 2
  pid0=$(gw_pid); san0=$(san_lines)
  for n in $EPS; do mock_admin "$n" /admin/delay/150/60; done
  for i in 1 2 3 4; do
    pl='['
    for c in $(seq 1 10); do for t in 1 2 3 4; do
      pl="$pl{\"rid\":\"tg-c$i-$c-$t\",\"body\":{\"kind\":\"conv\",\"conv\":$((41000 + i * 100 + c)),\"turns\":$t}},"
    done; done
    bgreq "tg-c$i" "$port" "${pl%,}]"
  done
  sleep 1
  for i in $(seq 1 10); do
    if [ $((i % 2)) = 1 ]; then c=$(rule_post "$port" "$sel" "$AIGW$RADIX_ON")
    else c=$(rule_post "$port" "$sel" "$AIGW"', "prefix_affinity_mode": "off"'); fi
    codes="$codes $c"; sleep 0.5
  done
  for w in $(seq 1 90); do
    tot=$(cat "$RUN"/h1/tg-c[1-4].jsonl 2>/dev/null | results | wc -l)
    [ "$tot" -ge 160 ] && break
    sleep 1
  done
  for n in $EPS; do mock_admin "$n" /admin/reset; done
  tot=$(cat "$RUN"/h1/tg-c[1-4].jsonl 2>/dev/null | results | wc -l)
  ok=$(cat "$RUN"/h1/tg-c[1-4].jsonl 2>/dev/null | results | jget 'sum(1 for r in rs if r.get("status") == 200)')
  pid1=$(gw_pid); san1=$(san_lines)
  want="on off on off on off on off on off"
  for f in /var/log/loxilbdp.log /opt/radix-s4/loxilb-on.out; do
    sq=$(radix_seq "$f")
    [ -n "$sq" ] && got="$got [$f: $sq]"
    [ "$sq" = "$want" ] && want=ok
  done
  detail="replaces:$codes; answers 200: $ok of $tot (want 160); gateway pid $pid0 -> $pid1; transitions${got:- none}; sanitizer lines $san0 -> $san1"
  if [ "$codes" = " 200 200 200 200 200 200 200 200 200 200" ] && [ "$tot" = 160 ] && [ "$ok" = 160 ] &&
    [ -n "$pid0" ] && [ "$pid1" = "$pid0" ] && [ "$want" = ok ] && [ "$san1" = "$san0" ]; then
    leg "TOGGLE-$3" PASS "$detail"
  else
    leg "TOGGLE-$3" FAIL "$detail"
  fi
  rule_del "$port"
}

# ---------------------------------------------------------------- E9 (info level)
# A gateway at info level: the marker of a radix-routed request is absent from
# every log. (The debug-level form runs on the measurement images of the PoC.)
e9_info() {
  local mark=$1 nmark
  docker rm -f -v "${P}llb1" >/dev/null 2>&1
  start_gw_container || { leg E9 FAIL "gateway container"; return; }
  start_gateway info info || { leg E9 FAIL "gateway"; return; }
  add_rule $PORT_RR 0 "$RADIX_ON" >/dev/null || { leg E9 FAIL "rule"; return; }
  sleep 2
  client $PORT_RR run "$(plan e9 "[{\"rid\":\"e9-1\",\"body\":{\"kind\":\"marker\",\"marker\":\"$mark\"}},{\"rid\":\"e9-2\",\"body\":{\"kind\":\"marker\",\"marker\":\"$mark\"}}]")" | results > "$EVID/e9.jsonl"
  nmark=$(gw_log | grep -c "$mark")
  if [ "$nmark" = 0 ]; then leg E9 PASS "info level: marker absent from the gateway logs"
  else leg E9 FAIL "info level: marker in $nmark gateway log line(s)"; fi
}

# d1sse <port> <proto>: CHWBL (sel 8) without sse_mode; one SSE answer held 5 s
# at every endpoint; 1.5 s in, a replace adds sse_mode (Recreate class: the
# pool is removed and created again). Reports what the held stream's client
# got and what the next request gets. Operator-visible behaviour, not a gate.
d1sse() {
  local port=$1 pr=$2 c0 c h n
  c0=$(rule_post "$port" 8 ', "fc_mode": "observe"'); sleep 2
  for n in $EPS; do mock_admin "$n" /admin/delay/5000/1; done
  bgreq "d1-$pr" "$port" "[{\"rid\":\"d1-$pr\",\"body\":{\"kind\":\"conv\",\"conv\":5$port,\"turns\":1,\"stream\":true}}]"
  sleep 1.5
  c=$(rule_post "$port" 8 "$AIGW")
  sleep 6
  for n in $EPS; do mock_admin "$n" /admin/reset; done
  h=$(results < "$RUN/h1/d1-$pr.jsonl" 2>/dev/null | jget '"status=%s sse=%s error=%s reset=%s ms=%s" % (rs[0].get("status"), rs[0].get("sse"), rs[0].get("error", "-"), rs[0].get("reset", "-"), rs[0].get("ms")) if rs else "no result"')
  n=$(turn "d1-$pr-next" "$port" 6$port 1 stream | cut -d' ' -f1,3)
  leg "D1-SSE-$pr" INFO "create $c0; replace adding sse_mode $c while an $pr SSE answer was held: that client got $h; the next request: status/sse $n"
  rule_del "$port"
}
