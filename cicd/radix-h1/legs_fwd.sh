#!/bin/bash
# legs_fwd.sh - FWD-RADIX, sourced by validation.sh in the ON arm after the
# configuration legs: one rule that declares radix and forwarded_for on the
# scenario's plain HTTP listener, on a port of its own.
#
# Every request carries the client's own X-Forwarded-For, -Proto and -Host.
#   (a) radix decides as on a rule without the field: on new connections a
#       learned conversation's next turn is a hit at the endpoint that learned
#       it (as E2); on one kept connection the turns of two conversations
#       learned on two endpoints alternate between them (as E2-KA). Read from
#       this pool's [RADIX_STATS] line: hit, learn.ok and ka_moved.
#   (b) each of the 12 requests reaches its backend with exactly one
#       X-Forwarded-For (the client's address), one X-Forwarded-Proto (http)
#       and one X-Forwarded-Host (the request's Host), and none of the
#       client's values. The mock records the three fields for fwd- requests
#       only.
PORT_FWD=3061
FWD_RULE=', "prefix_affinity_mode": "radix", "forwarded_for": true'
XF='"headers":{"X-Forwarded-For":"203.0.113.7","X-Forwarded-Proto":"https","X-Forwarded-Host":"spoof.invalid"}'

fwd_conv() { # fwd_conv <rid> <conv> <turns> [<conn>]: one step of a plan
  printf '{"rid":"%s",%s%s,"body":{"kind":"conv","conv":%s,"turns":%s}}' "$1" "${4:+\"conn\":\"$4\",}" "$XF" "$2" "$3"
}

fwd_radix() {
  local pn pk h0 h1 l0 l1 m0 m1 a1 a2 b
  add_rule $PORT_FWD 0 "$FWD_RULE" || { leg FWD-RADIX FAIL "the rule on :$PORT_FWD (radix, forwarded_for) was not accepted"; return; }
  sleep 2
  pn="[$(fwd_conv fwd-c911-t1 911 1),$(fwd_conv fwd-c911-t2 911 2),$(fwd_conv fwd-c912-t1 912 1),$(fwd_conv fwd-c912-t2 912 2),$(fwd_conv fwd-c913-t1 913 1),$(fwd_conv fwd-c913-t2 913 2)]"
  pk="[$(fwd_conv fwd-ka-A-t1 951 1),$(fwd_conv fwd-ka-B-t1 952 1),$(fwd_conv fwd-ka-A-t2 951 2 K),$(fwd_conv fwd-ka-B-t2 952 2 K),$(fwd_conv fwd-ka-A-t3 951 3 K),$(fwd_conv fwd-ka-B-t3 952 3 K)]"
  snap; h0=$(z0 "$(statp $PORT_FWD hit)"); l0=$(z0 "$(statp $PORT_FWD learn.ok)")
  client $PORT_FWD run "$(plan fwd-new "$pn")" | results > "$EVID/fwd-new.jsonl"
  snap; h1=$(z0 "$(statp $PORT_FWD hit)"); l1=$(z0 "$(statp $PORT_FWD learn.ok)"); m0=$(z0 "$(statp $PORT_FWD ka_moved)")
  client $PORT_FWD run "$(plan fwd-ka "$pk")" | results > "$EVID/fwd-ka.jsonl"
  snap; m1=$(z0 "$(statp $PORT_FWD ka_moved)")
  a1=$(jget 'sum(1 for i in range(0, len(rs), 2) if rs[i]["ep"] == rs[i+1]["ep"] and rs[i]["status"] == rs[i+1]["status"] == 200)' < "$EVID/fwd-new.jsonl")
  a2=$(jget 'len(rs) == 6 and rs[0]["ep"] != rs[1]["ep"] and [r["ep"] for r in rs[2:]] == [rs[0]["ep"], rs[1]["ep"]] * 2 and all(r["status"] == 200 for r in rs)' < "$EVID/fwd-ka.jsonl")
  # (b): every fwd- receipt of the three endpoints, its three fields as they arrived
  b=$(cat "$RUN"/ep1/receipts.jsonl "$RUN"/ep2/receipts.jsonl "$RUN"/ep3/receipts.jsonl | python3 -c '
import json, sys
want = {"X-Forwarded-For": ["10.10.10.1"], "X-Forwarded-Proto": ["http"], "X-Forwarded-Host": [sys.argv[1]]}
sent = {"fwd-c%d-t%d" % (c, t) for c in (911, 912, 913) for t in (1, 2)} | {"fwd-ka-%s-t%d" % (k, t) for k in "AB" for t in (1, 2, 3)}
rs = [r for r in map(json.loads, sys.stdin) if r["rid"].startswith("fwd-")]
bad = [r["rid"] for r in rs if r.get("xf") != want]
print("receipts %d of %d sent, one each %s, fields as required %d, not: %s %s" % (
    len(rs), len(sent), sorted(r["rid"] for r in rs) == sorted(sent), len(rs) - len(bad),
    ",".join(bad[:4]) or "-", json.dumps([r.get("xf") for r in rs if r["rid"] in bad[:1]])))
sys.exit(0 if sorted(r["rid"] for r in rs) == sorted(sent) and not bad else 1)' "$VIP:$PORT_FWD")
  local bok=$?
  local detail="(a) new connections: turn 2 on turn 1's endpoint $a1/3, hit $h0 -> $h1, learn.ok $l0 -> $l1; kept connection: endpoints $(jget '" ".join(str(r["ep"]) for r in rs)' < "$EVID/fwd-ka.jsonl"), ka_moved $m0 -> $m1; (b) $b"
  if [ "$a1" = 3 ] && [ "$h1" -ge $((h0 + 3)) ] && [ "$l1" -ge $((l0 + 3)) ] && [ "$a2" = True ] && [ "$m1" -ge $((m0 + 3)) ] 2>/dev/null && [ $bok = 0 ]; then
    leg FWD-RADIX PASS "$detail"
  else
    leg FWD-RADIX FAIL "$detail"
  fi
}
fwd_radix
