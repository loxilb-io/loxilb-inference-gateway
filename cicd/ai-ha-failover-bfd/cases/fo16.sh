# FAILOVER-16  Strict KV-exact across role changes without a restart.   (sourced by validation.sh)
#
# A failback without a process restart: the MASTER is cut off (BFD dropped on
# its peer link and its client link down, no process stops), the BACKUP takes
# over, the cut is healed, and the same again with whichever node is MASTER
# then. A node is promoted, demoted and promoted again with its pools kept;
# its strict KV-exact rule must be enforced at every promotion. Each round
# checks the node that took over.

echo; echo "FAILOVER-16  Strict KV-exact across role changes without a restart"
F16_DIR="$OUT/fo16"; mkdir -p "$F16_DIR"
F16_BOUND_MS=${HAFO_FO16_BOUND_MS:-10000}
f16_isolate() { # f16_isolate <node> <on|off>
  local op=-A; [ "$2" = off ] && op=-D
  sudo ip netns exec "$1" iptables $op INPUT -p udp --dport 3784 -j DROP
  sudo ip netns exec "$1" iptables $op OUTPUT -p udp --dport 3784 -j DROP
  if [ "$2" = on ]; then sudo ip -n "$1" link set "e${1}${SW_C}" down; else sudo ip -n "$1" link set "e${1}${SW_C}" up; fi
}
f16_kv() { api_get "$1" "/config/loadbalancer/externalipaddress/$VIP/port/$PORT_KV/protocol/tcp/kvexactstatus" |
  python3 -c 'import json,sys
try:
  a=json.load(sys.stdin)["kvExactStatusAttr"][0]; print(a.get("enforcedState"), (a.get("enforcement") or {}).get("goFenced"))
except Exception: print("unreadable unreadable")'; }

if ! fo_begin; then
  verdict FAILOVER-16 NOT_RUN "roles did not hold before the case ($ROLE_LAST)"
else
  f16_fail=""; f16_detail=""; f16_promoted=""
  for round in 1 2 3; do
    cut=$MASTER_NODE; up=$(other_node "$cut")
    t0=$(now_ms); f16_isolate "$cut" on
    t_ok=""
    while [ $(( $(now_ms) - t0 )) -lt $(( F16_BOUND_MS + 20000 )) ]; do
      read -r st fenced <<<"$(f16_kv "$up")"
      if [ "$(role "$up")" = MASTER ] && [ "$fenced" = False ]; then t_ok=$(( $(now_ms) - t0 )); break; fi
      sleep 0.5
    done
    echo "round $round cut=$cut up=$up t_ok=${t_ok:-none} state=$st fenced=$fenced" >> "$F16_DIR/rounds.txt"
    f16_promoted="$f16_promoted $up"
    f16_detail="$f16_detail; round $round: $up took over, fence left after ${t_ok:-never} ms ($st)"
    { [ -n "$t_ok" ] && [ "$t_ok" -le "$F16_BOUND_MS" ]; } || f16_fail=1
    f16_isolate "$cut" off
    if ! wait_roles 120 6; then
      f16_fail=1; f16_detail="$f16_detail; roles did not settle after round $round ($ROLE_LAST)"; break
    fi
  done
  # the case is only meaningful when some node was promoted twice without a restart
  twice=$(echo $f16_promoted | tr ' ' '\n' | sort | uniq -c | awk '$1>=2' | wc -l)
  if [ "$twice" = 0 ]; then
    verdict FAILOVER-16 NOT_RUN "no node was promoted twice ($f16_promoted)$f16_detail"
  elif [ -n "$f16_fail" ]; then
    verdict FAILOVER-16 FAIL "bound ${F16_BOUND_MS} ms$f16_detail"
  else
    verdict FAILOVER-16 PASS "bound ${F16_BOUND_MS} ms$f16_detail"
  fi
fi
