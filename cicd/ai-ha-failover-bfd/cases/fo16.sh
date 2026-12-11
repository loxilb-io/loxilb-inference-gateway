# FAILOVER-16  Strict KV-exact across role changes without a restart.   (sourced by validation.sh)
#
# A failback without a process restart: the MASTER is cut off (BFD dropped on
# its peer link and its client link down, no process stops), the BACKUP takes
# over, the cut is healed, and the same again with whichever node is MASTER
# then. A node is promoted, demoted and promoted again with its pools kept;
# its strict KV-exact rule must be enforced at every promotion. Each round
# checks the node that took over.
#
# FAILOVER-16.neighbour: after every heal the client resolves the VIP to the
# MASTER's MAC. When the cut node stays MASTER, the node that took over has
# announced the VIP with its own MAC and removes it without announcing anything
# when it yields, so the MASTER has to announce the VIP again. The periodic VIP
# sweep does that too, every 30 s; the bound is well below it.

echo; echo "FAILOVER-16  Strict KV-exact across role changes without a restart"
F16_DIR="$OUT/fo16"; mkdir -p "$F16_DIR"
F16_BOUND_MS=${HAFO_FO16_BOUND_MS:-10000}
F16_NEIGH_MS=${HAFO_FO16_NEIGH_MS:-10000}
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
# f16_vip_mac -> the MAC the client resolves the VIP to, empty with no usable entry
f16_vip_mac() { $hexec $CLIENT ip neigh show "$VIP" | awk '{for (i = 1; i < NF; i++) if ($i == "lladdr") print $(i + 1)}'; }

if ! fo_begin; then
  verdict FAILOVER-16 NOT_RUN "roles did not hold before the case ($ROLE_LAST)"
else
  f16_fail=""; f16_detail=""; f16_promoted=""; f16_neigh=""; f16_neigh_fail=""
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
    t_heal=$(now_ms); f16_isolate "$cut" off
    if ! wait_roles 120 6; then
      f16_fail=1; f16_detail="$f16_detail; roles did not settle after round $round ($ROLE_LAST)"; break
    fi
    mmac=$(node_mac "$MASTER_NODE"); vmac=$(f16_vip_mac)
    while [ -n "$vmac" ] && [ "$vmac" != "$mmac" ] && [ $(( $(now_ms) - t_heal )) -lt "$F16_NEIGH_MS" ]; do
      sleep 0.2; vmac=$(f16_vip_mac)
    done
    echo "round $round healed master=$MASTER_NODE mac=$mmac client_vip_mac=${vmac:-none} at=$(( $(now_ms) - t_heal ))ms" >> "$F16_DIR/rounds.txt"
    f16_neigh="$f16_neigh; round $round: $MASTER_NODE MASTER, client ${vmac:-has no entry}"
    if [ -n "$vmac" ] && [ "$vmac" != "$mmac" ]; then
      f16_neigh_fail="$f16_neigh_fail; round $round: $(( $(now_ms) - t_heal )) ms after the heal the client resolves $VIP to $vmac, the MASTER ($MASTER_NODE) is $mmac"
    fi
  done
  if [ -z "$f16_neigh" ]; then
    verdict FAILOVER-16.neighbour NOT_RUN "no round settled$f16_detail"
  elif [ -n "$f16_neigh_fail" ]; then
    verdict FAILOVER-16.neighbour FAIL "bound ${F16_NEIGH_MS} ms$f16_neigh_fail"
  else
    verdict FAILOVER-16.neighbour PASS "bound ${F16_NEIGH_MS} ms$f16_neigh"
  fi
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
