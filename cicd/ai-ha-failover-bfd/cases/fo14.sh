# FAILOVER-14  Strict KV-exact on the new master.   (sourced by validation.sh)
#
# The strict KV-exact rule is in the configuration list, so both nodes hold
# it; the BACKUP keeps it without a listener (the VIP is on the MASTER), and
# its contract word cannot be installed there. After the MASTER dies the new
# master must install the word and leave the fence within a bound: a strict
# rule that stays fenced serves its requests without exact routing, silently,
# until it is deleted and created again.

echo; echo "FAILOVER-14  Strict KV-exact on the new master"
F14_DIR="$OUT/fo14"; mkdir -p "$F14_DIR"
# The take-over pushes the VIP's listeners and wakes the install, which tries
# 20 times over 4 s (bed: the fence was left ~1 s after the fault).
F14_BOUND_MS=${HAFO_FO14_BOUND_MS:-10000}
kvst() { # kvst <node> -> enforcedState goFenced
  api_get "$1" "/config/loadbalancer/externalipaddress/$VIP/port/$PORT_KV/protocol/tcp/kvexactstatus" |
    python3 -c 'import json,sys
try:
  a=json.load(sys.stdin)["kvExactStatusAttr"][0]; e=a.get("enforcement") or {}
  print(a.get("enforcedState"), e.get("goFenced"))
except Exception: print("unreadable unreadable")'
}

if ! fo_begin; then
  verdict FAILOVER-14 NOT_RUN "roles did not hold before the case ($ROLE_LAST)"
else
  read -r m_state m_fenced <<<"$(kvst "$M")"
  read -r s_state s_fenced <<<"$(kvst "$S")"
  verdict FAILOVER-14.before RECORDED "MASTER $M: $m_state goFenced=$m_fenced; BACKUP $S: $s_state goFenced=$s_fenced"
  if [ "$m_fenced" != False ]; then
    verdict FAILOVER-14 NOT_RUN "the strict rule is fenced on the MASTER before the fault ($m_state); the case needs it enforced there"
  elif ! fo_fault; then
    verdict FAILOVER-14 NOT_RUN "the new master $S held no listener on $VIP:$PORT_KEY within 60 s of the fault"
  else
    t_ok=""
    while [ $(( $(now_ms) - T0 )) -lt $(( F14_BOUND_MS + 30000 )) ]; do
      read -r st fenced <<<"$(kvst "$S")"
      echo "$(( $(now_ms) - T0 )) $st $fenced" >> "$F14_DIR/status.txt"
      if [ "$fenced" = False ]; then t_ok=$(( $(now_ms) - T0 )); break; fi
      sleep 0.5
    done
    if [ -n "$t_ok" ] && [ "$t_ok" -le "$F14_BOUND_MS" ]; then
      verdict FAILOVER-14 PASS "the new master $S left the fence $t_ok ms after the fault ($st; bound ${F14_BOUND_MS} ms)"
    elif [ -n "$t_ok" ]; then
      verdict FAILOVER-14 FAIL "the new master $S left the fence only $t_ok ms after the fault (bound ${F14_BOUND_MS} ms)"
    else
      verdict FAILOVER-14 FAIL "the new master $S still fenced $(( F14_BOUND_MS + 30000 )) ms after the fault: $st goFenced=$fenced"
    fi
    fo_restore
  fi
fi
