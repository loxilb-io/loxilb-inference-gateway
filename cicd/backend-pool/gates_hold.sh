#!/bin/bash
# gates_hold.sh - the HOLD legs of backend-pool; sourced by validation.sh after
# gates.sh, whose gateway start and key store it uses.
#
# HTTP/1.1: a request that arrives while an earlier answer on its connection is
# owed waits, and is then checked, routed and answered as a first request. One
# relay worker; the rules are made by the API. The rows are gates_hold.py's.
gates_gw gates-hold
docker exec "${P}ep1" python3 -c 'import socket; socket.create_connection(("127.0.0.1", 8120), 2)' 2>/dev/null || {
  docker cp "$SCN_DIR/../l7-security/jwt_local.py" "${P}ep1:/tmp/jwt_local.py" >/dev/null &&
    docker exec "${P}ep1" python3 /tmp/jwt_local.py key /tmp &&
    docker exec -d "${P}ep1" python3 /tmp/jwt_local.py serve /tmp 8120
  sleep 1
}
python3 -B "$SCN_DIR/gates_hold.py" "$P" "$RUN" "$LEGS" > "$EVID/gates-hold.out" 2>&1 ||
  leg "HOLD-RUN" FAIL "the rows did not run to their end: $(tail -1 "$EVID/gates-hold.out" | cut -c1-200)"
grep '^LEG HOLD-' "$EVID/gates-hold.out"
keep_logs gates-hold
