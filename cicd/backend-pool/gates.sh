#!/bin/bash
# gates.sh - arm gates of backend-pool; sourced by validation.sh after its
# helpers and arms.
#
# On a listener with more than one rule a request is checked by its own rule:
# the credential, the AI accounting, the header ownership and the idle
# timeout are those of the rule the request is routed to, as on a listener
# that holds only that rule. One relay worker. The gateway runs with an
# API-key store (lib.sh, start_key_store) and twice: with rules made by the
# API, then started from a saved rule file in which only the AI-gateway rule
# of a listener asks for a key (the API refuses that difference; a restore
# installs it). The rows are gates.py's.
#
# The four KEYED legs are REFUSED legs (refused_bytes.py, the byte streams of
# stream_mock.py) for a request refused by its key (401) and by its tenant's
# rate (429), on a kept connection and as the first bytes.
GT_N=${BP_GATES_N:-200}   # clients of a counted row and of a KEYED leg
GT_PORT=4241
start_key_store || { say "FATAL: the key store"; exit 2; }
NAMES="$NAMES ${P}pg"     # for the host check: the store is one of the scenario's containers
gates_gw() { # gates_gw <arm> [<saved rule file>]
  say "=== arm $1"
  remove_containers "${P}llb1"
  start_gw_container && link_key_store || { say "FATAL: gateway container"; exit 2; }
  if [ -n "${2:-}" ]; then
    docker cp "$2" "${P}llb1:/etc/loxilb/lbconfig.txt" >/dev/null || { say "FATAL: saved rule file"; exit 2; }
  fi
  start_gateway "$1" "LLB_PROXY_WORKERS=1" "$KEY_STORE_ARGS" || exit 2
}
gates_rows() { # gates_rows <phase>: a phase that does not run to its end is a failed leg
  BP_GATES_N=$GT_N python3 -B "$SCN_DIR/gates.py" "$1" "$P" "$RUN" "$LEGS" > "$EVID/gates-$1.out" 2>&1 ||
    leg "GATES-RUN-$1" FAIL "the rows did not run to their end: $(tail -1 "$EVID/gates-$1.out" | cut -c1-200)"
  grep '^LEG GATES-' "$EVID/gates-$1.out"
}

gates_gw gates-api
host_check poststart-gates
gates_rows api
keep_logs gates-api

gates_gw gates-restored "$RUN/gates-lbconfig.txt"
gates_rows restored

docker exec "${P}ep1" python3 -c 'import socket; socket.create_connection(("127.0.0.1", 8002), 2)' 2>/dev/null ||
  docker exec -d "${P}ep1" python3 /opt/bepool/stream_mock.py ep1 8002 /opt/out/refused.jsonl
resp=$(docker exec "${P}llb1" curl -s -m 10 -X POST "$API/config/loadbalancer" -H 'Content-Type: application/json' -d "{
    \"serviceArguments\": {\"externalIP\": \"$VIP\", \"port\": $GT_PORT, \"protocol\": \"tcp\", \"sel\": 0, \"mode\": 4,
      \"inactiveTimeOut\": 60$HOSTED, \"sse_mode\": true, \"fc_mode\": \"observe\", \"model_name\": \"m1\", \"api_key_auth\": \"required\"},
    \"endpoints\": [{\"endpointIP\": \"31.31.31.1\", \"targetPort\": 8002, \"weight\": 1}]}")
say "rule :$GT_PORT -> ep1:8002 -> $(printf '%s' "$resp" | cut -c1-100)"
cp "$RUN/gates-keys.json" "$RUN/h1/gates-keys.json"
sleep 2
keyed_leg() { # keyed_leg <leg> <arm> <what is refused>
  docker exec "${P}h1" python3 /opt/bepool/refused_bytes.py drive "$VIP" $GT_PORT "$2" "$GT_N" /opt/out/gates-keys.json \
    > "$EVID/refused-$2.jsonl" 2> "$EVID/refused-$2.err"
  sleep 1
  local out rc
  out=$(python3 "$SCN_DIR/refused_bytes.py" verdict "$RUN" "$2" "$EVID/refused-$2.jsonl" 2>&1); rc=$?
  verdict "$1" "$([ $rc = 0 ] && echo 1 || echo 0)" "$3: $out"
}
keyed_leg KEYED-401   key401-k "a request with a key the store does not hold (401), after a served one on the connection"
keyed_leg KEYED-401-F key401-f "the same as the connection's first bytes"
keyed_leg KEYED-429   key429-k "a request over its tenant's rate (429), after a served one on the connection"
keyed_leg KEYED-429-F key429-f "the same as the connection's first bytes"
gates_rows keyed          # after them no pool holds a capacity unit
rm -f "$RUN/h1/gates-keys.json"
keep_logs gates-restored

# The HTTP/2 rows, and the rows for the model a request names (gates_h2.py):
# h2c backends on ep1 and ep2 (port 8003, and twenty more for the SLOTS rows),
# and on ep1 the JWKS of a signing key made here.
gates_gw gates-h2
for e in ep1 ep2; do
  docker exec -d "$P$e" python3 /opt/bepool/gates_h2_mock.py $e 8003,8021-8040 /opt/out/receipts-h2.jsonl
done
docker cp "$SCN_DIR/../l7-security/jwt_local.py" "${P}ep1:/tmp/jwt_local.py" >/dev/null &&
  docker exec "${P}ep1" python3 /tmp/jwt_local.py key /tmp &&
  docker exec -d "${P}ep1" python3 /tmp/jwt_local.py serve /tmp 8120
sleep 1
BP_GATES_N=$GT_N python3 -B "$SCN_DIR/gates_h2.py" "$P" "$RUN" "$LEGS" > "$EVID/gates-h2.out" 2>&1 ||
  leg "GATES-RUN-h2" FAIL "the rows did not run to their end: $(tail -1 "$EVID/gates-h2.out" | cut -c1-200)"
grep '^LEG GATES-' "$EVID/gates-h2.out"
keep_logs gates-h2
