#!/bin/bash
# lib.sh - shared helpers of the backend-pool scenario (sourced).
#
# Isolation as radix-h1: containers with --network none, --cgroupns private
# and resource limits, links wired between container namespaces with nsenter,
# no restart policy, no host-path mounts beyond the scenario folder
# (read-only) and the run folder. The host check is radix-h1's.
#
# Required environment:
#   BP_IMG_GW     gateway image
#   BP_IMG_MOCK   the image of mock.Dockerfile (python3 and openssl)
#   BP_RUN_DIR    writable run folder on the host (receipts, logs, evidence)
# Optional: BP_PREFIX (container name prefix, default bepool-)

set -u
P=${BP_PREFIX:-bepool-}
IMG_GW=${BP_IMG_GW:?BP_IMG_GW is required}
IMG_MOCK=${BP_IMG_MOCK:?BP_IMG_MOCK is required}
RUN=${BP_RUN_DIR:?BP_RUN_DIR is required}
SCN_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
HOSTCHECK=$SCN_DIR/../radix-h1/hostcheck.sh
EVID=$RUN/evidence
IDS=$RUN/containers.ids   # "<name> <id>" of every container this run started
VIP=10.10.10.254
CLIENT_IP=10.10.10.1
API=http://127.0.0.1:11111/netlox/v1
GW_BIN=/root/loxilb-io/loxilb/loxilb
# ep1, ep2: plain HTTP/1.1; ep3: expects PROXY protocol v2; ep4: TLS
EPS="ep1 ep2 ep3 ep4"
NAMES="${P}llb1 ${P}h1 ${P}ep1 ${P}ep2 ${P}ep3 ${P}ep4"
WORKERS=2         # relay workers of the gateway (LLB_PROXY_WORKERS)

PORT_PLAIN=4101   # host rule -> ep1
PORT_MODEL=4102   # two AI-gateway rules: model bepool-m1 -> ep1, bepool-m2 -> ep2
PORT_TLS=4103     # TLS to the client and to the backend -> ep4
PORT_SESS=4104    # host rule with a session header -> ep1
PORT_PPV2=4105    # PROXY protocol v2 to the backend -> ep3
PORT_SOCKMAP=4106 # sockmap acceleration, response direction -> ep1
PORT_CB=4107      # host rule with the circuit breaker on -> ep2
PORT_REPL=4108    # host rule that selects by consistent hash (sel 8) -> ep1, then replaced
PORT_RPATH=4109   # two rules of one host: path /a -> ep1, path /b -> ep2
PORT_RHOST=4110   # two rules by host: $HOST_A -> ep1, $HOST_B -> ep2
PORT_RADIX=4111   # AI-gateway rule with radix prefix routing -> ep1 and ep2, then one of them
PORT_SMREQ=4112   # rule with no host, sockmap acceleration, request direction -> ep1
PORT_LEARN=4113   # host rule with a session header, sel 0 -> ep1 and ep2
PORT_LEARN_C=4114 # the same rule on another port (LEARN's control)
HOST_A=a.bepool.example
HOST_B=b.bepool.example

say() { echo "[backend-pool] $*"; }
pid_of() { docker inspect -f '{{.State.Pid}}' "$P$1"; }
nsx() { local pid; pid=$(pid_of "$1"); shift; nsenter -t "$pid" -n "$@"; }

# link <a> <if-a> <b> <if-b>: a veth pair straight between two containers
link() {
  nsx "$1" ip link add "$2" type veth peer name "$4" netns "$(pid_of "$3")" || return 1
  nsx "$1" ip link set "$2" up && nsx "$3" ip link set "$4" up
}

LIMITS_SMALL="--cpus 0.5 --memory 512m --memory-swap 512m"
LIMITS_GW="--cpus 3 --memory 8g --memory-swap 8g"
COMMON_RUN="--network none --cgroupns private --restart no"
HOST_RUN="$COMMON_RUN $LIMITS_SMALL --cap-drop ALL --security-opt no-new-privileges"
CERT_CMD="openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=bepool -keyout /tmp/key.pem -out /tmp/crt.pem 2>/dev/null"

# run_d <name> <docker create arguments>: create a container, record the id
# docker prints, then start it: one that was created and did not start is on
# the record too. The removal goes by that record, never by a name.
run_d() {
  local n=$1 id
  shift
  id=$(docker create --name "$n" "$@") || return 1
  echo "$n $id" >> "$IDS"
  docker start "$id" >/dev/null || return 1
}

# The client and the four mocks: unprivileged, no capabilities.
start_hosts() {
  local n args
  mkdir -p "$RUN/h1" "$EVID"
  run_d "${P}h1" $HOST_RUN -v "$SCN_DIR:/opt/bepool:ro" -v "$RUN/h1:/opt/out" \
    "$IMG_MOCK" sleep infinity || return 1
  for n in $EPS; do
    mkdir -p "$RUN/$n"
    : > "$RUN/$n/receipts.jsonl"
    args="python3 /opt/bepool/mock_backend.py $n 8000 /opt/out/receipts.jsonl"
    [ "$n" = ep3 ] && args="$args --ppv2"
    [ "$n" = ep4 ] && args="$CERT_CMD && exec $args --tls /tmp/crt.pem /tmp/key.pem"
    run_d "$P$n" $HOST_RUN -v "$SCN_DIR:/opt/bepool:ro" -v "$RUN/$n:/opt/out" \
      "$IMG_MOCK" sh -c "$args" || return 1
    nsx "$n" ip link set lo up
  done
  nsx h1 ip link set lo up
  # the certificate the gateway shows its TLS clients
  docker exec "${P}h1" sh -c "$CERT_CMD && cp /tmp/crt.pem /opt/out/server.crt && cp /tmp/key.pem /opt/out/server.key"
}

# The gateway container (privileged: eBPF load, bpffs and cgroup2 mounts inside).
start_gw_container() {
  mkdir -p "$RUN/llb1"
  run_d "${P}llb1" $COMMON_RUN $LIMITS_GW --privileged \
    --entrypoint /bin/bash -v "$RUN/llb1:/opt/bepool-out" "$IMG_GW" -c 'sleep infinity' || return 1
  docker exec "${P}llb1" mkdir -p /opt/loxilb/cert || return 1
  docker cp "$RUN/h1/server.crt" "${P}llb1:/opt/loxilb/cert/server.crt" >/dev/null &&
    docker cp "$RUN/h1/server.key" "${P}llb1:/opt/loxilb/cert/server.key" >/dev/null || return 1
  nsx llb1 ip link set lo up
  link llb1 eh1 h1 bp0 || return 1
  nsx llb1 ip addr add $VIP/24 dev eh1
  nsx h1 ip addr add $CLIENT_IP/24 dev bp0
  nsx h1 ip route add default via $VIP
  local i=1 n
  for n in $EPS; do
    link llb1 "e$i" "$n" bp0 || return 1
    nsx llb1 ip addr add "31.31.3$i.254/24" dev "e$i"
    nsx "$n" ip addr add "31.31.3$i.1/24" dev bp0
    nsx "$n" ip route add default via "31.31.3$i.254"
    i=$((i + 1))
  done
}

# start_gateway <arm> <environment> [<extra arguments>]: the gateway process
# inside the gateway container. The environment is put before the binary, so
# it is the process's own and nothing else in the container sees it.
start_gateway() {
  local arm=$1 env=$2 extra=${3:-} i
  docker exec -d "${P}llb1" bash -c \
    "exec env $env $GW_BIN --loglevel debug --prometheus $extra > /opt/bepool-out/loxilb-$arm.out 2>&1"
  for i in $(seq 1 60); do
    docker exec "${P}llb1" curl -sf -m 3 "$API/version" >/dev/null 2>&1 && break
    sleep 2
  done
  docker exec "${P}llb1" curl -sf -m 3 "$API/version" >/dev/null 2>&1 || { say "FATAL: API never answered"; return 1; }
  for i in $(seq 1 40); do
    docker exec "${P}llb1" curl -s -m 3 -X POST "$API/config/loadbalancer" \
      -H 'Content-Type: application/json' -d '{}' \
      | grep -qE 'boot config replay settles|frozen while a snapshot restore' || return 0
    sleep 2
  done
  say "FATAL: boot config never settled"; return 1
}
# gw_environ: the environment of the running gateway process, one name=value a line
gw_environ() {
  docker exec "${P}llb1" bash -c \
    'for p in /proc/[0-9]*; do [ "$(readlink $p/exe 2>/dev/null)" = '"$GW_BIN"' ] && { tr "\0" "\n" < $p/environ; break; }; done'
}

# The API-key store of arm gates: PostgreSQL provisioned by the script the
# product ships, in a container without a network of its own like the mocks
# and wired to the gateway by link_key_store. Its id goes on the run's record
# and its volume is anonymous, so remove_containers takes both; the volume's
# name is kept in the run folder. Not capability-dropped: the image's
# entrypoint changes user.
IMG_PG=postgres:18.6
PG_PW=bepool-dp-secret
KEY_STORE_ARGS="--aikey-db-host 31.31.35.1 --aikey-db-port 5432 --aikey-db-user aigwuser --aikey-db-name loxilb --aikey-db-password-file /etc/loxilb/aikey_password"
start_key_store() {
  local i
  run_d "${P}pg" $COMMON_RUN $LIMITS_SMALL -e POSTGRES_USER=oamuser -e POSTGRES_PASSWORD=oampass \
    -e POSTGRES_DB=loxilb "$IMG_PG" || return 1
  docker inspect -f '{{range .Mounts}}{{.Name}} {{end}}' "${P}pg" > "$RUN/pg.volumes"
  nsx pg ip link set lo up
  for i in $(seq 1 60); do
    docker exec "${P}pg" pg_isready -h 127.0.0.1 -U oamuser -d loxilb >/dev/null 2>&1 && break
    sleep 1
  done
  docker cp "$SCN_DIR/../../scripts/aigw-db-bootstrap.sql" "${P}pg:/tmp/aigw-db-bootstrap.sql" >/dev/null &&
    docker exec -e AIGW_DB_PASSWORD="$PG_PW" -e AIGW_MGMT_DB_PASSWORD="$PG_PW-mgmt" "${P}pg" \
      psql -h 127.0.0.1 -U oamuser -d loxilb -q -f /tmp/aigw-db-bootstrap.sql
}
# link_key_store: the store on a link of the gateway container just started,
# and the password file KEY_STORE_ARGS names
link_key_store() {
  nsx pg ip link del bp0 2>/dev/null   # the link of the gateway container before, if its end is still there
  link llb1 e5 pg bp0 || return 1
  nsx llb1 ip addr add 31.31.35.254/24 dev e5
  nsx pg ip addr add 31.31.35.1/24 dev bp0
  docker exec "${P}llb1" mkdir -p /etc/loxilb &&
    printf '%s\n' "$PG_PW" | docker exec -i "${P}llb1" sh -c 'cat > /etc/loxilb/aikey_password'
}

# add_rule <port> <endpoint number> [<extra-json> [<sel> [<host> [<path>]]]]: one endpoint, fullproxy, host routing
add_rule() {
  local port=$1 ep=$2 extra=${3:-} sel=${4:-0} host=${5:-$VIP} path=${6:-/} resp
  resp=$(docker exec "${P}llb1" curl -s -m 10 -X POST "$API/config/loadbalancer" \
    -H 'Content-Type: application/json' -d "{
      \"serviceArguments\": {
        \"externalIP\": \"$VIP\", \"port\": $port, \"protocol\": \"tcp\",
        \"sel\": $sel, \"mode\": 4, \"host\": \"$host\", \"path_prefix\": \"$path\",
        \"path_match_mode\": \"prefix\", \"inactiveTimeOut\": 60$extra
      },
      \"endpoints\": [{\"endpointIP\": \"31.31.3$ep.1\", \"targetPort\": 8000, \"weight\": 1}]}")
  say "rule :$port -> ep$ep -> $(printf '%s' "$resp" | cut -c1-100)"
  case "$resp" in *Success*) return 0 ;; *) return 1 ;; esac
}
AI=', "sse_mode": true, "fc_mode": "observe", "model_name": '
# add_rule_eps <port> <extra> <host fields> <ep>...: a round-robin rule with
# those endpoints; the host fields are HOSTED, or empty for a rule with no host
HOSTED=", \"host\": \"$VIP\", \"path_prefix\": \"/\", \"path_match_mode\": \"prefix\""
add_rule_eps() {
  local port=$1 extra=$2 hosted=$3 eps="" e resp
  shift 3
  for e in "$@"; do
    eps="$eps${eps:+, }{\"endpointIP\": \"31.31.3$e.1\", \"targetPort\": 8000, \"weight\": 1}"
  done
  resp=$(docker exec "${P}llb1" curl -s -m 10 -X POST "$API/config/loadbalancer" \
    -H 'Content-Type: application/json' -d "{
      \"serviceArguments\": {
        \"externalIP\": \"$VIP\", \"port\": $port, \"protocol\": \"tcp\",
        \"sel\": 0, \"mode\": 4$hosted, \"inactiveTimeOut\": 60$extra
      },
      \"endpoints\": [$eps]}")
  say "rule :$port -> ep $* -> $(printf '%s' "$resp" | cut -c1-100)"
  case "$resp" in *Success*) return 0 ;; *) return 1 ;; esac
}
# add_rules: every rule of arm on; returns how many were refused (the legs of
# a refused rule fail on their own, with no answer)
add_rules() {
  local bad=0
  add_rule $PORT_PLAIN 1 || bad=$((bad + 1))
  add_rule $PORT_MODEL 1 "$AI\"bepool-m1\"" || bad=$((bad + 1))
  add_rule $PORT_MODEL 2 "$AI\"bepool-m2\"" || bad=$((bad + 1))
  add_rule $PORT_TLS 4 ', "security": 2' || bad=$((bad + 1))
  add_rule $PORT_SESS 1 ', "session_header_name": "x-session-id"' || bad=$((bad + 1))
  add_rule $PORT_PPV2 3 ', "proxyprotocolv2": true' || bad=$((bad + 1))
  return $bad
}

# client <port> <plan file>: run the driver in the client container
client() { docker exec "${P}h1" python3 /opt/bepool/client.py "$VIP" "$1" "$2"; }
# plan <name> <json>: a plan file the client reads from its run folder
plan() { printf '%s\n' "$2" > "$RUN/h1/$1.json"; echo "/opt/out/$1.json"; }
mock_admin() { docker exec "$P$1" python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000$2').read()"; }
gw_log() { docker exec "${P}llb1" sh -c 'cat /var/log/loxilbdp.log /opt/bepool-out/loxilb-*.out 2>/dev/null'; }

# remove_containers [<name>]: remove what this run recorded, by id: all of it,
# or the container of that name. A removed one leaves the record. Returns 1
# if a container it should have removed is still there.
remove_containers() {
  local only=${1:-} n id left=0
  [ -s "$IDS" ] || { say "no container on record: nothing removed"; return 0; }
  : > "$IDS.kept"
  while read -r n id <&3; do
    if [ -n "$only" ] && [ "$n" != "$only" ]; then echo "$n $id" >> "$IDS.kept"; continue; fi
    say "removing: $n $(printf '%s' "$id" | cut -c1-12)"
    docker rm -f -v "$id" >/dev/null 2>&1
    docker inspect "$id" >/dev/null 2>&1 && { say "STILL PRESENT: $n $id"; echo "$n $id" >> "$IDS.kept"; left=1; }
  done 3< "$IDS"
  mv "$IDS.kept" "$IDS"
  return $left
}
