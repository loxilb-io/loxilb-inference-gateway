#!/bin/bash
# CICD scenario: l7-security
#
# The HTTP/1.1 request framing and per-request L7 policy on plain rules: a
# request the gateway cannot frame is refused before any of it reaches a
# backend, a listener's L7 policy decides every request of a kept
# connection, nothing more is read from a client after a refusal while an
# earlier answer is owed, the forwarded chain of a client that is not a
# trusted upstream is replaced, and a forwarded_for rule's X-Forwarded-*
# values are the gateway's on every request.
#
# Topology:
#   l3h1 (10.10.10.1) ---- llb1 (VIP 10.10.10.254) ---- l3ep1 (31.31.31.1)
#
#   l3ep1:8110  backend.py full      HTTP/1.1, records every request it reads
#   l3ep1:8106  backend.py rawclose  records the bytes of a non-HTTP stream
#   l3ep1:8113  backend.py full      the second backend of the routing rows
#   l3ep1:8114  backend.py h2        HTTP/2 (h2c), records every request it reads
#   l3ep1:8120  jwt_local.py serve   the JWKS of the bearer rows' signing key
#
# The rules are created by validation.sh.

source ../common.sh

echo SCENARIO-l7-security-config

require_host_tools jq curl python3 openssl || exit 1

echo "#########################################"
echo "Certificate for the TLS listener"
echo "#########################################"
# common.sh mounts $(pwd)/cert as /opt/loxilb/cert/ in the gateway container.
rm -rf cert; mkdir -p cert
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=10.10.10.254" \
  -addext "subjectAltName=IP:10.10.10.254" \
  -keyout cert/server.key -out cert/server.crt > /dev/null 2>&1 || { echo "FATAL: certificate"; exit 1; }
cp cert/server.crt cert/rootCA.crt

echo "#########################################"
echo "Spawning all hosts"
echo "#########################################"

spawn_docker_host --dock-type loxilb --dock-name llb1
spawn_docker_host --dock-type host --dock-name l3h1
spawn_docker_host --dock-type host --dock-name l3ep1

echo "#########################################"
echo "Connecting and configuring hosts"
echo "#########################################"

connect_docker_hosts l3h1 llb1
connect_docker_hosts l3ep1 llb1

sleep 5

config_docker_host --host1 l3h1 --host2 llb1 --ptype phy --addr 10.10.10.1/24 --gw 10.10.10.254
config_docker_host --host1 l3ep1 --host2 llb1 --ptype phy --addr 31.31.31.1/24 --gw 31.31.31.254
config_docker_host --host1 llb1 --host2 l3h1 --ptype phy --addr 10.10.10.254/24
config_docker_host --host1 llb1 --host2 l3ep1 --ptype phy --addr 31.31.31.254/24

sleep 5

echo "#########################################"
echo "Starting the backends"
echo "#########################################"

SDIR=$(pwd)
$hexec l3ep1 python3 "$SDIR/backend.py" 8110 full > /tmp/l7sec-8110.log 2>&1 &
track_helper
$hexec l3ep1 python3 "$SDIR/backend.py" 8106 rawclose > /tmp/l7sec-8106.log 2>&1 &
track_helper
$hexec l3ep1 python3 "$SDIR/backend.py" 8113 full > /tmp/l7sec-8113.log 2>&1 &
track_helper
$hexec l3ep1 python3 "$SDIR/backend.py" 8114 h2 > /tmp/l7sec-8114.log 2>&1 &
track_helper
# The JWKS of a local signing key, for the bearer rows (jwt_local.py).
python3 "$SDIR/jwt_local.py" key "$SDIR" || { echo "FATAL: signing key"; exit 1; }
$hexec l3ep1 python3 "$SDIR/jwt_local.py" serve "$SDIR" 8120 > /tmp/l7sec-8120.log 2>&1 &
track_helper
for p in 8110 8106 8113 8114 8120; do
  for i in $(seq 1 50); do
    $hexec l3ep1 bash -c "echo > /dev/tcp/127.0.0.1/$p" 2>/dev/null && break
    sleep 0.2
    [ "$i" = 50 ] && { echo "FATAL: backend on port $p not ready"; exit 1; }
  done
done
echo "  backends ready"
