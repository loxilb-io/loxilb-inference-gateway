#!/bin/bash
# Rules that share a listener (one address, port and protocol, told apart by
# path) share its TLS versions and ciphers, its HSTS header, its connection
# limit, its header deadline and its backend timeouts. A rule that asks for
# another value than the rule already there is refused with 400, and the
# answer names the argument and the rule. Rules that ask for the same values,
# spelled differently or not, share the listener. The only rule of a listener
# changes them with a replace, and the listener applies the new values.
source ../common.sh
echo SCENARIO-e2ehttps-listener-args

API=http://localhost:11111/netlox/v1/config/loadbalancer
VIP=10.10.10.254
SHARED=2044
SINGLE=2046
code=0

fail() { echo "  FAIL: $*"; code=1; }
pass() { echo "  ok: $*"; }

post_rule() { # port, path ("" for none), extra serviceArguments (JSON members, leading comma)
  local path=""
  [ -n "$2" ] && path=', "path_prefix": "'$2'", "path_match_mode": "prefix"'
  $dexec llb1 curl -s -o /tmp/listener-args-answer -w '%{http_code}' -X POST $API \
    -H "Content-Type: application/json" -d '{
  "serviceArguments": { "externalIP": "'$VIP'", "port": '$1', "protocol": "tcp",
    "security": 2, "mode": 4, "host": "'$VIP'"'"$path$3"' },
  "endpoints": [
    { "endpointIP": "31.31.31.1", "targetPort": 8080, "weight": 1 },
    { "endpointIP": "32.32.32.1", "targetPort": 8080, "weight": 1 },
    { "endpointIP": "33.33.33.1", "targetPort": 8080, "weight": 1 }
  ]}'
}
del_rule() { # port, path ("" for none)
  local q=""
  [ -n "$2" ] && q="?path_prefix=$2&path_match_mode=prefix"
  $dexec llb1 curl -s -o /dev/null -w '%{http_code}' -X DELETE \
    "$API/hosturl/$VIP/externalipaddress/$VIP/port/$1/protocol/tcp$q"
}
answer() { $dexec llb1 cat /tmp/listener-args-answer 2>/dev/null; }
stored() { # port, path
  $dexec llb1 curl -s $API/all | jq --argjson p "$1" --arg pp "$2" \
    '[.lbAttr[] | select(.serviceArguments.port==$p and (.serviceArguments.path_prefix // "")==$pp)] | length'
}
# curl from the client with extra options; prints the body, or nothing.
fetch() { # port, path, curl options...
  local port=$1 path=$2
  shift 2
  $hexec l3h1 curl --max-time 10 -H "HOST: $VIP" --insecure -s "$@" https://$VIP:$port$path
}
serves() { # port, path, curl options...
  local res=""
  for i in $(seq 1 10); do
    res=$(fetch "$@")
    [[ "$res" == server[123] ]] && return 0
    sleep 1
  done
  return 1
}
# TLS 1.2 is refused once the listener applies the new versions.
refuses_tls12() { # port
  for i in $(seq 1 10); do
    fetch $1 "" --tlsv1.2 --tls-max 1.2 >/dev/null
    [ $? -eq 35 ] && return 0
    sleep 1
  done
  return 1
}

$hexec l3ep1 node ../common/tcp_https_server.js server1 $VIP &
track_helper
$hexec l3ep2 node ../common/tcp_https_server.js server2 $VIP &
track_helper
$hexec l3ep3 node ../common/tcp_https_server.js server3 $VIP &
track_helper
sleep 5

echo "Leg shared listener (port $SHARED)"
rc=$(post_rule $SHARED /a "")
[ "$rc" == "200" ] && pass "the rule for /a is accepted" || fail "the rule for /a was answered $rc: $(answer)"
serves $SHARED /a && pass "/a serves" || fail "/a does not serve"

while IFS='|' read -r arg extra; do
  rc=$(post_rule $SHARED /b "$extra")
  if [ "$rc" == "400" ]; then
    pass "a rule for /b with another $arg is answered 400"
  else
    fail "a rule for /b with another $arg was answered $rc, want 400"
    del_rule $SHARED /b >/dev/null
    continue
  fi
  answer | grep -q -F "$arg" && pass "the answer names $arg" || fail "the answer does not name $arg: $(answer)"
  answer | grep -q -F 'path \"/a\"' && pass "the answer names the rule for /a" \
    || fail "the answer does not name the rule for /a: $(answer)"
  [ "$(stored $SHARED /b)" == "0" ] && pass "no rule for /b is stored" || fail "a rule for /b is stored"
done <<'EOF'
tls_versions|, "tls_versions": ["TLSv1.3"]
tls_ciphers|, "tls_ciphers": "TLS_AES_256_GCM_SHA384:ECDHE-RSA-AES256-GCM-SHA384"
hsts_max_age|, "hsts_max_age": 31536000
connectionLimit|, "connectionLimit": 100
timeoutTcpInspect|, "timeoutTcpInspect": 3000
timeoutMemberConnect|, "timeoutMemberConnect": 300
timeoutMemberData|, "timeoutMemberData": 45000
EOF

rc=$(post_rule $SHARED /b ', "tls_versions": ["TLSv1.3", "TLSv1.2"], "timeoutTcpInspect": 10000, "hsts_include_subdomains": true')
[ "$rc" == "200" ] && pass "a rule for /b that names the defaults is accepted" \
  || fail "a rule for /b that names the defaults was answered $rc: $(answer)"
serves $SHARED /b && pass "/b serves" || fail "/b does not serve"
serves $SHARED /a && pass "/a still serves" || fail "/a no longer serves"

rc=$(post_rule $SHARED /a ', "tls_versions": ["TLSv1.3"]')
[ "$rc" == "400" ] && pass "a replace of /a with other versions is answered 400 while /b shares the listener" \
  || fail "the replace of /a was answered $rc, want 400"
answer | grep -q -F 'path \"/b\"' && pass "the answer names the rule for /b" \
  || fail "the answer does not name the rule for /b: $(answer)"
serves $SHARED /a --tlsv1.2 --tls-max 1.2 && pass "/a still serves TLS 1.2" || fail "/a no longer serves TLS 1.2"
echo "  DELETE /b -> $(del_rule $SHARED /b)"
echo "  DELETE /a -> $(del_rule $SHARED /a)"

echo "Leg shared listener, the same values (port $SHARED)"
SAME=', "tls_versions": ["TLSv1.3"], "hsts_max_age": 600, "connectionLimit": 100, "timeoutTcpInspect": 3000'
rc=$(post_rule $SHARED /a "$SAME")
[ "$rc" == "200" ] && pass "the rule for /a is accepted" || fail "the rule for /a was answered $rc: $(answer)"
rc=$(post_rule $SHARED /b "$SAME")
[ "$rc" == "200" ] && pass "a rule for /b with the same values is accepted" \
  || fail "a rule for /b with the same values was answered $rc: $(answer)"
serves $SHARED /a --tlsv1.3 && pass "/a serves TLS 1.3" || fail "/a does not serve TLS 1.3"
serves $SHARED /b --tlsv1.3 && pass "/b serves TLS 1.3" || fail "/b does not serve TLS 1.3"
refuses_tls12 $SHARED && pass "the listener refuses TLS 1.2" || fail "the listener still takes TLS 1.2"
echo "  DELETE /b -> $(del_rule $SHARED /b)"
echo "  DELETE /a -> $(del_rule $SHARED /a)"

echo "Leg the only rule of a listener (port $SINGLE)"
rc=$(post_rule $SINGLE "" "")
[ "$rc" == "200" ] && pass "the rule is accepted" || fail "the rule was answered $rc: $(answer)"
serves $SINGLE "" --tlsv1.2 --tls-max 1.2 && pass "it serves TLS 1.2" || fail "it does not serve TLS 1.2"
rc=$(post_rule $SINGLE "" ', "tls_versions": ["TLSv1.3"]')
[ "$rc" == "200" ] && pass "its replace with TLS 1.3 only is accepted" || fail "its replace was answered $rc: $(answer)"
refuses_tls12 $SINGLE && pass "the listener refuses TLS 1.2 after the replace" \
  || fail "the listener still takes TLS 1.2 after the replace"
serves $SINGLE "" --tlsv1.3 && pass "it serves TLS 1.3" || fail "it does not serve TLS 1.3"
echo "  DELETE -> $(del_rule $SINGLE "")"

stop_helpers

if [[ $code == 0 ]]; then
  echo SCENARIO-e2ehttps-listener-args [OK]
else
  echo SCENARIO-e2ehttps-listener-args [FAILED]
fi
exit $code
