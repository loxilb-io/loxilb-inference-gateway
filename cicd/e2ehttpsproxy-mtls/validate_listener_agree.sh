#!/bin/bash
# validate_listener_agree.sh — the rules of one listener ask for one client
# certificate check.
#
# A full proxy listener (address, port and protocol) verifies client
# certificates once, in the TLS handshake, before any request tells its rules
# apart. Rules that share the listener by host, path or model must therefore
# ask for the same frontend mTLS: a rule that asks for another is refused with
# 400 and names the rule already there, and the rules that are there keep
# being served as they were. A rule that asks for the same check, written
# differently, is accepted.
#
# Called from validation.sh while the backends are still up.
# Sources ../common.sh for $hexec and $dexec.

source ../common.sh

API="http://localhost:11111/netlox/v1/config"
VIP="10.10.10.254"
PORT=2024
ANSWER=/tmp/listener-agree-answer
tcode=0

echo ""
echo "========================================="
echo " Rules that share a listener share its client certificate check"
echo "========================================="

pass() { echo "  ok: $1"; }
fail() { echo "  FAIL: $1"; tcode=1; }

EP='{"endpointIP":"31.31.31.1","targetPort":8443,"weight":1},{"endpointIP":"32.32.32.1","targetPort":8443,"weight":1}'
REQUIRED=', "mtls_frontend": {"client_cert_mode": "required", "client_ca_path": "/opt/loxilb/cert/client_ca.crt"}'
REQUIRED_OTHER_CA=', "mtls_frontend": {"client_cert_mode": "required", "client_ca_path": "/opt/loxilb/cert/client_ca_other.crt"}'
# The scenario CA inline, once on one line and once in 64-column lines: the
# same bundle, so the same check.
CA_ONE_LINE=$(base64 -w0 minica.pem)
CA_WRAPPED=$(base64 -w64 minica.pem | awk '{printf "%s\\n", $0}')
INLINE=', "mtls_frontend": {"client_cert_mode": "required", "client_ca_cert_data": "'$CA_ONE_LINE'"}'
INLINE_WRAPPED=', "mtls_frontend": {"client_cert_mode": "required", "client_ca_cert_data": "'$CA_WRAPPED'"}'

post_rule() { # path, frontend members (leading comma) or ""
  $dexec llb1 curl -s -o $ANSWER -w '%{http_code}' -X POST $API/loadbalancer \
    -H "Content-Type: application/json" -d '{
  "serviceArguments": { "externalIP": "'$VIP'", "port": '$PORT', "protocol": "tcp",
    "security": 2, "mode": 4, "name": "e2e-mtls-agree'${1//\//-}'", "host": "'$VIP'",
    "path_prefix": "'$1'", "path_match_mode": "prefix",
    "mtls_backend": { "verify_server_cert": true },
    "backend_ca_cert_id": "e2e-backend-ca", "backend_client_cert_id": "e2e-backend-client"'"$2"' },
  "endpoints": [ '"$EP"' ]}'
}
del_rule() { # path
  $dexec llb1 curl -s -o /dev/null -w '%{http_code}' -X DELETE \
    "$API/loadbalancer/hosturl/$VIP/externalipaddress/$VIP/port/$PORT/protocol/tcp?path_prefix=$1&path_match_mode=prefix"
}
answer() { $dexec llb1 cat $ANSWER 2>/dev/null; }
stored() { # path: the client_cert_mode the rule reads back with, "none" without one, "" when absent
  $dexec llb1 curl -s $API/loadbalancer/all | jq -r --argjson p $PORT --arg pp "$1" \
    '.lbAttr[] | select(.serviceArguments.port==$p and .serviceArguments.path_prefix==$pp)
     | (.serviceArguments.mtls_frontend.client_cert_mode // "none")'
}

# The data plane says when a rule took over the kept listener of a port; the
# probes after a delete wait for that line, not for a time.
taken() { $dexec llb1 grep -F "takes over the kept listener" /var/log/loxilbdp.log 2>/dev/null | grep -c -F ":$PORT rule "; }
wait_taken() { # count before
  local i
  for i in $(seq 1 15); do [ "$(taken)" -gt "$1" ] && return 0; sleep 1; done
  return 1
}

# One request on a connection of its own. Sets P_EXIT (curl), P_CODE, P_BODY.
probe() { # path, client certificate directory or "none"
  local out cert=()
  [ "$2" != "none" ] && cert=(--cert "$2/cert.pem" --key "$2/key.pem")
  out=$($hexec l3h1 curl -s --http1.1 --max-time 10 --cacert minica.pem "${cert[@]}" \
        -w '\n%{http_code}' "https://$VIP:$PORT$1" 2>/dev/null)
  P_EXIT=$?
  P_CODE=$(echo "$out" | tail -1)
  P_BODY=$(echo "$out" | head -1)
}
served() { [ "$P_EXIT" == "0" ] && [ "$P_CODE" == "200" ] && [[ "$P_BODY" =~ ^server[12]$ ]]; }
# Refused in the TLS handshake (see validate_takeover.sh): no HTTP status, and
# curl ends on the handshake (35), the alert it reads (56) or a write to the
# closed connection (55). A timeout is not a refusal.
refused() { [ "$P_CODE" == "000" ] && { [ "$P_EXIT" == "35" ] || [ "$P_EXIT" == "55" ] || [ "$P_EXIT" == "56" ]; }; }
expect_served() { # what, path, client
  probe $2 $3
  served && pass "$1: served ($P_BODY)" || fail "$1: expected 200 from a backend, got code=$P_CODE curl=$P_EXIT body='$P_BODY'"
}
expect_refused() { # what, path, client
  probe $2 $3
  refused && pass "$1: refused in the handshake (curl $P_EXIT)" \
    || fail "$1: expected a refused handshake, got code=$P_CODE curl=$P_EXIT body='$P_BODY'"
}
expect_rc() { # what, want, got
  [ "$3" == "$2" ] && pass "$1: answered $3" || fail "$1: answered $3, want $2: $(answer)"
}
# A rule refused for its listener: 400 naming the rule there and the
# arguments, nothing stored for it, and the rule there served as before.
expect_disagrees() { # what, path refused, path there, client the rule there serves
  local rc
  rc=$(post_rule $2 "$5"); echo "  POST $2 -> $rc"
  expect_rc "$1" 400 "$rc"
  answer | grep -q -F "mtls_frontend" && pass "the answer names mtls_frontend" \
    || fail "the answer does not name mtls_frontend: $(answer)"
  answer | grep -q -F "path \\\"$3\\\"" && pass "the answer names the rule with path $3" \
    || fail "the answer does not name the rule with path $3: $(answer)"
  [ -z "$(stored $2)" ] && pass "no rule is stored for $2" || fail "a rule is stored for $2: $(stored $2)"
  expect_served "the rule on $3 as before" $3 $4
  if [ "$rc" == "200" ]; then
    # What a listener that took the rule does with what it asks for.
    probe $2 none
    if served; then
      fail "$2 was served without a client certificate ($P_BODY)"
    else
      echo "  info: $2 without a client certificate: code=$P_CODE curl=$P_EXIT"
    fi
    del_rule $2 >/dev/null
  fi
}

GOOD=client1.internal.corp.com
OTHER=rogue-client
for f in $GOOD/cert.pem $OTHER/cert.pem rogue-ca/ca.pem minica.pem; do
  [ -f $f ] || { echo "  FAIL: fixture $f is missing"; exit 1; }
done
docker cp rogue-ca/ca.pem llb1:/opt/loxilb/cert/client_ca_other.crt >/dev/null

echo "Leg 1: /a asks for no client certificate, then /b requires one"
rc=$(post_rule /a ""); echo "  POST /a -> $rc"
expect_rc "/a without frontend mTLS" 200 "$rc"
sleep 3
expect_served "/a without a client certificate" /a none
expect_disagrees "/b requiring a client certificate" /b /a none "$REQUIRED"

echo "Leg 2: /a requires a client certificate, then /b asks for none"
n=$(taken)
echo "  DELETE /a -> $(del_rule /a)"
rc=$(post_rule /a "$REQUIRED"); echo "  POST /a -> $rc"
expect_rc "/a requiring a client certificate" 200 "$rc"
wait_taken $n && pass "/a took over the kept listener" || fail "the data plane did not report /a taking over the listener"
expect_refused "/a without a client certificate" /a none
expect_served "/a with a trusted client" /a $GOOD
expect_disagrees "/b asking for no client certificate" /b /a $GOOD ""
expect_disagrees "/b asking for it with \"mtls_frontend\": null" /b /a $GOOD ', "mtls_frontend": null'

echo "Leg 3: /b requires a client certificate from another CA"
expect_disagrees "/b trusting another CA" /b /a $GOOD "$REQUIRED_OTHER_CA"
expect_refused "/a with a certificate from the other CA" /a $OTHER

echo "Leg 4: /a and /b require one CA, inline, written differently"
n=$(taken)
echo "  DELETE /a -> $(del_rule /a)"
rc=$(post_rule /a "$INLINE"); echo "  POST /a -> $rc"
expect_rc "/a with the CA inline on one line" 200 "$rc"
wait_taken $n && pass "/a took over the kept listener" || fail "the data plane did not report /a taking over the listener"
rc=$(post_rule /b "$INLINE_WRAPPED"); echo "  POST /b -> $rc"
expect_rc "/b with the same CA inline in 64-column lines" 200 "$rc"
[ "$(stored /b)" == "required" ] && pass "/b reads back required" || fail "/b reads back '$(stored /b)'"
expect_served "/a with a trusted client" /a $GOOD
expect_served "/b with a trusted client" /b $GOOD
expect_refused "/b without a client certificate" /b none
expect_refused "/b with a certificate from another CA" /b $OTHER
expect_disagrees "/c asking for no client certificate next to both" /c /a $GOOD ""

echo "Leg 5: the rules leave, and a rule that asks for none takes the listener"
n=$(taken)
echo "  DELETE /b -> $(del_rule /b)"
echo "  DELETE /a -> $(del_rule /a)"
rc=$(post_rule /a ""); echo "  POST /a -> $rc"
expect_rc "/a without frontend mTLS on the kept listener" 200 "$rc"
wait_taken $n && pass "/a took over the kept listener" || fail "the data plane did not report /a taking over the listener"
expect_served "/a without a client certificate" /a none

echo "Leg 6: the only rule of the listener changes its own policy"
n=$(taken)
rc=$(post_rule /a "$REQUIRED"); echo "  POST /a -> $rc"
expect_rc "/a updated to require a client certificate" 200 "$rc"
wait_taken $n && pass "/a took over the kept listener" || fail "the data plane did not report /a taking over the listener"
expect_refused "/a without a client certificate after the update" /a none
expect_served "/a with a trusted client after the update" /a $GOOD
echo "  DELETE /a -> $(del_rule /a)"

alive=$($dexec llb1 pidof loxilb | wc -w)
[ "$alive" == "1" ] && pass "the gateway process is alive" || fail "the gateway process is gone"

if [ $tcode == 0 ]; then
  echo " Rules that share a listener share its client certificate check [OK]"
else
  echo " Rules that share a listener share its client certificate check [FAILED]"
fi
exit $tcode
